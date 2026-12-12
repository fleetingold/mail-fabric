// Local realm registry (Rust): role/principal/topic bindings, leases,
// epochs/fence, cross-realm grants, tombstones and audit. Mirrors the Node/Go
// management store; it is internal management state, not the mf/0 wire protocol.
//
// Deliberate limits of this slice:
//   - grants are local authority records, RIK signatures are later;
//   - no mailbox/DSH/production state is read or written.
// The policy gate (transport/policy_gate.rs) reads this store for same-realm
// authorization and outbound grants; inbound cross-realm RIK verification is
// still a later slice and stays fail-closed.

pub mod cli;
pub mod json;
pub mod ops;

pub use cli::run_cli;
pub use json::J;
pub use ops::{run_registry_op, Params};

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process;

use serde_json::{json, Map, Value};

use crate::transport::json::{decode_strict_object, format_timestamp, now_ms};

pub const REGISTRY_FORMAT: &str = "mf-registry/1";
pub const REGISTRY_FILE: &str = "registry.json";
pub const DEFAULT_LEASE_TTL_MS: i64 = 60_000;
pub const MIN_LEASE_TTL_MS: i64 = 1_000;
pub const MAX_LEASE_TTL_MS: i64 = 24 * 60 * 60 * 1000;
pub const CLOCK_SKEW_MS: i64 = 5 * 60 * 1000;
pub const TOMBSTONE_MIN_RETENTION_MS: i64 = 180 * 24 * 60 * 60 * 1000;
pub const MAX_GRANT_VALIDITY_MS: i64 = 3650 * 24 * 60 * 60 * 1000;
pub const MAX_TOPICS: usize = 64;
pub const MAX_AUDIT: usize = 10_000;
pub const MAX_AUDIT_AGE_MS: i64 = 180 * 24 * 60 * 60 * 1000;

pub const BUILTIN_TOPICS: [&str; 11] = [
    "task",
    "info",
    "ack",
    "receipt",
    "blocker",
    "question-for-owner",
    "delivery-failed",
    "lease",
    "peer",
    "key",
    "audit",
];

const ROLE_KEYS: [&str; 11] = [
    "role",
    "holder",
    "lease_id",
    "role_epoch",
    "fence",
    "topics",
    "lease_ttl_ms",
    "expires_at",
    "handover",
    "revoked",
    "updated_at",
];

const GRANT_KEYS: [&str; 12] = [
    "grant_id",
    "from_realm",
    "to_realm",
    "from_role",
    "to_role",
    "topics",
    "valid_from",
    "valid_until",
    "revoked",
    "revoked_at",
    "created_at",
    "updated_at",
];

const LEASE_TOMBSTONE_KEYS: [&str; 7] =
    ["kind", "lease_id", "role", "role_epoch", "reason", "at", "retain_until"];
const GRANT_TOMBSTONE_KEYS: [&str; 5] = ["kind", "grant_id", "reason", "at", "retain_until"];
const AUDIT_KEYS: [&str; 8] = [
    "seq",
    "at",
    "op",
    "registry_epoch",
    "role",
    "lease_id",
    "grant_id",
    "role_epoch",
];

pub const TOMBSTONE_REASONS: [&str; 4] = ["released", "transferred", "revoked", "expired"];
pub const AUDIT_OPS: [&str; 9] = [
    "init",
    "lease.claim",
    "lease.renew",
    "lease.release",
    "lease.transfer",
    "lease.revoke",
    "grant.create",
    "grant.revoke",
    "registry.maintain",
];

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RegistryError {
    pub code: &'static str,
    pub message: String,
    pub reason: Option<&'static str>,
    pub retryable: bool,
    pub detail: Option<J>,
}

impl RegistryError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            reason: None,
            retryable: false,
            detail: None,
        }
    }

    pub fn with_reason(mut self, reason: &'static str) -> Self {
        self.reason = Some(reason);
        self
    }

    pub fn with_detail(mut self, detail: J) -> Self {
        self.detail = Some(detail);
        self
    }

    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    pub fn to_j(&self) -> J {
        let mut entries = vec![
            ("code", J::str(self.code)),
            ("message", J::str(self.message.clone())),
            ("retryable", J::bool(self.retryable)),
        ];
        if let Some(reason) = self.reason {
            entries.push(("reason", J::str(reason)));
        }
        if let Some(detail) = &self.detail {
            entries.push(("detail", detail.clone()));
        }
        J::obj(entries)
    }
}

pub type RResult<T> = Result<T, RegistryError>;

pub fn fail(code: &'static str, message: impl Into<String>, reason: &'static str) -> RegistryError {
    RegistryError::new(code, message).with_reason(reason)
}

pub fn corrupt(detail: impl Into<String>) -> RegistryError {
    RegistryError::new(
        "E_UNAVAILABLE",
        format!("registry store is corrupt: {}", detail.into()),
    )
    .with_reason("registry_corrupt")
    .retryable()
}

// ---------------------------------------------------------------------------
// Name/range checks
// ---------------------------------------------------------------------------

pub fn is_role_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

pub fn is_realm(value: &str) -> bool {
    let bytes = value.as_bytes();
    (3..=32).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

pub fn is_principal(value: &str) -> bool {
    let bytes = value.as_bytes();
    (3..=128).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

pub fn is_valid_topic(topic: &str) -> bool {
    if BUILTIN_TOPICS.contains(&topic) {
        return true;
    }
    let Some(rest) = topic.strip_prefix("x-") else {
        return false;
    };
    let Some((vendor, name)) = rest.split_once('-') else {
        return false;
    };
    if vendor.is_empty() || !vendor.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    {
        return false;
    }
    (1..=48).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

pub fn is_lease_id(value: &str) -> bool {
    is_prefixed_uuid(value, "lease-")
}

pub fn is_grant_id(value: &str) -> bool {
    is_prefixed_uuid(value, "grant-")
}

fn is_prefixed_uuid(value: &str, prefix: &str) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    let bytes = rest.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                *byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)
            }
        })
}

pub fn normalize_topics(topics: &[String]) -> RResult<Vec<String>> {
    if topics.is_empty() || topics.len() > MAX_TOPICS {
        return Err(fail(
            "E_PROTO",
            format!("topics must contain 1..{MAX_TOPICS} topics"),
            "invalid_topics",
        ));
    }
    let mut seen = HashSet::new();
    for topic in topics {
        if !is_valid_topic(topic) {
            return Err(fail("E_POLICY", "invalid topic", "invalid_topic"));
        }
        if !seen.insert(topic) {
            return Err(fail("E_POLICY", "duplicate topic", "invalid_topic"));
        }
    }
    Ok(topics.to_vec())
}

pub fn require_role(value: Option<&str>) -> RResult<String> {
    match value {
        Some(text) if is_role_name(text) => Ok(text.to_string()),
        _ => Err(fail("E_PROTO", "role is invalid", "invalid_role")),
    }
}

pub fn require_principal(value: Option<&str>, label: &str) -> RResult<String> {
    match value {
        Some(text) if is_principal(text) => Ok(text.to_string()),
        _ => Err(fail(
            "E_PROTO",
            format!("{label} is invalid"),
            "invalid_principal",
        )),
    }
}

pub fn require_lease_id(value: Option<&str>) -> RResult<String> {
    match value {
        Some(text) if is_lease_id(text) => Ok(text.to_string()),
        _ => Err(fail("E_PROTO", "lease id is invalid", "invalid_lease_id")),
    }
}

pub fn require_grant_id(value: Option<&str>) -> RResult<String> {
    match value {
        Some(text) if is_grant_id(text) => Ok(text.to_string()),
        _ => Err(fail("E_PROTO", "grant id is invalid", "invalid_grant_id")),
    }
}

pub fn require_epoch(value: Option<i64>, label: &str) -> RResult<i64> {
    match value {
        Some(number) if number >= 0 => Ok(number),
        _ => Err(fail(
            "E_PROTO",
            format!("{label} must be a non-negative integer"),
            "invalid_epoch",
        )),
    }
}

pub fn require_ttl(value: Option<i64>) -> RResult<i64> {
    match value {
        None => Ok(DEFAULT_LEASE_TTL_MS),
        Some(number) if (MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&number) => Ok(number),
        _ => Err(fail(
            "E_PROTO",
            format!("ttl must be {MIN_LEASE_TTL_MS}..{MAX_LEASE_TTL_MS} milliseconds"),
            "invalid_ttl",
        )),
    }
}

pub fn require_handover(value: Option<&str>) -> RResult<Option<String>> {
    match value {
        None => Ok(None),
        Some(text) if text == "pending" || text == "drop" => Ok(Some(text.to_string())),
        Some(_) => Err(fail(
            "E_PROTO",
            "handover must be pending or drop",
            "invalid_handover",
        )),
    }
}

pub fn normalize_timestamp(value: &str, label: &str) -> RResult<String> {
    match json::normalize_timestamp(value) {
        Some(text) => Ok(text),
        None => Err(fail(
            "E_PROTO",
            format!("{label} must be an RFC 3339 timestamp"),
            "invalid_timestamp",
        )),
    }
}

pub fn new_lease_id() -> RResult<String> {
    Ok(format!("lease-{}", new_uuid_v4()?))
}

pub fn new_grant_id() -> RResult<String> {
    Ok(format!("grant-{}", new_uuid_v4()?))
}

fn new_uuid_v4() -> RResult<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|err| RegistryError::new("E_INTERNAL", format!("cannot generate id: {err}")))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8],
        bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    ))
}

// ---------------------------------------------------------------------------
// Store model
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Store {
    pub registry: String,
    pub realm: String,
    pub registry_epoch: i64,
    pub updated_at: String,
    pub roles: BTreeMap<String, Role>,
    pub grants: BTreeMap<String, Grant>,
    pub tombstones: BTreeMap<String, Tombstone>,
    pub audit: Vec<AuditEntry>,
}

#[derive(Clone, Debug)]
pub struct Role {
    pub role: String,
    pub holder: Option<String>,
    pub lease_id: Option<String>,
    pub role_epoch: i64,
    pub fence: i64,
    pub topics: Vec<String>,
    pub lease_ttl_ms: i64,
    pub expires_at: Option<String>,
    pub handover: String,
    pub revoked: bool,
    pub updated_at: String,
}

#[derive(Clone, Debug)]
pub struct Grant {
    pub grant_id: String,
    pub from_realm: String,
    pub to_realm: String,
    pub from_role: String,
    pub to_role: String,
    pub topics: Vec<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub revoked: bool,
    pub revoked_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Clone, Debug)]
pub enum Tombstone {
    Lease {
        lease_id: String,
        role: String,
        role_epoch: i64,
        reason: String,
        at: String,
        retain_until: String,
    },
    Grant {
        grant_id: String,
        reason: String,
        at: String,
        retain_until: String,
    },
}

impl Tombstone {
    pub fn retain_until(&self) -> &str {
        match self {
            Tombstone::Lease { retain_until, .. } | Tombstone::Grant { retain_until, .. } => {
                retain_until
            }
        }
    }

    pub fn at(&self) -> &str {
        match self {
            Tombstone::Lease { at, .. } | Tombstone::Grant { at, .. } => at,
        }
    }

    pub fn key(&self) -> String {
        match self {
            Tombstone::Lease { lease_id, .. } => lease_key(lease_id),
            Tombstone::Grant { grant_id, .. } => grant_key(grant_id),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub seq: i64,
    pub at: String,
    pub op: String,
    pub registry_epoch: i64,
    pub role: Option<String>,
    pub lease_id: Option<String>,
    pub grant_id: Option<String>,
    pub role_epoch: Option<i64>,
}

pub fn lease_key(lease_id: &str) -> String {
    format!("lease:{lease_id}")
}

pub fn grant_key(grant_id: &str) -> String {
    format!("grant:{grant_id}")
}

// ---------------------------------------------------------------------------
// Strict parsing / validation
// ---------------------------------------------------------------------------

fn as_object<'a>(value: &'a Value, label: &str) -> RResult<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| corrupt(format!("{label} must be an object")))
}

fn quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| format!("\"{text}\""))
}

fn check_keys(map: &Map<String, Value>, keys: &[&str], label: &str) -> RResult<()> {
    for key in map.keys() {
        if !keys.contains(&key.as_str()) {
            return Err(corrupt(format!(
                "{label} has unknown field {}",
                quote(key)
            )));
        }
    }
    for key in keys {
        if !map.contains_key(*key) {
            return Err(corrupt(format!(
                "{label} is missing field {}",
                quote(key)
            )));
        }
    }
    Ok(())
}

fn field<'a>(map: &'a Map<String, Value>, key: &str) -> &'a Value {
    map.get(key).expect("field checked by check_keys")
}

fn field_string(value: &Value, label: &str) -> RResult<String> {
    value
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| corrupt(format!("{label} must be a string")))
}

fn field_opt_string(value: &Value, label: &str) -> RResult<Option<String>> {
    if value.is_null() {
        return Ok(None);
    }
    field_string(value, label).map(Some)
}

fn field_bool(value: &Value, label: &str) -> RResult<bool> {
    value
        .as_bool()
        .ok_or_else(|| corrupt(format!("{label} must be a boolean")))
}

fn field_int(value: &Value, label: &str) -> RResult<i64> {
    json::as_safe_int(value).ok_or_else(|| corrupt(format!("invalid {label}")))
}

fn parse_topics(value: &Value, label: &str) -> RResult<Vec<String>> {
    let items = value
        .as_array()
        .ok_or_else(|| corrupt(format!("invalid {label}")))?;
    if items.is_empty() || items.len() > MAX_TOPICS {
        return Err(corrupt(format!("invalid {label}")));
    }
    let mut topics = Vec::with_capacity(items.len());
    let mut seen = HashSet::new();
    for item in items {
        let Some(topic) = item.as_str() else {
            return Err(corrupt(format!("invalid {label}")));
        };
        if !is_valid_topic(topic) || !seen.insert(topic.to_string()) {
            return Err(corrupt(format!("invalid {label}")));
        }
        topics.push(topic.to_string());
    }
    Ok(topics)
}

fn parse_role(value: &Value) -> RResult<Role> {
    let map = as_object(value, "role record")?;
    check_keys(map, &ROLE_KEYS, "role record")?;
    let role = field_string(field(map, "role"), "invalid role name")?;
    if !is_role_name(&role) {
        return Err(corrupt("invalid role name"));
    }
    let holder = field_opt_string(field(map, "holder"), "invalid role holder")?;
    if let Some(name) = &holder {
        if !is_principal(name) {
            return Err(corrupt("invalid role holder"));
        }
    }
    let lease_id = field_opt_string(field(map, "lease_id"), "invalid role lease id")?;
    if let Some(id) = &lease_id {
        if !is_lease_id(id) {
            return Err(corrupt("invalid role lease id"));
        }
    }
    let role_epoch = field_int(field(map, "role_epoch"), "role epoch")?;
    if role_epoch < 1 {
        return Err(corrupt("invalid role epoch"));
    }
    let fence = field_int(field(map, "fence"), "role fence")?;
    if fence != role_epoch {
        return Err(corrupt("role fence must equal role epoch"));
    }
    let topics = parse_topics(field(map, "topics"), "role topics")?;
    let lease_ttl_ms = field_int(field(map, "lease_ttl_ms"), "role lease ttl")?;
    if !(MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&lease_ttl_ms) {
        return Err(corrupt("invalid role lease ttl"));
    }
    let expires_at = field_opt_string(field(map, "expires_at"), "role expires_at")?;
    if let Some(text) = &expires_at {
        if json::canonical_timestamp_ms(text).is_none() {
            return Err(corrupt("role expires_at must be a canonical UTC timestamp"));
        }
    }
    let handover = field_string(field(map, "handover"), "invalid role handover")?;
    if handover != "pending" && handover != "drop" {
        return Err(corrupt("invalid role handover"));
    }
    let revoked = field_bool(field(map, "revoked"), "invalid role revoked flag")?;
    let updated_at = field_string(field(map, "updated_at"), "role updated_at")?;
    let updated_ms = json::canonical_timestamp_ms(&updated_at)
        .ok_or_else(|| corrupt("role updated_at must be a canonical UTC timestamp"))?;
    let bound = holder.is_some() || lease_id.is_some() || expires_at.is_some();
    if bound && (holder.is_none() || lease_id.is_none() || expires_at.is_none()) {
        return Err(corrupt("role holder/lease/expiry must be all set or all null"));
    }
    if revoked && holder.is_some() {
        return Err(corrupt("revoked role must not have a holder"));
    }
    if let Some(text) = &expires_at {
        let expires_ms = json::canonical_timestamp_ms(text)
            .ok_or_else(|| corrupt("role expires_at is not a valid timestamp"))?;
        if expires_ms > updated_ms + MAX_LEASE_TTL_MS {
            return Err(corrupt("role expiry exceeds maximum lease ttl"));
        }
    }
    Ok(Role {
        role,
        holder,
        lease_id,
        role_epoch,
        fence,
        topics,
        lease_ttl_ms,
        expires_at,
        handover,
        revoked,
        updated_at,
    })
}

fn parse_grant(value: &Value, store: &Store) -> RResult<Grant> {
    let map = as_object(value, "grant record")?;
    check_keys(map, &GRANT_KEYS, "grant record")?;
    let grant_id = field_string(field(map, "grant_id"), "invalid grant id")?;
    if !is_grant_id(&grant_id) {
        return Err(corrupt("invalid grant id"));
    }
    let from_realm = field_string(field(map, "from_realm"), "invalid grant from_realm")?;
    if from_realm != store.realm {
        return Err(corrupt("grant from_realm must match registry realm"));
    }
    let to_realm = field_string(field(map, "to_realm"), "invalid grant to_realm")?;
    if !is_realm(&to_realm) {
        return Err(corrupt("invalid grant to_realm"));
    }
    if to_realm == from_realm {
        return Err(corrupt("grant to_realm must differ from from_realm"));
    }
    let from_role = field_string(field(map, "from_role"), "invalid grant from_role")?;
    if !is_role_name(&from_role) {
        return Err(corrupt("invalid grant from_role"));
    }
    let to_role = field_string(field(map, "to_role"), "invalid grant to_role")?;
    if !is_role_name(&to_role) {
        return Err(corrupt("invalid grant to_role"));
    }
    let topics = parse_topics(field(map, "topics"), "grant topics")?;
    let valid_from = field_string(field(map, "valid_from"), "grant valid_from")?;
    let valid_from_ms = json::canonical_timestamp_ms(&valid_from)
        .ok_or_else(|| corrupt("grant valid_from must be a canonical UTC timestamp"))?;
    let valid_until = field_string(field(map, "valid_until"), "grant valid_until")?;
    let valid_until_ms = json::canonical_timestamp_ms(&valid_until)
        .ok_or_else(|| corrupt("grant valid_until must be a canonical UTC timestamp"))?;
    let validity = valid_until_ms - valid_from_ms;
    if validity <= 0 || validity > MAX_GRANT_VALIDITY_MS {
        return Err(corrupt("invalid grant validity window"));
    }
    let revoked = field_bool(field(map, "revoked"), "invalid grant revoked flag")?;
    let revoked_at = field_opt_string(field(map, "revoked_at"), "grant revoked_at")?;
    if revoked {
        let Some(text) = &revoked_at else {
            return Err(corrupt("grant revoked_at must be a canonical UTC timestamp"));
        };
        if json::canonical_timestamp_ms(text).is_none() {
            return Err(corrupt("grant revoked_at must be a canonical UTC timestamp"));
        }
    } else if revoked_at.is_some() {
        return Err(corrupt("grant revoked_at must be null when not revoked"));
    }
    let created_at = field_string(field(map, "created_at"), "grant created_at")?;
    if json::canonical_timestamp_ms(&created_at).is_none() {
        return Err(corrupt("grant created_at must be a canonical UTC timestamp"));
    }
    let updated_at = field_string(field(map, "updated_at"), "grant updated_at")?;
    if json::canonical_timestamp_ms(&updated_at).is_none() {
        return Err(corrupt("grant updated_at must be a canonical UTC timestamp"));
    }
    let Some(role) = store.roles.get(&from_role) else {
        return Err(corrupt("grant references an unknown local role"));
    };
    for topic in &topics {
        if !role.topics.contains(topic) {
            return Err(corrupt("grant widens the local role topic scope"));
        }
    }
    Ok(Grant {
        grant_id,
        from_realm,
        to_realm,
        from_role,
        to_role,
        topics,
        valid_from,
        valid_until,
        revoked,
        revoked_at,
        created_at,
        updated_at,
    })
}

fn parse_tombstone(key: &str, value: &Value) -> RResult<Tombstone> {
    let map = as_object(value, "tombstone")?;
    let kind = map.get("kind").and_then(Value::as_str);
    match kind {
        Some("lease") => {
            check_keys(map, &LEASE_TOMBSTONE_KEYS, "lease tombstone")?;
            let lease_id = field_string(field(map, "lease_id"), "invalid tombstone lease id")?;
            if !is_lease_id(&lease_id) {
                return Err(corrupt("invalid tombstone lease id"));
            }
            if key != lease_key(&lease_id) {
                return Err(corrupt("tombstone key does not match lease id"));
            }
            let role = field_string(field(map, "role"), "invalid tombstone role")?;
            if !is_role_name(&role) {
                return Err(corrupt("invalid tombstone role"));
            }
            let role_epoch = field_int(field(map, "role_epoch"), "tombstone role epoch")?;
            if role_epoch < 1 {
                return Err(corrupt("invalid tombstone role epoch"));
            }
            let reason = field_string(field(map, "reason"), "invalid tombstone reason")?;
            if !TOMBSTONE_REASONS.contains(&reason.as_str()) {
                return Err(corrupt("invalid tombstone reason"));
            }
            let at = field_string(field(map, "at"), "tombstone at")?;
            let at_ms = json::canonical_timestamp_ms(&at)
                .ok_or_else(|| corrupt("tombstone at must be a canonical UTC timestamp"))?;
            let retain_until = field_string(field(map, "retain_until"), "tombstone retain_until")?;
            let retain_ms = json::canonical_timestamp_ms(&retain_until).ok_or_else(|| {
                corrupt("tombstone retain_until must be a canonical UTC timestamp")
            })?;
            if retain_ms - at_ms < TOMBSTONE_MIN_RETENTION_MS {
                return Err(corrupt("tombstone retention is shorter than 180 days"));
            }
            Ok(Tombstone::Lease {
                lease_id,
                role,
                role_epoch,
                reason,
                at,
                retain_until,
            })
        }
        Some("grant") => {
            check_keys(map, &GRANT_TOMBSTONE_KEYS, "grant tombstone")?;
            let grant_id = field_string(field(map, "grant_id"), "invalid tombstone grant id")?;
            if !is_grant_id(&grant_id) {
                return Err(corrupt("invalid tombstone grant id"));
            }
            if key != grant_key(&grant_id) {
                return Err(corrupt("tombstone key does not match grant id"));
            }
            let reason = field_string(field(map, "reason"), "invalid tombstone reason")?;
            if !TOMBSTONE_REASONS.contains(&reason.as_str()) {
                return Err(corrupt("invalid tombstone reason"));
            }
            let at = field_string(field(map, "at"), "tombstone at")?;
            let at_ms = json::canonical_timestamp_ms(&at)
                .ok_or_else(|| corrupt("tombstone at must be a canonical UTC timestamp"))?;
            let retain_until = field_string(field(map, "retain_until"), "tombstone retain_until")?;
            let retain_ms = json::canonical_timestamp_ms(&retain_until).ok_or_else(|| {
                corrupt("tombstone retain_until must be a canonical UTC timestamp")
            })?;
            if retain_ms - at_ms < TOMBSTONE_MIN_RETENTION_MS {
                return Err(corrupt("tombstone retention is shorter than 180 days"));
            }
            Ok(Tombstone::Grant {
                grant_id,
                reason,
                at,
                retain_until,
            })
        }
        _ => Err(corrupt("invalid tombstone kind")),
    }
}

fn parse_audit(value: &Value, previous_seq: i64) -> RResult<AuditEntry> {
    let map = as_object(value, "audit entry")?;
    check_keys(map, &AUDIT_KEYS, "audit entry")?;
    let seq = field_int(field(map, "seq"), "audit seq")?;
    if seq < 1 || seq <= previous_seq {
        return Err(corrupt("audit seq must be strictly increasing"));
    }
    let at = field_string(field(map, "at"), "audit at")?;
    if json::canonical_timestamp_ms(&at).is_none() {
        return Err(corrupt("audit at must be a canonical UTC timestamp"));
    }
    let op = field_string(field(map, "op"), "invalid audit op")?;
    if !AUDIT_OPS.contains(&op.as_str()) {
        return Err(corrupt("invalid audit op"));
    }
    let registry_epoch = field_int(field(map, "registry_epoch"), "audit registry epoch")?;
    if registry_epoch < 0 || (op != "init" && registry_epoch < 1) {
        return Err(corrupt("invalid audit registry epoch"));
    }
    let role = field_opt_string(field(map, "role"), "invalid audit role")?;
    let lease_id = field_opt_string(field(map, "lease_id"), "invalid audit lease id")?;
    let grant_id = field_opt_string(field(map, "grant_id"), "invalid audit grant id")?;
    if let Some(text) = &role {
        if !is_role_name(text) {
            return Err(corrupt("invalid audit role"));
        }
    }
    if let Some(text) = &lease_id {
        if !is_lease_id(text) {
            return Err(corrupt("invalid audit lease id"));
        }
    }
    if let Some(text) = &grant_id {
        if !is_grant_id(text) {
            return Err(corrupt("invalid audit grant id"));
        }
    }
    let role_epoch = match field(map, "role_epoch") {
        Value::Null => None,
        value => {
            let number = field_int(value, "audit role epoch")?;
            if number < 1 {
                return Err(corrupt("invalid audit role epoch"));
            }
            Some(number)
        }
    };
    Ok(AuditEntry {
        seq,
        at,
        op,
        registry_epoch,
        role,
        lease_id,
        grant_id,
        role_epoch,
    })
}

fn parse_store(value: &Value) -> RResult<Store> {
    let map = as_object(value, "registry store")?;
    check_keys(
        map,
        &[
            "registry",
            "realm",
            "registry_epoch",
            "updated_at",
            "roles",
            "grants",
            "tombstones",
            "audit",
        ],
        "registry store",
    )?;
    let registry = field_string(field(map, "registry"), "unsupported registry format")?;
    if registry != REGISTRY_FORMAT {
        return Err(corrupt("unsupported registry format"));
    }
    let realm = field_string(field(map, "realm"), "invalid registry realm")?;
    if !is_realm(&realm) {
        return Err(corrupt("invalid registry realm"));
    }
    let registry_epoch = field_int(field(map, "registry_epoch"), "registry epoch")?;
    if registry_epoch < 0 {
        return Err(corrupt("invalid registry epoch"));
    }
    let updated_at = field_string(field(map, "updated_at"), "registry updated_at")?;
    if json::canonical_timestamp_ms(&updated_at).is_none() {
        return Err(corrupt("registry updated_at must be a canonical UTC timestamp"));
    }
    let role_values = field(map, "roles")
        .as_object()
        .ok_or_else(|| corrupt("registry roles must be an object"))?;
    let grant_values = field(map, "grants")
        .as_object()
        .ok_or_else(|| corrupt("registry grants must be an object"))?;
    let tombstone_values = field(map, "tombstones")
        .as_object()
        .ok_or_else(|| corrupt("registry tombstones must be an object"))?;
    let audit_values = field(map, "audit")
        .as_array()
        .ok_or_else(|| corrupt("invalid registry audit"))?;
    if audit_values.len() > MAX_AUDIT {
        return Err(corrupt("invalid registry audit"));
    }

    let mut store = Store {
        registry,
        realm,
        registry_epoch,
        updated_at,
        roles: BTreeMap::new(),
        grants: BTreeMap::new(),
        tombstones: BTreeMap::new(),
        audit: Vec::new(),
    };
    for (name, role_value) in role_values {
        if !is_role_name(name) {
            return Err(corrupt("invalid role map key"));
        }
        let role = parse_role(role_value)?;
        if role.role != *name {
            return Err(corrupt("role map key does not match record"));
        }
        store.roles.insert(name.clone(), role);
    }
    for (id, grant_value) in grant_values {
        let grant = parse_grant(grant_value, &store)?;
        if grant.grant_id != *id {
            return Err(corrupt("grant map key does not match record"));
        }
        store.grants.insert(id.clone(), grant);
    }
    for (key, tombstone_value) in tombstone_values {
        let tombstone = parse_tombstone(key, tombstone_value)?;
        store.tombstones.insert(key.clone(), tombstone);
    }
    let mut previous_seq = 0;
    for entry in audit_values {
        let parsed = parse_audit(entry, previous_seq)?;
        previous_seq = parsed.seq;
        store.audit.push(parsed);
    }

    if store.registry_epoch > 0 && store.audit.is_empty() {
        return Err(corrupt("registry epoch advanced without audit entries"));
    }
    if store.registry_epoch == 0
        && (!store.roles.is_empty() || !store.grants.is_empty() || !store.tombstones.is_empty())
    {
        return Err(corrupt("registry state exists at epoch 0"));
    }
    if store.registry_epoch > 0
        && store
            .audit
            .last()
            .map(|entry| entry.registry_epoch)
            .unwrap_or(0)
            != store.registry_epoch
    {
        return Err(corrupt("audit registry epoch does not match the store"));
    }
    for tombstone in store.tombstones.values() {
        match tombstone {
            Tombstone::Lease {
                role, role_epoch, ..
            } => {
                let Some(record) = store.roles.get(role) else {
                    return Err(corrupt("lease tombstone references an unknown role"));
                };
                if *role_epoch >= record.role_epoch {
                    return Err(corrupt("lease tombstone epoch is not behind the role epoch"));
                }
            }
            Tombstone::Grant { grant_id, .. } => {
                let Some(grant) = store.grants.get(grant_id) else {
                    return Err(corrupt("grant tombstone references a non-revoked grant"));
                };
                if !grant.revoked {
                    return Err(corrupt("grant tombstone references a non-revoked grant"));
                }
            }
        }
    }
    let last_audit_epoch = store
        .audit
        .last()
        .map(|entry| entry.registry_epoch)
        .unwrap_or(0);
    if last_audit_epoch > store.registry_epoch {
        return Err(corrupt("audit registry epoch is ahead of store"));
    }
    Ok(store)
}

// ---------------------------------------------------------------------------
// Serialization (byte-compatible with the Node/Go snapshot)
// ---------------------------------------------------------------------------

fn role_to_j(role: &Role) -> J {
    J::obj(vec![
        ("role", J::str(role.role.clone())),
        ("holder", J::opt_str(&role.holder)),
        ("lease_id", J::opt_str(&role.lease_id)),
        ("role_epoch", J::int(role.role_epoch)),
        ("fence", J::int(role.fence)),
        ("topics", J::Arr(role.topics.iter().cloned().map(J::Str).collect())),
        ("lease_ttl_ms", J::int(role.lease_ttl_ms)),
        ("expires_at", J::opt_str(&role.expires_at)),
        ("handover", J::str(role.handover.clone())),
        ("revoked", J::bool(role.revoked)),
        ("updated_at", J::str(role.updated_at.clone())),
    ])
}

pub fn grant_to_j(grant: &Grant) -> J {
    J::obj(vec![
        ("grant_id", J::str(grant.grant_id.clone())),
        ("from_realm", J::str(grant.from_realm.clone())),
        ("to_realm", J::str(grant.to_realm.clone())),
        ("from_role", J::str(grant.from_role.clone())),
        ("to_role", J::str(grant.to_role.clone())),
        ("topics", J::Arr(grant.topics.iter().cloned().map(J::Str).collect())),
        ("valid_from", J::str(grant.valid_from.clone())),
        ("valid_until", J::str(grant.valid_until.clone())),
        ("revoked", J::bool(grant.revoked)),
        ("revoked_at", J::opt_str(&grant.revoked_at)),
        ("created_at", J::str(grant.created_at.clone())),
        ("updated_at", J::str(grant.updated_at.clone())),
    ])
}

pub fn tombstone_to_j(tombstone: &Tombstone) -> J {
    match tombstone {
        Tombstone::Lease {
            lease_id,
            role,
            role_epoch,
            reason,
            at,
            retain_until,
        } => J::obj(vec![
            ("kind", J::str("lease")),
            ("lease_id", J::str(lease_id.clone())),
            ("role", J::str(role.clone())),
            ("role_epoch", J::int(*role_epoch)),
            ("reason", J::str(reason.clone())),
            ("at", J::str(at.clone())),
            ("retain_until", J::str(retain_until.clone())),
        ]),
        Tombstone::Grant {
            grant_id,
            reason,
            at,
            retain_until,
        } => J::obj(vec![
            ("kind", J::str("grant")),
            ("grant_id", J::str(grant_id.clone())),
            ("reason", J::str(reason.clone())),
            ("at", J::str(at.clone())),
            ("retain_until", J::str(retain_until.clone())),
        ]),
    }
}

pub fn audit_to_j(entry: &AuditEntry) -> J {
    J::obj(vec![
        ("seq", J::int(entry.seq)),
        ("at", J::str(entry.at.clone())),
        ("op", J::str(entry.op.clone())),
        ("registry_epoch", J::int(entry.registry_epoch)),
        ("role", J::opt_str(&entry.role)),
        ("lease_id", J::opt_str(&entry.lease_id)),
        ("grant_id", J::opt_str(&entry.grant_id)),
        ("role_epoch", J::opt_int(entry.role_epoch)),
    ])
}

pub fn serialize_store(store: &Store) -> String {
    let roles = J::Obj(
        store
            .roles
            .iter()
            .map(|(key, role)| (key.clone(), role_to_j(role)))
            .collect(),
    );
    let grants = J::Obj(
        store
            .grants
            .iter()
            .map(|(key, grant)| (key.clone(), grant_to_j(grant)))
            .collect(),
    );
    let tombstones = J::Obj(
        store
            .tombstones
            .iter()
            .map(|(key, tombstone)| (key.clone(), tombstone_to_j(tombstone)))
            .collect(),
    );
    let audit = J::Arr(store.audit.iter().map(audit_to_j).collect());
    let root = J::obj(vec![
        ("registry", J::str(store.registry.clone())),
        ("realm", J::str(store.realm.clone())),
        ("registry_epoch", J::int(store.registry_epoch)),
        ("updated_at", J::str(store.updated_at.clone())),
        ("roles", roles),
        ("grants", grants),
        ("tombstones", tombstones),
        ("audit", audit),
    ]);
    format!("{}\n", root.pretty())
}

pub fn validate_store(store: &Store) -> RResult<()> {
    let text = serialize_store(store);
    let value: Value = serde_json::from_str(&text)
        .map_err(|err| RegistryError::new("E_INTERNAL", format!("cannot validate store: {err}")))?;
    parse_store(&value).map(|_| ())
}

// ---------------------------------------------------------------------------
// Load/save
// ---------------------------------------------------------------------------

pub fn registry_path(state_dir: &str) -> RResult<PathBuf> {
    if state_dir.is_empty() {
        return Err(fail(
            "E_PROTO",
            "state directory is required",
            "missing_state_dir",
        ));
    }
    Ok(Path::new(state_dir).join(REGISTRY_FILE))
}

pub fn registry_exists(state_dir: &str) -> bool {
    registry_path(state_dir)
        .map(|path| path.exists())
        .unwrap_or(false)
}

pub fn load_registry(state_dir: &str) -> RResult<Store> {
    let file = registry_path(state_dir)?;
    let raw = match fs::read(&file) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(RegistryError::new("E_UNAVAILABLE", "registry is not initialized")
                .with_reason("registry_not_initialized")
                .retryable())
        }
        Err(_) => {
            return Err(
                RegistryError::new("E_UNAVAILABLE", "registry store cannot be read")
                    .with_reason("registry_unreadable")
                    .retryable(),
            )
        }
    };
    let value = match decode_strict_object(&raw) {
        Ok(map) => Value::Object(map),
        Err(err) => return Err(corrupt(err.message)),
    };
    parse_store(&value)
}

pub fn save_registry(state_dir: &str, store: &Store) -> RResult<()> {
    validate_store(store)?;
    let dir = Path::new(state_dir);
    if let Err(_) = fs::create_dir_all(dir) {
        return Err(write_failed());
    }
    set_dir_mode(dir);
    let file = registry_path(state_dir)?;
    let mut suffix = [0u8; 6];
    if getrandom::getrandom(&mut suffix).is_err() {
        return Err(write_failed());
    }
    let tmp = PathBuf::from(format!(
        "{}.{}.{}.tmp",
        file.display(),
        process::id(),
        hex(&suffix)
    ));
    let result = write_atomic(&tmp, &file, &serialize_store(store));
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(write_failed());
    }
    Ok(())
}

fn write_atomic(tmp: &Path, file: &Path, text: &str) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle: File = options.open(tmp)?;
    handle.write_all(text.as_bytes())?;
    handle.sync_all()?;
    drop(handle);
    fs::rename(tmp, file)?;
    fsync_directory(file.parent());
    Ok(())
}

fn fsync_directory(dir: Option<&Path>) {
    let Some(dir) = dir else {
        return;
    };
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(unix)]
fn set_dir_mode(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_dir_mode(_dir: &Path) {}

fn write_failed() -> RegistryError {
    RegistryError::new("E_UNAVAILABLE", "registry store cannot be written")
        .with_reason("registry_write_failed")
        .retryable()
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------
// Init
// ---------------------------------------------------------------------------

pub fn init_registry(state_dir: &str, realm: &str, now: &str) -> RResult<J> {
    let at = normalize_timestamp(now, "now")?;
    if !is_realm(realm) {
        return Err(fail("E_PROTO", "realm is invalid", "invalid_realm"));
    }
    if registry_exists(state_dir) {
        return Err(fail(
            "E_POLICY",
            "registry is already initialized",
            "registry_exists",
        ));
    }
    let mut store = Store {
        registry: REGISTRY_FORMAT.to_string(),
        realm: realm.to_string(),
        registry_epoch: 0,
        updated_at: at.clone(),
        roles: BTreeMap::new(),
        grants: BTreeMap::new(),
        tombstones: BTreeMap::new(),
        audit: vec![AuditEntry {
            seq: 1,
            at,
            op: "init".to_string(),
            registry_epoch: 0,
            role: None,
            lease_id: None,
            grant_id: None,
            role_epoch: None,
        }],
    };
    store.registry_epoch = 0;
    save_registry(state_dir, &store)?;
    Ok(J::obj(vec![
        ("ok", J::bool(true)),
        ("op", J::str("registry.init")),
        ("realm", J::str(realm.to_string())),
        ("registry_epoch", J::int(0)),
    ]))
}

// ---------------------------------------------------------------------------
// Read views
// ---------------------------------------------------------------------------

pub fn is_active(role: &Role, now_ms: i64) -> bool {
    match (&role.holder, &role.lease_id, &role.expires_at) {
        (Some(_), Some(_), Some(expires)) => {
            json::canonical_timestamp_ms(expires).map(|ms| now_ms < ms).unwrap_or(false)
        }
        _ => false,
    }
}

pub fn role_state_to_j(role: &Role, now_ms: i64) -> J {
    let active = is_active(role, now_ms);
    let state = if role.holder.is_none() {
        "unowned"
    } else if active {
        "active"
    } else {
        "expired"
    };
    J::obj(vec![
        ("role", J::str(role.role.clone())),
        ("holder", J::opt_str(&role.holder)),
        ("lease_id", J::opt_str(&role.lease_id)),
        ("role_epoch", J::int(role.role_epoch)),
        ("fence", J::int(role.fence)),
        ("topics", J::Arr(role.topics.iter().cloned().map(J::Str).collect())),
        ("lease_ttl_ms", J::int(role.lease_ttl_ms)),
        ("expires_at", J::opt_str(&role.expires_at)),
        ("handover", J::str(role.handover.clone())),
        ("revoked", J::bool(role.revoked)),
        ("state", J::str(state)),
        ("updated_at", J::str(role.updated_at.clone())),
    ])
}

pub fn tombstone_live(tombstone: &Tombstone, now_ms: i64) -> bool {
    json::canonical_timestamp_ms(tombstone.retain_until())
        .map(|retain| now_ms < retain)
        .unwrap_or(false)
}

pub fn grant_tombstone_live(store: &Store, grant_id: &str, now_ms: i64) -> bool {
    store
        .tombstones
        .get(&grant_key(grant_id))
        .map(|tombstone| tombstone_live(tombstone, now_ms))
        .unwrap_or(false)
}

/// Registry view consumed by the policy evaluator (`context.registry`).
///
/// Mirrors Node/Go `policyView`: the bound lease/expiry is exposed even when it
/// has already elapsed; the evaluator (not the view) turns that into
/// `E_LEASE_EXPIRED` so observe mode can still record the would-deny.
pub fn policy_view(store: &Store) -> Value {
    let mut roles = Map::new();
    for role in store.roles.values() {
        roles.insert(
            role.role.clone(),
            json!({
                "holder": role.holder,
                "role_epoch": role.role_epoch,
                "lease_id": role.lease_id,
                "lease_expires_at": role.expires_at,
                "topics": role.topics,
                "revoked": role.revoked,
            }),
        );
    }
    json!({
        "available": true,
        "registry_epoch": store.registry_epoch,
        "roles": roles,
    })
}

#[derive(Clone, Debug)]
pub struct GrantDecision {
    pub allowed: bool,
    pub code: Option<String>,
    pub reason: Option<String>,
    pub message: String,
}

impl GrantDecision {
    fn denied(code: &'static str, reason: &'static str) -> Self {
        Self {
            allowed: false,
            code: Some(code.to_string()),
            reason: Some(reason.to_string()),
            message: "no usable cross-realm grant".to_string(),
        }
    }
}

/// Pure cross-realm grant decision over the local store. Unknown grant and
/// wrong target share one code/reason shape; a topic denial never echoes the
/// topic. Mirrors Node `checkGrant` / Go `CheckGrant`.
pub fn check_grant(
    store: &Store,
    grant_id: &str,
    to_realm: &str,
    to_role: &str,
    topic: &str,
    at: &str,
) -> RResult<GrantDecision> {
    if !is_grant_id(grant_id) {
        return Err(fail("E_PROTO", "grant id is invalid", "invalid_grant_id"));
    }
    if !is_realm(to_realm) {
        return Err(fail("E_PROTO", "target realm is invalid", "invalid_realm"));
    }
    if !is_role_name(to_role) {
        return Err(fail("E_PROTO", "target role is invalid", "invalid_role"));
    }
    if !is_valid_topic(topic) {
        return Err(fail("E_PROTO", "topic is invalid", "invalid_topic"));
    }
    let Some(at_ms) = json::canonical_timestamp_ms(at) else {
        return Err(fail("E_PROTO", "now is invalid", "invalid_timestamp"));
    };
    let Some(grant) = store.grants.get(grant_id) else {
        return Ok(GrantDecision::denied("E_REALM_DENIED", "grant_unknown"));
    };
    if grant.revoked || grant_tombstone_live(store, grant_id, at_ms) {
        return Ok(GrantDecision::denied("E_REALM_DENIED", "grant_revoked"));
    }
    if grant.to_realm != to_realm || grant.to_role != to_role {
        return Ok(GrantDecision::denied(
            "E_REALM_DENIED",
            "grant_target_mismatch",
        ));
    }
    let from_ms = json::canonical_timestamp_ms(&grant.valid_from).unwrap_or(0);
    let until_ms = json::canonical_timestamp_ms(&grant.valid_until).unwrap_or(0);
    if at_ms < from_ms {
        return Ok(GrantDecision::denied(
            "E_REALM_DENIED",
            "grant_not_yet_valid",
        ));
    }
    if at_ms >= until_ms {
        return Ok(GrantDecision::denied("E_REALM_DENIED", "grant_expired"));
    }
    if !grant.topics.iter().any(|item| item == topic) {
        return Ok(GrantDecision::denied(
            "E_ROLE_FORBIDDEN",
            "topic_scope_denied",
        ));
    }
    Ok(GrantDecision {
        allowed: true,
        code: None,
        reason: None,
        message: "grant authorizes the delivery".to_string(),
    })
}

pub fn now_timestamp() -> String {
    format_timestamp(now_ms())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_topics_match_the_documented_ranges() {
        assert!(is_role_name("main"));
        assert!(is_role_name("a-b"));
        assert!(!is_role_name("A"));
        assert!(!is_role_name("a"));
        assert!(is_realm("win-a"));
        assert!(is_realm("a-b"));
        assert!(!is_realm("a"));
        assert!(is_principal("session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"));
        assert!(is_valid_topic("task"));
        assert!(is_valid_topic("x-vendor-name"));
        assert!(is_valid_topic("x-v-name-with-dashes"));
        assert!(!is_valid_topic("Task"));
        assert!(!is_valid_topic("x--name"));
        assert!(!is_valid_topic("x-vendor-"));
        assert!(!is_valid_topic("*"));
        assert!(is_lease_id("lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"));
        assert!(!is_lease_id("lease-0193F1A2-7c4d-7e8f-9a01-2b3c4d5e6f70"));
        assert!(is_grant_id("grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"));
    }

    #[test]
    fn snapshot_serialization_is_stable() {
        let store = Store {
            registry: REGISTRY_FORMAT.to_string(),
            realm: "win-a".to_string(),
            registry_epoch: 0,
            updated_at: "2026-12-13T04:00:00.000Z".to_string(),
            roles: BTreeMap::new(),
            grants: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            audit: vec![AuditEntry {
                seq: 1,
                at: "2026-12-13T04:00:00.000Z".to_string(),
                op: "init".to_string(),
                registry_epoch: 0,
                role: None,
                lease_id: None,
                grant_id: None,
                role_epoch: None,
            }],
        };
        let text = serialize_store(&store);
        assert!(text.ends_with("}\n"));
        let parsed: Value = serde_json::from_str(&text).expect("snapshot parses");
        assert_eq!(parsed["registry"], REGISTRY_FORMAT);
        validate_store(&store).expect("snapshot validates");
    }
}
