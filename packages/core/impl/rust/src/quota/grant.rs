// Local per-grant fixed-window quota (Shape A) for the Rust implementation.
//
// Mirrors the merged Node/Go grant quota engine
// (`packages/core/impl/node/src/grant-quota.mjs`,
// `packages/core/impl/go/internal/grantquota`), including the same strict
// config/state shapes, role-lease fence binding, fixed 60 s window, bounded
// audit and `mf-quota grant-*` CLI operations.
//
// Scope: local store only. Shape B shared shards are implemented in Node/Go in
// this slice and are explicitly rejected here with
// `E_POLICY/grant_quota_shared_not_implemented`; there is no silent local
// fallback. No wire, transport, DSH, mailbox or registry mutation is performed.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::quota::store::{acquire_lock_at, atomic_write_json};
use crate::quota::{
    protocol, unavailable, QuotaError, DEFAULT_LOCK_STALE_MS, DEFAULT_LOCK_TIMEOUT_MS,
};
use crate::registry::json::{as_safe_int, canonical_timestamp_ms, J};

pub const GRANT_FORMAT: &str = "mf-grant-quota/1";
pub const GRANT_CONFIG_FORMAT: &str = "mf-grant-quota-config/1";
pub const GRANT_STATE_FILE: &str = "grant-quota.json";
pub const GRANT_CONFIG_FILE: &str = "grant-quota-config.json";
pub const GRANT_LOCK_FILE: &str = "grant-quota.lock";

pub const GRANT_WINDOW_MS: i64 = 60_000;
pub const GRANT_MIN_LIMIT: i64 = 1;
pub const GRANT_MAX_LIMIT: i64 = 60_000;
pub const GRANT_MAX_AUDIT: usize = 1_000;
pub const GRANT_ROLE_LEASE_RETRY_MS: i64 = 1_000;
pub const GRANT_MIN_RETRY_AFTER_MS: i64 = 100;

const MODES: [&str; 3] = ["off", "observe", "enforce"];
const ABSENT_POLICIES: [&str; 2] = ["unlimited", "default"];
const CONFIG_KEYS: [&str; 7] = [
    "format",
    "mode",
    "window_ms",
    "absent",
    "default_limit",
    "store",
    "metrics",
];
const STORE_KEYS: [&str; 1] = ["kind"];
const METRICS_KEYS: [&str; 1] = ["enabled"];

fn invalid_config(message: impl Into<String>) -> QuotaError {
    QuotaError::new(
        "E_POLICY",
        "grant_quota_config_invalid",
        format!("grant quota config is invalid: {}", message.into()),
    )
}

fn invalid_grant(message: impl Into<String>) -> QuotaError {
    QuotaError::new(
        "E_POLICY",
        "grant_quota_invalid",
        format!("grant quota request is invalid: {}", message.into()),
    )
}

fn corrupt_state(message: impl Into<String>) -> QuotaError {
    unavailable(
        "grant_quota_state_corrupt",
        format!("grant quota state is corrupt: {}", message.into()),
        None,
    )
}

fn path_detail(path: &Path) -> J {
    J::obj(vec![("path", J::str(path.to_string_lossy().into_owned()))])
}

fn grant_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(GRANT_STATE_FILE)
}

fn grant_config_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(GRANT_CONFIG_FILE)
}

fn grant_lock_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(GRANT_LOCK_FILE)
}

fn is_canonical(text: &str) -> bool {
    canonical_timestamp_ms(text).is_some()
}

fn clamp_retry_after(value: i64) -> i64 {
    value.clamp(GRANT_MIN_RETRY_AFTER_MS, GRANT_WINDOW_MS)
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct GrantConfig {
    pub mode: String,
    pub absent: String,
    pub default_limit: Option<i64>,
    pub metrics_enabled: bool,
}

fn require_object<'a>(value: &'a Value, label: &str) -> Result<&'a serde_json::Map<String, Value>, QuotaError> {
    value
        .as_object()
        .ok_or_else(|| invalid_config(format!("{label} must be an object")))
}

fn assert_config_keys(
    map: &serde_json::Map<String, Value>,
    required: &[&str],
    optional: &[&str],
    label: &str,
) -> Result<(), QuotaError> {
    for key in map.keys() {
        if !required.contains(&key.as_str()) && !optional.contains(&key.as_str()) {
            return Err(invalid_config(format!(
                "{label} has unknown field {}",
                serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
    }
    for key in required {
        if !map.contains_key(*key) {
            return Err(invalid_config(format!(
                "{label} is missing field {}",
                serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
    }
    Ok(())
}

fn config_int(value: &Value, label: &str, min: i64, max: i64) -> Result<i64, QuotaError> {
    let Some(number) = as_safe_int(value) else {
        return Err(invalid_config(format!(
            "{label} must be an integer in [{min}, {max}]"
        )));
    };
    if number < min || number > max {
        return Err(invalid_config(format!(
            "{label} must be an integer in [{min}, {max}]"
        )));
    }
    Ok(number)
}

pub fn normalize_config(raw: &Value) -> Result<GrantConfig, QuotaError> {
    let map = require_object(raw, "config")?;
    assert_config_keys(map, &CONFIG_KEYS, &["shared", "partition"], "config")?;
    let format = map["format"]
        .as_str()
        .ok_or_else(|| invalid_config("config.format must be a string"))?;
    if format != GRANT_CONFIG_FORMAT {
        return Err(invalid_config(format!(
            "config.format must be {GRANT_CONFIG_FORMAT}"
        )));
    }
    let mode = map["mode"]
        .as_str()
        .ok_or_else(|| invalid_config("config.mode must be a string"))?;
    if !MODES.contains(&mode) {
        return Err(invalid_config("config.mode must be off, observe or enforce"));
    }
    let window_ms = config_int(&map["window_ms"], "config.window_ms", GRANT_WINDOW_MS, GRANT_WINDOW_MS)?;
    if window_ms != GRANT_WINDOW_MS {
        return Err(invalid_config(format!(
            "config.window_ms must be {GRANT_WINDOW_MS} (fixed window)"
        )));
    }
    let absent = map["absent"]
        .as_str()
        .ok_or_else(|| invalid_config("config.absent must be a string"))?;
    if !ABSENT_POLICIES.contains(&absent) {
        return Err(invalid_config(
            "config.absent must be unlimited or default",
        ));
    }
    let default_limit = match &map["default_limit"] {
        Value::Null => None,
        value => Some(config_int(value, "config.default_limit", GRANT_MIN_LIMIT, GRANT_MAX_LIMIT)?),
    };
    if absent == "default" {
        if default_limit.is_none() {
            return Err(invalid_config(
                "config.default_limit is required when absent=default",
            ));
        }
    } else if default_limit.is_some() {
        return Err(invalid_config(
            "config.default_limit must be null when absent=unlimited",
        ));
    }
    let store = require_object(&map["store"], "config.store")?;
    assert_config_keys(store, &STORE_KEYS, &[], "config.store")?;
    let store_kind = store["kind"]
        .as_str()
        .ok_or_else(|| invalid_config("config.store.kind must be a string"))?;
    if store_kind == "shared" {
        return Err(QuotaError::new(
            "E_POLICY",
            "grant_quota_shared_not_implemented",
            "Rust grant quota implements the local (Shape A) store only; shared shards are Node/Go Shape B",
        ));
    }
    if store_kind == "partitioned" {
        return Err(QuotaError::new(
            "E_POLICY",
            "grant_quota_partitioned_not_implemented",
            "Rust grant quota implements the local (Shape A) store only; static partitions are Node/Go Shape D",
        ));
    }
    if store_kind != "local" {
        return Err(invalid_config("config.store.kind must be local"));
    }
    if map.contains_key("shared") {
        return Err(invalid_config(
            "config.shared must be absent for the local store",
        ));
    }
    if map.contains_key("partition") {
        return Err(invalid_config(
            "config.partition must be absent for the local store",
        ));
    }
    let metrics = require_object(&map["metrics"], "config.metrics")?;
    assert_config_keys(metrics, &METRICS_KEYS, &[], "config.metrics")?;
    let enabled = metrics["enabled"]
        .as_bool()
        .ok_or_else(|| invalid_config("config.metrics.enabled must be a boolean"))?;
    Ok(GrantConfig {
        mode: mode.to_string(),
        absent: absent.to_string(),
        default_limit,
        metrics_enabled: enabled,
    })
}

pub fn serialize_config(config: &GrantConfig) -> J {
    J::obj(vec![
        ("format", J::str(GRANT_CONFIG_FORMAT)),
        ("mode", J::str(config.mode.clone())),
        ("window_ms", J::int(GRANT_WINDOW_MS)),
        ("absent", J::str(config.absent.clone())),
        ("default_limit", J::opt_int(config.default_limit)),
        (
            "store",
            J::obj(vec![("kind", J::str("local"))]),
        ),
        (
            "metrics",
            J::obj(vec![("enabled", J::bool(config.metrics_enabled))]),
        ),
    ])
}

pub fn default_config(mode: &str) -> GrantConfig {
    GrantConfig {
        mode: mode.to_string(),
        absent: "unlimited".to_string(),
        default_limit: None,
        metrics_enabled: true,
    }
}

fn parse_config_payload(raw: &[u8]) -> Result<GrantConfig, QuotaError> {
    let value: Value = serde_json::from_slice(raw).map_err(|error| {
        invalid_config(format!("cannot parse {GRANT_CONFIG_FILE}: {error}"))
    })?;
    normalize_config(&value)
}

pub fn load_config(state_dir: &str) -> Result<GrantConfig, QuotaError> {
    if state_dir.is_empty() {
        return Err(protocol(
            "invalid_state_dir",
            "grant quota state directory is required",
        ));
    }
    let file = grant_config_path(state_dir);
    let raw = match fs::read(&file) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(unavailable(
                "grant_quota_config_not_found",
                "grant quota config is not initialized",
                Some(path_detail(&file)),
            ))
        }
        Err(_) => {
            return Err(unavailable(
                "grant_quota_store_unavailable",
                "grant quota config cannot be read",
                None,
            ))
        }
    };
    parse_config_payload(&raw)
}

pub fn save_config(state_dir: &str, config: &GrantConfig) -> Result<(), QuotaError> {
    atomic_write_json(&grant_config_path(state_dir), &serialize_config(config))
}

fn with_mode(config: &GrantConfig, mode: &str) -> Result<GrantConfig, QuotaError> {
    if !MODES.contains(&mode) {
        return Err(invalid_config("config.mode must be off, observe or enforce"));
    }
    Ok(GrantConfig {
        mode: mode.to_string(),
        absent: config.absent.clone(),
        default_limit: config.default_limit,
        metrics_enabled: config.metrics_enabled,
    })
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantBucket {
    pub grant_id: String,
    pub role: String,
    pub role_epoch: i64,
    pub lease_id: String,
    pub window_ms: i64,
    pub window_start_ms: i64,
    pub limit: i64,
    pub used: i64,
    pub remaining: i64,
    pub shadow_used: i64,
    pub updated_at: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantCounters {
    pub accepted: i64,
    pub rejected: i64,
    pub would_deny: i64,
    pub unavailable: i64,
    pub clock_rollback: i64,
    pub by_code: BTreeMap<String, i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantAudit {
    pub seq: i64,
    pub at: String,
    pub op: String,
    pub decision: Option<String>,
    pub code: Option<String>,
    pub reason: Option<String>,
    pub grant_id: Option<String>,
    pub role: Option<String>,
    pub role_epoch: Option<i64>,
    pub lease_id: Option<String>,
    pub retry_after_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantState {
    pub format: String,
    pub realm: Option<String>,
    pub updated_at: String,
    pub buckets: BTreeMap<String, GrantBucket>,
    pub counters: GrantCounters,
    pub audit: Vec<GrantAudit>,
}

fn new_state(realm: Option<String>, at: &str) -> GrantState {
    GrantState {
        format: GRANT_FORMAT.to_string(),
        realm,
        updated_at: at.to_string(),
        buckets: BTreeMap::new(),
        counters: GrantCounters {
            accepted: 0,
            rejected: 0,
            would_deny: 0,
            unavailable: 0,
            clock_rollback: 0,
            by_code: BTreeMap::new(),
        },
        audit: vec![GrantAudit {
            seq: 1,
            at: at.to_string(),
            op: "init".to_string(),
            decision: None,
            code: None,
            reason: None,
            grant_id: None,
            role: None,
            role_epoch: None,
            lease_id: None,
            retry_after_ms: None,
        }],
    }
}

fn validate_state(state: &GrantState) -> Result<(), QuotaError> {
    if state.format != GRANT_FORMAT {
        return Err(corrupt_state("unsupported format"));
    }
    if let Some(realm) = &state.realm {
        if realm.is_empty() || realm.len() > 64 {
            return Err(corrupt_state("realm is invalid"));
        }
    }
    if !is_canonical(&state.updated_at) {
        return Err(corrupt_state("updated_at is not canonical"));
    }
    for (key, bucket) in &state.buckets {
        if !key.starts_with("grant:") || !crate::registry::is_grant_id(key.trim_start_matches("grant:")) {
            return Err(corrupt_state(format!("bucket key {key:?} is invalid")));
        }
        if bucket.grant_id != key.trim_start_matches("grant:") {
            return Err(corrupt_state("bucket key does not match grant_id"));
        }
        if !crate::registry::is_role_name(&bucket.role) {
            return Err(corrupt_state("bucket role is invalid"));
        }
        if bucket.role_epoch < 1 {
            return Err(corrupt_state("bucket role_epoch is invalid"));
        }
        if !crate::registry::is_lease_id(&bucket.lease_id) {
            return Err(corrupt_state("bucket lease_id is invalid"));
        }
        if bucket.window_ms != GRANT_WINDOW_MS {
            return Err(corrupt_state("bucket window_ms is invalid"));
        }
        if bucket.window_start_ms < 0 || bucket.window_start_ms % GRANT_WINDOW_MS != 0 {
            return Err(corrupt_state("bucket window_start_ms is not aligned"));
        }
        if bucket.limit < GRANT_MIN_LIMIT || bucket.limit > GRANT_MAX_LIMIT {
            return Err(corrupt_state("bucket limit is invalid"));
        }
        if bucket.used < 0 || bucket.used > bucket.limit {
            return Err(corrupt_state("bucket used is invalid"));
        }
        if bucket.remaining < 0 || bucket.remaining > bucket.limit {
            return Err(corrupt_state("bucket remaining is invalid"));
        }
        if bucket.used + bucket.remaining != bucket.limit {
            return Err(corrupt_state("bucket used + remaining must equal limit"));
        }
        if bucket.shadow_used < 0 || bucket.shadow_used > bucket.limit {
            return Err(corrupt_state("bucket shadow_used is invalid"));
        }
        if !is_canonical(&bucket.updated_at) {
            return Err(corrupt_state("bucket updated_at is not canonical"));
        }
    }
    let counters = &state.counters;
    for value in [
        counters.accepted,
        counters.rejected,
        counters.would_deny,
        counters.unavailable,
        counters.clock_rollback,
    ] {
        if value < 0 {
            return Err(corrupt_state("counters must not be negative"));
        }
    }
    for (code, count) in &counters.by_code {
        if code != "E_RATE_LIMIT" && code != "E_UNAVAILABLE" {
            return Err(corrupt_state("counters.by_code has an unknown code"));
        }
        if *count < 0 {
            return Err(corrupt_state("counters.by_code must not be negative"));
        }
    }
    if state.audit.len() > GRANT_MAX_AUDIT {
        return Err(corrupt_state("audit is too large"));
    }
    let mut previous = 0;
    for entry in &state.audit {
        if entry.seq < 1 || entry.seq <= previous {
            return Err(corrupt_state("audit seq must be strictly increasing"));
        }
        previous = entry.seq;
        if !is_canonical(&entry.at) {
            return Err(corrupt_state("audit at is not canonical"));
        }
        if entry.op != "init" && entry.op != "check" {
            return Err(corrupt_state("audit op is invalid"));
        }
        if let Some(decision) = &entry.decision {
            if decision != "reject" && decision != "would_reject" {
                return Err(corrupt_state("audit decision is invalid"));
            }
        }
        if let Some(code) = &entry.code {
            if code != "E_RATE_LIMIT" && code != "E_UNAVAILABLE" {
                return Err(corrupt_state("audit code is invalid"));
            }
        }
        if let Some(grant_id) = &entry.grant_id {
            if !crate::registry::is_grant_id(grant_id) {
                return Err(corrupt_state("audit grant_id is invalid"));
            }
        }
        if let Some(role) = &entry.role {
            if !crate::registry::is_role_name(role) {
                return Err(corrupt_state("audit role is invalid"));
            }
        }
        if let Some(epoch) = entry.role_epoch {
            if epoch < 1 {
                return Err(corrupt_state("audit role_epoch is invalid"));
            }
        }
        if let Some(lease_id) = &entry.lease_id {
            if !crate::registry::is_lease_id(lease_id) {
                return Err(corrupt_state("audit lease_id is invalid"));
            }
        }
        if let Some(retry) = entry.retry_after_ms {
            if retry < 0 {
                return Err(corrupt_state("audit retry_after_ms is invalid"));
            }
        }
    }
    Ok(())
}

fn bucket_to_j(bucket: &GrantBucket) -> J {
    J::obj(vec![
        ("grant_id", J::str(bucket.grant_id.clone())),
        ("role", J::str(bucket.role.clone())),
        ("role_epoch", J::int(bucket.role_epoch)),
        ("lease_id", J::str(bucket.lease_id.clone())),
        ("window_ms", J::int(bucket.window_ms)),
        ("window_start_ms", J::int(bucket.window_start_ms)),
        ("limit", J::int(bucket.limit)),
        ("used", J::int(bucket.used)),
        ("remaining", J::int(bucket.remaining)),
        ("shadow_used", J::int(bucket.shadow_used)),
        ("updated_at", J::str(bucket.updated_at.clone())),
    ])
}

fn counters_to_j(counters: &GrantCounters) -> J {
    J::obj(vec![
        ("accepted", J::int(counters.accepted)),
        ("rejected", J::int(counters.rejected)),
        ("would_deny", J::int(counters.would_deny)),
        ("unavailable", J::int(counters.unavailable)),
        ("clock_rollback", J::int(counters.clock_rollback)),
        (
            "by_code",
            J::Obj(
                counters
                    .by_code
                    .iter()
                    .map(|(code, count)| (code.clone(), J::int(*count)))
                    .collect(),
            ),
        ),
    ])
}

fn audit_to_j(entry: &GrantAudit) -> J {
    J::obj(vec![
        ("seq", J::int(entry.seq)),
        ("at", J::str(entry.at.clone())),
        ("op", J::str(entry.op.clone())),
        ("decision", J::opt_str(&entry.decision)),
        ("code", J::opt_str(&entry.code)),
        ("reason", J::opt_str(&entry.reason)),
        ("grant_id", J::opt_str(&entry.grant_id)),
        ("role", J::opt_str(&entry.role)),
        ("role_epoch", J::opt_int(entry.role_epoch)),
        ("lease_id", J::opt_str(&entry.lease_id)),
        ("retry_after_ms", J::opt_int(entry.retry_after_ms)),
    ])
}

fn state_to_j(state: &GrantState) -> J {
    J::obj(vec![
        ("format", J::str(state.format.clone())),
        ("realm", J::opt_str(&state.realm)),
        ("updated_at", J::str(state.updated_at.clone())),
        (
            "buckets",
            J::Obj(
                state
                    .buckets
                    .iter()
                    .map(|(key, bucket)| (key.clone(), bucket_to_j(bucket)))
                    .collect(),
            ),
        ),
        ("counters", counters_to_j(&state.counters)),
        (
            "audit",
            J::Arr(state.audit.iter().map(audit_to_j).collect()),
        ),
    ])
}

fn load_state(state_dir: &str) -> Result<GrantState, QuotaError> {
    if state_dir.is_empty() {
        return Err(protocol(
            "invalid_state_dir",
            "grant quota state directory is required",
        ));
    }
    let file = grant_path(state_dir);
    let raw = match fs::read(&file) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(unavailable(
                "grant_quota_not_initialized",
                "grant quota store is not initialized",
                Some(path_detail(&file)),
            ))
        }
        Err(_) => {
            return Err(unavailable(
                "grant_quota_store_unavailable",
                "grant quota state cannot be read",
                None,
            ))
        }
    };
    let state: GrantState = serde_json::from_slice(&raw).map_err(|error| {
        corrupt_state(format!("cannot parse {GRANT_STATE_FILE}: {error}"))
    })?;
    validate_state(&state)?;
    Ok(state)
}

fn save_state(state_dir: &str, state: &GrantState) -> Result<(), QuotaError> {
    validate_state(state)?;
    atomic_write_json(&grant_path(state_dir), &state_to_j(state))
}

// ---------------------------------------------------------------------------
// Request / role lease
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct RoleLease {
    pub role: String,
    pub role_epoch: i64,
    pub fence: i64,
    pub lease_id: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, Default)]
pub struct GrantCheckRequest {
    pub grant_id: Option<String>,
    pub limit: Option<i64>,
    pub role_lease: Option<RoleLease>,
}

#[derive(Clone, Debug, Default)]
pub struct GrantCheckOptions {
    pub now: Option<String>,
    pub dry_run: bool,
    pub lock_timeout_ms: Option<i64>,
    pub lock_stale_ms: Option<i64>,
}

fn normalize_role_lease(lease: &RoleLease) -> Result<(RoleLease, i64), QuotaError> {
    if !crate::registry::is_role_name(&lease.role) {
        return Err(protocol("invalid_role_lease", "role lease role is invalid"));
    }
    if lease.role_epoch < 1 {
        return Err(protocol(
            "invalid_role_lease",
            "role lease role_epoch is invalid",
        ));
    }
    if lease.fence != lease.role_epoch {
        return Err(protocol(
            "invalid_role_lease",
            "role lease fence must equal role_epoch",
        ));
    }
    if !crate::registry::is_lease_id(&lease.lease_id) {
        return Err(protocol(
            "invalid_role_lease",
            "role lease lease_id is invalid",
        ));
    }
    let Some(expires_ms) = canonical_timestamp_ms(&lease.expires_at) else {
        return Err(protocol(
            "invalid_role_lease",
            "role lease expires_at is not canonical",
        ));
    };
    Ok((lease.clone(), expires_ms))
}

fn normalize_request(request: &GrantCheckRequest) -> Result<(Option<String>, Option<i64>, Option<(RoleLease, i64)>), QuotaError> {
    let grant_id = match &request.grant_id {
        Some(value) if !value.is_empty() => {
            if !crate::registry::is_grant_id(value) {
                return Err(protocol("invalid_grant_id", "grant id is invalid"));
            }
            Some(value.clone())
        }
        _ => None,
    };
    let limit = match request.limit {
        Some(value) => {
            if !(GRANT_MIN_LIMIT..=GRANT_MAX_LIMIT).contains(&value) {
                return Err(invalid_grant(format!(
                    "limit must be an integer in [{GRANT_MIN_LIMIT}, {GRANT_MAX_LIMIT}]"
                )));
            }
            Some(value)
        }
        None => None,
    };
    if limit.is_some() && grant_id.is_none() {
        return Err(protocol(
            "invalid_grant_quota_request",
            "a grant limit requires a grant id",
        ));
    }
    let lease = match &request.role_lease {
        Some(raw) => Some(normalize_role_lease(raw)?),
        None => None,
    };
    Ok((grant_id, limit, lease))
}

/// Resolve the local registry role lease view used by Shape A.
pub fn role_lease_from_registry(
    registry_state_dir: &str,
    role: &str,
    _now_ms: i64,
) -> Result<Option<RoleLease>, QuotaError> {
    if !crate::registry::is_role_name(role) {
        return Err(protocol("invalid_role_lease", "role lease role is invalid"));
    }
    let store = crate::registry::load_registry(registry_state_dir).map_err(|error| {
        unavailable(
            "grant_role_registry_unavailable",
            format!("role lease registry is unavailable: {}", error.message),
            None,
        )
    })?;
    let Some(record) = store.roles.get(role) else {
        return Ok(None);
    };
    let (Some(holder), Some(lease_id), Some(expires_at)) = (
        record.holder.clone(),
        record.lease_id.clone(),
        record.expires_at.clone(),
    ) else {
        return Ok(None);
    };
    if holder.is_empty() || !crate::registry::is_lease_id(&lease_id) {
        return Ok(None);
    }
    if canonical_timestamp_ms(&expires_at).is_none() {
        return Ok(None);
    }
    Ok(Some(RoleLease {
        role: record.role.clone(),
        role_epoch: record.role_epoch,
        fence: record.fence,
        lease_id,
        expires_at,
    }))
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct GrantSummary {
    status: &'static str,
    grant_id: Option<String>,
    limit: Option<i64>,
    role: Option<String>,
    role_epoch: Option<i64>,
    lease_id: Option<String>,
    window_start_ms: Option<i64>,
    used: Option<i64>,
    remaining: Option<i64>,
    shadow_used: Option<i64>,
    counted: bool,
    would_deny: bool,
    dry_run: bool,
}

impl GrantSummary {
    fn new(status: &'static str, request_grant: Option<&String>, dry_run: bool) -> Self {
        Self {
            status,
            grant_id: request_grant.cloned(),
            limit: None,
            role: None,
            role_epoch: None,
            lease_id: None,
            window_start_ms: None,
            used: None,
            remaining: None,
            shadow_used: None,
            counted: false,
            would_deny: false,
            dry_run,
        }
    }

    fn to_j(&self) -> J {
        J::obj(vec![
            ("status", J::str(self.status)),
            ("grant_id", J::opt_str(&self.grant_id)),
            ("limit", J::opt_int(self.limit)),
            ("role", J::opt_str(&self.role)),
            ("role_epoch", J::opt_int(self.role_epoch)),
            ("lease_id", J::opt_str(&self.lease_id)),
            ("window_ms", J::int(GRANT_WINDOW_MS)),
            ("window_start_ms", J::opt_int(self.window_start_ms)),
            ("used", J::opt_int(self.used)),
            ("remaining", J::opt_int(self.remaining)),
            ("shadow_used", J::opt_int(self.shadow_used)),
            ("counted", J::bool(self.counted)),
            ("would_deny", J::bool(self.would_deny)),
            ("dry_run", J::bool(self.dry_run)),
        ])
    }

    fn apply_bucket(&mut self, bucket: &GrantBucket) {
        self.role = Some(bucket.role.clone());
        self.role_epoch = Some(bucket.role_epoch);
        self.lease_id = Some(bucket.lease_id.clone());
        self.window_start_ms = Some(bucket.window_start_ms);
        self.limit = Some(bucket.limit);
        self.used = Some(bucket.used);
        self.remaining = Some(bucket.remaining);
        self.shadow_used = Some(bucket.shadow_used);
    }
}

fn decision_j(
    allowed: bool,
    code: Option<&str>,
    reason: Option<&str>,
    retryable: bool,
    retry_after_ms: i64,
    now: &str,
    summary: &GrantSummary,
) -> J {
    J::obj(vec![
        ("ok", J::bool(true)),
        ("allowed", J::bool(allowed)),
        ("decision", J::str(if allowed { "allow" } else { "reject" })),
        ("code", code.map(J::str).unwrap_or(J::Null)),
        ("reason", reason.map(J::str).unwrap_or(J::Null)),
        ("retryable", J::bool(retryable)),
        (
            "retry_after_ms",
            J::int(if allowed { 0 } else { retry_after_ms }),
        ),
        ("now", J::str(now)),
        ("grant", summary.to_j()),
    ])
}

fn remember_audit(state: &mut GrantState, mut entry: GrantAudit) {
    let seq = state.audit.last().map(|item| item.seq + 1).unwrap_or(1);
    entry.seq = seq;
    state.audit.push(entry);
    if state.audit.len() > GRANT_MAX_AUDIT {
        let excess = state.audit.len() - GRANT_MAX_AUDIT;
        state.audit.drain(0..excess);
    }
}

fn increment_by_code(state: &mut GrantState, code: &str) {
    *state.counters.by_code.entry(code.to_string()).or_insert(0) += 1;
}

fn audit_denial(
    state: &mut GrantState,
    at: &str,
    request_grant: Option<&String>,
    lease: Option<&RoleLease>,
    code: &str,
    reason: &str,
    retry_after_ms: i64,
    decision: &str,
) {
    remember_audit(
        state,
        GrantAudit {
            seq: 0,
            at: at.to_string(),
            op: "check".to_string(),
            decision: Some(decision.to_string()),
            code: Some(code.to_string()),
            reason: Some(reason.to_string()),
            grant_id: request_grant.cloned(),
            role: lease.map(|item| item.role.clone()),
            role_epoch: lease.map(|item| item.role_epoch),
            lease_id: lease.map(|item| item.lease_id.clone()),
            retry_after_ms: Some(retry_after_ms),
        },
    );
}

// ---------------------------------------------------------------------------
// Check
// ---------------------------------------------------------------------------

pub fn check_grant(
    state_dir: &str,
    request: &GrantCheckRequest,
    options: &GrantCheckOptions,
) -> Result<J, QuotaError> {
    let now_value = options
        .now
        .clone()
        .unwrap_or_else(crate::quota::now_timestamp);
    let (now_iso, now_ms) = crate::quota::normalize_now(&now_value)?;
    let (grant_id, request_limit, lease) = normalize_request(request)?;
    if state_dir.is_empty() {
        return Err(protocol(
            "invalid_state_dir",
            "grant quota state directory is required",
        ));
    }
    let config = load_config(state_dir)?;
    if config.mode == "off" {
        let summary = GrantSummary::new("off", grant_id.as_ref(), options.dry_run);
        return Ok(decision_j(true, None, None, false, 0, &now_iso, &summary));
    }
    let Some(grant_id) = grant_id else {
        let summary = GrantSummary::new("absent", None, options.dry_run);
        return Ok(decision_j(true, None, None, false, 0, &now_iso, &summary));
    };
    let effective_limit = match request_limit {
        Some(limit) => Some(limit),
        None if config.absent == "default" => config.default_limit,
        None => None,
    };
    let Some(effective_limit) = effective_limit else {
        let summary = GrantSummary::new("unlimited", Some(&grant_id), options.dry_run);
        return Ok(decision_j(true, None, None, false, 0, &now_iso, &summary));
    };

    if !Path::new(state_dir).exists() {
        return Err(unavailable(
            "grant_quota_not_initialized",
            "grant quota store is not initialized",
            Some(path_detail(Path::new(state_dir))),
        ));
    }
    let timeout = options.lock_timeout_ms.unwrap_or(DEFAULT_LOCK_TIMEOUT_MS);
    let stale = options.lock_stale_ms.unwrap_or(DEFAULT_LOCK_STALE_MS);
    let _lock = acquire_lock_at(
        &grant_lock_path(state_dir),
        timeout,
        stale,
        "grant_quota_lock_timeout",
        "grant_quota_lock_unavailable",
    )?;
    let mut state = load_state(state_dir)?;
    let lease_view = lease.as_ref().map(|(lease, expires_ms)| (lease, *expires_ms));
    let key = format!("grant:{grant_id}");
    let bucket = state.buckets.get(&key).cloned();
    let candidate_start = (now_ms / GRANT_WINDOW_MS) * GRANT_WINDOW_MS;
    let mut window_start = candidate_start;
    if let Some(bucket) = &bucket {
        if candidate_start < bucket.window_start_ms {
            window_start = bucket.window_start_ms;
            state.counters.clock_rollback += 1;
        }
    }
    let has_current = bucket
        .as_ref()
        .map(|item| item.window_start_ms == window_start)
        .unwrap_or(false);
    let mut lease_denial: Option<(&'static str, i64)> = None;
    if let Some((lease, expires_ms)) = lease_view {
        if now_ms >= expires_ms {
            lease_denial = Some(("quota_role_lease_expired", GRANT_ROLE_LEASE_RETRY_MS));
        } else if has_current {
            let bucket = bucket.as_ref().expect("has_current implies bucket");
            if bucket.role != lease.role
                || bucket.role_epoch != lease.role_epoch
                || bucket.lease_id != lease.lease_id
            {
                lease_denial = Some(("quota_role_fence_changed", GRANT_ROLE_LEASE_RETRY_MS));
            }
        }
    }
    let lease_for_audit = lease_view.map(|(lease, _)| lease);
    if lease_denial.is_none() && lease_view.is_none() {
        lease_denial = Some((
            "quota_role_lease_unavailable",
            GRANT_ROLE_LEASE_RETRY_MS,
        ));
    }
    if let Some((reason, retry_after)) = lease_denial {
        if config.mode == "observe" {
            state.counters.would_deny += 1;
            increment_by_code(&mut state, "E_UNAVAILABLE");
            audit_denial(
                &mut state,
                &now_iso,
                Some(&grant_id),
                lease_for_audit,
                "E_UNAVAILABLE",
                reason,
                retry_after,
                "would_reject",
            );
            state.updated_at = now_iso.clone();
            if !options.dry_run {
                save_state(state_dir, &state)?;
            }
            let mut summary = GrantSummary::new("observe", Some(&grant_id), options.dry_run);
            if let Some(bucket) = &bucket {
                summary.apply_bucket(bucket);
            }
            summary.would_deny = true;
            return Ok(decision_j(true, None, None, false, 0, &now_iso, &summary));
        }
        state.counters.unavailable += 1;
        increment_by_code(&mut state, "E_UNAVAILABLE");
        audit_denial(
            &mut state,
            &now_iso,
            Some(&grant_id),
            lease_for_audit,
            "E_UNAVAILABLE",
            reason,
            retry_after,
            "reject",
        );
        state.updated_at = now_iso.clone();
        if !options.dry_run {
            save_state(state_dir, &state)?;
        }
        let mut summary = GrantSummary::new("denied", Some(&grant_id), options.dry_run);
        if let Some(bucket) = &bucket {
            summary.apply_bucket(bucket);
        }
        return Ok(decision_j(
            false,
            Some("E_UNAVAILABLE"),
            Some(reason),
            true,
            retry_after,
            &now_iso,
            &summary,
        ));
    }

    let effective_limit = if has_current {
        match &bucket {
            Some(bucket) if bucket.limit < effective_limit => bucket.limit,
            _ => effective_limit,
        }
    } else {
        effective_limit
    };
    let used = if has_current {
        bucket.as_ref().map(|item| item.used).unwrap_or(0)
    } else {
        0
    };
    if config.mode == "observe" {
        let shadow_used = if has_current {
            bucket.as_ref().map(|item| item.shadow_used).unwrap_or(0)
        } else {
            0
        };
        let would_deny = used + shadow_used >= effective_limit;
        let next_shadow = if would_deny { shadow_used } else { shadow_used + 1 };
        if !would_deny {
            state.buckets.insert(
                key,
                GrantBucket {
                    grant_id: grant_id.clone(),
                    role: lease_view.expect("lease checked").0.role.clone(),
                    role_epoch: lease_view.expect("lease checked").0.role_epoch,
                    lease_id: lease_view.expect("lease checked").0.lease_id.clone(),
                    window_ms: GRANT_WINDOW_MS,
                    window_start_ms: window_start,
                    limit: effective_limit,
                    used,
                    remaining: effective_limit - used,
                    shadow_used: next_shadow,
                    updated_at: now_iso.clone(),
                },
            );
        }
        if would_deny {
            state.counters.would_deny += 1;
            increment_by_code(&mut state, "E_RATE_LIMIT");
            audit_denial(
                &mut state,
                &now_iso,
                Some(&grant_id),
                lease_for_audit,
                "E_RATE_LIMIT",
                "grant_rate_limit_exceeded",
                clamp_retry_after(window_start + GRANT_WINDOW_MS - now_ms),
                "would_reject",
            );
        }
        state.updated_at = now_iso.clone();
        if !options.dry_run {
            save_state(state_dir, &state)?;
        }
        let mut summary = GrantSummary::new("observe", Some(&grant_id), options.dry_run);
        summary.role = Some(lease_view.expect("lease checked").0.role.clone());
        summary.role_epoch = Some(lease_view.expect("lease checked").0.role_epoch);
        summary.lease_id = Some(lease_view.expect("lease checked").0.lease_id.clone());
        summary.window_start_ms = Some(window_start);
        summary.limit = Some(effective_limit);
        summary.used = Some(used);
        summary.shadow_used = Some(next_shadow);
        summary.remaining = Some((effective_limit - used - next_shadow).max(0));
        summary.would_deny = would_deny;
        return Ok(decision_j(true, None, None, false, 0, &now_iso, &summary));
    }
    if used >= effective_limit {
        let retry_after = clamp_retry_after(window_start + GRANT_WINDOW_MS - now_ms);
        state.counters.rejected += 1;
        increment_by_code(&mut state, "E_RATE_LIMIT");
        audit_denial(
            &mut state,
            &now_iso,
            Some(&grant_id),
            lease_for_audit,
            "E_RATE_LIMIT",
            "grant_rate_limit_exceeded",
            retry_after,
            "reject",
        );
        state.updated_at = now_iso.clone();
        if !options.dry_run {
            save_state(state_dir, &state)?;
        }
        let mut summary = GrantSummary::new("denied", Some(&grant_id), options.dry_run);
        if let Some(bucket) = &bucket {
            summary.apply_bucket(bucket);
        }
        summary.limit = Some(effective_limit);
        summary.used = Some(effective_limit);
        summary.remaining = Some(0);
        return Ok(decision_j(
            false,
            Some("E_RATE_LIMIT"),
            Some("grant_rate_limit_exceeded"),
            true,
            retry_after,
            &now_iso,
            &summary,
        ));
    }
    let (lease, _) = lease_view.expect("lease checked");
    let next_used = used + 1;
    let next_bucket = GrantBucket {
        grant_id: grant_id.clone(),
        role: lease.role.clone(),
        role_epoch: lease.role_epoch,
        lease_id: lease.lease_id.clone(),
        window_ms: GRANT_WINDOW_MS,
        window_start_ms: window_start,
        limit: effective_limit,
        used: next_used,
        remaining: effective_limit - next_used,
        shadow_used: bucket.as_ref().map(|item| item.shadow_used).unwrap_or(0),
        updated_at: now_iso.clone(),
    };
    state.buckets.insert(key, next_bucket.clone());
    state.counters.accepted += 1;
    state.updated_at = now_iso.clone();
    if !options.dry_run {
        save_state(state_dir, &state)?;
    }
    let mut summary = GrantSummary::new("allowed", Some(&grant_id), options.dry_run);
    summary.apply_bucket(&next_bucket);
    summary.counted = !options.dry_run;
    Ok(decision_j(true, None, None, false, 0, &now_iso, &summary))
}

// ---------------------------------------------------------------------------
// Init / report / show / verify
// ---------------------------------------------------------------------------

pub fn init_grant(
    state_dir: &str,
    realm: Option<String>,
    now: Option<String>,
    config: Option<&Value>,
    mode: Option<String>,
) -> Result<J, QuotaError> {
    if state_dir.is_empty() {
        return Err(protocol(
            "invalid_state_dir",
            "grant quota state directory is required",
        ));
    }
    let (at, _) = crate::quota::normalize_now(
        now.as_deref().unwrap_or(&crate::quota::now_timestamp()),
    )?;
    if grant_path(state_dir).exists() {
        return Err(QuotaError::new(
            "E_POLICY",
            "grant_quota_exists",
            "grant quota store is already initialized",
        ));
    }
    let mut normalized: GrantConfig;
    let mut wrote_config = false;
    if let Some(raw) = config {
        if grant_config_path(state_dir).exists() {
            return Err(QuotaError::new(
                "E_POLICY",
                "grant_quota_config_exists",
                "grant quota config is already initialized",
            ));
        }
        normalized = normalize_config(raw)?;
        if let Some(mode) = mode.as_deref() {
            normalized = with_mode(&normalized, mode)?;
        }
        save_config(state_dir, &normalized)?;
        wrote_config = true;
    } else if grant_config_path(state_dir).exists() {
        normalized = load_config(state_dir)?;
        if let Some(mode) = mode.as_deref() {
            normalized = with_mode(&normalized, mode)?;
            save_config(state_dir, &normalized)?;
            wrote_config = true;
        }
    } else {
        normalized = default_config(mode.as_deref().unwrap_or("off"));
        save_config(state_dir, &normalized)?;
        wrote_config = true;
    }
    let state = new_state(realm.clone(), &at);
    save_state(state_dir, &state)?;
    Ok(J::obj(vec![
        ("ok", J::bool(true)),
        ("op", J::str("grant.init")),
        ("realm", J::opt_str(&realm)),
        ("mode", J::str(normalized.mode.clone())),
        ("window_ms", J::int(GRANT_WINDOW_MS)),
        ("absent", J::str(normalized.absent.clone())),
        ("default_limit", J::opt_int(normalized.default_limit)),
        ("config_written", J::bool(wrote_config)),
    ]))
}

fn config_summary(config: &GrantConfig) -> J {
    J::obj(vec![
        ("mode", J::str(config.mode.clone())),
        ("window_ms", J::int(GRANT_WINDOW_MS)),
        ("absent", J::str(config.absent.clone())),
        ("default_limit", J::opt_int(config.default_limit)),
        (
            "store",
            J::obj(vec![("kind", J::str("local"))]),
        ),
    ])
}

fn summary_state(state: &GrantState) -> J {
    let mut buckets: Vec<(&String, &GrantBucket)> = state.buckets.iter().collect();
    buckets.sort_by(|left, right| left.0.cmp(right.0));
    let buckets = buckets
        .into_iter()
        .map(|(key, bucket)| {
            J::obj(vec![
                ("key", J::str(key.clone())),
                ("grant_id", J::str(bucket.grant_id.clone())),
                ("role", J::str(bucket.role.clone())),
                ("role_epoch", J::int(bucket.role_epoch)),
                ("lease_id", J::str(bucket.lease_id.clone())),
                ("window_ms", J::int(bucket.window_ms)),
                ("window_start_ms", J::int(bucket.window_start_ms)),
                ("limit", J::int(bucket.limit)),
                ("used", J::int(bucket.used)),
                ("remaining", J::int(bucket.remaining)),
                ("shadow_used", J::int(bucket.shadow_used)),
                ("updated_at", J::str(bucket.updated_at.clone())),
            ])
        })
        .collect();
    let audit_start = state.audit.len().saturating_sub(20);
    J::obj(vec![
        ("format", J::str(state.format.clone())),
        ("realm", J::opt_str(&state.realm)),
        ("updated_at", J::str(state.updated_at.clone())),
        ("buckets", J::Arr(buckets)),
        ("counters", counters_to_j(&state.counters)),
        (
            "audit",
            J::Arr(
                state.audit[audit_start..]
                    .iter()
                    .map(audit_to_j)
                    .collect(),
            ),
        ),
    ])
}

pub fn report_grant(state_dir: &str, now: Option<String>) -> Result<J, QuotaError> {
    let (at, _) = crate::quota::normalize_now(
        now.as_deref().unwrap_or(&crate::quota::now_timestamp()),
    )?;
    let config = load_config(state_dir)?;
    let state = load_state(state_dir)?;
    let mut entries: Vec<(String, J)> = vec![("ok".to_string(), J::bool(true))];
    if let J::Obj(items) = summary_state(&state) {
        entries.extend(items);
    }
    entries.push(("config".to_string(), config_summary(&config)));
    entries.push(("now".to_string(), J::str(at)));
    Ok(J::Obj(entries))
}

pub fn show_grant(state_dir: &str, now: Option<String>) -> Result<J, QuotaError> {
    let (at, _) = crate::quota::normalize_now(
        now.as_deref().unwrap_or(&crate::quota::now_timestamp()),
    )?;
    let config = load_config(state_dir)?;
    let state = load_state(state_dir)?;
    Ok(J::obj(vec![
        ("ok", J::bool(true)),
        ("config", serialize_config(&config)),
        ("state", summary_state(&state)),
        ("now", J::str(at)),
    ]))
}

pub fn verify_grant(state_dir: &str) -> Result<J, QuotaError> {
    let config = load_config(state_dir)?;
    let state = load_state(state_dir)?;
    Ok(J::obj(vec![
        ("ok", J::bool(true)),
        ("valid", J::bool(true)),
        ("mode", J::str(config.mode.clone())),
        ("window_ms", J::int(GRANT_WINDOW_MS)),
        ("absent", J::str(config.absent.clone())),
        ("realm", J::opt_str(&state.realm)),
        ("buckets", J::int(state.buckets.len() as i64)),
        ("audit", J::int(state.audit.len() as i64)),
    ]))
}
