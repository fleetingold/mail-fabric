// Inbound cross-realm grants: RIK-signed records confirmed by this realm.
//
// The wire only carries a proof reference (`envelope.policy.grant_id`). The
// grant record itself is issued by the sending realm's RIK and confirmed out of
// band into `<stateDir>/peer-grants.json`; every inbound decision re-verifies
// the Ed25519 signature against the peer RIK pinned in the trust store, then the
// realm / role / principal / grant / epoch / expiry / topic binding.
//
// Mirrors node/src/transport/peer-grants.mjs and
// go/internal/transport/peer_grants.go. Fail-closed rules:
//   - a missing, corrupt or foreign store never authorizes anything;
//   - an unpinned issuer realm, a key id that is not the pinned RIK, a bad
//     signature and any binding mismatch deny with E_REALM_DENIED;
//   - a stale role/registry epoch denies with E_FENCE_STALE;
//   - revokes are separate RIK-signed records and are sticky: once a valid
//     revoke is in the store, replaying the old signed grant stays denied.
//
// This module never holds a private key and never signs. Confirmation writes are
// local, strict-JSON and atomic; no wire announcement/import path exists here.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Map, Value};

use super::json::{
    b64url_decode, format_timestamp, is_realm, jcs, now_ms, parse_timestamp, strict_validate,
};
use super::trust::{RealmTrust, TrustStore};
use super::{Error, Result};
use crate::registry::{is_grant_id, is_role_name, is_valid_topic, MAX_TOPICS};

pub const PEER_GRANTS_FORMAT: &str = "mf-peer-grants/1";
pub const PEER_GRANTS_FILE: &str = "peer-grants.json";

const STORE_KEYS: [&str; 5] = ["format", "realm", "updated_at", "grants", "revokes"];
const SIG_KEYS: [&str; 3] = ["alg", "key_id", "value"];
const GRANT_BODY_KEYS: [&str; 14] = [
    "type",
    "v",
    "grant_id",
    "from_realm",
    "to_realm",
    "from_role",
    "to_role",
    "topics",
    "role_epoch",
    "registry_epoch",
    "from_principal",
    "valid_from",
    "valid_until",
    "issued_at",
];
const GRANT_KEYS: [&str; 15] = [
    "type",
    "v",
    "grant_id",
    "from_realm",
    "to_realm",
    "from_role",
    "to_role",
    "topics",
    "role_epoch",
    "registry_epoch",
    "from_principal",
    "valid_from",
    "valid_until",
    "issued_at",
    "sig",
];
const REVOKE_BODY_KEYS: [&str; 8] = [
    "type",
    "v",
    "grant_id",
    "from_realm",
    "to_realm",
    "from_role",
    "to_role",
    "revoked_at",
];
const REVOKE_KEYS: [&str; 9] = [
    "type",
    "v",
    "grant_id",
    "from_realm",
    "to_realm",
    "from_role",
    "to_role",
    "revoked_at",
    "sig",
];
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// The confirmed store. Grants and revokes are kept as strict JSON objects so
/// the signed bytes can be re-canonicalized exactly as the issuer signed them.
#[derive(Debug, Clone, Default)]
pub struct PeerGrantStore {
    pub grants: HashMap<String, Map<String, Value>>,
    pub revokes: HashMap<String, Map<String, Value>>,
}

/// One verification result. `None` from `verify_inbound_grant` means "no grant
/// reference" and lets the evaluator keep its historical default-deny reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerGrantDecision {
    pub allowed: bool,
    pub code: Option<&'static str>,
    pub reason: Option<&'static str>,
}

impl PeerGrantDecision {
    fn allow() -> Self {
        Self {
            allowed: true,
            code: None,
            reason: None,
        }
    }

    fn deny(code: &'static str, reason: &'static str) -> Self {
        Self {
            allowed: false,
            code: Some(code),
            reason: Some(reason),
        }
    }
}

pub fn peer_grants_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(PEER_GRANTS_FILE)
}

fn exact_keys(map: &Map<String, Value>, keys: &[&str]) -> bool {
    map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key))
}

fn safe_integer(value: Option<&Value>) -> Option<i64> {
    let number = value?.as_number()?;
    if let Some(value) = number.as_u64() {
        if value <= MAX_SAFE_INTEGER as u64 {
            return Some(value as i64);
        }
        return None;
    }
    if let Some(value) = number.as_i64() {
        if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value) {
            return Some(value);
        }
        return None;
    }
    let value = number.as_f64()?;
    if value.is_finite()
        && value.fract() == 0.0
        && value >= -(MAX_SAFE_INTEGER as f64)
        && value <= MAX_SAFE_INTEGER as f64
    {
        Some(value as i64)
    } else {
        None
    }
}

fn canonical_timestamp_ms(value: Option<&Value>) -> Option<i64> {
    let text = value?.as_str()?;
    let millis = parse_timestamp(text)?;
    if format_timestamp(millis) != text {
        return None;
    }
    Some(millis)
}

fn valid_principal(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(1..=128).contains(&bytes.len()) {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(*byte, b'.' | b'_' | b':' | b'-')
        })
}

fn valid_signature_shape(value: Option<&Value>) -> bool {
    let Some(sig) = value.and_then(Value::as_object) else {
        return false;
    };
    if !exact_keys(sig, &SIG_KEYS) {
        return false;
    }
    if sig.get("alg").and_then(Value::as_str) != Some("Ed25519") {
        return false;
    }
    let Some(key_id) = sig.get("key_id").and_then(Value::as_str) else {
        return false;
    };
    if key_id.is_empty() || key_id.chars().count() > 128 {
        return false;
    }
    let Some(text) = sig.get("value").and_then(Value::as_str) else {
        return false;
    };
    b64url_decode(text, Some(64), "peer grant sig.value").is_ok()
}

fn validate_grant_map(map: &Map<String, Value>) -> Option<&'static str> {
    if !exact_keys(map, &GRANT_KEYS) {
        return Some("grant_shape");
    }
    if map.get("type").and_then(Value::as_str) != Some("role-grant")
        || safe_integer(map.get("v")) != Some(0)
    {
        return Some("grant_type");
    }
    let Some(grant_id) = map.get("grant_id").and_then(Value::as_str) else {
        return Some("grant_id");
    };
    if !is_grant_id(grant_id) {
        return Some("grant_id");
    }
    let from_realm = map.get("from_realm").and_then(Value::as_str);
    let to_realm = map.get("to_realm").and_then(Value::as_str);
    let (Some(from_realm), Some(to_realm)) = (from_realm, to_realm) else {
        return Some("grant_realm");
    };
    if !is_realm(from_realm) || !is_realm(to_realm) || from_realm == to_realm {
        return Some("grant_realm");
    }
    if !map
        .get("from_role")
        .and_then(Value::as_str)
        .is_some_and(is_role_name)
        || !map
            .get("to_role")
            .and_then(Value::as_str)
            .is_some_and(is_role_name)
    {
        return Some("grant_role");
    }
    if !safe_integer(map.get("role_epoch")).is_some_and(|value| value >= 1)
        || !safe_integer(map.get("registry_epoch")).is_some_and(|value| value >= 1)
    {
        return Some("grant_epoch");
    }
    match map.get("from_principal") {
        Some(Value::Null) => {}
        Some(Value::String(principal)) if valid_principal(principal) => {}
        _ => return Some("grant_principal"),
    }
    let Some(topics) = map.get("topics").and_then(Value::as_array) else {
        return Some("grant_topics");
    };
    if topics.is_empty() || topics.len() > MAX_TOPICS {
        return Some("grant_topics");
    }
    let mut seen = HashSet::new();
    for topic in topics {
        let Some(topic) = topic.as_str() else {
            return Some("grant_topics");
        };
        if !is_valid_topic(topic) || !seen.insert(topic.to_string()) {
            return Some("grant_topics");
        }
    }
    let Some(valid_from) = canonical_timestamp_ms(map.get("valid_from")) else {
        return Some("grant_timestamp");
    };
    let Some(valid_until) = canonical_timestamp_ms(map.get("valid_until")) else {
        return Some("grant_timestamp");
    };
    let Some(issued_at) = canonical_timestamp_ms(map.get("issued_at")) else {
        return Some("grant_timestamp");
    };
    if valid_from > valid_until || issued_at > valid_until {
        return Some("grant_window");
    }
    if !valid_signature_shape(map.get("sig")) {
        return Some("grant_signature_shape");
    }
    None
}

fn validate_revoke_map(map: &Map<String, Value>) -> Option<&'static str> {
    if !exact_keys(map, &REVOKE_KEYS) {
        return Some("revoke_shape");
    }
    if map.get("type").and_then(Value::as_str) != Some("role-grant-revoke")
        || safe_integer(map.get("v")) != Some(0)
    {
        return Some("revoke_type");
    }
    let Some(grant_id) = map.get("grant_id").and_then(Value::as_str) else {
        return Some("revoke_id");
    };
    if !is_grant_id(grant_id) {
        return Some("revoke_id");
    }
    let from_realm = map.get("from_realm").and_then(Value::as_str);
    let to_realm = map.get("to_realm").and_then(Value::as_str);
    let (Some(from_realm), Some(to_realm)) = (from_realm, to_realm) else {
        return Some("revoke_realm");
    };
    if !is_realm(from_realm) || !is_realm(to_realm) {
        return Some("revoke_realm");
    }
    if !map
        .get("from_role")
        .and_then(Value::as_str)
        .is_some_and(is_role_name)
        || !map
            .get("to_role")
            .and_then(Value::as_str)
            .is_some_and(is_role_name)
    {
        return Some("revoke_role");
    }
    if canonical_timestamp_ms(map.get("revoked_at")).is_none() {
        return Some("revoke_timestamp");
    }
    if !valid_signature_shape(map.get("sig")) {
        return Some("revoke_signature_shape");
    }
    None
}

/// Validate one grant record (strict keys, canonical timestamps, bounded
/// epoch). Structural validity says nothing about who signed it.
pub fn validate_grant_record(value: &Value) -> Option<&'static str> {
    let Some(map) = value.as_object() else {
        return Some("grant_shape");
    };
    validate_grant_map(map)
}

/// Validate one revoke record.
pub fn validate_revoke_record(value: &Value) -> Option<&'static str> {
    let Some(map) = value.as_object() else {
        return Some("revoke_shape");
    };
    validate_revoke_map(map)
}

/// Parse and strictly validate store bytes. A corrupt, foreign-realm or
/// structurally invalid store returns `None` (fail closed).
pub fn parse_peer_grant_store(raw: &[u8], realm: &str) -> Option<PeerGrantStore> {
    if strict_validate(raw).is_err() {
        return None;
    }
    let value: Value = serde_json::from_slice(raw).ok()?;
    let root = value.as_object()?;
    if !exact_keys(root, &STORE_KEYS) {
        return None;
    }
    if root.get("format").and_then(Value::as_str) != Some(PEER_GRANTS_FORMAT) {
        return None;
    }
    if root.get("realm").and_then(Value::as_str) != Some(realm) {
        return None;
    }
    if canonical_timestamp_ms(root.get("updated_at")).is_none() {
        return None;
    }
    let grants_raw = root.get("grants").and_then(Value::as_object)?;
    let revokes_raw = root.get("revokes").and_then(Value::as_object)?;
    let mut grants = HashMap::with_capacity(grants_raw.len());
    for (key, record) in grants_raw {
        let record_map = record.as_object()?;
        if validate_grant_map(record_map).is_some() {
            return None;
        }
        if record_map.get("grant_id").and_then(Value::as_str) != Some(key.as_str()) {
            return None;
        }
        grants.insert(key.clone(), record_map.clone());
    }
    let mut revokes = HashMap::with_capacity(revokes_raw.len());
    for (key, record) in revokes_raw {
        let record_map = record.as_object()?;
        if validate_revoke_map(record_map).is_some() {
            return None;
        }
        if record_map.get("grant_id").and_then(Value::as_str) != Some(key.as_str()) {
            return None;
        }
        revokes.insert(key.clone(), record_map.clone());
    }
    Some(PeerGrantStore { grants, revokes })
}

/// Load the confirmed store. The second value is `"missing"` or `"invalid"`
/// when no usable store exists; every caller must fail closed on it.
pub fn load_peer_grant_store(
    state_dir: &str,
    realm: &str,
) -> (Option<PeerGrantStore>, Option<&'static str>) {
    let raw = match fs::read(peer_grants_path(state_dir)) {
        Ok(raw) => raw,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return (None, Some("missing"));
        }
        Err(_) => return (None, Some("invalid")),
    };
    match parse_peer_grant_store(&raw, realm) {
        Some(store) => (Some(store), None),
        None => (None, Some("invalid")),
    }
}

fn verify_signature(
    pinned: &RealmTrust,
    record: &Map<String, Value>,
    body_keys: &[&str],
) -> bool {
    let Some(sig) = record.get("sig").and_then(Value::as_object) else {
        return false;
    };
    if sig.get("key_id").and_then(Value::as_str) != Some(pinned.rik_key_id.as_str()) {
        return false;
    }
    let Some(encoded) = sig.get("value").and_then(Value::as_str) else {
        return false;
    };
    let Ok(decoded) = b64url_decode(encoded, Some(64), "peer grant sig.value") else {
        return false;
    };
    let Ok(signature_bytes) = <[u8; 64]>::try_from(decoded.as_slice()) else {
        return false;
    };
    let signature = Signature::from_bytes(&signature_bytes);
    let mut body = Map::with_capacity(body_keys.len());
    for key in body_keys {
        let Some(value) = record.get(*key) else {
            return false;
        };
        body.insert((*key).to_string(), value.clone());
    }
    let Ok(message) = jcs(&Value::Object(body)) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&pinned.rik_pub) else {
        return false;
    };
    key.verify_strict(&message, &signature).is_ok()
}

fn revoke_binds_grant(grant: &Map<String, Value>, revoke: &Map<String, Value>) -> bool {
    ["from_realm", "to_realm", "from_role", "to_role"]
        .iter()
        .all(|key| grant.get(*key) == revoke.get(*key))
}

/// Verify one stored grant/revoke record signature against the pinned issuer
/// RIK. This is the same check the inbound verifier and the confirmation path
/// use; it is exposed for the offline bundle import/export CLI.
pub fn verify_peer_record_signature(
    pinned: &RealmTrust,
    record: &Map<String, Value>,
    grant: bool,
) -> bool {
    verify_signature(
        pinned,
        record,
        if grant { &GRANT_BODY_KEYS } else { &REVOKE_BODY_KEYS },
    )
}

/// True when the revoke record's realm/role tuple matches the grant record.
/// A revoke that does not bind the grant is never treated as valid.
pub fn grant_revoke_binds(grant: &Map<String, Value>, revoke: &Map<String, Value>) -> bool {
    revoke_binds_grant(grant, revoke)
}

fn record_topics(record: &Map<String, Value>) -> Vec<&str> {
    record
        .get("topics")
        .and_then(Value::as_array)
        .map(|topics| topics.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Verify one inbound cross-realm envelope against the confirmed store.
///
/// A `None` result means "no grant reference" and lets the evaluator keep its
/// historical cross-realm default-deny reason. Every present-but-unusable grant
/// is an explicit deny.
pub fn verify_inbound_grant(
    envelope: &Value,
    store: Option<&PeerGrantStore>,
    store_error: Option<&str>,
    trust: &TrustStore,
    local_realm: &str,
    now: &str,
) -> Option<PeerGrantDecision> {
    let policy = envelope.get("policy").and_then(Value::as_object)?;
    let grant_id = policy.get("grant_id").and_then(Value::as_str)?;
    if grant_id.is_empty() {
        return None;
    }

    let Some(store) = store else {
        return Some(if store_error == Some("invalid") {
            PeerGrantDecision::deny("E_REALM_DENIED", "grant_store_invalid")
        } else {
            PeerGrantDecision::deny("E_REALM_DENIED", "grant_unknown")
        });
    };
    let Some(record) = store.grants.get(grant_id) else {
        return Some(PeerGrantDecision::deny("E_REALM_DENIED", "grant_unknown"));
    };

    let from = envelope.get("from").and_then(Value::as_object);
    let to = envelope.get("to").and_then(Value::as_object);
    let from_realm = from
        .and_then(|from| from.get("realm"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let from_id = from
        .and_then(|from| from.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let pinned = trust.realm(from_realm);

    // Sticky revoke: a valid RIK-signed revoke beats any still-valid grant. A
    // revoke record that fails validation also denies (never ignored).
    if let Some(revoke) = store.revokes.get(grant_id) {
        if !revoke_binds_grant(record, revoke)
            || pinned
                .map(|pinned| verify_signature(pinned, revoke, &REVOKE_BODY_KEYS))
                != Some(true)
        {
            return Some(PeerGrantDecision::deny(
                "E_REALM_DENIED",
                "grant_revoke_invalid",
            ));
        }
        return Some(PeerGrantDecision::deny("E_REALM_DENIED", "grant_revoked"));
    }

    // Realm binding: the grant must have been issued by the envelope's realm and
    // target this realm; a record copied to another realm authorizes nothing.
    if record.get("from_realm").and_then(Value::as_str) != Some(from_realm) {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_issuer_mismatch",
        ));
    }
    let to_realm = to
        .and_then(|to| to.get("realm"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if record.get("to_realm").and_then(Value::as_str) != Some(local_realm)
        || to_realm != local_realm
    {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_target_mismatch",
        ));
    }
    let Some(pinned) = pinned else {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_issuer_unpinned",
        ));
    };
    if !verify_signature(pinned, record, &GRANT_BODY_KEYS) {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_signature_invalid",
        ));
    }

    // Role/principal binding: the claimed sending role must be the granted role,
    // and an optional principal binding must match the authenticated sender.
    if policy.get("role").and_then(Value::as_str)
        != record.get("from_role").and_then(Value::as_str)
    {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_role_mismatch",
        ));
    }
    if let Some(principal) = record.get("from_principal") {
        if !principal.is_null() && principal.as_str() != Some(from_id) {
            return Some(PeerGrantDecision::deny(
                "E_REALM_DENIED",
                "grant_principal_mismatch",
            ));
        }
    }
    let to_kind = to
        .and_then(|to| to.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let to_id = to
        .and_then(|to| to.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if to_kind != "role" || Some(to_id) != record.get("to_role").and_then(Value::as_str) {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_target_mismatch",
        ));
    }

    // Epoch binding: the sender's policy block must be at the granted role epoch
    // and must not roll the issuer registry back below grant issuance.
    let role_epoch = safe_integer(policy.get("role_epoch"));
    if role_epoch != safe_integer(record.get("role_epoch"))
        || role_epoch.is_none()
    {
        return Some(PeerGrantDecision::deny(
            "E_FENCE_STALE",
            "grant_role_epoch_stale",
        ));
    }
    let registry_epoch = safe_integer(policy.get("registry_epoch"));
    let grant_registry_epoch = safe_integer(record.get("registry_epoch"));
    if registry_epoch.is_none()
        || grant_registry_epoch.is_none()
        || registry_epoch < grant_registry_epoch
    {
        return Some(PeerGrantDecision::deny(
            "E_FENCE_STALE",
            "grant_registry_epoch_stale",
        ));
    }

    // Topic binding: the grant's topic set is the authority. An explicit
    // topic_scope must be a subset of it; a denial never echoes the topic.
    let topics = record_topics(record);
    let topic = envelope
        .get("topic")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !topics.contains(&topic) {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_topic_denied",
        ));
    }
    if let Some(scope) = policy.get("topic_scope").and_then(Value::as_array) {
        for scoped in scope {
            let Some(scoped) = scoped.as_str() else {
                return Some(PeerGrantDecision::deny(
                    "E_REALM_DENIED",
                    "grant_topic_scope_denied",
                ));
            };
            if !topics.contains(&scoped) {
                return Some(PeerGrantDecision::deny(
                    "E_REALM_DENIED",
                    "grant_topic_scope_denied",
                ));
            }
        }
        if !scope.iter().any(|scoped| scoped.as_str() == Some(topic)) {
            return Some(PeerGrantDecision::deny(
                "E_REALM_DENIED",
                "grant_topic_denied",
            ));
        }
    }

    // Expiry: the grant window is independent of the envelope TTL. Both sides
    // are canonical UTC timestamps, so the ordered string compare is exact.
    let valid_from = record
        .get("valid_from")
        .and_then(Value::as_str)
        .unwrap_or("");
    let valid_until = record
        .get("valid_until")
        .and_then(Value::as_str)
        .unwrap_or("");
    if now < valid_from {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_not_yet_valid",
        ));
    }
    if now > valid_until {
        return Some(PeerGrantDecision::deny(
            "E_REALM_DENIED",
            "grant_expired",
        ));
    }

    Some(PeerGrantDecision::allow())
}

fn invalid_store() -> Error {
    Error::new("E_POLICY", "peer grant store is invalid")
}

fn write_failed() -> Error {
    Error::new("E_UNAVAILABLE", "peer grant store cannot be written")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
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
    if let Some(dir) = file.parent() {
        if let Ok(handle) = File::open(dir) {
            let _ = handle.sync_all();
        }
    }
    Ok(())
}

fn store_value(
    realm: &str,
    store: &PeerGrantStore,
    updated_at: &str,
) -> std::result::Result<Value, Error> {
    if !is_realm(realm) {
        return Err(Error::new("E_POLICY", "peer grant store realm is invalid"));
    }
    let Some(updated_ms) = parse_timestamp(updated_at) else {
        return Err(Error::new(
            "E_POLICY",
            "peer grant store updated_at is not canonical",
        ));
    };
    if format_timestamp(updated_ms) != updated_at {
        return Err(Error::new(
            "E_POLICY",
            "peer grant store updated_at is not canonical",
        ));
    }
    let mut grants = Map::with_capacity(store.grants.len());
    for (key, record) in &store.grants {
        if validate_grant_map(record).is_some()
            || record.get("grant_id").and_then(Value::as_str) != Some(key.as_str())
        {
            return Err(invalid_store());
        }
        grants.insert(key.clone(), Value::Object(record.clone()));
    }
    let mut revokes = Map::with_capacity(store.revokes.len());
    for (key, record) in &store.revokes {
        if validate_revoke_map(record).is_some()
            || record.get("grant_id").and_then(Value::as_str) != Some(key.as_str())
        {
            return Err(invalid_store());
        }
        revokes.insert(key.clone(), Value::Object(record.clone()));
    }
    Ok(json!({
        "format": PEER_GRANTS_FORMAT,
        "realm": realm,
        "updated_at": updated_at,
        "grants": Value::Object(grants),
        "revokes": Value::Object(revokes),
    }))
}

/// Atomically persist the confirmed store (temp file, fsync, rename, directory
/// fsync). Strict validation runs before any byte is written.
pub fn save_peer_grant_store(
    state_dir: &str,
    realm: &str,
    store: &PeerGrantStore,
    updated_at: &str,
) -> Result<()> {
    let value = store_value(realm, store, updated_at)?;
    let mut text = serde_json::to_string_pretty(&value)
        .map_err(|err| Error::new("E_INTERNAL", format!("peer grant store encode: {err}")))?;
    text.push('\n');
    let dir = Path::new(state_dir);
    fs::create_dir_all(dir).map_err(|_| write_failed())?;
    let file = peer_grants_path(state_dir);
    let mut suffix = [0u8; 6];
    if getrandom::getrandom(&mut suffix).is_err() {
        return Err(write_failed());
    }
    let tmp = PathBuf::from(format!(
        "{}.{}.{}.tmp",
        file.display(),
        std::process::id(),
        hex(&suffix)
    ));
    if write_atomic(&tmp, &file, &text).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(write_failed());
    }
    Ok(())
}

fn upsert_peer_record(
    state_dir: &str,
    realm: &str,
    trust: &TrustStore,
    record: &Value,
    grant: bool,
) -> Result<()> {
    let Some(map) = record.as_object() else {
        return Err(Error::new("E_POLICY", "peer grant record is not an object"));
    };
    let invalid = if grant {
        validate_grant_map(map)
    } else {
        validate_revoke_map(map)
    };
    if invalid.is_some() {
        return Err(Error::new("E_POLICY", "peer grant record is invalid"));
    }
    let grant_id = map
        .get("grant_id")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new("E_POLICY", "peer grant record has no grant_id"))?;
    let from_realm = map
        .get("from_realm")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new("E_POLICY", "peer grant record has no from_realm"))?;
    let to_realm = map
        .get("to_realm")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new("E_POLICY", "peer grant record has no to_realm"))?;
    if to_realm != realm {
        return Err(Error::new(
            "E_REALM_DENIED",
            "peer grant targets another realm",
        ));
    }
    let Some(pinned) = trust.realm(from_realm) else {
        return Err(Error::new(
            "E_REALM_DENIED",
            "peer grant issuer is not pinned",
        ));
    };
    let body_keys: &[&str] = if grant {
        &GRANT_BODY_KEYS
    } else {
        &REVOKE_BODY_KEYS
    };
    if !verify_signature(pinned, map, body_keys) {
        return Err(Error::new(
            "E_REALM_DENIED",
            "peer grant signature is invalid",
        ));
    }
    let (loaded, error) = load_peer_grant_store(state_dir, realm);
    let mut store = match (loaded, error) {
        (Some(store), _) => store,
        (None, Some("missing")) => PeerGrantStore::default(),
        _ => return Err(invalid_store()),
    };
    if grant {
        store.grants.insert(grant_id.to_string(), map.clone());
    } else {
        store.revokes.insert(grant_id.to_string(), map.clone());
    }
    save_peer_grant_store(state_dir, realm, &store, &format_timestamp(now_ms()))
}

/// Out-of-band confirmation of a peer-issued grant: verify the record against
/// the pinned sending-realm RIK, then atomically add it to the local store.
/// No wire import/announcement path is involved.
pub fn confirm_peer_grant(
    state_dir: &str,
    realm: &str,
    trust: &TrustStore,
    record: &Value,
) -> Result<()> {
    upsert_peer_record(state_dir, realm, trust, record, true)
}

/// Out-of-band confirmation of an independent, RIK-signed revoke record.
pub fn revoke_peer_grant(
    state_dir: &str,
    realm: &str,
    trust: &TrustStore,
    record: &Value,
) -> Result<()> {
    upsert_peer_record(state_dir, realm, trust, record, false)
}
