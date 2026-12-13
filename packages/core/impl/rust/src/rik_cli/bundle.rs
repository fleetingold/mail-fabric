// Offline RIK-signed grant/revoke bundles: strict parse, JCS + Ed25519 bundle
// signature, record verification, dedupe, epoch monotonicity, sticky revokes,
// atomic store write and an append-only import audit.
//
// The bundle is a file, not a wire frame. It never changes mf/0 or `policy/1`;
// the records it carries are the same `role-grant` / `role-grant-revoke`
// documents the inbound verifier already consumes.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::transport::json::{
    decode_strict_object, format_timestamp, is_realm, is_uuidv7, jcs, new_uuidv7, now_ms,
    parse_timestamp,
};
use crate::transport::peer_grants::{
    grant_revoke_binds, load_peer_grant_store, save_peer_grant_store, validate_grant_record,
    validate_revoke_record, verify_peer_record_signature, PeerGrantStore,
};
use crate::transport::trust::TrustStore;

use super::key::{verify_detached, RikKey};
use super::{CliError, RecordKind};

pub const BUNDLE_FORMAT: &str = "mf-rik-bundle/1";
pub const PEER_GRANTS_AUDIT_FILE: &str = "peer-grants-audit.jsonl";

const BUNDLE_KEYS: [&str; 9] = [
    "format",
    "bundle_id",
    "signer_realm",
    "realm",
    "created_at",
    "expires_at",
    "grants",
    "revokes",
    "sig",
];
const BUNDLE_BODY_KEYS: [&str; 8] = [
    "format",
    "bundle_id",
    "signer_realm",
    "realm",
    "created_at",
    "expires_at",
    "grants",
    "revokes",
];
const SIG_KEYS: [&str; 3] = ["alg", "key_id", "value"];
pub const MAX_BUNDLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BUNDLE_RECORDS: usize = 1024;
pub(crate) const DEFAULT_BUNDLE_TTL_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Debug)]
pub struct ParsedBundle {
    pub bundle_id: String,
    pub signer_realm: String,
    pub realm: String,
    pub created_at: String,
    pub expires_at: String,
    pub grants: Vec<Map<String, Value>>,
    pub revokes: Vec<Map<String, Value>>,
    pub grant_duplicates: usize,
    pub revoke_duplicates: usize,
}

#[derive(Debug, Default)]
struct Counts {
    grants_added: usize,
    grants_updated: usize,
    grants_unchanged: usize,
    grants_duplicate: usize,
    revokes_added: usize,
    revokes_unchanged: usize,
    revokes_duplicate: usize,
}

impl Counts {
    fn changed(&self) -> bool {
        self.grants_added + self.grants_updated + self.revokes_added > 0
    }

    fn to_value(&self) -> Value {
        json!({
            "grants_added": self.grants_added,
            "grants_updated": self.grants_updated,
            "grants_unchanged": self.grants_unchanged,
            "grants_duplicate": self.grants_duplicate,
            "revokes_added": self.revokes_added,
            "revokes_unchanged": self.revokes_unchanged,
            "revokes_duplicate": self.revokes_duplicate,
        })
    }
}

fn exact_keys(map: &Map<String, Value>, keys: &[&str]) -> bool {
    map.len() == keys.len() && keys.iter().all(|key| map.contains_key(*key))
}

fn proto(reason: &'static str, message: impl Into<String>) -> CliError {
    CliError::new("E_PROTO", reason, message)
}

fn policy(reason: &'static str, message: impl Into<String>) -> CliError {
    CliError::new("E_POLICY", reason, message)
}

fn denied(reason: &'static str, message: impl Into<String>) -> CliError {
    CliError::new("E_REALM_DENIED", reason, message)
}

fn fence(reason: &'static str, message: impl Into<String>) -> CliError {
    CliError::new("E_FENCE_STALE", reason, message)
}

fn canonical_timestamp_ms(value: Option<&Value>) -> Option<i64> {
    let text = value?.as_str()?;
    let millis = parse_timestamp(text)?;
    if format_timestamp(millis) != text {
        return None;
    }
    Some(millis)
}

/// Normalize a CLI timestamp to canonical UTC (millisecond precision).
pub fn normalize_time(value: &str) -> Result<(String, i64), CliError> {
    let Some(millis) = parse_timestamp(value) else {
        return Err(proto(
            "timestamp_invalid",
            format!("{value:?} is not an RFC 3339 UTC timestamp"),
        ));
    };
    Ok((format_timestamp(millis), millis))
}

fn canonical_record_bytes(record: &Map<String, Value>) -> Result<Vec<u8>, CliError> {
    jcs(&Value::Object(record.clone()))
        .map_err(|err| proto("record_canonicalization", err.message))
}

fn int_field(record: &Map<String, Value>, key: &str) -> i64 {
    record.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn string_field<'a>(record: &'a Map<String, Value>, key: &str) -> &'a str {
    record.get(key).and_then(Value::as_str).unwrap_or("")
}

fn record_array<'a>(
    root: &'a Map<String, Value>,
    key: &str,
) -> Result<&'a Vec<Value>, CliError> {
    let Some(Value::Array(items)) = root.get(key) else {
        return Err(proto(
            "bundle_shape",
            format!("bundle.{key} must be an array"),
        ));
    };
    if items.len() > MAX_BUNDLE_RECORDS {
        return Err(proto(
            "bundle_too_large",
            format!("bundle.{key} has more than {MAX_BUNDLE_RECORDS} records"),
        ));
    }
    Ok(items)
}

/// Strictly parse, verify and dedupe one bundle file. Every failure is
/// fail-closed; a bundle that reaches the import planner is fully verified.
pub fn parse_bundle(
    raw: &[u8],
    local_realm: &str,
    trust: &TrustStore,
    kind: RecordKind,
    now: &str,
) -> Result<ParsedBundle, CliError> {
    if raw.len() > MAX_BUNDLE_BYTES as usize {
        return Err(proto(
            "bundle_too_large",
            format!("bundle is larger than {MAX_BUNDLE_BYTES} bytes"),
        ));
    }
    let root = decode_strict_object(raw)
        .map_err(|err| proto("bundle_json", format!("bundle is not strict JSON: {err}")))?;
    if !exact_keys(&root, &BUNDLE_KEYS) {
        return Err(proto(
            "bundle_shape",
            "bundle has unknown or missing top-level fields",
        ));
    }
    if root.get("format").and_then(Value::as_str) != Some(BUNDLE_FORMAT) {
        return Err(proto(
            "bundle_format",
            format!("bundle.format must be {BUNDLE_FORMAT}"),
        ));
    }
    let Some(bundle_id) = root.get("bundle_id").and_then(Value::as_str) else {
        return Err(proto("bundle_id", "bundle.bundle_id is required"));
    };
    if !bundle_id
        .strip_prefix("bundle-")
        .is_some_and(is_uuidv7)
    {
        return Err(proto(
            "bundle_id",
            "bundle.bundle_id must be bundle-<uuidv7>",
        ));
    }
    let Some(signer_realm) = root.get("signer_realm").and_then(Value::as_str) else {
        return Err(proto(
            "bundle_signer_realm",
            "bundle.signer_realm is required",
        ));
    };
    if !is_realm(signer_realm) {
        return Err(proto(
            "bundle_signer_realm",
            "bundle.signer_realm is not a valid realm",
        ));
    }
    let Some(realm) = root.get("realm").and_then(Value::as_str) else {
        return Err(proto("bundle_realm", "bundle.realm is required"));
    };
    if !is_realm(realm) {
        return Err(proto(
            "bundle_realm",
            "bundle.realm is not a valid realm",
        ));
    }
    if realm != local_realm {
        return Err(policy(
            "bundle_realm_mismatch",
            "bundle targets another realm",
        ));
    }
    let Some(created_ms) = canonical_timestamp_ms(root.get("created_at")) else {
        return Err(proto(
            "bundle_timestamp",
            "bundle.created_at is not a canonical UTC timestamp",
        ));
    };
    let Some(expires_ms) = canonical_timestamp_ms(root.get("expires_at")) else {
        return Err(proto(
            "bundle_timestamp",
            "bundle.expires_at is not a canonical UTC timestamp",
        ));
    };
    if created_ms > expires_ms {
        return Err(proto(
            "bundle_timestamp",
            "bundle.created_at is after bundle.expires_at",
        ));
    }
    let Some(now_value) = parse_timestamp(now) else {
        return Err(proto(
            "timestamp_invalid",
            "import time is not a canonical UTC timestamp",
        ));
    };
    if now_value < created_ms {
        return Err(policy(
            "bundle_not_yet_valid",
            "bundle.created_at is in the future",
        ));
    }
    if now_value > expires_ms {
        return Err(policy("bundle_expired", "bundle has expired"));
    }

    let grants_raw = record_array(&root, "grants")?;
    let revokes_raw = record_array(&root, "revokes")?;
    match kind {
        RecordKind::Grant if !revokes_raw.is_empty() => {
            return Err(proto(
                "bundle_scope",
                "grant import refuses a bundle that carries revokes",
            ));
        }
        RecordKind::Revoke if !grants_raw.is_empty() => {
            return Err(proto(
                "bundle_scope",
                "revoke import refuses a bundle that carries grants",
            ));
        }
        _ => {}
    }
    let total = grants_raw.len() + revokes_raw.len();
    if total == 0 {
        return Err(proto("bundle_empty", "bundle carries no records"));
    }

    let Some(sig) = root.get("sig").and_then(Value::as_object) else {
        return Err(proto(
            "bundle_signature_shape",
            "bundle.sig must be an object",
        ));
    };
    if !exact_keys(sig, &SIG_KEYS)
        || sig.get("alg").and_then(Value::as_str) != Some("Ed25519")
        || sig
            .get("key_id")
            .and_then(Value::as_str)
            .map_or(true, str::is_empty)
    {
        return Err(proto(
            "bundle_signature_shape",
            "bundle.sig must be Ed25519 with a non-empty key_id",
        ));
    }
    let Some(sig_value) = sig.get("value").and_then(Value::as_str) else {
        return Err(proto(
            "bundle_signature_shape",
            "bundle.sig.value is required",
        ));
    };
    let Some(pinned_signer) = trust.realm(signer_realm) else {
        return Err(denied(
            "bundle_signer_unpinned",
            "bundle signer realm is not pinned in the trust store",
        ));
    };
    if sig.get("key_id").and_then(Value::as_str) != Some(pinned_signer.rik_key_id.as_str()) {
        return Err(denied(
            "bundle_key_mismatch",
            "bundle.sig.key_id is not the pinned RIK key id for the signer realm",
        ));
    }
    let body = bundle_body(&root);
    let message = jcs(&Value::Object(body))
        .map_err(|err| proto("bundle_canonicalization", err.message))?;
    if !verify_detached(&pinned_signer.rik_pub, &message, sig_value) {
        return Err(denied(
            "bundle_signature_invalid",
            "bundle Ed25519 signature verification failed",
        ));
    }

    let mut grants = Vec::with_capacity(grants_raw.len());
    let mut grant_seen: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut grant_duplicates = 0usize;
    for value in grants_raw {
        let Some(record) = value.as_object() else {
            return Err(proto("grant_invalid", "grant record must be an object"));
        };
        if let Some(detail) = validate_grant_record(value) {
            return Err(proto("grant_invalid", format!("grant record is invalid: {detail}")));
        }
        if string_field(record, "to_realm") != local_realm {
            return Err(denied(
                "grant_target_mismatch",
                "grant record targets another realm",
            ));
        }
        let issuer = string_field(record, "from_realm");
        let Some(pinned) = trust.realm(issuer) else {
            return Err(denied(
                "grant_issuer_unpinned",
                "grant issuer realm is not pinned in the trust store",
            ));
        };
        if !verify_peer_record_signature(pinned, record, true) {
            return Err(denied(
                "grant_signature_invalid",
                "grant record Ed25519 signature verification failed",
            ));
        }
        let Some(valid_until) = record
            .get("valid_until")
            .and_then(Value::as_str)
            .and_then(parse_timestamp)
        else {
            return Err(proto(
                "grant_invalid",
                "grant.valid_until is not a canonical timestamp",
            ));
        };
        if now_value > valid_until {
            return Err(policy("grant_expired", "grant window has ended"));
        }
        let grant_id = string_field(record, "grant_id").to_string();
        let canonical = canonical_record_bytes(record)?;
        match grant_seen.get(&grant_id) {
            Some(existing) if existing == &canonical => {
                grant_duplicates += 1;
                continue;
            }
            Some(_) => {
                return Err(proto(
                    "bundle_duplicate_conflict",
                    "bundle carries conflicting records for one grant_id",
                ));
            }
            None => {
                grant_seen.insert(grant_id, canonical);
            }
        }
        grants.push(record.clone());
    }

    let mut revokes = Vec::with_capacity(revokes_raw.len());
    let mut revoke_seen: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut revoke_duplicates = 0usize;
    for value in revokes_raw {
        let Some(record) = value.as_object() else {
            return Err(proto("revoke_invalid", "revoke record must be an object"));
        };
        if let Some(detail) = validate_revoke_record(value) {
            return Err(proto(
                "revoke_invalid",
                format!("revoke record is invalid: {detail}"),
            ));
        }
        if string_field(record, "to_realm") != local_realm {
            return Err(denied(
                "revoke_target_mismatch",
                "revoke record targets another realm",
            ));
        }
        let issuer = string_field(record, "from_realm");
        let Some(pinned) = trust.realm(issuer) else {
            return Err(denied(
                "revoke_issuer_unpinned",
                "revoke issuer realm is not pinned in the trust store",
            ));
        };
        if !verify_peer_record_signature(pinned, record, false) {
            return Err(denied(
                "revoke_signature_invalid",
                "revoke record Ed25519 signature verification failed",
            ));
        }
        let Some(revoked_at) = record
            .get("revoked_at")
            .and_then(Value::as_str)
            .and_then(parse_timestamp)
        else {
            return Err(proto(
                "revoke_invalid",
                "revoke.revoked_at is not a canonical timestamp",
            ));
        };
        if revoked_at > now_value {
            return Err(policy(
                "revoke_not_yet_valid",
                "revoke.revoked_at is in the future",
            ));
        }
        let grant_id = string_field(record, "grant_id").to_string();
        let canonical = canonical_record_bytes(record)?;
        match revoke_seen.get(&grant_id) {
            Some(existing) if existing == &canonical => {
                revoke_duplicates += 1;
                continue;
            }
            Some(_) => {
                return Err(proto(
                    "bundle_duplicate_conflict",
                    "bundle carries conflicting revoke records for one grant_id",
                ));
            }
            None => {
                revoke_seen.insert(grant_id, canonical);
            }
        }
        revokes.push(record.clone());
    }

    Ok(ParsedBundle {
        bundle_id: bundle_id.to_string(),
        signer_realm: signer_realm.to_string(),
        realm: realm.to_string(),
        created_at: root
            .get("created_at")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        expires_at: root
            .get("expires_at")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        grants,
        revokes,
        grant_duplicates,
        revoke_duplicates,
    })
}

fn bundle_body(root: &Map<String, Value>) -> Map<String, Value> {
    let mut body = Map::with_capacity(BUNDLE_BODY_KEYS.len());
    for key in BUNDLE_BODY_KEYS {
        if let Some(value) = root.get(key) {
            body.insert(key.to_string(), value.clone());
        }
    }
    body
}

pub struct ImportOptions<'a> {
    pub state_dir: &'a str,
    pub realm: &'a str,
    pub trust: &'a TrustStore,
    pub kind: RecordKind,
    pub raw: &'a [u8],
    pub now: &'a str,
    pub dry_run: bool,
}

/// Import one verified bundle into the confirmed store. Validation is atomic:
/// any rejected record leaves the old store untouched. A changed store is
/// written once through the strict, atomic peer-grant writer; a no-op import
/// rewrites nothing and still appends one audit line.
pub fn import_bundle(options: &ImportOptions<'_>) -> Result<Value, CliError> {
    let bundle = parse_bundle(
        options.raw,
        options.realm,
        options.trust,
        options.kind,
        options.now,
    )?;
    let (loaded, store_error) = load_peer_grant_store(options.state_dir, options.realm);
    let mut store = match (loaded, store_error) {
        (Some(store), _) => store,
        (None, Some("missing")) => PeerGrantStore::default(),
        _ => {
            return Err(policy(
                "peer_grant_store_invalid",
                "peer grant store exists but is invalid",
            ));
        }
    };

    let mut counts = Counts {
        grants_duplicate: bundle.grant_duplicates,
        revokes_duplicate: bundle.revoke_duplicates,
        ..Counts::default()
    };
    let mut plan: Vec<Value> = Vec::new();

    for record in &bundle.grants {
        let grant_id = string_field(record, "grant_id").to_string();
        let revoked = store.revokes.contains_key(&grant_id);
        if let Some(revoke) = store.revokes.get(&grant_id) {
            if !grant_revoke_binds(record, revoke) {
                return Err(policy(
                    "grant_revoke_binding_mismatch",
                    "grant record does not bind the revoke already on file",
                ));
            }
        }
        let action = match store.grants.get(&grant_id) {
            None => {
                counts.grants_added += 1;
                "add"
            }
            Some(existing) => {
                let existing_bytes = canonical_record_bytes(existing)?;
                let incoming_bytes = canonical_record_bytes(record)?;
                if existing_bytes == incoming_bytes {
                    counts.grants_unchanged += 1;
                    "unchanged"
                } else {
                    let existing_role = int_field(existing, "role_epoch");
                    let existing_registry = int_field(existing, "registry_epoch");
                    let incoming_role = int_field(record, "role_epoch");
                    let incoming_registry = int_field(record, "registry_epoch");
                    if incoming_role < existing_role || incoming_registry < existing_registry {
                        return Err(fence(
                            "grant_epoch_rollback",
                            "incoming grant would roll a role/registry epoch back",
                        ));
                    }
                    if incoming_role == existing_role && incoming_registry == existing_registry {
                        return Err(fence(
                            "grant_epoch_conflict",
                            "a changed grant needs a higher role or registry epoch",
                        ));
                    }
                    counts.grants_updated += 1;
                    "update"
                }
            }
        };
        if action != "unchanged" {
            store.grants.insert(grant_id.clone(), record.clone());
        }
        plan.push(json!({
            "kind": "grant",
            "grant_id": grant_id,
            "action": action,
            "revoked": revoked,
        }));
    }

    for record in &bundle.revokes {
        let grant_id = string_field(record, "grant_id").to_string();
        if let Some(grant) = store.grants.get(&grant_id) {
            if !grant_revoke_binds(grant, record) {
                return Err(policy(
                    "revoke_binding_mismatch",
                    "revoke record does not bind the confirmed grant",
                ));
            }
        }
        let action = match store.revokes.get(&grant_id) {
            None => {
                counts.revokes_added += 1;
                "add"
            }
            Some(existing) => {
                let existing_bytes = canonical_record_bytes(existing)?;
                let incoming_bytes = canonical_record_bytes(record)?;
                if existing_bytes == incoming_bytes
                    || (grant_revoke_binds(existing, record) && grant_revoke_binds(record, existing))
                {
                    counts.revokes_unchanged += 1;
                    "unchanged"
                } else {
                    return Err(policy(
                        "revoke_conflict",
                        "a different revoke is already on file for this grant",
                    ));
                }
            }
        };
        if action != "unchanged" {
            store.revokes.insert(grant_id.clone(), record.clone());
        }
        plan.push(json!({
            "kind": "revoke",
            "grant_id": grant_id,
            "action": action,
        }));
    }

    let changed = counts.changed();
    if !options.dry_run {
        if changed {
            save_peer_grant_store(options.state_dir, options.realm, &store, options.now).map_err(
                |err| {
                    CliError::new(
                        "E_UNAVAILABLE",
                        "peer_grant_store_write_failed",
                        format!("cannot write peer grant store: {}", err.message),
                    )
                },
            )?;
        }
        let audit = json!({
            "at": options.now,
            "op": if options.kind == RecordKind::Grant {
                "peer-grants.grant-import"
            } else {
                "peer-grants.revoke-import"
            },
            "realm": options.realm,
            "bundle_id": bundle.bundle_id,
            "signer_realm": bundle.signer_realm,
            "bundle_created_at": bundle.created_at,
            "bundle_expires_at": bundle.expires_at,
            "dry_run": false,
            "changed": changed,
            "counts": counts.to_value(),
            "records": plan,
        });
        append_audit(options.state_dir, &audit)?;
    }

    Ok(json!({
        "ok": true,
        "dry_run": options.dry_run,
        "applied": changed && !options.dry_run,
        "changed": changed,
        "bundle_id": bundle.bundle_id,
        "signer_realm": bundle.signer_realm,
        "realm": bundle.realm,
        "created_at": bundle.created_at,
        "expires_at": bundle.expires_at,
        "counts": counts.to_value(),
        "records": plan,
    }))
}

fn append_audit(state_dir: &str, entry: &Value) -> Result<(), CliError> {
    let directory = Path::new(state_dir);
    fs::create_dir_all(directory).map_err(|err| {
        CliError::new(
            "E_UNAVAILABLE",
            "audit_write_failed",
            format!("cannot create audit directory: {err}"),
        )
    })?;
    let path = directory.join(PEER_GRANTS_AUDIT_FILE);
    let mut line = serde_json::to_vec(entry).map_err(|err| {
        CliError::new(
            "E_INTERNAL",
            "audit_encode_failed",
            format!("cannot encode audit line: {err}"),
        )
    })?;
    line.push(b'\n');
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle = options.open(&path).map_err(|err| {
            CliError::new(
                "E_UNAVAILABLE",
                "audit_write_failed",
                format!("cannot open audit file: {err}"),
            )
        })?;
    handle.write_all(&line).map_err(|err| {
        CliError::new(
            "E_UNAVAILABLE",
            "audit_write_failed",
            format!("cannot append audit line: {err}"),
        )
    })?;
    handle.sync_all().map_err(|err| {
        CliError::new(
            "E_UNAVAILABLE",
            "audit_write_failed",
            format!("cannot sync audit file: {err}"),
        )
    })?;
    Ok(())
}

pub struct ExportOptions<'a> {
    pub state_dir: &'a str,
    pub realm: &'a str,
    pub trust: &'a TrustStore,
    pub key: &'a RikKey,
    pub kind: RecordKind,
    pub grant_id: Option<&'a str>,
    pub all: bool,
    pub now: &'a str,
    pub expires_at: Option<&'a str>,
    pub bundle_id: Option<&'a str>,
    pub out: &'a str,
}

fn selected_records(
    store: &PeerGrantStore,
    kind: RecordKind,
    grant_id: Option<&str>,
    all: bool,
) -> Result<Vec<Map<String, Value>>, CliError> {
    let mut records: Vec<Map<String, Value>> = match kind {
        RecordKind::Grant => store.grants.values().cloned().collect(),
        RecordKind::Revoke => store.revokes.values().cloned().collect(),
    };
    records.sort_by(|left, right| {
        string_field(left, "grant_id").cmp(string_field(right, "grant_id"))
    });
    if let Some(grant_id) = grant_id {
        records.retain(|record| string_field(record, "grant_id") == grant_id);
        if records.is_empty() {
            return Err(policy(
                if kind == RecordKind::Grant {
                    "grant_unknown"
                } else {
                    "revoke_unknown"
                },
                "requested record is not in the confirmed store",
            ));
        }
    } else if !all {
        return Err(proto(
            "record_selection",
            "export requires --grant-id or --all",
        ));
    }
    if records.is_empty() {
        return Err(policy(
            "bundle_empty",
            "no matching records to export",
        ));
    }
    Ok(records)
}

/// Export confirmed records as one signed, strictly serialized bundle file.
/// The signer realm must be the local realm and its RIK must be pinned; every
/// exported record is re-verified against its issuer RIK before signing.
pub fn export_bundle(options: &ExportOptions<'_>) -> Result<Value, CliError> {
    let (now_text, now_value) = normalize_time(options.now)?;
    let expires = match options.expires_at {
        Some(raw) => {
            let (text, millis) = normalize_time(raw)?;
            if millis < now_value {
                return Err(proto(
                    "bundle_timestamp",
                    "--expires-at must not be before --now",
                ));
            }
            (text, millis)
        }
        None => {
            let millis = now_value.saturating_add(DEFAULT_BUNDLE_TTL_MS);
            (format_timestamp(millis), millis)
        }
    };
    let bundle_id = match options.bundle_id {
        Some(raw) => {
            if !raw.strip_prefix("bundle-").is_some_and(is_uuidv7) {
                return Err(proto(
                    "bundle_id",
                    "--bundle-id must be bundle-<uuidv7>",
                ));
            }
            raw.to_string()
        }
        None => format!("bundle-{}", new_uuidv7(now_value)),
    };

    let Some(pinned) = options.trust.realm(options.realm) else {
        return Err(denied(
            "bundle_signer_unpinned",
            "the exporting realm is not pinned in the trust store",
        ));
    };
    if pinned.rik_key_id != options.key.key_id
        || pinned.rik_pub != options.key.verifying_key().to_bytes()
    {
        return Err(denied(
            "bundle_key_mismatch",
            "the RIK seed does not match the pinned RIK for the exporting realm",
        ));
    }

    let (loaded, store_error) = load_peer_grant_store(options.state_dir, options.realm);
    let store = match (loaded, store_error) {
        (Some(store), _) => store,
        (None, Some("missing")) => {
            return Err(policy(
                "peer_grant_store_missing",
                "there is no confirmed peer grant store to export",
            ));
        }
        _ => {
            return Err(policy(
                "peer_grant_store_invalid",
                "peer grant store exists but is invalid",
            ));
        }
    };
    let records = selected_records(
        &store,
        options.kind,
        options.grant_id,
        options.all,
    )?;
    for record in &records {
        let is_grant = options.kind == RecordKind::Grant;
        if string_field(record, "to_realm") != options.realm {
            return Err(denied(
                if is_grant {
                    "grant_target_mismatch"
                } else {
                    "revoke_target_mismatch"
                },
                "stored record targets another realm",
            ));
        }
        let issuer = string_field(record, "from_realm");
        let Some(issuer_pin) = options.trust.realm(issuer) else {
            return Err(denied(
                if is_grant {
                    "grant_issuer_unpinned"
                } else {
                    "revoke_issuer_unpinned"
                },
                "stored record issuer is not pinned in the trust store",
            ));
        };
        if !verify_peer_record_signature(issuer_pin, record, is_grant) {
            return Err(denied(
                if is_grant {
                    "grant_signature_invalid"
                } else {
                    "revoke_signature_invalid"
                },
                "stored record signature no longer verifies",
            ));
        }
        if !is_grant {
            if let Some(revoked_at) = record
                .get("revoked_at")
                .and_then(Value::as_str)
                .and_then(parse_timestamp)
            {
                if revoked_at > now_value {
                    return Err(policy(
                        "revoke_not_yet_valid",
                        "stored revoke is dated in the future",
                    ));
                }
            }
        } else {
            let valid_until = record
                .get("valid_until")
                .and_then(Value::as_str)
                .and_then(parse_timestamp);
            if !valid_until.is_some_and(|until| now_value <= until) {
                return Err(policy(
                    "grant_expired",
                    "stored grant window has ended; it cannot be exported",
                ));
            }
        }
    }

    let mut body = Map::new();
    body.insert("format".to_string(), json!(BUNDLE_FORMAT));
    body.insert("bundle_id".to_string(), json!(&bundle_id));
    body.insert("signer_realm".to_string(), json!(options.realm));
    body.insert("realm".to_string(), json!(options.realm));
    body.insert("created_at".to_string(), json!(&now_text));
    body.insert("expires_at".to_string(), json!(&expires.0));
    match options.kind {
        RecordKind::Grant => {
            body.insert(
                "grants".to_string(),
                Value::Array(records.iter().cloned().map(Value::Object).collect()),
            );
            body.insert("revokes".to_string(), json!([]));
        }
        RecordKind::Revoke => {
            body.insert("grants".to_string(), json!([]));
            body.insert(
                "revokes".to_string(),
                Value::Array(records.iter().cloned().map(Value::Object).collect()),
            );
        }
    }
    let message = jcs(&Value::Object(body.clone()))
        .map_err(|err| proto("bundle_canonicalization", err.message))?;
    let signature = options.key.sign(&message);
    let mut document = body;
    document.insert(
        "sig".to_string(),
        json!({
            "alg": "Ed25519",
            "key_id": options.key.key_id,
            "value": signature,
        }),
    );
    let mut text = serde_json::to_string_pretty(&Value::Object(document))
        .map_err(|err| proto("bundle_encode", format!("cannot encode bundle: {err}")))?;
    text.push('\n');
    write_atomic(Path::new(options.out), text.as_bytes())?;
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    let (grants, revokes) = match options.kind {
        RecordKind::Grant => (records.len(), 0),
        RecordKind::Revoke => (0, records.len()),
    };
    Ok(json!({
        "ok": true,
        "bundle_id": bundle_id,
        "out": options.out,
        "sha256": hex,
        "signer_realm": options.realm,
        "realm": options.realm,
        "created_at": now_text,
        "expires_at": expires.0,
        "counts": { "grants": grants, "revokes": revokes },
    }))
}

fn atomic_temp_path(file: &Path) -> Result<PathBuf, CliError> {
    let mut suffix = [0u8; 6];
    if getrandom::getrandom(&mut suffix).is_err() {
        return Err(CliError::new(
            "E_UNAVAILABLE",
            "bundle_write_failed",
            "cannot obtain a random temp suffix",
        ));
    }
    let mut hex = String::with_capacity(suffix.len() * 2);
    for byte in suffix {
        hex.push_str(&format!("{byte:02x}"));
    }
    let name = file
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("rik-bundle");
    Ok(file.with_file_name(format!(
        ".{name}.{}.{}.tmp",
        std::process::id(),
        hex
    )))
}

pub(crate) fn write_atomic(file: &Path, bytes: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = file.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                CliError::new(
                    "E_UNAVAILABLE",
                    "bundle_write_failed",
                    format!("cannot create output directory: {err}"),
                )
            })?;
        }
    }
    let temp = atomic_temp_path(file)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let write_result = (|| -> std::io::Result<()> {
        let mut handle: File = options.open(&temp)?;
        handle.write_all(bytes)?;
        handle.sync_all()?;
        drop(handle);
        fs::rename(&temp, file)?;
        if let Some(parent) = file.parent() {
            if let Ok(handle) = File::open(parent) {
                let _ = handle.sync_all();
            }
        }
        Ok(())
    })();
    match write_result {
        Ok(()) => Ok(()),
        Err(err) => {
            let _ = fs::remove_file(&temp);
            Err(CliError::new(
                "E_UNAVAILABLE",
                "bundle_write_failed",
                format!("cannot write bundle file: {err}"),
            ))
        }
    }
}

/// Present current time as a canonical UTC timestamp.
pub fn now_timestamp() -> String {
    format_timestamp(now_ms())
}
