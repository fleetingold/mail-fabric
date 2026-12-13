// Issuer-side RIK signing for offline grant/revoke bundles.
//
// Reads only `<state-dir>/registry.json` (read-only), a trust file, an explicit
// RIK seed file and an output path. Builds the same `role-grant` /
// `role-grant-revoke` records the inbound verifier consumes, signs each record
// and the enclosing `mf-rik-bundle/1` with the issuer RIK, and writes the
// bundle atomically. The registry is never mutated.
//
// First slice (docs/rik-wire-design-20261213.md §W5): signer == issuer. The
// bundle targets the receiving realm; the signer realm is the local registry
// realm.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::registry::{load_registry, normalize_topics, Grant, RegistryError};
use crate::transport::json::{format_timestamp, new_uuidv7, parse_timestamp};
use crate::transport::peer_grants::{validate_grant_record, validate_revoke_record};
use crate::transport::trust::TrustStore;

use super::bundle::{normalize_time, write_atomic, DEFAULT_BUNDLE_TTL_MS};
use super::key::RikKey;
use super::{CliError, RecordKind};

const MAX_BUNDLE_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;
const GRANT_ID_PREFIX: &str = "grant-";

pub struct SignOptions<'a> {
    pub state_dir: &'a str,
    pub realm: &'a str,
    pub trust: &'a TrustStore,
    pub key: &'a RikKey,
    pub kind: RecordKind,
    pub grant_id: Option<&'a str>,
    pub from_role: Option<&'a str>,
    pub to_realm: Option<&'a str>,
    pub to_role: Option<&'a str>,
    pub topics: Option<&'a str>,
    pub valid_from: Option<&'a str>,
    pub valid_until: Option<&'a str>,
    pub from_principal: Option<&'a str>,
    pub now: &'a str,
    pub expires_at: Option<&'a str>,
    pub bundle_id: Option<&'a str>,
    pub out: &'a str,
    pub dry_run: bool,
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

fn registry_error(error: RegistryError) -> CliError {
    CliError::new(
        error.code,
        error.reason.unwrap_or("registry_error"),
        error.message,
    )
}

fn valid_principal(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(1..=128).contains(&bytes.len()) {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b':' | b'-')
        })
}

fn canonical_timestamp(value: &str, label: &'static str) -> Result<(String, i64), CliError> {
    match normalize_time(value) {
        Ok((text, millis)) => Ok((text, millis)),
        Err(_) => Err(proto("timestamp_invalid", format!("{label} is not a canonical UTC timestamp"))),
    }
}

fn parse_topics(raw: &str) -> Result<Vec<String>, CliError> {
    let topics: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|topic| !topic.is_empty())
        .map(str::to_string)
        .collect();
    let mut topics = normalize_topics(&topics).map_err(|error| registry_error(error))?;
    topics.sort();
    Ok(topics)
}

fn selector_matches(grant: &Grant, selector: &Selector) -> bool {
    grant.from_role == selector.from_role
        && grant.to_realm == selector.to_realm
        && grant.to_role == selector.to_role
        && grant.valid_from == selector.valid_from
        && grant.valid_until == selector.valid_until
        && {
            let mut topics = grant.topics.clone();
            topics.sort();
            topics == selector.topics
        }
}

struct Selector {
    from_role: String,
    to_realm: String,
    to_role: String,
    topics: Vec<String>,
    valid_from: String,
    valid_until: String,
}

fn build_selector(options: &SignOptions<'_>) -> Result<Option<Selector>, CliError> {
    let any = options.from_role.is_some()
        || options.to_realm.is_some()
        || options.to_role.is_some()
        || options.topics.is_some()
        || options.valid_from.is_some()
        || options.valid_until.is_some();
    if !any {
        return Ok(None);
    }
    let (Some(from_role), Some(to_realm), Some(to_role), Some(topics), Some(valid_from), Some(valid_until)) = (
        options.from_role,
        options.to_realm,
        options.to_role,
        options.topics,
        options.valid_from,
        options.valid_until,
    ) else {
        return Err(proto(
            "record_selection",
            "the grant selector requires --from-role, --to-realm, --to-role, --topics, --valid-from and --valid-until",
        ));
    };
    Ok(Some(Selector {
        from_role: from_role.to_string(),
        to_realm: to_realm.to_string(),
        to_role: to_role.to_string(),
        topics: parse_topics(topics)?,
        valid_from: canonical_timestamp(valid_from, "valid_from")?.0,
        valid_until: canonical_timestamp(valid_until, "valid_until")?.0,
    }))
}

fn select_grant<'a>(
    store: &'a crate::registry::Store,
    options: &SignOptions<'_>,
) -> Result<&'a Grant, CliError> {
    if let Some(grant_id) = options.grant_id {
        if !grant_id.starts_with(GRANT_ID_PREFIX) {
            return Err(proto("grant_id", "grant id is invalid"));
        }
        return store
            .grants
            .get(grant_id)
            .ok_or_else(|| policy("grant_unknown", "the grant is not in the local registry"));
    }
    let Some(selector) = build_selector(options)? else {
        return Err(proto(
            "record_selection",
            "either --grant-id or the full grant selector is required",
        ));
    };
    let matches: Vec<&Grant> = store
        .grants
        .values()
        .filter(|grant| selector_matches(grant, &selector))
        .collect();
    match matches.as_slice() {
        [] => Err(policy("grant_unknown", "no registry grant matches the selector")),
        [grant] => Ok(*grant),
        _ => Err(policy(
            "grant_ambiguous",
            "more than one registry grant matches the selector",
        )),
    }
}

fn grant_record(
    store: &crate::registry::Store,
    grant: &Grant,
    options: &SignOptions<'_>,
    now: &str,
    now_ms: i64,
) -> Result<Map<String, Value>, CliError> {
    if grant.to_realm == store.realm {
        return Err(policy(
            "grant_target_local",
            "a cross-realm grant must target another realm",
        ));
    }
    if grant.revoked {
        return Err(policy(
            "grant_revoked",
            "the grant is revoked in the local registry and cannot be signed as valid",
        ));
    }
    let Some(role) = store.roles.get(&grant.from_role) else {
        return Err(policy("role_unknown", "the grant references an unknown local role"));
    };
    let Some(until_ms) = parse_timestamp(&grant.valid_until) else {
        return Err(proto("grant_invalid", "grant.valid_until is not canonical"));
    };
    if now_ms > until_ms {
        return Err(policy(
            "grant_expired",
            "the grant window has already ended; it cannot be signed",
        ));
    }
    let mut topics = grant.topics.clone();
    topics.sort();
    for topic in &topics {
        if !role.topics.contains(topic) {
            return Err(policy(
                "grant_scope_widening",
                "grant widens the local role topic scope",
            ));
        }
    }
    let principal = match options.from_principal {
        None => Value::Null,
        Some(value) if valid_principal(value) => Value::String(value.to_string()),
        Some(_) => return Err(proto("invalid_principal", "--from-principal is invalid")),
    };
    json!({
        "type": "role-grant",
        "v": 0,
        "grant_id": &grant.grant_id,
        "from_realm": &store.realm,
        "to_realm": &grant.to_realm,
        "from_role": &grant.from_role,
        "to_role": &grant.to_role,
        "topics": topics,
        "role_epoch": role.role_epoch,
        "registry_epoch": store.registry_epoch,
        "from_principal": principal,
        "valid_from": &grant.valid_from,
        "valid_until": &grant.valid_until,
        "issued_at": now,
    })
    .as_object()
    .cloned()
    .ok_or_else(|| proto("grant_invalid", "grant record is not an object"))
}

fn revoke_record(
    store: &crate::registry::Store,
    grant: &Grant,
    now_ms: i64,
) -> Result<Map<String, Value>, CliError> {
    if !grant.revoked {
        return Err(policy(
            "grant_not_revoked",
            "the grant has not been revoked in the local registry",
        ));
    }
    let Some(revoked_at) = grant.revoked_at.as_deref() else {
        return Err(policy(
            "grant_not_revoked",
            "the revoked grant has no revoked_at",
        ));
    };
    let Some(revoked_ms) = parse_timestamp(revoked_at) else {
        return Err(proto("revoke_invalid", "grant.revoked_at is not canonical"));
    };
    if revoked_ms > now_ms {
        return Err(policy("revoke_not_yet_valid", "revoked_at is in the future"));
    }
    json!({
        "type": "role-grant-revoke",
        "v": 0,
        "grant_id": &grant.grant_id,
        "from_realm": &store.realm,
        "to_realm": &grant.to_realm,
        "from_role": &grant.from_role,
        "to_role": &grant.to_role,
        "revoked_at": revoked_at,
    })
    .as_object()
    .cloned()
    .ok_or_else(|| proto("revoke_invalid", "revoke record is not an object"))
}

fn sign_record(key: &RikKey, body: &Map<String, Value>) -> Result<Value, CliError> {
    let message = crate::transport::json::jcs(&Value::Object(body.clone()))
        .map_err(|err| proto("record_canonicalization", err.message))?;
    let signature = key.sign(&message);
    let mut record = body.clone();
    record.insert(
        "sig".to_string(),
        json!({
            "alg": "Ed25519",
            "key_id": key.key_id,
            "value": signature,
        }),
    );
    let value = Value::Object(record.clone());
    let invalid = match record.get("type").and_then(Value::as_str) {
        Some("role-grant") => validate_grant_record(&value),
        Some("role-grant-revoke") => validate_revoke_record(&value),
        _ => Some("record shape"),
    };
    if let Some(detail) = invalid {
        return Err(CliError::new(
            "E_INTERNAL",
            "record_invalid",
            format!("signed record is invalid: {detail}"),
        ));
    }
    Ok(value)
}

fn resolve_times(options: &SignOptions<'_>, now_ms: i64) -> Result<String, CliError> {
    let expires_ms = match options.expires_at {
        Some(raw) => {
            let (_, millis) = canonical_timestamp(raw, "expires_at")?;
            if millis < now_ms {
                return Err(proto(
                    "bundle_timestamp",
                    "--expires-at must not be before --now",
                ));
            }
            millis
        }
        None => now_ms.saturating_add(DEFAULT_BUNDLE_TTL_MS),
    };
    if expires_ms.saturating_sub(now_ms) > MAX_BUNDLE_TTL_MS {
        return Err(policy(
            "bundle_timestamp",
            "bundle validity must not exceed 30 days",
        ));
    }
    Ok(format_timestamp(expires_ms))
}

fn resolve_bundle_id(options: &SignOptions<'_>, now_ms: i64) -> Result<String, CliError> {
    match options.bundle_id {
        None => Ok(format!("bundle-{}", new_uuidv7(now_ms))),
        Some(raw) => {
            if !raw
                .strip_prefix("bundle-")
                .is_some_and(crate::transport::json::is_uuidv7)
            {
                return Err(proto("bundle_id", "--bundle-id must be bundle-<uuidv7>"));
            }
            Ok(raw.to_string())
        }
    }
}

/// Build and sign one bundle from the issuer's local registry.
pub fn sign_bundle(options: &SignOptions<'_>) -> Result<Value, CliError> {
    let (now, now_ms) = normalize_time(options.now)?;
    let store = load_registry(options.state_dir).map_err(registry_error)?;
    if !crate::registry::is_realm(options.realm) {
        return Err(proto("realm_invalid", "--realm is not a valid realm"));
    }
    if store.realm != options.realm {
        return Err(denied(
            "registry_realm_mismatch",
            "the local registry realm does not match --realm",
        ));
    }
    let Some(pinned) = options.trust.realm(options.realm) else {
        return Err(denied(
            "bundle_signer_unpinned",
            "the signing realm is not pinned in the trust store",
        ));
    };
    if pinned.rik_key_id != options.key.key_id
        || pinned.rik_pub != options.key.verifying_key().to_bytes()
    {
        return Err(denied(
            "bundle_key_mismatch",
            "the RIK seed does not match the pinned RIK for the realm",
        ));
    }
    let grant = select_grant(&store, options)?;
    if grant.from_realm != store.realm {
        return Err(denied(
            "grant_issuer_not_local",
            "only the local realm authority can sign this grant",
        ));
    }
    let body = match options.kind {
        RecordKind::Grant => grant_record(&store, grant, options, &now, now_ms)?,
        RecordKind::Revoke => revoke_record(&store, grant, now_ms)?,
    };
    let record = sign_record(options.key, &body)?;
    let (grants, revokes) = match options.kind {
        RecordKind::Grant => (vec![record.clone()], Vec::new()),
        RecordKind::Revoke => (Vec::new(), vec![record.clone()]),
    };
    let expires = resolve_times(options, now_ms)?;
    let bundle_id = resolve_bundle_id(options, now_ms)?;

    let mut bundle_body = Map::new();
    bundle_body.insert("format".to_string(), json!(super::BUNDLE_FORMAT));
    bundle_body.insert("bundle_id".to_string(), json!(&bundle_id));
    bundle_body.insert("signer_realm".to_string(), json!(options.realm));
    bundle_body.insert("realm".to_string(), json!(&grant.to_realm));
    bundle_body.insert("created_at".to_string(), json!(&now));
    bundle_body.insert("expires_at".to_string(), json!(&expires));
    bundle_body.insert("grants".to_string(), Value::Array(grants));
    bundle_body.insert("revokes".to_string(), Value::Array(revokes));
    let message = crate::transport::json::jcs(&Value::Object(bundle_body.clone()))
        .map_err(|err| proto("bundle_canonicalization", err.message))?;
    let signature = options.key.sign(&message);
    let mut document = bundle_body;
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
    if !options.dry_run {
        write_atomic(std::path::Path::new(options.out), text.as_bytes())?;
    }
    let digest = Sha256::digest(text.as_bytes());
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    let record_summary = match options.kind {
        RecordKind::Grant => json!([{
            "kind": "grant",
            "grant_id": &grant.grant_id,
            "role_epoch": body.get("role_epoch").cloned().unwrap_or(Value::Null),
            "registry_epoch": body.get("registry_epoch").cloned().unwrap_or(Value::Null),
        }]),
        RecordKind::Revoke => json!([{
            "kind": "revoke",
            "grant_id": &grant.grant_id,
            "revoked_at": body.get("revoked_at").cloned().unwrap_or(Value::Null),
        }]),
    };
    Ok(json!({
        "ok": true,
        "dry_run": options.dry_run,
        "written": !options.dry_run,
        "bundle_id": bundle_id,
        "out": options.out,
        "sha256": hex,
        "signer_realm": store.realm,
        "realm": grant.to_realm,
        "created_at": now,
        "expires_at": expires,
        "counts": {
            "grants": if options.kind == RecordKind::Grant { 1 } else { 0 },
            "revokes": if options.kind == RecordKind::Revoke { 1 } else { 0 },
        },
        "records": record_summary,
    }))
}
