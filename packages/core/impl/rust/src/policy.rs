// policy/1 observe/enforce layer for the Rust implementation.
//
// This module *parses* a declared top-level `policy` object and makes the pure
// decision for `l2.policy.evaluate`; it is not part of the frozen mf/0 wire
// spec, never reads mailbox/role/credential/production state, and does not
// itself touch the registry or the transport. Every input a production broker
// would read is injected through `context`, exactly like Node/Go. The transport
// gate (transport/policy_gate.rs) is the seam that reads the registry store and
// writes the enforcement audit.
//
// Rejection gates R1-R4 (docs/policy-design-20261213.md §2.3) are hard in every
// mode. Authorization decisions (role/epoch/lease/topic/realm) are recorded as
// would-deny in observe mode and enforced in enforce mode; `off` only runs R1-R4
// and is inert otherwise. `ext.policy` and `headers.role_epoch` are never
// authorization inputs.

use std::collections::HashSet;

use serde_json::{json, Map, Value};

pub const POLICY_VERSION: i64 = 1;
pub const POLICY_CAPABILITY: &str = "policy/1";
pub const DEFAULT_POLICY_MODE: &str = "observe";

pub const POLICY_MODES: [&str; 3] = ["off", "observe", "enforce"];
const POLICY_KEYS: [&str; 7] = [
    "v",
    "role",
    "lease_id",
    "role_epoch",
    "registry_epoch",
    "topic_scope",
    "grant_id",
];
const BUILTIN_TOPICS: [&str; 11] = [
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
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Malformed control input; `l2.policy.evaluate` reports these as control errors
/// (E_PROTO/E_UNSUPPORTED), never as structured policy decisions.
#[derive(Debug)]
pub struct PolicyError {
    pub code: &'static str,
    pub message: String,
}

impl PolicyError {
    fn proto(message: impl Into<String>) -> Self {
        Self {
            code: "E_PROTO",
            message: message.into(),
        }
    }
}

struct FormatError {
    code: &'static str,
    reason: &'static str,
}

struct PolicyObject {
    role: String,
    lease_id: String,
    role_epoch: i64,
    registry_epoch: i64,
    topic_scope: Option<Vec<String>>,
    grant_id: Option<String>,
}

/// `l2.policy.info` result. Enforce and the registry/transport wiring are
/// implemented; inbound cross-realm RIK verification is still deferred, so the
/// grant status says so instead of claiming a signature check.
pub fn info() -> Value {
    json!({
        "v": POLICY_VERSION,
        "capability": POLICY_CAPABILITY,
        "modes": POLICY_MODES,
        "default_mode": DEFAULT_POLICY_MODE,
        "enforce": "IMPLEMENTED",
        "grant": "LOCAL_OUTBOUND_ONLY",
        "grant_rik_signature": "NOT_IMPLEMENTED",
        "lease": "CALLER_PROVIDED_VIEW",
        "registry": "STORE_READ_BY_GATE",
        "transport": "WIRED",
        "note": "Rust policy/1 off/observe/enforce: R1-R4 always reject; same-realm role/epoch/lease/topic enforced from the registry store; outbound cross-realm grants use the local store; inbound cross-realm stays fail-closed until RIK-signed grant verification exists",
    })
}

/// Parse `l2.policy.evaluate` payload `{envelope, context}` and evaluate it.
pub fn evaluate(payload: &Value) -> Result<Value, PolicyError> {
    let Some(fields) = payload.as_object() else {
        return Err(PolicyError::proto("payload must be an object"));
    };
    let Some(envelope) = fields.get("envelope") else {
        return Err(PolicyError::proto("payload.envelope is required"));
    };
    if !envelope.is_object() {
        return Err(PolicyError::proto("payload.envelope must be an object"));
    }
    let context = match fields.get("context") {
        None => json!({}),
        Some(value) if value.is_object() => value.clone(),
        Some(_) => return Err(PolicyError::proto("payload.context must be an object")),
    };
    evaluate_values(envelope, &context)
}

fn evaluate_values(envelope: &Value, context: &Value) -> Result<Value, PolicyError> {
    let mode = match context.get("mode") {
        None => DEFAULT_POLICY_MODE.to_string(),
        Some(Value::String(value)) if value == "off" || value == "observe" => value.clone(),
        Some(Value::String(value)) if value == "enforce" => value.clone(),
        Some(_) => {
            return Err(PolicyError::proto(
                "context.mode must be off, observe or enforce",
            ));
        }
    };
    let direction = match context.get("direction") {
        None => "receive".to_string(),
        Some(Value::String(value)) if value == "receive" || value == "send" => value.clone(),
        Some(_) => {
            return Err(PolicyError::proto(
                "context.direction must be receive or send",
            ));
        }
    };

    let envelope_obj = envelope.as_object().expect("checked by evaluate");
    let Some(from) = envelope_obj.get("from").and_then(Value::as_object) else {
        return Err(PolicyError::proto(
            "envelope.from/to are required for policy evaluation",
        ));
    };
    let Some(to) = envelope_obj.get("to").and_then(Value::as_object) else {
        return Err(PolicyError::proto(
            "envelope.from/to are required for policy evaluation",
        ));
    };
    let (Some(from_realm), Some(from_id), Some(to_realm), Some(to_kind)) = (
        from.get("realm").and_then(Value::as_str),
        from.get("id").and_then(Value::as_str),
        to.get("realm").and_then(Value::as_str),
        to.get("kind").and_then(Value::as_str),
    ) else {
        return Err(PolicyError::proto(
            "envelope.from/to are required for policy evaluation",
        ));
    };

    let mut checks = empty_checks();
    let mut audit: Vec<Value> = Vec::new();
    let peer = context.get("peer").and_then(Value::as_object);
    let peer_caps = string_set(peer.and_then(|p| p.get("capabilities")));
    let pinned_caps = string_set(peer.and_then(|p| p.get("required_capabilities")));
    let cross_realm = from_realm != to_realm;
    let role_addressed = to_kind == "role";

    // Non-authorization inputs are surfaced for audit and then ignored: v0 says
    // unknown/extra material must never authorize, and the design names these
    // two explicitly.
    if let Some(ext) = envelope_obj.get("ext").and_then(Value::as_object) {
        if ext.contains_key("policy") {
            audit.push(json!({"kind": "ignored-authz-input", "source": "ext.policy"}));
        }
    }
    if let Some(headers) = envelope_obj.get("headers").and_then(Value::as_object) {
        if headers.contains_key("role_epoch") {
            audit.push(json!({"kind": "ignored-authz-input", "source": "headers.role_epoch"}));
        }
    }

    let policy_present = envelope_obj.contains_key("policy");
    checks.insert("policy_present".to_string(), json!(policy_present));
    let policy = if policy_present {
        match parse_policy_object(&envelope_obj["policy"]) {
            Ok(parsed) => {
                checks.insert("version".to_string(), json!("v1"));
                Some(parsed)
            }
            Err(err) => {
                let version = if err.code == "E_UNSUPPORTED" {
                    "unsupported"
                } else {
                    "invalid"
                };
                checks.insert("version".to_string(), json!(version));
                return Ok(decide(
                    &mode,
                    Some(err.code),
                    Some(err.reason),
                    checks,
                    audit,
                    true,
                    false,
                ));
            }
        }
    } else {
        None
    };

    // R2 capability gate: a declared policy field is not honoured by an endpoint
    // whose peer never declared policy/1.
    if policy_present {
        if !peer_caps.contains(POLICY_CAPABILITY) {
            checks.insert("capability".to_string(), json!("missing"));
            return Ok(decide(
                &mode,
                Some("E_UNSUPPORTED"),
                Some("peer_capability_missing"),
                checks,
                audit,
                true,
                false,
            ));
        }
        checks.insert("capability".to_string(), json!("ok"));
    }

    // R3 pinned-capability gate: a bound peer that requires policy/1 is never
    // temporarily downgraded.
    if pinned_caps.contains(POLICY_CAPABILITY) && !peer_caps.contains(POLICY_CAPABILITY) {
        checks.insert("capability".to_string(), json!("pinned_missing"));
        return Ok(decide(
            &mode,
            Some("E_POLICY"),
            Some("peer_pinned_capability_missing"),
            checks,
            audit,
            true,
            false,
        ));
    }

    // R4 send-side gate: never hand a role-addressed or cross-realm envelope to
    // a v0-only target in the hope that it ignores the policy field.
    if direction == "send"
        && (role_addressed || cross_realm)
        && !peer_caps.contains(POLICY_CAPABILITY)
    {
        checks.insert("capability".to_string(), json!("send_target_missing"));
        return Ok(decide(
            &mode,
            Some("E_UNSUPPORTED"),
            Some("send_target_capability_missing"),
            checks,
            audit,
            true,
            false,
        ));
    }

    if mode == "off" {
        audit.push(json!({"kind": "mode-off"}));
        return Ok(decide(&mode, None, None, checks, audit, false, false));
    }

    // Role addressing needs the realm registry even without a policy claim. An
    // explicitly unavailable registry is fail-closed, never fail-open.
    if role_addressed {
        if let Some(registry) = context.get("registry").and_then(Value::as_object) {
            if registry.get("available") == Some(&Value::Bool(false)) {
                checks.insert("registry".to_string(), json!("unavailable"));
                return Ok(decide(
                    &mode,
                    Some("E_UNAVAILABLE"),
                    Some("registry_unavailable"),
                    checks,
                    audit,
                    true,
                    true,
                ));
            }
        }
    }

    // No declared policy: role addressing and cross-realm delivery default-deny.
    let Some(policy) = policy else {
        if role_addressed {
            checks.insert("role".to_string(), json!("policy_missing"));
            return Ok(decide(
                &mode,
                Some("E_ROLE_FORBIDDEN"),
                Some("role_policy_missing"),
                checks,
                audit,
                false,
                false,
            ));
        }
        if cross_realm {
            checks.insert("realm".to_string(), json!("cross_realm_no_grant"));
            return Ok(decide(
                &mode,
                Some("E_REALM_DENIED"),
                Some("cross_realm_no_grant"),
                checks,
                audit,
                false,
                false,
            ));
        }
        let topic = envelope_obj
            .get("topic")
            .and_then(Value::as_str)
            .unwrap_or("");
        if topic.starts_with("x-") {
            checks.insert("topic".to_string(), json!("custom_topic_no_scope"));
            return Ok(decide(
                &mode,
                Some("E_POLICY"),
                Some("custom_topic_requires_scope"),
                checks,
                audit,
                false,
                false,
            ));
        }
        checks.insert("realm".to_string(), json!("same_realm"));
        checks.insert("topic".to_string(), json!("builtin"));
        return Ok(decide(&mode, None, None, checks, audit, false, false));
    };

    // A role claim can only be proven against the realm that issued it. Grants
    // are deferred in this slice: every cross-realm delivery is would-deny, and
    // a caller-supplied `context.grant` is deliberately ignored (the evaluator
    // never trusts `grant_id` on its own).
    let Some(local_realm) = context.get("local_realm").and_then(Value::as_str) else {
        checks.insert("realm".to_string(), json!("local_realm_missing"));
        return Ok(decide(
            &mode,
            Some("E_POLICY"),
            Some("local_realm_missing"),
            checks,
            audit,
            true,
            false,
        ));
    };
    if !valid_realm(local_realm) {
        checks.insert("realm".to_string(), json!("local_realm_missing"));
        return Ok(decide(
            &mode,
            Some("E_POLICY"),
            Some("local_realm_missing"),
            checks,
            audit,
            true,
            false,
        ));
    }
    if cross_realm {
        if direction == "receive" {
            if from_realm == local_realm {
                checks.insert("realm".to_string(), json!("foreign_realm"));
                return Ok(decide(
                    &mode,
                    Some("E_REALM_DENIED"),
                    Some("sender_realm_not_local"),
                    checks,
                    audit,
                    false,
                    false,
                ));
            }
            // Inbound cross-realm material can only be authorized by a grant
            // verified against the sending realm's pinned RIK. The RIK verifier
            // is a later slice, so a caller-supplied grant is the only trusted
            // input here; without one the delivery stays denied (fail-closed).
            let Some(grant) = context.get("grant").and_then(Value::as_object) else {
                if policy.grant_id.is_none() {
                    checks.insert("realm".to_string(), json!("foreign_realm"));
                    return Ok(decide(
                        &mode,
                        Some("E_REALM_DENIED"),
                        Some("sender_realm_not_local"),
                        checks,
                        audit,
                        false,
                        false,
                    ));
                }
                checks.insert("realm".to_string(), json!("cross_realm_grant_required"));
                return Ok(decide(
                    &mode,
                    Some("E_REALM_DENIED"),
                    Some("grant_unchecked"),
                    checks,
                    audit,
                    false,
                    false,
                ));
            };
            if grant.get("allowed") != Some(&Value::Bool(true)) {
                checks.insert("realm".to_string(), json!("cross_realm_grant_denied"));
                let code = grant.get("code").and_then(Value::as_str).unwrap_or("E_REALM_DENIED");
                let reason = grant
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("grant_denied");
                return Ok(decide(
                    &mode,
                    Some(code),
                    Some(reason),
                    checks,
                    audit,
                    false,
                    false,
                ));
            }
            checks.insert("realm".to_string(), json!("cross_realm_granted"));
            return Ok(decide(&mode, None, None, checks, audit, false, false));
        }
        // Outbound (send): only this realm may sign messages it sends.
        if from_realm != local_realm {
            checks.insert("realm".to_string(), json!("foreign_realm"));
            return Ok(decide(
                &mode,
                Some("E_REALM_DENIED"),
                Some("sender_realm_not_local"),
                checks,
                audit,
                false,
                false,
            ));
        }
        // The grant is resolved by the caller from the local grant store and
        // passed as a decision; `grant_id` alone never authorizes.
        let Some(grant) = context.get("grant").and_then(Value::as_object) else {
            checks.insert("realm".to_string(), json!("cross_realm_grant_required"));
            let reason = if policy.grant_id.is_none() {
                "grant_missing"
            } else {
                "grant_unchecked"
            };
            return Ok(decide(
                &mode,
                Some("E_REALM_DENIED"),
                Some(reason),
                checks,
                audit,
                false,
                false,
            ));
        };
        if grant.get("allowed") != Some(&Value::Bool(true)) {
            checks.insert("realm".to_string(), json!("cross_realm_grant_denied"));
            let code = grant.get("code").and_then(Value::as_str).unwrap_or("E_REALM_DENIED");
            let reason = grant
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("grant_denied");
            return Ok(decide(
                &mode,
                Some(code),
                Some(reason),
                checks,
                audit,
                false,
                false,
            ));
        }
        checks.insert("realm".to_string(), json!("cross_realm_granted"));
        return Ok(decide(&mode, None, None, checks, audit, false, false));
    }
    if from_realm != local_realm {
        checks.insert("realm".to_string(), json!("foreign_realm"));
        return Ok(decide(
            &mode,
            Some("E_REALM_DENIED"),
            Some("sender_realm_not_local"),
            checks,
            audit,
            false,
            false,
        ));
    }
    checks.insert("realm".to_string(), json!("same_realm"));

    let Some(registry) = context.get("registry").and_then(Value::as_object) else {
        checks.insert("registry".to_string(), json!("unavailable"));
        return Ok(decide(
            &mode,
            Some("E_UNAVAILABLE"),
            Some("registry_unavailable"),
            checks,
            audit,
            true,
            true,
        ));
    };
    if registry.get("available") != Some(&Value::Bool(true)) {
        checks.insert("registry".to_string(), json!("unavailable"));
        return Ok(decide(
            &mode,
            Some("E_UNAVAILABLE"),
            Some("registry_unavailable"),
            checks,
            audit,
            true,
            true,
        ));
    }
    checks.insert("registry".to_string(), json!("available"));
    let Some(registry_epoch) = registry.get("registry_epoch").and_then(safe_integer) else {
        checks.insert("registry".to_string(), json!("epoch_missing"));
        return Ok(decide(
            &mode,
            Some("E_UNAVAILABLE"),
            Some("registry_epoch_missing"),
            checks,
            audit,
            true,
            true,
        ));
    };
    if registry_epoch < 1 {
        checks.insert("registry".to_string(), json!("epoch_missing"));
        return Ok(decide(
            &mode,
            Some("E_UNAVAILABLE"),
            Some("registry_epoch_missing"),
            checks,
            audit,
            true,
            true,
        ));
    }

    let roles = registry.get("roles").and_then(Value::as_object);
    let record = roles
        .and_then(|roles| roles.get(&policy.role))
        .and_then(Value::as_object);
    let bound = record
        .and_then(|record| record.get("holder"))
        .and_then(Value::as_str)
        == Some(from_id);
    if !bound {
        checks.insert("role".to_string(), json!("not_bound"));
        return Ok(decide(
            &mode,
            Some("E_ROLE_FORBIDDEN"),
            Some("role_not_bound"),
            checks,
            audit,
            false,
            false,
        ));
    }
    checks.insert("role".to_string(), json!("ok"));
    let record = record.expect("bound implies a record");

    if record.get("role_epoch").and_then(safe_integer) != Some(policy.role_epoch) {
        checks.insert("epoch".to_string(), json!("role_epoch_stale"));
        return Ok(decide(
            &mode,
            Some("E_FENCE_STALE"),
            Some("role_epoch_stale"),
            checks,
            audit,
            false,
            false,
        ));
    }
    if registry_epoch != policy.registry_epoch {
        checks.insert("epoch".to_string(), json!("registry_epoch_stale"));
        return Ok(decide(
            &mode,
            Some("E_FENCE_STALE"),
            Some("registry_epoch_stale"),
            checks,
            audit,
            false,
            false,
        ));
    }
    checks.insert("epoch".to_string(), json!("ok"));

    // Lease acquisition/TTL bookkeeping is deferred; when the caller's view
    // exposes a bound lease/expiry, enforce that binding (fail-closed).
    if let Some(lease_id) = record.get("lease_id") {
        if lease_id.as_str() != Some(policy.lease_id.as_str()) {
            checks.insert("lease".to_string(), json!("lease_mismatch"));
            return Ok(decide(
                &mode,
                Some("E_LEASE_EXPIRED"),
                Some("lease_mismatch"),
                checks,
                audit,
                false,
                false,
            ));
        }
    }
    if let Some(expiry) = record.get("lease_expires_at") {
        let expired = match expiry.as_str().and_then(parse_rfc3339_ms) {
            None => true,
            Some(expiry_ms) => match context.get("now") {
                None => now_ms().is_none_or(|now| now >= expiry_ms),
                Some(now_value) => match now_value.as_str().and_then(parse_rfc3339_ms) {
                    None => true,
                    Some(now) => now >= expiry_ms,
                },
            },
        };
        if expired {
            checks.insert("lease".to_string(), json!("lease_expired"));
            return Ok(decide(
                &mode,
                Some("E_LEASE_EXPIRED"),
                Some("lease_expired"),
                checks,
                audit,
                false,
                false,
            ));
        }
    }
    checks.insert("lease".to_string(), json!("ok"));

    let topic = envelope_obj
        .get("topic")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !valid_topic(topic) {
        checks.insert("topic".to_string(), json!("invalid"));
        return Ok(decide(
            &mode,
            Some("E_POLICY"),
            Some("invalid_topic"),
            checks,
            audit,
            false,
            false,
        ));
    }
    let mut role_topics: Vec<&str> = Vec::new();
    if let Some(topics) = record.get("topics").and_then(Value::as_array) {
        for item in topics {
            let Some(item) = item.as_str() else {
                checks.insert("topic".to_string(), json!("registry_scope_invalid"));
                return Ok(decide(
                    &mode,
                    Some("E_POLICY"),
                    Some("registry_scope_invalid"),
                    checks,
                    audit,
                    true,
                    false,
                ));
            };
            if !valid_topic(item) {
                checks.insert("topic".to_string(), json!("registry_scope_invalid"));
                return Ok(decide(
                    &mode,
                    Some("E_POLICY"),
                    Some("registry_scope_invalid"),
                    checks,
                    audit,
                    true,
                    false,
                ));
            }
            role_topics.push(item);
        }
    }
    let effective: Vec<&str> = match &policy.topic_scope {
        None => role_topics.clone(),
        Some(scope) => role_topics
            .iter()
            .copied()
            .filter(|topic| scope.iter().any(|scoped| scoped == topic))
            .collect(),
    };
    if !effective.contains(&topic) {
        checks.insert("topic".to_string(), json!("denied"));
        return Ok(decide(
            &mode,
            Some("E_ROLE_FORBIDDEN"),
            Some("topic_scope_denied"),
            checks,
            audit,
            false,
            false,
        ));
    }
    checks.insert("topic".to_string(), json!("ok"));

    // Delivery-time recheck of revocation (the caller re-runs the evaluator at
    // accept and deliver; revoke is sticky in the caller's view).
    if record.get("revoked") == Some(&Value::Bool(true)) {
        return Ok(decide(
            &mode,
            Some("E_POLICY"),
            Some("role_revoked"),
            checks,
            audit,
            false,
            false,
        ));
    }

    Ok(decide(&mode, None, None, checks, audit, false, false))
}

fn empty_checks() -> Map<String, Value> {
    let mut checks = Map::new();
    for (key, value) in [
        ("policy_present", json!(false)),
        ("version", json!("not_present")),
        ("capability", json!("not_checked")),
        ("role", json!("not_checked")),
        ("epoch", json!("not_checked")),
        ("lease", json!("not_checked")),
        ("topic", json!("not_checked")),
        ("realm", json!("not_checked")),
        ("registry", json!("not_checked")),
    ] {
        checks.insert(key.to_string(), value);
    }
    checks
}

#[allow(clippy::too_many_arguments)]
fn decide(
    mode: &str,
    code: Option<&str>,
    reason: Option<&str>,
    checks: Map<String, Value>,
    mut audit: Vec<Value>,
    hard: bool,
    retryable: bool,
) -> Value {
    // Hard failures (R1-R4, malformed policy, registry unavailable) deny in
    // every mode. Authorization failures deny only in enforce mode, which this
    // slice does not implement; observe records them as would-deny.
    let enforced = code.is_some() && (hard || mode == "enforce");
    if let (Some(code), Some(reason)) = (code, reason) {
        audit.push(json!({
            "kind": if enforced { "deny" } else { "would-deny" },
            "code": code,
            "reason": reason,
        }));
    }
    if code.is_none() {
        return json!({
            "policy": POLICY_VERSION,
            "mode": mode,
            "decision": "allow",
            "allowed": true,
            "code": Value::Null,
            "retryable": false,
            "detail": Value::Null,
            "checks": checks,
            "audit": audit,
        });
    }
    json!({
        "policy": POLICY_VERSION,
        "mode": mode,
        "decision": if enforced { "deny" } else { "would-deny" },
        "allowed": !enforced,
        "code": code,
        "retryable": retryable,
        "detail": {"reason": reason},
        "checks": checks,
        "audit": audit,
    })
}

fn parse_policy_object(raw: &Value) -> Result<PolicyObject, FormatError> {
    let Some(obj) = raw.as_object() else {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "policy_not_an_object",
        });
    };
    // R1: the version gate runs before every other field so unknown future
    // policy semantics cannot be partially interpreted.
    let Some(version) = obj.get("v") else {
        return Err(FormatError {
            code: "E_UNSUPPORTED",
            reason: "policy_version_missing",
        });
    };
    if safe_integer(version) != Some(POLICY_VERSION) {
        return Err(FormatError {
            code: "E_UNSUPPORTED",
            reason: "policy_version_unsupported",
        });
    }
    for key in obj.keys() {
        if !POLICY_KEYS.contains(&key.as_str()) {
            return Err(FormatError {
                code: "E_POLICY",
                reason: "unknown_policy_field",
            });
        }
    }
    let Some(role) = obj.get("role").and_then(Value::as_str) else {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "invalid_policy_role",
        });
    };
    if !valid_role_name(role) {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "invalid_policy_role",
        });
    }
    let Some(lease_id) = obj.get("lease_id").and_then(Value::as_str) else {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "invalid_lease_id",
        });
    };
    if !valid_prefixed_uuid(lease_id, "lease-") {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "invalid_lease_id",
        });
    }
    let Some(role_epoch) = obj.get("role_epoch").and_then(safe_integer) else {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "invalid_role_epoch",
        });
    };
    if role_epoch < 1 {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "invalid_role_epoch",
        });
    }
    let Some(registry_epoch) = obj.get("registry_epoch").and_then(safe_integer) else {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "invalid_registry_epoch",
        });
    };
    if registry_epoch < 1 {
        return Err(FormatError {
            code: "E_POLICY",
            reason: "invalid_registry_epoch",
        });
    }
    let topic_scope = if let Some(raw_scope) = obj.get("topic_scope") {
        let Some(items) = raw_scope.as_array() else {
            return Err(FormatError {
                code: "E_POLICY",
                reason: "invalid_topic_scope",
            });
        };
        if items.len() > 64 {
            return Err(FormatError {
                code: "E_POLICY",
                reason: "invalid_topic_scope",
            });
        }
        let mut seen = HashSet::new();
        let mut scope = Vec::with_capacity(items.len());
        for item in items {
            let Some(topic) = item.as_str() else {
                return Err(FormatError {
                    code: "E_POLICY",
                    reason: "invalid_topic_scope",
                });
            };
            // No wildcards in v1: only exact built-in or x-<vendor>-<name>.
            if !valid_topic(topic) || !seen.insert(topic.to_string()) {
                return Err(FormatError {
                    code: "E_POLICY",
                    reason: "invalid_topic_scope",
                });
            }
            scope.push(topic.to_string());
        }
        Some(scope)
    } else {
        None
    };
    let grant_id = match obj.get("grant_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if valid_prefixed_uuid(value, "grant-") => Some(value.clone()),
        Some(_) => {
            return Err(FormatError {
                code: "E_POLICY",
                reason: "invalid_grant_id",
            });
        }
    };
    Ok(PolicyObject {
        role: role.to_string(),
        lease_id: lease_id.to_string(),
        role_epoch,
        registry_epoch,
        topic_scope,
        grant_id,
    })
}

fn string_set(value: Option<&Value>) -> HashSet<String> {
    let mut set = HashSet::new();
    if let Some(items) = value.and_then(Value::as_array) {
        for item in items {
            if let Some(text) = item.as_str() {
                set.insert(text.to_string());
            }
        }
    }
    set
}

fn safe_integer(value: &Value) -> Option<i64> {
    let number = value.as_number()?;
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

fn valid_role_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(2..=32).contains(&bytes.len()) {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn valid_realm(value: &str) -> bool {
    let bytes = value.as_bytes();
    if !(3..=32).contains(&bytes.len()) {
        return false;
    }
    bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn valid_prefixed_uuid(value: &str, prefix: &str) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() != 5 {
        return false;
    }
    let lengths = [8usize, 4, 4, 4, 12];
    parts.iter().zip(lengths).all(|(part, length)| {
        part.len() == length
            && part
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn valid_topic(value: &str) -> bool {
    BUILTIN_TOPICS.contains(&value) || valid_custom_topic(value)
}

fn valid_custom_topic(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("x-") else {
        return false;
    };
    let Some((vendor, name)) = rest.split_once('-') else {
        return false;
    };
    if vendor.is_empty()
        || !vendor
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    {
        return false;
    }
    !name.is_empty()
        && name.len() <= 48
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
        })
}

fn parse_rfc3339_ms(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let year = parse_digits(&bytes[0..4])? as i64;
    if bytes[4] != b'-' {
        return None;
    }
    let month = parse_digits(&bytes[5..7])? as i64;
    if bytes[7] != b'-' {
        return None;
    }
    let day = parse_digits(&bytes[8..10])? as i64;
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return None;
    }
    let hour = parse_digits(&bytes[11..13])? as i64;
    if bytes[13] != b':' {
        return None;
    }
    let minute = parse_digits(&bytes[14..16])? as i64;
    if bytes[16] != b':' {
        return None;
    }
    let second = parse_digits(&bytes[17..19])? as i64;
    let mut index = 19;
    let mut millis = 0i64;
    if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return None;
        }
        let digits = &bytes[start..index];
        for (position, digit) in digits.iter().take(3).enumerate() {
            millis += (digit - b'0') as i64 * 10i64.pow(2 - position as u32);
        }
    }
    let offset_minutes = match bytes.get(index) {
        Some(b'Z') | Some(b'z') => {
            index += 1;
            0i64
        }
        Some(&sign @ (b'+' | b'-')) => {
            index += 1;
            if index + 5 > bytes.len() {
                return None;
            }
            let offset_hour = parse_digits(&bytes[index..index + 2])? as i64;
            if bytes[index + 2] != b':' {
                return None;
            }
            let offset_minute = parse_digits(&bytes[index + 3..index + 5])? as i64;
            index += 5;
            let total = offset_hour * 60 + offset_minute;
            if sign == b'+' {
                total
            } else {
                -total
            }
        }
        _ => return None,
    };
    if index != bytes.len() {
        return None;
    }
    if !(1..=12).contains(&month) || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(
        ((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + millis)
            - offset_minutes * 60_000,
    )
}

fn parse_digits(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut value = 0u32;
    for byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value * 10 + (byte - b'0') as u32;
    }
    Some(value)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

// Howard Hinnant's days_from_civil: days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn now_ms() -> Option<i64> {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    const SENDER: &str = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
    const LEASE: &str = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
    const GRANT: &str = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
    const NOW: &str = "2026-12-13T04:00:00.000Z";

    fn policy(overrides: Value) -> Value {
        let mut value = json!({
            "v": 1,
            "role": "main",
            "lease_id": LEASE,
            "role_epoch": 7,
            "registry_epoch": 12,
            "topic_scope": ["task", "info"],
            "grant_id": Value::Null,
        });
        if let Some(overrides) = overrides.as_object() {
            for (key, item) in overrides {
                value[key.as_str()] = item.clone();
            }
        }
        value
    }

    fn envelope(policy_value: Option<Value>) -> Value {
        let mut value = json!({
            "v": 0,
            "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
            "from": {"realm": "win-a", "kind": "session", "id": SENDER, "key_id": "key-a"},
            "to": {"realm": "win-a", "kind": "role", "id": "main"},
            "topic": "task",
            "body": "anchor",
            "body_type": "text/plain",
            "seq": 1,
            "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
        });
        if let Some(policy_value) = policy_value {
            value["policy"] = policy_value;
        }
        value
    }

    fn role(overrides: Value) -> Value {
        let mut value = json!({
            "holder": SENDER,
            "role_epoch": 7,
            "lease_id": LEASE,
            "lease_expires_at": "2026-12-13T04:01:00.000Z",
            "topics": ["task", "info"],
            "revoked": false,
        });
        if let Some(overrides) = overrides.as_object() {
            for (key, item) in overrides {
                value[key.as_str()] = item.clone();
            }
        }
        value
    }

    fn context(overrides: Value) -> Value {
        let mut value = json!({
            "mode": "observe",
            "direction": "receive",
            "local_realm": "win-a",
            "now": NOW,
            "peer": {"capabilities": ["policy/1"], "required_capabilities": []},
            "registry": {"available": true, "registry_epoch": 12, "roles": {"main": role(json!({}))}},
        });
        if let Some(overrides) = overrides.as_object() {
            for (key, item) in overrides {
                value[key.as_str()] = item.clone();
            }
        }
        value
    }

    fn run(env: Value, ctx: Value) -> Value {
        evaluate(&json!({"envelope": env, "context": ctx})).expect("evaluation should return a decision")
    }

    fn code(result: &Value) -> Option<&str> {
        result.get("code").and_then(Value::as_str)
    }

    #[test]
    fn valid_same_realm_observes_allow() {
        let result = run(envelope(Some(policy(json!({})))), context(json!({})));
        assert_eq!(result["decision"], "allow");
        assert_eq!(result["allowed"], true);
        assert_eq!(result["checks"]["role"], "ok");
        assert_eq!(result["checks"]["epoch"], "ok");
        assert_eq!(result["checks"]["lease"], "ok");
        assert_eq!(result["checks"]["topic"], "ok");
        assert_eq!(result["checks"]["realm"], "same_realm");
        assert_eq!(result["audit"], json!([]));
    }

    #[test]
    fn off_is_inert_even_for_forged_role() {
        let forged = json!({"from": {"realm": "win-a", "kind": "session", "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99", "key_id": "key-a"}});
        let mut env = envelope(Some(policy(json!({}))));
        env["from"] = forged["from"].clone();
        let result = run(env, context(json!({"mode": "off"})));
        assert_eq!(result["decision"], "allow");
        assert_eq!(result["checks"]["role"], "not_checked");
        assert_eq!(result["audit"][0]["kind"], "mode-off");
    }

    #[test]
    fn missing_policy_role_is_would_deny() {
        let result = run(envelope(None), context(json!({})));
        assert_eq!(result["decision"], "would-deny");
        assert_eq!(result["allowed"], true);
        assert_eq!(code(&result), Some("E_ROLE_FORBIDDEN"));
        assert_eq!(result["detail"]["reason"], "role_policy_missing");
        assert_eq!(result["checks"]["role"], "policy_missing");
    }

    #[test]
    fn version_gate_is_hard_in_off_and_observe() {
        for mode in ["off", "observe"] {
            let mut missing = policy(json!({}));
            missing.as_object_mut().unwrap().remove("v");
            let result = run(envelope(Some(missing)), context(json!({"mode": mode})));
            assert_eq!(result["decision"], "deny");
            assert_eq!(result["allowed"], false);
            assert_eq!(code(&result), Some("E_UNSUPPORTED"));
            assert_eq!(result["detail"]["reason"], "policy_version_missing");
            assert_eq!(result["checks"]["version"], "unsupported");
        }
        let result = run(
            envelope(Some(policy(json!({"v": 2})))),
            context(json!({})),
        );
        assert_eq!(result["decision"], "deny");
        assert_eq!(result["detail"]["reason"], "policy_version_unsupported");
        let result = run(
            envelope(Some(policy(json!({"v": "1"})))),
            context(json!({})),
        );
        assert_eq!(result["decision"], "deny");
        assert_eq!(code(&result), Some("E_UNSUPPORTED"));
    }

    #[test]
    fn malformed_policy_is_hard_e_policy() {
        let oversized_scope: Vec<String> = (0..65).map(|i| format!("x-vendor-{i}")).collect();
        let cases = [
            (Value::Null, "policy_not_an_object"),
            (policy(json!({"role": "Main"})), "invalid_policy_role"),
            (policy(json!({"role": ""})), "invalid_policy_role"),
            (policy(json!({"lease_id": "lease-X"})), "invalid_lease_id"),
            (policy(json!({"role_epoch": 0})), "invalid_role_epoch"),
            (policy(json!({"role_epoch": 1.5})), "invalid_role_epoch"),
            (policy(json!({"role_epoch": i64::MIN})), "invalid_role_epoch"),
            (policy(json!({"registry_epoch": u64::MAX})), "invalid_registry_epoch"),
            (policy(json!({"registry_epoch": -1})), "invalid_registry_epoch"),
            (policy(json!({"unexpected": true})), "unknown_policy_field"),
            (policy(json!({"topic_scope": ["*"]})), "invalid_topic_scope"),
            (policy(json!({"topic_scope": ["task", "task"]})), "invalid_topic_scope"),
            (policy(json!({"topic_scope": null})), "invalid_topic_scope"),
            (policy(json!({"topic_scope": oversized_scope})), "invalid_topic_scope"),
            (policy(json!({"grant_id": "grant-xyz"})), "invalid_grant_id"),
            (policy(json!({"grant_id": 7})), "invalid_grant_id"),
        ];
        for (value, reason) in cases {
            let result = run(envelope(Some(value)), context(json!({})));
            assert_eq!(result["decision"], "deny", "case {reason}");
            assert_eq!(result["allowed"], false, "case {reason}");
            assert_eq!(code(&result), Some("E_POLICY"), "case {reason}");
            assert_eq!(result["detail"]["reason"], reason, "case {reason}");
        }
    }

    #[test]
    fn valid_optional_fields_are_accepted() {
        let result = run(
            envelope(Some(policy(json!({"topic_scope": ["task"], "grant_id": GRANT})))),
            context(json!({})),
        );
        assert_eq!(result["decision"], "allow");
        assert_eq!(result["checks"]["version"], "v1");
    }

    #[test]
    fn capability_gates_r2_r3_r4_are_hard() {
        // R2: policy present but the peer never declared policy/1.
        let result = run(
            envelope(Some(policy(json!({})))),
            context(json!({"peer": {"capabilities": [], "required_capabilities": []}})),
        );
        assert_eq!(result["decision"], "deny");
        assert_eq!(code(&result), Some("E_UNSUPPORTED"));
        assert_eq!(result["detail"]["reason"], "peer_capability_missing");
        assert_eq!(result["checks"]["capability"], "missing");

        // R3: pinned peer requires policy/1 but the peer does not declare it.
        let result = run(
            envelope(None),
            context(json!({"peer": {"capabilities": [], "required_capabilities": ["policy/1"]}})),
        );
        assert_eq!(result["decision"], "deny");
        assert_eq!(code(&result), Some("E_POLICY"));
        assert_eq!(result["detail"]["reason"], "peer_pinned_capability_missing");
        assert_eq!(result["checks"]["capability"], "pinned_missing");

        // R4: send role-addressed to a v0-only peer.
        let result = run(
            envelope(None),
            context(json!({
                "direction": "send",
                "peer": {"capabilities": [], "required_capabilities": []}
            })),
        );
        assert_eq!(result["decision"], "deny");
        assert_eq!(code(&result), Some("E_UNSUPPORTED"));
        assert_eq!(result["detail"]["reason"], "send_target_capability_missing");
        assert_eq!(result["checks"]["capability"], "send_target_missing");
    }

    #[test]
    fn forged_role_is_would_deny_in_observe() {
        let mut env = envelope(Some(policy(json!({}))));
        env["from"]["id"] = json!("session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99");
        let result = run(env, context(json!({})));
        assert_eq!(result["decision"], "would-deny");
        assert_eq!(result["allowed"], true);
        assert_eq!(code(&result), Some("E_ROLE_FORBIDDEN"));
        assert_eq!(result["detail"]["reason"], "role_not_bound");
        assert!(!result.to_string().contains("0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99"));
    }

    #[test]
    fn epoch_and_lease_mismatches_are_would_deny() {
        let result = run(
            envelope(Some(policy(json!({"role_epoch": 8})))),
            context(json!({})),
        );
        assert_eq!(code(&result), Some("E_FENCE_STALE"));
        assert_eq!(result["detail"]["reason"], "role_epoch_stale");

        let result = run(
            envelope(Some(policy(json!({"registry_epoch": 13})))),
            context(json!({})),
        );
        assert_eq!(code(&result), Some("E_FENCE_STALE"));
        assert_eq!(result["detail"]["reason"], "registry_epoch_stale");

        let result = run(
            envelope(Some(policy(json!({"lease_id": "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71"})))),
            context(json!({})),
        );
        assert_eq!(code(&result), Some("E_LEASE_EXPIRED"));
        assert_eq!(result["detail"]["reason"], "lease_mismatch");

        let result = run(
            envelope(Some(policy(json!({})))),
            context(json!({"now": "2026-12-13T04:02:00.000Z"})),
        );
        assert_eq!(code(&result), Some("E_LEASE_EXPIRED"));
        assert_eq!(result["detail"]["reason"], "lease_expired");
    }

    #[test]
    fn topic_scope_and_registry_views() {
        let result = run(
            envelope(Some(policy(json!({"topic_scope": ["info"]})))),
            context(json!({})),
        );
        assert_eq!(code(&result), Some("E_ROLE_FORBIDDEN"));
        assert_eq!(result["detail"]["reason"], "topic_scope_denied");

        let result = run(
            envelope(Some(policy(json!({})))),
            context(json!({"registry": {"available": false, "registry_epoch": 12, "roles": {}}})),
        );
        assert_eq!(result["decision"], "deny");
        assert_eq!(code(&result), Some("E_UNAVAILABLE"));
        assert_eq!(result["retryable"], true);

        let result = run(
            envelope(Some(policy(json!({})))),
            context(json!({"registry": {"available": true, "registry_epoch": 12, "roles": {"main": role(json!({"topics": ["*"]}))}}})),
        );
        assert_eq!(result["decision"], "deny");
        assert_eq!(code(&result), Some("E_POLICY"));
        assert_eq!(result["detail"]["reason"], "registry_scope_invalid");
    }

    #[test]
    fn cross_realm_is_would_deny_and_grants_are_deferred() {
        let mut env = envelope(Some(policy(json!({"grant_id": GRANT}))));
        env["from"]["realm"] = json!("win-b");
        let result = run(env, context(json!({})));
        assert_eq!(result["decision"], "would-deny");
        assert_eq!(code(&result), Some("E_REALM_DENIED"));
        assert_eq!(result["detail"]["reason"], "grant_unchecked");
    }

    #[test]
    fn enforce_blocks_forged_role_and_accepts_the_bound_holder() {
        let forged = {
            let mut env = envelope(Some(policy(json!({}))));
            env["from"]["id"] = json!("session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99");
            env
        };
        let result = run(forged, context(json!({"mode": "enforce"})));
        assert_eq!(result["decision"], "deny");
        assert_eq!(result["allowed"], false);
        assert_eq!(code(&result), Some("E_ROLE_FORBIDDEN"));
        assert_eq!(result["detail"]["reason"], "role_not_bound");

        let allowed = run(envelope(Some(policy(json!({})))), context(json!({"mode": "enforce"})));
        assert_eq!(allowed["decision"], "allow");
        assert_eq!(allowed["allowed"], true);
    }

    #[test]
    fn enforce_blocks_expired_lease_and_revoked_role() {
        let expired = run(
            envelope(Some(policy(json!({})))),
            context(json!({"mode": "enforce", "now": "2026-12-13T04:02:00.000Z"})),
        );
        assert_eq!(expired["decision"], "deny");
        assert_eq!(code(&expired), Some("E_LEASE_EXPIRED"));
        assert_eq!(expired["detail"]["reason"], "lease_expired");

        let mut revoked_context = context(json!({"mode": "enforce"}));
        revoked_context["registry"]["roles"]["main"]["revoked"] = json!(true);
        let revoked = run(envelope(Some(policy(json!({})))), revoked_context);
        assert_eq!(revoked["decision"], "deny");
        assert_eq!(code(&revoked), Some("E_POLICY"));
        assert_eq!(revoked["detail"]["reason"], "role_revoked");
    }

    #[test]
    fn enforce_topic_denial_does_not_enumerate() {
        let in_scope_denied = run(
            envelope(Some(policy(json!({"topic_scope": ["info"]})))),
            context(json!({"mode": "enforce"})),
        );
        let unknown_custom = {
            let mut env = envelope(Some(policy(json!({}))));
            env["topic"] = json!("x-vendor-not-registered");
            run(env, context(json!({"mode": "enforce"})))
        };
        for result in [&in_scope_denied, &unknown_custom] {
            assert_eq!(result["decision"], "deny");
            assert_eq!(code(result), Some("E_ROLE_FORBIDDEN"));
            assert_eq!(result["detail"]["reason"], "topic_scope_denied");
            assert!(!result["detail"].to_string().contains("x-vendor"));
            assert!(!result["detail"].to_string().contains("audit"));
        }
    }

    #[test]
    fn enforce_registry_unavailable_is_hard() {
        for mode in ["observe", "enforce"] {
            let result = run(
                envelope(Some(policy(json!({})))),
                context(json!({"mode": mode, "registry": {"available": false}})),
            );
            assert_eq!(result["decision"], "deny");
            assert_eq!(result["allowed"], false);
            assert_eq!(code(&result), Some("E_UNAVAILABLE"));
            assert_eq!(result["retryable"], true);
        }
    }

    #[test]
    fn invalid_control_inputs_are_errors() {
        assert_eq!(evaluate(&json!([])).unwrap_err().code, "E_PROTO");
        assert_eq!(
            evaluate(&json!({"context": {}})).unwrap_err().code,
            "E_PROTO"
        );
        let err = evaluate(&json!({"envelope": envelope(None), "context": {"mode": "bogus"}}))
            .unwrap_err();
        assert_eq!(err.code, "E_PROTO");
    }

    #[test]
    fn rfc3339_parser_matches_expected_epochs() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_ms("2026-12-13T04:00:00Z"),
            Some(1_797_134_400_000)
        );
        assert_eq!(
            parse_rfc3339_ms("2026-12-13T12:00:00+08:00"),
            Some(1_797_134_400_000)
        );
        assert_eq!(parse_rfc3339_ms("not-a-date"), None);
    }

    #[test]
    fn node_generated_vectors_parity() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/policy-parity/vectors.json");
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.display()));
        let document: Value = serde_json::from_str(&text).expect("vectors must be JSON");
        let vectors = document["vectors"].as_array().expect("vectors array");
        let mut compared = 0usize;
        for case in vectors {
            let name = case["name"].as_str().unwrap_or("?");
            let payload = json!({
                "envelope": case["envelope"].clone(),
                "context": case["context"].clone(),
            });
            let actual = evaluate(&payload)
                .unwrap_or_else(|err| panic!("vector {name} returned control error: {err:?}"));
            let expected = &case["expected"];
            for field in ["decision", "allowed", "retryable"] {
                assert_eq!(
                    actual[field], expected[field],
                    "vector {name} field {field}: actual={actual}"
                );
            }
            assert_eq!(actual["code"], expected["code"], "vector {name} code");
            let expected_reason = expected.get("reason").cloned().unwrap_or(Value::Null);
            let actual_reason = actual["detail"]["reason"].clone();
            assert_eq!(actual_reason, expected_reason, "vector {name} reason");
            if let Some(checks) = expected["checks"].as_object() {
                for (key, value) in checks {
                    assert_eq!(
                        &actual["checks"][key], value,
                        "vector {name} check {key}: actual={actual}"
                    );
                }
            }
            if let Some(kinds) = expected["audit_kinds"].as_array() {
                let actual_kinds: Vec<&str> = actual["audit"]
                    .as_array()
                    .expect("audit array")
                    .iter()
                    .filter_map(|entry| entry["kind"].as_str())
                    .collect();
                let expected_kinds: Vec<&str> =
                    kinds.iter().filter_map(Value::as_str).collect();
                assert_eq!(
                    actual_kinds, expected_kinds,
                    "vector {name} audit kinds"
                );
            }
            compared += 1;
        }
        assert_eq!(compared, 32, "expected 32 Node off/observe/enforce vectors");
    }

    #[test]
    fn every_shared_vector_mode_is_known() {
        // Guards against a future vector mode silently skipping parity: enforce
        // is now part of the Rust surface, so all three modes must be accepted.
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/policy-parity/vectors.json");
        let text = fs::read_to_string(path).expect("vectors file");
        let document: Value = serde_json::from_str(&text).expect("vectors JSON");
        for case in document["vectors"].as_array().expect("vectors") {
            let mode = case["context"]["mode"].as_str().unwrap_or("observe");
            assert!(
                matches!(mode, "off" | "observe" | "enforce"),
                "unknown vector mode {mode}"
            );
        }
    }

    #[test]
    fn topic_and_id_grammars() {
        assert!(valid_role_name("main"));
        assert!(valid_role_name("a1-b"));
        assert!(!valid_role_name("Main"));
        assert!(!valid_role_name("a"));
        assert!(valid_realm("win-a"));
        assert!(!valid_realm("w"));
        assert!(valid_prefixed_uuid(LEASE, "lease-"));
        assert!(!valid_prefixed_uuid("lease-X", "lease-"));
        assert!(valid_topic("question-for-owner"));
        assert!(valid_topic("x-vendor-report"));
        assert!(!valid_topic("*"));
        assert!(!valid_topic("x-v"));
    }
}
