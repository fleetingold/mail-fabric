// Transport policy gate: the seam where off/observe/enforce actually blocks.
//
// The evaluator (../policy.rs) is deliberately pure; this module is the only
// place in the transport that reads the realm registry store, resolves an
// outbound cross-realm grant and writes the enforcement audit. It is shared by
// the accept path (server.rs), the one-shot send CLI and the outbox delivery
// path (outbox.rs) so both directions apply the same order of checks.
//
// Fail-closed rules (docs/policy-design-20261213.md §2.4, O7):
//   - a missing or unreadable registry view is `available: false`, never allow;
//   - an inbound cross-realm grant is verified through the confirmed peer-grant
//     store (peer_grants.rs) against the sending realm's pinned RIK; a missing
//     verifier, store or usable grant keeps the envelope denied;
//   - an outbound cross-realm grant is our own local record and is resolved
//     from the registry store (we are the issuer).

use serde_json::{json, Value};

use crate::policy::{self, PolicyError};
use crate::policy_state::{self, DecisionRecord};
use crate::registry;
use crate::registry::Store;

use super::json::{format_timestamp, is_realm, now_ms};
use super::peer_grants;
use super::trust::TrustStore;
use super::Result;
use super::Error;

const GRANT_RIK_VERIFIER_MISSING: &str = "grant_rik_verifier_missing";

#[derive(Debug, Clone, Default)]
pub struct GateOptions {
    pub mode: String,
    pub realm: String,
    pub state_dir: String,
    pub required_capabilities: Vec<String>,
    pub now_ms: Option<i64>,
    /// Pinned realm RIKs. Required for inbound cross-realm grant verification;
    /// without it that path stays fail-closed.
    pub trust: Option<TrustStore>,
}

#[derive(Debug, Clone)]
pub struct Gate {
    mode: String,
    realm: String,
    state_dir: String,
    pinned: Vec<String>,
    now_ms: Option<i64>,
    trust: Option<TrustStore>,
}

impl Gate {
    pub fn new(options: GateOptions) -> Result<Self> {
        if !policy::POLICY_MODES.contains(&options.mode.as_str()) {
            return Err(Error::new(
                "E_PROTO",
                "mode must be off, observe or enforce",
            ));
        }
        if options.state_dir.is_empty() {
            return Err(Error::new(
                "E_PROTO",
                "policy gate requires a state directory",
            ));
        }
        if !is_realm(&options.realm) {
            return Err(Error::new("E_PROTO", "realm is invalid"));
        }
        Ok(Self {
            mode: options.mode,
            realm: options.realm,
            state_dir: options.state_dir,
            pinned: options.required_capabilities,
            now_ms: options.now_ms,
            trust: options.trust,
        })
    }

    pub fn mode(&self) -> &str {
        &self.mode
    }

    pub fn realm(&self) -> &str {
        &self.realm
    }

    fn now_text(&self) -> String {
        format_timestamp(self.now_ms.unwrap_or_else(now_ms))
    }

    fn registry_view(&self) -> (Value, Option<Store>) {
        match registry::load_registry(&self.state_dir) {
            Ok(store) => (registry::policy_view(&store), Some(store)),
            Err(_) => (json!({ "available": false }), None),
        }
    }

    fn string_vec(values: &[String]) -> Vec<Value> {
        values.iter().map(|value| json!(value)).collect()
    }

    /// Evaluate one envelope and write the audit record for a non-allow
    /// decision. `direction` is "receive" or "send".
    pub fn evaluate(
        &self,
        envelope: &Value,
        direction: &str,
        peer_capabilities: &[String],
    ) -> Result<Value> {
        let at = self.now_text();
        // `off` is inert: never read (and potentially fail on) the registry.
        let (view, store) = if self.mode == "off" {
            (json!({ "available": false }), None)
        } else {
            self.registry_view()
        };

        let from = envelope.get("from").and_then(Value::as_object);
        let to = envelope.get("to").and_then(Value::as_object);
        let from_realm = from
            .and_then(|value| value.get("realm"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let to_realm = to
            .and_then(|value| value.get("realm"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let cross_realm = !from_realm.is_empty() && !to_realm.is_empty() && from_realm != to_realm;

        let mut grant: Option<Value> = None;
        if cross_realm && direction == "send" {
            // We issue outbound grants, so the local store is authoritative.
            if let Some(store) = store.as_ref() {
                let grant_id = envelope
                    .get("policy")
                    .and_then(Value::as_object)
                    .and_then(|policy| policy.get("grant_id"))
                    .and_then(Value::as_str);
                if let Some(grant_id) = grant_id.filter(|value| !value.is_empty()) {
                    let to_role = to
                        .and_then(|value| value.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let topic = envelope.get("topic").and_then(Value::as_str).unwrap_or("");
                    let decision =
                        registry::check_grant(store, grant_id, to_realm, to_role, topic, &at)
                            .map_err(|err| {
                                Error::new(
                                    "E_INTERNAL",
                                    format!("grant check failed: {}: {}", err.code, err.message),
                                )
                            })?;
                    grant = Some(json!({
                        "allowed": decision.allowed,
                        "code": decision.code,
                        "reason": decision.reason,
                    }));
                }
            }
        } else if cross_realm && direction == "receive" {
            // Inbound: the grant belongs to the sending realm and is verified
            // against its pinned RIK through the confirmed store. A verifier
            // result of `None` means "no grant reference"; the evaluator then
            // keeps its historical default-deny reason.
            match self.trust.as_ref() {
                Some(trust) => {
                    let (store, store_error) =
                        peer_grants::load_peer_grant_store(&self.state_dir, &self.realm);
                    grant = peer_grants::verify_inbound_grant(
                        envelope,
                        store.as_ref(),
                        store_error,
                        trust,
                        &self.realm,
                        &at,
                    )
                    .map(|decision| {
                        json!({
                            "allowed": decision.allowed,
                            "code": decision.code,
                            "reason": decision.reason,
                        })
                    });
                }
                None => {
                    // No pinned trust means no verifier: never pretend a grant
                    // was checked.
                    grant = Some(json!({
                        "allowed": false,
                        "code": "E_REALM_DENIED",
                        "reason": GRANT_RIK_VERIFIER_MISSING,
                    }));
                }
            }
        }

        let context = json!({
            "mode": self.mode,
            "direction": direction,
            "local_realm": self.realm,
            "now": at,
            "peer": {
                "capabilities": Self::string_vec(peer_capabilities),
                "required_capabilities": Self::string_vec(&self.pinned),
            },
            "grant": grant,
            "registry": view,
        });
        let payload = json!({ "envelope": envelope, "context": context });
        let decision = policy::evaluate(&payload).map_err(policy_error)?;
        if decision.get("decision").and_then(Value::as_str) != Some("allow") {
            let reason = decision
                .get("detail")
                .and_then(|detail| detail.get("reason"))
                .and_then(Value::as_str);
            let record = DecisionRecord {
                mode: self.mode.clone(),
                decision: decision
                    .get("decision")
                    .and_then(Value::as_str)
                    .unwrap_or("deny")
                    .to_string(),
                code: decision
                    .get("code")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                reason: reason.map(str::to_string),
                direction: Some(direction.to_string()),
                realm: Some(self.realm.clone()),
                from: from
                    .and_then(|value| value.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                to: to
                    .and_then(|value| value.get("id"))
                    .and_then(Value::as_str)
                    .map(str::to_string),
                topic: envelope
                    .get("topic")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            };
            policy_state::record_decision(&self.state_dir, &record).map_err(|err| {
                Error::new("E_INTERNAL", format!("policy audit failed: {err}"))
            })?;
        }
        Ok(decision)
    }
}

fn policy_error(error: PolicyError) -> Error {
    Error::new(error.code, error.message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_state::read_audit;
    use crate::registry::{init_registry, run_registry_op, Params};
    use std::fs;

    const REALM: &str = "win-a";
    const HOLDER: &str = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
    const OTHER: &str = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
    const LEASE: &str = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
    const GRANT: &str = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
    const T0: &str = "2026-12-13T04:00:00.000Z";
    const T1: &str = "2026-12-13T04:01:00.000Z";

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let mut nonce = [0u8; 8];
        let _ = getrandom::getrandom(&mut nonce);
        let dir = std::env::temp_dir().join(format!(
            "mf-policy-gate-{label}-{}-{}",
            std::process::id(),
            u64::from_be_bytes(nonce)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn seeded(label: &str) -> std::path::PathBuf {
        let dir = temp_dir(label);
        let dir_text = dir.to_str().unwrap();
        init_registry(dir_text, REALM, T0).expect("init registry");
        run_registry_op(
            dir_text,
            "lease-claim",
            &Params {
                role: Some("main".to_string()),
                holder: Some(HOLDER.to_string()),
                expected_epoch: Some(0),
                topics: Some(vec!["task".to_string(), "info".to_string()]),
                lease_id: Some(LEASE.to_string()),
                now: Some(T0.to_string()),
                ..Params::default()
            },
        )
        .expect("lease claim");
        dir
    }

    fn policy(grant_id: Option<&str>) -> Value {
        json!({
            "v": 1,
            "role": "main",
            "lease_id": LEASE,
            "role_epoch": 1,
            "registry_epoch": 1,
            "topic_scope": ["task", "info"],
            "grant_id": grant_id,
        })
    }

    fn envelope(from_id: &str, topic: &str) -> Value {
        json!({
            "v": 0,
            "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
            "issued_at": T0,
            "expires_at": "2026-12-20T04:00:00.000Z",
            "from": {"realm": REALM, "kind": "session", "id": from_id, "key_id": "key-a"},
            "to": {"realm": REALM, "kind": "role", "id": "main"},
            "topic": topic,
            "body": "anchor",
            "body_type": "text/plain",
            "seq": 1,
            "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
            "policy": policy(None),
        })
    }

    fn gate(dir: &std::path::Path, mode: &str) -> Gate {
        Gate::new(GateOptions {
            mode: mode.to_string(),
            realm: REALM.to_string(),
            state_dir: dir.to_str().unwrap().to_string(),
            required_capabilities: Vec::new(),
            now_ms: Some(crate::transport::json::parse_timestamp(T0).unwrap()),
            trust: None,
        })
        .expect("gate")
    }

    fn caps() -> Vec<String> {
        vec!["policy/1".to_string()]
    }

    #[test]
    fn observe_records_forged_role_enforce_blocks_it() {
        let dir = seeded("forged");
        let forged = envelope(OTHER, "task");
        let observed = gate(&dir, "observe")
            .evaluate(&forged, "receive", &caps())
            .unwrap();
        assert_eq!(observed["decision"], "would-deny");
        assert_eq!(observed["allowed"], true);
        assert_eq!(observed["code"], "E_ROLE_FORBIDDEN");

        let enforced = gate(&dir, "enforce")
            .evaluate(&forged, "receive", &caps())
            .unwrap();
        assert_eq!(enforced["decision"], "deny");
        assert_eq!(enforced["allowed"], false);
        assert_eq!(enforced["code"], "E_ROLE_FORBIDDEN");
        assert_eq!(enforced["detail"]["reason"], "role_not_bound");

        let decisions: Vec<Value> = read_audit(dir.to_str().unwrap(), None)
            .unwrap()
            .into_iter()
            .filter(|entry| entry["op"] == "policy.decision")
            .collect();
        assert_eq!(decisions.len(), 2);
        assert_eq!(decisions[0]["decision"], "would-deny");
        assert_eq!(decisions[1]["decision"], "deny");
        assert!(decisions[1].to_string().contains(OTHER));

        let allowed = gate(&dir, "enforce")
            .evaluate(&envelope(HOLDER, "task"), "receive", &caps())
            .unwrap();
        assert_eq!(allowed["allowed"], true);
        assert_eq!(
            read_audit(dir.to_str().unwrap(), None)
                .unwrap()
                .into_iter()
                .filter(|entry| entry["op"] == "policy.decision")
                .count(),
            2
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn off_is_inert_and_never_reads_the_registry() {
        let dir = temp_dir("off");
        let mut v0 = envelope(HOLDER, "task");
        v0.as_object_mut().unwrap().remove("policy");
        let decision = gate(&dir, "off")
            .evaluate(&v0, "receive", &[])
            .unwrap();
        assert_eq!(decision["decision"], "allow");
        assert_eq!(decision["allowed"], true);
        assert!(read_audit(dir.to_str().unwrap(), None).unwrap().is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn missing_or_corrupt_registry_fails_closed() {
        for mode in ["observe", "enforce"] {
            let dir = temp_dir("missing");
            let decision = gate(&dir, mode)
                .evaluate(&envelope(HOLDER, "task"), "receive", &caps())
                .unwrap();
            assert_eq!(decision["allowed"], false);
            assert_eq!(decision["code"], "E_UNAVAILABLE");
            assert_eq!(decision["retryable"], true);
            assert_eq!(decision["detail"]["reason"], "registry_unavailable");

            fs::write(dir.join("registry.json"), "{not json").unwrap();
            let corrupt = gate(&dir, mode)
                .evaluate(&envelope(HOLDER, "task"), "receive", &caps())
                .unwrap();
            assert_eq!(corrupt["allowed"], false);
            assert_eq!(corrupt["code"], "E_UNAVAILABLE");
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn enforce_denies_expired_lease_stale_epochs_and_revoked_role() {
        let dir = seeded("lease");
        let expired_gate = Gate::new(GateOptions {
            mode: "enforce".to_string(),
            realm: REALM.to_string(),
            state_dir: dir.to_str().unwrap().to_string(),
            required_capabilities: Vec::new(),
            now_ms: Some(crate::transport::json::parse_timestamp(T1).unwrap()),
            trust: None,
        })
        .unwrap();
        let expired = expired_gate
            .evaluate(&envelope(HOLDER, "task"), "receive", &caps())
            .unwrap();
        assert_eq!(expired["allowed"], false);
        assert_eq!(expired["code"], "E_LEASE_EXPIRED");
        assert_eq!(expired["detail"]["reason"], "lease_expired");

        let mut stale = envelope(HOLDER, "task");
        stale["policy"]["role_epoch"] = json!(99);
        let decision = gate(&dir, "enforce")
            .evaluate(&stale, "receive", &caps())
            .unwrap();
        assert_eq!(decision["code"], "E_FENCE_STALE");

        run_registry_op(
            dir.to_str().unwrap(),
            "lease-revoke",
            &Params {
                role: Some("main".to_string()),
                lease_id: Some(LEASE.to_string()),
                now: Some("2026-12-13T04:00:30.000Z".to_string()),
                ..Params::default()
            },
        )
        .unwrap();
        let revoked = gate(&dir, "enforce")
            .evaluate(&envelope(HOLDER, "task"), "receive", &caps())
            .unwrap();
        assert_eq!(revoked["allowed"], false);
        assert!(
            ["E_POLICY", "E_LEASE_EXPIRED", "E_ROLE_FORBIDDEN"]
                .contains(&revoked["code"].as_str().unwrap_or("")),
            "revoked role must be denied: {revoked}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn topic_enumeration_is_indistinguishable() {
        let dir = seeded("topics");
        let unauthorized = gate(&dir, "enforce")
            .evaluate(&envelope(HOLDER, "audit"), "receive", &caps())
            .unwrap();
        let unknown_custom = gate(&dir, "enforce")
            .evaluate(&envelope(HOLDER, "x-vendor-nope"), "receive", &caps())
            .unwrap();
        assert_eq!(unauthorized["code"], "E_ROLE_FORBIDDEN");
        assert_eq!(unknown_custom["code"], "E_ROLE_FORBIDDEN");
        assert_eq!(unauthorized["detail"], unknown_custom["detail"]);
        assert_eq!(unauthorized["detail"]["reason"], "topic_scope_denied");
        assert!(!unauthorized["detail"].to_string().contains("x-vendor"));
        assert!(!unauthorized["detail"].to_string().contains("audit"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn inbound_cross_realm_without_a_verifier_is_fail_closed() {
        let dir = seeded("inbound");
        let mut cross = envelope(OTHER, "task");
        cross["from"]["realm"] = json!("win-b");
        cross["from"]["key_id"] = json!("key-b");
        cross["policy"]["grant_id"] = json!(GRANT);
        let decision = gate(&dir, "enforce")
            .evaluate(&cross, "receive", &caps())
            .unwrap();
        assert_eq!(decision["allowed"], false);
        assert_eq!(decision["code"], "E_REALM_DENIED");
        assert_eq!(decision["detail"]["reason"], GRANT_RIK_VERIFIER_MISSING);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn outbound_cross_realm_uses_the_local_grant() {
        let dir = seeded("outbound");
        run_registry_op(
            dir.to_str().unwrap(),
            "grant-create",
            &Params {
                from_realm: Some(REALM.to_string()),
                to_realm: Some("win-b".to_string()),
                from_role: Some("main".to_string()),
                to_role: Some("ops".to_string()),
                topics: Some(vec!["task".to_string()]),
                valid_from: Some(T0.to_string()),
                valid_until: Some("2026-12-20T04:00:00.000Z".to_string()),
                grant_id: Some(GRANT.to_string()),
                now: Some(T0.to_string()),
                ..Params::default()
            },
        )
        .unwrap();
        let mut cross = envelope(HOLDER, "task");
        cross["to"] = json!({"realm": "win-b", "kind": "role", "id": "ops"});
        cross["policy"] = policy(Some(GRANT));
        let allowed = gate(&dir, "enforce")
            .evaluate(&cross, "send", &caps())
            .unwrap();
        assert_eq!(allowed["allowed"], true, "{allowed}");
        assert_eq!(allowed["checks"]["realm"], "cross_realm_granted");

        let mut wrong_topic = cross.clone();
        wrong_topic["topic"] = json!("info");
        let denied = gate(&dir, "enforce")
            .evaluate(&wrong_topic, "send", &caps())
            .unwrap();
        assert_eq!(denied["allowed"], false);
        assert_eq!(denied["code"], "E_ROLE_FORBIDDEN");
        assert_eq!(denied["detail"]["reason"], "topic_scope_denied");

        let mut missing_grant = cross.clone();
        missing_grant["policy"] = policy(None);
        let denied = gate(&dir, "enforce")
            .evaluate(&missing_grant, "send", &caps())
            .unwrap();
        assert_eq!(denied["allowed"], false);
        assert_eq!(denied["detail"]["reason"], "grant_missing");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn r4_refuses_v0_only_target_even_in_observe() {
        let dir = seeded("r4");
        let mut v0 = envelope(HOLDER, "task");
        v0.as_object_mut().unwrap().remove("policy");
        let decision = gate(&dir, "observe")
            .evaluate(&v0, "send", &[])
            .unwrap();
        assert_eq!(decision["allowed"], false);
        assert_eq!(decision["code"], "E_UNSUPPORTED");
        assert_eq!(decision["detail"]["reason"], "send_target_capability_missing");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn r3_pinned_capability_is_hard() {
        let dir = seeded("r3");
        let pinned = Gate::new(GateOptions {
            mode: "observe".to_string(),
            realm: REALM.to_string(),
            state_dir: dir.to_str().unwrap().to_string(),
            required_capabilities: vec!["policy/1".to_string()],
            now_ms: Some(crate::transport::json::parse_timestamp(T0).unwrap()),
            trust: None,
        })
        .unwrap();
        // R3 fires before the registry: a v0 envelope from a peer that does not
        // declare policy/1 is refused even without a policy block.
        let mut v0 = envelope(HOLDER, "task");
        v0.as_object_mut().unwrap().remove("policy");
        let decision = pinned.evaluate(&v0, "receive", &[]).unwrap();
        assert_eq!(decision["decision"], "deny");
        assert_eq!(decision["code"], "E_POLICY");
        assert_eq!(decision["detail"]["reason"], "peer_pinned_capability_missing");
        let _ = fs::remove_dir_all(dir);
    }
}
