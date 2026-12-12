// Shared Node/Go fixture parity for the Rust cross-realm RIK verifier.
//
// The cases in packages/core/impl/fixtures/cross-realm-rik are signed test
// material (fixed synthetic Ed25519 seeds). Rust must produce the same
// allowed/code/reason as the Node and Go suites for the same committed bytes.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

use mf_broker::registry::init_registry;
use mf_broker::transport::json::parse_timestamp;
use mf_broker::transport::peer_grants::{
    confirm_peer_grant, load_peer_grant_store, parse_peer_grant_store, revoke_peer_grant,
    save_peer_grant_store, verify_inbound_grant,
};
use mf_broker::transport::policy_gate::{Gate, GateOptions};
use mf_broker::transport::trust::TrustStore;

const REALM: &str = "win-b";
const NOW: &str = "2026-12-13T04:00:00.000Z";
const GRANT: &str = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../fixtures/cross-realm-rik")
}

fn temp_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "mf-rust-cross-realm-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).expect("read fixture")).expect("fixture JSON")
}

fn load_cases() -> Value {
    read_json(&fixtures().join("cases.json"))
}

fn trust_for(name: &str) -> TrustStore {
    TrustStore::load(
        fixtures()
            .join(name)
            .to_str()
            .expect("fixture path is UTF-8"),
    )
    .expect("load trust fixture")
}

fn fixture_store(name: &str) -> Vec<u8> {
    fs::read(fixtures().join(name)).expect("read store fixture")
}

fn envelope_for(case: &Value) -> Value {
    case.get("envelope")
        .cloned()
        .expect("case envelope is present")
}

fn code_reason(decision: Option<&mf_broker::transport::peer_grants::PeerGrantDecision>) -> (bool, Option<&str>, Option<&str>) {
    match decision {
        Some(decision) => (decision.allowed, decision.code, decision.reason),
        None => (false, None, None),
    }
}

#[test]
fn shared_fixture_cases_match_node_and_go_expectations() {
    let cases = load_cases();
    assert_eq!(cases["realm"], REALM);
    let list = cases["cases"].as_array().expect("cases array");
    assert_eq!(list.len(), 19, "shared fixture case count");

    for case in list {
        let name = case["name"].as_str().expect("case name");
        let trust_name = case
            .get("trust")
            .and_then(Value::as_str)
            .unwrap_or_else(|| cases["trust"].as_str().unwrap());
        let trust = trust_for(trust_name);
        let store_bytes = fixture_store(case["store"].as_str().unwrap());
        let store = parse_peer_grant_store(&store_bytes, REALM);
        let store_error = if store.is_none() { Some("invalid") } else { None };
        let now = case
            .get("now")
            .and_then(Value::as_str)
            .unwrap_or_else(|| cases["now"].as_str().unwrap());
        let decision = verify_inbound_grant(
            &case["envelope"],
            store.as_ref(),
            store_error,
            &trust,
            REALM,
            now,
        );
        let (allowed, code, reason) = code_reason(decision.as_ref());
        let expected = &case["expected"];
        assert_eq!(
            allowed,
            expected["allowed"].as_bool().unwrap(),
            "{name}: allowed"
        );
        assert_eq!(
            code,
            expected.get("code").and_then(Value::as_str),
            "{name}: code"
        );
        assert_eq!(
            reason,
            expected.get("reason").and_then(Value::as_str),
            "{name}: reason"
        );
    }
}

#[test]
fn missing_store_is_fail_closed_as_unknown() {
    let cases = load_cases();
    let trust = trust_for(cases["trust"].as_str().unwrap());
    let valid = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "valid")
        .expect("valid case");
    let decision = verify_inbound_grant(
        &valid["envelope"],
        None,
        Some("missing"),
        &trust,
        REALM,
        NOW,
    );
    let (allowed, code, reason) = code_reason(decision.as_ref());
    assert!(!allowed);
    assert_eq!(code, Some("E_REALM_DENIED"));
    assert_eq!(reason, Some("grant_unknown"));
}

#[test]
fn strict_store_parser_rejects_corruption_and_shape_drift() {
    let valid = String::from_utf8(fixture_store("store-valid.json")).unwrap();
    assert!(parse_peer_grant_store(valid.as_bytes(), REALM).is_some());

    // Duplicate key: strict JSON must reject it before the shape checks.
    let duplicate = valid.replacen(
        '{',
        "{\n  \"format\": \"mf-peer-grants/1\",",
        1,
    );
    assert!(parse_peer_grant_store(duplicate.as_bytes(), REALM).is_none());

    // Unknown top-level key.
    let extra = valid.replacen(
        "\"revokes\": {}",
        "\"revokes\": {},\n  \"extra\": true",
        1,
    );
    assert!(parse_peer_grant_store(extra.as_bytes(), REALM).is_none());

    // A foreign realm does not authorize this receiver.
    assert!(parse_peer_grant_store(valid.as_bytes(), "win-c").is_none());

    // Non-canonical timestamp is not accepted.
    let timestamp = valid.replacen(
        "\"updated_at\": \"2026-12-13T04:00:00.000Z\"",
        "\"updated_at\": \"2026-12-13T04:00:00Z\"",
        1,
    );
    assert!(parse_peer_grant_store(timestamp.as_bytes(), REALM).is_none());

    // Unknown key inside a grant record.
    let grant_extra = valid.replacen(
        "\"issued_at\": \"2026-12-13T03:00:00.000Z\",",
        "\"issued_at\": \"2026-12-13T03:00:00.000Z\",\n      \"extra\": true,",
        1,
    );
    assert!(parse_peer_grant_store(grant_extra.as_bytes(), REALM).is_none());
}

#[test]
fn atomic_save_round_trips_and_strict_parser_accepts_it() {
    let dir = temp_dir("save");
    let store = parse_peer_grant_store(&fixture_store("store-valid.json"), REALM)
        .expect("valid fixture store");
    save_peer_grant_store(dir.to_str().unwrap(), REALM, &store, NOW).expect("atomic save");
    let raw = fs::read(dir.join("peer-grants.json")).expect("saved store");
    let loaded = parse_peer_grant_store(&raw, REALM).expect("saved store parses");
    assert_eq!(loaded.grants.len(), 2);
    assert!(loaded.revokes.is_empty());
    assert!(!dir.join("peer-grants.json").with_extension("tmp").exists());
    let (reloaded, error) = load_peer_grant_store(dir.to_str().unwrap(), REALM);
    assert!(error.is_none());
    assert!(reloaded.is_some());
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn out_of_band_confirmation_and_sticky_revoke() {
    let dir = temp_dir("confirm");
    let trust = trust_for("trust.json");
    let store = read_json(&fixtures().join("store-valid.json"));
    let grant = store["grants"][GRANT].clone();
    let revoke = read_json(&fixtures().join("store-revoked.json"))["revokes"][GRANT].clone();
    let valid_envelope = envelope_for(
        &load_cases()["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == "valid")
            .cloned()
            .unwrap(),
    );

    confirm_peer_grant(dir.to_str().unwrap(), REALM, &trust, &grant).expect("confirm grant");
    let (confirmed, error) = load_peer_grant_store(dir.to_str().unwrap(), REALM);
    assert!(error.is_none());
    let confirmed = confirmed.expect("confirmed store");
    let decision = verify_inbound_grant(
        &valid_envelope,
        Some(&confirmed),
        None,
        &trust,
        REALM,
        NOW,
    );
    assert!(decision.expect("decision").allowed);

    revoke_peer_grant(dir.to_str().unwrap(), REALM, &trust, &revoke).expect("confirm revoke");
    let (revoked, error) = load_peer_grant_store(dir.to_str().unwrap(), REALM);
    assert!(error.is_none());
    let revoked = revoked.expect("revoked store");
    let decision = verify_inbound_grant(
        &valid_envelope,
        Some(&revoked),
        None,
        &trust,
        REALM,
        NOW,
    )
    .expect("decision");
    assert_eq!(decision.code, Some("E_REALM_DENIED"));
    assert_eq!(decision.reason, Some("grant_revoked"));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn forged_confirmation_is_refused() {
    let dir = temp_dir("forged-confirm");
    let trust = trust_for("trust.json");
    let forged = read_json(&fixtures().join("store-forged.json"))["grants"][GRANT].clone();
    let error = confirm_peer_grant(dir.to_str().unwrap(), REALM, &trust, &forged)
        .expect_err("forged grant must not be confirmed");
    assert_eq!(error.code, "E_REALM_DENIED");
    assert!(!dir.join("peer-grants.json").exists());
    let _ = fs::remove_dir_all(dir);
}

fn gate_with_store(dir: &Path, trust_name: &str, store_name: Option<&str>) -> Gate {
    init_registry(dir.to_str().unwrap(), REALM, NOW).expect("init registry");
    if let Some(store_name) = store_name {
        fs::copy(
            fixtures().join(store_name),
            dir.join("peer-grants.json"),
        )
        .expect("copy store");
    }
    Gate::new(GateOptions {
        mode: "enforce".to_string(),
        realm: REALM.to_string(),
        state_dir: dir.to_str().unwrap().to_string(),
        required_capabilities: Vec::new(),
        now_ms: Some(parse_timestamp(NOW).unwrap()),
        trust: Some(trust_for(trust_name)),
    })
    .expect("gate")
}

#[test]
fn transport_gate_accepts_valid_and_denies_forged_revoked_missing() {
    let cases = load_cases();
    let valid = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "valid")
        .expect("valid case");
    let envelope = envelope_for(valid);
    let capabilities = vec!["policy/1".to_string()];

    let allowed_dir = temp_dir("gate-valid");
    let gate = gate_with_store(&allowed_dir, "trust.json", Some("store-valid.json"));
    let decision = gate
        .evaluate(&envelope, "receive", &capabilities)
        .expect("gate decision");
    assert_eq!(decision["allowed"], true, "{decision}");
    assert_eq!(decision["checks"]["realm"], "cross_realm_granted");
    let _ = fs::remove_dir_all(allowed_dir);

    for (label, trust_name, store_name) in [
        ("forged", "trust.json", Some("store-forged.json")),
        ("revoked", "trust.json", Some("store-revoked.json")),
        ("corrupt", "trust.json", Some("store-corrupt.json")),
        ("missing", "trust.json", None),
        ("unpinned", "trust-b-only.json", Some("store-valid.json")),
    ] {
        let dir = temp_dir(label);
        let gate = gate_with_store(&dir, trust_name, store_name);
        let decision = gate
            .evaluate(&envelope, "receive", &capabilities)
            .expect("gate decision");
        assert_eq!(decision["allowed"], false, "{label}: {decision}");
        assert_eq!(decision["code"], "E_REALM_DENIED", "{label}: {decision}");
        let _ = fs::remove_dir_all(dir);
    }

    // Epoch rollback is a fence error, not a generic realm denial.
    for (name, reason) in [
        ("epoch-stale", "grant_role_epoch_stale"),
        ("registry-rollback", "grant_registry_epoch_stale"),
    ] {
        let case = cases["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .expect("epoch case");
        let dir = temp_dir(name);
        let gate = gate_with_store(&dir, "trust.json", Some("store-valid.json"));
        let decision = gate
            .evaluate(&envelope_for(case), "receive", &capabilities)
            .expect("gate decision");
        assert_eq!(decision["allowed"], false, "{name}: {decision}");
        assert_eq!(decision["code"], "E_FENCE_STALE", "{name}: {decision}");
        assert_eq!(decision["detail"]["reason"], reason, "{name}: {decision}");
        let _ = fs::remove_dir_all(dir);
    }
}
