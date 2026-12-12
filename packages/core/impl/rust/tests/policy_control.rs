// Control-channel coverage for the Rust policy/1 enforce slice.
//
// The evaluator is unit-tested in src/policy.rs; this test proves the two new
// test-only control ops are wired, that malformed policy input is still a
// structured decision (not a control error), and that `enforce` now returns a
// real enforced decision instead of being rejected at the control edge.

use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};

use serde_json::{json, Value};

fn request(stdin: &mut ChildStdin, stdout: &mut BufReader<ChildStdout>, id: u64, request: Value) -> Value {
    let mut request = request;
    request["id"] = json!(id);
    writeln!(stdin, "{request}").expect("write control request");
    stdin.flush().expect("flush control request");
    let mut line = String::new();
    stdout.read_line(&mut line).expect("read control response");
    assert!(!line.is_empty(), "control channel closed early");
    serde_json::from_str(&line).expect("control response must be JSON")
}

fn valid_envelope() -> Value {
    json!({
        "v": 0,
        "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
        "from": {
            "realm": "win-a",
            "kind": "session",
            "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
            "key_id": "key-a"
        },
        "to": {"realm": "win-a", "kind": "role", "id": "main"},
        "topic": "task",
        "body": "anchor",
        "body_type": "text/plain",
        "seq": 1,
        "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
        "policy": {
            "v": 1,
            "role": "main",
            "lease_id": "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
            "role_epoch": 7,
            "registry_epoch": 12,
            "topic_scope": ["task", "info"],
            "grant_id": null
        }
    })
}

fn observe_context() -> Value {
    json!({
        "mode": "observe",
        "direction": "receive",
        "local_realm": "win-a",
        "now": "2026-12-13T04:00:00.000Z",
        "peer": {"capabilities": ["policy/1"], "required_capabilities": []},
        "registry": {
            "available": true,
            "registry_epoch": 12,
            "roles": {
                "main": {
                    "holder": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
                    "role_epoch": 7,
                    "lease_id": "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
                    "lease_expires_at": "2026-12-13T04:01:00.000Z",
                    "topics": ["task", "info"],
                    "revoked": false
                }
            }
        }
    })
}

#[test]
fn control_policy_info_and_evaluate() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_mf-broker"))
        .arg("conformance")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn mf-broker conformance");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));

    let info = request(&mut stdin, &mut stdout, 1, json!({"op": "l2.policy.info"}));
    assert_eq!(info["ok"], true, "info: {info}");
    assert_eq!(info["result"]["v"], 1);
    assert_eq!(info["result"]["capability"], "policy/1");
    assert_eq!(info["result"]["default_mode"], "observe");
    assert_eq!(info["result"]["enforce"], "IMPLEMENTED");
    assert_eq!(info["result"]["transport"], "WIRED");
    assert_eq!(
        info["result"]["grant"],
        "INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND"
    );
    assert_eq!(info["result"]["grant_rik_signature"], "IMPLEMENTED");
    assert_eq!(info["result"]["modes"], json!(["off", "observe", "enforce"]));

    let hello = request(&mut stdin, &mut stdout, 2, json!({"op": "hello"}));
    assert_eq!(hello["ok"], true, "hello: {hello}");
    assert_eq!(hello["result"]["capabilities"], json!(["policy/1"]));

    let manifest = request(&mut stdin, &mut stdout, 3, json!({"op": "manifest"}));
    assert_eq!(manifest["ok"], true, "manifest: {manifest}");
    let capabilities = manifest["result"]["capabilities"]
        .as_array()
        .expect("manifest capabilities");
    assert!(
        capabilities.iter().any(|item| item == "policy-v1"),
        "manifest must declare the policy-v1 bit: {capabilities:?}"
    );

    let valid = request(
        &mut stdin,
        &mut stdout,
        4,
        json!({
            "op": "l2.policy.evaluate",
            "payload": {"envelope": valid_envelope(), "context": observe_context()}
        }),
    );
    assert_eq!(valid["ok"], true, "evaluate: {valid}");
    assert_eq!(valid["result"]["decision"], "allow");
    assert_eq!(valid["result"]["allowed"], true);
    assert_eq!(valid["result"]["checks"]["topic"], "ok");

    let mut bad_envelope = valid_envelope();
    bad_envelope["policy"]["v"] = json!(2);
    let bad_version = request(
        &mut stdin,
        &mut stdout,
        5,
        json!({
            "op": "l2.policy.evaluate",
            "payload": {"envelope": bad_envelope, "context": observe_context()}
        }),
    );
    assert_eq!(bad_version["ok"], true, "structured denial: {bad_version}");
    assert_eq!(bad_version["result"]["decision"], "deny");
    assert_eq!(bad_version["result"]["allowed"], false);
    assert_eq!(bad_version["result"]["code"], "E_UNSUPPORTED");
    assert_eq!(
        bad_version["result"]["detail"]["reason"],
        "policy_version_unsupported"
    );

    let enforce = request(
        &mut stdin,
        &mut stdout,
        6,
        json!({
            "op": "l2.policy.evaluate",
            "payload": {
                "envelope": valid_envelope(),
                "context": {
                    "mode": "enforce",
                    "direction": "receive",
                    "local_realm": "win-a",
                    "now": "2026-12-13T04:00:00.000Z",
                    "peer": {"capabilities": ["policy/1"], "required_capabilities": []},
                    "registry": observe_context()["registry"].clone()
                }
            }
        }),
    );
    assert_eq!(enforce["ok"], true, "enforce: {enforce}");
    assert_eq!(enforce["result"]["mode"], "enforce");
    assert_eq!(enforce["result"]["decision"], "allow");

    let mut forged_envelope = valid_envelope();
    forged_envelope["from"]["id"] = json!("session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99");
    let forged = request(
        &mut stdin,
        &mut stdout,
        7,
        json!({
            "op": "l2.policy.evaluate",
            "payload": {
                "envelope": forged_envelope,
                "context": {
                    "mode": "enforce",
                    "direction": "receive",
                    "local_realm": "win-a",
                    "now": "2026-12-13T04:00:00.000Z",
                    "peer": {"capabilities": ["policy/1"], "required_capabilities": []},
                    "registry": observe_context()["registry"].clone()
                }
            }
        }),
    );
    assert_eq!(forged["ok"], true, "forged: {forged}");
    assert_eq!(forged["result"]["decision"], "deny");
    assert_eq!(forged["result"]["code"], "E_ROLE_FORBIDDEN");
    assert_eq!(forged["result"]["detail"]["reason"], "role_not_bound");

    let malformed = request(
        &mut stdin,
        &mut stdout,
        8,
        json!({"op": "l2.policy.evaluate", "payload": {}}),
    );
    assert_eq!(malformed["ok"], false, "malformed payload: {malformed}");
    assert_eq!(malformed["error"]["code"], "E_PROTO");

    let shutdown = request(&mut stdin, &mut stdout, 9, json!({"op": "shutdown"}));
    assert_eq!(shutdown["ok"], true, "shutdown: {shutdown}");
    drop(stdin);
    let status = child.wait().expect("wait for mf-broker");
    assert!(status.success(), "mf-broker exit status: {status}");
}
