use std::io::{self, BufRead, Write};

use serde_json::{json, Value};

use crate::{boundary, l2, manifest, policy, transport};

fn error_meta(code: &str) -> (u32, bool) {
    match code {
        "E_PROTO" => (1000, false),
        "E_UNSUPPORTED" => (1002, false),
        "E_TOO_LARGE" => (1003, false),
        "E_POLICY" => (3000, false),
        _ => (5000, true),
    }
}

fn send_ok<W: Write>(out: &mut W, id: Value, result: Value) {
    let msg = json!({ "id": id, "ok": true, "result": result });
    let _ = writeln!(out, "{}", msg);
    let _ = out.flush();
}

fn send_err<W: Write>(out: &mut W, id: Value, code: &str, message: &str) {
    let (num, retryable) = error_meta(code);
    let msg = json!({
        "id": id,
        "ok": false,
        "error": {
            "code": code,
            "num": num,
            "message": message,
            "retryable": retryable
        }
    });
    let _ = writeln!(out, "{}", msg);
    let _ = out.flush();
}

pub fn run() -> i32 {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut out = io::stdout();
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => return 2,
        }
        let text = line.trim_end_matches(|c| c == '\r' || c == '\n');
        if text.len() > 1024 * 1024 {
            send_err(&mut out, Value::Null, "E_TOO_LARGE", "control line exceeds 1 MiB");
            continue;
        }
        if text.trim().is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(text) {
            Ok(v) => v,
            Err(_) => {
                send_err(&mut out, Value::Null, "E_PROTO", "invalid JSON");
                continue;
            }
        };
        if !req.is_object() {
            send_err(&mut out, Value::Null, "E_PROTO", "request must be an object");
            continue;
        }
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let op = req.get("op").and_then(|v| v.as_str()).unwrap_or("");
        match op {
            "manifest" => match serde_json::to_value(manifest::get()) {
                Ok(v) => send_ok(&mut out, id, v),
                Err(err) => send_err(&mut out, id, "E_INTERNAL", &err.to_string()),
            },
            "hello" => send_ok(
                &mut out,
                id,
                json!({
                    "protocol": "mf/0",
                    "impl": "rust",
                    "capabilities": [policy::POLICY_CAPABILITY],
                    "realm": Value::Null
                }),
            ),
            "conformance.info" => send_ok(
                &mut out,
                id,
                json!({
                    "scenarios": [
                        "control.manifest",
                        "control.hello",
                        "control.info",
                        "control.unknown-op",
                        "control.malformed-json",
                        "control.boundary.*",
                        "control.shutdown",
                        "l2.policy.*"
                    ],
                    "pending": ["L2-full", "L3-quic-wss", "L4-chaos"]
                }),
            ),
            "boundary.check" => {
                let cfg_value = req
                    .get("payload")
                    .and_then(|p| p.get("config"))
                    .cloned();
                let Some(value) = cfg_value else {
                    send_err(&mut out, id, "E_PROTO", "boundary.check requires payload.config");
                    continue;
                };
                let cfg: boundary::Config = match serde_json::from_value(value) {
                    Ok(c) => c,
                    Err(err) => {
                        send_err(&mut out, id, "E_PROTO", &format!("invalid boundary config: {err}"));
                        continue;
                    }
                };
                match boundary::check_config(&cfg) {
                    Ok(result) => match serde_json::to_value(result) {
                        Ok(v) => send_ok(&mut out, id, v),
                        Err(err) => send_err(&mut out, id, "E_INTERNAL", &err.to_string()),
                    },
                    Err(err) => send_err(&mut out, id, "E_PROTO", &err),
                }
            }
            // L2 behavior slice (conformance/l2/README.md). Test-only operations; the
            // durable state root is MF_L2_STATE_DIR.
            "l2.envelope.verify" | "l2.dedup.check" | "l2.spool.append" | "l2.spool.list" => {
                let payload = req.get("payload").cloned().unwrap_or(Value::Null);
                let result = match op {
                    "l2.envelope.verify" => l2::verify_envelope(&payload),
                    "l2.dedup.check" => l2::dedup_check(&payload),
                    "l2.spool.append" => l2::spool_append(&payload),
                    _ => l2::spool_list(&payload),
                };
                match result {
                    Ok(value) => send_ok(&mut out, id, value),
                    Err(err) => send_err(&mut out, id, err.code, &err.message),
                }
            }
            "l2.transport.info" => send_ok(&mut out, id, transport::l2_info()),
            "l2.policy.info" => send_ok(&mut out, id, policy::info()),
            "l2.policy.evaluate" => {
                let payload = req.get("payload").cloned().unwrap_or(Value::Null);
                match policy::evaluate(&payload) {
                    Ok(result) => send_ok(&mut out, id, result),
                    Err(err) => send_err(&mut out, id, err.code, &err.message),
                }
            }
            "l3.transport.status" => send_ok(&mut out, id, transport::status()),
            "shutdown" => {
                send_ok(&mut out, id, json!({ "ok": true }));
                return 0;
            }
            _ => send_err(&mut out, id, "E_UNSUPPORTED", &format!("unsupported operation: {op}")),
        }
    }
    0
}
