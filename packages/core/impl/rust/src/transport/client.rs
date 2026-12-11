// Minimal mf/0 transport client for interop tests and CLI receipts. It uses the
// same frame, hello and pinned-CA TLS semantics as the server and never signs or
// mutates an envelope.

use std::time::Duration;

use serde_json::value::RawValue;
use serde_json::{json, Value};

use super::endpoint::{parse_endpoint, upgrade_tls_endpoint};
use super::stream::connect_conn;
use super::{Error, Result};

#[derive(Debug, Clone)]
pub struct SendOptions {
    pub endpoint: String,
    pub envelope_file: String,
    pub handshake_only: bool,
    pub tls: bool,
    pub tls_ca: String,
    pub tls_server_name: String,
    pub timeout: Duration,
}

fn read_frame_value(conn: &mut super::stream::Conn) -> Result<Value> {
    let body = conn.read_frame()?;
    serde_json::from_slice(&body)
        .map_err(|err| Error::proto(format!("response is not an object: {err}")))
}

fn frame_error(value: &Value) -> (String, String) {
    let payload = value.get("payload");
    let code = payload
        .and_then(|payload| payload.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("E_PROTO")
        .to_string();
    let message = payload
        .and_then(|payload| payload.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("transport error")
        .to_string();
    (code, message)
}

pub fn send(options: &SendOptions) -> Result<Value> {
    let endpoint_text = if options.tls {
        upgrade_tls_endpoint(&options.endpoint)?
    } else {
        options.endpoint.clone()
    };
    let endpoint = parse_endpoint(&endpoint_text)?;
    let timeout = if options.timeout.is_zero() {
        Duration::from_secs(10)
    } else {
        options.timeout
    };
    let mut conn = connect_conn(&endpoint, &options.tls_ca, &options.tls_server_name, timeout)?;
    let client_hello = json!({
        "type": "hello",
        "v": 0,
        "version": { "min": 0, "max": 0 },
        "impl": "rust-client",
        "capabilities": ["ack", "dedup"],
        "transport": { "binding": endpoint.binding, "tls": conn.tls },
    });
    conn.write_frame(&client_hello)?;
    conn.flush()?;
    let hello = read_frame_value(&mut conn)?;
    if hello.get("type").and_then(Value::as_str) == Some("error") {
        let (code, message) = frame_error(&hello);
        conn.close();
        return Err(Error::new(code, message));
    }
    if hello.get("type").and_then(Value::as_str) != Some("hello") {
        conn.close();
        return Err(Error::proto("server did not answer hello"));
    }
    if options.handshake_only {
        let result = json!({
            "ok": true,
            "hello": hello,
            "binding": conn.binding,
            "tls": conn.tls,
        });
        conn.close();
        return Ok(result);
    }
    if options.envelope_file.is_empty() {
        conn.close();
        return Err(Error::proto(
            "transport-send requires --envelope-file or --handshake-only",
        ));
    }
    let envelope_bytes = std::fs::read(&options.envelope_file)
        .map_err(|err| Error::proto(format!("cannot read envelope file: {err}")))?;
    if let Err(err) = super::json::strict_validate(&envelope_bytes) {
        conn.close();
        return Err(Error::proto(format!(
            "envelope file is not strict JSON: {err}"
        )));
    }
    let envelope_text = String::from_utf8(envelope_bytes)
        .map_err(|_| Error::proto("envelope file is not valid UTF-8"))?;
    if !serde_json::from_str::<Value>(&envelope_text)
        .map(|value| value.is_object())
        .unwrap_or(false)
    {
        conn.close();
        return Err(Error::proto("envelope file must be one JSON object"));
    }
    let raw = RawValue::from_string(envelope_text)
        .map_err(|err| Error::proto(format!("cannot retain envelope bytes: {err}")))?;
    let frame = json!({
        "type": "envelope",
        "v": 0,
        "stream_id": 0,
        "envelope": raw,
    });
    conn.write_frame(&frame)?;
    conn.flush()?;
    let ack = read_frame_value(&mut conn)?;
    if ack.get("type").and_then(Value::as_str) == Some("error") {
        let (code, message) = frame_error(&ack);
        conn.close();
        return Err(Error::new(code, message));
    }
    if ack.get("type").and_then(Value::as_str) != Some("ack") {
        conn.close();
        return Err(Error::proto("response is not an ack or error frame"));
    }
    let result = json!({
        "ok": true,
        "hello": hello,
        "binding": conn.binding,
        "tls": conn.tls,
        "ack": ack,
    });
    conn.close();
    Ok(result)
}
