// Minimal mf/0 transport client for interop tests, the outbox and CLI receipts.
// It uses the same frame, hello and pinned-CA TLS semantics as the server and
// never signs or mutates an envelope.

use std::time::Duration;

use serde_json::value::RawValue;
use serde_json::{json, Value};

use super::endpoint::{parse_endpoint, upgrade_tls_endpoint};
use super::policy_gate::Gate;
use super::stream::{connect_conn, Conn};
use super::{Error, Result};

#[derive(Debug, Clone)]
pub struct SendOptions {
    pub endpoint: String,
    pub envelope_file: String,
    pub handshake_only: bool,
    pub tls: bool,
    pub tls_ca: String,
    pub tls_server_name: String,
    pub tls_client_cert: String,
    pub tls_client_key: String,
    pub timeout: Duration,
    /// Extra hello capabilities. Empty keeps the v0 baseline (`ack`, `dedup`);
    /// a policy-enabled sender adds `policy/1` so a receiver's R2 gate can tell
    /// "understood" from "silently ignored".
    pub capabilities: Vec<String>,
    /// Evaluated after hello and before the envelope is written to the wire.
    pub policy_gate: Option<Gate>,
}

#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub endpoint: String,
    pub tls: bool,
    pub tls_ca: String,
    pub tls_server_name: String,
    pub tls_client_cert: String,
    pub tls_client_key: String,
    pub timeout: Duration,
    pub capabilities: Vec<String>,
}

pub struct Client {
    pub conn: Conn,
    pub hello: Value,
}

fn read_frame_value(conn: &mut Conn) -> Result<Value> {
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

impl Client {
    pub fn connect(options: &ConnectOptions) -> Result<Self> {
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
        let mut conn = match connect_conn(
            &endpoint,
            &options.tls_ca,
            &options.tls_server_name,
            &options.tls_client_cert,
            &options.tls_client_key,
            timeout,
        ) {
            Ok(conn) => conn,
            Err(err) => {
                // On TLS/WSS the mTLS rejection can arrive after the client
                // Finished and surface as a closed channel or a WebSocket
                // read failure. Report it as the TLS failure it is, and never
                // as a usable hello.
                if endpoint.secure && err.code != "E_TLS" && err.code != "E_TLS_CONFIG" {
                    return Err(Error::new(
                        "E_TLS",
                        format!("TLS channel failed before hello: {}", err.message),
                    ));
                }
                return Err(err);
            }
        };
        let client_hello = json!({
            "type": "hello",
            "v": 0,
            "version": { "min": 0, "max": 0 },
            "impl": "rust-client",
            "capabilities": if options.capabilities.is_empty() {
                vec!["ack".to_string(), "dedup".to_string()]
            } else {
                options.capabilities.clone()
            },
            "transport": { "binding": endpoint.binding, "tls": conn.tls.clone() },
        });
        if let Err(err) = conn.write_frame(&client_hello).and_then(|()| conn.flush()) {
            conn.close();
            if endpoint.secure {
                return Err(Error::new(
                    "E_TLS",
                    format!("TLS channel failed before hello: {}", err.message),
                ));
            }
            return Err(err);
        }
        let hello = match read_frame_value(&mut conn) {
            Ok(value) => value,
            Err(err) => {
                conn.close();
                if endpoint.secure {
                    return Err(Error::new(
                        "E_TLS",
                        format!("TLS channel failed before hello: {}", err.message),
                    ));
                }
                return Err(err);
            }
        };
        if hello.get("type").and_then(Value::as_str) == Some("error") {
            let (code, message) = frame_error(&hello);
            conn.close();
            return Err(Error::new(code, message));
        }
        if hello.get("type").and_then(Value::as_str) != Some("hello") {
            conn.close();
            return Err(Error::proto("server did not answer hello"));
        }
        Ok(Self { conn, hello })
    }

    /// Capability strings the server declared in hello. A policy-enabled sender
    /// uses exactly this set for the R4 target check.
    pub fn hello_capabilities(&self) -> Vec<String> {
        self.hello
            .get("capabilities")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn send_envelope(&mut self, envelope: &[u8], stream_id: i64) -> Result<Value> {
        if envelope.is_empty() {
            return Err(Error::proto("envelope is empty"));
        }        if let Err(err) = super::json::strict_validate(envelope) {
            return Err(Error::proto(format!("envelope is not strict JSON: {err}")));
        }
        let text = std::str::from_utf8(envelope)
            .map_err(|_| Error::proto("envelope is not valid UTF-8"))?
            .to_string();
        if !serde_json::from_str::<Value>(&text)
            .map(|value| value.is_object())
            .unwrap_or(false)
        {
            return Err(Error::proto("envelope must be one JSON object"));
        }
        let raw = RawValue::from_string(text)
            .map_err(|err| Error::proto(format!("cannot retain envelope bytes: {err}")))?;
        let frame = json!({
            "type": "envelope",
            "v": 0,
            "stream_id": stream_id,
            "envelope": raw,
        });
        self.conn.write_frame(&frame)?;
        self.conn.flush()?;
        let ack = read_frame_value(&mut self.conn)?;
        if ack.get("type").and_then(Value::as_str) == Some("error") {
            let (code, message) = frame_error(&ack);
            return Err(Error::new(code, message));
        }
        if ack.get("type").and_then(Value::as_str) != Some("ack") {
            return Err(Error::proto("response is not an ack or error frame"));
        }
        Ok(ack)
    }

    pub fn close(&mut self) {
        self.conn.close();
    }
}

pub fn send(options: &SendOptions) -> Result<Value> {
    let timeout = if options.timeout.is_zero() {
        Duration::from_secs(10)
    } else {
        options.timeout
    };
    let mut client = Client::connect(&ConnectOptions {
        endpoint: options.endpoint.clone(),
        tls: options.tls,
        tls_ca: options.tls_ca.clone(),
        tls_server_name: options.tls_server_name.clone(),
        tls_client_cert: options.tls_client_cert.clone(),
        tls_client_key: options.tls_client_key.clone(),
        timeout,
        capabilities: options.capabilities.clone(),
    })?;
    if options.handshake_only {
        let result = json!({
            "ok": true,
            "hello": client.hello.clone(),
            "binding": client.conn.binding.clone(),
            "tls": client.conn.tls.clone(),
        });
        client.close();
        return Ok(result);
    }
    if options.envelope_file.is_empty() {
        client.close();
        return Err(Error::proto(
            "transport-send requires --envelope-file or --handshake-only",
        ));
    }
    let envelope_bytes = match std::fs::read(&options.envelope_file) {
        Ok(bytes) => bytes,
        Err(err) => {
            client.close();
            return Err(Error::proto(format!("cannot read envelope file: {err}")));
        }
    };
    if let Err(err) = super::json::strict_validate(&envelope_bytes) {
        client.close();
        return Err(Error::proto(format!(
            "envelope file is not strict JSON: {err}"
        )));
    }
    let envelope: Value = serde_json::from_slice(&envelope_bytes)
        .map_err(|err| Error::proto(format!("envelope file is not valid JSON: {err}")))?;
    if let Some(gate) = options.policy_gate.as_ref() {
        if gate.mode() != "off" {
            let decision = gate.evaluate(&envelope, "send", &client.hello_capabilities());
            match decision {
                Ok(decision) if decision.get("allowed") == Some(&Value::Bool(true)) => {}
                Ok(decision) => {
                    client.close();
                    let code = decision
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("E_POLICY");
                    let reason = decision
                        .get("detail")
                        .and_then(|detail| detail.get("reason"))
                        .and_then(Value::as_str)
                        .unwrap_or("policy");
                    return Err(Error::new(
                        code,
                        format!("policy denied at send: {reason}"),
                    ));
                }
                Err(err) => {
                    client.close();
                    return Err(err);
                }
            }
        }
    }
    let ack = match client.send_envelope(&envelope_bytes, 0) {
        Ok(ack) => ack,
        Err(err) => {
            client.close();
            return Err(err);
        }
    };
    let result = json!({
        "ok": true,
        "hello": client.hello.clone(),
        "binding": client.conn.binding.clone(),
        "tls": client.conn.tls.clone(),
        "ack": ack,
    });
    client.close();
    Ok(result)
}
