// Loopback transport server for the Rust implementation. It speaks the frozen
// mf/0 frame/hello/envelope protocol over tcp://, tls://, ws:// and wss:// and
// reuses the same trust chain, replay cache and one-fsync journal as Node/Go.

use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use super::endpoint::{canonical_endpoint_with_port, parse_endpoint, upgrade_tls_endpoint, Endpoint};
use super::journal::Journal;
use super::json::{is_realm, now_ms};
use super::protocol::{
    ack_frame, error_frame, frame_envelope, frame_type, new_connection_id,
};
use super::stream::{accept_conn, Conn};
use super::tls::{self, ServerMaterial};
use super::trust::{validate_envelope_chain, RejectKind, TrustStore};
use super::{Error, Result};

#[derive(Debug, Clone)]
pub struct ServerOptions {
    pub listen: String,
    pub trust_file: String,
    pub state_dir: String,
    pub realm: String,
    pub broker: String,
    pub tls: bool,
    pub tls_cert: String,
    pub tls_key: String,
}

struct State {
    trust: TrustStore,
    journal: Journal,
    realm: String,
    broker: String,
    endpoint: Endpoint,
    tls_material: Option<ServerMaterial>,
}

pub fn serve(options: &ServerOptions) -> Result<()> {
    let listen = if options.listen.is_empty() {
        "tcp://127.0.0.1:0".to_string()
    } else {
        options.listen.clone()
    };
    let endpoint_text = if options.tls {
        upgrade_tls_endpoint(&listen)?
    } else {
        listen
    };
    let endpoint = parse_endpoint(&endpoint_text)?;
    if !endpoint.secure && (!options.tls_cert.is_empty() || !options.tls_key.is_empty()) {
        return Err(Error::new(
            "E_TLS_CONFIG",
            "TLS material was supplied but the endpoint is not TLS; use tls:// or wss://",
        ));
    }
    if options.trust_file.is_empty() {
        return Err(Error::proto(
            "--trust <file> is required (certificate/SAK chain trust store)",
        ));
    }
    let trust = TrustStore::load(&options.trust_file)?;
    if options.state_dir.is_empty() {
        return Err(Error::proto("--state-dir is required"));
    }
    let realm = if options.realm.is_empty() {
        "local".to_string()
    } else {
        options.realm.clone()
    };
    if !is_realm(&realm) {
        return Err(Error::proto("--realm must match ^[a-z][a-z0-9-]{2,31}$"));
    }
    let broker = if options.broker.is_empty() {
        "mf-rust".to_string()
    } else {
        options.broker.clone()
    };
    let tls_material = if endpoint.secure {
        Some(tls::load_server_material(
            &options.tls_cert,
            &options.tls_key,
        )?)
    } else {
        None
    };
    let journal = Journal::open(
        &options.state_dir,
        trust.defaults.replay_ttl_seconds * 1000,
        trust.defaults.replay_capacity,
        now_ms(),
    )?;
    let listener = TcpListener::bind((endpoint.host.as_str(), endpoint.port))
        .map_err(|err| Error::new("E_UNAVAILABLE", format!("cannot bind listener: {err}")))?;
    let local = listener
        .local_addr()
        .map_err(|err| Error::new("E_INTERNAL", format!("cannot read listener address: {err}")))?;
    if !local.ip().is_loopback() {
        return Err(Error::proto("listener is not loopback"));
    }
    let actual_endpoint = canonical_endpoint_with_port(&endpoint, local.port());
    let tls_info = tls_material
        .as_ref()
        .map(|material| material.info.clone())
        .unwrap_or_else(|| json!({ "active": false }));
    let recovery = journal.recovery();
    let state = Arc::new(State {
        trust,
        journal,
        realm,
        broker,
        endpoint: endpoint.clone(),
        tls_material,
    });
    let ready = json!({
        "impl": "rust",
        "binding": endpoint.binding,
        "endpoint": actual_endpoint,
        "pid": std::process::id(),
        "tls": tls_info,
        "trust": { "realms": state.trust.realm_names() },
        "journal": recovery,
    });
    println!("MF_TRANSPORT_READY {}", serde_json::to_string(&ready).unwrap_or_default());
    use std::io::Write as _;
    let _ = std::io::stdout().flush();

    for accepted in listener.incoming() {
        match accepted {
            Ok(tcp) => {
                let state = state.clone();
                let _ = tcp.set_nodelay(true);
                let _ = std::thread::Builder::new()
                    .name("mf-rust-conn".to_string())
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        serve_connection(tcp, state);
                    });
            }
            Err(_) => break,
        }
    }
    Ok(())
}

fn serve_connection(tcp: std::net::TcpStream, state: Arc<State>) {
    let mut conn = match accept_conn(tcp, &state.endpoint, state.tls_material.as_ref()) {
        Ok(conn) => conn,
        Err(_) => return,
    };
    conn.set_read_timeout(Some(Duration::from_secs(600)));
    let connection_id = new_connection_id();
    let first = match conn.read_frame() {
        Ok(body) => body,
        Err(err) => {
            if err.code != "E_IO" {
                let _ = conn.write_frame(&error_frame(&err.code, &err.message, &connection_id));
            }
            conn.close();
            return;
        }
    };
    let hello: Value = match serde_json::from_slice(&first) {
        Ok(value) => value,
        Err(_) => {
            send_error(&mut conn, "E_PROTO", "first frame must be hello", &connection_id);
            conn.close();
            return;
        }
    };
    if hello.get("type").and_then(Value::as_str) != Some("hello") {
        send_error(
            &mut conn,
            "E_PROTO",
            "first frame must be hello",
            &connection_id,
        );
        conn.close();
        return;
    }
    match hello.get("v") {
        None => {}
        Some(Value::Number(number)) if number.as_i64() == Some(0) => {}
        Some(_) => {
            send_error(
                &mut conn,
                "E_VERSION",
                "unsupported transport major version",
                &connection_id,
            );
            conn.close();
            return;
        }
    }
    let version = hello.get("version");
    let min = version.and_then(|value| value.get("min")).and_then(Value::as_i64);
    let max = version.and_then(|value| value.get("max")).and_then(Value::as_i64);
    let (Some(min), Some(max)) = (min, max) else {
        send_error(
            &mut conn,
            "E_PROTO",
            "hello.version must carry integer min/max",
            &connection_id,
        );
        conn.close();
        return;
    };
    if min > max {
        send_error(
            &mut conn,
            "E_PROTO",
            "hello.version must carry integer min/max",
            &connection_id,
        );
        conn.close();
        return;
    }
    if min > 0 || max < 0 {
        send_error(
            &mut conn,
            "E_VERSION",
            "no protocol version intersection",
            &connection_id,
        );
        conn.close();
        return;
    }
    let response = json!({
        "type": "hello",
        "v": 0,
        "version": { "min": 0, "max": 0 },
        "impl": "rust",
        "capabilities": ["ack", "dedup", "spool", "cert-chain", "replay-cache", "tls", "ws", "wss"],
        "realm": state.realm,
        "transport": { "binding": state.endpoint.binding, "tls": conn.tls },
    });
    if conn.write_frame(&response).is_err() {
        conn.close();
        return;
    }
    loop {
        conn.set_read_timeout(Some(Duration::from_secs(600)));
        let body = match conn.read_frame() {
            Ok(body) => body,
            Err(err) => {
                if err.code != "E_IO" {
                    let _ = conn.write_frame(&error_frame(&err.code, &err.message, &connection_id));
                }
                conn.close();
                return;
            }
        };
        match frame_type(&body).as_str() {
            "hello" => {
                send_error(
                    &mut conn,
                    "E_PROTO",
                    "hello was already negotiated",
                    &connection_id,
                );
                conn.close();
                return;
            }
            "envelope" => {
                if !handle_envelope(&mut conn, &body, &state, &connection_id) {
                    conn.close();
                    return;
                }
            }
            _ => {
                send_error(
                    &mut conn,
                    "E_UNSUPPORTED",
                    "unsupported frame type",
                    &connection_id,
                );
                conn.close();
                return;
            }
        }
    }
}

fn send_error(conn: &mut Conn, code: &str, message: &str, connection_id: &str) {
    let _ = conn.write_frame(&error_frame(code, message, connection_id));
}

fn handle_envelope(conn: &mut Conn, body: &[u8], state: &State, connection_id: &str) -> bool {
    let (envelope, stream_id) = match frame_envelope(body) {
        Ok(parsed) => parsed,
        Err(err) => {
            let _ = conn.write_frame(&error_frame(&err.code, &err.message, connection_id));
            return false;
        }
    };
    let admission = match validate_envelope_chain(envelope.get().as_bytes(), &state.trust, now_ms())
    {
        Ok(admission) => admission,
        Err(reject) => {
            if reject.kind == RejectKind::Frame {
                let _ = conn.write_frame(&error_frame(&reject.code,
                    &reject.message,
                    connection_id,
                ));
                return false;
            }
            let ack_for = if reject.msg_id.is_empty() {
                serde_json::from_slice::<Value>(envelope.get().as_bytes())
                    .ok()
                    .and_then(|value| value.get("id").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_default()
            } else {
                reject.msg_id
            };
            return conn
                .write_frame(&ack_frame(
                    &ack_for,
                    "rejected",
                    Some(reject.code.as_str()),
                    &state.realm,
                    &state.broker,
                    stream_id,
                ))
                .is_ok();
        }
    };
    if std::env::var("MF_TRANSPORT_CRASH_BEFORE_APPEND").as_deref() == Ok("1") {
        std::process::exit(98);
    }
    let outcome = match state.journal.accept(
        &admission.origin_realm,
        &admission.msg_id,
        &admission.key_id,
        &admission.nonce,
        envelope,
        now_ms(),
    ) {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = conn.write_frame(&error_frame(
                "E_INTERNAL",
                &format!("journal append failed: {}", err.message),
                connection_id,
            ));
            return false;
        }
    };
    if outcome.replay {
        return conn
            .write_frame(&ack_frame(
                &admission.msg_id,
                "rejected",
                Some("E_REPLAY"),
                &state.realm,
                &state.broker,
                stream_id,
            ))
            .is_ok();
    }
    if std::env::var("MF_TRANSPORT_CRASH_AFTER_APPEND").as_deref() == Ok("1") && !outcome.duplicate
    {
        std::process::exit(99);
    }
    let ack_state = if outcome.duplicate {
        "duplicate"
    } else {
        "accepted"
    };
    conn.write_frame(&ack_frame(
        &admission.msg_id,
        ack_state,
        None,
        &state.realm,
        &state.broker,
        stream_id,
    ))
    .is_ok()
}



