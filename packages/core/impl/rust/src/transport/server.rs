// Local transport server for the Rust implementation. It speaks the frozen mf/0
// frame/hello/envelope protocol over tcp://, tls://, ws://, wss://, quic://,
// pipe:// (Windows) and unix:// (POSIX) and reuses the same trust chain, replay
// cache and one-fsync journal as Node/Go.

#[cfg(feature = "quic")]
use std::net::SocketAddr;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use super::endpoint::{canonical_endpoint_with_port, parse_endpoint, upgrade_tls_endpoint, Endpoint};
use super::journal::Journal;
use super::journal_policy::{load_journal_policy, JournalPolicy};
use super::json::{is_realm, now_ms};
#[cfg(windows)]
use super::pipe;
use super::policy_gate::{Gate, GateOptions};
use super::protocol::{
    ack_frame, error_frame, frame_envelope, frame_type, new_connection_id,
};
#[cfg(feature = "quic")]
use super::quic;
use super::stream::{accept_conn, Conn, RawConn};
use super::tls::{self, ServerMaterial};
use super::trust::{validate_envelope_chain, RejectKind, TrustStore};
#[cfg(unix)]
use super::unix;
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
    pub tls_client_ca: String,
    pub journal_policy_file: String,
    /// Realm policy switch: off (default), observe or enforce.
    pub policy_mode: String,
    /// Directory holding the registry store and the policy audit. Defaults to
    /// the state directory when empty.
    pub policy_state_dir: String,
    /// Pinned capabilities (R3) for already-bound peers.
    pub required_capabilities: Vec<String>,
}

struct State {
    trust: TrustStore,
    journal: Journal,
    realm: String,
    broker: String,
    endpoint: Endpoint,
    tls_material: Option<ServerMaterial>,
    gate: Gate,
}

#[cfg(feature = "quic")]
type QuicMaterial = tls::QuicServerMaterial;
#[cfg(not(feature = "quic"))]
type QuicMaterial = ();

enum Listener {
    Tcp(TcpListener),
    #[cfg(feature = "quic")]
    Quic(quic::QuicListener),
    #[cfg(windows)]
    Pipe(pipe::PipeListener),
    #[cfg(unix)]
    Unix(unix::UnixListener),
}

impl Listener {
    fn accept(&mut self) -> Result<RawConn> {
        match self {
            Listener::Tcp(listener) => listener
                .accept()
                .map(|(stream, _)| RawConn::Tcp(stream))
                .map_err(|err| Error::new("E_UNAVAILABLE", format!("accept failed: {err}"))),
            #[cfg(feature = "quic")]
            Listener::Quic(listener) => listener.accept().map(RawConn::Quic),
            #[cfg(windows)]
            Listener::Pipe(listener) => listener.accept().map(RawConn::Pipe),
            #[cfg(unix)]
            Listener::Unix(listener) => listener.accept().map(RawConn::Unix),
        }
    }
}

fn bind_listener(
    endpoint: &Endpoint,
    quic_material: Option<&QuicMaterial>,
) -> Result<(Listener, String)> {
    match endpoint.kind {
        "tcp" | "tls" | "ws" | "wss" => {
            let listener = TcpListener::bind((endpoint.host.as_str(), endpoint.port)).map_err(
                |err| Error::new("E_UNAVAILABLE", format!("cannot bind listener: {err}")),
            )?;
            let local = listener.local_addr().map_err(|err| {
                Error::new("E_INTERNAL", format!("cannot read listener address: {err}"))
            })?;
            if !local.ip().is_loopback() {
                return Err(Error::proto("listener is not loopback"));
            }
            Ok((
                Listener::Tcp(listener),
                canonical_endpoint_with_port(endpoint, local.port()),
            ))
        }
        "quic" => {
            #[cfg(feature = "quic")]
            {
                let material = quic_material.ok_or_else(|| {
                    Error::new("E_TLS_CONFIG", "QUIC server TLS material is not loaded")
                })?;
                let address: SocketAddr = format!("{}:{}", endpoint.host, endpoint.port)
                    .parse()
                    .map_err(|_| Error::proto("invalid QUIC listen address"))?;
                let listener = quic::QuicListener::bind(address, material.config.clone())?;
                let local = listener.local_addr()?;
                Ok((
                    Listener::Quic(listener),
                    canonical_endpoint_with_port(endpoint, local.port()),
                ))
            }
            #[cfg(not(feature = "quic"))]
            {
                let _ = quic_material;
                Err(Error::new(
                    "E_UNSUPPORTED",
                    "quic NOT_IMPLEMENTED: rebuild with `cargo build --features quic`",
                ))
            }
        }
        "pipe" => {
            #[cfg(windows)]
            {
                Ok((Listener::Pipe(pipe::listen(&endpoint.path)?), endpoint.canonical()))
            }
            #[cfg(not(windows))]
            {
                Err(Error::new(
                    "E_UNSUPPORTED",
                    "named-pipe NOT_IMPLEMENTED: named-pipe is a Windows-only binding",
                ))
            }
        }
        "unix" => {
            #[cfg(unix)]
            {
                Ok((Listener::Unix(unix::listen(&endpoint.path)?), endpoint.canonical()))
            }
            #[cfg(not(unix))]
            {
                Err(Error::new(
                    "E_UNSUPPORTED",
                    "unix-socket NOT_IMPLEMENTED: AF_UNIX is not available in this Rust build",
                ))
            }
        }
        other => Err(Error::new(
            "E_UNSUPPORTED",
            format!("unsupported transport kind {other}"),
        )),
    }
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
    if !endpoint.secure
        && (!options.tls_cert.is_empty()
            || !options.tls_key.is_empty()
            || !options.tls_client_ca.is_empty())
    {
        return Err(Error::new(
            "E_TLS_CONFIG",
            "TLS material was supplied but the endpoint is not TLS; use tls://, wss:// or quic://",
        ));
    }
    if endpoint.kind == "quic" && !options.tls_client_ca.is_empty() {
        return Err(Error::new(
            "E_UNSUPPORTED",
            "mTLS is not defined over quic in this Rust build",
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
    let policy_state_dir = if options.policy_state_dir.is_empty() {
        options.state_dir.clone()
    } else {
        options.policy_state_dir.clone()
    };
    let policy_mode = if options.policy_mode.is_empty() {
        "off".to_string()
    } else {
        options.policy_mode.clone()
    };
    let gate = Gate::new(GateOptions {
        mode: policy_mode.clone(),
        realm: realm.clone(),
        state_dir: policy_state_dir,
        required_capabilities: options.required_capabilities.clone(),
        now_ms: None,
        // The accept path needs the pinned peer RIKs to verify inbound
        // cross-realm grants; the same trust store is held by `State`.
        trust: Some(trust.clone()),
    })?;
    #[cfg(feature = "quic")]
    let quic_material = if endpoint.kind == "quic" {
        Some(tls::load_quic_server_material(
            &options.tls_cert,
            &options.tls_key,
        )?)
    } else {
        None
    };
    #[cfg(not(feature = "quic"))]
    let quic_material: Option<QuicMaterial> = None;
    let tls_material = if endpoint.secure && quic_material.is_none() {
        Some(tls::load_server_material(
            &options.tls_cert,
            &options.tls_key,
            &options.tls_client_ca,
        )?)
    } else {
        None
    };
    let now = now_ms();
    let policy = if options.journal_policy_file.is_empty() {
        JournalPolicy::default()
    } else {
        load_journal_policy(&options.journal_policy_file)?
    };
    let journal = Journal::open_with_policy(
        &options.state_dir,
        trust.defaults.replay_ttl_seconds * 1000,
        trust.defaults.replay_capacity,
        now,
        policy,
    )?;
    if policy.has_retention() {
        // Retention/compaction never runs silently: it is applied at open only
        // when the policy explicitly sets retention.apply_on_open. Otherwise the
        // ready line carries the dry-run plan and an operator must run
        // `transport-journal-maintain --apply`.
        let report = journal.maintain(super::journal::MaintainOptions {
            apply: policy.retention.apply_on_open,
            now_ms: now,
        })?;
        if policy.retention.apply_on_open && !report.ok {
            let details = report
                .applied
                .errors
                .iter()
                .map(|error| format!("{}:{}", error.operation, error.message))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(Error::new(
                "E_INTERNAL",
                format!(
                    "journal maintenance failed: {}",
                    if details.is_empty() {
                        "unknown error".to_string()
                    } else {
                        details
                    }
                ),
            ));
        }
    }
    let journal_summary = journal.summary(now)?;
    let (mut listener, actual_endpoint) = bind_listener(&endpoint, quic_material.as_ref())?;
    #[cfg(feature = "quic")]
    let tls_info = if let Some(material) = &quic_material {
        material.info.clone()
    } else {
        tls_material
            .as_ref()
            .map(|material| material.info.clone())
            .unwrap_or_else(|| json!({ "active": false }))
    };
    #[cfg(not(feature = "quic"))]
    let tls_info = tls_material
        .as_ref()
        .map(|material| material.info.clone())
        .unwrap_or_else(|| json!({ "active": false }));
    let state = Arc::new(State {
        trust,
        journal,
        realm,
        broker,
        endpoint: endpoint.clone(),
        tls_material,
        gate,
    });
    let ready = json!({
        "impl": "rust",
        "binding": endpoint.binding,
        "endpoint": actual_endpoint,
        "pid": std::process::id(),
        "tls": tls_info,
        "trust": { "realms": state.trust.realm_names() },
        "journal": journal_summary,
        "policy": { "mode": state.gate.mode(), "capabilities": hello_capabilities(&state.gate) },
    });
    println!("MF_TRANSPORT_READY {}", serde_json::to_string(&ready).unwrap_or_default());
    use std::io::Write as _;
    let _ = std::io::stdout().flush();

    loop {
        match listener.accept() {
            Ok(raw) => {
                raw.set_nodelay();
                let state = state.clone();
                let _ = std::thread::Builder::new()
                    .name("mf-rust-conn".to_string())
                    .stack_size(256 * 1024)
                    .spawn(move || {
                        serve_connection(raw, state);
                    });
            }
            Err(_) => break,
        }
    }
    Ok(())
}

fn serve_connection(raw: RawConn, state: Arc<State>) {
    let mut conn = match accept_conn(raw, &state.endpoint, state.tls_material.as_ref()) {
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
        "capabilities": hello_capabilities(&state.gate),
        "realm": state.realm,
        "transport": { "binding": state.endpoint.binding, "tls": conn.tls },
    });
    let peer_capabilities: Vec<String> = hello
        .get("capabilities")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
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
                if !handle_envelope(
                    &mut conn,
                    &body,
                    &state,
                    &connection_id,
                    &peer_capabilities,
                ) {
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

/// Only a policy-enabled listener may claim `policy/1`: advertising it in `off`
/// would let a sender believe a policy envelope was understood while the
/// receiver deliberately ignores it (the silent-downgrade channel R2/R4 close).
fn hello_capabilities(gate: &Gate) -> Vec<&'static str> {
    let mut capabilities = vec![
        "ack",
        "dedup",
        "spool",
        "cert-chain",
        "replay-cache",
        "tls",
        "ws",
        "wss",
    ];
    if gate.mode() != "off" {
        capabilities.push("policy/1");
    }
    capabilities
}

fn handle_envelope(
    conn: &mut Conn,
    body: &[u8],
    state: &State,
    connection_id: &str,
    peer_capabilities: &[String],
) -> bool {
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
    // Policy gate (off/observe/enforce). Runs after signature/trust admission and
    // before the journal append, so a denied envelope is never persisted and
    // never delivered. In observe mode `allowed` stays true and only the audit is
    // written.
    if state.gate.mode() != "off" {
        let envelope_value: Value = match serde_json::from_slice(envelope.get().as_bytes()) {
            Ok(value) => value,
            Err(_) => {
                let _ = conn.write_frame(&error_frame(
                    "E_INTERNAL",
                    "policy evaluation failed: envelope is not JSON",
                    connection_id,
                ));
                return false;
            }
        };
        let decision = match state.gate.evaluate(&envelope_value, "receive", peer_capabilities) {
            Ok(decision) => decision,
            Err(err) => {
                let _ = conn.write_frame(&error_frame(
                    "E_INTERNAL",
                    &format!("policy evaluation failed: {err}"),
                    connection_id,
                ));
                return false;
            }
        };
        if decision.get("allowed") != Some(&Value::Bool(true)) {
            let code = decision
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("E_POLICY");
            return conn
                .write_frame(&ack_frame(
                    &admission.msg_id,
                    "rejected",
                    Some(code),
                    &state.realm,
                    &state.broker,
                    stream_id,
                ))
                .is_ok();
        }
    }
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
