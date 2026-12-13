// Rust transport slice: frozen mf/0 frames over loopback TCP, raw TLS (rustls),
// WebSocket and WebSocket-over-TLS, Windows named pipe and POSIX AF_UNIX, with
// the same hello, Ed25519 certificate/SAK admission, replay cache, one-fsync
// dedup+spool journal, sender outbox and receipt state machine as Node/Go.
//
// QUIC is an opt-in Rust binding (`--features quic`): quinn + rustls TLS 1.3
// carry the unchanged mf/0 frame stream over one bidirectional stream. Without
// the feature the binding is not compiled and reports NOT_IMPLEMENTED; the
// default build needs no C toolchain. Go implements quic:// with quic-go; Node
// QUIC remains NOT_IMPLEMENTED, and no cross-implementation QUIC number is
// claimed. Named pipe and Unix socket are
// platform-aware: only the binding the runtime can actually open is reported
// IMPLEMENTED.
//
// Local quota/rate-limit transport wiring (docs/quota-transport-20261213.md) is
// NOT_IMPLEMENTED in Rust: the accept path, the one-shot send and the outbox do
// not consult a quota store and never emit E_RATE_LIMIT/E_UNAVAILABLE from this
// gate. The Node and Go implementations carry the wiring; Rust remains a
// follow-up (same policy as the earlier quota CLI slice).

/// Status of the Rust transport quota gate. Kept explicit so no caller or test
/// can mistake the Rust transport for being quota-enforced.
pub const QUOTA_GATE_STATUS: &str = "NOT_IMPLEMENTED";

pub mod client;
pub mod endpoint;
pub mod journal;
pub mod journal_policy;
pub mod json;
pub mod outbox;
pub mod peer_grants;
#[cfg(windows)]
pub mod pipe;
#[cfg(windows)]
mod pipe_acl_windows;
pub mod policy_gate;
pub mod protocol;
#[cfg(feature = "quic")]
pub mod quic;
pub mod receipt;
pub mod server;
pub mod stream;
pub mod tls;
pub mod trust;
#[cfg(unix)]
pub mod unix;
pub mod ws;

use std::fmt;
use std::time::Duration;

use serde_json::{json, Value};

use crate::policy::POLICY_MODES;
use crate::policy_state::{self, SetModeOptions};
use crate::transport::policy_gate::{Gate, GateOptions};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: String,
    pub message: String,
}

impl Error {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }

    pub fn proto(message: impl Into<String>) -> Self {
        Self::new("E_PROTO", message)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn compiled_features() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut features = Vec::new();
    #[cfg(feature = "quic")]
    features.push("quic");
    features
}

pub fn status() -> Value {
    let features = compiled_features();
    let quic_enabled = features.contains(&"quic");
    let unix_status = if cfg!(unix) { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" };
    let pipe_status = if cfg!(windows) { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" };
    let unix_note = if cfg!(unix) {
        "POSIX AF_UNIX local socket; TLS over a Unix socket is not defined"
    } else {
        "POSIX-only binding; AF_UNIX is not available in this Rust build"
    };
    let pipe_note = if cfg!(windows) {
        "Windows named pipe; byte mode with PIPE_REJECT_REMOTE_CLIENTS and an explicit protected DACL granting full control only to LOCAL SYSTEM and the current user (Everyone/ANONYMOUS LOGON absent). Windows caps one pipe name at 255 concurrent instances and TLS is not layered over a named pipe."
    } else {
        "Windows-only binding; this runtime is not Windows"
    };
    let (quic_status, quic_skeleton, quic_endpoint, quic_tls, quic_note) = if quic_enabled {
        (
            "IMPLEMENTED",
            false,
            Some("quic://127.0.0.1:<port>"),
            "on (TLSv1.3, ALPN mf/0, pinned CA)",
            "quinn 0.11 + rustls; one bidirectional stream carries the mf/0 frame stream. Node remains NOT_IMPLEMENTED; Go implements quic:// with quic-go and Go↔Rust QUIC interop is measured in the Go slice (impl/go/tests/quic-interop.mjs).",
        )
    } else {
        (
            "NOT_IMPLEMENTED",
            true,
            None,
            "off (feature quic not compiled)",
            "QUIC support is not compiled in; rebuild with `cargo build --features quic` (Windows GNU needs MinGW gcc/dlltool for ring).",
        )
    };
    let tls_provider = if quic_enabled {
        "rustls 0.23 (RustCrypto provider for TCP; ring provider for QUIC/TLS 1.3)"
    } else {
        "rustls 0.23 (RustCrypto provider)"
    };
    let quic_min_version = if quic_enabled { Some("TLSv1.3") } else { None };
    let status_note = if quic_enabled {
        "P2 transport slice: loopback IPC, raw TLS, ws/wss, platform-local named pipe or Unix socket, sender outbox and receipt state machine; QUIC (quinn/rustls, --features quic) including opt-in mTLS; Go also implements quic://; Node QUIC NOT_IMPLEMENTED"
    } else {
        "P2 transport slice: loopback IPC, raw TLS, ws/wss, platform-local named pipe or Unix socket, sender outbox and receipt state machine; QUIC feature not compiled; Node QUIC NOT_IMPLEMENTED"
    };
    json!({
        "protocol": "mf/0",
        "impl": "rust",
        "platform": std::env::consts::OS,
        "features": features,
        "tls": {
            "status": "IMPLEMENTED",
            "provider": tls_provider,
            "min_version": tls::MIN_TLS_VERSION,
            "quic_min_version": quic_min_version,
            "client_auth": "opt-in mTLS (--tls-client-ca; --tls-client-cert/--tls-client-key); default is server-certificate authentication only",
            "client_trust": "pinned CA file (--tls-ca); the system trust store is not used",
            "server_auth": "certificate + private key files (--tls-cert/--tls-key)",
            "hostname_check": "IP SAN 127.0.0.1 or explicit --tls-server-name"
        },
        "bindings": {
            "loopback-ipc": {
                "status": "IMPLEMENTED",
                "skeleton": false,
                "endpoint": "tcp://127.0.0.1:<port>",
                "tls": "off",
                "note": "same-host loopback binding used by L3 interop and the transport bench"
            },
            "loopback-tls": {
                "status": "IMPLEMENTED",
                "skeleton": false,
                "endpoint": "tls://127.0.0.1:<port>",
                "tls": "on",
                "note": "rustls over loopback TCP; client pins a CA file and verifies the server certificate"
            },
            "ws": {
                "status": "IMPLEMENTED",
                "skeleton": false,
                "endpoint": "ws://127.0.0.1:<port>/mf",
                "tls": "off",
                "note": "RFC 6455 WebSocket over loopback TCP; binary messages carry the mf/0 frame stream"
            },
            "wss": {
                "status": "IMPLEMENTED",
                "skeleton": false,
                "endpoint": "wss://127.0.0.1:<port>/mf",
                "tls": "on",
                "note": "RFC 6455 WebSocket over TLS; same CA pin and hostname verification as loopback-tls"
            },
            "unix-socket": {
                "status": unix_status,
                "skeleton": false,
                "endpoint": "unix://<path>",
                "tls": "off",
                "note": unix_note
            },
            "named-pipe": {
                "status": pipe_status,
                "skeleton": false,
                "endpoint": "pipe://<name>",
                "tls": "off",
                "note": pipe_note
            },
            "quic": {
                "status": quic_status,
                "skeleton": quic_skeleton,
                "endpoint": quic_endpoint,
                "tls": quic_tls,
                "note": quic_note
            }
        },
        "outbox": {
            "status": "IMPLEMENTED",
            "states": ["pending", "sending", "accepted", "duplicate", "rejected", "timeout", "expired", "failed"]
        },
        "receipts": {
            "status": "IMPLEMENTED",
            "states": receipt::RECEIPT_STATES
        },
        "note": status_note
    })
}

pub fn l2_info() -> Value {
    let features = compiled_features();
    let quic_enabled = features.contains(&"quic");
    json!({
        "local_ipc": "IMPLEMENTED",
        "quic": if quic_enabled { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" },
        "features": features,
        "wss": "IMPLEMENTED",
        "binding": "loopback-ipc",
        "unix_socket": if cfg!(unix) { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" },
        "named_pipe": if cfg!(windows) { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" },
        "ws": "IMPLEMENTED",
        "tls": "IMPLEMENTED",
        "note": if quic_enabled {
            "Rust transport: loopback IPC, raw TLS, WebSocket ws/wss, platform-local named pipe or Unix socket, QUIC (--features quic) including opt-in mTLS; Go also implements quic://; Node QUIC NOT_IMPLEMENTED"
        } else {
            "Rust transport: loopback IPC, raw TLS, WebSocket ws/wss, platform-local named pipe or Unix socket; QUIC feature not compiled; Node QUIC NOT_IMPLEMENTED"
        }
    })
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

fn usage() {
    eprintln!(
        "mf-broker (rust) transport commands:\n  \
         transport-serve --listen <endpoint> --trust <file> --state-dir <dir> [--realm <realm>]\n                 \
         [--policy-mode off|observe|enforce] [--policy-state-dir <dir>]\n                 \
         [--tls] [--tls-cert <pem> --tls-key <pem>] [--tls-client-ca <pem>] [--journal-policy <file>]\n  \
         transport-policy-mode --state-dir <dir> --realm <realm> --mode off|observe|enforce\n                 \
         --actor <rik-key-id> [--trust <file>] [--policy-mode <default>] [--now <RFC3339>] [--apply]\n  \
         transport-send --endpoint <endpoint> --envelope-file <file> [--handshake-only]\n                \
         [--state-dir <dir>] [--realm <realm>] [--policy-mode off|observe|enforce]\n                \
         [--tls] [--tls-ca <pem>] [--tls-server-name <name>]\n                \
         [--tls-client-cert <pem> --tls-client-key <pem>]\n  \
         transport-deliver --endpoint <endpoint> --envelope-file <file> --state-dir <dir>\n                 \
         [--realm <realm>] [--policy-mode off|observe|enforce]\n                 \
         [--tls] [--tls-ca <pem>] [--tls-server-name <name>] [--max-attempts N]\n                 \
         [--retry-window-ms N] [--backoff-ms 1000,2000]\n                 \
         [--tls-client-cert <pem> --tls-client-key <pem>]\n  \
         transport-outbox --state-dir <dir> [--id <envelope-id>]\n  \
         transport-receipt-apply --state-dir <dir> --trust <file> --receipt-file <file>\n  \
         transport-receipt-state --state-dir <dir> --msg-id <uuidv7>\n  \
         transport-journal-maintain --state-dir <dir> [--journal-policy <file>]\n                 \
         [--apply] [--now <RFC3339 UTC>]\n  \
         transport-spool --state-dir <dir>\n  \
         transport-status"
    );
}

fn arg_value(args: &[String], name: &str, fallback: &str) -> String {
    for (index, argument) in args.iter().enumerate() {
        if argument == name {
            if let Some(value) = args.get(index + 1) {
                return value.clone();
            }
        }
    }
    fallback.to_string()
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|argument| argument == name)
}

fn positive_duration(args: &[String], name: &str, fallback_ms: u64) -> Result<Duration> {
    let raw = arg_value(args, name, "");
    if raw.is_empty() {
        return Ok(Duration::from_millis(fallback_ms));
    }
    let millis: u64 = raw
        .parse()
        .map_err(|_| Error::proto(format!("{name} must be a positive integer (milliseconds)")))?;
    if millis == 0 {
        return Err(Error::proto(format!("{name} must be a positive integer")));
    }
    Ok(Duration::from_millis(millis))
}

fn positive_i64(args: &[String], name: &str, fallback: i64) -> Result<i64> {
    let raw = arg_value(args, name, "");
    if raw.is_empty() {
        return Ok(fallback);
    }
    let value: i64 = raw
        .parse()
        .map_err(|_| Error::proto(format!("{name} must be a positive integer")))?;
    if value <= 0 {
        return Err(Error::proto(format!("{name} must be a positive integer")));
    }
    Ok(value)
}

fn positive_usize(args: &[String], name: &str, fallback: usize) -> Result<usize> {
    let raw = arg_value(args, name, "");
    if raw.is_empty() {
        return Ok(fallback);
    }
    let value: usize = raw
        .parse()
        .map_err(|_| Error::proto(format!("{name} must be a positive integer")))?;
    if value == 0 {
        return Err(Error::proto(format!("{name} must be a positive integer")));
    }
    Ok(value)
}

fn backoff_ms(args: &[String]) -> Result<Vec<u64>> {
    let raw = arg_value(args, "--backoff-ms", "");
    if raw.is_empty() {
        return Ok(vec![1000, 2000, 5000, 15_000, 60_000]);
    }
    let values: Vec<u64> = raw
        .split(',')
        .filter_map(|part| part.trim().parse::<u64>().ok())
        .collect();
    if values.is_empty() {
        return Err(Error::proto(
            "--backoff-ms must be a comma-separated list of milliseconds",
        ));
    }
    Ok(values)
}

fn print_json(value: &Value) {
    match serde_json::to_string(value) {
        Ok(text) => println!("{text}"),
        Err(err) => {
            eprintln!("cannot encode JSON: {err}");
            std::process::exit(3);
        }
    }
}

fn print_failure(error: &Error, exit_code: i32) -> i32 {
    print_json(&json!({
        "ok": false,
        "error": { "code": error.code, "message": error.message },
    }));
    eprintln!("transport: {error}");
    exit_code
}

fn read_strict_file(file: &str, label: &str) -> Result<Value> {
    let bytes = std::fs::read(file)
        .map_err(|err| Error::proto(format!("cannot read {label}: {err}")))?;
    json::strict_validate(&bytes)
        .map_err(|err| Error::proto(format!("{label} is not strict JSON: {err}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|err| Error::proto(format!("{label} is not valid JSON: {err}")))
}

fn state_error(error: policy_state::PolicyStateError) -> Error {
    Error::new(error.code, error.message)
}

#[derive(Debug, Clone)]
struct ResolvedMode {
    mode: String,
    source: &'static str,
    revision: i64,
    actor: Option<String>,
}

/// Resolve the effective realm mode.
///
/// An audited switch (`policy-mode.json`) always wins: a command-line flag that
/// disagrees with the persisted value is a start-time error, never an override.
/// The flag only chooses the mode when no switch has ever been applied.
fn resolve_policy_mode(
    args: &[String],
    state_dir: &str,
    command: &str,
) -> Result<ResolvedMode> {
    let requested = arg_value(args, "--policy-mode", "");
    if !requested.is_empty() && !POLICY_MODES.contains(&requested.as_str()) {
        return Err(Error::proto("--policy-mode must be off, observe or enforce"));
    }
    if state_dir.is_empty() {
        if requested.is_empty() {
            return Ok(ResolvedMode {
                mode: "off".to_string(),
                source: "default",
                revision: 0,
                actor: None,
            });
        }
        return Err(Error::proto(format!(
            "{command} --policy-mode requires --state-dir (realm registry)"
        )));
    }
    let persisted = policy_state::load_mode(state_dir, "off").map_err(state_error)?;
    if persisted.persisted {
        if !requested.is_empty() && requested != persisted.mode {
            return Err(Error::new(
                "E_POLICY",
                format!(
                    "--policy-mode {requested} conflicts with the audited mode {}; switch it with transport-policy-mode instead of overriding the audited value",
                    persisted.mode
                ),
            ));
        }
        return Ok(ResolvedMode {
            mode: persisted.mode,
            source: "policy-mode.json",
            revision: persisted.revision,
            actor: persisted.actor,
        });
    }
    let source = if requested.is_empty() { "default" } else { "flag" };
    let mode = if requested.is_empty() {
        "off".to_string()
    } else {
        requested
    };
    Ok(ResolvedMode {
        mode,
        source,
        revision: 0,
        actor: None,
    })
}

fn gate_from(
    resolved: &ResolvedMode,
    realm: &str,
    state_dir: &str,
    required_capabilities: Vec<String>,
) -> Result<Option<Gate>> {
    if resolved.mode == "off" {
        return Ok(None);
    }
    Gate::new(GateOptions {
        mode: resolved.mode.clone(),
        realm: realm.to_string(),
        state_dir: state_dir.to_string(),
        required_capabilities,
        now_ms: None,
        trust: None,
    })
    .map(Some)
}

fn policy_capabilities(gate: &Option<Gate>) -> Vec<String> {
    if gate.is_some() {
        vec![
            "ack".to_string(),
            "dedup".to_string(),
            "policy/1".to_string(),
        ]
    } else {
        Vec::new()
    }
}

fn run_serve(args: &[String]) -> i32 {
    if !arg_value(args, "--public-key", "").is_empty() {
        eprintln!("transport-serve: --public-key is no longer accepted; supply --trust <file>");
        return 3;
    }
    let state_dir = arg_value(args, "--state-dir", "");
    let realm = arg_value(args, "--realm", "local");
    let resolved = match resolve_policy_mode(args, &state_dir, "transport-serve") {
        Ok(resolved) => resolved,
        Err(error) => return print_failure(&error, 3),
    };
    if !state_dir.is_empty() {
        let at = json::format_timestamp(json::now_ms());
        let entry = json!({
            "at": at,
            "op": "policy.serve-start",
            "mode": resolved.mode,
            "source": resolved.source,
            "revision": resolved.revision,
            "actor": resolved.actor,
            "realm": realm,
        });
        if let Err(error) = policy_state::append_audit(&state_dir, entry) {
            return print_failure(&state_error(error), 3);
        }
    }
    let options = server::ServerOptions {
        listen: arg_value(args, "--listen", "tcp://127.0.0.1:0"),
        trust_file: arg_value(args, "--trust", ""),
        state_dir: state_dir.clone(),
        realm,
        broker: arg_value(args, "--broker", "mf-rust"),
        tls: has_flag(args, "--tls"),
        tls_cert: arg_value(args, "--tls-cert", ""),
        tls_key: arg_value(args, "--tls-key", ""),
        tls_client_ca: arg_value(args, "--tls-client-ca", ""),
        journal_policy_file: arg_value(args, "--journal-policy", ""),
        policy_mode: resolved.mode,
        policy_state_dir: arg_value(args, "--policy-state-dir", ""),
        required_capabilities: Vec::new(),
    };
    match server::serve(&options) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("transport-serve: {error}");
            3
        }
    }
}

fn run_policy_mode(args: &[String]) -> i32 {
    let state_dir = arg_value(args, "--state-dir", "");
    if state_dir.is_empty() {
        eprintln!("transport-policy-mode requires --state-dir");
        return 3;
    }
    let realm = arg_value(args, "--realm", "");
    if realm.is_empty() {
        eprintln!("transport-policy-mode requires --realm");
        return 3;
    }
    let mode = arg_value(args, "--mode", "");
    if mode.is_empty() {
        eprintln!("transport-policy-mode requires --mode <off|observe|enforce>");
        return 3;
    }
    let actor = arg_value(args, "--actor", "");
    if actor.is_empty() {
        eprintln!("transport-policy-mode requires --actor <rik-key-id>");
        return 3;
    }
    let trust_file = arg_value(args, "--trust", "");
    let rik_key_id = if trust_file.is_empty() {
        None
    } else {
        let trust = match trust::TrustStore::load(&trust_file) {
            Ok(trust) => trust,
            Err(error) => return print_failure(&error, 2),
        };
        trust.realm(&realm).map(|entry| entry.rik_key_id.clone())
    };
    let now = arg_value(args, "--now", "");
    let options = SetModeOptions {
        realm: realm.clone(),
        mode,
        actor,
        now: if now.is_empty() { None } else { Some(now) },
        local_realm: Some(realm),
        rik_key_id,
        current_mode: Some(arg_value(args, "--policy-mode", "off")),
        apply: has_flag(args, "--apply"),
    };
    match policy_state::set_mode(&state_dir, &options) {
        Ok(result) => {
            print_json(&result);
            0
        }
        Err(error) => print_failure(&state_error(error), 2),
    }
}

fn run_send(args: &[String]) -> i32 {
    let endpoint = arg_value(args, "--endpoint", "");
    if endpoint.is_empty() {
        eprintln!("transport-send requires --endpoint");
        return 3;
    }
    let handshake_only = has_flag(args, "--handshake-only");
    let envelope_file = arg_value(args, "--envelope-file", "");
    if !handshake_only && envelope_file.is_empty() {
        eprintln!("transport-send requires --envelope-file or --handshake-only");
        return 3;
    }
    let timeout = match positive_duration(args, "--timeout-ms", 10_000) {
        Ok(timeout) => timeout,
        Err(error) => return print_failure(&error, 3),
    };
    let state_dir = arg_value(args, "--state-dir", "");
    let realm = arg_value(args, "--realm", "local");
    let resolved = match resolve_policy_mode(args, &state_dir, "transport-send") {
        Ok(resolved) => resolved,
        Err(error) => return print_failure(&error, 3),
    };
    let gate = match gate_from(&resolved, &realm, &state_dir, Vec::new()) {
        Ok(gate) => gate,
        Err(error) => return print_failure(&error, 3),
    };
    let capabilities = policy_capabilities(&gate);
    let options = client::SendOptions {
        endpoint,
        envelope_file,
        handshake_only,
        tls: has_flag(args, "--tls"),
        tls_ca: arg_value(args, "--tls-ca", ""),
        tls_server_name: arg_value(args, "--tls-server-name", ""),
        tls_client_cert: arg_value(args, "--tls-client-cert", ""),
        tls_client_key: arg_value(args, "--tls-client-key", ""),
        timeout,
        capabilities,
        policy_gate: gate,
    };
    match client::send(&options) {
        Ok(result) => {
            print_json(&result);
            0
        }
        Err(error) => print_failure(&error, 2),
    }
}

fn run_deliver(args: &[String]) -> i32 {
    let endpoint = arg_value(args, "--endpoint", "");
    let envelope_file = arg_value(args, "--envelope-file", "");
    let state_dir = arg_value(args, "--state-dir", "");
    if endpoint.is_empty() || envelope_file.is_empty() || state_dir.is_empty() {
        eprintln!("transport-deliver requires --endpoint, --envelope-file and --state-dir");
        return 3;
    }
    let timeout = match positive_duration(args, "--timeout-ms", 10_000) {
        Ok(timeout) => timeout,
        Err(error) => return print_failure(&error, 3),
    };
    let max_attempts = match positive_usize(args, "--max-attempts", 8) {
        Ok(value) => value,
        Err(error) => return print_failure(&error, 3),
    };
    let retry_window_ms = match positive_i64(args, "--retry-window-ms", 3_600_000) {
        Ok(value) => value,
        Err(error) => return print_failure(&error, 3),
    };
    let backoff = match backoff_ms(args) {
        Ok(value) => value,
        Err(error) => return print_failure(&error, 3),
    };
    let envelope = match read_strict_file(&envelope_file, "envelope file") {
        Ok(value) => value,
        Err(error) => return print_failure(&error, 2),
    };
    let outbox = match outbox::Outbox::new(&state_dir) {
        Ok(outbox) => outbox,
        Err(error) => return print_failure(&error, 2),
    };
    let realm = arg_value(args, "--realm", "local");
    let resolved = match resolve_policy_mode(args, &state_dir, "transport-deliver") {
        Ok(resolved) => resolved,
        Err(error) => return print_failure(&error, 3),
    };
    let gate = match gate_from(&resolved, &realm, &state_dir, Vec::new()) {
        Ok(gate) => gate,
        Err(error) => return print_failure(&error, 3),
    };
    let capabilities = policy_capabilities(&gate);
    let options = outbox::DeliverOptions {
        endpoint,
        timeout,
        max_attempts,
        retry_window_ms,
        backoff_ms: backoff,
        tls: has_flag(args, "--tls"),
        tls_ca: arg_value(args, "--tls-ca", ""),
        tls_server_name: arg_value(args, "--tls-server-name", ""),
        tls_client_cert: arg_value(args, "--tls-client-cert", ""),
        tls_client_key: arg_value(args, "--tls-client-key", ""),
        policy_gate: gate,
        capabilities,
    };
    let record = match outbox::deliver(&outbox, &envelope, &options) {
        Ok(record) => record,
        Err(error) => return print_failure(&error, 2),
    };
    let success = record.state == "accepted" || record.state == "duplicate";
    let mut result = outbox::summarize(&record);
    let receipt_state = if success {
        receipt::ReceiptStore::new(&state_dir)
            .ok()
            .and_then(|store| {
                store
                    .ensure_accepted(&record.envelope_id, json::now_ms())
                    .ok()
            })
            .map(|state| state.state)
    } else {
        None
    };
    if let Some(object) = result.as_object_mut() {
        object.insert("receipt_state".to_string(), json!(receipt_state));
        object.insert("ack".to_string(), json!(record.last_ack_state));
    }
    print_json(&result);
    if success {
        0
    } else {
        2
    }
}

fn run_outbox(args: &[String]) -> i32 {
    let state_dir = arg_value(args, "--state-dir", "");
    if state_dir.is_empty() {
        eprintln!("transport-outbox requires --state-dir");
        return 3;
    }
    let outbox = match outbox::Outbox::new(&state_dir) {
        Ok(outbox) => outbox,
        Err(error) => return print_failure(&error, 2),
    };
    let id = arg_value(args, "--id", "");
    if !id.is_empty() {
        match outbox.get(&id) {
            Ok(Some(record)) => {
                let mut item = outbox::summarize(&record);
                if let Some(object) = item.as_object_mut() {
                    object.insert("envelope".to_string(), record.envelope.clone());
                }
                print_json(&json!({ "ok": true, "item": item }));
                0
            }
            Ok(None) => {
                print_json(&json!({
                    "ok": false,
                    "error": { "code": "E_NOT_FOUND", "message": format!("no outbox record {id}") }
                }));
                2
            }
            Err(error) => print_failure(&error, 2),
        }
    } else {
        match outbox.list() {
            Ok(records) => {
                let items: Vec<Value> = records.iter().map(outbox::summarize).collect();
                print_json(&json!({ "ok": true, "items": items }));
                0
            }
            Err(error) => print_failure(&error, 2),
        }
    }
}

fn run_receipt_apply(args: &[String]) -> i32 {
    let state_dir = arg_value(args, "--state-dir", "");
    let trust_file = arg_value(args, "--trust", "");
    let receipt_file = arg_value(args, "--receipt-file", "");
    if state_dir.is_empty() || trust_file.is_empty() || receipt_file.is_empty() {
        eprintln!("transport-receipt-apply requires --state-dir, --trust and --receipt-file");
        return 3;
    }
    let trust = match trust::TrustStore::load(&trust_file) {
        Ok(trust) => trust,
        Err(error) => return print_failure(&error, 2),
    };
    let bytes = match std::fs::read(&receipt_file) {
        Ok(bytes) => bytes,
        Err(error) => return print_failure(&Error::proto(format!("cannot read receipt file: {error}")), 2),
    };
    let store = match receipt::ReceiptStore::new(&state_dir) {
        Ok(store) => store,
        Err(error) => return print_failure(&error, 2),
    };
    match store.apply(&bytes, &trust, json::now_ms()) {
        Ok(result) => {
            let mut response = json!({ "ok": true });
            if let (Some(target), Some(source)) = (response.as_object_mut(), result.as_object()) {
                for (key, value) in source {
                    target.insert(key.clone(), value.clone());
                }
            }
            print_json(&response);
            0
        }
        Err(error) => print_failure(&error, 2),
    }
}

fn run_receipt_state(args: &[String]) -> i32 {
    let state_dir = arg_value(args, "--state-dir", "");
    let msg_id = arg_value(args, "--msg-id", "");
    if state_dir.is_empty() || msg_id.is_empty() {
        eprintln!("transport-receipt-state requires --state-dir and --msg-id");
        return 3;
    }
    let store = match receipt::ReceiptStore::new(&state_dir) {
        Ok(store) => store,
        Err(error) => return print_failure(&error, 2),
    };
    match store.get(&msg_id) {
        Ok(Some(state)) => {
            print_json(&json!({ "ok": true, "state": state }));
            0
        }
        Ok(None) => {
            print_json(&json!({ "ok": false, "state": null }));
            2
        }
        Err(error) => print_failure(&error, 2),
    }
}

fn run_spool(args: &[String]) -> i32 {
    let state_dir = arg_value(args, "--state-dir", "");
    if state_dir.is_empty() {
        eprintln!("transport-spool requires --state-dir");
        return 3;
    }
    let now = json::now_ms();
    let journal = match journal::Journal::open(
        &state_dir,
        journal::DEFAULT_REPLAY_TTL_MS,
        journal::DEFAULT_REPLAY_CAPACITY,
        now,
    ) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("transport-spool: {error}");
            return 3;
        }
    };
    let items: Vec<Value> = journal
        .list()
        .into_iter()
        .map(|record| {
            json!({
                "msg_id": record.msg_id,
                "origin_realm": record.origin_realm,
                "received_at": record.received_at,
                "envelope": record.envelope,
            })
        })
        .collect();
    let summary = match journal.summary(now) {
        Ok(summary) => summary,
        Err(error) => return print_failure(&error, 3),
    };
    print_json(&json!({ "items": items, "journal": summary }));
    0
}

// `--now` is a test/evidence clock for maintenance, not a server clock
// override. Accept UTC RFC3339 with an optional 1..=3 digit fraction so the
// maintenance command stays easy to drive from tests.
fn parse_now_option(args: &[String]) -> Result<i64> {
    let raw = arg_value(args, "--now", "");
    if raw.is_empty() {
        return Ok(json::now_ms());
    }
    let value = raw.trim();
    let Some(body) = value.strip_suffix('Z') else {
        return Err(Error::proto(
            "--now must be a UTC RFC3339 timestamp ending in Z",
        ));
    };
    let (seconds, fraction) = match body.split_once('.') {
        Some((seconds, fraction)) => (seconds, fraction),
        None => (body, ""),
    };
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::proto(
            "--now must carry at most millisecond precision",
        ));
    }
    let millis = format!("{fraction:0<3}");
    let normalized = format!("{seconds}.{millis}Z");
    json::parse_timestamp(&normalized).ok_or_else(|| {
        Error::proto("--now must be a UTC RFC3339 timestamp, e.g. 2026-12-13T00:00:00.000Z")
    })
}

fn run_journal_maintain(args: &[String]) -> i32 {
    let state_dir = arg_value(args, "--state-dir", "");
    if state_dir.is_empty() {
        eprintln!("transport-journal-maintain requires --state-dir");
        return 3;
    }
    let policy = if arg_value(args, "--journal-policy", "").is_empty() {
        journal_policy::JournalPolicy::default()
    } else {
        match journal_policy::load_journal_policy(&arg_value(args, "--journal-policy", "")) {
            Ok(policy) => policy,
            Err(error) => return print_failure(&error, 3),
        }
    };
    let now = match parse_now_option(args) {
        Ok(now) => now,
        Err(error) => return print_failure(&error, 3),
    };
    let journal = match journal::Journal::open_with_policy(
        &state_dir,
        journal::DEFAULT_REPLAY_TTL_MS,
        journal::DEFAULT_REPLAY_CAPACITY,
        now,
        policy,
    ) {
        Ok(journal) => journal,
        Err(error) => {
            eprintln!("transport-journal-maintain: {error}");
            return 3;
        }
    };
    let report = match journal.maintain(journal::MaintainOptions {
        apply: has_flag(args, "--apply"),
        now_ms: now,
    }) {
        Ok(report) => report,
        Err(error) => return print_failure(&error, 3),
    };
    print_json(&json!(report));
    if report.ok {
        0
    } else {
        2
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let Some(command) = args.first().map(String::as_str) else {
        usage();
        return 3;
    };
    let rest = &args[1..];
    match command {
        "transport-status" => {
            print_json(&status());
            0
        }
        "transport-serve" => run_serve(rest),
        "transport-policy-mode" => run_policy_mode(rest),
        "transport-send" => run_send(rest),
        "transport-deliver" => run_deliver(rest),
        "transport-outbox" => run_outbox(rest),
        "transport-receipt-apply" => run_receipt_apply(rest),
        "transport-receipt-state" => run_receipt_state(rest),
        "transport-journal-maintain" => run_journal_maintain(rest),
        "transport-spool" => run_spool(rest),
        _ => {
            usage();
            3
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reports_platform_bindings() {
        let value = status();
        assert_eq!(value["protocol"], "mf/0");
        assert_eq!(value["impl"], "rust");
        for binding in ["loopback-ipc", "loopback-tls", "ws", "wss"] {
            assert_eq!(value["bindings"][binding]["status"], "IMPLEMENTED");
            assert_eq!(value["bindings"][binding]["skeleton"], false);
        }
        #[cfg(feature = "quic")]
        {
            assert_eq!(value["bindings"]["quic"]["status"], "IMPLEMENTED");
            assert_eq!(value["bindings"]["quic"]["skeleton"], false);
            assert_eq!(value["features"][0], "quic");
            assert_eq!(value["tls"]["quic_min_version"], "TLSv1.3");
        }
        #[cfg(not(feature = "quic"))]
        {
            assert_eq!(value["bindings"]["quic"]["status"], "NOT_IMPLEMENTED");
            assert_eq!(value["bindings"]["quic"]["skeleton"], true);
            assert_eq!(value["features"].as_array().map(Vec::len), Some(0));
            assert!(value["tls"]["quic_min_version"].is_null());
        }
        assert_eq!(value["tls"]["status"], "IMPLEMENTED");
        assert_eq!(value["outbox"]["status"], "IMPLEMENTED");
        assert_eq!(value["receipts"]["status"], "IMPLEMENTED");
        assert_eq!(
            value["bindings"]["named-pipe"]["status"],
            if cfg!(windows) { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" }
        );
        assert_eq!(
            value["bindings"]["unix-socket"]["status"],
            if cfg!(unix) { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" }
        );
    }

    #[test]
    fn l2_info_reports_local_ipc_and_tls() {
        let value = l2_info();
        assert_eq!(value["local_ipc"], "IMPLEMENTED");
        assert_eq!(value["tls"], "IMPLEMENTED");
        assert_eq!(value["wss"], "IMPLEMENTED");
        #[cfg(feature = "quic")]
        assert_eq!(value["quic"], "IMPLEMENTED");
        #[cfg(not(feature = "quic"))]
        assert_eq!(value["quic"], "NOT_IMPLEMENTED");
        assert_eq!(
            value["named_pipe"],
            if cfg!(windows) { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" }
        );
        assert_eq!(
            value["unix_socket"],
            if cfg!(unix) { "IMPLEMENTED" } else { "NOT_IMPLEMENTED" }
        );
    }

    #[test]
    fn arg_parsing_is_exact() {
        let args = vec![
            "--tls-cert".to_string(),
            "c.pem".to_string(),
            "--tls".to_string(),
        ];
        assert_eq!(arg_value(&args, "--tls-cert", ""), "c.pem");
        assert!(has_flag(&args, "--tls"));
        assert!(!has_flag(&args, "--tls-ca"));
    }
}
