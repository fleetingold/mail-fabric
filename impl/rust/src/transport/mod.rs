// Rust transport slice: frozen mf/0 frames over loopback TCP, raw TLS (rustls),
// WebSocket and WebSocket-over-TLS, with the same hello, Ed25519 certificate/SAK
// admission, replay cache and one-fsync dedup+spool journal as Node/Go.
//
// QUIC, Windows named pipes and Unix sockets are explicit NOT_IMPLEMENTED
// bindings: they fail closed and are never assigned a bench number.

pub mod client;
pub mod endpoint;
pub mod journal;
pub mod json;
pub mod protocol;
pub mod server;
pub mod stream;
pub mod tls;
pub mod trust;
pub mod ws;

use std::fmt;
use std::time::Duration;

use serde_json::{json, Value};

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

pub fn status() -> Value {
    json!({
        "protocol": "mf/0",
        "impl": "rust",
        "platform": std::env::consts::OS,
        "tls": {
            "status": "IMPLEMENTED",
            "provider": "rustls 0.23 (RustCrypto provider)",
            "min_version": tls::MIN_TLS_VERSION,
            "client_auth": "none (server certificate only)",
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
                "status": "NOT_IMPLEMENTED",
                "skeleton": false,
                "tls": "off",
                "note": "POSIX local API binding; not implemented in the Rust transport"
            },
            "named-pipe": {
                "status": "NOT_IMPLEMENTED",
                "skeleton": false,
                "tls": "off",
                "note": "Windows local API binding; not implemented in the Rust transport"
            },
            "quic": {
                "status": "NOT_IMPLEMENTED",
                "skeleton": true,
                "tls": "on",
                "note": "skeleton only; no QUIC stack is wired"
            }
        },
        "note": "P2 transport slice: loopback IPC, raw TLS and ws/wss; QUIC, named pipe and unix socket are explicit NOT_IMPLEMENTED bindings"
    })
}

pub fn l2_info() -> Value {
    json!({
        "local_ipc": "IMPLEMENTED",
        "quic": "NOT_IMPLEMENTED",
        "wss": "IMPLEMENTED",
        "binding": "loopback-ipc",
        "unix_socket": "NOT_IMPLEMENTED",
        "named_pipe": "NOT_IMPLEMENTED",
        "ws": "IMPLEMENTED",
        "tls": "IMPLEMENTED",
        "note": "Rust transport slice: loopback IPC, raw TLS, WebSocket ws/wss; QUIC/named pipe/unix socket NOT_IMPLEMENTED"
    })
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

fn usage() {
    eprintln!(
        "mf-broker (rust) transport commands:\n  \
         transport-serve --listen <endpoint> --trust <file> --state-dir <dir> [--realm <realm>]\n                 \
         [--tls] [--tls-cert <pem> --tls-key <pem>]\n  \
         transport-send --endpoint <endpoint> --envelope-file <file> [--handshake-only]\n                \
         [--tls] [--tls-ca <pem>] [--tls-server-name <name>]\n  \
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

fn run_serve(args: &[String]) -> i32 {
    if !arg_value(args, "--public-key", "").is_empty() {
        eprintln!("transport-serve: --public-key is no longer accepted; supply --trust <file>");
        return 3;
    }
    let options = server::ServerOptions {
        listen: arg_value(args, "--listen", "tcp://127.0.0.1:0"),
        trust_file: arg_value(args, "--trust", ""),
        state_dir: arg_value(args, "--state-dir", ""),
        realm: arg_value(args, "--realm", "local"),
        broker: arg_value(args, "--broker", "mf-rust"),
        tls: has_flag(args, "--tls"),
        tls_cert: arg_value(args, "--tls-cert", ""),
        tls_key: arg_value(args, "--tls-key", ""),
    };
    match server::serve(&options) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("transport-serve: {error}");
            3
        }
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
    let options = client::SendOptions {
        endpoint,
        envelope_file,
        handshake_only,
        tls: has_flag(args, "--tls"),
        tls_ca: arg_value(args, "--tls-ca", ""),
        tls_server_name: arg_value(args, "--tls-server-name", ""),
        timeout,
    };
    match client::send(&options) {
        Ok(result) => {
            print_json(&result);
            0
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
    let journal = match journal::Journal::open(&state_dir, 24 * 3600 * 1000, 10_000, now) {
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
    print_json(&json!({ "items": items, "journal": journal.recovery() }));
    0
}

fn run_not_implemented(command: &str) -> i32 {
    let error = Error::new(
        "E_UNSUPPORTED",
        format!("{command} is NOT_IMPLEMENTED in the Rust transport"),
    );
    print_failure(&error, 3)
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
        "transport-send" => run_send(rest),
        "transport-spool" => run_spool(rest),
        "transport-deliver" | "transport-outbox" | "transport-receipt-apply"
        | "transport-receipt-state" => run_not_implemented(command),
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
    fn status_reports_implemented_core_bindings() {
        let value = status();
        assert_eq!(value["protocol"], "mf/0");
        assert_eq!(value["impl"], "rust");
        for binding in ["loopback-ipc", "loopback-tls", "ws", "wss"] {
            assert_eq!(value["bindings"][binding]["status"], "IMPLEMENTED");
            assert_eq!(value["bindings"][binding]["skeleton"], false);
        }
        for binding in ["unix-socket", "named-pipe", "quic"] {
            assert_eq!(value["bindings"][binding]["status"], "NOT_IMPLEMENTED");
        }
        assert_eq!(value["bindings"]["quic"]["skeleton"], true);
        assert_eq!(value["tls"]["status"], "IMPLEMENTED");
    }

    #[test]
    fn l2_info_reports_local_ipc_and_tls() {
        let value = l2_info();
        assert_eq!(value["local_ipc"], "IMPLEMENTED");
        assert_eq!(value["tls"], "IMPLEMENTED");
        assert_eq!(value["wss"], "IMPLEMENTED");
        assert_eq!(value["quic"], "NOT_IMPLEMENTED");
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
