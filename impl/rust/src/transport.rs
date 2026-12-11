// Transport binding status for the Rust skeleton. No transport binding is
// implemented here; every binding is reported explicitly so no interop or bench
// number can imply Rust transport support.

use serde_json::{json, Value};

pub fn status() -> Value {
    json!({
        "protocol": "mf/0",
        "impl": "rust",
        "bindings": {
            "loopback-ipc": {
                "status": "NOT_IMPLEMENTED",
                "endpoint": null,
                "note": "skeleton only; Node/Go carry the P2 loopback interop"
            },
            "unix-socket": {
                "status": "NOT_IMPLEMENTED",
                "note": "POSIX local API binding; not implemented"
            },
            "named-pipe": {
                "status": "NOT_IMPLEMENTED",
                "note": "Windows local API binding; not implemented"
            },
            "quic": { "status": "NOT_IMPLEMENTED", "note": "skeleton only" },
            "wss": { "status": "NOT_IMPLEMENTED", "note": "skeleton only" },
            "tls": { "status": "NOT_IMPLEMENTED", "note": "no TLS stack is wired" }
        },
        "note": "Rust transport is a status-only skeleton; L3 interop is Node<->Go"
    })
}

/// Legacy probe shape consumed by the L2 harness. Rust has no local IPC.
pub fn l2_info() -> Value {
    json!({
        "local_ipc": "NOT_IMPLEMENTED",
        "quic": "NOT_IMPLEMENTED",
        "wss": "NOT_IMPLEMENTED",
        "binding": null,
        "unix_socket": "NOT_IMPLEMENTED",
        "named_pipe": "NOT_IMPLEMENTED",
        "tls": "NOT_IMPLEMENTED",
        "note": "Rust transport is a status-only skeleton; L3 interop is Node<->Go"
    })
}

/// Factory for the transport abstraction. Rust has no implemented binding, so
/// every binding fails closed with a NOT_IMPLEMENTED message.
pub fn create_server(binding: &str) -> Result<(), String> {
    Err(format!(
        "{binding} is NOT_IMPLEMENTED in the Rust transport skeleton"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reports_every_binding_not_implemented() {
        let value = status();
        for binding in ["loopback-ipc", "unix-socket", "named-pipe", "quic", "wss", "tls"] {
            assert_eq!(
                value["bindings"][binding]["status"], "NOT_IMPLEMENTED",
                "{binding}: {value}"
            );
        }
        assert_eq!(value["protocol"], "mf/0");
        assert_eq!(value["impl"], "rust");
    }

    #[test]
    fn l2_info_reports_no_local_ipc() {
        let value = l2_info();
        assert_eq!(value["local_ipc"], "NOT_IMPLEMENTED");
        assert_eq!(value["quic"], "NOT_IMPLEMENTED");
        assert_eq!(value["wss"], "NOT_IMPLEMENTED");
    }

    #[test]
    fn factory_fails_closed_for_every_binding() {
        for binding in ["loopback-ipc", "quic", "wss", "unix-socket", "named-pipe"] {
            let err = create_server(binding).expect_err("must be NOT_IMPLEMENTED");
            assert!(err.contains("NOT_IMPLEMENTED"), "{err}");
        }
    }
}
