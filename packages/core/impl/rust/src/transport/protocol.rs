// Frozen mf/0 frame codec, error/ack frames and endpoint grammar for the Rust
// transport. The frame shape and limits are unchanged from protocol-v0.md §4.1.

use std::io::{Read, Write};

use serde::Deserialize;
use serde_json::value::RawValue;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::json::now_ms;
use super::{Error, Result};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

pub fn write_frame(writer: &mut dyn Write, value: &Value) -> Result<()> {
    let body = serde_json::to_vec(value)
        .map_err(|err| Error::new("E_INTERNAL", format!("cannot encode frame: {err}")))?;
    if body.is_empty() {
        return Err(Error::proto("frame payload is empty"));
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(Error::new(
            "E_TOO_LARGE",
            format!(
                "frame payload is {} bytes, limit {MAX_FRAME_BYTES}",
                body.len()
            ),
        ));
    }
    let header = (body.len() as u32).to_be_bytes();
    writer
        .write_all(&header)
        .and_then(|()| writer.write_all(&body))
        .map_err(|err| Error::new("E_IO", format!("frame write failed: {err}")))
}

pub fn read_frame(reader: &mut dyn Read) -> Result<Vec<u8>> {
    let mut header = [0u8; 4];
    reader
        .read_exact(&mut header)
        .map_err(|err| Error::new("E_IO", format!("frame read failed: {err}")))?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 {
        return Err(Error::proto("frame length 0 is invalid"));
    }
    if length > MAX_FRAME_BYTES {
        return Err(Error::new(
            "E_TOO_LARGE",
            format!("frame length {length} exceeds {MAX_FRAME_BYTES}"),
        ));
    }
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|err| Error::new("E_IO", format!("frame read failed: {err}")))?;
    super::json::strict_validate(&body)?;
    let value: Value = serde_json::from_slice(&body)
        .map_err(|err| Error::proto(format!("frame body is not valid JSON: {err}")))?;
    if !value.is_object() {
        return Err(Error::proto("frame body must be one JSON object"));
    }
    Ok(body)
}

pub fn frame_type(body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|value| {
            value
                .get("type")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default()
}

#[derive(Deserialize)]
struct EnvelopeFrame {
    #[serde(rename = "type", default)]
    frame_type: Option<Value>,
    #[serde(default)]
    stream_id: Option<Value>,
    envelope: Option<Box<RawValue>>,
}

pub fn frame_envelope(body: &[u8]) -> Result<(Box<RawValue>, i64)> {
    // Deserialize the envelope member into RawValue so the admission size check
    // sees the transmitted UTF-8 length, not a re-serialization. The raw bytes
    // are preserved for the journal and the signature/trust checks.
    let frame: EnvelopeFrame = serde_json::from_slice(body)
        .map_err(|_| Error::proto("frame must be a JSON object"))?;
    let frame_type = frame
        .frame_type
        .as_ref()
        .and_then(Value::as_str)
        .unwrap_or("");
    if frame_type != "envelope" {
        return Err(Error::new(
            "E_UNSUPPORTED",
            format!("unsupported frame type: {frame_type}"),
        ));
    }
    let stream_id = frame.stream_id.as_ref().and_then(Value::as_i64).unwrap_or(0);
    let Some(envelope) = frame.envelope else {
        return Err(Error::proto("envelope frame is missing envelope"));
    };
    Ok((envelope, stream_id))
}

// ---------------------------------------------------------------------------
// Error and ack frames
// ---------------------------------------------------------------------------

pub fn error_meta(code: &str) -> Option<(i64, bool)> {
    Some(match code {
        "E_PROTO" => (1000, false),
        "E_VERSION" => (1001, false),
        "E_UNSUPPORTED" => (1002, false),
        "E_TOO_LARGE" => (1003, false),
        "E_REALM_UNKNOWN" => (2001, false),
        "E_SIGNATURE" => (2004, false),
        "E_KEY_EXPIRED" => (2005, false),
        "E_KEY_REVOKED" => (2006, false),
        "E_REPLAY" => (2007, false),
        "E_CLOCK" => (2008, false),
        "E_POLICY" => (3000, false),
        "E_TTL_EXPIRED" => (3003, false),
        "E_DELIVERY_FAILED" => (4002, false),
        "E_INTERNAL" => (5000, true),
        "E_UNAVAILABLE" => (5001, true),
        "E_SHUTDOWN" => (5002, true),
        _ => return None,
    })
}

pub fn new_connection_id() -> String {
    let mut nonce = [0u8; 8];
    let _ = getrandom::getrandom(&mut nonce);
    let sum = Sha256::digest(nonce);
    let mut hex = String::from("sha256:");
    for byte in sum {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

pub fn ack_frame(
    envelope_id: &str,
    state: &str,
    code: Option<&str>,
    realm: &str,
    broker: &str,
    stream_id: i64,
) -> Value {
    let ms = now_ms();
    let at = super::json::format_timestamp(ms);
    json!({
        "type": "ack",
        "v": 0,
        "id": format!("ack-{}", super::json::new_uuidv7(ms)),
        "ts": at,
        "stream_id": stream_id,
        "payload": {
            "ack_for": envelope_id,
            "state": state,
            "code": code,
            "detail": null,
            "at": at,
            "by": { "realm": realm, "broker": broker },
        },
    })
}

pub fn error_frame(code: &str, message: &str, connection_id: &str) -> Value {
    let (num, retryable) = error_meta(code).unwrap_or_else(|| error_meta("E_INTERNAL").unwrap());
    json!({
        "type": "error",
        "v": 0,
        "ts": super::json::format_timestamp(now_ms()),
        "payload": {
            "code": code,
            "num": num,
            "message": message,
            "retryable": retryable,
            "retry_after_ms": null,
            "detail": null,
            "connection_id": connection_id,
        },
    })
}

// ---------------------------------------------------------------------------
// Endpoint grammar
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub binding: &'static str,
    pub kind: &'static str,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub secure: bool,
    pub ws: bool,
}

impl Endpoint {
    pub fn canonical(&self) -> String {
        match self.kind {
            "tcp" | "tls" | "quic" => format!("{}://{}:{}", self.kind, self.host, self.port),
            "ws" | "wss" => format!("{}://{}:{}{}", self.kind, self.host, self.port, self.path),
            "pipe" => format!("pipe://{}", self.path),
            "unix" => format!("unix://{}", self.path),
            _ => String::new(),
        }
    }
}

fn not_implemented(binding: &str, note: &str) -> Error {
    Error::new(
        "E_UNSUPPORTED",
        format!("{binding} NOT_IMPLEMENTED: {note}"),
    )
}

pub fn parse_endpoint(endpoint: &str) -> Result<Endpoint> {
    if endpoint.is_empty() {
        return Err(Error::proto("transport endpoint is required"));
    }
    let (scheme, rest) = endpoint
        .split_once("://")
        .ok_or_else(|| Error::proto(format!("unsupported endpoint {endpoint}")))?;
    match scheme {
        "tcp" | "tls" => parse_tcp(rest, scheme),
        "quic" => {
            #[cfg(feature = "quic")]
            {
                parse_tcp(rest, scheme)
            }
            #[cfg(not(feature = "quic"))]
            {
                Err(not_implemented(
                    "quic",
                    "QUIC support is not compiled in; rebuild with `cargo build --features quic`",
                ))
            }
        }
        "ws" | "wss" => parse_ws(rest, scheme),
        "pipe" => parse_pipe(rest),
        "unix" => parse_unix(rest),
        other => Err(Error::new(
            "E_UNSUPPORTED",
            format!(
                "unsupported endpoint scheme {other}://; expected tcp://, tls://, quic://, ws://, wss://, pipe:// or unix://"
            ),
        )),
    }
}

fn parse_host_port(rest: &str, path_allowed: bool) -> Result<(String, u16, String)> {
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], rest[index..].to_string()),
        None => (rest, String::new()),
    };
    if authority.is_empty() {
        return Err(Error::proto("loopback endpoint must carry 127.0.0.1:<port>"));
    }
    let (host, port_text) = authority
        .rsplit_once(':')
        .ok_or_else(|| Error::proto("loopback endpoint must carry a port"))?;
    if host != "127.0.0.1" {
        return Err(Error::proto(
            "loopback binding must be 127.0.0.1 (refusing wildcard/public bind)",
        ));
    }
    let port: u16 = port_text
        .parse()
        .map_err(|_| Error::proto("invalid TCP port"))?;
    if !path_allowed && !path.is_empty() && path != "/" {
        return Err(Error::proto("invalid tcp/tls endpoint path"));
    }
    Ok((host.to_string(), port, path))
}

fn parse_tcp(rest: &str, scheme: &str) -> Result<Endpoint> {
    let (host, port, _) = parse_host_port(rest, false)?;
    Ok(Endpoint {
        binding: match scheme {
            "tls" => "loopback-tls",
            "quic" => "quic",
            _ => "loopback-ipc",
        },
        kind: match scheme {
            "tls" => "tls",
            "quic" => "quic",
            _ => "tcp",
        },
        host,
        port,
        path: String::new(),
        secure: matches!(scheme, "tls" | "quic"),
        ws: false,
    })
}

fn parse_ws(rest: &str, scheme: &str) -> Result<Endpoint> {
    let (host, port, path) = parse_host_port(rest, true)?;
    let path = if path.is_empty() {
        "/mf".to_string()
    } else {
        path
    };
    if path != "/mf" {
        return Err(Error::proto(format!(
            "{scheme} endpoint path must be /mf, got {path}"
        )));
    }
    Ok(Endpoint {
        binding: if scheme == "wss" { "wss" } else { "ws" },
        kind: if scheme == "wss" { "wss" } else { "ws" },
        host,
        port,
        path,
        secure: scheme == "wss",
        ws: true,
    })
}

fn valid_pipe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 200
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn parse_pipe(rest: &str) -> Result<Endpoint> {
    let mut name = rest.replace('\\', "/");
    let lower = name.to_ascii_lowercase();
    for prefix in ["//./pipe/", "/./pipe/", "./pipe/"] {
        if lower.starts_with(prefix) {
            name = name[prefix.len()..].to_string();
            break;
        }
    }
    if !valid_pipe_name(&name) {
        return Err(Error::proto(
            "named pipe name must match [A-Za-z0-9._-]{1,200}",
        ));
    }
    if !cfg!(windows) {
        return Err(not_implemented(
            "named-pipe",
            "named-pipe is a Windows-only binding",
        ));
    }
    Ok(Endpoint {
        binding: "named-pipe",
        kind: "pipe",
        host: String::new(),
        port: 0,
        path: name,
        secure: false,
        ws: false,
    })
}

fn parse_unix(rest: &str) -> Result<Endpoint> {
    if rest.is_empty() {
        return Err(Error::proto(
            "unix endpoint requires a path, e.g. unix:///tmp/mf.sock",
        ));
    }
    if rest.contains('\0') {
        return Err(Error::proto("unix socket path contains a NUL byte"));
    }
    if !std::path::Path::new(rest).is_absolute() {
        return Err(Error::proto("unix socket path must be absolute"));
    }
    if !cfg!(unix) {
        return Err(not_implemented(
            "unix-socket",
            "the Rust transport has no AF_UNIX support on this platform",
        ));
    }
    Ok(Endpoint {
        binding: "unix-socket",
        kind: "unix",
        host: String::new(),
        port: 0,
        path: rest.to_string(),
        secure: false,
        ws: false,
    })
}

pub fn upgrade_tls_endpoint(endpoint: &str) -> Result<String> {
    if endpoint.starts_with("tls://") || endpoint.starts_with("wss://") {
        return Ok(endpoint.to_string());
    }
    #[cfg(feature = "quic")]
    if endpoint.starts_with("quic://") {
        return Ok(endpoint.to_string());
    }
    #[cfg(not(feature = "quic"))]
    if endpoint.starts_with("quic://") {
        return Err(not_implemented(
            "quic",
            "QUIC support is not compiled in; rebuild with `cargo build --features quic`",
        ));
    }
    if let Some(rest) = endpoint.strip_prefix("tcp://") {
        return Ok(format!("tls://{rest}"));
    }
    if let Some(rest) = endpoint.strip_prefix("ws://") {
        return Ok(format!("wss://{rest}"));
    }
    let scheme = endpoint
        .split_once("://")
        .map(|(scheme, _)| scheme)
        .unwrap_or(endpoint);
    Err(Error::new(
        "E_UNSUPPORTED",
        format!("TLS is not defined over {scheme}://; use tls:// or wss://"),
    ))
}

pub fn canonical_endpoint_with_port(endpoint: &Endpoint, port: u16) -> String {
    match endpoint.kind {
        "tcp" | "tls" | "quic" => format!("{}://{}:{}", endpoint.kind, endpoint.host, port),
        "ws" | "wss" => format!("{}://{}:{}{}", endpoint.kind, endpoint.host, port, endpoint.path),
        _ => endpoint.canonical(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_grammar() {
        assert_eq!(
            parse_endpoint("tcp://127.0.0.1:0").unwrap().binding,
            "loopback-ipc"
        );
        assert_eq!(
            parse_endpoint("tls://127.0.0.1:1234").unwrap().binding,
            "loopback-tls"
        );
        assert_eq!(
            parse_endpoint("ws://127.0.0.1:1").unwrap().path,
            "/mf"
        );
        assert!(parse_endpoint("tcp://0.0.0.0:1").is_err());
        assert!(parse_endpoint("ws://127.0.0.1:1/x").is_err());
        #[cfg(feature = "quic")]
        {
            let quic = parse_endpoint("quic://127.0.0.1:1").unwrap();
            assert_eq!(quic.binding, "quic");
            assert_eq!(quic.kind, "quic");
            assert!(quic.secure);
            assert_eq!(quic.canonical(), "quic://127.0.0.1:1");
            assert!(parse_endpoint("quic://0.0.0.0:1").is_err());
            assert_eq!(
                upgrade_tls_endpoint("quic://127.0.0.1:1").unwrap(),
                "quic://127.0.0.1:1"
            );
        }
        #[cfg(not(feature = "quic"))]
        {
            let error = parse_endpoint("quic://127.0.0.1:1").unwrap_err();
            assert_eq!(error.code, "E_UNSUPPORTED");
            assert!(error.message.contains("NOT_IMPLEMENTED"));
            assert!(error.message.contains("--features quic"));
            let upgrade = upgrade_tls_endpoint("quic://127.0.0.1:1").unwrap_err();
            assert!(upgrade.message.contains("--features quic"));
        }
        assert!(parse_endpoint("unix://relative.sock").is_err());
        assert!(parse_endpoint("pipe://bad/name").is_err());
        assert_eq!(
            upgrade_tls_endpoint("tcp://127.0.0.1:1").unwrap(),
            "tls://127.0.0.1:1"
        );
        assert!(upgrade_tls_endpoint("pipe://x").is_err());
        #[cfg(windows)]
        {
            let pipe = parse_endpoint("pipe://./pipe/mf-test").unwrap();
            assert_eq!(pipe.binding, "named-pipe");
            assert_eq!(pipe.path, "mf-test");
            assert_eq!(pipe.canonical(), "pipe://mf-test");
        }
        #[cfg(unix)]
        {
            let unix = parse_endpoint("unix:///tmp/mf-test.sock").unwrap();
            assert_eq!(unix.binding, "unix-socket");
            assert_eq!(unix.path, "/tmp/mf-test.sock");
            assert_eq!(unix.canonical(), "unix:///tmp/mf-test.sock");
        }
    }

    #[test]
    fn frame_round_trip_and_limits() {
        let mut buffer = Vec::new();
        write_frame(&mut buffer, &json!({"type": "hello", "v": 0})).expect("write");
        let mut reader = std::io::Cursor::new(buffer);
        let body = read_frame(&mut reader).expect("read");
        assert_eq!(frame_type(&body), "hello");

        let mut zero = std::io::Cursor::new(vec![0u8; 4]);
        assert_eq!(read_frame(&mut zero).unwrap_err().code, "E_PROTO");

        let mut oversized = std::io::Cursor::new(((MAX_FRAME_BYTES + 1) as u32).to_be_bytes().to_vec());
        assert_eq!(read_frame(&mut oversized).unwrap_err().code, "E_TOO_LARGE");
    }

    #[test]
    fn frame_envelope_preserves_transmitted_bytes() {
        let body = br#"{"type":"envelope","v":0,"stream_id":7,"envelope":{ "body": "x" }}"#;
        let (envelope, stream_id) = frame_envelope(body).expect("frame");
        assert_eq!(stream_id, 7);
        assert_eq!(envelope.get(), r#"{ "body": "x" }"#);
    }

    #[test]
    fn ack_and_error_shapes() {
        let ack = ack_frame("id", "accepted", None, "local", "mf-rust", 0);
        assert_eq!(ack["payload"]["state"], "accepted");
        assert_eq!(ack["payload"]["by"]["broker"], "mf-rust");
        let error = error_frame("E_PROTO", "bad", "cid");
        assert_eq!(error["payload"]["num"], 1000);
        assert_eq!(error["payload"]["retryable"], false);
    }
}
