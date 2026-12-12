// Stream layering for the Rust transport: plain loopback TCP, rustls over TCP,
// Windows named pipe, POSIX AF_UNIX, RFC 6455 over TCP/TLS and QUIC over quinn.
// `Conn` is the only type the server/client code needs; it carries the resolved
// binding and negotiated TLS facts. The byte stream changes per binding; frame,
// hello, envelope admission and the journal do not.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use rustls::{ClientConnection, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use super::endpoint::Endpoint;
#[cfg(windows)]
use super::pipe;
#[cfg(feature = "quic")]
use super::quic;
use super::tls;
#[cfg(unix)]
use super::unix;
use super::ws;
use super::{protocol, Error, Result};

pub trait ReadWrite: Read + Write + Send {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()>;
    fn shutdown(&mut self);
    fn take_error(&mut self) -> Option<Error> {
        None
    }
}

impl ReadWrite for TcpStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, timeout)
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        TcpStream::set_write_timeout(self, timeout)
    }

    fn shutdown(&mut self) {
        let _ = TcpStream::shutdown(self, Shutdown::Both);
    }

    fn take_error(&mut self) -> Option<Error> {
        match TcpStream::take_error(self) {
            Ok(Some(err)) => Some(Error::new("E_IO", format!("TCP socket error: {err}"))),
            _ => None,
        }
    }
}

impl ReadWrite for Box<dyn ReadWrite> {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.as_mut().set_read_timeout(timeout)
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.as_mut().set_write_timeout(timeout)
    }

    fn shutdown(&mut self) {
        self.as_mut().shutdown();
    }

    fn take_error(&mut self) -> Option<Error> {
        self.as_mut().take_error()
    }
}

enum TlsSide {
    Client(StreamOwned<ClientConnection, TcpStream>),
    Server(StreamOwned<ServerConnection, TcpStream>),
}

pub struct TlsConn {
    side: TlsSide,
}

impl Read for TlsConn {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match &mut self.side {
            TlsSide::Client(stream) => stream.read(out),
            TlsSide::Server(stream) => stream.read(out),
        }
    }
}

impl Write for TlsConn {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match &mut self.side {
            TlsSide::Client(stream) => stream.write(data),
            TlsSide::Server(stream) => stream.write(data),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.side {
            TlsSide::Client(stream) => stream.flush(),
            TlsSide::Server(stream) => stream.flush(),
        }
    }
}

impl ReadWrite for TlsConn {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match &mut self.side {
            TlsSide::Client(stream) => stream.sock.set_read_timeout(timeout),
            TlsSide::Server(stream) => stream.sock.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match &mut self.side {
            TlsSide::Client(stream) => stream.sock.set_write_timeout(timeout),
            TlsSide::Server(stream) => stream.sock.set_write_timeout(timeout),
        }
    }

    fn shutdown(&mut self) {
        match &mut self.side {
            TlsSide::Client(stream) => {
                let _ = stream.sock.shutdown(Shutdown::Both);
            }
            TlsSide::Server(stream) => {
                let _ = stream.sock.shutdown(Shutdown::Both);
            }
        }
    }
}

// The raw transport stream before any TLS/WebSocket wrapping. Named pipe,
// Unix socket and QUIC carry exactly one byte stream; QUIC's TLS is inside
// quinn, so it must not be wrapped again. Only TCP can be upgraded.
pub enum RawConn {
    Tcp(TcpStream),
    #[cfg(feature = "quic")]
    Quic(quic::QuicStream),
    #[cfg(windows)]
    Pipe(pipe::PipeStream),
    #[cfg(unix)]
    Unix(unix::UnixStream),
}

impl Read for RawConn {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            RawConn::Tcp(stream) => stream.read(out),
            #[cfg(feature = "quic")]
            RawConn::Quic(stream) => stream.read(out),
            #[cfg(windows)]
            RawConn::Pipe(stream) => stream.read(out),
            #[cfg(unix)]
            RawConn::Unix(stream) => stream.read(out),
        }
    }
}

impl Write for RawConn {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        match self {
            RawConn::Tcp(stream) => stream.write(data),
            #[cfg(feature = "quic")]
            RawConn::Quic(stream) => stream.write(data),
            #[cfg(windows)]
            RawConn::Pipe(stream) => stream.write(data),
            #[cfg(unix)]
            RawConn::Unix(stream) => stream.write(data),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            RawConn::Tcp(stream) => stream.flush(),
            #[cfg(feature = "quic")]
            RawConn::Quic(stream) => stream.flush(),
            #[cfg(windows)]
            RawConn::Pipe(stream) => stream.flush(),
            #[cfg(unix)]
            RawConn::Unix(stream) => stream.flush(),
        }
    }
}

impl ReadWrite for RawConn {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            RawConn::Tcp(stream) => stream.set_read_timeout(timeout),
            #[cfg(feature = "quic")]
            RawConn::Quic(stream) => stream.set_read_timeout(timeout),
            #[cfg(windows)]
            RawConn::Pipe(stream) => stream.set_read_timeout(timeout),
            #[cfg(unix)]
            RawConn::Unix(stream) => stream.set_read_timeout(timeout),
        }
    }

    fn set_write_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        match self {
            RawConn::Tcp(stream) => stream.set_write_timeout(timeout),
            #[cfg(feature = "quic")]
            RawConn::Quic(stream) => stream.set_write_timeout(timeout),
            #[cfg(windows)]
            RawConn::Pipe(stream) => stream.set_write_timeout(timeout),
            #[cfg(unix)]
            RawConn::Unix(stream) => stream.set_write_timeout(timeout),
        }
    }

    fn shutdown(&mut self) {
        match self {
            RawConn::Tcp(stream) => stream.shutdown(),
            #[cfg(feature = "quic")]
            RawConn::Quic(stream) => stream.shutdown(),
            #[cfg(windows)]
            RawConn::Pipe(stream) => stream.shutdown(),
            #[cfg(unix)]
            RawConn::Unix(stream) => stream.shutdown(),
        }
    }

    fn take_error(&mut self) -> Option<Error> {
        match self {
            RawConn::Tcp(stream) => stream.take_error(),
            #[cfg(feature = "quic")]
            RawConn::Quic(stream) => stream.take_error(),
            #[cfg(windows)]
            RawConn::Pipe(_) => None,
            #[cfg(unix)]
            RawConn::Unix(_) => None,
        }
    }
}

impl RawConn {
    pub fn set_nodelay(&self) {
        if let RawConn::Tcp(stream) = self {
            let _ = stream.set_nodelay(true);
        }
    }
}

pub struct Conn {
    pub stream: Box<dyn ReadWrite>,
    pub binding: String,
    pub tls: Value,
}

impl Conn {
    pub fn read_frame(&mut self) -> Result<Vec<u8>> {
        match protocol::read_frame(self.stream.as_mut()) {
            Ok(body) => Ok(body),
            Err(err) => {
                if let Some(inner) = self.stream.take_error() {
                    Err(inner)
                } else {
                    Err(err)
                }
            }
        }
    }

    pub fn write_frame(&mut self, value: &Value) -> Result<()> {
        protocol::write_frame(self.stream.as_mut(), value)
    }

    pub fn flush(&mut self) -> Result<()> {
        self.stream
            .flush()
            .map_err(|err| Error::new("E_IO", format!("stream flush failed: {err}")))
    }

    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) {
        let _ = self.stream.set_read_timeout(timeout);
    }

    pub fn close(&mut self) {
        self.stream.shutdown();
    }
}

fn plain_facts() -> Value {
    json!({ "active": false })
}

fn wrap_tcp(
    tcp: TcpStream,
    endpoint: &Endpoint,
    server_material: Option<&tls::ServerMaterial>,
) -> Result<Conn> {
    let (stream, tls_facts): (Box<dyn ReadWrite>, Value) = if endpoint.secure {
        let material = server_material
            .ok_or_else(|| Error::new("E_TLS_CONFIG", "TLS server material is not loaded"))?;
        let handshake = tls::server_handshake(tcp, &material.config, Duration::from_secs(30))?;
        let facts = handshake.facts.clone();
        (
            Box::new(TlsConn {
                side: TlsSide::Server(handshake.stream),
            }),
            facts,
        )
    } else {
        (Box::new(tcp), plain_facts())
    };
    let stream: Box<dyn ReadWrite> = if endpoint.ws {
        Box::new(ws::accept(stream, &endpoint.path, Duration::from_secs(10))?)
    } else {
        stream
    };
    Ok(Conn {
        stream,
        binding: endpoint.binding.to_string(),
        tls: tls_facts,
    })
}

pub fn accept_conn(
    raw: RawConn,
    endpoint: &Endpoint,
    server_material: Option<&tls::ServerMaterial>,
) -> Result<Conn> {
    match raw {
        RawConn::Tcp(tcp) => wrap_tcp(tcp, endpoint, server_material),
        #[cfg(feature = "quic")]
        RawConn::Quic(stream) => Ok(Conn {
            tls: stream.facts(),
            stream: Box::new(stream),
            binding: endpoint.binding.to_string(),
        }),
        #[cfg(windows)]
        RawConn::Pipe(stream) => Ok(Conn {
            stream: Box::new(stream),
            binding: endpoint.binding.to_string(),
            tls: plain_facts(),
        }),
        #[cfg(unix)]
        RawConn::Unix(stream) => Ok(Conn {
            stream: Box::new(stream),
            binding: endpoint.binding.to_string(),
            tls: plain_facts(),
        }),
    }
}

fn connect_tcp(
    endpoint: &Endpoint,
    ca_file: &str,
    server_name: &str,
    client_cert_file: &str,
    client_key_file: &str,
    timeout: Duration,
) -> Result<Conn> {
    if endpoint.port == 0 {
        return Err(Error::new(
            "E_PROTO",
            "connect endpoint must use a nonzero port",
        ));
    }
    let address = format!("{}:{}", endpoint.host, endpoint.port);
    let tcp = TcpStream::connect_timeout(
        &address
            .parse()
            .map_err(|_| Error::new("E_PROTO", format!("invalid TCP address {address}")))?,
        timeout,
    )
    .map_err(|err| Error::new("E_UNAVAILABLE", format!("cannot connect to {address}: {err}")))?;
    let _ = tcp.set_nodelay(true);
    let (stream, tls_facts): (Box<dyn ReadWrite>, Value) = if endpoint.secure {
        let material =
            tls::load_client_material(ca_file, server_name, client_cert_file, client_key_file)?;
        let handshake = tls::client_handshake(tcp, &material, timeout)?;
        let facts = handshake.facts.clone();
        (
            Box::new(TlsConn {
                side: TlsSide::Client(handshake.stream),
            }),
            facts,
        )
    } else {
        (Box::new(tcp), plain_facts())
    };
    let stream: Box<dyn ReadWrite> = if endpoint.ws {
        let host = format!("{}:{}", endpoint.host, endpoint.port);
        Box::new(ws::dial(stream, &host, &endpoint.path, timeout)?)
    } else {
        stream
    };
    Ok(Conn {
        stream,
        binding: endpoint.binding.to_string(),
        tls: tls_facts,
    })
}

#[cfg(windows)]
fn connect_pipe(endpoint: &Endpoint, timeout: Duration) -> Result<Conn> {
    let stream = pipe::dial(&endpoint.path, timeout)?;
    Ok(Conn {
        stream: Box::new(stream),
        binding: endpoint.binding.to_string(),
        tls: plain_facts(),
    })
}

#[cfg(not(windows))]
fn connect_pipe(_endpoint: &Endpoint, _timeout: Duration) -> Result<Conn> {
    Err(Error::new(
        "E_UNSUPPORTED",
        "named-pipe NOT_IMPLEMENTED: named-pipe is a Windows-only binding",
    ))
}

#[cfg(unix)]
fn connect_unix(endpoint: &Endpoint, timeout: Duration) -> Result<Conn> {
    let stream = unix::connect(&endpoint.path, timeout)?;
    Ok(Conn {
        stream: Box::new(stream),
        binding: endpoint.binding.to_string(),
        tls: plain_facts(),
    })
}

#[cfg(not(unix))]
fn connect_unix(_endpoint: &Endpoint, _timeout: Duration) -> Result<Conn> {
    Err(Error::new(
        "E_UNSUPPORTED",
        "unix-socket NOT_IMPLEMENTED: AF_UNIX is not available in this Rust build",
    ))
}

pub fn connect_conn(
    endpoint: &Endpoint,
    ca_file: &str,
    server_name: &str,
    client_cert_file: &str,
    client_key_file: &str,
    timeout: Duration,
) -> Result<Conn> {
    if (!client_cert_file.is_empty() || !client_key_file.is_empty()) && !endpoint.secure {
        return Err(Error::new(
            "E_TLS_CONFIG",
            "client certificate material requires tls:// or wss://",
        ));
    }
    if endpoint.kind == "quic"
        && (!client_cert_file.is_empty() || !client_key_file.is_empty())
    {
        return Err(Error::new(
            "E_UNSUPPORTED",
            "mTLS is not defined over quic in this Rust build",
        ));
    }
    match endpoint.kind {
        "tcp" | "tls" | "ws" | "wss" => connect_tcp(
            endpoint,
            ca_file,
            server_name,
            client_cert_file,
            client_key_file,
            timeout,
        ),
        #[cfg(feature = "quic")]
        "quic" => {
            let material = tls::load_quic_client_material(ca_file, server_name)?;
            quic::connect(endpoint, material, timeout)
        }
        #[cfg(not(feature = "quic"))]
        "quic" => Err(Error::new(
            "E_UNSUPPORTED",
            "quic NOT_IMPLEMENTED: rebuild with `cargo build --features quic`",
        )),
        "pipe" => connect_pipe(endpoint, timeout),
        "unix" => connect_unix(endpoint, timeout),
        other => Err(Error::new(
            "E_UNSUPPORTED",
            format!("unsupported transport kind {other}"),
        )),
    }
}
