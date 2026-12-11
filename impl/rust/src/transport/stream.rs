// Stream layering for the Rust transport: plain loopback TCP, rustls over TCP,
// and RFC 6455 over either. `Conn` is the only type the server/client code
// needs; it carries the resolved binding and negotiated TLS facts.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use rustls::{ClientConnection, ServerConnection, StreamOwned};
use serde_json::{json, Value};

use super::endpoint::Endpoint;
use super::tls;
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

pub fn accept_conn(
    tcp: TcpStream,
    endpoint: &Endpoint,
    server_material: Option<&tls::ServerMaterial>,
) -> Result<Conn> {
    let (stream, tls_facts): (Box<dyn ReadWrite>, Value) = if endpoint.secure {
        let material = server_material
            .ok_or_else(|| Error::new("E_TLS_CONFIG", "TLS server material is not loaded"))?;
        let handshake = tls::server_handshake(tcp, &material.config, Duration::from_secs(30))?;
        let facts = handshake.facts.clone();
        (Box::new(TlsConn { side: TlsSide::Server(handshake.stream) }), facts)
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

pub fn connect_conn(
    endpoint: &Endpoint,
    ca_file: &str,
    server_name: &str,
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
        let material = tls::load_client_material(ca_file, server_name)?;
        let handshake = tls::client_handshake(tcp, &material, timeout)?;
        let facts = handshake.facts.clone();
        (Box::new(TlsConn { side: TlsSide::Client(handshake.stream) }), facts)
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



