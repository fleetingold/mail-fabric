// QUIC binding for the frozen mf/0 transport.
//
// quinn carries one bidirectional QUIC stream per connection; that byte stream
// is the same length-prefixed mf/0 frame stream used by tcp://, so the frame
// codec, hello exchange, trust/SAK admission, replay cache and one-fsync
// journal are reused unchanged. QUIC is always TLS 1.3 with ALPN "mf/0";
// there is no plaintext mode. The client pins the server CA through --tls-ca
// and records the peer leaf fingerprint in the hello/transport facts.
//
// mTLS reuses the tls:// / wss:// semantics: --tls-client-ca makes a currently
// valid client certificate chained to that CA mandatory on the server, and
// --tls-client-cert/--tls-client-key presents one on the client. rustls
// verifies the peer certificate during the QUIC TLS 1.3 handshake; a rejected
// client is scoped to its connection and does not stop the listener.
//
// Scope of this slice: one stream per connection, handshakes are accepted one
// at a time, no 0-RTT, no connection migration, no datagrams, no multi-stream
// multiplexing. Go implements quic:// with quic-go; Node QUIC was removed and
// remains NOT_IMPLEMENTED.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::HandshakeData;
use quinn::{Connection, Endpoint, RecvStream, SendStream};
use serde_json::{json, Value};
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;

use super::endpoint::Endpoint as MfEndpoint;
use super::stream::{Conn, ReadWrite};
use super::{tls, Error, Result};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const READ_FALLBACK_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

fn io_error(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, message.into())
}

fn runtime() -> Result<Arc<Runtime>> {
    Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("mf-rust-quic")
        .enable_all()
        .build()
        .map(Arc::new)
        .map_err(|err| Error::new("E_INTERNAL", format!("cannot start QUIC runtime: {err}")))
}

fn merge_facts(target: &mut Value, extra: Value) {
    if let (Value::Object(target), Value::Object(extra)) = (target, extra) {
        for (key, value) in extra {
            target.insert(key, value);
        }
    }
}

pub fn connection_facts(connection: &Connection) -> Value {
    let mut facts = json!({
        "active": true,
        "transport": "quic",
        "version": "QUICv1",
        "min_version": "TLSv1.3",
        "alpn": Value::Null,
        "server_name": Value::Null,
        "authorized": false,
        "peer_cert_present": false,
        "peer_fingerprint": Value::Null,
        "peer_subject_cn": Value::Null,
        "cert_pin": "pinned-ca",
    });
    if let Some(data) = connection.handshake_data() {
        if let Ok(data) = data.downcast::<HandshakeData>() {
            if let Some(protocol) = &data.protocol {
                facts["alpn"] = json!(String::from_utf8_lossy(protocol));
            }
            if let Some(name) = &data.server_name {
                facts["server_name"] = json!(name);
            }
        }
    }
    if let Some(identity) = connection.peer_identity() {
        if let Ok(certs) = identity.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>() {
            if let Some(leaf) = certs.first() {
                // A completed QUIC handshake has already verified the peer
                // certificate against the configured roots (server certificate
                // on the client, client certificate on an mTLS server), so a
                // present peer certificate is an authorized one here. The
                // absent case is the non-mTLS server path and stays false, the
                // same as the tls:// facts.
                facts["authorized"] = json!(true);
                facts["peer_cert_present"] = json!(true);
                merge_facts(&mut facts, tls::peer_facts(leaf));
            }
        }
    }
    facts
}

pub struct QuicStream {
    runtime: Arc<Runtime>,
    _endpoint: Endpoint,
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
    read_timeout: Option<Duration>,
    finished: bool,
    facts: Value,
}

impl QuicStream {
    fn new(
        runtime: Arc<Runtime>,
        endpoint: Endpoint,
        connection: Connection,
        send: SendStream,
        recv: RecvStream,
        facts: Value,
    ) -> Self {
        Self {
            runtime,
            _endpoint: endpoint,
            connection,
            send,
            recv,
            read_timeout: None,
            finished: false,
            facts,
        }
    }

    pub fn facts(&self) -> Value {
        self.facts.clone()
    }
}

impl Read for QuicStream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        let runtime = self.runtime.clone();
        let recv = &mut self.recv;
        let limit = self.read_timeout.unwrap_or(READ_FALLBACK_TIMEOUT);
        runtime.block_on(async move {
            match timeout(limit, recv.read(out)).await {
                Ok(Ok(Some(read))) => Ok(read),
                Ok(Ok(None)) => Ok(0),
                Ok(Err(err)) => Err(io_error(format!("QUIC stream read failed: {err}"))),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "QUIC stream read timed out",
                )),
            }
        })
    }
}

impl Write for QuicStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let runtime = self.runtime.clone();
        let send = &mut self.send;
        runtime.block_on(async move {
            send.write(data)
                .await
                .map_err(|err| io_error(format!("QUIC stream write failed: {err}")))
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ReadWrite for QuicStream {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        self.read_timeout = timeout;
        Ok(())
    }

    fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> io::Result<()> {
        Ok(())
    }

    fn shutdown(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let _ = self.send.finish();
        self.connection.close(0u32.into(), b"mf/0 done");
    }

    fn take_error(&mut self) -> Option<Error> {
        self.connection
            .close_reason()
            .map(|reason| Error::new("E_IO", format!("QUIC connection closed: {reason}")))
    }
}

pub struct QuicListener {
    runtime: Arc<Runtime>,
    endpoint: Endpoint,
}

impl QuicListener {
    pub fn bind(listen: SocketAddr, config: quinn::ServerConfig) -> Result<Self> {
        let runtime = runtime()?;
        let endpoint = {
            let _guard = runtime.enter();
            Endpoint::server(config, listen).map_err(|err| {
                Error::new("E_UNAVAILABLE", format!("cannot bind QUIC listener: {err}"))
            })?
        };
        Ok(Self { runtime, endpoint })
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.endpoint.local_addr().map_err(|err| {
            Error::new(
                "E_INTERNAL",
                format!("cannot read QUIC listener address: {err}"),
            )
        })
    }

    pub fn accept(&mut self) -> Result<QuicStream> {
        let runtime = self.runtime.clone();
        let endpoint = self.endpoint.clone();
        let accept_endpoint = endpoint.clone();
        let (connection, send, recv) = runtime.block_on(async move {
            loop {
                let incoming = accept_endpoint
                    .accept()
                    .await
                    .ok_or_else(|| Error::new("E_UNAVAILABLE", "QUIC endpoint closed"))?;
                let connection = match timeout(HANDSHAKE_TIMEOUT, incoming).await {
                    Ok(Ok(connection)) => connection,
                    Ok(Err(_err)) => {
                        // A failed QUIC handshake (for example an mTLS client
                        // certificate rejected during TLS 1.3) is scoped to that
                        // connection. Returning it from accept() would stop the
                        // listener loop, so keep accepting the next peer.
                        continue;
                    }
                    Err(_) => continue,
                };
                match timeout(STREAM_TIMEOUT, connection.accept_bi()).await {
                    Ok(Ok((send, recv))) => return Ok((connection, send, recv)),
                    Ok(Err(_)) | Err(_) => {
                        connection.close(0u32.into(), b"no mf stream");
                        continue;
                    }
                }
            }
        })?;
        let facts = connection_facts(&connection);
        Ok(QuicStream::new(
            runtime, endpoint, connection, send, recv, facts,
        ))
    }
}

pub fn connect(
    endpoint: &MfEndpoint,
    material: tls::QuicClientMaterial,
    connect_timeout: Duration,
) -> Result<Conn> {
    if endpoint.port == 0 {
        return Err(Error::new(
            "E_PROTO",
            "connect endpoint must use a nonzero port",
        ));
    }
    let host: IpAddr = endpoint
        .host
        .parse()
        .map_err(|_| Error::new("E_PROTO", format!("invalid QUIC address {}", endpoint.host)))?;
    let remote = SocketAddr::new(host, endpoint.port);
    let runtime = runtime()?;
    let mut quic_endpoint = {
        let _guard = runtime.enter();
        Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).map_err(|err| {
            Error::new(
                "E_UNAVAILABLE",
                format!("cannot create QUIC client endpoint: {err}"),
            )
        })?
    };
    quic_endpoint.set_default_client_config(material.config);
    let server_name = material.server_name.clone();
    let connection = runtime.block_on(async {
        let connecting = quic_endpoint
            .connect(remote, &server_name)
            .map_err(|err| Error::new("E_UNAVAILABLE", format!("cannot connect QUIC: {err}")))?;
        timeout(connect_timeout, connecting)
            .await
            .map_err(|_| Error::new("E_UNAVAILABLE", "QUIC handshake timed out"))?
            .map_err(|err| Error::new("E_TLS", format!("QUIC handshake failed: {err}")))
    })?;
    let (send, recv) = runtime.block_on(async {
        timeout(connect_timeout, connection.open_bi())
            .await
            .map_err(|_| Error::new("E_IO", "QUIC stream open timed out"))?
            .map_err(|err| Error::new("E_IO", format!("QUIC stream open failed: {err}")))
    })?;
    let mut facts = material.info;
    merge_facts(&mut facts, connection_facts(&connection));
    let stream = QuicStream::new(
        runtime,
        quic_endpoint,
        connection,
        send,
        recv,
        facts.clone(),
    );
    Ok(Conn {
        stream: Box::new(stream),
        binding: "quic".to_string(),
        tls: facts,
    })
}
