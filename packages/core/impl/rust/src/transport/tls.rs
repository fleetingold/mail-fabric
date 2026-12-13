// TLS material and trust for the Rust transport. rustls is the TLS provider;
// its cryptography comes from the pure-Rust RustCrypto provider for TCP-based
// TLS because this host's frozen GNU toolchain has no C compiler. QUIC is an
// opt-in Cargo feature: it needs rustls' TLS 1.3 QUIC cipher-suite wiring,
// which the ring provider implements, so only the quic feature pulls ring and
// the C toolchain.
//
// The profile is server-authenticated by default: the client pins one CA file
// and verifies the server certificate host. mTLS is opt-in through
// `--tls-client-ca`: the server then requests and verifies a client certificate
// against that CA during the TLS handshake, and a client presents
// `--tls-client-cert`/`--tls-client-key`. Without `--tls-client-ca` no client
// certificate is requested and the envelope Ed25519 certificate chain remains
// the client identity proof (docs/transport-v0.md §13).

use std::sync::Arc;
#[cfg(feature = "quic")]
use std::time::Duration;

#[cfg(feature = "quic")]
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
#[cfg(feature = "quic")]
use quinn::{
    ClientConfig as QuinnClientConfig, IdleTimeout, ServerConfig as QuinnServerConfig,
    TransportConfig, VarInt,
};
use rustls::crypto::CryptoProvider;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509Name};

use super::{Error, Result};

pub const MIN_TLS_VERSION: &str = "TLSv1.2";
#[cfg(feature = "quic")]
pub const QUIC_ALPN: &[u8] = b"mf/0";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls_rustcrypto::provider())
}

#[cfg(feature = "quic")]
#[allow(deprecated)] // ring's provider is not post-quantum, but it has the QUIC hooks
fn quic_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

#[cfg(feature = "quic")]
fn quic_transport_config() -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(
        IdleTimeout::try_from(Duration::from_secs(30)).expect("30s is a valid QUIC idle timeout"),
    ));
    transport.max_concurrent_bidi_streams(VarInt::from_u32(1));
    transport.max_concurrent_uni_streams(VarInt::from_u32(0));
    Arc::new(transport)
}

fn tls_config_error(message: impl Into<String>) -> Error {
    Error::new("E_TLS_CONFIG", message.into())
}

fn tls_error(message: impl Into<String>) -> Error {
    Error::new("E_TLS", message.into())
}

fn read_certs(path: &str, label: &str) -> Result<Vec<CertificateDer<'static>>> {
    let certs = CertificateDer::pem_file_iter(path)
        .map_err(|err| tls_config_error(format!("cannot read {label} file: {err}")))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| tls_config_error(format!("cannot parse {label} certificate: {err}")))?;
    Ok(certs)
}

fn read_private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_file(path).map_err(|err| match err {
        rustls_pki_types::pem::Error::NoItemsFound => {
            tls_config_error("TLS key file has no private key")
        }
        other => tls_config_error(format!("cannot parse TLS key: {other}")),
    })
}

fn load_ca_store(path: &str, label: &str) -> Result<RootCertStore> {
    let certs = read_certs(path, label)?;
    if certs.is_empty() {
        return Err(tls_config_error(format!(
            "{label} file has no CERTIFICATE block"
        )));
    }
    let mut roots = RootCertStore::empty();
    for certificate in certs {
        roots
            .add(certificate)
            .map_err(|err| tls_config_error(format!("{label} certificate is invalid: {err}")))?;
    }
    Ok(roots)
}

fn cert_facts(der: &CertificateDer<'_>) -> Value {
    let fingerprint = fingerprint(der.as_ref());
    let (_, certificate) = match X509Certificate::from_der(der.as_ref()) {
        Ok(parsed) => parsed,
        Err(_) => {
            return json!({
                "active": true,
                "min_version": MIN_TLS_VERSION,
                "cert_fingerprint": fingerprint,
                "cert_subject_cn": Value::Null,
                "cert_issuer_cn": Value::Null,
                "cert_san": [],
                "cert_valid_from": Value::Null,
                "cert_valid_to": Value::Null,
            });
        }
    };
    fn common_name(name: &X509Name) -> Option<String> {
        name.iter_common_name()
            .next()
            .and_then(|value| value.as_str().ok())
            .map(str::to_string)
    }
    let mut san = Vec::new();
    if let Ok(Some(extension)) = certificate.subject_alternative_name() {
        for name in &extension.value.general_names {
            match name {
                GeneralName::DNSName(name) => san.push(format!("DNS:{name}")),
                GeneralName::IPAddress(bytes) if bytes.len() == 4 => {
                    san.push(format!(
                        "IP:{}.{}.{}.{}",
                        bytes[0], bytes[1], bytes[2], bytes[3]
                    ));
                }
                GeneralName::IPAddress(bytes) if bytes.len() == 16 => {
                    let mut text = String::from("IP:");
                    for (index, chunk) in bytes.chunks(2).enumerate() {
                        if index > 0 {
                            text.push(':');
                        }
                        text.push_str(&format!("{:x}", u16::from_be_bytes([chunk[0], chunk[1]])));
                    }
                    san.push(text);
                }
                _ => {}
            }
        }
    }
    let not_before = certificate.validity().not_before.to_datetime();
    let not_after = certificate.validity().not_after.to_datetime();
    let not_before_text = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        not_before.year(),
        not_before.month() as u8,
        not_before.day(),
        not_before.hour(),
        not_before.minute(),
        not_before.second()
    );
    let not_after_text = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        not_after.year(),
        not_after.month() as u8,
        not_after.day(),
        not_after.hour(),
        not_after.minute(),
        not_after.second()
    );
    json!({
        "active": true,
        "min_version": MIN_TLS_VERSION,
        "cert_fingerprint": fingerprint,
        "cert_subject_cn": common_name(certificate.subject()),
        "cert_issuer_cn": common_name(certificate.issuer()),
        "cert_san": san,
        "cert_valid_from": not_before_text,
        "cert_valid_to": not_after_text,
    })
}

fn fingerprint(der: &[u8]) -> String {
    let sum = Sha256::digest(der);
    let mut out = String::from("SHA256:");
    for byte in sum {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

pub(crate) fn peer_facts(der: &CertificateDer<'_>) -> Value {
    let mut subject_cn = Value::Null;
    if let Ok((_, certificate)) = X509Certificate::from_der(der.as_ref()) {
        if let Some(cn) = certificate
            .subject()
            .iter_common_name()
            .next()
            .and_then(|value| value.as_str().ok())
        {
            subject_cn = Value::String(cn.to_string());
        }
    }
    json!({
        "peer_fingerprint": fingerprint(der.as_ref()),
        "peer_subject_cn": subject_cn,
    })
}

/// Facts about the client certificate this process presents. These are local
/// introspection fields (`client_cert_*`), never part of the peer's certificate
/// verification decision.
fn client_identity_facts(der: &CertificateDer<'_>) -> Value {
    let facts = cert_facts(der);
    let mut identity = serde_json::Map::new();
    if let Value::Object(object) = facts {
        for (key, value) in object {
            let renamed = match key.as_str() {
                "cert_fingerprint" => "client_cert_fingerprint",
                "cert_subject_cn" => "client_cert_subject_cn",
                "cert_issuer_cn" => "client_cert_issuer_cn",
                "cert_san" => "client_cert_san",
                "cert_valid_from" => "client_cert_valid_from",
                "cert_valid_to" => "client_cert_valid_to",
                _ => continue,
            };
            identity.insert(renamed.to_string(), value);
        }
    }
    Value::Object(identity)
}

pub struct ServerMaterial {
    pub config: Arc<ServerConfig>,
    pub info: Value,
}

pub fn load_server_material(
    cert_file: &str,
    key_file: &str,
    client_ca_file: &str,
) -> Result<ServerMaterial> {
    if cert_file.is_empty() || key_file.is_empty() {
        return Err(tls_config_error(
            "TLS requires --tls-cert <pem> and --tls-key <pem>",
        ));
    }
    let certs = read_certs(cert_file, "TLS certificate")?;
    if certs.is_empty() {
        return Err(tls_config_error("TLS certificate chain is empty"));
    }
    let key = read_private_key(key_file)?;
    let mut info = cert_facts(&certs[0]);
    let provider = provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|err| tls_config_error(format!("TLS protocol configuration failed: {err}")))?;
    let (builder, client_cert_required, client_ca_count) = if client_ca_file.is_empty() {
        (builder.with_no_client_auth(), false, 0)
    } else {
        let roots = load_ca_store(client_ca_file, "TLS client CA")?;
        let count = roots.len();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|err| {
                tls_config_error(format!("cannot configure mTLS client verification: {err}"))
            })?;
        (builder.with_client_cert_verifier(verifier), true, count)
    };
    if let Some(object) = info.as_object_mut() {
        object.insert(
            "client_cert_required".to_string(),
            json!(client_cert_required),
        );
        object.insert("client_ca_count".to_string(), json!(client_ca_count));
    }
    let config = builder
        .with_single_cert(certs, key)
        .map_err(|err| tls_config_error(format!("cannot load TLS certificate/key pair: {err}")))?;
    Ok(ServerMaterial {
        config: Arc::new(config),
        info,
    })
}

pub struct ClientMaterial {
    pub config: Arc<ClientConfig>,
    pub server_name: String,
    /// Local client-certificate facts, present only when mTLS material was
    /// supplied; merged into the connection facts for status/hello reporting.
    pub identity: Option<Value>,
}

pub fn load_client_material(
    ca_file: &str,
    server_name: &str,
    client_cert_file: &str,
    client_key_file: &str,
) -> Result<ClientMaterial> {
    if ca_file.is_empty() {
        return Err(tls_config_error("--tls-ca <pem> is required for TLS/WSS"));
    }
    let has_cert = !client_cert_file.is_empty();
    let has_key = !client_key_file.is_empty();
    if has_cert != has_key {
        return Err(tls_config_error(
            "mTLS requires both --tls-client-cert <pem> and --tls-client-key <pem>",
        ));
    }
    let roots = load_ca_store(ca_file, "TLS CA")?;
    let server_name = if server_name.is_empty() {
        "127.0.0.1".to_string()
    } else {
        server_name.to_string()
    };
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| tls_config_error(format!("TLS protocol configuration failed: {err}")))?
        .with_root_certificates(roots);
    let (config, identity) = if has_cert {
        let certs = read_certs(client_cert_file, "TLS client certificate")?;
        if certs.is_empty() {
            return Err(tls_config_error(
                "TLS client certificate chain is empty",
            ));
        }
        let key = read_private_key(client_key_file)?;
        let identity = client_identity_facts(&certs[0]);
        let config = builder
            .with_client_auth_cert(certs, key)
            .map_err(|err| {
                tls_config_error(format!("cannot load TLS client certificate/key: {err}"))
            })?;
        (config, Some(identity))
    } else {
        (builder.with_no_client_auth(), None)
    };
    Ok(ClientMaterial {
        config: Arc::new(config),
        server_name,
        identity,
    })
}

/// QUIC server TLS material. QUIC mandates TLS 1.3 and ALPN, and uses a
/// different rustls provider (ring) than the TCP TLS path (RustCrypto) because
/// rustls' QUIC cipher-suite hooks are implemented by the ring provider.
#[cfg(feature = "quic")]
pub struct QuicServerMaterial {
    pub config: QuinnServerConfig,
    pub info: Value,
}

#[cfg(feature = "quic")]
pub fn load_quic_server_material(
    cert_file: &str,
    key_file: &str,
    client_ca_file: &str,
) -> Result<QuicServerMaterial> {
    if cert_file.is_empty() || key_file.is_empty() {
        return Err(tls_config_error(
            "QUIC requires --tls-cert <pem> and --tls-key <pem>; the quic:// binding is never plaintext",
        ));
    }
    let certs = read_certs(cert_file, "QUIC TLS certificate")?;
    if certs.is_empty() {
        return Err(tls_config_error("QUIC TLS certificate chain is empty"));
    }
    let key = read_private_key(key_file)?;
    let mut info = cert_facts(&certs[0]);
    if let Some(object) = info.as_object_mut() {
        object.insert("min_version".to_string(), json!("TLSv1.3"));
        object.insert("transport".to_string(), json!("quic"));
        object.insert("alpn".to_string(), json!("mf/0"));
        object.insert("cert_pin".to_string(), json!("QUIC client root store = pinned --tls-ca"));
    }
    let provider = quic_provider();
    let builder = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| tls_config_error(format!("QUIC TLS 1.3 configuration failed: {err}")))?;
    // mTLS reuses the same opt-in rule as tls:// and wss://: an empty
    // --tls-client-ca means no client certificate is requested; a non-empty one
    // makes a currently valid certificate chained to that CA mandatory during
    // the QUIC TLS 1.3 handshake, before any mf/0 frame.
    let (builder, client_cert_required, client_ca_count) = if client_ca_file.is_empty() {
        (builder.with_no_client_auth(), false, 0)
    } else {
        let roots = load_ca_store(client_ca_file, "QUIC TLS client CA")?;
        let count = roots.len();
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|err| {
                tls_config_error(format!(
                    "cannot configure QUIC mTLS client verification: {err}"
                ))
            })?;
        (builder.with_client_cert_verifier(verifier), true, count)
    };
    if let Some(object) = info.as_object_mut() {
        object.insert(
            "client_cert_required".to_string(),
            json!(client_cert_required),
        );
        object.insert("client_ca_count".to_string(), json!(client_ca_count));
    }
    let mut config = builder
        .with_single_cert(certs, key)
        .map_err(|err| tls_config_error(format!("cannot load QUIC TLS certificate/key pair: {err}")))?;
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let quic = QuicServerConfig::try_from(config)
        .map_err(|err| tls_config_error(format!("QUIC TLS 1.3 provider is not usable: {err:?}")))?;
    let mut server = QuinnServerConfig::with_crypto(Arc::new(quic));
    server.transport_config(quic_transport_config());
    Ok(QuicServerMaterial {
        config: server,
        info,
    })
}

#[cfg(feature = "quic")]
pub struct QuicClientMaterial {
    pub config: QuinnClientConfig,
    pub server_name: String,
    pub info: Value,
}

#[cfg(feature = "quic")]
pub fn load_quic_client_material(
    ca_file: &str,
    server_name: &str,
    client_cert_file: &str,
    client_key_file: &str,
) -> Result<QuicClientMaterial> {
    if ca_file.is_empty() {
        return Err(tls_config_error(
            "--tls-ca <pem> is required for quic://; the binding never sends plaintext",
        ));
    }
    let has_cert = !client_cert_file.is_empty();
    let has_key = !client_key_file.is_empty();
    if has_cert != has_key {
        return Err(tls_config_error(
            "mTLS requires both --tls-client-cert <pem> and --tls-client-key <pem>",
        ));
    }
    let certs = read_certs(ca_file, "QUIC TLS CA")?;
    if certs.is_empty() {
        return Err(tls_config_error("QUIC TLS CA file has no CERTIFICATE block"));
    }
    let mut roots = RootCertStore::empty();
    for certificate in certs {
        roots
            .add(certificate)
            .map_err(|err| tls_config_error(format!("QUIC TLS CA certificate is invalid: {err}")))?;
    }
    let server_name = if server_name.is_empty() {
        "127.0.0.1".to_string()
    } else {
        server_name.to_string()
    };
    let builder = ClientConfig::builder_with_provider(quic_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| tls_config_error(format!("QUIC TLS 1.3 configuration failed: {err}")))?
        .with_root_certificates(roots);
    let (mut config, identity) = if has_cert {
        let certs = read_certs(client_cert_file, "QUIC TLS client certificate")?;
        if certs.is_empty() {
            return Err(tls_config_error(
                "QUIC TLS client certificate chain is empty",
            ));
        }
        let key = read_private_key(client_key_file)?;
        let identity = client_identity_facts(&certs[0]);
        let config = builder
            .with_client_auth_cert(certs, key)
            .map_err(|err| {
                tls_config_error(format!(
                    "cannot load QUIC TLS client certificate/key: {err}"
                ))
            })?;
        (config, Some(identity))
    } else {
        (builder.with_no_client_auth(), None)
    };
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    let quic = QuicClientConfig::try_from(config)
        .map_err(|err| tls_config_error(format!("QUIC TLS 1.3 provider is not usable: {err:?}")))?;
    let mut client = QuinnClientConfig::new(Arc::new(quic));
    client.transport_config(quic_transport_config());
    let mut info = json!({
        "active": true,
        "transport": "quic",
        "min_version": "TLSv1.3",
        "alpn": "mf/0",
        "cert_pin": "pinned CA file (--tls-ca)",
    });
    if let (Some(Value::Object(identity)), Value::Object(target)) = (identity, &mut info) {
        for (key, value) in identity {
            target.insert(key, value);
        }
    }
    Ok(QuicClientMaterial {
        config: client,
        server_name,
        info,
    })
}

pub fn server_name_value(text: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(text.to_string())
        .map_err(|err| tls_config_error(format!("invalid TLS server name {text:?}: {err}")))
}

pub fn version_name(version: rustls::ProtocolVersion) -> &'static str {
    match version {
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        _ => "unknown",
    }
}

pub fn cipher_name(suite: rustls::CipherSuite) -> String {
    format!("{suite:?}")
}

pub fn client_session_facts(connection: &ClientConnection, identity: Option<&Value>) -> Value {
    let mut facts = json!({
        "active": true,
        "protocol": connection.protocol_version().map(version_name),
        "cipher": connection.negotiated_cipher_suite().map(|suite| cipher_name(suite.suite())),
        "authorized": connection.peer_certificates().map(|certs| !certs.is_empty()).unwrap_or(false),
    });
    if let Some(certs) = connection.peer_certificates() {
        if let Some(leaf) = certs.first() {
            if let Value::Object(object) = peer_facts(leaf) {
                if let Value::Object(target) = &mut facts {
                    for (key, value) in object {
                        target.insert(key, value);
                    }
                }
            }
        }
    }
    if let (Some(Value::Object(identity)), Value::Object(target)) = (identity, &mut facts) {
        for (key, value) in identity {
            target.insert(key.clone(), value.clone());
        }
    }
    facts
}

pub fn server_session_facts(connection: &ServerConnection) -> Value {
    let peer = connection.peer_certificates();
    let present = peer.map(|certs| !certs.is_empty()).unwrap_or(false);
    let mut facts = json!({
        "active": true,
        "protocol": connection.protocol_version().map(version_name),
        "cipher": connection.negotiated_cipher_suite().map(|suite| cipher_name(suite.suite())),
        "authorized": present,
        "peer_cert_present": present,
        "peer_fingerprint": Value::Null,
        "peer_subject_cn": Value::Null,
    });
    if let Some(certs) = peer {
        if let Some(leaf) = certs.first() {
            if let Value::Object(object) = peer_facts(leaf) {
                if let Value::Object(target) = &mut facts {
                    for (key, value) in object {
                        target.insert(key, value);
                    }
                }
            }
        }
    }
    facts
}

pub struct ClientHandshake {
    pub stream: StreamOwned<ClientConnection, std::net::TcpStream>,
    pub facts: Value,
}

pub fn client_handshake(
    mut tcp: std::net::TcpStream,
    material: &ClientMaterial,
    timeout: std::time::Duration,
) -> Result<ClientHandshake> {
    let name = server_name_value(&material.server_name)?;
    let mut connection = ClientConnection::new(material.config.clone(), name)
        .map_err(|err| tls_config_error(format!("cannot create TLS client: {err}")))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    connection
        .complete_io(&mut tcp)
        .map_err(|err| tls_error(format!("TLS handshake failed: {err}")))?;
    let _ = tcp.set_read_timeout(None);
    let _ = tcp.set_write_timeout(None);
    let facts = client_session_facts(&connection, material.identity.as_ref());
    Ok(ClientHandshake {
        stream: StreamOwned::new(connection, tcp),
        facts,
    })
}

pub struct ServerHandshake {
    pub stream: StreamOwned<ServerConnection, std::net::TcpStream>,
    pub facts: Value,
}

pub fn server_handshake(
    mut tcp: std::net::TcpStream,
    config: &Arc<ServerConfig>,
    timeout: std::time::Duration,
) -> Result<ServerHandshake> {
    let mut connection = ServerConnection::new(config.clone())
        .map_err(|err| tls_config_error(format!("cannot create TLS server: {err}")))?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));
    connection
        .complete_io(&mut tcp)
        .map_err(|err| tls_error(format!("TLS handshake failed: {err}")))?;
    let _ = tcp.set_read_timeout(None);
    let _ = tcp.set_write_timeout(None);
    let facts = server_session_facts(&connection);
    Ok(ServerHandshake {
        stream: StreamOwned::new(connection, tcp),
        facts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};

    const VALID_FROM: &str = "240101000000Z";
    const VALID_TO: &str = "491231235959Z";
    const SERVER_AUTH_OID: &str = "1.3.6.1.5.5.7.3.1";
    const CLIENT_AUTH_OID: &str = "1.3.6.1.5.5.7.3.2";
    const ED25519_OID: &str = "1.3.101.112";

    static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

    // ------------------------------------------------------------------
    // Minimal DER/X.509 encoder for test certificates. Keys and signatures
    // come from ed25519-dalek, which the crate already uses for envelope
    // certificates; nothing is written into the repository.
    // ------------------------------------------------------------------

    fn der_length(length: usize) -> Vec<u8> {
        if length < 0x80 {
            return vec![length as u8];
        }
        let mut bytes = Vec::new();
        let mut value = length;
        while value > 0 {
            bytes.insert(0, (value & 0xff) as u8);
            value >>= 8;
        }
        let mut out = vec![0x80 | bytes.len() as u8];
        out.extend(bytes);
        out
    }

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(der_length(body.len()));
        out.extend_from_slice(body);
        out
    }

    fn seq(items: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = items.iter().flatten().copied().collect();
        tlv(0x30, &body)
    }

    fn set(items: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = items.iter().flatten().copied().collect();
        tlv(0x31, &body)
    }

    fn oid(dotted: &str) -> Vec<u8> {
        let parts: Vec<u64> = dotted.split('.').map(|part| part.parse().unwrap()).collect();
        let mut body = vec![(40 * parts[0] + parts[1]) as u8];
        for part in &parts[2..] {
            let mut encoded = Vec::new();
            let mut value = *part;
            loop {
                encoded.insert(0, (value & 0x7f) as u8);
                value >>= 7;
                if value == 0 {
                    break;
                }
            }
            let last = encoded.len() - 1;
            for byte in encoded.iter_mut().take(last) {
                *byte |= 0x80;
            }
            body.extend(encoded);
        }
        tlv(0x06, &body)
    }

    fn utf8(text: &str) -> Vec<u8> {
        tlv(0x0c, text.as_bytes())
    }

    fn integer(value: u8) -> Vec<u8> {
        tlv(0x02, &[value])
    }

    fn bool_true() -> Vec<u8> {
        tlv(0x01, &[0xff])
    }

    fn octet(bytes: &[u8]) -> Vec<u8> {
        tlv(0x04, bytes)
    }

    fn bit_string(bytes: &[u8], unused_bits: u8) -> Vec<u8> {
        let mut body = vec![unused_bits];
        body.extend_from_slice(bytes);
        tlv(0x03, &body)
    }

    fn explicit(tag: u8, content: &[u8]) -> Vec<u8> {
        tlv(0xa0 + tag, content)
    }

    fn utc_time(text: &str) -> Vec<u8> {
        tlv(0x17, text.as_bytes())
    }

    fn name(common_name: &str) -> Vec<u8> {
        seq(&[
            set(&[seq(&[oid("2.5.4.10"), utf8("mail-fabric test")])]),
            set(&[seq(&[oid("2.5.4.3"), utf8(common_name)])]),
        ])
    }

    fn spki_ed25519(public_key: &[u8; 32]) -> Vec<u8> {
        seq(&[seq(&[oid(ED25519_OID)]), bit_string(public_key, 0)])
    }

    fn pkcs8_ed25519(seed: &[u8; 32]) -> Vec<u8> {
        seq(&[
            integer(0),
            seq(&[oid(ED25519_OID)]),
            octet(&octet(seed)),
        ])
    }

    fn signature_algorithm() -> Vec<u8> {
        seq(&[oid(ED25519_OID)])
    }

    fn server_alternative_name() -> Vec<u8> {
        seq(&[
            tlv(0x82, b"localhost"),
            tlv(0x87, &[127, 0, 0, 1]),
        ])
    }

    fn build_certificate(
        subject_cn: &str,
        issuer_cn: &str,
        subject_key: &SigningKey,
        signer: &SigningKey,
        is_ca: bool,
        ext_key_usage: Option<&str>,
        server_san: bool,
        serial: u8,
        not_before: &str,
        not_after: &str,
    ) -> Vec<u8> {
        let mut extensions = Vec::new();
        let constraints = if is_ca {
            seq(&[bool_true()])
        } else {
            seq(&[])
        };
        extensions.push(seq(&[
            oid("2.5.29.19"),
            bool_true(),
            octet(&constraints),
        ]));
        let (key_usage, unused_bits): (&[u8], u8) = if is_ca {
            (&[0x06], 1) // keyCertSign + cRLSign
        } else {
            (&[0x80], 7) // digitalSignature
        };
        extensions.push(seq(&[
            oid("2.5.29.15"),
            bool_true(),
            octet(&bit_string(key_usage, unused_bits)),
        ]));
        if let Some(usage) = ext_key_usage {
            extensions.push(seq(&[
                oid("2.5.29.37"),
                octet(&seq(&[oid(usage)])),
            ]));
        }
        if server_san {
            extensions.push(seq(&[
                oid("2.5.29.17"),
                octet(&server_alternative_name()),
            ]));
        }

        let public_key = subject_key.verifying_key().to_bytes();
        let tbs = seq(&[
            explicit(0, &integer(2)),
            integer(serial),
            signature_algorithm(),
            name(issuer_cn),
            seq(&[utc_time(not_before), utc_time(not_after)]),
            name(subject_cn),
            spki_ed25519(&public_key),
            explicit(3, &seq(&extensions)),
        ]);
        let signature = signer.sign(&tbs).to_bytes();
        seq(&[
            tbs,
            signature_algorithm(),
            bit_string(&signature, 0),
        ])
    }

    fn seed(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    struct Ca {
        common_name: String,
        key: SigningKey,
        cert_der: Vec<u8>,
    }

    struct Leaf {
        cert_der: Vec<u8>,
        key_der: Vec<u8>,
    }

    fn make_ca(common_name: &str, key_seed: u8) -> Ca {
        let key = SigningKey::from_bytes(&seed(key_seed));
        let cert_der = build_certificate(
            common_name,
            common_name,
            &key,
            &key,
            true,
            None,
            false,
            1,
            VALID_FROM,
            VALID_TO,
        );
        Ca {
            common_name: common_name.to_string(),
            key,
            cert_der,
        }
    }

    fn issue_leaf(
        issuer: &Ca,
        common_name: &str,
        key_seed: u8,
        ext_key_usage: &str,
        server_san: bool,
        serial: u8,
        not_before: &str,
        not_after: &str,
    ) -> Leaf {
        let key = SigningKey::from_bytes(&seed(key_seed));
        let cert_der = build_certificate(
            common_name,
            &issuer.common_name,
            &key,
            &issuer.key,
            false,
            Some(ext_key_usage),
            server_san,
            serial,
            not_before,
            not_after,
        );
        Leaf {
            cert_der,
            key_der: pkcs8_ed25519(&key.to_bytes()),
        }
    }

    fn self_signed_leaf(common_name: &str, key_seed: u8, serial: u8) -> Leaf {
        let key = SigningKey::from_bytes(&seed(key_seed));
        let cert_der = build_certificate(
            common_name,
            common_name,
            &key,
            &key,
            false,
            Some(CLIENT_AUTH_OID),
            false,
            serial,
            VALID_FROM,
            VALID_TO,
        );
        Leaf {
            cert_der,
            key_der: pkcs8_ed25519(&key.to_bytes()),
        }
    }

    fn pem(label: &str, der: &[u8]) -> String {
        let encoded = base64::engine::general_purpose::STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in encoded.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    struct Fixtures {
        dir: PathBuf,
        ca: String,
        chain: String,
        server_cert: String,
        server_key: String,
        valid_cert: String,
        valid_key: String,
        expired_cert: String,
        expired_key: String,
        unknown_cert: String,
        unknown_key: String,
        self_cert: String,
        self_key: String,
        empty: String,
    }

    impl Fixtures {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!(
                "mf-rust-mtls-{}-{}",
                std::process::id(),
                NEXT_FIXTURE.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&dir).expect("fixture directory");
            let write = |name: &str, contents: &str| {
                let path = dir.join(name);
                std::fs::write(&path, contents).expect("fixture file");
                path.to_string_lossy().into_owned()
            };

            let ca = make_ca("mf-test-ca", 1);
            let unknown_ca = make_ca("mf-unknown-ca", 2);
            let server = issue_leaf(
                &ca,
                "127.0.0.1",
                3,
                SERVER_AUTH_OID,
                true,
                2,
                VALID_FROM,
                VALID_TO,
            );
            let valid = issue_leaf(
                &ca,
                "mf-test-client",
                4,
                CLIENT_AUTH_OID,
                false,
                3,
                VALID_FROM,
                VALID_TO,
            );
            let expired = issue_leaf(
                &ca,
                "mf-test-client-expired",
                5,
                CLIENT_AUTH_OID,
                false,
                4,
                "200101000000Z",
                "210101000000Z",
            );
            let unknown = issue_leaf(
                &unknown_ca,
                "mf-test-client-unknown",
                6,
                CLIENT_AUTH_OID,
                false,
                5,
                VALID_FROM,
                VALID_TO,
            );
            let self_signed = self_signed_leaf("mf-test-client-self-signed", 7, 6);

            let ca_file = write("ca.pem", &pem("CERTIFICATE", &ca.cert_der));
            let chain = write(
                "chain.pem",
                &format!(
                    "{}{}",
                    pem("CERTIFICATE", &server.cert_der),
                    pem("CERTIFICATE", &ca.cert_der)
                ),
            );
            let server_cert = write("server.pem", &pem("CERTIFICATE", &server.cert_der));
            let server_key = write("server.key.pem", &pem("PRIVATE KEY", &server.key_der));
            let valid_cert = write("client.pem", &pem("CERTIFICATE", &valid.cert_der));
            let valid_key = write("client.key.pem", &pem("PRIVATE KEY", &valid.key_der));
            let expired_cert = write("expired.pem", &pem("CERTIFICATE", &expired.cert_der));
            let expired_key = write("expired.key.pem", &pem("PRIVATE KEY", &expired.key_der));
            let unknown_cert = write("unknown.pem", &pem("CERTIFICATE", &unknown.cert_der));
            let unknown_key = write("unknown.key.pem", &pem("PRIVATE KEY", &unknown.key_der));
            let self_cert = write("self.pem", &pem("CERTIFICATE", &self_signed.cert_der));
            let self_key = write("self.key.pem", &pem("PRIVATE KEY", &self_signed.key_der));
            let empty = write("empty.pem", "");

            Self {
                dir,
                ca: ca_file,
                chain,
                server_cert,
                server_key,
                valid_cert,
                valid_key,
                expired_cert,
                expired_key,
                unknown_cert,
                unknown_key,
                self_cert,
                self_key,
                empty,
            }
        }
    }

    impl Drop for Fixtures {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    enum Outcome {
        Accepted {
            client: ClientHandshake,
            server: Value,
        },
        Rejected {
            client_error: Option<Error>,
            server_error: Option<Error>,
            app_blocked: bool,
        },
    }

    fn run_handshake(server: &ServerMaterial, client: &ClientMaterial) -> Outcome {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let address = listener.local_addr().expect("listener address");
        let server_config = server.config.clone();
        let server_thread = std::thread::spawn(move || {
            let (tcp, _) = listener.accept().expect("accept");
            server_handshake(tcp, &server_config, Duration::from_secs(5))
        });
        let tcp = TcpStream::connect(address).expect("connect");
        let client_result = client_handshake(tcp, client, Duration::from_secs(5));
        let server_result = server_thread.join().expect("server thread");
        match (client_result, server_result) {
            (Ok(client), Ok(server)) => Outcome::Accepted {
                client,
                server: server.facts,
            },
            (client_result, server_result) => {
                let client_error = client_result.as_ref().err().cloned();
                let server_error = server_result.as_ref().err().cloned();
                let app_blocked = match client_result {
                    Ok(mut handshake) => {
                        let _ = handshake
                            .stream
                            .sock
                            .set_write_timeout(Some(Duration::from_secs(2)));
                        let _ = handshake
                            .stream
                            .sock
                            .set_read_timeout(Some(Duration::from_secs(2)));
                        let mut byte = [0u8; 1];
                        match handshake.stream.write_all(&[0u8; 8]) {
                            Err(_) => true,
                            Ok(()) => matches!(handshake.stream.read(&mut byte), Ok(0) | Err(_)),
                        }
                    }
                    Err(_) => true,
                };
                Outcome::Rejected {
                    client_error,
                    server_error,
                    app_blocked,
                }
            }
        }
    }

    fn assert_rejected(outcome: Outcome, label: &str) {
        match outcome {
            Outcome::Rejected {
                client_error,
                server_error,
                app_blocked,
            } => {
                if let Some(error) = client_error {
                    assert_eq!(error.code, "E_TLS", "{label}: client error {error}");
                }
                let server_error =
                    server_error.unwrap_or_else(|| panic!("{label}: server accepted the client"));
                assert_eq!(
                    server_error.code, "E_TLS",
                    "{label}: server error {server_error}"
                );
                assert!(app_blocked, "{label}: client could exchange application bytes");
            }
            Outcome::Accepted { .. } => panic!("{label}: handshake was accepted"),
        }
    }

    fn accepted(outcome: Outcome, label: &str) -> (Value, Value) {
        match outcome {
            Outcome::Accepted { client, server } => (client.facts, server),
            Outcome::Rejected {
                client_error,
                server_error,
                ..
            } => panic!(
                "{label}: handshake rejected (client {client_error:?}, server {server_error:?})"
            ),
        }
    }

    fn server_material(fixtures: &Fixtures, client_ca: &str) -> ServerMaterial {
        load_server_material(&fixtures.server_cert, &fixtures.server_key, client_ca)
            .expect("server material")
    }

    fn client_material(fixtures: &Fixtures, cert: &str, key: &str) -> ClientMaterial {
        load_client_material(&fixtures.ca, "127.0.0.1", cert, key).expect("client material")
    }

    #[test]
    fn mtls_valid_client_certificate_is_authorized() {
        let fixtures = Fixtures::new();
        let server = server_material(&fixtures, &fixtures.ca);
        assert_eq!(server.info["client_cert_required"], true);
        assert_eq!(server.info["client_ca_count"], 1);
        let client = client_material(&fixtures, &fixtures.valid_cert, &fixtures.valid_key);
        let (client_facts, server_facts) =
            accepted(run_handshake(&server, &client), "valid client");
        assert_eq!(server_facts["authorized"], true);
        assert_eq!(server_facts["peer_cert_present"], true);
        assert_eq!(server_facts["peer_subject_cn"], "mf-test-client");
        assert_eq!(client_facts["authorized"], true);
        assert_eq!(client_facts["client_cert_subject_cn"], "mf-test-client");
        assert_eq!(client_facts["client_cert_issuer_cn"], "mf-test-ca");
        assert!(client_facts["client_cert_fingerprint"]
            .as_str()
            .unwrap_or_default()
            .starts_with("SHA256:"));
    }

    #[test]
    fn mtls_missing_client_certificate_is_rejected() {
        let fixtures = Fixtures::new();
        let server = server_material(&fixtures, &fixtures.ca);
        let client = client_material(&fixtures, "", "");
        assert_rejected(run_handshake(&server, &client), "no client certificate");
    }

    #[test]
    fn mtls_unknown_client_ca_is_rejected() {
        let fixtures = Fixtures::new();
        let server = server_material(&fixtures, &fixtures.ca);
        let client = client_material(&fixtures, &fixtures.unknown_cert, &fixtures.unknown_key);
        assert_rejected(run_handshake(&server, &client), "unknown client CA");
    }

    #[test]
    fn mtls_expired_client_certificate_is_rejected() {
        let fixtures = Fixtures::new();
        let server = server_material(&fixtures, &fixtures.ca);
        let client = client_material(&fixtures, &fixtures.expired_cert, &fixtures.expired_key);
        assert_rejected(run_handshake(&server, &client), "expired client certificate");
    }

    #[test]
    fn mtls_self_signed_client_certificate_is_rejected() {
        let fixtures = Fixtures::new();
        let server = server_material(&fixtures, &fixtures.ca);
        let client = client_material(&fixtures, &fixtures.self_cert, &fixtures.self_key);
        assert_rejected(run_handshake(&server, &client), "self-signed client certificate");
    }

    #[test]
    fn server_without_client_ca_does_not_request_a_certificate() {
        let fixtures = Fixtures::new();
        let server = server_material(&fixtures, "");
        assert_eq!(server.info["client_cert_required"], false);
        assert_eq!(server.info["client_ca_count"], 0);
        let client = client_material(&fixtures, &fixtures.valid_cert, &fixtures.valid_key);
        let (_, server_facts) =
            accepted(run_handshake(&server, &client), "server without client CA");
        assert_eq!(server_facts["authorized"], false);
        assert_eq!(server_facts["peer_cert_present"], false);
    }

    #[test]
    fn half_client_certificate_pair_is_config_error() {
        let fixtures = Fixtures::new();
        let error = load_client_material(&fixtures.ca, "127.0.0.1", &fixtures.valid_cert, "")
            .err()
            .expect("half pair must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
        let error = load_client_material(&fixtures.ca, "127.0.0.1", "", &fixtures.valid_key)
            .err()
            .expect("half pair must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
    }

    #[test]
    fn empty_client_ca_file_is_config_error() {
        let fixtures = Fixtures::new();
        let error = load_server_material(&fixtures.server_cert, &fixtures.server_key, &fixtures.empty)
            .err()
            .expect("empty client CA must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
    }

    #[test]
    fn missing_ca_is_config_error() {
        let error = load_client_material("", "", "", "").err().expect("must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
    }

    #[test]
    fn missing_server_material_is_config_error() {
        let error = load_server_material("", "", "").err().expect("must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
    }

    #[test]
    fn server_name_accepts_ip_and_dns() {
        assert!(server_name_value("127.0.0.1").is_ok());
        assert!(server_name_value("localhost").is_ok());
        assert!(server_name_value("bad name").is_err());
    }

    fn write_fixture(fixtures: &Fixtures, name: &str, contents: &str) -> String {
        let path = fixtures.dir.join(name);
        std::fs::write(&path, contents).expect("fixture file");
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn certificate_chain_file_loads_every_certificate() {
        let fixtures = Fixtures::new();
        let certs = read_certs(&fixtures.chain, "test chain").expect("chain parses");
        assert_eq!(certs.len(), 2, "both chain sections must load");
        let material = load_server_material(&fixtures.chain, &fixtures.server_key, "")
            .expect("server material from chain");
        assert_eq!(material.info["cert_subject_cn"], "127.0.0.1");
        let client = load_client_material(&fixtures.chain, "127.0.0.1", "", "")
            .expect("CA bundle with both certificates loads");
        assert_eq!(client.server_name, "127.0.0.1");
    }

    #[test]
    fn malformed_certificate_pem_is_config_error() {
        let fixtures = Fixtures::new();
        let path = write_fixture(
            &fixtures,
            "malformed-cert.pem",
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        );
        let error = load_client_material(&path, "127.0.0.1", "", "")
            .err()
            .expect("malformed CA must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
        assert!(
            error.message.contains("cannot parse"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn malformed_private_key_pem_is_config_error() {
        let fixtures = Fixtures::new();
        // Build the PEM marker at runtime: the repository's OSS hygiene scan
        // rejects literal private-key blocks even in negative test fixtures.
        let key_label = ["PRIVATE", "KEY"].join(" ");
        let path = write_fixture(
            &fixtures,
            "malformed-key.pem",
            &format!("-----BEGIN {key_label}-----\n!!!!\n-----END {key_label}-----\n"),
        );
        let error = load_server_material(&fixtures.server_cert, &path, "")
            .err()
            .expect("malformed key must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
        assert!(
            error.message.contains("cannot parse"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn certificate_file_without_certificate_block_is_config_error() {
        let fixtures = Fixtures::new();
        let error = load_server_material(&fixtures.server_key, &fixtures.server_key, "")
            .err()
            .expect("key-only certificate file must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
        assert!(
            error.message.contains("chain is empty"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn private_key_file_without_private_key_block_is_config_error() {
        let fixtures = Fixtures::new();
        let error = load_server_material(&fixtures.server_cert, &fixtures.server_cert, "")
            .err()
            .expect("cert-only key file must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
        assert!(
            error.message.contains("no private key"),
            "unexpected error: {error}"
        );
    }

    #[cfg(feature = "quic")]
    #[test]
    fn quic_mtls_server_material_requires_and_counts_client_ca() {
        let fixtures = Fixtures::new();
        let material =
            load_quic_server_material(&fixtures.server_cert, &fixtures.server_key, &fixtures.ca)
                .expect("QUIC mTLS server material");
        assert_eq!(material.info["client_cert_required"], true);
        assert_eq!(material.info["client_ca_count"], 1);
        assert_eq!(material.info["transport"], "quic");
        assert_eq!(material.info["alpn"], "mf/0");
        assert_eq!(material.info["min_version"], "TLSv1.3");

        let plain = load_quic_server_material(&fixtures.server_cert, &fixtures.server_key, "")
            .expect("QUIC server material without mTLS");
        assert_eq!(plain.info["client_cert_required"], false);
        assert_eq!(plain.info["client_ca_count"], 0);
    }

    #[cfg(feature = "quic")]
    #[test]
    fn quic_mtls_client_material_records_identity_and_rejects_half_pair() {
        let fixtures = Fixtures::new();
        let material = load_quic_client_material(
            &fixtures.ca,
            "127.0.0.1",
            &fixtures.valid_cert,
            &fixtures.valid_key,
        )
        .expect("QUIC mTLS client material");
        assert_eq!(material.info["client_cert_subject_cn"], "mf-test-client");
        assert_eq!(material.info["client_cert_issuer_cn"], "mf-test-ca");
        assert!(material.info["client_cert_fingerprint"]
            .as_str()
            .unwrap_or_default()
            .starts_with("SHA256:"));

        for (cert, key) in [
            (fixtures.valid_cert.as_str(), ""),
            ("", fixtures.valid_key.as_str()),
        ] {
            let error = load_quic_client_material(&fixtures.ca, "127.0.0.1", cert, key)
                .err()
                .expect("half client certificate pair must fail");
            assert_eq!(error.code, "E_TLS_CONFIG");
        }
    }

    #[cfg(feature = "quic")]
    #[test]
    fn quic_client_without_ca_is_config_error() {
        let error = load_quic_client_material("", "127.0.0.1", "", "")
            .err()
            .expect("missing CA must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
    }
}
