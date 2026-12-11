// TLS material and trust for the Rust transport. rustls is the TLS provider;
// its cryptography comes from the pure-Rust RustCrypto provider because this
// host's frozen GNU toolchain has no C compiler. The profile is deliberately
// server-authenticated only: the client pins one CA file and verifies the
// server certificate host; there is no mTLS. The envelope Ed25519 certificate
// chain remains the client identity proof.

use std::fs::File;
use std::io::BufReader;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate, X509Name};

use super::{Error, Result};

pub const MIN_TLS_VERSION: &str = "TLSv1.2";

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls_rustcrypto::provider())
}

fn tls_config_error(message: impl Into<String>) -> Error {
    Error::new("E_TLS_CONFIG", message.into())
}

fn tls_error(message: impl Into<String>) -> Error {
    Error::new("E_TLS", message.into())
}

fn read_certs(path: &str, label: &str) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path)
        .map_err(|err| tls_config_error(format!("cannot read {label} file: {err}")))?;
    let mut reader = BufReader::new(file);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<_, _>>()
        .map_err(|err| tls_config_error(format!("cannot parse {label} certificate: {err}")))?;
    Ok(certs)
}

fn read_private_key(path: &str) -> Result<PrivateKeyDer<'static>> {
    let file = File::open(path)
        .map_err(|err| tls_config_error(format!("cannot read TLS key file: {err}")))?;
    let mut reader = BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .map_err(|err| tls_config_error(format!("cannot parse TLS key: {err}")))?
        .ok_or_else(|| tls_config_error("TLS key file has no private key"))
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

fn peer_facts(der: &CertificateDer<'_>) -> Value {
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

pub struct ServerMaterial {
    pub config: Arc<ServerConfig>,
    pub info: Value,
}

pub fn load_server_material(cert_file: &str, key_file: &str) -> Result<ServerMaterial> {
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
    let info = cert_facts(&certs[0]);
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| tls_config_error(format!("TLS protocol configuration failed: {err}")))?
        .with_no_client_auth()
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
}

pub fn load_client_material(ca_file: &str, server_name: &str) -> Result<ClientMaterial> {
    if ca_file.is_empty() {
        return Err(tls_config_error("--tls-ca <pem> is required for TLS/WSS"));
    }
    let certs = read_certs(ca_file, "TLS CA")?;
    if certs.is_empty() {
        return Err(tls_config_error("TLS CA file has no CERTIFICATE block"));
    }
    let mut roots = RootCertStore::empty();
    for certificate in certs {
        roots
            .add(certificate)
            .map_err(|err| tls_config_error(format!("TLS CA certificate is invalid: {err}")))?;
    }
    let server_name = if server_name.is_empty() {
        "127.0.0.1".to_string()
    } else {
        server_name.to_string()
    };
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| tls_config_error(format!("TLS protocol configuration failed: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(ClientMaterial {
        config: Arc::new(config),
        server_name,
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

pub fn client_session_facts(connection: &ClientConnection) -> Value {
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
    facts
}

pub fn server_session_facts(connection: &ServerConnection) -> Value {
    json!({
        "active": true,
        "protocol": connection.protocol_version().map(version_name),
        "cipher": connection.negotiated_cipher_suite().map(|suite| cipher_name(suite.suite())),
        "authorized": false,
        "peer_fingerprint": Value::Null,
        "peer_subject_cn": Value::Null,
    })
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
    let facts = client_session_facts(&connection);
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

    #[test]
    fn missing_ca_is_config_error() {
        let error = load_client_material("", "").err().expect("must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
    }

    #[test]
    fn missing_server_material_is_config_error() {
        let error = load_server_material("", "").err().expect("must fail");
        assert_eq!(error.code, "E_TLS_CONFIG");
    }

    #[test]
    fn server_name_accepts_ip_and_dns() {
        assert!(server_name_value("127.0.0.1").is_ok());
        assert!(server_name_value("localhost").is_ok());
        assert!(server_name_value("bad name").is_err());
    }
}

