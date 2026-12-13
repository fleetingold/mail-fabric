// Trust file, SAK certificate chain and envelope admission for the Rust
// transport. This is the same P2 trust profile as Node/Go and never reads a
// Windows key store, DPAPI, mailbox, role or credential file.

use std::collections::{HashMap, HashSet};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Deserialize;
use serde_json::{json, Map, Value};

use super::json::{
    b64url_decode, canonical_signed_set, fingerprint_of, is_b64url, is_nonce, is_realm, is_uuidv7,
    jcs, parse_timestamp, strict_validate,
};
use super::{Error, Result};

const DEFAULT_CLOCK_SKEW_SECONDS: i64 = 300;
const DEFAULT_MAX_TTL_SECONDS: i64 = 30 * 24 * 60 * 60;
const DEFAULT_REPLAY_TTL_SECONDS: i64 = 24 * 60 * 60;
const DEFAULT_REPLAY_CAPACITY: usize = 10_000;

// Frozen admission sizes from protocol §5.7 (default profile). Enforced before
// signature/trust admission and before any journal/spool write.
pub const MAX_ENVELOPE_BYTES: usize = 262144;
pub const MAX_BODY_BYTES: usize = 65536;

const VALID_KINDS: [&str; 3] = ["session", "device", "legacy"];
const VALID_CAPABILITIES: [&str; 5] = [
    "send",
    "receive",
    "role.claim",
    "role.transfer",
    "import",
];

#[derive(Debug, Clone)]
pub struct TrustDefaults {
    pub clock_skew_seconds: i64,
    pub max_ttl_seconds: i64,
    pub replay_ttl_seconds: i64,
    pub replay_capacity: usize,
}

#[derive(Debug, Clone)]
pub struct RealmTrust {
    pub rik_key_id: String,
    pub rik_pub: [u8; 32],
    pub rik_fingerprint: String,
    pub revoked_key_ids: HashSet<String>,
    pub revoked_sak_pubs: HashSet<String>,
}

#[derive(Debug, Clone)]
pub struct TrustStore {
    pub defaults: TrustDefaults,
    pub realms: HashMap<String, RealmTrust>,
}

#[derive(Debug, Deserialize)]
struct TrustDocument {
    v: Option<i64>,
    defaults: Option<TrustDefaultsDocument>,
    realms: Option<HashMap<String, TrustRealmDocument>>,
}

#[derive(Debug, Deserialize)]
struct TrustDefaultsDocument {
    clock_skew_seconds: Option<i64>,
    max_ttl_seconds: Option<i64>,
    replay_ttl_seconds: Option<i64>,
    replay_capacity: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct TrustRealmDocument {
    rik_key_id: Option<String>,
    rik_pub: Option<String>,
    rik_fingerprint: Option<String>,
    #[serde(default)]
    revoked_key_ids: Vec<String>,
    #[serde(default)]
    revoked_sak_pubs: Vec<String>,
}

impl TrustStore {
    pub fn load(path: &str) -> Result<Self> {
        let bytes = std::fs::read(path)
            .map_err(|err| Error::proto(format!("cannot read trust file: {err}")))?;
        if let Err(err) = strict_validate(&bytes) {
            return Err(Error::proto(format!("trust file is not strict JSON: {err}")));
        }
        let document: TrustDocument = serde_json::from_slice(&bytes)
            .map_err(|err| Error::proto(format!("trust file is not valid JSON: {err}")))?;
        Self::from_document(document)
    }

    fn from_document(document: TrustDocument) -> Result<Self> {
        if document.v.unwrap_or(-1) != 0 {
            return Err(Error::proto("trust.v must be 0"));
        }
        let mut defaults = TrustDefaults {
            clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
            max_ttl_seconds: DEFAULT_MAX_TTL_SECONDS,
            replay_ttl_seconds: DEFAULT_REPLAY_TTL_SECONDS,
            replay_capacity: DEFAULT_REPLAY_CAPACITY,
        };
        if let Some(raw) = document.defaults {
            if let Some(value) = raw.clock_skew_seconds.filter(|value| *value > 0) {
                defaults.clock_skew_seconds = value;
            }
            if let Some(value) = raw.max_ttl_seconds.filter(|value| *value > 0) {
                defaults.max_ttl_seconds = value;
            }
            if let Some(value) = raw.replay_ttl_seconds.filter(|value| *value > 0) {
                defaults.replay_ttl_seconds = value;
            }
            if let Some(value) = raw.replay_capacity.filter(|value| *value > 0) {
                defaults.replay_capacity = value as usize;
            }
        }
        let Some(realms) = document.realms else {
            return Err(Error::proto("trust.realms must be a non-empty object"));
        };
        if realms.is_empty() {
            return Err(Error::proto("trust.realms must be a non-empty object"));
        }
        let mut store = HashMap::new();
        for (realm, entry) in realms {
            if !is_realm(&realm) {
                return Err(Error::proto(format!("invalid trusted realm {realm:?}")));
            }
            let Some(rik_key_id) = entry.rik_key_id.filter(|value| !value.is_empty()) else {
                return Err(Error::proto(format!(
                    "trust.realms.{realm} is missing rik_key_id"
                )));
            };
            let Some(rik_pub) = entry.rik_pub else {
                return Err(Error::proto(format!(
                    "trust.realms.{realm} is missing rik_pub"
                )));
            };
            let Some(rik_fingerprint) = entry.rik_fingerprint else {
                return Err(Error::proto(format!(
                    "trust.realms.{realm} is missing rik_fingerprint"
                )));
            };
            let public_key = b64url_decode(
                &rik_pub,
                Some(32),
                &format!("trust.realms.{realm}.rik_pub"),
            )?;
            let mut rik_bytes = [0u8; 32];
            rik_bytes.copy_from_slice(&public_key);
            let actual = fingerprint_of(&public_key);
            if rik_fingerprint != actual {
                return Err(Error::proto(format!(
                    "trust.realms.{realm}.rik_fingerprint does not match rik_pub ({actual})"
                )));
            }
            let mut revoked_sak_pubs = HashSet::new();
            for pub_key in entry.revoked_sak_pubs {
                if !is_b64url(&pub_key) {
                    return Err(Error::proto(format!(
                        "trust.realms.{realm}.revoked_sak_pubs must be base64url"
                    )));
                }
                revoked_sak_pubs.insert(pub_key);
            }
            store.insert(
                realm.clone(),
                RealmTrust {
                    rik_key_id,
                    rik_pub: rik_bytes,
                    rik_fingerprint,
                    revoked_key_ids: entry.revoked_key_ids.into_iter().collect(),
                    revoked_sak_pubs,
                },
            );
        }
        Ok(Self {
            defaults,
            realms: store,
        })
    }

    pub fn realm_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.realms.keys().cloned().collect();
        names.sort();
        names
    }

    pub fn realm(&self, name: &str) -> Option<&RealmTrust> {
        self.realms.get(name)
    }
}

// ---------------------------------------------------------------------------
// SAK certificate
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct SakCertificate {
    pub v: i64,
    pub cert_type: String,
    pub realm: String,
    pub subject_kind: String,
    pub subject_id: String,
    pub sak_pub: String,
    pub capabilities: Vec<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub rik_key_id: String,
    pub sig_key_id: String,
}

fn has_exact_keys(map: &Map<String, Value>, allowed: &[&str]) -> bool {
    if map.len() != allowed.len() {
        return false;
    }
    allowed.iter().all(|key| map.contains_key(*key))
}

fn string_field(map: &Map<String, Value>, key: &str) -> String {
    map.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn parse_sak_cert(cert_b64: &str) -> Result<(SakCertificate, [u8; 32], Signature)> {
    if cert_b64.is_empty() {
        return Err(Error::new("E_SIGNATURE", "cert.sak_cert is required"));
    }
    let raw = b64url_decode(cert_b64, None, "cert.sak_cert")
        .map_err(|err| Error::new("E_SIGNATURE", err.message))?;
    if let Err(err) = strict_validate(&raw) {
        return Err(Error::new(
            "E_SIGNATURE",
            format!("cert.sak_cert is not strict JSON: {err}"),
        ));
    }
    if raw.len() > 64 * 1024 {
        return Err(Error::new("E_SIGNATURE", "cert.sak_cert is too large"));
    }
    let value: Value = serde_json::from_slice(&raw)
        .map_err(|err| Error::new("E_SIGNATURE", format!("cert.sak_cert is invalid: {err}")))?;
    let Value::Object(fields) = value else {
        return Err(Error::new(
            "E_SIGNATURE",
            "cert.sak_cert must be a JSON object",
        ));
    };
    let allowed = [
        "v",
        "type",
        "realm",
        "subject",
        "sak_pub",
        "capabilities",
        "valid_from",
        "valid_until",
        "rik_key_id",
        "sig",
    ];
    if !has_exact_keys(&fields, &allowed) {
        return Err(Error::new(
            "E_SIGNATURE",
            "cert.sak_cert has unknown or missing fields",
        ));
    }
    let Some(Value::Object(subject)) = fields.get("subject") else {
        return Err(Error::new("E_SIGNATURE", "cert.subject shape is invalid"));
    };
    if !has_exact_keys(subject, &["kind", "id"]) {
        return Err(Error::new(
            "E_SIGNATURE",
            "cert.subject has unknown fields",
        ));
    }
    let Some(Value::Object(sig)) = fields.get("sig") else {
        return Err(Error::new("E_SIGNATURE", "cert.sig shape is invalid"));
    };
    if !has_exact_keys(sig, &["alg", "key_id", "value"]) {
        return Err(Error::new("E_SIGNATURE", "cert.sig has unknown fields"));
    }
    let v = fields
        .get("v")
        .and_then(Value::as_i64)
        .ok_or_else(|| Error::new("E_SIGNATURE", "cert.v must be an integer"))?;
    let cert_type = string_field(&fields, "type");
    let realm = string_field(&fields, "realm");
    let sak_pub = string_field(&fields, "sak_pub");
    let valid_from = string_field(&fields, "valid_from");
    let valid_until = string_field(&fields, "valid_until");
    let rik_key_id = string_field(&fields, "rik_key_id");
    let capabilities: Vec<String> = fields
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
    if v != 0 || cert_type != "sak-cert" {
        return Err(Error::new(
            "E_SIGNATURE",
            "cert.sak_cert is not a v0 sak-cert",
        ));
    }
    if !is_realm(&realm) {
        return Err(Error::new("E_SIGNATURE", "cert.realm is invalid"));
    }
    let subject_kind = string_field(subject, "kind");
    let subject_id = string_field(subject, "id");
    if !VALID_KINDS.contains(&subject_kind.as_str()) || subject_id.is_empty() {
        return Err(Error::new("E_SIGNATURE", "cert.subject is invalid"));
    }
    let sak_bytes = b64url_decode(&sak_pub, Some(32), "cert.sak_pub")
        .map_err(|err| Error::new("E_SIGNATURE", err.message))?;
    let mut sak_key = [0u8; 32];
    sak_key.copy_from_slice(&sak_bytes);
    if capabilities.is_empty() {
        return Err(Error::new(
            "E_SIGNATURE",
            "cert.capabilities must be non-empty",
        ));
    }
    let mut seen = HashSet::new();
    for capability in &capabilities {
        if !VALID_CAPABILITIES.contains(&capability.as_str()) {
            return Err(Error::new("E_SIGNATURE", "cert.capabilities is invalid"));
        }
        if !seen.insert(capability.clone()) {
            return Err(Error::new(
                "E_SIGNATURE",
                "cert.capabilities contains a duplicate",
            ));
        }
    }
    let Some(from_ms) = parse_timestamp(&valid_from) else {
        return Err(Error::new(
            "E_SIGNATURE",
            "cert.valid_from must be a UTC timestamp with milliseconds",
        ));
    };
    let Some(until_ms) = parse_timestamp(&valid_until) else {
        return Err(Error::new(
            "E_SIGNATURE",
            "cert.valid_until must be a UTC timestamp with milliseconds",
        ));
    };
    if until_ms <= from_ms {
        return Err(Error::new(
            "E_SIGNATURE",
            "cert.valid_until must be after cert.valid_from",
        ));
    }
    let sig_alg = string_field(sig, "alg");
    let sig_key_id = string_field(sig, "key_id");
    let sig_value = string_field(sig, "value");
    if rik_key_id.is_empty() || sig_alg != "Ed25519" || sig_key_id != rik_key_id {
        return Err(Error::new("E_SIGNATURE", "cert.sig is invalid"));
    }
    let signature_bytes = b64url_decode(&sig_value, Some(64), "cert.sig.value")
        .map_err(|err| Error::new("E_SIGNATURE", err.message))?;
    let signature = Signature::from_bytes(
        &signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::new("E_SIGNATURE", "cert.sig.value length"))?,
    );
    let certificate = SakCertificate {
        v,
        cert_type,
        realm,
        subject_kind,
        subject_id,
        sak_pub,
        capabilities,
        valid_from,
        valid_until,
        rik_key_id,        sig_key_id,    };
    Ok((certificate, sak_key, signature))
}

fn cert_body(cert: &SakCertificate) -> Value {
    json!({
        "v": cert.v,
        "type": cert.cert_type,
        "realm": cert.realm,
        "subject": { "kind": cert.subject_kind, "id": cert.subject_id },
        "sak_pub": cert.sak_pub,
        "capabilities": cert.capabilities,
        "valid_from": cert.valid_from,
        "valid_until": cert.valid_until,
        "rik_key_id": cert.rik_key_id,
    })
}

// ---------------------------------------------------------------------------
// Envelope admission
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectKind {
    Frame,
    Ack,
}

#[derive(Debug)]
pub struct Reject {
    pub kind: RejectKind,
    pub code: String,
    pub message: String,
    pub msg_id: String,
}

impl Reject {
    fn frame(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            kind: RejectKind::Frame,
            code: code.into(),
            message: message.into(),
            msg_id: String::new(),
        }
    }

    fn ack(code: impl Into<String>, message: impl Into<String>, msg_id: String) -> Self {
        Self {
            kind: RejectKind::Ack,
            code: code.into(),
            message: message.into(),
            msg_id,
        }
    }
}

#[derive(Debug)]
pub struct Admission {
    pub msg_id: String,
    pub origin_realm: String,
    pub key_id: String,
    pub nonce: String,
}

pub fn validate_envelope_chain(
    raw: &[u8],
    trust: &TrustStore,
    now_ms: i64,
) -> std::result::Result<Admission, Reject> {
    // Raw-byte size admission first: this needs no JSON parse, signature or
    // trust lookup, and the message carries lengths only, never body content.
    if raw.len() > MAX_ENVELOPE_BYTES {
        return Err(Reject::frame(
            "E_PROTO",
            format!(
                "envelope is {} bytes, limit {MAX_ENVELOPE_BYTES}",
                raw.len()
            ),
        ));
    }
    let envelope = match super::json::decode_strict_object(raw) {
        Ok(envelope) => envelope,
        Err(err) => return Err(Reject::frame(err.code, err.message)),
    };
    if let Some(Value::String(body)) = envelope.get("body") {
        if body.len() > MAX_BODY_BYTES {
            return Err(Reject::frame(
                "E_PROTO",
                format!(
                    "envelope.body is {} bytes, limit {MAX_BODY_BYTES}",
                    body.len()
                ),
            ));
        }
    }
    let Some(Value::Object(from)) = envelope.get("from") else {
        return Err(Reject::frame(
            "E_PROTO",
            "envelope.from must be an object",
        ));
    };
    let from_realm = string_field(from, "realm");
    let from_id = string_field(from, "id");
    let from_key_id = string_field(from, "key_id");
    let from_kind = string_field(from, "kind");
    if !is_realm(&from_realm) {
        return Err(Reject::frame(
            "E_PROTO",
            "envelope.from.realm must be a valid realm",
        ));
    }
    if from_id.is_empty() {
        return Err(Reject::frame(
            "E_PROTO",
            "envelope.from.id is required",
        ));
    }
    if from_key_id.is_empty() {
        return Err(Reject::frame(
            "E_PROTO",
            "envelope.from.key_id is required",
        ));
    }
    if !VALID_KINDS.contains(&from_kind.as_str()) {
        return Err(Reject::frame(
            "E_PROTO",
            "envelope.from.kind is invalid",
        ));
    }
    let Some(trusted) = trust.realm(&from_realm) else {
        return Err(Reject::ack(
            "E_REALM_UNKNOWN",
            format!("realm {from_realm} is not trusted"),
            string_field(&envelope, "id"),
        ));
    };
    let id = string_field(&envelope, "id");
    if !is_uuidv7(&id) {
        return Err(Reject::frame(
            "E_PROTO",
            "envelope.id must be a UUIDv7",
        ));
    }
    let Some(Value::Object(cert_raw)) = envelope.get("cert") else {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "envelope.cert is required",
            id.clone(),
        ));
    };
    let fingerprint = string_field(cert_raw, "rik_fingerprint");
    if fingerprint != trusted.rik_fingerprint {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "cert.rik_fingerprint does not match the pinned RIK",
            id.clone(),
        ));
    }
    let cert_b64 = string_field(cert_raw, "sak_cert");
    let (cert, sak_pub, cert_signature) = match parse_sak_cert(&cert_b64) {
        Ok(parsed) => parsed,
        Err(err) => {
            return Err(Reject::ack(err.code, err.message, id.clone()));
        }
    };
    if sak_pub == trusted.rik_pub {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "self-signed SAK certificate (sak_pub equals RIK key)",
            id.clone(),
        ));
    }
    if cert.rik_key_id != trusted.rik_key_id || cert.sig_key_id != trusted.rik_key_id {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "SAK certificate is not signed by the pinned RIK key id",
            id.clone(),
        ));
    }
    let cert_message = match jcs(&cert_body(&cert)) {
        Ok(message) => message,
        Err(err) => {
            return Err(Reject::ack(
                "E_SIGNATURE",
                format!("SAK certificate canonicalization failed: {err}"),
                id.clone(),
            ));
        }
    };
    let Ok(rik_key) = VerifyingKey::from_bytes(&trusted.rik_pub) else {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "pinned RIK public key is invalid",
            id.clone(),
        ));
    };
    if rik_key.verify_strict(&cert_message, &cert_signature).is_err() {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "SAK certificate signature verification failed",
            id.clone(),
        ));
    }
    if trusted.revoked_key_ids.contains(&from_key_id) {
        return Err(Reject::ack(
            "E_KEY_REVOKED",
            format!("key {from_key_id} is revoked"),
            id.clone(),
        ));
    }
    if trusted.revoked_key_ids.contains(&trusted.rik_key_id) {
        return Err(Reject::ack(
            "E_KEY_REVOKED",
            "RIK key is revoked",
            id.clone(),
        ));
    }
    if trusted.revoked_sak_pubs.contains(&cert.sak_pub) {
        return Err(Reject::ack(
            "E_KEY_REVOKED",
            "SAK public key is revoked",
            id.clone(),
        ));
    }
    if cert.realm != from_realm || cert.subject_kind != from_kind || cert.subject_id != from_id {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "certificate subject does not match envelope.from",
            id.clone(),
        ));
    }
    if from_kind == "legacy" {
        let to = envelope.get("to").and_then(Value::as_object);
        let to_realm = to.map(|to| string_field(to, "realm")).unwrap_or_default();
        let headers = envelope.get("headers").and_then(Value::as_object);
        let classification = headers
            .map(|headers| string_field(headers, "classification"))
            .unwrap_or_default();
        if from_key_id != "legacy-import" {
            return Err(Reject::ack(
                "E_SIGNATURE",
                "legacy envelopes require key_id legacy-import",
                id.clone(),
            ));
        }
        if to_realm != from_realm {
            return Err(Reject::ack(
                "E_POLICY",
                "legacy envelopes must stay inside one realm",
                id.clone(),
            ));
        }
        if classification != "legacy" {
            return Err(Reject::ack(
                "E_POLICY",
                "legacy envelopes require headers.classification=legacy",
                id.clone(),
            ));
        }
        if !cert.capabilities.iter().any(|cap| cap == "import") {
            return Err(Reject::ack(
                "E_POLICY",
                "legacy SAK certificate lacks the import capability",
                id.clone(),
            ));
        }
    } else if !cert.capabilities.iter().any(|cap| cap == "send") {
        return Err(Reject::ack(
            "E_POLICY",
            "SAK certificate lacks the send capability",
            id.clone(),
        ));
    }

    let issued_text = string_field(&envelope, "issued_at");
    let expires_text = string_field(&envelope, "expires_at");
    let Some(issued_at) = parse_timestamp(&issued_text) else {
        return Err(Reject::ack(
            "E_PROTO",
            "envelope.issued_at must be a UTC timestamp with milliseconds",
            id.clone(),
        ));
    };
    let Some(expires_at) = parse_timestamp(&expires_text) else {
        return Err(Reject::ack(
            "E_PROTO",
            "envelope.expires_at must be a UTC timestamp with milliseconds",
            id.clone(),
        ));
    };
    if expires_at <= issued_at {
        return Err(Reject::ack(
            "E_PROTO",
            "envelope.expires_at must be after issued_at",
            id.clone(),
        ));
    }
    if expires_at - issued_at > trust.defaults.max_ttl_seconds * 1000 {
        return Err(Reject::ack(
            "E_PROTO",
            "envelope TTL exceeds the configured maximum",
            id.clone(),
        ));
    }
    let skew = trust.defaults.clock_skew_seconds * 1000;
    if (now_ms - issued_at).abs() > skew {
        return Err(Reject::ack(
            "E_CLOCK",
            "envelope issued_at is outside the clock-skew window",
            id.clone(),
        ));
    }
    if expires_at <= now_ms {
        return Err(Reject::ack(
            "E_TTL_EXPIRED",
            "envelope has expired",
            id.clone(),
        ));
    }
    let cert_from = parse_timestamp(&cert.valid_from).unwrap_or(i64::MIN);
    let cert_until = parse_timestamp(&cert.valid_until).unwrap_or(i64::MAX);
    if issued_at < cert_from || issued_at >= cert_until {
        return Err(Reject::ack(
            "E_KEY_EXPIRED",
            "SAK certificate validity does not cover issued_at",
            id.clone(),
        ));
    }
    if now_ms < cert_from || now_ms >= cert_until {
        return Err(Reject::ack(
            "E_KEY_EXPIRED",
            "SAK certificate is not valid now",
            id.clone(),
        ));
    }
    let nonce = string_field(&envelope, "nonce");
    if !is_nonce(&nonce) {
        return Err(Reject::ack(
            "E_PROTO",
            "envelope.nonce must be 22 base64url characters",
            id.clone(),
        ));
    }
    let Some(Value::Object(sig_raw)) = envelope.get("sig") else {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "envelope.sig is required",
            id.clone(),
        ));
    };
    let sig_key_id = string_field(sig_raw, "key_id");
    if sig_key_id != from_key_id {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "envelope sig.key_id must equal from.key_id",
            id.clone(),
        ));
    }
    if string_field(sig_raw, "alg") != "Ed25519" {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "envelope sig.alg must be Ed25519",
            id.clone(),
        ));
    }
    let signature_bytes = match b64url_decode(
        &string_field(sig_raw, "value"),
        Some(64),
        "envelope sig.value",
    ) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Err(Reject::ack("E_SIGNATURE", err.message, id.clone()));
        }
    };
    let canonical = match canonical_signed_set(&envelope) {
        Ok(bytes) => bytes,
        Err(err) => {
            return Err(Reject::ack(
                "E_SIGNATURE",
                format!("envelope canonicalization failed: {err}"),
                id.clone(),
            ));
        }
    };
    let Ok(sak_key) = VerifyingKey::from_bytes(&sak_pub) else {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "cert.sak_pub is not a valid Ed25519 key",
            id.clone(),
        ));
    };
    let signature = Signature::from_bytes(
        &signature_bytes
            .as_slice()
            .try_into()
            .map_err(|_| {
                Reject::ack("E_SIGNATURE", "envelope sig.value length", id.clone())
            })?,
    );
    if sak_key.verify_strict(&canonical, &signature).is_err() {
        return Err(Reject::ack(
            "E_SIGNATURE",
            "envelope signature verification failed",
            id.clone(),
        ));
    }
    Ok(Admission {
        msg_id: id,
        origin_realm: from_realm,
        key_id: from_key_id,
        nonce,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::json::{canonical_signed_set, format_timestamp, jcs, now_ms};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::{HashMap, HashSet};

    // These tests exercise parsing/validation helpers plus a synthetic, fully
    // signed admission; the L3 interop script covers cross-implementation
    // transport signatures.

    fn empty_trust() -> TrustStore {
        TrustStore {
            defaults: TrustDefaults {
                clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
                max_ttl_seconds: DEFAULT_MAX_TTL_SECONDS,
                replay_ttl_seconds: DEFAULT_REPLAY_TTL_SECONDS,
                replay_capacity: DEFAULT_REPLAY_CAPACITY,
            },
            realms: HashMap::new(),
        }
    }

    // Valid JSON object of exactly `total` bytes; only the padding field grows,
    // so the size boundary is tested without touching schema fields.
    fn padded_envelope(total: usize) -> Vec<u8> {
        let prefix = br#"{"body":"x","pad":""#;
        let suffix = br#""}"#;
        assert!(total >= prefix.len() + suffix.len());
        let pad = total - prefix.len() - suffix.len();
        let mut raw = Vec::with_capacity(total);
        raw.extend_from_slice(prefix);
        raw.extend(std::iter::repeat(b'a').take(pad));
        raw.extend_from_slice(suffix);
        assert_eq!(raw.len(), total);
        raw
    }

    fn envelope_with_body(body: &str) -> Vec<u8> {
        format!(r#"{{"body":{}}}"#, serde_json::to_string(body).expect("body"))
            .into_bytes()
    }

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn fully_trusted_store(rik_key: &SigningKey) -> TrustStore {
        let rik_pub = rik_key.verifying_key().to_bytes();
        TrustStore {
            defaults: TrustDefaults {
                clock_skew_seconds: DEFAULT_CLOCK_SKEW_SECONDS,
                max_ttl_seconds: DEFAULT_MAX_TTL_SECONDS,
                replay_ttl_seconds: DEFAULT_REPLAY_TTL_SECONDS,
                replay_capacity: DEFAULT_REPLAY_CAPACITY,
            },
            realms: HashMap::from([(
                "win-a".to_string(),
                RealmTrust {
                    rik_key_id: "rik-test".to_string(),
                    rik_pub,
                    rik_fingerprint: fingerprint_of(&rik_pub),
                    revoked_key_ids: HashSet::new(),
                    revoked_sak_pubs: HashSet::new(),
                },
            )]),
        }
    }

    // Signs a complete SAK certificate and envelope, mirroring the Node/Go L3
    // fixtures, so the admission boundary can be exercised end to end.
    fn signed_test_envelope(
        rik_key: &SigningKey,
        sak_key: &SigningKey,
        headers: Value,
        body: &str,
    ) -> Vec<u8> {
        let now = now_ms();
        let realm = "win-a";
        let subject_id = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
        let key_id = "sak-win-a-session-0193f1a2-20261214";
        let rik_pub = rik_key.verifying_key().to_bytes();
        let sak_pub = sak_key.verifying_key().to_bytes();
        let cert_body = json!({
            "v": 0,
            "type": "sak-cert",
            "realm": realm,
            "subject": {"kind": "session", "id": subject_id},
            "sak_pub": b64(&sak_pub),
            "capabilities": ["send"],
            "valid_from": format_timestamp(now - 3_600_000),
            "valid_until": format_timestamp(now + 30 * 24 * 3_600_000),
            "rik_key_id": "rik-test",
        });
        let cert_signature = rik_key.sign(&jcs(&cert_body).expect("cert jcs"));
        let mut cert = cert_body.as_object().expect("cert object").clone();
        cert.insert(
            "sig".to_string(),
            json!({
                "alg": "Ed25519",
                "key_id": "rik-test",
                "value": b64(&cert_signature.to_bytes()),
            }),
        );
        let cert_b64 = b64(&serde_json::to_vec(&cert).expect("cert bytes"));
        let mut envelope = json!({
            "v": 0,
            "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
            "issued_at": format_timestamp(now - 1_000),
            "expires_at": format_timestamp(now + 86_400_000),
            "from": {
                "realm": realm,
                "kind": "session",
                "id": subject_id,
                "key_id": key_id,
            },
            "to": {"realm": "wsl-b", "kind": "role", "id": "ops"},
            "topic": "task",
            "body": body,
            "body_type": "text/plain",
            "reply_to": null,
            "expect": "ack",
            "seq": 1,
            "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
            "headers": headers,
            "ext": {},
        });
        let signed = canonical_signed_set(envelope.as_object().expect("envelope object"))
            .expect("envelope jcs");
        let signature = sak_key.sign(&signed);
        let object = envelope.as_object_mut().expect("envelope object");
        object.insert(
            "sig".to_string(),
            json!({
                "alg": "Ed25519",
                "key_id": key_id,
                "value": b64(&signature.to_bytes()),
            }),
        );
        object.insert(
            "cert".to_string(),
            json!({
                "sak_cert": cert_b64,
                "rik_fingerprint": fingerprint_of(&rik_pub),
            }),
        );
        serde_json::to_vec(&envelope).expect("envelope bytes")
    }

    #[test]
    fn full_admission_enforces_exact_boundaries() {
        let rik_key = SigningKey::from_bytes(&[7u8; 32]);
        let sak_key = SigningKey::from_bytes(&[9u8; 32]);
        let trust = fully_trusted_store(&rik_key);
        let now = now_ms();

        let body_at = signed_test_envelope(
            &rik_key,
            &sak_key,
            json!({"classification": "internal"}),
            &"a".repeat(MAX_BODY_BYTES),
        );
        assert!(
            validate_envelope_chain(&body_at, &trust, now).is_ok(),
            "64 KiB body must be admitted"
        );

        let body_over = signed_test_envelope(
            &rik_key,
            &sak_key,
            json!({"classification": "internal"}),
            &format!("TOPSECRET{}", "b".repeat(MAX_BODY_BYTES)),
        );
        let reject = validate_envelope_chain(&body_over, &trust, now).expect_err("body over");
        assert_eq!(reject.code, "E_PROTO");
        assert_eq!(reject.kind, RejectKind::Frame);
        assert!(
            reject
                .message
                .contains("envelope.body is 65545 bytes, limit 65536"),
            "{}",
            reject.message
        );
        assert!(!reject.message.contains("TOPSECRET"));

        let body_plus_one = signed_test_envelope(
            &rik_key,
            &sak_key,
            json!({"classification": "internal"}),
            &"c".repeat(MAX_BODY_BYTES + 1),
        );
        let reject = validate_envelope_chain(&body_plus_one, &trust, now).expect_err("body +1");
        assert!(
            reject.message.contains("envelope.body is 65537 bytes"),
            "{}",
            reject.message
        );

        let probe = signed_test_envelope(
            &rik_key,
            &sak_key,
            json!({"classification": "internal", "x-pad": ""}),
            "x",
        );
        let pad = MAX_ENVELOPE_BYTES - probe.len();
        let envelope_at = signed_test_envelope(
            &rik_key,
            &sak_key,
            json!({"classification": "internal", "x-pad": "a".repeat(pad)}),
            "x",
        );
        assert_eq!(envelope_at.len(), MAX_ENVELOPE_BYTES);
        assert!(
            validate_envelope_chain(&envelope_at, &trust, now).is_ok(),
            "256 KiB envelope must be admitted"
        );

        let pad_over = MAX_ENVELOPE_BYTES + 1 - probe.len();
        let envelope_over = signed_test_envelope(
            &rik_key,
            &sak_key,
            json!({"classification": "internal", "x-pad": "a".repeat(pad_over)}),
            "x",
        );
        assert_eq!(envelope_over.len(), MAX_ENVELOPE_BYTES + 1);
        let reject = validate_envelope_chain(&envelope_over, &trust, now).expect_err("envelope over");
        assert_eq!(reject.code, "E_PROTO");
        assert_eq!(reject.kind, RejectKind::Frame);
        assert!(
            reject
                .message
                .contains("envelope is 262145 bytes, limit 262144"),
            "{}",
            reject.message
        );
    }

    #[test]
    fn admission_enforces_envelope_and_body_size_limits() {
        let trust = empty_trust();
        let now = 0;

        // Exact envelope boundary is inclusive: the size check passes and the
        // envelope then fails only because this synthetic object has no `from`.
        let exact = padded_envelope(MAX_ENVELOPE_BYTES);
        let reject = validate_envelope_chain(&exact, &trust, now).expect_err("no from");
        assert_eq!(reject.code, "E_PROTO");
        assert_eq!(reject.kind, RejectKind::Frame);
        assert!(
            reject.message.contains("envelope.from must be an object"),
            "size check rejected the exact boundary: {}",
            reject.message
        );

        // One byte over is rejected by the raw size check before JSON parse.
        let over = padded_envelope(MAX_ENVELOPE_BYTES + 1);
        let reject = validate_envelope_chain(&over, &trust, now).expect_err("oversize");
        assert_eq!(reject.code, "E_PROTO");
        assert_eq!(reject.kind, RejectKind::Frame);
        assert!(
            reject.message.contains("envelope is 262145 bytes, limit 262144"),
            "{}",
            reject.message
        );
        assert!(!reject.message.contains("aaaa"));

        // Exact body boundary is inclusive; over-limit reports bytes only.
        let body_at = envelope_with_body(&"a".repeat(MAX_BODY_BYTES));
        let reject = validate_envelope_chain(&body_at, &trust, now).expect_err("no from");
        assert!(
            reject.message.contains("envelope.from must be an object"),
            "body check rejected the exact boundary: {}",
            reject.message
        );

        let body_over = envelope_with_body(&format!(
            "TOPSECRET{}",
            "b".repeat(MAX_BODY_BYTES)
        ));
        let reject = validate_envelope_chain(&body_over, &trust, now).expect_err("body over");
        assert_eq!(reject.code, "E_PROTO");
        assert_eq!(reject.kind, RejectKind::Frame);
        assert!(
            reject
                .message
                .contains("envelope.body is 65545 bytes, limit 65536"),
            "{}",
            reject.message
        );
        assert!(!reject.message.contains("TOPSECRET"));

        let body_plus_one = envelope_with_body(&"c".repeat(MAX_BODY_BYTES + 1));
        let reject = validate_envelope_chain(&body_plus_one, &trust, now).expect_err("body +1");
        assert!(
            reject.message.contains("envelope.body is 65537 bytes"),
            "{}",
            reject.message
        );

        // Invalid JSON can still be rejected by size alone, proving the check
        // precedes parsing/trust/signature work.
        let unparsable = vec![b'x'; MAX_ENVELOPE_BYTES + 1];
        let reject = validate_envelope_chain(&unparsable, &trust, now).expect_err("oversize raw");
        assert!(
            reject.message.contains("envelope is 262145 bytes"),
            "{}",
            reject.message
        );
    }

    #[test]
    fn trust_document_rejects_fingerprint_mismatch() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_key = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
        let document = format!(
            r#"{{"v":0,"realms":{{"win-a":{{"rik_key_id":"rik-1","rik_pub":"{pub_key}","rik_fingerprint":"SHA256:{}"}}}}}}"#,
            "00".repeat(32)
        );
        let temp = std::env::temp_dir().join(format!("mf-rust-trust-{}.json", std::process::id()));
        std::fs::write(&temp, document).expect("write trust");
        let error = TrustStore::load(temp.to_str().unwrap()).expect_err("must fail");
        assert_eq!(error.code, "E_PROTO");
        let _ = std::fs::remove_file(temp);
    }

    #[test]
    fn trust_document_loads_and_lists_realms() {
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let pub_key = URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes());
        let fingerprint = fingerprint_of(&key.verifying_key().to_bytes());
        let document = format!(
            r#"{{"v":0,"realms":{{"win-a":{{"rik_key_id":"rik-1","rik_pub":"{pub_key}","rik_fingerprint":"{fingerprint}"}}}}}}"#
        );
        let temp = std::env::temp_dir().join(format!(
            "mf-rust-trust-ok-{}.json",
            std::process::id()
        ));
        std::fs::write(&temp, document).expect("write trust");
        let store = TrustStore::load(temp.to_str().unwrap()).expect("load");
        assert_eq!(store.realm_names(), vec!["win-a".to_string()]);
        assert_eq!(store.defaults.clock_skew_seconds, 300);
        let _ = std::fs::remove_file(temp);
    }

    #[test]
    fn timestamp_format_has_fixed_width() {
        assert_eq!(
            format_timestamp(parse_timestamp("2026-12-11T04:00:00.000Z").unwrap()),
            "2026-12-11T04:00:00.000Z"
        );
    }

    #[test]
    fn malformed_sak_cert_is_signature_error() {
        let error = parse_sak_cert("not-base64!").expect_err("must fail");
        assert_eq!(error.code, "E_SIGNATURE");
    }

    // Keep Signer imported for the shared test-key helpers above.
    #[allow(dead_code)]
    fn sign_bytes(key: &SigningKey, message: &[u8]) -> Signature {
        key.sign(message)
    }
}
