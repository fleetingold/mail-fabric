// L2 behavior slice: Ed25519 envelope signature verification, durable dedup and a
// durable append-only spool. This is a P2 conformance extension, not the production
// local API. It never reads mailbox, role, credential or network state; the only
// external input besides the control request is the test-only MF_L2_STATE_DIR.
//
// Contract: conformance/l2/README.md. The signed field set and JCS profile come from
// spec/protocol-v0.md sections 4 and 5.2.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Signed field set from protocol §5.2. Only keys present on the envelope are copied,
/// so an envelope that omits optional fields (`reply_to`, `expect`, `headers`, `ext`)
/// canonicalizes without them.
const SIGNED_FIELDS: [&str; 15] = [
    "v",
    "id",
    "issued_at",
    "expires_at",
    "from",
    "to",
    "topic",
    "body",
    "body_type",
    "reply_to",
    "expect",
    "seq",
    "nonce",
    "headers",
    "ext",
];

const DEDUP_FILE: &str = "dedup.json";
const SPOOL_FILE: &str = "spool.jsonl";

/// Control error raised by an L2 operation. `code` is one of `E_PROTO` (request shape)
/// or `E_INTERNAL` (durable state failure); signature mismatches are not errors, they
/// are returned as `{ valid: false, code: "E_SIGNATURE" }` results.
#[derive(Debug)]
pub struct L2Error {
    pub code: &'static str,
    pub message: String,
}

impl L2Error {
    fn proto(message: impl Into<String>) -> Self {
        Self {
            code: "E_PROTO",
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            code: "E_INTERNAL",
            message: message.into(),
        }
    }
}

fn invalid_signature(message: impl Into<String>) -> Value {
    json!({ "valid": false, "code": "E_SIGNATURE", "message": message.into() })
}

// ---------------------------------------------------------------------------
// l2.envelope.verify
// ---------------------------------------------------------------------------

/// Verifies `payload.envelope` with `payload.public_key`. The certificate chain is
/// deliberately not validated in this slice; only the envelope signature is.
pub fn verify_envelope(payload: &Value) -> Result<Value, L2Error> {
    let envelope = payload
        .get("envelope")
        .and_then(Value::as_object)
        .ok_or_else(|| L2Error::proto("payload.envelope must be an object"))?;
    let public_key = payload
        .get("public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| L2Error::proto("public_key must be unpadded base64url"))?;

    let sig = envelope
        .get("sig")
        .and_then(Value::as_object)
        .ok_or_else(|| L2Error::proto("payload.envelope.sig must be an object"))?;
    if sig.get("alg").and_then(Value::as_str) != Some("Ed25519") {
        return Err(L2Error::proto("sig.alg must be Ed25519"));
    }

    let sig_value = sig
        .get("value")
        .and_then(Value::as_str)
        .ok_or_else(|| L2Error::proto("sig.value must be unpadded base64url"))?;
    let signature_bytes = decode_b64url(sig_value, 64, "sig.value")?;
    let key_bytes = decode_b64url(public_key, 32, "public_key")?;

    let signature = Signature::from_bytes(&fixed::<64>(&signature_bytes, "sig.value")?);
    let key_array = fixed::<32>(&key_bytes, "public_key")?;

    let canonical = match canonical_signed_set(envelope) {
        Ok(bytes) => bytes,
        Err(message) => return Ok(invalid_signature(message)),
    };

    let verifying_key = VerifyingKey::from_bytes(&key_array)
        .map_err(|_| L2Error::proto("public_key is not a valid Ed25519 key"))?;
    match verifying_key.verify_strict(&canonical, &signature) {
        Ok(()) => Ok(json!({ "valid": true })),
        Err(_) => Ok(invalid_signature("signature verification failed")),
    }
}

fn fixed<const N: usize>(bytes: &[u8], label: &str) -> Result<[u8; N], L2Error> {
    bytes.try_into().map_err(|_| {
        L2Error::proto(format!(
            "{label} must decode to {N} bytes, got {}",
            bytes.len()
        ))
    })
}

fn decode_b64url(value: &str, expected_bytes: usize, label: &str) -> Result<Vec<u8>, L2Error> {
    let bytes = value.as_bytes();
    let unpadded_url_safe = !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_');
    if !unpadded_url_safe {
        return Err(L2Error::proto(format!("{label} must be unpadded base64url")));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(bytes)
        .map_err(|_| L2Error::proto(format!("{label} is not valid base64url")))?;
    if decoded.len() != expected_bytes {
        return Err(L2Error::proto(format!(
            "{label} must decode to {expected_bytes} bytes, got {}",
            decoded.len()
        )));
    }
    Ok(decoded)
}

/// JCS-canonicalizes exactly the signed field set (RFC 8785). Returns the UTF-8 bytes
/// that are signed. serde_json maps are `BTreeMap`-backed because this crate does not
/// enable `preserve_order`, so this top-level map and every nested object serialize
/// with keys sorted, which is the RFC 8785 ordering for ASCII keys. serde_json emits no
/// whitespace, no HTML escaping and no BOM.
///
/// Scope note: the signed field set carries integers (`v`, `seq`) and strings. The
/// RFC 8785/ECMAScript float formatting rules (integral floats, exponent thresholds)
/// are not implemented in this P1 slice.
fn canonical_signed_set(envelope: &Map<String, Value>) -> Result<Vec<u8>, String> {
    let mut signed = Map::new();
    for field in SIGNED_FIELDS {
        if let Some(value) = envelope.get(field) {
            signed.insert(field.to_string(), value.clone());
        }
    }
    serde_json::to_vec(&Value::Object(signed))
        .map_err(|err| format!("canonicalization failed: {err}"))
}

// ---------------------------------------------------------------------------
// l2.dedup.check
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Deserialize, Serialize)]
struct DedupState {
    #[serde(default)]
    keys: BTreeSet<String>,
}

/// Durable duplicate check keyed by `origin_realm + ":" + msg_id`. The state file is
/// re-read on every call, so a restarted process sees earlier keys.
pub fn dedup_check(payload: &Value) -> Result<Value, L2Error> {
    let origin_realm = payload
        .get("origin_realm")
        .and_then(Value::as_str)
        .ok_or_else(|| L2Error::proto("payload.origin_realm must be a non-empty string"))?;
    let msg_id = payload
        .get("msg_id")
        .and_then(Value::as_str)
        .ok_or_else(|| L2Error::proto("payload.msg_id must be a non-empty string"))?;
    if origin_realm.is_empty() {
        return Err(L2Error::proto(
            "payload.origin_realm must be a non-empty string",
        ));
    }
    if msg_id.is_empty() {
        return Err(L2Error::proto("payload.msg_id must be a non-empty string"));
    }
    let dir = state_dir()?;
    dedup_check_in(&dir, origin_realm, msg_id)
}

fn dedup_check_in(dir: &Path, origin_realm: &str, msg_id: &str) -> Result<Value, L2Error> {
    let path = dir.join(DEDUP_FILE);
    let mut state = load_dedup(&path)?;
    let key = format!("{origin_realm}:{msg_id}");
    if state.keys.contains(&key) {
        return Ok(json!({ "duplicate": true }));
    }
    state.keys.insert(key);
    save_dedup(&path, &state)?;
    Ok(json!({ "duplicate": false }))
}

fn load_dedup(path: &Path) -> Result<DedupState, L2Error> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|err| L2Error::internal(format!("dedup state is corrupt: {err}"))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(DedupState::default()),
        Err(err) => Err(L2Error::internal(format!(
            "cannot read dedup state: {err}"
        ))),
    }
}

fn save_dedup(path: &Path, state: &DedupState) -> Result<(), L2Error> {
    let bytes = serde_json::to_vec(state)
        .map_err(|err| L2Error::internal(format!("cannot serialize dedup state: {err}")))?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)
            .map_err(|err| L2Error::internal(format!("cannot create state dir: {err}")))?;
    }
    atomic_write(path, &bytes)
        .map_err(|err| L2Error::internal(format!("cannot persist dedup state: {err}")))
}

/// Writes `bytes` to a sibling temp file, fsyncs it, then renames it over `path`.
/// `std::fs::rename` replaces an existing file on Windows (`MoveFileExW` with
/// `MOVEFILE_REPLACE_EXISTING`) and on POSIX, so the visible file is never partial.
fn atomic_write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("state");
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));

    let mut file = File::create(&tmp)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    sync_dir(dir);
    Ok(())
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

// ---------------------------------------------------------------------------
// l2.spool.append / l2.spool.list
// ---------------------------------------------------------------------------

pub fn spool_append(payload: &Value) -> Result<Value, L2Error> {
    let item = payload
        .get("item")
        .ok_or_else(|| L2Error::proto("payload.item must be an object"))?;
    if !item.is_object() {
        return Err(L2Error::proto("payload.item must be an object"));
    }
    let dir = state_dir()?;
    spool_append_in(&dir, item)
}

fn spool_append_in(dir: &Path, item: &Value) -> Result<Value, L2Error> {
    let mut line = serde_json::to_string(item)
        .map_err(|err| L2Error::internal(format!("cannot serialize spool item: {err}")))?;
    line.push('\n');
    fs::create_dir_all(dir)
        .map_err(|err| L2Error::internal(format!("cannot create state dir: {err}")))?;
    let path = dir.join(SPOOL_FILE);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|err| L2Error::internal(format!("cannot open spool: {err}")))?;
    file.write_all(line.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|err| L2Error::internal(format!("cannot append to spool: {err}")))?;
    Ok(json!({ "ok": true, "bytes": line.len() }))
}

pub fn spool_list(payload: &Value) -> Result<Value, L2Error> {
    if !payload.is_null() && !payload.is_object() {
        return Err(L2Error::proto("l2.spool.list payload must be an object"));
    }
    let dir = state_dir()?;
    spool_list_in(&dir)
}

fn spool_list_in(dir: &Path) -> Result<Value, L2Error> {
    let path = dir.join(SPOOL_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(L2Error::internal(format!("cannot read spool: {err}"))),
    };
    let mut items = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let value: Value = serde_json::from_str(line)
            .map_err(|err| L2Error::internal(format!("spool line {} is corrupt: {err}", index + 1)))?;
        items.push(value);
    }
    Ok(json!({ "items": items }))
}

// ---------------------------------------------------------------------------
// l2.transport.info
// ---------------------------------------------------------------------------

/// Status probe only. The P1 skeleton has no transport; reporting the three names as
/// `NOT_IMPLEMENTED` keeps the bench from inventing connection numbers.
pub fn transport_info() -> Value {
    json!({
        "local_ipc": "NOT_IMPLEMENTED",
        "quic": "NOT_IMPLEMENTED",
        "wss": "NOT_IMPLEMENTED",
        "note": "P1 skeleton: no transport; control channel is test-only"
    })
}

// ---------------------------------------------------------------------------
// State directory
// ---------------------------------------------------------------------------

fn state_dir() -> Result<PathBuf, L2Error> {
    state_dir_from(env::var("MF_L2_STATE_DIR").ok())
}

fn state_dir_from(raw: Option<String>) -> Result<PathBuf, L2Error> {
    match raw {
        Some(dir) if !dir.is_empty() => Ok(PathBuf::from(dir)),
        _ => Err(L2Error::proto(
            "MF_L2_STATE_DIR is required for L2 state operations",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ed25519_dalek::{Signer, SigningKey};

    /// Reference output produced by conformance/lib/canonical-json.mjs (Node) for the
    /// envelope built by `sample_envelope` with `sig`, `cert` and `received_at` added.
    const EXPECTED_CANONICAL: &str = r#"{"body":"anchor: docs/plan/x.md; commit abc1234","body_type":"text/plain","expect":"ack","expires_at":"2026-12-18T04:00:00.000Z","ext":{},"from":{"id":"session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70","key_id":"sak-win-a-1","kind":"session","realm":"win-a"},"headers":{"classification":"internal"},"id":"0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70","issued_at":"2026-12-11T04:00:00.000Z","nonce":"AAAAAAAAAAAAAAAAAAAAAA","reply_to":null,"seq":42,"to":{"id":"ops","kind":"role","realm":"wsl-b"},"topic":"task","v":0}"#;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_state_dir(tag: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "mf-rust-l2-{}-{}-{tag}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp state dir");
        dir
    }

    /// Fixed, test-only seed. Never a real key and never written outside the test.
    fn test_key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn public_key_b64(key: &SigningKey) -> String {
        URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
    }

    /// Fields are inserted in a deliberately non-sorted order; canonicalization must
    /// not depend on insertion order.
    fn sample_envelope() -> Map<String, Value> {
        let mut envelope = Map::new();
        envelope.insert("topic".to_string(), json!("task"));
        envelope.insert("v".to_string(), json!(0));
        envelope.insert(
            "body".to_string(),
            json!("anchor: docs/plan/x.md; commit abc1234"),
        );
        envelope.insert("body_type".to_string(), json!("text/plain"));
        envelope.insert(
            "id".to_string(),
            json!("0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"),
        );
        envelope.insert(
            "issued_at".to_string(),
            json!("2026-12-11T04:00:00.000Z"),
        );
        envelope.insert(
            "expires_at".to_string(),
            json!("2026-12-18T04:00:00.000Z"),
        );
        envelope.insert(
            "from".to_string(),
            json!({
                "realm": "win-a",
                "kind": "session",
                "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
                "key_id": "sak-win-a-1"
            }),
        );
        envelope.insert(
            "to".to_string(),
            json!({ "realm": "wsl-b", "kind": "role", "id": "ops" }),
        );
        envelope.insert("reply_to".to_string(), Value::Null);
        envelope.insert("expect".to_string(), json!("ack"));
        envelope.insert("seq".to_string(), json!(42));
        envelope.insert("nonce".to_string(), json!("AAAAAAAAAAAAAAAAAAAAAA"));
        envelope.insert(
            "headers".to_string(),
            json!({ "classification": "internal" }),
        );
        envelope.insert("ext".to_string(), json!({}));
        envelope
    }

    fn sign(envelope: &mut Map<String, Value>, key: &SigningKey) {
        let canonical = canonical_signed_set(envelope).expect("canonicalize");
        let signature = key.sign(&canonical);
        envelope.insert(
            "sig".to_string(),
            json!({
                "alg": "Ed25519",
                "key_id": "sak-win-a-1",
                "value": URL_SAFE_NO_PAD.encode(signature.to_bytes())
            }),
        );
        envelope.insert(
            "cert".to_string(),
            json!({ "sak_cert": "dGVzdA", "rik_fingerprint": "SHA256:00" }),
        );
        envelope.insert(
            "received_at".to_string(),
            json!("2026-12-11T04:00:01.000Z"),
        );
    }

    fn payload_for(envelope: &Map<String, Value>, key: &SigningKey) -> Value {
        json!({
            "envelope": Value::Object(envelope.clone()),
            "public_key": public_key_b64(key)
        })
    }

    fn assert_signature_failure(result: &Value) {
        assert_eq!(result["valid"], json!(false), "{result}");
        assert_eq!(result["code"], json!("E_SIGNATURE"), "{result}");
        assert!(
            result["message"].as_str().is_some_and(|m| !m.is_empty()),
            "{result}"
        );
    }

    #[test]
    fn canonical_signed_set_matches_node_jcs_reference() {
        let key = test_key();
        let mut envelope = sample_envelope();
        sign(&mut envelope, &key);

        let canonical = canonical_signed_set(&envelope).expect("canonicalize");
        assert_eq!(String::from_utf8_lossy(&canonical), EXPECTED_CANONICAL);
        assert!(!String::from_utf8_lossy(&canonical).contains("received_at"));
        assert!(!String::from_utf8_lossy(&canonical).contains("sak_cert"));
    }

    #[test]
    fn canonical_signed_set_includes_only_present_fields() {
        let mut envelope = Map::new();
        envelope.insert("body".to_string(), json!("héllo\n\"x\""));
        envelope.insert(
            "id".to_string(),
            json!("0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"),
        );
        envelope.insert("v".to_string(), json!(0));

        let canonical = canonical_signed_set(&envelope).expect("canonicalize");
        assert_eq!(
            String::from_utf8_lossy(&canonical),
            r#"{"body":"héllo\n\"x\"","id":"0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70","v":0}"#
        );
    }

    #[test]
    fn verifies_valid_ed25519_envelope() {
        let key = test_key();
        let mut envelope = sample_envelope();
        sign(&mut envelope, &key);

        let result = verify_envelope(&payload_for(&envelope, &key)).expect("verify");
        assert_eq!(result, json!({ "valid": true }));
    }

    #[test]
    fn valid_envelope_does_not_carry_state() {
        let key = test_key();
        let mut envelope = sample_envelope();
        sign(&mut envelope, &key);

        for _ in 0..2 {
            let result = verify_envelope(&payload_for(&envelope, &key)).expect("verify");
            assert_eq!(result, json!({ "valid": true }));
        }
    }

    #[test]
    fn rejects_tampered_body() {
        let key = test_key();
        let mut envelope = sample_envelope();
        sign(&mut envelope, &key);
        envelope.insert(
            "body".to_string(),
            json!("anchor: docs/plan/x.md; commit DEADBEEF"),
        );

        let result = verify_envelope(&payload_for(&envelope, &key)).expect("verify");
        assert_signature_failure(&result);
    }

    #[test]
    fn rejects_tampered_signature_byte() {
        let key = test_key();
        let mut envelope = sample_envelope();
        sign(&mut envelope, &key);

        let mut sig = envelope
            .get("sig")
            .and_then(Value::as_object)
            .expect("sig object")
            .clone();
        let mut signature_bytes = URL_SAFE_NO_PAD
            .decode(sig.get("value").and_then(Value::as_str).expect("sig value"))
            .expect("decode sig");
        signature_bytes[0] ^= 0x01;
        sig.insert(
            "value".to_string(),
            json!(URL_SAFE_NO_PAD.encode(signature_bytes)),
        );
        envelope.insert("sig".to_string(), Value::Object(sig));

        let result = verify_envelope(&payload_for(&envelope, &key)).expect("verify");
        assert_signature_failure(&result);
    }

    #[test]
    fn malformed_verify_payloads_are_proto_errors() {
        let key = test_key();
        let mut envelope = sample_envelope();
        sign(&mut envelope, &key);

        let no_envelope = json!({ "public_key": public_key_b64(&key) });
        assert_eq!(
            verify_envelope(&no_envelope).expect_err("E_PROTO").code,
            "E_PROTO"
        );

        let bad_key = json!({
            "envelope": Value::Object(envelope.clone()),
            "public_key": "not base64url!"
        });
        assert_eq!(
            verify_envelope(&bad_key).expect_err("E_PROTO").code,
            "E_PROTO"
        );

        let short_key = json!({
            "envelope": Value::Object(envelope.clone()),
            "public_key": URL_SAFE_NO_PAD.encode([0u8; 16])
        });
        assert_eq!(
            verify_envelope(&short_key).expect_err("E_PROTO").code,
            "E_PROTO"
        );

        let mut wrong_alg = envelope.clone();
        let mut sig = wrong_alg
            .get("sig")
            .and_then(Value::as_object)
            .expect("sig object")
            .clone();
        sig.insert("alg".to_string(), json!("RSA"));
        wrong_alg.insert("sig".to_string(), Value::Object(sig));
        let wrong_alg_payload = json!({
            "envelope": Value::Object(wrong_alg),
            "public_key": public_key_b64(&key)
        });
        assert_eq!(
            verify_envelope(&wrong_alg_payload)
                .expect_err("E_PROTO")
                .code,
            "E_PROTO"
        );
    }

    #[test]
    fn dedup_state_is_durable_and_key_scoped() {
        let dir = temp_state_dir("dedup");
        let msg_id = "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

        assert_eq!(
            dedup_check_in(&dir, "win-a", msg_id).expect("first check"),
            json!({ "duplicate": false })
        );
        // Every call re-reads the file, so this is the same result a restarted process
        // or a second instance observes.
        assert_eq!(
            dedup_check_in(&dir, "win-a", msg_id).expect("second check"),
            json!({ "duplicate": true })
        );
        // Same msg_id in another origin realm is a different key.
        assert_eq!(
            dedup_check_in(&dir, "win-b", msg_id).expect("other realm"),
            json!({ "duplicate": false })
        );

        let stored = fs::read_to_string(dir.join(DEDUP_FILE)).expect("read dedup state");
        assert!(
            stored.contains(&format!("\"win-a:{msg_id}\"")),
            "state file missing key: {stored}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dedup_corrupt_state_is_internal_error() {
        let dir = temp_state_dir("dedup-corrupt");
        fs::write(dir.join(DEDUP_FILE), b"{\"keys\": [1, 2]}").expect("write corrupt state");
        let err = dedup_check_in(&dir, "win-a", "msg").expect_err("E_INTERNAL");
        assert_eq!(err.code, "E_INTERNAL");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dedup_rejects_invalid_payloads() {
        for payload in [
            json!({ "msg_id": "m" }),
            json!({ "origin_realm": "win-a" }),
            json!({ "origin_realm": "", "msg_id": "m" }),
            json!({ "origin_realm": "win-a", "msg_id": "" }),
            json!("not an object"),
        ] {
            assert_eq!(
                dedup_check(&payload).expect_err("E_PROTO").code,
                "E_PROTO",
                "{payload}"
            );
        }
    }

    #[test]
    fn spool_append_and_list_round_trip() {
        let dir = temp_state_dir("spool");
        let first = spool_append_in(&dir, &json!({ "seq": 1, "body": "alpha" })).expect("append");
        // `{"body":"alpha","seq":1}\n` is 25 UTF-8 bytes.
        assert_eq!(first, json!({ "ok": true, "bytes": 25 }));
        let second = spool_append_in(&dir, &json!({ "seq": 2, "body": "beta" })).expect("append");
        assert_eq!(second["ok"], json!(true));

        assert_eq!(
            spool_list_in(&dir).expect("list"),
            json!({ "items": [{ "seq": 1, "body": "alpha" }, { "seq": 2, "body": "beta" }] })
        );
        let raw = fs::read_to_string(dir.join(SPOOL_FILE)).expect("read spool");
        assert_eq!(raw.lines().count(), 2);
        assert!(raw.ends_with('\n'));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_list_missing_file_is_empty() {
        let dir = temp_state_dir("spool-empty");
        assert_eq!(spool_list_in(&dir).expect("list"), json!({ "items": [] }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_corrupt_line_is_internal_error() {
        let dir = temp_state_dir("spool-corrupt");
        fs::write(dir.join(SPOOL_FILE), b"{\"ok\":true}\nnot json\n").expect("write corrupt spool");
        let err = spool_list_in(&dir).expect_err("E_INTERNAL");
        assert_eq!(err.code, "E_INTERNAL");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spool_rejects_invalid_payloads() {
        for payload in [json!({}), json!({ "item": [] }), json!({ "item": "x" })] {
            assert_eq!(
                spool_append(&payload).expect_err("E_PROTO").code,
                "E_PROTO",
                "{payload}"
            );
        }
        assert_eq!(
            spool_list(&json!("not an object")).expect_err("E_PROTO").code,
            "E_PROTO"
        );
    }

    #[test]
    fn state_dir_requires_env_value() {
        assert_eq!(
            state_dir_from(None).expect_err("E_PROTO").code,
            "E_PROTO"
        );
        assert_eq!(
            state_dir_from(Some(String::new()))
                .expect_err("E_PROTO")
                .code,
            "E_PROTO"
        );
        assert_eq!(
            state_dir_from(Some("C:\\state".to_string())).expect("path"),
            PathBuf::from("C:\\state")
        );
    }

    #[test]
    fn transport_info_reports_not_implemented() {
        let info = transport_info();
        for field in ["local_ipc", "quic", "wss"] {
            assert_eq!(info[field], json!("NOT_IMPLEMENTED"), "{info}");
        }
        assert_eq!(
            info["note"],
            json!("P1 skeleton: no transport; control channel is test-only")
        );
    }
}
