// Sender-side ack state machine (outbox), matching the Node/Go P2 semantics.
//
// One durable JSON document per envelope id under `<state-dir>/outbox/`.
// Transitions are written with tmp-file + fsync + atomic rename before the side
// effect they describe, so a crash can only leave a message in a retryable
// state, never lose an accepted one. Retries reuse the exact same envelope id
// (and therefore the server's dedup key), which makes a resend idempotent: a
// retry after a lost ack returns ack.state=duplicate.
//
// States:
//   pending   -> sending -> accepted | duplicate | rejected
//                        -> pending (retryable transport/timeout error)
//                        -> timeout (deadline) | expired (envelope TTL) | failed
// accepted/duplicate are terminal success; rejected/timeout/expired/failed are
// terminal non-success.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::client::{Client, ConnectOptions};
use super::json::{format_timestamp, is_uuidv7, jcs, now_ms, parse_timestamp, strict_validate};
use super::policy_gate::Gate;
use super::protocol;
use super::{Error, Result};

pub const OUTBOX_DIR: &str = "outbox";
const DEFAULT_RETRY_WINDOW_MS: i64 = 3_600_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OutboxErrorInfo {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutboxRecord {
    pub v: i64,
    #[serde(rename = "type")]
    pub record_type: String,
    pub envelope_id: String,
    pub envelope_sha256: String,
    pub state: String,
    pub attempts: i64,
    pub created_at: String,
    pub updated_at: String,
    pub deadline_at: String,
    pub next_attempt_at: Option<String>,
    pub last_attempt_at: Option<String>,
    pub last_ack_id: Option<String>,
    pub last_ack_state: Option<String>,
    pub last_ack_code: Option<String>,
    pub last_error: Option<OutboxErrorInfo>,
    pub envelope: Value,
}

fn legal_transition(from: &str, to: &str) -> bool {
    match from {
        "pending" => matches!(to, "sending" | "expired" | "timeout" | "failed"),
        "sending" => matches!(
            to,
            "pending" | "accepted" | "duplicate" | "rejected" | "expired" | "timeout" | "failed"
        ),
        _ => false,
    }
}

fn valid_state(state: &str) -> bool {
    matches!(
        state,
        "pending" | "sending" | "accepted" | "duplicate" | "rejected" | "timeout" | "expired" | "failed"
    )
}

fn terminal(state: &str) -> bool {
    matches!(
        state,
        "accepted" | "duplicate" | "rejected" | "timeout" | "expired" | "failed"
    )
}

fn terminal_ok(state: &str) -> bool {
    matches!(state, "accepted" | "duplicate")
}

fn outbox_error(message: impl Into<String>, code: &str) -> Error {
    Error::new(code, message.into())
}

fn parse_record_timestamp(value: &str, label: &str) -> Result<i64> {
    parse_timestamp(value).ok_or_else(|| {
        outbox_error(
            format!("{label} must be a UTC timestamp with milliseconds"),
            "E_PROTO",
        )
    })
}

fn envelope_digest(envelope: &Value) -> Result<String> {
    let canonical = jcs(envelope)
        .map_err(|err| outbox_error(format!("envelope cannot be canonicalized: {err}"), "E_PROTO"))?;
    let sum = Sha256::digest(canonical);
    let mut hex = String::from("sha256:");
    for byte in sum {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(hex)
}

fn validate_envelope(envelope: &Value) -> Result<()> {
    if !envelope.is_object() {
        return Err(outbox_error("envelope must be a JSON object", "E_PROTO"));
    }
    let id = envelope.get("id").and_then(Value::as_str).unwrap_or("");
    if !is_uuidv7(id) {
        return Err(outbox_error("envelope.id must be a UUIDv7", "E_PROTO"));
    }
    if !envelope.get("from").map(Value::is_object).unwrap_or(false) {
        return Err(outbox_error("envelope.from is required", "E_PROTO"));
    }
    let expires = envelope
        .get("expires_at")
        .and_then(Value::as_str)
        .unwrap_or("");
    parse_record_timestamp(expires, "envelope.expires_at")?;
    Ok(())
}

fn validate_record(record: &OutboxRecord) -> Result<()> {
    if record.v != 0 || record.record_type != "outbox" {
        return Err(outbox_error("unsupported outbox record", "E_INTERNAL"));
    }
    if !is_uuidv7(&record.envelope_id) {
        return Err(outbox_error(
            "outbox record has an invalid envelope_id",
            "E_INTERNAL",
        ));
    }
    if !valid_state(&record.state) {
        return Err(outbox_error(
            format!("outbox record has an invalid state {}", record.state),
            "E_INTERNAL",
        ));
    }
    if record.attempts < 0 {
        return Err(outbox_error(
            "outbox record has an invalid attempts count",
            "E_INTERNAL",
        ));
    }
    validate_envelope(&record.envelope)?;
    let envelope_id = record
        .envelope
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if envelope_id != record.envelope_id {
        return Err(outbox_error(
            "outbox record envelope_id does not match envelope.id",
            "E_INTERNAL",
        ));
    }
    if record.envelope_sha256.len() != 71
        || !record.envelope_sha256.starts_with("sha256:")
        || !record.envelope_sha256[7..]
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(outbox_error(
            "outbox record has an invalid envelope digest",
            "E_INTERNAL",
        ));
    }
    if envelope_digest(&record.envelope)? != record.envelope_sha256 {
        return Err(outbox_error(
            "outbox record envelope digest does not match its content",
            "E_INTERNAL",
        ));
    }
    parse_record_timestamp(&record.created_at, "outbox.created_at")?;
    parse_record_timestamp(&record.updated_at, "outbox.updated_at")?;
    parse_record_timestamp(&record.deadline_at, "outbox.deadline_at")?;
    Ok(())
}

fn sync_directory(dir: &Path) {
    #[cfg(unix)]
    {
        if let Ok(handle) = fs::File::open(dir) {
            let _ = handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

fn ensure_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

pub(super) fn atomic_write_json(path: &Path, value: &Value) -> Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    ensure_dir(dir)
        .map_err(|err| outbox_error(format!("cannot create outbox directory: {err}"), "E_INTERNAL"))?;
    let mut nonce = [0u8; 8];
    let _ = getrandom::getrandom(&mut nonce);
    let suffix = u64::from_be_bytes(nonce);
    let mut tmp_os = path.as_os_str().to_owned();
    tmp_os.push(format!(".{}.{suffix}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let write = || -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options.open(&tmp)?;
        let mut body = serde_json::to_vec_pretty(value)
            .map_err(|err| std::io::Error::other(format!("cannot encode outbox record: {err}")))?;
        body.push(b'\n');
        handle.write_all(&body)?;
        handle.sync_all()?;
        Ok(())
    };
    if let Err(err) = write() {
        let _ = fs::remove_file(&tmp);
        return Err(outbox_error(
            format!("cannot write outbox record: {err}"),
            "E_INTERNAL",
        ));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(outbox_error(
            format!("cannot rename outbox record: {err}"),
            "E_INTERNAL",
        ));
    }
    sync_directory(dir);
    Ok(())
}

pub struct Outbox {
    dir: PathBuf,
}

impl Outbox {
    pub fn new(state_dir: &str) -> Result<Self> {
        if state_dir.is_empty() {
            return Err(outbox_error(
                "outbox state directory is required",
                "E_PROTO",
            ));
        }
        Ok(Self {
            dir: Path::new(state_dir).join(OUTBOX_DIR),
        })
    }

    fn file_for(&self, envelope_id: &str) -> Result<PathBuf> {
        if !is_uuidv7(envelope_id) {
            return Err(outbox_error("invalid envelope id", "E_PROTO"));
        }
        Ok(self.dir.join(format!("{envelope_id}.json")))
    }

    pub fn get(&self, envelope_id: &str) -> Result<Option<OutboxRecord>> {
        let file = self.file_for(envelope_id)?;
        let data = match fs::read(&file) {
            Ok(data) => data,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(outbox_error(
                    format!("cannot read outbox record: {err}"),
                    "E_INTERNAL",
                ))
            }
        };
        strict_validate(&data).map_err(|err| {
            outbox_error(format!("outbox record is corrupt: {err}"), "E_INTERNAL")
        })?;
        let record: OutboxRecord = serde_json::from_slice(&data)
            .map_err(|err| outbox_error(format!("outbox record is corrupt: {err}"), "E_INTERNAL"))?;
        validate_record(&record)?;
        Ok(Some(record))
    }

    pub fn list(&self) -> Result<Vec<OutboxRecord>> {
        ensure_dir(&self.dir).map_err(|err| {
            outbox_error(format!("cannot create outbox directory: {err}"), "E_INTERNAL")
        })?;
        let entries = fs::read_dir(&self.dir).map_err(|err| {
            outbox_error(format!("cannot list outbox: {err}"), "E_INTERNAL")
        })?;
        let mut records = Vec::new();
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => continue,
            };
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            if !is_uuidv7(stem) {
                continue;
            }
            if let Some(record) = self.get(stem)? {
                records.push(record);
            }
        }
        records.sort_by(|left, right| left.created_at.cmp(&right.created_at));
        Ok(records)
    }

    fn save(&self, mut record: OutboxRecord, now: i64) -> Result<OutboxRecord> {
        record.updated_at = format_timestamp(now);
        validate_record(&record)?;
        let file = self.file_for(&record.envelope_id)?;
        let value = serde_json::to_value(&record)
            .map_err(|err| outbox_error(format!("cannot encode outbox record: {err}"), "E_INTERNAL"))?;
        atomic_write_json(&file, &value)?;
        Ok(record)
    }

    fn transition(
        &self,
        record: &OutboxRecord,
        state: &str,
        now: i64,
        patch: impl FnOnce(&mut OutboxRecord),
    ) -> Result<OutboxRecord> {
        if !valid_state(state) {
            return Err(outbox_error(format!("unknown outbox state {state}"), "E_INTERNAL"));
        }
        if !legal_transition(&record.state, state) {
            return Err(outbox_error(
                format!("illegal outbox transition {} -> {state}", record.state),
                "E_PROTO",
            ));
        }
        let mut next = record.clone();
        next.state = state.to_string();
        patch(&mut next);
        self.save(next, now)
    }

    pub fn prepare(
        &self,
        envelope: &Value,
        now: i64,
        retry_window_ms: i64,
    ) -> Result<OutboxRecord> {
        validate_envelope(envelope)?;
        let envelope_id = envelope
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let digest = envelope_digest(envelope)?;
        if let Some(existing) = self.get(&envelope_id)? {
            if existing.envelope_sha256 != digest {
                return Err(outbox_error(
                    "envelope id was reused with different content",
                    "E_PROTO",
                ));
            }
            return Ok(existing);
        }
        let expires_at = parse_record_timestamp(
            envelope
                .get("expires_at")
                .and_then(Value::as_str)
                .unwrap_or(""),
            "envelope.expires_at",
        )?;
        let retry_window = if retry_window_ms <= 0 {
            DEFAULT_RETRY_WINDOW_MS
        } else {
            retry_window_ms
        };
        let deadline_at = std::cmp::min(expires_at - 1, now + retry_window);
        if deadline_at <= now {
            return Err(outbox_error("envelope is already expired", "E_TTL_EXPIRED"));
        }
        let now_text = format_timestamp(now);
        let record = OutboxRecord {
            v: 0,
            record_type: "outbox".to_string(),
            envelope_id,
            envelope_sha256: digest,
            state: "pending".to_string(),
            attempts: 0,
            created_at: now_text.clone(),
            updated_at: now_text.clone(),
            deadline_at: format_timestamp(deadline_at),
            next_attempt_at: Some(now_text),
            last_attempt_at: None,
            last_ack_id: None,
            last_ack_state: None,
            last_ack_code: None,
            last_error: None,
            envelope: envelope.clone(),
        };
        self.save(record, now)
    }
}

struct ClassifiedAck {
    state: String,
    code: Option<String>,
    ack_id: Option<String>,
}

fn classify_ack(ack: &Value, envelope_id: &str) -> Result<ClassifiedAck> {
    if ack.get("type").and_then(Value::as_str) != Some("ack") {
        return Err(outbox_error("response is not an ack frame", "E_PROTO"));
    }
    let payload = ack
        .get("payload")
        .and_then(Value::as_object)
        .ok_or_else(|| outbox_error("ack.payload must be an object", "E_PROTO"))?;
    if payload.get("ack_for").and_then(Value::as_str) != Some(envelope_id) {
        return Err(outbox_error(
            "ack_for does not match envelope.id",
            "E_PROTO",
        ));
    }
    let state = payload.get("state").and_then(Value::as_str).unwrap_or("");
    if !matches!(state, "accepted" | "duplicate" | "rejected") {
        return Err(outbox_error(
            format!("unknown ack.state {state}"),
            "E_PROTO",
        ));
    }
    let code = payload.get("code");
    let ack_id = ack.get("id").and_then(Value::as_str).map(str::to_string);
    if matches!(state, "accepted" | "duplicate") {
        if !code.map(Value::is_null).unwrap_or(true) {
            return Err(outbox_error(
                "accepted/duplicate ack must carry code=null",
                "E_PROTO",
            ));
        }
        return Ok(ClassifiedAck {
            state: state.to_string(),
            code: None,
            ack_id,
        });
    }
    let Some(code) = code.and_then(Value::as_str).filter(|code| !code.is_empty()) else {
        return Err(outbox_error(
            "rejected ack must carry a non-null code",
            "E_PROTO",
        ));
    };
    Ok(ClassifiedAck {
        state: state.to_string(),
        code: Some(code.to_string()),
        ack_id,
    })
}

fn retryable_code(code: &str) -> bool {
    // E_IO is the client-side "connection closed / frame read failed" code. It
    // is not a frozen wire error (Node maps it to E_INTERNAL, Go keeps the raw
    // io error and classifies it as retryable), so it must be retryable here
    // too or a lost ack would be recorded as a terminal rejection.
    if code == "E_INTERNAL" || code == "E_IO" {
        return true;
    }
    protocol::error_meta(code).map(|(_, retryable)| retryable).unwrap_or(false)
}

pub struct DeliverOptions {
    pub endpoint: String,
    pub timeout: Duration,
    pub max_attempts: usize,
    pub retry_window_ms: i64,
    pub backoff_ms: Vec<u64>,
    pub tls: bool,
    pub tls_ca: String,
    pub tls_server_name: String,
    pub tls_client_cert: String,
    pub tls_client_key: String,
    /// Applied after hello and before the envelope is written to the wire.
    pub policy_gate: Option<Gate>,
    /// Capabilities this sender declares in hello (the gate adds `policy/1`).
    pub capabilities: Vec<String>,
}

impl Default for DeliverOptions {
    fn default() -> Self {
        Self {
            endpoint: String::new(),
            timeout: Duration::from_secs(10),
            max_attempts: 8,
            retry_window_ms: DEFAULT_RETRY_WINDOW_MS,
            backoff_ms: vec![1000, 2000, 5000, 15_000, 60_000],
            tls: false,
            tls_ca: String::new(),
            tls_server_name: String::new(),
            tls_client_cert: String::new(),
            tls_client_key: String::new(),
            policy_gate: None,
            capabilities: Vec::new(),
        }
    }
}

enum SendOutcome {
    Ack(Value),
    PolicyDenied { code: String, reason: String },
}

pub fn deliver(
    outbox: &Outbox,
    envelope: &Value,
    options: &DeliverOptions,
) -> Result<OutboxRecord> {
    if options.endpoint.is_empty() {
        return Err(outbox_error("deliver requires an endpoint", "E_PROTO"));
    }
    if options.max_attempts == 0 {
        return Err(outbox_error(
            "maxAttempts must be a positive integer",
            "E_PROTO",
        ));
    }
    let mut record = outbox.prepare(envelope, now_ms(), options.retry_window_ms)?;
    if terminal(&record.state) {
        return Ok(record);
    }
    if record.state == "sending" {
        record = outbox.transition(&record, "pending", now_ms(), |_| {})?;
    }

    for attempt in 0..options.max_attempts {
        let at = now_ms();
        let deadline = parse_record_timestamp(&record.deadline_at, "outbox.deadline_at")?;
        if deadline <= at {
            return outbox.transition(&record, "timeout", at, |next| {
                next.last_error = Some(OutboxErrorInfo {
                    code: "E_TTL_EXPIRED".to_string(),
                    message: "outbox retry deadline elapsed".to_string(),
                });
            });
        }
        let expires_at = parse_record_timestamp(
            record
                .envelope
                .get("expires_at")
                .and_then(Value::as_str)
                .unwrap_or(""),
            "envelope.expires_at",
        )?;
        if expires_at <= at {
            return outbox.transition(&record, "expired", at, |next| {
                next.last_error = Some(OutboxErrorInfo {
                    code: "E_TTL_EXPIRED".to_string(),
                    message: "envelope TTL elapsed".to_string(),
                });
            });
        }
        let next_attempt = record.attempts + 1;
        record = outbox.transition(&record, "sending", at, |next| {
            next.attempts = next_attempt;
            next.last_attempt_at = Some(format_timestamp(at));
            next.next_attempt_at = None;
        })?;

        let send_result = (|| -> Result<SendOutcome> {
            let mut client = Client::connect(&ConnectOptions {
                endpoint: options.endpoint.clone(),
                tls: options.tls,
                tls_ca: options.tls_ca.clone(),
                tls_server_name: options.tls_server_name.clone(),
                tls_client_cert: options.tls_client_cert.clone(),
                tls_client_key: options.tls_client_key.clone(),
                timeout: options.timeout,
                capabilities: options.capabilities.clone(),
            })?;
            // R4 send door: the target's capabilities are only known after its
            // hello, so the check runs locally between hello and the envelope.
            // A v0-only target is refused here instead of being handed a policy
            // envelope it would silently ignore.
            if let Some(gate) = options.policy_gate.as_ref() {
                if gate.mode() != "off" {
                    let peer_capabilities = client.hello_capabilities();
                    let decision = gate.evaluate(&record.envelope, "send", &peer_capabilities)?;
                    if decision.get("allowed") != Some(&Value::Bool(true)) {
                        let code = decision
                            .get("code")
                            .and_then(Value::as_str)
                            .unwrap_or("E_POLICY")
                            .to_string();
                        let reason = decision
                            .get("detail")
                            .and_then(|detail| detail.get("reason"))
                            .and_then(Value::as_str)
                            .unwrap_or("policy")
                            .to_string();
                        client.close();
                        return Ok(SendOutcome::PolicyDenied { code, reason });
                    }
                }
            }
            let bytes = serde_json::to_vec(&record.envelope).map_err(|err| {
                Error::new("E_INTERNAL", format!("cannot encode stored envelope: {err}"))
            })?;
            let result = client.send_envelope(&bytes, 0);
            client.close();
            result.map(SendOutcome::Ack)
        })();

        match send_result {
            Ok(SendOutcome::PolicyDenied { code, reason }) => {
                return outbox.transition(&record, "rejected", at, |next| {
                    next.last_ack_state = Some("rejected".to_string());
                    next.last_ack_code = Some(code.clone());
                    next.last_error = Some(OutboxErrorInfo {
                        code,
                        message: format!("policy denied at send: {reason}"),
                    });
                });
            }
            Ok(SendOutcome::Ack(ack)) => match classify_ack(&ack, &record.envelope_id) {
                Ok(classified) => {
                    if classified.state == "accepted" || classified.state == "duplicate" {
                        return outbox.transition(&record, &classified.state, at, |next| {
                            next.last_ack_id = classified.ack_id;
                            next.last_ack_state = Some(classified.state.clone());
                            next.last_ack_code = None;
                            next.last_error = None;
                        });
                    }
                    let code = classified.code.unwrap_or_else(|| "E_PROTO".to_string());
                    return outbox.transition(&record, "rejected", at, |next| {
                        next.last_ack_id = classified.ack_id;
                        next.last_ack_state = Some("rejected".to_string());
                        next.last_ack_code = Some(code.clone());
                        next.last_error = Some(OutboxErrorInfo {
                            code: code.clone(),
                            message: format!("ack rejected: {code}"),
                        });
                    });
                }
                Err(err) => {
                    record = outbox.transition(&record, "pending", now_ms(), |next| {
                        next.last_error = Some(OutboxErrorInfo {
                            code: "E_INTERNAL".to_string(),
                            message: err.message,
                        });
                    })?;
                }
            },
            Err(err) => {
                if !retryable_code(&err.code) {
                    let code = err.code.clone();
                    let message = err.message.clone();
                    return outbox.transition(&record, "rejected", now_ms(), |next| {
                        next.last_ack_state = Some("rejected".to_string());
                        next.last_ack_code = Some(code.clone());
                        next.last_error = Some(OutboxErrorInfo { code, message });
                    });
                }
                record = outbox.transition(&record, "pending", now_ms(), |next| {
                    next.last_error = Some(OutboxErrorInfo {
                        code: err.code.clone(),
                        message: err.message.clone(),
                    });
                    next.next_attempt_at = None;
                })?;
            }
        }

        if attempt + 1 < options.max_attempts {
            let index = attempt.min(options.backoff_ms.len().saturating_sub(1));
            let wait = options.backoff_ms.get(index).copied().unwrap_or(0);
            if wait > 0 {
                std::thread::sleep(Duration::from_millis(wait));
            }
        }
    }
    Ok(record)
}

pub fn summarize(record: &OutboxRecord) -> Value {
    json!({
        "envelope_id": record.envelope_id,
        "state": record.state,
        "attempts": record.attempts,
        "terminal": terminal(&record.state),
        "success": terminal_ok(&record.state),
        "last_ack_state": record.last_ack_state,
        "last_ack_code": record.last_ack_code,
        "last_error": record.last_error,
        "deadline_at": record.deadline_at,
        "created_at": record.created_at,
        "updated_at": record.updated_at,
    })
}
