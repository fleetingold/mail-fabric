// Durable dedup + replay + spool journal for the Rust transport. One fsynced
// append is the transaction: the dedup key and the accepted envelope are the
// same line, so an ack is only sent after both are durable. Startup truncates
// exactly one incomplete trailing line and never discards a committed record.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use super::json::{format_timestamp, parse_timestamp, strict_validate};
use super::{Error, Result};

pub const JOURNAL_FILE: &str = "transport-journal.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    v: i64,
    #[serde(rename = "type")]
    record_type: String,
    key: String,
    msg_id: String,
    origin_realm: String,
    received_at: String,
    envelope: Box<RawValue>,
}

#[derive(Debug, Clone)]
pub struct PublicRecord {
    pub msg_id: String,
    pub origin_realm: String,
    pub received_at: String,
    pub envelope: Box<RawValue>,
}

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Recovery {
    pub truncated_bytes: i64,
    pub records: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct AcceptOutcome {
    pub duplicate: bool,
    pub replay: bool,
}

struct Inner {
    keys: HashSet<String>,
    records: Vec<Record>,
    replay: HashMap<String, i64>,
}

pub struct Journal {
    file: PathBuf,
    inner: Mutex<Inner>,
    recovery: Recovery,
    replay_ttl_ms: i64,
    replay_capacity: usize,
}

fn internal(message: impl Into<String>) -> Error {
    Error::new("E_INTERNAL", message.into())
}

fn replay_key(origin_realm: &str, key_id: &str, nonce: &str) -> String {
    format!("{origin_realm}\u{0}{key_id}\u{0}{nonce}")
}

impl Journal {
    pub fn open(
        dir: impl AsRef<Path>,
        replay_ttl_ms: i64,
        replay_capacity: usize,
        now_ms: i64,
    ) -> Result<Self> {
        let dir = dir.as_ref();
        if dir.as_os_str().is_empty() {
            return Err(internal("transport state directory is required"));
        }
        fs::create_dir_all(dir)
            .map_err(|err| internal(format!("cannot create transport state directory: {err}")))?;
        let file = dir.join(JOURNAL_FILE);
        let mut data = match fs::read(&file) {
            Ok(data) => data,
            Err(err) if err.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(err) => return Err(internal(format!("cannot read journal: {err}"))),
        };
        let mut recovery = Recovery {
            truncated_bytes: 0,
            records: 0,
        };
        if !data.is_empty() && data.last() != Some(&b'\n') {
            let cut = data
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map(|index| index + 1)
                .unwrap_or(0);
            recovery.truncated_bytes = (data.len() - cut) as i64;
            let handle = OpenOptions::new()
                .write(true)
                .open(&file)
                .map_err(|err| internal(format!("cannot reopen journal: {err}")))?;
            handle
                .set_len(cut as u64)
                .map_err(|err| internal(format!("cannot truncate incomplete journal tail: {err}")))?;
            handle
                .sync_all()
                .map_err(|err| internal(format!("cannot fsync truncated journal: {err}")))?;
            data.truncate(cut);
        }
        let mut inner = Inner {
            keys: HashSet::new(),
            records: Vec::new(),
            replay: HashMap::new(),
        };
        for (index, line) in data.split(|byte| *byte == b'\n').enumerate() {
            if line.is_empty() {
                continue;
            }
            if let Err(err) = strict_validate(line) {
                return Err(internal(format!(
                    "journal line {} is corrupt: {err}",
                    index + 1
                )));
            }
            let record: Record = serde_json::from_slice(line)
                .map_err(|err| internal(format!("journal line {} is corrupt: {err}", index + 1)))?;
            validate_record(&record, index + 1)?;
            if !inner.keys.insert(record.key.clone()) {
                return Err(internal(format!(
                    "journal contains duplicate dedup key {}",
                    record.key
                )));
            }
            inner.records.push(record);
        }
        recovery.records = inner.records.len() as i64;
        let seed_records = inner.records.clone();
        let mut journal = Self {
            file,
            inner: Mutex::new(inner),
            recovery,
            replay_ttl_ms,
            replay_capacity,
        };
        journal.seed_replay(&seed_records, now_ms);
        Ok(journal)
    }

    fn seed_replay(&mut self, records: &[Record], now_ms: i64) {
        let inner = self.inner.get_mut().expect("journal lock");
        for record in records {
            let Some(received_at) = parse_timestamp(&record.received_at) else {
                continue;
            };
            if now_ms - received_at > self.replay_ttl_ms {
                continue;
            }
            let Ok(envelope) = serde_json::from_str::<serde_json::Value>(record.envelope.get())
            else {
                continue;
            };
            let key_id = envelope
                .get("from")
                .and_then(serde_json::Value::as_object)
                .and_then(|from| from.get("key_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let nonce = envelope
                .get("nonce")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            if key_id.is_empty() || nonce.is_empty() {
                continue;
            }
            let key = replay_key(&record.origin_realm, key_id, nonce);
            if inner.replay.contains_key(&key) {
                continue;
            }
            inner
                .replay
                .insert(key, received_at + self.replay_ttl_ms);
            while inner.replay.len() > self.replay_capacity {
                if let Some(oldest) = inner.replay.keys().next().cloned() {
                    inner.replay.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }

    fn is_replay_locked(inner: &mut Inner, key: &str, now_ms: i64) -> bool {
        match inner.replay.get(key).copied() {
            Some(expires_at) if expires_at > now_ms => true,
            Some(_) => {
                inner.replay.remove(key);
                false
            }
            None => false,
        }
    }

    pub fn accept(
        &self,
        origin_realm: &str,
        msg_id: &str,
        key_id: &str,
        nonce: &str,
        envelope: Box<RawValue>,
        now_ms: i64,
    ) -> Result<AcceptOutcome> {
        let key = format!("{origin_realm}:{msg_id}");
        let replay_key = replay_key(origin_realm, key_id, nonce);
        let mut inner = self.inner.lock().expect("journal lock poisoned");
        if inner.keys.contains(&key) {
            return Ok(AcceptOutcome {
                duplicate: true,
                replay: false,
            });
        }
        if Self::is_replay_locked(&mut inner, &replay_key, now_ms) {
            return Ok(AcceptOutcome {
                duplicate: false,
                replay: true,
            });
        }
        let record = Record {
            v: 0,
            record_type: "accepted".to_string(),
            key: key.clone(),
            msg_id: msg_id.to_string(),
            origin_realm: origin_realm.to_string(),
            received_at: format_timestamp(now_ms),
            envelope,
        };
        let mut line = serde_json::to_vec(&record)
            .map_err(|err| internal(format!("cannot encode journal record: {err}")))?;
        line.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.file)
            .map_err(|err| internal(format!("cannot open journal: {err}")))?;
        let write_result = file
            .write_all(&line)
            .and_then(|()| file.sync_all())
            .and_then(|()| file.flush());
        drop(file);
        if let Err(err) = write_result {
            return Err(internal(format!("cannot append journal: {err}")));
        }
        inner.keys.insert(key);
        inner.records.push(record);
        inner
            .replay
            .insert(replay_key, now_ms + self.replay_ttl_ms);
        while inner.replay.len() > self.replay_capacity {
            if let Some(oldest) = inner.replay.keys().next().cloned() {
                inner.replay.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(AcceptOutcome {
            duplicate: false,
            replay: false,
        })
    }

    pub fn recovery(&self) -> Recovery {
        self.recovery
    }

    pub fn list(&self) -> Vec<PublicRecord> {
        let inner = self.inner.lock().expect("journal lock poisoned");
        inner
            .records
            .iter()
            .map(|record| PublicRecord {
                msg_id: record.msg_id.clone(),
                origin_realm: record.origin_realm.clone(),
                received_at: record.received_at.clone(),
                envelope: record.envelope.clone(),
            })
            .collect()
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.inner.lock().expect("journal lock poisoned").records.len()
    }
}

fn validate_record(record: &Record, line_number: usize) -> Result<()> {
    if record.v != 0 || record.record_type != "accepted" {
        return Err(internal(format!(
            "journal line {line_number} has an unsupported record type"
        )));
    }
    if record.key.is_empty() || record.msg_id.is_empty() || record.origin_realm.is_empty() {
        return Err(internal(format!(
            "journal line {line_number} is missing dedup fields"
        )));
    }
    if record.key != format!("{}:{}", record.origin_realm, record.msg_id) {
        return Err(internal(format!(
            "journal line {line_number} has a mismatched dedup key"
        )));
    }
    let envelope: serde_json::Value = serde_json::from_str(record.envelope.get())
        .map_err(|err| internal(format!("journal line {line_number} envelope is invalid: {err}")))?;
    let envelope_id = envelope
        .get("id")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let from = envelope.get("from").and_then(serde_json::Value::as_object);
    let from_realm = from
        .and_then(|from| from.get("realm"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let from_key_id = from
        .and_then(|from| from.get("key_id"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let nonce = envelope
        .get("nonce")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if envelope_id != record.msg_id {
        return Err(internal(format!(
            "journal line {line_number} has an envelope id that does not match msg_id"
        )));
    }
    if from_realm != record.origin_realm {
        return Err(internal(format!(
            "journal line {line_number} has an envelope realm that does not match origin_realm"
        )));
    }
    if from_key_id.is_empty() || nonce.is_empty() {
        return Err(internal(format!(
            "journal line {line_number} is missing replay fields"
        )));
    }
    if parse_timestamp(&record.received_at).is_none() {
        return Err(internal(format!(
            "journal line {line_number} has an invalid received_at"
        )));
    }
    Ok(())
}

// Keep Read imported for the test helper below (and to document that journal
// lines are built from files, not sockets).
#[allow(dead_code)]
fn read_all(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mf-rust-journal-{}-{}-{tag}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn raw_envelope(id: &str, nonce: &str) -> Box<RawValue> {
        RawValue::from_string(
            json!({
                "v": 0,
                "id": id,
                "from": { "realm": "win-a", "key_id": "sak-1" },
                "nonce": nonce,
            })
            .to_string(),
        )
        .expect("raw")
    }

    fn id(seed: u8) -> String {
        format!("0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f{seed:02x}")
    }

    #[test]
    fn accept_is_durable_and_dedups_across_reopen() {
        let dir = temp_dir("dedup");
        let now = 1_797_000_000_000;
        {
            let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("open");
            let first = journal
                .accept("win-a", &id(1), "sak-1", "AAAAAAAAAAAAAAAAAAAAAA", raw_envelope(&id(1), "AAAAAAAAAAAAAAAAAAAAAA"), now)
                .expect("accept");
            assert!(!first.duplicate && !first.replay);
            let duplicate = journal
                .accept("win-a", &id(1), "sak-1", "AAAAAAAAAAAAAAAAAAAAAA", raw_envelope(&id(1), "AAAAAAAAAAAAAAAAAAAAAA"), now)
                .expect("accept");
            assert!(duplicate.duplicate);
            assert_eq!(journal.len(), 1);
        }
        let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("reopen");
        assert_eq!(journal.recovery().records, 1);
        let duplicate = journal
            .accept("win-a", &id(1), "sak-1", "AAAAAAAAAAAAAAAAAAAAAA", raw_envelope(&id(1), "AAAAAAAAAAAAAAAAAAAAAA"), now)
            .expect("accept");
        assert!(duplicate.duplicate);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn different_id_same_nonce_is_replay() {
        let dir = temp_dir("replay");
        let now = 1_797_000_000_000;
        let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("open");
        journal
            .accept("win-a", &id(1), "sak-1", "AAAAAAAAAAAAAAAAAAAAAA", raw_envelope(&id(1), "AAAAAAAAAAAAAAAAAAAAAA"), now)
            .expect("accept");
        let outcome = journal
            .accept("win-a", &id(2), "sak-1", "AAAAAAAAAAAAAAAAAAAAAA", raw_envelope(&id(2), "AAAAAAAAAAAAAAAAAAAAAA"), now)
            .expect("accept");
        assert!(outcome.replay);
        assert!(!outcome.duplicate);
        assert_eq!(journal.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incomplete_trailing_line_is_truncated_only() {
        let dir = temp_dir("truncate");
        let now = 1_797_000_000_000;
        {
            let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("open");
            journal
                .accept("win-a", &id(1), "sak-1", "AAAAAAAAAAAAAAAAAAAAAA", raw_envelope(&id(1), "AAAAAAAAAAAAAAAAAAAAAA"), now)
                .expect("accept");
        }
        let file = dir.join(JOURNAL_FILE);
        let mut file_handle = OpenOptions::new().append(true).open(&file).expect("append");
        file_handle.write_all(b"{\"v\":0,\"type\":\"accepted\"").expect("partial");
        drop(file_handle);
        let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("reopen");
        assert_eq!(journal.recovery().records, 1);
        assert!(journal.recovery().truncated_bytes > 0);
        assert_eq!(journal.len(), 1);
        let text = read_all(&file).expect("read journal");
        assert!(text.ends_with('\n'));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn complete_corrupt_line_fails_closed() {
        let dir = temp_dir("corrupt");
        fs::write(dir.join(JOURNAL_FILE), b"not json\n").expect("write");
        let error = Journal::open(&dir, 24 * 3600 * 1000, 10_000, 0).err().expect("must fail");
        assert_eq!(error.code, "E_INTERNAL");
        let _ = fs::remove_dir_all(&dir);
    }
}


