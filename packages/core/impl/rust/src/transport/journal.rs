// Durable dedup + replay + spool journal for the Rust transport. One fsynced
// append is the transaction: the dedup key and the accepted envelope are the
// same line, so an ack is only sent after both are durable. Startup truncates
// exactly one incomplete trailing line of the active file and never discards a
// committed record.
//
// Segments: the active file keeps the historical name
// `transport-journal.jsonl`; sealed files are
// `transport-journal.<seq>.jsonl`. When the next append would exceed
// `segment_max_bytes`, the active file is fsynced, renamed to the next sequence
// and a new active file starts on the next append. Startup reads sealed
// segments in sequence order and then the active file, so dedup, spool order
// and the replay cache survive rotation and restart. A duplicate dedup key
// across segments remains fail-closed.
//
// Retention/compaction is explicit storage policy (`journal_policy.rs`):
// maintenance is dry-run unless applied (`--apply`, or `apply_on_open` in the
// policy). It never touches an uncommitted active tail, never deletes the active
// file, and deletes/rewrites only sealed segments (or compacts the active file
// in place when all of its records are past the age cutoff). A malformed or
// incomplete sealed segment is fail-closed: it is evidence of damage, not a
// candidate for cleanup.
//
// Compatibility: a journal written before segmentation (a single active file)
// opens unchanged; rotation starts from the next append that would exceed the
// bound. The record line format is identical across Node/Go/Rust, so a Rust
// journal can be read by the other implementations. Downgrading to a binary
// that only reads the active file requires merging sealed segments first; the
// slice document records the procedure.
//
// This is a test/P2 slice: the state directory is supplied by the caller and
// never points at mailbox data.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use super::journal_policy::JournalPolicy;
use super::json::{format_timestamp, parse_timestamp, strict_validate};
use super::{Error, Result};

pub const JOURNAL_FILE: &str = "transport-journal.jsonl";
pub const DEFAULT_REPLAY_TTL_MS: i64 = 24 * 60 * 60 * 1000;
pub const DEFAULT_REPLAY_CAPACITY: usize = 10_000;

const SEGMENT_PREFIX: &str = "transport-journal.";
const SEGMENT_SUFFIX: &str = ".jsonl";
const MAX_SEGMENT_SEQUENCE: i64 = 999_999_999_999;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

static COMPACTION_COUNTER: AtomicU64 = AtomicU64::new(0);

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
struct Entry {
    record: Record,
    line: Vec<u8>,
}

#[derive(Debug, Clone)]
struct Segment {
    name: String,
    sequence: Option<i64>,
    active: bool,
    bytes: i64,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone)]
pub struct PublicRecord {
    pub msg_id: String,
    pub origin_realm: String,
    pub received_at: String,
    pub envelope: Box<RawValue>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[allow(dead_code)] // used by unit tests and kept as the spool recovery view
pub struct Recovery {
    pub truncated_bytes: i64,
    pub records: i64,
}
#[derive(Debug, Clone, Copy)]
pub struct AcceptOutcome {
    pub duplicate: bool,
    pub replay: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RotationError {
    pub at: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SegmentInventory {
    pub name: String,
    pub sequence: Option<i64>,
    pub active: bool,
    pub bytes: i64,
    pub records: i64,
    pub oldest_received_at: Option<String>,
    pub newest_received_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionTotals {
    pub segments: i64,
    pub bytes: i64,
    pub records: i64,
    pub active_bytes: i64,
    pub sealed_bytes: i64,
    pub projected_bytes: i64,
    pub projected_records: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionDelete {
    pub name: String,
    pub bytes: i64,
    pub records: i64,
    pub oldest_received_at: Option<String>,
    pub newest_received_at: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionCompaction {
    pub name: String,
    pub active: bool,
    pub bytes_before: i64,
    pub bytes_after: i64,
    pub records_before: i64,
    pub records_after: i64,
    pub expired_records: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RetentionPlan {
    pub enabled: bool,
    pub max_age_days: i64,
    pub max_total_bytes: i64,
    pub cutoff: Option<String>,
    pub totals: RetentionTotals,
    pub deletes: Vec<RetentionDelete>,
    pub compactions: Vec<RetentionCompaction>,
    pub over_cap: bool,
    pub over_cap_bytes: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MaintainError {
    pub operation: String,
    pub name: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MaintainApply {
    pub deleted: Vec<RetentionDelete>,
    pub compacted: Vec<RetentionCompaction>,
    pub errors: Vec<MaintainError>,
    pub reloaded: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MaintainReport {
    pub ok: bool,
    pub dry_run: bool,
    #[serde(flatten)]
    pub plan: RetentionPlan,
    pub applied: MaintainApply,
}

#[derive(Debug, Clone, Serialize)]
pub struct JournalSummary {
    pub truncated_bytes: i64,
    pub records: i64,
    pub segments: Vec<SegmentInventory>,
    pub policy: JournalPolicy,
    pub retention: Option<RetentionPlan>,
    pub rotation_error: Option<RotationError>,
    pub last_maintenance: Option<MaintainReport>,
}

#[derive(Debug, Clone, Copy)]
pub struct MaintainOptions {
    pub apply: bool,
    pub now_ms: i64,
}

struct Inner {
    segments: Vec<Segment>,
    keys: HashSet<String>,
    replay: HashMap<String, i64>,
    next_sequence: i64,
    truncated_bytes: i64,
    rotation_error: Option<RotationError>,
    last_maintenance: Option<MaintainReport>,
}

pub struct Journal {
    dir: PathBuf,
    file: PathBuf,
    policy: JournalPolicy,
    inner: Mutex<Inner>,
    replay_ttl_ms: i64,
    replay_capacity: usize,
}

struct Loaded {
    segments: Vec<Segment>,
    keys: HashSet<String>,
    replay: HashMap<String, i64>,
    next_sequence: i64,
    truncated_bytes: i64,
}

#[derive(Debug)]
struct SegmentPlan {
    segment_index: usize,
    kept: Vec<usize>,
    expired: i64,
    projected_bytes: i64,
}

#[derive(Debug)]
struct DeleteTarget {
    info: RetentionDelete,
}

#[derive(Debug)]
struct CompactionTarget {
    segment_index: usize,
    kept: Vec<usize>,
    info: RetentionCompaction,
}

#[derive(Debug)]
struct RetentionPlanInternal {
    public: RetentionPlan,
    deletes: Vec<DeleteTarget>,
    compactions: Vec<CompactionTarget>,
}

fn internal(message: impl Into<String>) -> Error {
    Error::new("E_INTERNAL", message.into())
}

fn replay_key(origin_realm: &str, key_id: &str, nonce: &str) -> String {
    format!("{origin_realm}\u{0}{key_id}\u{0}{nonce}")
}

fn segment_filename(sequence: i64) -> String {
    format!("{SEGMENT_PREFIX}{sequence:06}{SEGMENT_SUFFIX}")
}

fn parse_segment_sequence(name: &str) -> Option<i64> {
    let rest = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_SUFFIX)?;
    if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let sequence: i64 = rest.parse().ok()?;
    if sequence < 1 {
        return None;
    }
    Some(sequence)
}

#[cfg(unix)]
fn fsync_directory(dir: &Path) {
    // Best-effort, like Node/Go: only POSIX has a supported directory fsync.
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn fsync_directory(_dir: &Path) {
    // Windows has no supported directory fsync (the NTFS journal is the bound).
}

fn scan_journal_files(dir: &Path) -> Result<(Vec<(String, i64)>, bool)> {
    let entries = fs::read_dir(dir)
        .map_err(|err| internal(format!("cannot list transport state directory: {err}")))?;
    let mut sealed: Vec<(String, i64)> = Vec::new();
    let mut has_active = false;
    for entry in entries {
        let entry = entry
            .map_err(|err| internal(format!("cannot list transport state directory: {err}")))?;
        let file_type = entry
            .file_type()
            .map_err(|err| internal(format!("cannot stat transport journal: {err}")))?;
        if !file_type.is_file() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name == JOURNAL_FILE {
            has_active = true;
            continue;
        }
        if let Some(sequence) = parse_segment_sequence(&name) {
            sealed.push((name, sequence));
        }
    }
    sealed.sort_by(|left, right| left.1.cmp(&right.1));
    Ok((sealed, has_active))
}

fn read_segment_file(dir: &Path, name: &str, active: bool) -> Result<(Vec<u8>, i64)> {
    let path = dir.join(name);
    let mut data = fs::read(&path)
        .map_err(|err| internal(format!("cannot read journal segment {name}: {err}")))?;
    let mut truncated_bytes = 0i64;
    if !data.is_empty() && data.last() != Some(&b'\n') {
        if !active {
            // A sealed segment is only renamed after every line was fsynced. An
            // incomplete tail here means external damage or a failed rotation,
            // not an unacknowledged append; fail closed.
            return Err(internal(format!(
                "sealed journal segment {name} has an incomplete trailing line"
            )));
        }
        let cut = data
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map(|index| index + 1)
            .unwrap_or(0);
        truncated_bytes = (data.len() - cut) as i64;
        let handle = OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(|err| internal(format!("cannot reopen journal: {err}")))?;
        handle
            .set_len(cut as u64)
            .map_err(|err| internal(format!("cannot truncate incomplete journal tail: {err}")))?;
        handle
            .sync_all()
            .map_err(|err| internal(format!("cannot fsync truncated journal: {err}")))?;
        data.truncate(cut);
    }
    Ok((data, truncated_bytes))
}

fn parse_segment(name: &str, data: &[u8]) -> Result<Vec<Entry>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut lines: Vec<&[u8]> = data.split(|byte| *byte == b'\n').collect();
    if lines.last().map(|line| line.is_empty()).unwrap_or(false) {
        lines.pop();
    }
    let mut entries = Vec::with_capacity(lines.len());
    for (index, line) in lines.into_iter().enumerate() {
        if line.is_empty() {
            return Err(internal(format!(
                "journal {name} line {} is empty",
                index + 1
            )));
        }
        if let Err(err) = strict_validate(line) {
            return Err(internal(format!(
                "journal {name} line {} is corrupt: {err}",
                index + 1
            )));
        }
        let record: Record = serde_json::from_slice(line).map_err(|err| {
            internal(format!("journal {name} line {} is corrupt: {err}", index + 1))
        })?;
        validate_record(&record, index + 1, name)?;
        entries.push(Entry {
            record,
            line: line.to_vec(),
        });
    }
    Ok(entries)
}

fn validate_record(record: &Record, line_number: usize, segment_name: &str) -> Result<()> {
    if record.v != 0 || record.record_type != "accepted" {
        return Err(internal(format!(
            "journal {segment_name} line {line_number} has an unsupported record type"
        )));
    }
    if record.key.is_empty() || record.msg_id.is_empty() || record.origin_realm.is_empty() {
        return Err(internal(format!(
            "journal {segment_name} line {line_number} is missing dedup fields"
        )));
    }
    if record.key != format!("{}:{}", record.origin_realm, record.msg_id) {
        return Err(internal(format!(
            "journal {segment_name} line {line_number} has a mismatched dedup key"
        )));
    }
    let envelope: serde_json::Value =
        serde_json::from_str(record.envelope.get()).map_err(|err| {
            internal(format!(
                "journal {segment_name} line {line_number} envelope is invalid: {err}"
            ))
        })?;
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
            "journal {segment_name} line {line_number} has an envelope id that does not match msg_id"
        )));
    }
    if from_realm != record.origin_realm {
        return Err(internal(format!(
            "journal {segment_name} line {line_number} has an envelope realm that does not match origin_realm"
        )));
    }
    if from_key_id.is_empty() || nonce.is_empty() {
        return Err(internal(format!(
            "journal {segment_name} line {line_number} is missing replay fields"
        )));
    }
    if parse_timestamp(&record.received_at).is_none() {
        return Err(internal(format!(
            "journal {segment_name} line {line_number} has an invalid received_at"
        )));
    }
    Ok(())
}

fn seed_replay(
    segments: &[Segment],
    replay_ttl_ms: i64,
    replay_capacity: usize,
    now_ms: i64,
    replay: &mut HashMap<String, i64>,
) {
    for segment in segments {
        for entry in &segment.entries {
            let Some(received_at) = parse_timestamp(&entry.record.received_at) else {
                continue;
            };
            if now_ms - received_at > replay_ttl_ms {
                continue;
            }
            let Ok(envelope) = serde_json::from_str::<serde_json::Value>(entry.record.envelope.get())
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
            let key = replay_key(&entry.record.origin_realm, key_id, nonce);
            if replay.contains_key(&key) {
                continue;
            }
            replay.insert(key, received_at + replay_ttl_ms);
            while replay.len() > replay_capacity {
                if let Some(oldest) = replay.keys().next().cloned() {
                    replay.remove(&oldest);
                } else {
                    break;
                }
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

fn load_state(
    dir: &Path,
    replay_ttl_ms: i64,
    replay_capacity: usize,
    now_ms: i64,
) -> Result<Loaded> {
    let (sealed, has_active) = scan_journal_files(dir)?;
    let mut segments: Vec<Segment> = Vec::new();
    let mut truncated_bytes = 0i64;
    let mut discovered = 0usize;
    for (name, sequence) in &sealed {
        let (data, truncated) = read_segment_file(dir, name, false)?;
        truncated_bytes += truncated;
        let entries = parse_segment(name, &data)?;
        segments.push(Segment {
            name: name.clone(),
            sequence: Some(*sequence),
            active: false,
            bytes: data.len() as i64,
            entries,
        });
        discovered += 1;
    }
    if has_active {
        let (data, truncated) = read_segment_file(dir, JOURNAL_FILE, true)?;
        truncated_bytes += truncated;
        let entries = parse_segment(JOURNAL_FILE, &data)?;
        segments.push(Segment {
            name: JOURNAL_FILE.to_string(),
            sequence: None,
            active: true,
            bytes: data.len() as i64,
            entries,
        });
        discovered += 1;
    }
    // A crash between sealing the active file and the first append of the new
    // active file leaves sealed segments without an active file. Recovery adds
    // the empty active file instead of failing on the next append.
    if !segments.iter().any(|segment| segment.active) {
        segments.push(Segment {
            name: JOURNAL_FILE.to_string(),
            sequence: None,
            active: true,
            bytes: 0,
            entries: Vec::new(),
        });
    }
    if discovered == 0 {
        fsync_directory(dir);
    }
    let mut keys = HashSet::new();
    for segment in &segments {
        for entry in &segment.entries {
            if !keys.insert(entry.record.key.clone()) {
                return Err(internal(format!(
                    "journal contains duplicate dedup key {}",
                    entry.record.key
                )));
            }
        }
    }
    let mut next_sequence = 1i64;
    for (_, sequence) in &sealed {
        if *sequence + 1 > next_sequence {
            next_sequence = *sequence + 1;
        }
    }
    let mut replay = HashMap::new();
    seed_replay(&segments, replay_ttl_ms, replay_capacity, now_ms, &mut replay);
    Ok(Loaded {
        segments,
        keys,
        replay,
        next_sequence,
        truncated_bytes,
    })
}

fn total_records(segments: &[Segment]) -> i64 {
    segments
        .iter()
        .map(|segment| segment.entries.len() as i64)
        .sum()
}

fn timing_of(entries: &[Entry]) -> (Option<String>, Option<String>) {
    let mut oldest: Option<i64> = None;
    let mut newest: Option<i64> = None;
    for entry in entries {
        let Some(ms) = parse_timestamp(&entry.record.received_at) else {
            continue;
        };
        if oldest.map_or(true, |value| ms < value) {
            oldest = Some(ms);
        }
        if newest.map_or(true, |value| ms > value) {
            newest = Some(ms);
        }
    }
    (oldest.map(format_timestamp), newest.map(format_timestamp))
}

fn rotate_segment(dir: &Path, active_file: &Path, inner: &mut Inner, now_ms: i64) {
    let Some(active_index) = inner.segments.iter().rposition(|segment| segment.active) else {
        return;
    };
    if inner.segments[active_index].bytes <= 0 {
        return;
    }
    let mut sequence = inner.next_sequence;
    let mut name = segment_filename(sequence);
    loop {
        match fs::metadata(dir.join(&name)) {
            Ok(_) => {
                sequence += 1;
                if sequence > MAX_SEGMENT_SEQUENCE {
                    inner.rotation_error = Some(RotationError {
                        at: format_timestamp(now_ms),
                        message: "no free journal segment sequence number".to_string(),
                    });
                    return;
                }
                name = segment_filename(sequence);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => break,
            Err(err) => {
                inner.rotation_error = Some(RotationError {
                    at: format_timestamp(now_ms),
                    message: err.to_string(),
                });
                return;
            }
        }
    }
    if let Err(err) = fs::rename(active_file, dir.join(&name)) {
        inner.rotation_error = Some(RotationError {
            at: format_timestamp(now_ms),
            message: err.to_string(),
        });
        return;
    }
    fsync_directory(dir);
    if let Ok(metadata) = fs::metadata(dir.join(&name)) {
        inner.segments[active_index].bytes = metadata.len() as i64;
    }
    inner.segments[active_index].name = name;
    inner.segments[active_index].sequence = Some(sequence);
    inner.segments[active_index].active = false;
    inner.segments.push(Segment {
        name: JOURNAL_FILE.to_string(),
        sequence: None,
        active: true,
        bytes: 0,
        entries: Vec::new(),
    });
    inner.next_sequence = sequence + 1;
    inner.rotation_error = None;
}

impl Journal {
    pub fn open(
        dir: impl AsRef<Path>,
        replay_ttl_ms: i64,
        replay_capacity: usize,
        now_ms: i64,
    ) -> Result<Self> {
        Self::open_with_policy(
            dir,
            replay_ttl_ms,
            replay_capacity,
            now_ms,
            JournalPolicy::default(),
        )
    }

    pub fn open_with_policy(
        dir: impl AsRef<Path>,
        replay_ttl_ms: i64,
        replay_capacity: usize,
        now_ms: i64,
        policy: JournalPolicy,
    ) -> Result<Self> {
        let dir = dir.as_ref();
        if dir.as_os_str().is_empty() {
            return Err(internal("transport state directory is required"));
        }
        policy.validate()?;
        fs::create_dir_all(dir)
            .map_err(|err| internal(format!("cannot create transport state directory: {err}")))?;
        let loaded = load_state(dir, replay_ttl_ms, replay_capacity, now_ms)?;
        let inner = Inner {
            segments: loaded.segments,
            keys: loaded.keys,
            replay: loaded.replay,
            next_sequence: loaded.next_sequence,
            truncated_bytes: loaded.truncated_bytes,
            rotation_error: None,
            last_maintenance: None,
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            file: dir.join(JOURNAL_FILE),
            policy,
            inner: Mutex::new(inner),
            replay_ttl_ms,
            replay_capacity,
        })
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
        let replay_key_value = replay_key(origin_realm, key_id, nonce);
        let mut inner = self.inner.lock().expect("journal lock poisoned");
        if inner.keys.contains(&key) {
            return Ok(AcceptOutcome {
                duplicate: true,
                replay: false,
            });
        }
        if is_replay_locked(&mut inner, &replay_key_value, now_ms) {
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
        let line_len = line.len() as i64;
        let Some(active_index) = inner.segments.iter().rposition(|segment| segment.active) else {
            return Err(internal("journal has no active segment"));
        };
        if inner.segments[active_index].bytes > 0
            && inner.segments[active_index].bytes + line_len > self.policy.segment_max_bytes
        {
            // Rotation failure is reported in the summary but never fails the
            // append: the record stays in the active file and is still fsynced.
            rotate_segment(&self.dir, &self.file, &mut inner, now_ms);
        }
        let Some(active_index) = inner.segments.iter().rposition(|segment| segment.active) else {
            return Err(internal("journal has no active segment"));
        };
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
            // Fail closed: the in-memory keys must not claim a record that is
            // not durable.
            return Err(internal(format!("cannot append journal: {err}")));
        }
        line.pop();
        inner.segments[active_index].entries.push(Entry { record, line });
        inner.segments[active_index].bytes += line_len;
        inner.keys.insert(key);
        inner.replay.insert(replay_key_value, now_ms + self.replay_ttl_ms);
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

    #[allow(dead_code)] // kept as the recovery view for callers and tests
    pub fn recovery(&self) -> Recovery {
        let inner = self.inner.lock().expect("journal lock poisoned");
        Recovery {
            truncated_bytes: inner.truncated_bytes,
            records: total_records(&inner.segments),
        }
    }

    pub fn list(&self) -> Vec<PublicRecord> {
        let inner = self.inner.lock().expect("journal lock poisoned");
        let mut items = Vec::new();
        for segment in &inner.segments {
            for entry in &segment.entries {
                items.push(PublicRecord {
                    msg_id: entry.record.msg_id.clone(),
                    origin_realm: entry.record.origin_realm.clone(),
                    received_at: entry.record.received_at.clone(),
                    envelope: entry.record.envelope.clone(),
                });
            }
        }
        items
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        let inner = self.inner.lock().expect("journal lock poisoned");
        inner
            .segments
            .iter()
            .map(|segment| segment.entries.len())
            .sum()
    }

    pub fn summary(&self, now_ms: i64) -> Result<JournalSummary> {
        let inner = self.inner.lock().expect("journal lock poisoned");
        let mut segments = Vec::with_capacity(inner.segments.len());
        for segment in &inner.segments {
            let (oldest, newest) = timing_of(&segment.entries);
            segments.push(SegmentInventory {
                name: segment.name.clone(),
                sequence: segment.sequence,
                active: segment.active,
                bytes: segment.bytes,
                records: segment.entries.len() as i64,
                oldest_received_at: oldest,
                newest_received_at: newest,
            });
        }
        let retention = if self.policy.has_retention() {
            Some(plan_retention(&inner, &self.policy, now_ms)?.public)
        } else {
            None
        };
        Ok(JournalSummary {
            truncated_bytes: inner.truncated_bytes,
            records: total_records(&inner.segments),
            segments,
            policy: self.policy,
            retention,
            rotation_error: inner.rotation_error.clone(),
            last_maintenance: inner.last_maintenance.clone(),
        })
    }

    pub fn maintain(&self, options: MaintainOptions) -> Result<MaintainReport> {
        let mut inner = self.inner.lock().expect("journal lock poisoned");
        let planned = plan_retention(&inner, &self.policy, options.now_ms)?;
        let mut report = MaintainReport {
            ok: true,
            dry_run: !options.apply,
            plan: planned.public.clone(),
            applied: MaintainApply::default(),
        };
        if !options.apply {
            return Ok(report);
        }

        let mut mutated = false;
        for target in &planned.deletes {
            match fs::remove_file(self.dir.join(&target.info.name)) {
                Ok(()) => {
                    mutated = true;
                    report.applied.deleted.push(target.info.clone());
                }
                Err(err) => {
                    report.ok = false;
                    report.applied.errors.push(MaintainError {
                        operation: "delete".to_string(),
                        name: target.info.name.clone(),
                        message: err.to_string(),
                    });
                }
            }
        }
        if !report.applied.deleted.is_empty() {
            fsync_directory(&self.dir);
        }

        for target in &planned.compactions {
            let segment = &inner.segments[target.segment_index];
            match write_compaction_segment(&self.dir, &segment.name, &segment.entries, &target.kept)
            {
                Ok(bytes_after) => {
                    mutated = true;
                    let mut info = target.info.clone();
                    info.bytes_after = bytes_after;
                    report.applied.compacted.push(info);
                }
                Err(err) => {
                    report.ok = false;
                    report.applied.errors.push(MaintainError {
                        operation: "compact".to_string(),
                        name: segment.name.clone(),
                        message: err.to_string(),
                    });
                }
            }
        }

        if mutated {
            match load_state(
                &self.dir,
                self.replay_ttl_ms,
                self.replay_capacity,
                options.now_ms,
            ) {
                Ok(fresh) => {
                    inner.segments = fresh.segments;
                    inner.keys = fresh.keys;
                    inner.replay = fresh.replay;
                    inner.next_sequence = fresh.next_sequence;
                    inner.truncated_bytes = fresh.truncated_bytes;
                    report.applied.reloaded = true;
                }
                Err(err) => {
                    report.ok = false;
                    report.applied.errors.push(MaintainError {
                        operation: "reload".to_string(),
                        name: self.dir.display().to_string(),
                        message: err.message,
                    });
                }
            }
        }
        inner.last_maintenance = Some(report.clone());
        Ok(report)
    }
}

fn delete_info(segment: &Segment, reason: &str) -> RetentionDelete {
    let (oldest, newest) = timing_of(&segment.entries);
    RetentionDelete {
        name: segment.name.clone(),
        bytes: segment.bytes,
        records: segment.entries.len() as i64,
        oldest_received_at: oldest,
        newest_received_at: newest,
        reason: reason.to_string(),
    }
}

fn compaction_target(inner: &Inner, plan: &SegmentPlan) -> CompactionTarget {
    let segment = &inner.segments[plan.segment_index];
    CompactionTarget {
        segment_index: plan.segment_index,
        kept: plan.kept.clone(),
        info: RetentionCompaction {
            name: segment.name.clone(),
            active: segment.active,
            bytes_before: segment.bytes,
            bytes_after: plan.projected_bytes,
            records_before: segment.entries.len() as i64,
            records_after: plan.kept.len() as i64,
            expired_records: plan.expired,
        },
    }
}

fn plan_retention(
    inner: &Inner,
    policy: &JournalPolicy,
    now_ms: i64,
) -> Result<RetentionPlanInternal> {
    let retention = policy.retention;
    let age_enabled = retention.max_age_days > 0;
    let size_enabled = retention.max_total_bytes > 0;
    let cutoff_ms = if age_enabled {
        Some(now_ms - retention.max_age_days * DAY_MS)
    } else {
        None
    };

    let mut plans: Vec<SegmentPlan> = Vec::with_capacity(inner.segments.len());
    for (segment_index, segment) in inner.segments.iter().enumerate() {
        let mut kept: Vec<usize> = Vec::with_capacity(segment.entries.len());
        if let Some(cutoff) = cutoff_ms {
            for (entry_index, entry) in segment.entries.iter().enumerate() {
                let received_at = parse_timestamp(&entry.record.received_at).ok_or_else(|| {
                    internal(format!(
                        "journal {} line {} has an invalid received_at",
                        segment.name,
                        entry_index + 1
                    ))
                })?;
                if received_at >= cutoff {
                    kept.push(entry_index);
                }
            }
        } else {
            kept.extend(0..segment.entries.len());
        }
        let expired = segment.entries.len() as i64 - kept.len() as i64;
        let projected_bytes = if expired == 0 {
            segment.bytes
        } else {
            kept.iter()
                .map(|index| segment.entries[*index].line.len() as i64 + 1)
                .sum()
        };
        plans.push(SegmentPlan {
            segment_index,
            kept,
            expired,
            projected_bytes,
        });
    }

    let Some(active_plan_index) = plans
        .iter()
        .position(|plan| inner.segments[plan.segment_index].active)
    else {
        return Err(internal("journal has no active segment"));
    };

    let mut deletes: Vec<DeleteTarget> = Vec::new();
    let mut remaining: Vec<usize> = Vec::new();
    for (plan_index, plan) in plans.iter().enumerate() {
        let segment = &inner.segments[plan.segment_index];
        if segment.active {
            continue;
        }
        if age_enabled && !segment.entries.is_empty() && plan.kept.is_empty() {
            deletes.push(DeleteTarget {
                info: delete_info(segment, "retention_age"),
            });
        } else {
            remaining.push(plan_index);
        }
    }
    remaining.sort_by_key(|plan_index| {
        inner.segments[plans[*plan_index].segment_index]
            .sequence
            .unwrap_or(0)
    });

    let active_plan = &plans[active_plan_index];
    let mut projected_bytes = active_plan.projected_bytes;
    let mut projected_records = active_plan.kept.len() as i64;
    for plan_index in &remaining {
        projected_bytes += plans[*plan_index].projected_bytes;
        projected_records += plans[*plan_index].kept.len() as i64;
    }
    if size_enabled {
        while projected_bytes > retention.max_total_bytes && !remaining.is_empty() {
            let victim_index = remaining.remove(0);
            let victim = &plans[victim_index];
            deletes.push(DeleteTarget {
                info: delete_info(&inner.segments[victim.segment_index], "retention_size"),
            });
            projected_bytes -= victim.projected_bytes;
            projected_records -= victim.kept.len() as i64;
        }
    }

    let mut compactions: Vec<CompactionTarget> = Vec::new();
    if active_plan.expired > 0 {
        compactions.push(compaction_target(inner, active_plan));
    }
    for plan_index in &remaining {
        let plan = &plans[*plan_index];
        if plan.expired > 0 {
            compactions.push(compaction_target(inner, plan));
        }
    }

    let mut total_bytes = 0i64;
    let mut active_bytes = 0i64;
    for segment in &inner.segments {
        total_bytes += segment.bytes;
        if segment.active {
            active_bytes += segment.bytes;
        }
    }
    let over_cap = size_enabled && projected_bytes > retention.max_total_bytes;
    let over_cap_bytes = if over_cap {
        projected_bytes - retention.max_total_bytes
    } else {
        0
    };
    let public = RetentionPlan {
        enabled: age_enabled || size_enabled,
        max_age_days: retention.max_age_days,
        max_total_bytes: retention.max_total_bytes,
        cutoff: cutoff_ms.map(format_timestamp),
        totals: RetentionTotals {
            segments: inner.segments.len() as i64,
            bytes: total_bytes,
            records: total_records(&inner.segments),
            active_bytes,
            sealed_bytes: total_bytes - active_bytes,
            projected_bytes,
            projected_records,
        },
        deletes: deletes.iter().map(|target| target.info.clone()).collect(),
        compactions: compactions
            .iter()
            .map(|target| target.info.clone())
            .collect(),
        over_cap,
        over_cap_bytes,
    };
    Ok(RetentionPlanInternal {
        public,
        deletes,
        compactions,
    })
}

fn write_kept_lines(handle: &mut File, entries: &[Entry], kept: &[usize]) -> io::Result<i64> {
    let mut written = 0i64;
    for index in kept {
        let line = &entries[*index].line;
        handle.write_all(line)?;
        handle.write_all(b"\n")?;
        written += line.len() as i64 + 1;
    }
    Ok(written)
}

fn write_compaction_segment(
    dir: &Path,
    name: &str,
    entries: &[Entry],
    kept: &[usize],
) -> io::Result<i64> {
    let file = dir.join(name);
    let temporary = dir.join(format!(
        "{name}.compact-{}-{}.tmp",
        std::process::id(),
        COMPACTION_COUNTER.fetch_add(1, Ordering::SeqCst)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut handle = options.open(&temporary)?;
    let write_result = match write_kept_lines(&mut handle, entries, kept) {
        Ok(written) => handle.sync_all().map(|()| written),
        Err(err) => Err(err),
    };
    match write_result {
        Ok(written) => {
            drop(handle);
            if let Err(err) = fs::rename(&temporary, &file) {
                let _ = fs::remove_file(&temporary);
                return Err(err);
            }
            fsync_directory(dir);
            Ok(written)
        }
        Err(err) => {
            drop(handle);
            let _ = fs::remove_file(&temporary);
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::journal_policy::JournalRetentionPolicy;
    use serde_json::json;
    use std::sync::atomic::AtomicU64;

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

    fn id(index: u8) -> String {
        format!("0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f{index:02x}")
    }

    fn nonce(index: u8) -> String {
        format!("N{index:021}")
    }

    fn raw_envelope_with_body(index: u8, body: &str) -> Box<RawValue> {
        RawValue::from_string(
            json!({
                "v": 0,
                "id": id(index),
                "from": { "realm": "win-a", "key_id": "sak-1" },
                "nonce": nonce(index),
                "topic": "journal-test",
                "body": body,
                "body_type": "text",
            })
            .to_string(),
        )
        .expect("raw")
    }

    fn raw_envelope(index: u8) -> Box<RawValue> {
        raw_envelope_with_body(index, &body(index))
    }

    fn body(_index: u8) -> String {
        // A body of fixed width keeps every record line the same size, so the
        // rotation arithmetic in these tests does not depend on the index.
        "x".repeat(160)
    }

    fn base_ms() -> i64 {
        1_797_000_000_000
    }

    fn policy(segment_max_bytes: i64, max_age_days: i64, max_total_bytes: i64) -> JournalPolicy {
        JournalPolicy {
            v: 0,
            segment_max_bytes,
            retention: JournalRetentionPolicy {
                max_age_days,
                max_total_bytes,
                apply_on_open: false,
            },
        }
    }

    fn expected_line(index: u8, received_at_ms: i64) -> Vec<u8> {
        let record = Record {
            v: 0,
            record_type: "accepted".to_string(),
            key: format!("win-a:{}", id(index)),
            msg_id: id(index),
            origin_realm: "win-a".to_string(),
            received_at: format_timestamp(received_at_ms),
            envelope: raw_envelope(index),
        };
        let mut line = serde_json::to_vec(&record).expect("serialize record");
        line.push(b'\n');
        line
    }

    fn record_size() -> i64 {
        expected_line(1, base_ms()).len() as i64
    }

    /// Two records per segment: small enough to bound a segment, large enough
    /// to leave the active file non-empty for the next append.
    fn two_record_segment() -> i64 {
        (record_size() * 2 + 10).max(1024)
    }

    fn accept_record(journal: &Journal, index: u8, at_ms: i64) {
        let outcome = journal
            .accept(
                "win-a",
                &id(index),
                "sak-1",
                &nonce(index),
                raw_envelope_with_body(index, &body(index)),
                at_ms,
            )
            .expect("accept");
        assert!(!outcome.duplicate && !outcome.replay, "accept {index}");
    }

    fn sealed_names(dir: &Path) -> Vec<String> {
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("entry");
            let name = entry.file_name().into_string().expect("utf8 name");
            if name != JOURNAL_FILE && parse_segment_sequence(&name).is_some() {
                names.push(name);
            }
        }
        names.sort();
        names
    }

    fn snapshot(dir: &Path) -> HashMap<String, Vec<u8>> {
        let mut result = HashMap::new();
        for entry in fs::read_dir(dir).expect("read dir") {
            let entry = entry.expect("entry");
            if entry.file_type().expect("file type").is_dir() {
                continue;
            }
            let name = entry.file_name().into_string().expect("utf8 name");
            result.insert(name, fs::read(entry.path()).expect("read file"));
        }
        result
    }

    #[test]
    fn accept_is_durable_and_dedups_across_reopen() {
        let dir = temp_dir("dedup");
        let now = base_ms();
        {
            let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("open");
            let first = journal
                .accept(
                    "win-a",
                    &id(1),
                    "sak-1",
                    &nonce(1),
                    raw_envelope(1),
                    now,
                )
                .expect("accept");
            assert!(!first.duplicate && !first.replay);
            let duplicate = journal
                .accept(
                    "win-a",
                    &id(1),
                    "sak-1",
                    &nonce(1),
                    raw_envelope(1),
                    now,
                )
                .expect("accept");
            assert!(duplicate.duplicate);
            assert_eq!(journal.len(), 1);
        }
        let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("reopen");
        assert_eq!(journal.recovery().records, 1);
        let duplicate = journal
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                &nonce(1),
                raw_envelope(1),
                now,
            )
            .expect("accept");
        assert!(duplicate.duplicate);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn different_id_same_nonce_is_replay() {
        let dir = temp_dir("replay");
        let now = base_ms();
        let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("open");
        journal
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                "AAAAAAAAAAAAAAAAAAAAAA",
                raw_envelope(1),
                now,
            )
            .expect("accept");
        let outcome = journal
            .accept(
                "win-a",
                &id(2),
                "sak-1",
                "AAAAAAAAAAAAAAAAAAAAAA",
                raw_envelope(2),
                now,
            )
            .expect("accept");
        assert!(outcome.replay);
        assert!(!outcome.duplicate);
        assert_eq!(journal.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn incomplete_trailing_line_is_truncated_only() {
        let dir = temp_dir("truncate");
        let now = base_ms();
        {
            let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("open");
            journal
                .accept(
                    "win-a",
                    &id(1),
                    "sak-1",
                    &nonce(1),
                    raw_envelope(1),
                    now,
                )
                .expect("accept");
        }
        let file = dir.join(JOURNAL_FILE);
        let mut handle = OpenOptions::new().append(true).open(&file).expect("append");
        handle
            .write_all(b"{\"v\":0,\"type\":\"accepted\"")
            .expect("partial");
        drop(handle);
        let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, now).expect("reopen");
        assert_eq!(journal.recovery().records, 1);
        assert!(journal.recovery().truncated_bytes > 0);
        assert_eq!(journal.len(), 1);
        let text = fs::read(&file).expect("read journal");
        assert_eq!(text.last(), Some(&b'\n'));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn complete_corrupt_line_fails_closed() {
        let dir = temp_dir("corrupt");
        fs::write(dir.join(JOURNAL_FILE), b"not json\n").expect("write");
        let error = Journal::open(&dir, 24 * 3600 * 1000, 10_000, 0)
            .err()
            .expect("must fail");
        assert_eq!(error.code, "E_INTERNAL");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_preserves_dedup_spool_and_replay() {
        let dir = temp_dir("rotation");
        let segment = two_record_segment();
        let policy = policy(segment, 0, 0);
        let journal = Journal::open_with_policy(
            &dir,
            24 * 3600 * 1000,
            10_000,
            base_ms(),
            policy,
        )
        .expect("open");
        for index in 1..=10u8 {
            accept_record(&journal, index, base_ms() + index as i64 * 1000);
        }
        let sealed = sealed_names(&dir);
        assert!(sealed.len() >= 2, "expected multiple sealed segments: {sealed:?}");
        for name in &sealed {
            let metadata = fs::metadata(dir.join(name)).expect("sealed metadata");
            assert!(metadata.len() as i64 <= segment, "{name} is not bounded");
            let data = fs::read(dir.join(name)).expect("sealed data");
            assert_eq!(data.last(), Some(&b'\n'), "{name} has no final newline");
        }
        let active = fs::metadata(dir.join(JOURNAL_FILE)).expect("active metadata");
        assert!(active.len() as i64 <= segment, "active journal is not bounded");

        let reopened = Journal::open_with_policy(
            &dir,
            24 * 3600 * 1000,
            10_000,
            base_ms(),
            policy,
        )
        .expect("reopen");
        assert_eq!(reopened.len(), 10);
        let items = reopened.list();
        for (index, item) in items.iter().enumerate() {
            assert_eq!(item.msg_id, id(index as u8 + 1), "spool order at {index}");
        }
        let duplicate = reopened
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                &nonce(1),
                raw_envelope_with_body(1, &body(1)),
                base_ms() + 1000,
            )
            .expect("duplicate");
        assert!(duplicate.duplicate && !duplicate.replay);

        let replay = reopened
            .accept(
                "win-a",
                &id(11),
                "sak-1",
                &nonce(5),
                raw_envelope_with_body(11, &body(11)),
                base_ms() + 11_000,
            )
            .expect("replay");
        assert!(!replay.duplicate && replay.replay);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn age_retention_cutoff_dry_run_and_compaction() {
        let dir = temp_dir("age");
        let policy = policy(two_record_segment(), 2, 0);
        let journal =
            Journal::open_with_policy(&dir, 24 * 3600 * 1000, 10_000, base_ms(), policy)
                .expect("open");
        let ages = [10i64, 9, 5, 2, 1];
        for (offset, age) in ages.iter().enumerate() {
            accept_record(&journal, offset as u8 + 1, base_ms() - *age * DAY_MS);
        }
        assert_eq!(sealed_names(&dir).len(), 2, "expected two sealed segments");

        let before = snapshot(&dir);
        let dry = journal
            .maintain(MaintainOptions {
                apply: false,
                now_ms: base_ms(),
            })
            .expect("dry-run");
        assert!(dry.dry_run && dry.plan.enabled);
        assert_eq!(dry.plan.deletes.len(), 1);
        assert_eq!(dry.plan.deletes[0].reason, "retention_age");
        assert_eq!(dry.plan.compactions.len(), 1);
        assert_eq!(dry.plan.compactions[0].records_before, 2);
        assert_eq!(dry.plan.compactions[0].records_after, 1);
        assert_eq!(dry.plan.totals.records, 5);
        assert_eq!(dry.plan.totals.projected_records, 2);
        assert_eq!(snapshot(&dir), before, "dry-run modified the journal");
        assert_eq!(journal.recovery().records, 5);

        let applied = journal
            .maintain(MaintainOptions {
                apply: true,
                now_ms: base_ms(),
            })
            .expect("apply");
        assert!(applied.ok && applied.applied.reloaded);
        assert!(applied.applied.errors.is_empty());
        assert_eq!(applied.applied.deleted.len(), 1);
        assert_eq!(applied.applied.compacted.len(), 1);
        assert_eq!(journal.len(), 2);
        let compacted_name = applied.applied.compacted[0].name.clone();
        let data = fs::read(dir.join(&compacted_name)).expect("compacted segment");
        assert_eq!(
            data,
            expected_line(4, base_ms() - 2 * DAY_MS),
            "compacted segment content mismatch"
        );
        for entry in fs::read_dir(&dir).expect("read dir") {
            let name = entry.expect("entry").file_name().into_string().expect("utf8");
            assert!(!name.ends_with(".tmp"), "temporary file left behind: {name}");
        }

        let boundary = journal
            .accept(
                "win-a",
                &id(4),
                "sak-1",
                &nonce(4),
                raw_envelope_with_body(4, &body(4)),
                base_ms() - 2 * DAY_MS,
            )
            .expect("boundary duplicate");
        assert!(boundary.duplicate && !boundary.replay);
        let expired = journal
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                &nonce(1),
                raw_envelope_with_body(1, &body(1)),
                base_ms() + 1000,
            )
            .expect("retention accepts a removed record again");
        assert!(!expired.duplicate && !expired.replay);

        let reopened = Journal::open_with_policy(
            &dir,
            24 * 3600 * 1000,
            10_000,
            base_ms(),
            policy,
        )
        .expect("reopen");
        assert_eq!(reopened.len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn active_compaction_never_deletes_active() {
        let dir = temp_dir("active-compact");
        let policy = policy(64 * 1024 * 1024, 1, 0);
        let journal =
            Journal::open_with_policy(&dir, 24 * 3600 * 1000, 10_000, base_ms(), policy)
                .expect("open");
        let ages = [5i64, 4, 2, 1, 0];
        for (offset, age) in ages.iter().enumerate() {
            let at = if *age == 0 {
                base_ms() - DAY_MS / 2
            } else {
                base_ms() - *age * DAY_MS
            };
            accept_record(&journal, offset as u8 + 1, at);
        }
        assert!(sealed_names(&dir).is_empty(), "test expected no rotation");
        let applied = journal
            .maintain(MaintainOptions {
                apply: true,
                now_ms: base_ms(),
            })
            .expect("apply");
        assert!(applied.ok);
        assert!(applied.applied.deleted.is_empty());
        assert_eq!(applied.applied.compacted.len(), 1);
        let info = &applied.applied.compacted[0];
        assert!(info.active);
        assert_eq!(info.records_before, 5);
        assert_eq!(info.records_after, 2);
        let mut want = expected_line(4, base_ms() - DAY_MS);
        want.extend(expected_line(5, base_ms() - DAY_MS / 2));
        let data = fs::read(dir.join(JOURNAL_FILE)).expect("active journal");
        assert_eq!(data, want, "active compacted content mismatch");
        assert_eq!(journal.len(), 2);
        let after = journal
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                &nonce(1),
                raw_envelope_with_body(1, &body(1)),
                base_ms() + 1000,
            )
            .expect("accept after active compaction");
        assert!(!after.duplicate);
        // A record that was not retained by compaction must be gone.
        assert!(journal
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                &nonce(1),
                raw_envelope_with_body(1, &body(1)),
                base_ms() + 2000,
            )
            .expect("duplicate after re-accept")
            .duplicate);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn size_retention_deletes_oldest_sealed_segments() {
        let dir = temp_dir("size");
        let segment = two_record_segment();
        let total = segment * 2;
        let policy = policy(segment, 0, total);
        let journal =
            Journal::open_with_policy(&dir, 24 * 3600 * 1000, 10_000, base_ms(), policy)
                .expect("open");
        for index in 1..=10u8 {
            accept_record(&journal, index, base_ms() + index as i64 * 1000);
        }
        let sealed_before = sealed_names(&dir);
        assert_eq!(sealed_before.len(), 4, "expected four sealed segments");
        let applied = journal
            .maintain(MaintainOptions {
                apply: true,
                now_ms: base_ms() + 20_000,
            })
            .expect("apply");
        assert!(applied.ok && !applied.plan.over_cap);
        assert_eq!(applied.applied.deleted.len(), 3);
        for (index, item) in applied.applied.deleted.iter().enumerate() {
            assert_eq!(item.name, sealed_before[index]);
            assert_eq!(item.reason, "retention_size");
        }
        assert!(dir.join(JOURNAL_FILE).exists(), "active journal was deleted");
        assert_eq!(journal.len(), 4);
        let items = journal.list();
        for (index, item) in items.iter().enumerate() {
            assert_eq!(item.msg_id, id(index as u8 + 7), "spool after size retention");
        }
        assert!(!journal
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                &nonce(1),
                raw_envelope_with_body(1, &body(1)),
                base_ms() + 30_000,
            )
            .expect("removed record is accepted again")
            .duplicate);
        assert!(journal
            .accept(
                "win-a",
                &id(7),
                "sak-1",
                &nonce(7),
                raw_envelope_with_body(7, &body(7)),
                base_ms() + 30_000,
            )
            .expect("retained record stays duplicate")
            .duplicate);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_active_reports_over_cap_without_modification() {
        let dir = temp_dir("over-cap");
        let policy = policy(1024, 0, 1024);
        let journal =
            Journal::open_with_policy(&dir, 24 * 3600 * 1000, 10_000, base_ms(), policy)
                .expect("open");
        let oversized = "x".repeat(800);
        let outcome = journal
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                &nonce(1),
                raw_envelope_with_body(1, &oversized),
                base_ms(),
            )
            .expect("accept");
        assert!(!outcome.duplicate);
        let before = fs::read(dir.join(JOURNAL_FILE)).expect("active journal");
        assert!(before.len() as i64 > 1024, "test record must exceed the cap");
        let report = journal
            .maintain(MaintainOptions {
                apply: true,
                now_ms: base_ms(),
            })
            .expect("apply");
        assert!(report.ok && report.plan.over_cap);
        assert!(report.plan.over_cap_bytes > 0);
        assert!(report.applied.deleted.is_empty());
        assert!(report.applied.compacted.is_empty());
        let after = fs::read(dir.join(JOURNAL_FILE)).expect("active journal");
        assert_eq!(before, after, "over-cap active journal was modified");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sealed_damage_fails_closed_and_active_tail_recovers() {
        let dir = temp_dir("damage");
        let policy = policy(two_record_segment(), 0, 0);
        let journal =
            Journal::open_with_policy(&dir, 24 * 3600 * 1000, 10_000, base_ms(), policy)
                .expect("open");
        for index in 1..=3u8 {
            accept_record(&journal, index, base_ms() + index as i64 * 1000);
        }
        let sealed = sealed_names(&dir);
        assert_eq!(sealed.len(), 1, "expected one sealed segment");
        let sealed_file = dir.join(&sealed[0]);
        let sealed_before = fs::read(&sealed_file).expect("sealed data");
        let damaged = {
            let mut data = sealed_before.clone();
            data.extend_from_slice(b"{\"partial\":");
            data
        };
        fs::write(&sealed_file, &damaged).expect("damage sealed segment");
        let error = Journal::open_with_policy(
            &dir,
            24 * 3600 * 1000,
            10_000,
            base_ms(),
            policy,
        )
        .err()
        .expect("incomplete sealed segment must fail closed");
        assert_eq!(error.code, "E_INTERNAL");
        assert_eq!(
            fs::read(&sealed_file).expect("sealed data"),
            damaged,
            "fail-closed open modified the damaged sealed segment"
        );

        fs::write(&sealed_file, &sealed_before).expect("restore sealed segment");
        let active_file = dir.join(JOURNAL_FILE);
        let active_before = fs::read(&active_file).expect("active data");
        let mut damaged_active = active_before.clone();
        damaged_active.extend_from_slice(b"{\"partial\":");
        fs::write(&active_file, damaged_active).expect("damage active tail");
        let recovered = Journal::open_with_policy(
            &dir,
            24 * 3600 * 1000,
            10_000,
            base_ms(),
            policy,
        )
        .expect("active tail recovery");
        assert!(recovered.recovery().truncated_bytes > 0);
        assert_eq!(recovered.len(), 3);
        for index in 1..=3u8 {
            assert!(recovered
                .accept(
                    "win-a",
                    &id(index),
                    "sak-1",
                    &nonce(index),
                    raw_envelope_with_body(index, &body(index)),
                    base_ms() + index as i64 * 1000,
                )
                .expect("dedup after recovery")
                .duplicate);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_single_file_journal_keeps_working() {
        let dir = temp_dir("legacy");
        let legacy = Journal::open(&dir, 24 * 3600 * 1000, 10_000, base_ms()).expect("legacy open");
        accept_record(&legacy, 1, base_ms() - 1000);
        accept_record(&legacy, 2, base_ms() - 500);
        drop(legacy);
        assert!(sealed_names(&dir).is_empty(), "legacy journal must stay single-file");

        let policy = policy((record_size() + 1).max(1024), 0, 0);
        let journal =
            Journal::open_with_policy(&dir, 24 * 3600 * 1000, 10_000, base_ms(), policy)
                .expect("open legacy journal");
        assert_eq!(journal.len(), 2);
        accept_record(&journal, 3, base_ms());
        assert_eq!(sealed_names(&dir).len(), 1, "rotation starts after legacy open");
        let reopened = Journal::open_with_policy(
            &dir,
            24 * 3600 * 1000,
            10_000,
            base_ms(),
            policy,
        )
        .expect("reopen");
        assert_eq!(reopened.len(), 3);
        assert_eq!(reopened.list()[0].msg_id, id(1));
        assert_eq!(reopened.list()[2].msg_id, id(3));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn documented_downgrade_merge_preserves_order_and_dedup() {
        let dir = temp_dir("downgrade-source");
        let segment = two_record_segment();
        let policy = policy(segment, 0, 0);
        let journal =
            Journal::open_with_policy(&dir, 24 * 3600 * 1000, 10_000, base_ms(), policy)
                .expect("open");
        for index in 1..=5u8 {
            accept_record(&journal, index, base_ms() + index as i64 * 1000);
        }
        let sealed = sealed_names(&dir);
        assert!(sealed.len() >= 2, "test needs sealed segments: {sealed:?}");

        // The documented downgrade step: stop the server, concatenate the
        // sealed files in ascending sequence followed by the active file into
        // the active path, and let the older single-file code read it.
        let merged_dir = temp_dir("downgrade-merged");
        let mut merged = Vec::new();
        for name in &sealed {
            merged.extend(fs::read(dir.join(name)).expect("sealed segment"));
        }
        merged.extend(fs::read(dir.join(JOURNAL_FILE)).expect("active segment"));
        fs::write(merged_dir.join(JOURNAL_FILE), &merged).expect("write merged journal");
        let merged_journal =
            Journal::open(&merged_dir, 24 * 3600 * 1000, 10_000, base_ms()).expect("open merged");
        assert_eq!(merged_journal.len(), 5);
        let items = merged_journal.list();
        for (index, item) in items.iter().enumerate() {
            assert_eq!(item.msg_id, id(index as u8 + 1), "merged order at {index}");
        }
        assert!(merged_journal
            .accept(
                "win-a",
                &id(1),
                "sak-1",
                &nonce(1),
                raw_envelope_with_body(1, &body(1)),
                base_ms() + 6000,
            )
            .expect("duplicate after merge")
            .duplicate);
        assert!(sealed_names(&merged_dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&merged_dir);
    }

    #[test]
    fn sealed_only_directory_recovers_an_empty_active_file() {
        let dir = temp_dir("sealed-only");
        let journal = Journal::open(&dir, 24 * 3600 * 1000, 10_000, base_ms()).expect("open");
        accept_record(&journal, 1, base_ms() - 1000);
        drop(journal);
        fs::rename(
            dir.join(JOURNAL_FILE),
            dir.join(segment_filename(1)),
        )
        .expect("seal without an active file");
        let recovered = Journal::open(&dir, 24 * 3600 * 1000, 10_000, base_ms()).expect("recover");
        assert_eq!(recovered.len(), 1);
        accept_record(&recovered, 2, base_ms());
        assert!(dir.join(JOURNAL_FILE).exists());
        let reopened = Journal::open(&dir, 24 * 3600 * 1000, 10_000, base_ms()).expect("reopen");
        assert_eq!(reopened.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
