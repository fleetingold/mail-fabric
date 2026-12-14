// Durable transport journal: one fsynced append per accepted envelope. The same
// line carries the dedup key and the spooled envelope, so "dedup written" and
// "message persisted" cannot diverge (frozen protocol §8.1.2 asks for the same
// transaction before delivery; a single append-only record is the minimal
// implementation of that requirement).
//
// Segments: the active file is `transport-journal.jsonl`. When the next append
// would exceed `segment_max_bytes`, the active file is fsynced, renamed to
// `transport-journal.<seq>.jsonl` and a new active file starts on the next
// append. Startup reads sealed segments in sequence order and then the active
// file, so dedup, spool order and the replay cache survive rotation and restart.
//
// Resident memory (M5.2a): the journal keeps an *index*, not the records. The
// only per-record resident state is the dedup key set (the dedup contract) and
// the capacity-bounded replay cache; per segment it keeps bytes, record count and
// the received_at range. Record bodies/lines are read from disk on demand
// (`list`, retention planning/compaction) and dropped immediately. Startup
// streams segments line by line instead of loading a whole file and splitting it,
// so a reopen's peak is one chunk, not a copy of the journal. This is what keeps
// RSS flat for a long soak: previously every parsed record and its serialised
// line were retained until retention removed them.
//
// Retention/compaction is explicit storage policy (`journal-policy.mjs`):
// maintenance is dry-run unless applied (`--apply`, or `apply_on_open` in the
// policy). It never touches an uncommitted active tail, never deletes the active
// file, and deletes/rewrites only sealed segments (or compacts the active file
// in place when all of its records are past the age cutoff). A malformed or
// incomplete sealed segment is fail-closed: it is evidence of damage, not a
// candidate for cleanup.
//
// Crash recovery: a complete line is written (short writes retried) and fsynced
// before an ack is sent. If a crash leaves an incomplete trailing line
// in the active file, that line was never a committed/acknowledged record;
// startup truncates just that tail (and fsyncs) and continues. A malformed
// complete line remains fail-closed. Recovery is reported in
// `recovery.truncated_bytes` for evidence.
//
// The replay cache is rebuilt from the durable records on startup and after
// maintenance, so the 24 h `(realm, key_id, nonce)` cache follows the retained
// journal; it does not need a second fsync on the hot path.
//
// This is a test/P2 slice: the state directory is supplied by the caller and
// never points at mailbox data.

import fs from "node:fs";
import path from "node:path";
import { parseStrictJson } from "./strict-json.mjs";
import {
  JournalPolicyError,
  defaultJournalPolicy,
  journalPolicyHasRetention,
  normalizeJournalPolicy,
} from "./journal-policy.mjs";

export const JOURNAL_FILE = "transport-journal.jsonl";
export const DEFAULT_REPLAY_TTL_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_REPLAY_CAPACITY = 10000;

const SEGMENT_PATTERN = /^transport-journal\.([0-9]+)\.jsonl$/;
const SEGMENT_PREFIX = "transport-journal.";
const SEGMENT_SUFFIX = ".jsonl";
const MAX_SEGMENT_SEQUENCE = 999999999999;
const DAY_MS = 24 * 60 * 60 * 1000;
const NEWLINE = 0x0a;
const NEWLINE_BYTES = Buffer.from("\n");
// One read chunk per open. A record is bounded by the transport envelope limit
// (262 KiB), so only lines larger than a chunk ever need an extra concat.
const READ_CHUNK_BYTES = 256 * 1024;
const TRUNCATE_CHUNK_BYTES = 64 * 1024;
// Reused append buffer. The serialised record is encoded into this buffer and
// written from it, instead of allocating a fresh ~2.7 KB Buffer per accept. The
// bytes written are exactly `JSON.stringify(record) + "\n"`; the buffer is only
// a scratch space and never retained as state.
const APPEND_SCRATCH_BYTES = 8 * 1024;

export class JournalError extends Error {
  constructor(message) {
    super(message);
    this.name = "JournalError";
    this.code = "E_INTERNAL";
  }
}

function parseRecord(line, lineNumber, segmentName) {
  let record;
  try {
    record = parseStrictJson(Buffer.isBuffer(line) ? line : Buffer.from(line, "utf8"), { requireObject: true });
  } catch (err) {
    throw new JournalError(`journal ${segmentName} line ${lineNumber} is corrupt: ${err.message}`);
  }
  if (record.v !== 0 || record.type !== "accepted") {
    throw new JournalError(`journal ${segmentName} line ${lineNumber} has an unsupported record type`);
  }
  if (typeof record.key !== "string" || typeof record.msg_id !== "string" || typeof record.origin_realm !== "string") {
    throw new JournalError(`journal ${segmentName} line ${lineNumber} is missing dedup fields`);
  }
  if (record.key !== `${record.origin_realm}:${record.msg_id}`) {
    throw new JournalError(`journal ${segmentName} line ${lineNumber} has a mismatched dedup key`);
  }
  if (!record.envelope || typeof record.envelope !== "object" || Array.isArray(record.envelope)) {
    throw new JournalError(`journal ${segmentName} line ${lineNumber} is missing the envelope`);
  }
  const envelope = record.envelope;
  if (envelope.id !== record.msg_id) {
    throw new JournalError(`journal ${segmentName} line ${lineNumber} has an envelope id that does not match msg_id`);
  }
  if (!envelope.from || typeof envelope.from !== "object" || envelope.from.realm !== record.origin_realm) {
    throw new JournalError(
      `journal ${segmentName} line ${lineNumber} has an envelope realm that does not match origin_realm`
    );
  }
  if (typeof envelope.from.key_id !== "string" || typeof envelope.nonce !== "string") {
    throw new JournalError(`journal ${segmentName} line ${lineNumber} is missing replay fields`);
  }
  if (typeof record.received_at !== "string" || Number.isNaN(Date.parse(record.received_at))) {
    throw new JournalError(`journal ${segmentName} line ${lineNumber} has an invalid received_at`);
  }
  return record;
}

function replayKey(originRealm, keyId, nonce) {
  return `${originRealm}\u0000${keyId}\u0000${nonce}`;
}

function fsyncDirectory(dir) {
  if (process.platform === "win32") return;
  let fd = null;
  try {
    fd = fs.openSync(dir, "r");
    fs.fsyncSync(fd);
  } catch {
    // Directory fsync is best-effort on platforms that do not support it.
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function readTailByte(file) {
  const fd = fs.openSync(file, "r");
  try {
    const size = fs.fstatSync(fd).size;
    if (size === 0) return null;
    const byte = Buffer.allocUnsafe(1);
    const read = fs.readSync(fd, byte, 0, 1, size - 1);
    if (read !== 1) throw new JournalError(`cannot read the tail of journal file ${path.basename(file)}`);
    return byte[0];
  } finally {
    fs.closeSync(fd);
  }
}

function truncateIncompleteTail(file) {
  const fd = fs.openSync(file, "r+");
  try {
    const size = fs.fstatSync(fd).size;
    let cut = 0;
    let position = size;
    while (position > 0) {
      const want = Math.min(TRUNCATE_CHUNK_BYTES, position);
      position -= want;
      // Backwards scan for the last complete line without reading the file into
      // memory: recovery of a long journal must not itself be the RSS spike.
      const chunk = Buffer.allocUnsafe(want);
      const read = fs.readSync(fd, chunk, 0, want, position);
      if (read <= 0) break;
      const newline = chunk.subarray(0, read).lastIndexOf(NEWLINE);
      if (newline >= 0) {
        cut = position + newline + 1;
        break;
      }
    }
    const truncated = size - cut;
    if (truncated <= 0) return 0;
    fs.ftruncateSync(fd, cut);
    fs.fsyncSync(fd);
    return truncated;
  } finally {
    fs.closeSync(fd);
  }
}

// Streams every complete line of `file` as a Buffer, in order, without ever
// holding more than one chunk (plus one line that straddles a chunk boundary).
// The caller is responsible for proving that the file ends with a newline
// (sealed) or truncating the incomplete tail first (active).
function forEachJournalLine(file, onLine) {
  const fd = fs.openSync(file, "r");
  const chunk = Buffer.allocUnsafe(READ_CHUNK_BYTES);
  let pending = null;
  let lineNumber = 0;
  let position = 0;
  try {
    for (;;) {
      const read = fs.readSync(fd, chunk, 0, chunk.length, position);
      if (read <= 0) break;
      position += read;
      let start = 0;
      for (let index = 0; index < read; index++) {
        if (chunk[index] !== NEWLINE) continue;
        const piece = chunk.subarray(start, index);
        const line = pending === null ? piece : Buffer.concat([pending, piece]);
        pending = null;
        lineNumber += 1;
        onLine(line, lineNumber);
        start = index + 1;
      }
      if (start < read) {
        const rest = Buffer.from(chunk.subarray(start, read));
        pending = pending === null ? rest : Buffer.concat([pending, rest]);
      }
    }
    if (pending !== null) {
      throw new JournalError(`journal file ${path.basename(file)} has an incomplete trailing line`);
    }
  } finally {
    fs.closeSync(fd);
  }
}

function segmentFileName(sequence) {
  return `${SEGMENT_PREFIX}${String(sequence).padStart(6, "0")}${SEGMENT_SUFFIX}`;
}

function scanJournalFiles(dir) {
  const sealed = [];
  let active = null;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile()) continue;
    if (entry.name === JOURNAL_FILE) {
      active = { name: entry.name, sequence: Number.MAX_SAFE_INTEGER, active: true };
      continue;
    }
    const match = SEGMENT_PATTERN.exec(entry.name);
    if (!match) continue;
    const sequence = Number(match[1]);
    if (!Number.isSafeInteger(sequence) || sequence < 1) continue;
    sealed.push({ name: entry.name, sequence, active: false });
  }
  sealed.sort((left, right) => left.sequence - right.sequence);
  return { sealed, active };
}

function noteReceivedAt(segment, receivedMs) {
  if (!Number.isFinite(receivedMs)) return;
  if (segment.oldestMs === null || receivedMs < segment.oldestMs) segment.oldestMs = receivedMs;
  if (segment.newestMs === null || receivedMs > segment.newestMs) segment.newestMs = receivedMs;
}

function rememberReplay(replay, record, nowMs, replayTtlMs, replayCapacity) {
  const receivedMs = Date.parse(record.received_at);
  if (nowMs - receivedMs > replayTtlMs) return;
  const key = replayKey(record.origin_realm, record.envelope.from.key_id, record.envelope.nonce);
  if (replay.has(key)) return;
  // Only the expiry is read from the cache. Keeping the received_at string here
  // would be harmless with a flat parser, but a parsed JSON string can be a slice
  // of the (2-3 KiB) journal line and would retain that line for every entry.
  replay.set(key, { expiresAt: receivedMs + replayTtlMs });
  if (replay.size > replayCapacity) {
    const oldest = replay.keys().next().value;
    replay.delete(oldest);
  }
}

// Validates and indexes one segment in a single streaming pass: dedup keys and
// the replay cache are filled in order (identical to the previous whole-file
// parse), segment aggregates are updated, and the parsed line is dropped.
function loadSegment(dir, meta, { keys, replay, nowMs, replayTtlMs, replayCapacity }) {
  const file = path.join(dir, meta.name);
  let size = fs.statSync(file).size;
  let truncatedBytes = 0;
  if (size > 0 && readTailByte(file) !== NEWLINE) {
    if (meta.active) {
      truncatedBytes = truncateIncompleteTail(file);
      size = fs.statSync(file).size;
    } else {
      // A sealed segment is only renamed after every line was fsynced. An
      // incomplete tail here means external damage or a failed rotation, not an
      // unacknowledged append; fail closed instead of silently rewriting it.
      throw new JournalError(`sealed journal segment ${meta.name} has an incomplete trailing line`);
    }
  }
  const segment = {
    name: meta.name,
    sequence: meta.sequence,
    active: meta.active,
    bytes: size,
    records: 0,
    oldestMs: null,
    newestMs: null,
  };
  if (size === 0) return { segment, truncatedBytes };
  forEachJournalLine(file, (line, lineNumber) => {
    if (line.length === 0) throw new JournalError(`journal ${meta.name} line ${lineNumber} is empty`);
    const record = parseRecord(line, lineNumber, meta.name);
    if (keys.has(record.key)) {
      throw new JournalError(`journal contains duplicate dedup key ${record.key}`);
    }
    // `record.key` is a short string the strict parser detaches from the line, so
    // storing it cannot pin the record body. (A slice here would keep whole
    // 2-3 KiB lines alive for every retained key; journal-memory.test.mjs guards it.)
    keys.add(record.key);
    rememberReplay(replay, record, nowMs, replayTtlMs, replayCapacity);
    segment.records += 1;
    noteReceivedAt(segment, Date.parse(record.received_at));
  });
  return { segment, truncatedBytes };
}

// Retention planning only needs per-record ages when the age cutoff falls
// *inside* a segment's received_at range. The aggregates make the common case
// (nothing expired) O(1), so a ready line on a large journal does not re-read it.
function partitionSegmentByCutoff(dir, segment, cutoffMs) {
  let expired = 0;
  let keptBytes = 0;
  forEachJournalLine(path.join(dir, segment.name), (line, lineNumber) => {
    if (line.length === 0) throw new JournalError(`journal ${segment.name} line ${lineNumber} is empty`);
    const record = parseRecord(line, lineNumber, segment.name);
    if (Date.parse(record.received_at) >= cutoffMs) keptBytes += line.length + 1;
    else expired += 1;
  });
  return { expired, keptBytes };
}

function isoOf(ms) {
  return ms === null ? null : new Date(ms).toISOString();
}

function compactSegmentInfo(plan) {
  return {
    name: plan.segment.name,
    active: plan.segment.active,
    bytes_before: plan.segment.bytes,
    bytes_after: plan.compactedBytes,
    records_before: plan.segment.records,
    records_after: plan.keptRecords,
    expired_records: plan.expiredRecords,
  };
}

function deleteSegmentInfo(plan, reason) {
  return {
    name: plan.segment.name,
    bytes: plan.segment.bytes,
    records: plan.segment.records,
    oldest_received_at: isoOf(plan.segment.oldestMs),
    newest_received_at: isoOf(plan.segment.newestMs),
    reason,
  };
}

function writeAllSync(fd, buffer) {
  let offset = 0;
  while (offset < buffer.length) {
    offset += fs.writeSync(fd, buffer, offset, buffer.length - offset);
  }
}

// Compaction streams the source segment and writes the kept lines verbatim, so
// the on-disk record bytes are preserved exactly. It never holds the segment in
// memory (the merge copy of a long journal is the second place the old code paid
// for every record in RAM).
function writeCompactionSegment(dir, target, cutoffMs) {
  const source = path.join(dir, target.segment.name);
  const temporary = path.join(
    dir,
    `${target.segment.name}.compact-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`
  );
  const out = fs.openSync(temporary, "wx", 0o600);
  let bytes = 0;
  try {
    forEachJournalLine(source, (line, lineNumber) => {
      if (line.length === 0) throw new JournalError(`journal ${target.segment.name} line ${lineNumber} is empty`);
      const record = parseRecord(line, lineNumber, target.segment.name);
      if (Date.parse(record.received_at) < cutoffMs) return;
      writeAllSync(out, line);
      writeAllSync(out, NEWLINE_BYTES);
      bytes += line.length + 1;
    });
    fs.fsyncSync(out);
  } catch (err) {
    try {
      fs.closeSync(out);
    } catch {
      // ignore
    }
    try {
      fs.rmSync(temporary, { force: true });
    } catch {
      // ignore
    }
    throw err;
  }
  fs.closeSync(out);
  try {
    fs.renameSync(temporary, source);
  } catch (err) {
    try {
      fs.rmSync(temporary, { force: true });
    } catch {
      // ignore
    }
    throw err;
  }
  fsyncDirectory(dir);
  return { bytes };
}

function emptyActiveSegment() {
  return {
    name: JOURNAL_FILE,
    sequence: Number.MAX_SAFE_INTEGER,
    active: true,
    bytes: 0,
    records: 0,
    oldestMs: null,
    newestMs: null,
  };
}

export class Journal {
  constructor(dir, segments, options) {
    this.dir = dir;
    this.file = path.join(dir, JOURNAL_FILE);
    this.policy = options.policy;
    this.segments = segments;
    this.keys = options.keys;
    this.replay = options.replay;
    this.recordCount = options.records;
    this.recovery = options.recovery;
    this.replayTtlMs = options.replayTtlMs;
    this.replayCapacity = options.replayCapacity;
    this.nextSequence = options.nextSequence;
    this.rotationError = null;
    this.lastMaintenance = null;
    // Lazily allocated; only the append path uses it.
    this.writeScratch = null;
  }

  static open(
    dir,
    {
      replayTtlMs = DEFAULT_REPLAY_TTL_MS,
      replayCapacity = DEFAULT_REPLAY_CAPACITY,
      now = new Date(),
      policy = null,
    } = {}
  ) {
    if (typeof dir !== "string" || dir.length === 0) {
      throw new JournalError("transport state directory is required");
    }
    let resolvedPolicy;
    try {
      resolvedPolicy = normalizeJournalPolicy(policy ?? defaultJournalPolicy());
    } catch (err) {
      if (err instanceof JournalPolicyError) throw err;
      throw new JournalPolicyError(`invalid journal policy: ${err.message}`);
    }
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const found = scanJournalFiles(dir);
    const discovered = [...found.sealed, ...(found.active === null ? [] : [found.active])];
    const segments = [];
    const keys = new Set();
    const replay = new Map();
    const nowMs = now.getTime();
    let truncatedBytes = 0;
    let records = 0;
    for (const meta of discovered) {
      const loaded = loadSegment(dir, meta, {
        keys,
        replay,
        nowMs,
        replayTtlMs,
        replayCapacity,
      });
      truncatedBytes += loaded.truncatedBytes;
      segments.push(loaded.segment);
      records += loaded.segment.records;
    }
    if (found.active === null) segments.push(emptyActiveSegment());
    if (discovered.length === 0) fsyncDirectory(dir);

    let nextSequence = 1;
    for (const segment of segments) {
      if (!segment.active) nextSequence = Math.max(nextSequence, segment.sequence + 1);
    }
    return new Journal(dir, segments, {
      policy: resolvedPolicy,
      keys,
      replay,
      records,
      recovery: { truncated_bytes: truncatedBytes, records },
      replayTtlMs,
      replayCapacity,
      nextSequence,
    });
  }

  get size() {
    return this.recordCount;
  }

  has(originRealm, msgId) {
    return this.keys.has(`${originRealm}:${msgId}`);
  }

  isReplay(originRealm, keyId, nonce, now = new Date()) {
    const key = replayKey(originRealm, keyId, nonce);
    const entry = this.replay.get(key);
    if (!entry) return false;
    if (entry.expiresAt <= now.getTime()) {
      this.replay.delete(key);
      return false;
    }
    return true;
  }

  activeSegment() {
    for (let index = this.segments.length - 1; index >= 0; index--) {
      if (this.segments[index].active) return this.segments[index];
    }
    throw new JournalError("journal has no active segment");
  }

  // Returns true when the active file was sealed. Rotation failure is reported
  // in `summary().rotation_error` but never fails the append: the record stays
  // in the active file and remains durable.
  rotate() {
    const active = this.activeSegment();
    if (active.bytes <= 0) return false;
    let sequence = this.nextSequence;
    let name = segmentFileName(sequence);
    while (fs.existsSync(path.join(this.dir, name))) {
      sequence += 1;
      if (sequence > MAX_SEGMENT_SEQUENCE) {
        this.rotationError = {
          at: new Date().toISOString(),
          message: "no free journal segment sequence number",
        };
        return false;
      }
      name = segmentFileName(sequence);
    }
    try {
      const size = active.bytes;
      fs.renameSync(this.file, path.join(this.dir, name));
      fsyncDirectory(this.dir);
      active.name = name;
      active.sequence = sequence;
      active.active = false;
      active.bytes = size;
      this.segments.push(emptyActiveSegment());
      this.nextSequence = sequence + 1;
      this.rotationError = null;
      return true;
    } catch (err) {
      this.rotationError = { at: new Date().toISOString(), message: err.message };
      return false;
    }
  }

  // Returns {duplicate:true} without writing when the dedup key is already
  // present, {replay:true} when the nonce was already accepted under a different
  // message id, or appends one record and returns {duplicate:false, bytes}.
  // The append is fsynced before this call returns; only then may the caller
  // send an ack. No record body is retained after this call.
  accept({
    originRealm,
    msgId,
    keyId,
    nonce,
    envelope,
    receivedAt = new Date().toISOString(),
    now = new Date(),
    replayTtlMs = this.replayTtlMs,
    replayCapacity = this.replayCapacity,
  }) {
    const key = `${originRealm}:${msgId}`;
    if (this.keys.has(key)) return { duplicate: true };
    if (this.isReplay(originRealm, keyId, nonce, now)) return { duplicate: false, replay: true };

    const record = {
      v: 0,
      type: "accepted",
      key,
      msg_id: msgId,
      origin_realm: originRealm,
      received_at: receivedAt,
      envelope,
    };
    const line = `${JSON.stringify(record)}\n`;
    const lineBytes = Buffer.byteLength(line, "utf8");
    let active = this.activeSegment();
    if (active.bytes > 0 && active.bytes + lineBytes > this.policy.segment_max_bytes) {
      this.rotate();
      active = this.activeSegment();
    }
    // Encode the exact line into a reused buffer and write the buffer: same bytes
    // as the old `writeFileSync(fd, line)`, without one fresh Buffer allocation per
    // record. `writeAllSync` retries short writes; fsync still happens before the
    // caller may ack, and a throw leaves no ack.
    let scratch = this.writeScratch;
    if (scratch === null || scratch.length < lineBytes) {
      let size = scratch === null ? APPEND_SCRATCH_BYTES : scratch.length;
      while (size < lineBytes) size *= 2;
      scratch = Buffer.allocUnsafe(size);
      this.writeScratch = scratch;
    }
    const encoded = scratch.write(line, 0, "utf8");
    if (encoded !== lineBytes) {
      throw new JournalError("journal append line did not fit the write buffer");
    }
    const fd = fs.openSync(this.file, "a", 0o600);
    try {
      writeAllSync(fd, scratch.subarray(0, lineBytes));
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    active.bytes += lineBytes;
    active.records += 1;
    noteReceivedAt(active, Date.parse(receivedAt));
    this.recordCount += 1;
    this.keys.add(key);

    const replayKeyValue = replayKey(originRealm, keyId, nonce);
    this.replay.set(replayKeyValue, {
      expiresAt: now.getTime() + replayTtlMs,
    });
    while (this.replay.size > replayCapacity) {
      const oldest = this.replay.keys().next().value;
      this.replay.delete(oldest);
    }
    return { duplicate: false, bytes: lineBytes };
  }

  // Reads the retained bodies from disk in journal order. This is the only path
  // (with retention) that materialises records; callers are CLIs (`transport-spool`,
  // quickstart), never the serve/append hot path.
  list() {
    const items = [];
    for (const segment of this.segments) {
      // An empty active segment may not exist on disk yet (open creates the
      // directory, not the file); it has no records to read.
      if (segment.bytes === 0) continue;
      forEachJournalLine(path.join(this.dir, segment.name), (line, lineNumber) => {
        if (line.length === 0) throw new JournalError(`journal ${segment.name} line ${lineNumber} is empty`);
        const record = parseRecord(line, lineNumber, segment.name);
        items.push({
          msg_id: record.msg_id,
          origin_realm: record.origin_realm,
          received_at: record.received_at,
          envelope: record.envelope,
        });
      });
    }
    return items;
  }

  segmentInventory() {
    return this.segments.map((segment) => ({
      name: segment.name,
      sequence: segment.active ? null : segment.sequence,
      active: segment.active,
      bytes: segment.bytes,
      records: segment.records,
      oldest_received_at: isoOf(segment.oldestMs),
      newest_received_at: isoOf(segment.newestMs),
    }));
  }

  #planRetention(now) {
    const retention = this.policy.retention;
    const ageEnabled = retention.max_age_days > 0;
    const sizeEnabled = retention.max_total_bytes > 0;
    const cutoffMs = ageEnabled ? now.getTime() - retention.max_age_days * DAY_MS : null;
    const cutoff = cutoffMs === null ? null : new Date(cutoffMs).toISOString();

    const plans = this.segments.map((segment) => {
      let expiredRecords = 0;
      let keptRecords = segment.records;
      let compactedBytes = segment.bytes;
      if (ageEnabled && segment.records > 0 && segment.oldestMs !== null && segment.oldestMs < cutoffMs) {
        if (segment.newestMs !== null && segment.newestMs < cutoffMs) {
          expiredRecords = segment.records;
          keptRecords = 0;
          compactedBytes = 0;
        } else {
          const partition = partitionSegmentByCutoff(this.dir, segment, cutoffMs);
          expiredRecords = partition.expired;
          keptRecords = segment.records - partition.expired;
          compactedBytes = partition.keptBytes;
        }
      }
      return {
        segment,
        expiredRecords,
        keptRecords,
        compactedBytes,
        projectedBytes: compactedBytes,
      };
    });
    const activePlan = plans.find((plan) => plan.segment.active);
    const deleteTargets = [];
    const remaining = [];
    for (const plan of plans) {
      if (plan.segment.active) continue;
      if (ageEnabled && plan.segment.records > 0 && plan.keptRecords === 0) {
        deleteTargets.push({ plan, reason: "retention_age" });
      } else {
        remaining.push(plan);
      }
    }
    remaining.sort((left, right) => left.segment.sequence - right.segment.sequence);

    let projectedBytes =
      activePlan.projectedBytes + remaining.reduce((total, plan) => total + plan.projectedBytes, 0);
    let projectedRecords =
      activePlan.keptRecords + remaining.reduce((total, plan) => total + plan.keptRecords, 0);
    if (sizeEnabled) {
      while (projectedBytes > retention.max_total_bytes && remaining.length > 0) {
        const victim = remaining.shift();
        deleteTargets.push({ plan: victim, reason: "retention_size" });
        projectedBytes -= victim.projectedBytes;
        projectedRecords -= victim.keptRecords;
      }
    }

    const compactionTargets = [];
    if (activePlan.expiredRecords > 0) compactionTargets.push(activePlan);
    for (const plan of remaining) {
      if (plan.expiredRecords > 0) compactionTargets.push(plan);
    }

    let totalBytes = 0;
    let activeBytes = 0;
    for (const plan of plans) {
      totalBytes += plan.segment.bytes;
      if (plan.segment.active) activeBytes += plan.segment.bytes;
    }
    const overCap = sizeEnabled && projectedBytes > retention.max_total_bytes;
    const publicPlan = {
      enabled: ageEnabled || sizeEnabled,
      max_age_days: retention.max_age_days,
      max_total_bytes: retention.max_total_bytes,
      cutoff,
      totals: {
        segments: this.segments.length,
        bytes: totalBytes,
        records: this.recordCount,
        active_bytes: activeBytes,
        sealed_bytes: totalBytes - activeBytes,
        projected_bytes: projectedBytes,
        projected_records: projectedRecords,
      },
      deletes: deleteTargets.map((target) => deleteSegmentInfo(target.plan, target.reason)),
      compactions: compactionTargets.map(compactSegmentInfo),
      over_cap: overCap,
      over_cap_bytes: overCap ? projectedBytes - retention.max_total_bytes : 0,
    };
    return { publicPlan, deleteTargets, compactionTargets, cutoffMs };
  }

  retentionPlan(now = new Date()) {
    return this.#planRetention(now).publicPlan;
  }

  #reload(now) {
    const fresh = Journal.open(this.dir, {
      replayTtlMs: this.replayTtlMs,
      replayCapacity: this.replayCapacity,
      now,
      policy: this.policy,
    });
    this.segments = fresh.segments;
    this.keys = fresh.keys;
    this.replay = fresh.replay;
    this.recordCount = fresh.recordCount;
    this.recovery = fresh.recovery;
    this.nextSequence = fresh.nextSequence;
  }

  maintain({ apply = false, now = new Date() } = {}) {
    const planned = this.#planRetention(now);
    const report = {
      ok: true,
      dry_run: !apply,
      ...planned.publicPlan,
      applied: {
        deleted: [],
        compacted: [],
        errors: [],
        reloaded: false,
      },
    };
    if (!apply) return report;

    let mutated = false;
    for (const target of planned.deleteTargets) {
      const info = deleteSegmentInfo(target.plan, target.reason);
      try {
        fs.rmSync(path.join(this.dir, target.plan.segment.name));
        mutated = true;
        report.applied.deleted.push(info);
      } catch (err) {
        report.ok = false;
        report.applied.errors.push({
          operation: "delete",
          name: target.plan.segment.name,
          message: err.message,
        });
      }
    }
    if (report.applied.deleted.length > 0) fsyncDirectory(this.dir);

    for (const target of planned.compactionTargets) {
      try {
        const result = writeCompactionSegment(this.dir, target, planned.cutoffMs);
        mutated = true;
        report.applied.compacted.push({ ...compactSegmentInfo(target), bytes_after: result.bytes });
      } catch (err) {
        report.ok = false;
        report.applied.errors.push({
          operation: "compact",
          name: target.segment.name,
          message: err.message,
        });
      }
    }

    if (mutated) {
      try {
        this.#reload(now);
        report.applied.reloaded = true;
      } catch (err) {
        report.ok = false;
        report.applied.errors.push({ operation: "reload", name: this.dir, message: err.message });
      }
    }
    this.lastMaintenance = report;
    return report;
  }

  summary(now = new Date()) {
    const hasRetention = journalPolicyHasRetention(this.policy);
    return {
      truncated_bytes: this.recovery.truncated_bytes,
      records: this.recordCount,
      segments: this.segmentInventory(),
      policy: this.policy,
      retention: hasRetention ? this.retentionPlan(now) : null,
      rotation_error: this.rotationError,
      last_maintenance: this.lastMaintenance,
    };
  }
}
