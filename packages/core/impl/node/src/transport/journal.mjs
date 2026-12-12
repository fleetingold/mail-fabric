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
// Retention/compaction is explicit storage policy (`journal-policy.mjs`):
// maintenance is dry-run unless applied (`--apply`, or `apply_on_open` in the
// policy). It never touches an uncommitted active tail, never deletes the active
// file, and deletes/rewrites only sealed segments (or compacts the active file
// in place when all of its records are past the age cutoff). A malformed or
// incomplete sealed segment is fail-closed: it is evidence of damage, not a
// candidate for cleanup.
//
// Crash recovery: a complete line is only ever written with one write and
// fsynced before an ack is sent. If a crash leaves an incomplete trailing line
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
    record = parseStrictJson(Buffer.from(line, "utf8"), { requireObject: true });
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

function truncateIncompleteTail(file) {
  const data = fs.readFileSync(file);
  if (data.length === 0 || data[data.length - 1] === 0x0a) return 0;
  const cut = data.lastIndexOf(0x0a) + 1;
  const truncated = data.length - cut;
  const fd = fs.openSync(file, "r+");
  try {
    fs.ftruncateSync(fd, cut);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return truncated;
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

function readSegment(dir, meta) {
  const file = path.join(dir, meta.name);
  let data = fs.readFileSync(file);
  let truncatedBytes = 0;
  if (data.length > 0 && data[data.length - 1] !== 0x0a) {
    if (meta.active) {
      truncatedBytes = truncateIncompleteTail(file);
      data = fs.readFileSync(file);
    } else {
      // A sealed segment is only renamed after every line was fsynced. An
      // incomplete tail here means external damage or a failed rotation, not an
      // unacknowledged append; fail closed instead of silently rewriting it.
      throw new JournalError(`sealed journal segment ${meta.name} has an incomplete trailing line`);
    }
  }
  const entries = [];
  if (data.length > 0) {
    const lines = data.toString("utf8").split("\n");
    if (lines[lines.length - 1] === "") lines.pop();
    for (let index = 0; index < lines.length; index++) {
      const line = lines[index];
      if (line === "") {
        throw new JournalError(`journal ${meta.name} line ${index + 1} is empty`);
      }
      entries.push({ record: parseRecord(line, index + 1, meta.name), line });
    }
  }
  return {
    segment: {
      name: meta.name,
      sequence: meta.sequence,
      active: meta.active,
      bytes: data.length,
      entries,
    },
    truncatedBytes,
  };
}

function buildReplay(entries, replayTtlMs, replayCapacity, now) {
  const replay = new Map();
  const nowMs = now.getTime();
  for (const entry of entries) {
    const record = entry.record;
    const receivedMs = Date.parse(record.received_at);
    if (nowMs - receivedMs > replayTtlMs) continue;
    const key = replayKey(record.origin_realm, record.envelope.from.key_id, record.envelope.nonce);
    if (replay.has(key)) continue;
    replay.set(key, { expiresAt: receivedMs + replayTtlMs, receivedAt: record.received_at });
    if (replay.size > replayCapacity) {
      const oldest = replay.keys().next().value;
      replay.delete(oldest);
    }
  }
  return replay;
}

function timingOf(entries) {
  let oldestMs = null;
  let newestMs = null;
  for (const entry of entries) {
    const ms = Date.parse(entry.record.received_at);
    if (oldestMs === null || ms < oldestMs) oldestMs = ms;
    if (newestMs === null || ms > newestMs) newestMs = ms;
  }
  return {
    oldest: oldestMs === null ? null : new Date(oldestMs).toISOString(),
    newest: newestMs === null ? null : new Date(newestMs).toISOString(),
  };
}

function compactSegmentInfo(plan) {
  return {
    name: plan.segment.name,
    active: plan.segment.active,
    bytes_before: plan.segment.bytes,
    bytes_after: plan.compactedBytes,
    records_before: plan.segment.entries.length,
    records_after: plan.kept.length,
    expired_records: plan.expiredRecords,
  };
}

function deleteSegmentInfo(plan, reason) {
  const timing = timingOf(plan.segment.entries);
  return {
    name: plan.segment.name,
    bytes: plan.segment.bytes,
    records: plan.segment.entries.length,
    oldest_received_at: timing.oldest,
    newest_received_at: timing.newest,
    reason,
  };
}

function writeCompactionSegment(dir, target) {
  const file = path.join(dir, target.segment.name);
  const temporary = path.join(
    dir,
    `${target.segment.name}.compact-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`
  );
  const fd = fs.openSync(temporary, "wx", 0o600);
  try {
    for (const entry of target.kept) fs.writeFileSync(fd, `${entry.line}\n`, "utf8");
    fs.fsyncSync(fd);
  } catch (err) {
    try {
      fs.closeSync(fd);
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
  fs.closeSync(fd);
  try {
    fs.renameSync(temporary, file);
  } catch (err) {
    try {
      fs.rmSync(temporary, { force: true });
    } catch {
      // ignore
    }
    throw err;
  }
  fsyncDirectory(dir);
  return target.compactedBytes;
}

export class Journal {
  constructor(dir, segments, entries, options) {
    this.dir = dir;
    this.file = path.join(dir, JOURNAL_FILE);
    this.policy = options.policy;
    this.segments = segments;
    this.entries = entries;
    this.keys = options.keys;
    this.replay = options.replay;
    this.recovery = options.recovery;
    this.replayTtlMs = options.replayTtlMs;
    this.replayCapacity = options.replayCapacity;
    this.nextSequence = options.nextSequence;
    this.rotationError = null;
    this.lastMaintenance = null;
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
    const entries = [];
    let truncatedBytes = 0;
    for (const meta of discovered) {
      const loaded = readSegment(dir, meta);
      truncatedBytes += loaded.truncatedBytes;
      segments.push(loaded.segment);
      entries.push(...loaded.segment.entries);
    }
    if (found.active === null) {
      segments.push({
        name: JOURNAL_FILE,
        sequence: Number.MAX_SAFE_INTEGER,
        active: true,
        bytes: 0,
        entries: [],
      });
    }
    if (discovered.length === 0) fsyncDirectory(dir);

    const keys = new Set();
    for (const entry of entries) {
      if (keys.has(entry.record.key)) {
        throw new JournalError(`journal contains duplicate dedup key ${entry.record.key}`);
      }
      keys.add(entry.record.key);
    }
    let nextSequence = 1;
    for (const segment of segments) {
      if (!segment.active) nextSequence = Math.max(nextSequence, segment.sequence + 1);
    }
    const replay = buildReplay(entries, replayTtlMs, replayCapacity, now);
    return new Journal(dir, segments, entries, {
      policy: resolvedPolicy,
      keys,
      replay,
      recovery: { truncated_bytes: truncatedBytes, records: entries.length },
      replayTtlMs,
      replayCapacity,
      nextSequence,
    });
  }

  get size() {
    return this.entries.length;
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
      fs.renameSync(this.file, path.join(this.dir, name));
      fsyncDirectory(this.dir);
      const size = fs.statSync(path.join(this.dir, name)).size;
      active.name = name;
      active.sequence = sequence;
      active.active = false;
      active.bytes = size;
      this.segments.push({
        name: JOURNAL_FILE,
        sequence: Number.MAX_SAFE_INTEGER,
        active: true,
        bytes: 0,
        entries: [],
      });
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
  // send an ack.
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
    const fd = fs.openSync(this.file, "a", 0o600);
    try {
      fs.writeFileSync(fd, line, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    const entry = { record, line: line.slice(0, -1) };
    active.entries.push(entry);
    active.bytes += lineBytes;
    this.entries.push(entry);
    this.keys.add(key);

    const replayKeyValue = replayKey(originRealm, keyId, nonce);
    this.replay.set(replayKeyValue, {
      expiresAt: now.getTime() + replayTtlMs,
      receivedAt,
    });
    while (this.replay.size > replayCapacity) {
      const oldest = this.replay.keys().next().value;
      this.replay.delete(oldest);
    }
    return { duplicate: false, bytes: lineBytes };
  }

  list() {
    return this.entries.map((entry) => ({
      msg_id: entry.record.msg_id,
      origin_realm: entry.record.origin_realm,
      received_at: entry.record.received_at,
      envelope: entry.record.envelope,
    }));
  }

  segmentInventory() {
    return this.segments.map((segment) => {
      const timing = timingOf(segment.entries);
      return {
        name: segment.name,
        sequence: segment.active ? null : segment.sequence,
        active: segment.active,
        bytes: segment.bytes,
        records: segment.entries.length,
        oldest_received_at: timing.oldest,
        newest_received_at: timing.newest,
      };
    });
  }

  #planRetention(now) {
    const retention = this.policy.retention;
    const ageEnabled = retention.max_age_days > 0;
    const sizeEnabled = retention.max_total_bytes > 0;
    const cutoffMs = ageEnabled ? now.getTime() - retention.max_age_days * DAY_MS : null;
    const cutoff = cutoffMs === null ? null : new Date(cutoffMs).toISOString();

    const plans = this.segments.map((segment) => {
      let kept = segment.entries;
      if (cutoffMs !== null) {
        kept = segment.entries.filter((entry) => Date.parse(entry.record.received_at) >= cutoffMs);
      }
      let compactedBytes = segment.bytes;
      if (kept.length !== segment.entries.length) {
        compactedBytes = 0;
        for (const entry of kept) compactedBytes += Buffer.byteLength(entry.line, "utf8") + 1;
      }
      return {
        segment,
        kept,
        expiredRecords: segment.entries.length - kept.length,
        compactedBytes,
        projectedBytes: kept.length === segment.entries.length ? segment.bytes : compactedBytes,
      };
    });
    const activePlan = plans.find((plan) => plan.segment.active);
    const deleteTargets = [];
    const remaining = [];
    for (const plan of plans) {
      if (plan.segment.active) continue;
      if (ageEnabled && plan.segment.entries.length > 0 && plan.kept.length === 0) {
        deleteTargets.push({ plan, reason: "retention_age" });
      } else {
        remaining.push(plan);
      }
    }
    remaining.sort((left, right) => left.segment.sequence - right.segment.sequence);

    let projectedBytes =
      activePlan.projectedBytes + remaining.reduce((total, plan) => total + plan.projectedBytes, 0);
    let projectedRecords =
      activePlan.kept.length + remaining.reduce((total, plan) => total + plan.kept.length, 0);
    if (sizeEnabled) {
      while (projectedBytes > retention.max_total_bytes && remaining.length > 0) {
        const victim = remaining.shift();
        deleteTargets.push({ plan: victim, reason: "retention_size" });
        projectedBytes -= victim.projectedBytes;
        projectedRecords -= victim.kept.length;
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
        records: this.entries.length,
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
    return { publicPlan, deleteTargets, compactionTargets };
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
    this.entries = fresh.entries;
    this.keys = fresh.keys;
    this.replay = fresh.replay;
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
        const bytesAfter = writeCompactionSegment(this.dir, target);
        mutated = true;
        report.applied.compacted.push({ ...compactSegmentInfo(target), bytes_after: bytesAfter });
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
      records: this.entries.length,
      segments: this.segmentInventory(),
      policy: this.policy,
      retention: hasRetention ? this.retentionPlan(now) : null,
      rotation_error: this.rotationError,
      last_maintenance: this.lastMaintenance,
    };
  }
}
