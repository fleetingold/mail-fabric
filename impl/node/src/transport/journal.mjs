// Durable transport journal: one fsynced append per accepted envelope. The same
// line carries the dedup key and the spooled envelope, so "dedup written" and
// "message persisted" cannot diverge (frozen protocol §8.1.2 asks for the same
// transaction before delivery; a single append-only record is the minimal
// implementation of that requirement).
//
// Crash recovery: the journal is an append-only newline-delimited file. A
// complete line is only ever written with one write and fsynced before an ack
// is sent. If a crash leaves an incomplete trailing line, that line was never a
// committed/acknowledged record; startup truncates just that tail (and fsyncs)
// and continues. A malformed complete line remains fail-closed. Recovery is
// reported in `recovery.truncated_bytes` for evidence.
//
// The replay cache is rebuilt from the durable journal on startup, so the
// 24 h `(realm, key_id, nonce)` cache survives a crash as well; it does not need
// a second fsync on the hot path.
//
// This is a test/P2 slice: no rotation, no retention policy, no compaction. The
// state directory is supplied by the caller and never points at mailbox data.

import fs from "node:fs";
import path from "node:path";
import { parseStrictJson } from "./strict-json.mjs";

export const JOURNAL_FILE = "transport-journal.jsonl";
export const DEFAULT_REPLAY_TTL_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_REPLAY_CAPACITY = 10000;

export class JournalError extends Error {
  constructor(message) {
    super(message);
    this.name = "JournalError";
    this.code = "E_INTERNAL";
  }
}

function parseRecord(line, lineNumber) {
  let record;
  try {
    record = parseStrictJson(Buffer.from(line, "utf8"), { requireObject: true });
  } catch (err) {
    throw new JournalError(`journal line ${lineNumber} is corrupt: ${err.message}`);
  }
  if (record.v !== 0 || record.type !== "accepted") {
    throw new JournalError(`journal line ${lineNumber} has an unsupported record type`);
  }
  if (typeof record.key !== "string" || typeof record.msg_id !== "string" || typeof record.origin_realm !== "string") {
    throw new JournalError(`journal line ${lineNumber} is missing dedup fields`);
  }
  if (record.key !== `${record.origin_realm}:${record.msg_id}`) {
    throw new JournalError(`journal line ${lineNumber} has a mismatched dedup key`);
  }
  if (!record.envelope || typeof record.envelope !== "object" || Array.isArray(record.envelope)) {
    throw new JournalError(`journal line ${lineNumber} is missing the envelope`);
  }
  const envelope = record.envelope;
  if (envelope.id !== record.msg_id) {
    throw new JournalError(`journal line ${lineNumber} has an envelope id that does not match msg_id`);
  }
  if (!envelope.from || typeof envelope.from !== "object" || envelope.from.realm !== record.origin_realm) {
    throw new JournalError(`journal line ${lineNumber} has an envelope realm that does not match origin_realm`);
  }
  if (typeof envelope.from.key_id !== "string" || typeof envelope.nonce !== "string") {
    throw new JournalError(`journal line ${lineNumber} is missing replay fields`);
  }
  if (typeof record.received_at !== "string" || Number.isNaN(Date.parse(record.received_at))) {
    throw new JournalError(`journal line ${lineNumber} has an invalid received_at`);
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
  let cut = data.lastIndexOf(0x0a) + 1;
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

export class Journal {
  constructor(dir, records, { replay = new Map(), recovery = null, replayTtlMs, replayCapacity } = {}) {
    this.dir = dir;
    this.file = path.join(dir, JOURNAL_FILE);
    this.records = records;
    this.keys = new Set(records.map((record) => record.key));
    this.replay = replay;
    this.recovery = recovery ?? { truncated_bytes: 0, records: records.length };
    this.replayTtlMs = replayTtlMs;
    this.replayCapacity = replayCapacity;
  }

  static open(
    dir,
    {
      replayTtlMs = DEFAULT_REPLAY_TTL_MS,
      replayCapacity = DEFAULT_REPLAY_CAPACITY,
      now = new Date(),
    } = {}
  ) {
    if (typeof dir !== "string" || dir.length === 0) {
      throw new JournalError("transport state directory is required");
    }
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = path.join(dir, JOURNAL_FILE);
    const records = [];
    let truncatedBytes = 0;
    const existed = fs.existsSync(file);
    if (existed) {
      truncatedBytes = truncateIncompleteTail(file);
      const text = fs.readFileSync(file, "utf8");
      const lines = text.split("\n");
      if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
      for (let i = 0; i < lines.length; i++) {
        records.push(parseRecord(lines[i], i + 1));
      }
      const seen = new Set();
      for (const record of records) {
        if (seen.has(record.key)) {
          throw new JournalError(`journal contains duplicate dedup key ${record.key}`);
        }
        seen.add(record.key);
      }
    }
    if (!existed) fsyncDirectory(dir);

    // Rebuild the bounded replay cache from durable records.
    const replay = new Map();
    const nowMs = now.getTime();
    for (const record of records) {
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

    const journal = new Journal(dir, records, {
      replay,
      recovery: { truncated_bytes: truncatedBytes, records: records.length },
      replayTtlMs,
      replayCapacity,
    });
    return journal;
  }

  get size() {
    return this.records.length;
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
    const fd = fs.openSync(this.file, "a", 0o600);
    try {
      fs.writeFileSync(fd, line, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    this.records.push(record);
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
    return { duplicate: false, bytes: Buffer.byteLength(line, "utf8") };
  }

  list() {
    return this.records.map((record) => ({
      msg_id: record.msg_id,
      origin_realm: record.origin_realm,
      received_at: record.received_at,
      envelope: record.envelope,
    }));
  }
}
