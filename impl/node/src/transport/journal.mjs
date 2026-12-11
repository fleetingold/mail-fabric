// Durable transport journal: one fsynced append per accepted envelope. The same
// line carries the dedup key and the spooled envelope, so "dedup written" and
// "message persisted" cannot diverge (frozen protocol §8.1.2 asks for the same
// transaction before delivery; a single append-only record is the minimal
// implementation of that requirement).
//
// This is a test/P2 slice: no rotation, no retention policy, no compaction. The
// state directory is supplied by the caller and never points at mailbox data.

import fs from "node:fs";
import path from "node:path";

export const JOURNAL_FILE = "transport-journal.jsonl";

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
    record = JSON.parse(line);
  } catch (err) {
    throw new JournalError(`journal line ${lineNumber} is corrupt: ${err.message}`);
  }
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    throw new JournalError(`journal line ${lineNumber} is not an object`);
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
  return record;
}

export class Journal {
  constructor(dir, records) {
    this.dir = dir;
    this.file = path.join(dir, JOURNAL_FILE);
    this.records = records;
    this.keys = new Set(records.map((record) => record.key));
  }

  static open(dir) {
    if (typeof dir !== "string" || dir.length === 0) {
      throw new JournalError("transport state directory is required");
    }
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const file = path.join(dir, JOURNAL_FILE);
    const records = [];
    if (fs.existsSync(file)) {
      const text = fs.readFileSync(file, "utf8");
      // A trailing partial line means a crash during append. Fail closed rather
      // than guessing whether the record was accepted (protocol §8.1.5).
      if (text.length > 0 && !text.endsWith("\n")) {
        throw new JournalError("journal has an incomplete trailing record; refusing to guess");
      }
      const lines = text.split("\n");
      if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
      for (let i = 0; i < lines.length; i++) {
        const record = parseRecord(lines[i], i + 1);
        records.push(record);
      }
      const seen = new Set();
      for (const record of records) {
        if (seen.has(record.key)) {
          throw new JournalError(`journal contains duplicate dedup key ${record.key}`);
        }
        seen.add(record.key);
      }
    }
    return new Journal(dir, records);
  }

  get size() {
    return this.records.length;
  }

  has(originRealm, msgId) {
    return this.keys.has(`${originRealm}:${msgId}`);
  }

  // Returns {duplicate:true} without writing when the key is already present, or
  // appends one record and returns {duplicate:false, bytes}. The append is
  // fsynced before this call returns; only then may the caller send an ack.
  accept(originRealm, msgId, envelope, receivedAt = new Date().toISOString()) {
    const key = `${originRealm}:${msgId}`;
    if (this.keys.has(key)) return { duplicate: true };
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
