// Incremental journal byte/record counter.
//
// A soak cannot call `transport-spool` every 10 s: the CLI parses the whole
// journal into JSON, so the cost is linear in retained records (and at 100 msg/s
// for 30 min that is a >500 MB parse per sample). The journal is append-only in
// steady state, so this counter remembers a byte offset per segment file and only
// reads the bytes appended since the previous sample.
//
// Rotation renames the active file and starts a new empty one. The new sealed file
// is read once from zero and the emptied active file is reset to zero, so the record
// total stays exact and no line is counted twice. A non-empty file that shrank is a
// different event — open-time tail truncation or a rewrite — and is counted as a
// `rescan` so the report can tell rotation apart from recovery. A removed segment
// (retention apply) is dropped and listed under `removed`.

import fs from "node:fs";
import path from "node:path";

export const ACTIVE_JOURNAL = "transport-journal.jsonl";
export const JOURNAL_RE = /^transport-journal(?:\.(\d+))?\.jsonl$/;
const SCAN_ATTEMPTS = 8;
const TRANSIENT_SCAN_CODES = new Set(["ENOENT", "EPERM", "EACCES", "EBUSY"]);

function countNewlines(buffer) {
  let count = 0;
  for (let index = 0; index < buffer.length; index += 1) {
    if (buffer[index] === 0x0a) count += 1;
  }
  return count;
}

export class JournalCounter {
  constructor(dir) {
    this.dir = dir;
    this.files = new Map();
    this.rescans = 0;
    this.rotations = 0;
    this.removed = [];
  }

  scan() {
    let lastError = null;
    for (let attempt = 0; attempt < SCAN_ATTEMPTS; attempt += 1) {
      try {
        const snapshot = this.#snapshot();
        if (snapshot !== null) {
          this.files = snapshot.files;
          this.removed.push(...snapshot.removed);
          this.rescans = snapshot.rescans;
          this.rotations = snapshot.rotations;
          return snapshot.result;
        }
      } catch (err) {
        if (!TRANSIENT_SCAN_CODES.has(err?.code)) throw err;
        lastError = err;
      }
    }
    throw lastError ?? Object.assign(new Error("journal directory changed during every scan attempt"), { code: "E_JOURNAL_SCAN_CHURN" });
  }

  // The broker is a separate process and can rotate the active file (rename it to a
  // sealed segment, then lazily create a new active file) at any point during a scan.
  // Build the next state off to the side and commit it only when the directory listing
  // was stable for the whole read; retry on a mid-scan rotation or a transient
  // rename/open error instead of letting the sample timer crash the runner.
  #snapshot() {
    const list = () => fs.readdirSync(this.dir).filter((name) => JOURNAL_RE.test(name)).sort();
    const names = list();
    const seen = new Set(names);
    const sizes = new Map(names.map((name) => [name, fs.statSync(path.join(this.dir, name)).size]));
    // A sealed segment that appeared in this scan is the previous active file under
    // its new name; the active path is then a fresh file and is reset rather than
    // counted from the old offset or as a truncation.
    const newSealed = names.filter((name) => name !== ACTIVE_JOURNAL && !this.files.has(name));
    const files = new Map();
    let rescans = this.rescans;
    let rotations = this.rotations;
    for (const name of names) {
      const size = sizes.get(name);
      const prev = this.files.get(name);
      const state = prev === undefined ? { name, offset: 0, records: 0, bytes: 0, rescans: 0 } : { ...prev };
      if (prev === undefined && name !== ACTIVE_JOURNAL) rotations += 1;
      // A new sealed segment proves that the previously tracked active file was
      // renamed. The active path now names a fresh file, even when that new file has
      // already grown past the old offset, so reset it by presence, not only by size.
      const rotated = name === ACTIVE_JOURNAL && prev !== undefined && newSealed.length > 0;
      const shrank = size < state.offset;
      if (rotated || shrank) {
        state.offset = 0;
        state.records = 0;
        if (!rotated && shrank) {
          state.rescans += 1;
          rescans += 1;
        }
      }
      if (size > state.offset) {
        state.records += this.#countFrom(path.join(this.dir, name), state.offset, size);
        state.offset = size;
      }
      state.bytes = size;
      files.set(name, state);
    }
    const after = list();
    if (after.length !== names.length || after.some((name, index) => name !== names[index])) return null;
    const removed = [];
    for (const [name, state] of this.files) {
      if (!seen.has(name)) removed.push({ name, ...state });
    }

    const entries = [...files.values()].map((state) => ({
      name: state.name,
      bytes: state.bytes,
      records: state.records,
      active: state.name === ACTIVE_JOURNAL,
    }));
    const result = {
      bytes: entries.reduce((total, file) => total + file.bytes, 0),
      records: entries.reduce((total, file) => total + file.records, 0),
      files: entries,
      segments: entries.length,
      active_bytes: entries.filter((file) => file.active).reduce((total, file) => total + file.bytes, 0),
      rescans,
      rotations,
      removed: [...this.removed, ...removed],
    };
    return { files, removed, rescans, rotations, result };
  }

  #countFrom(file, offset, size) {
    const handle = fs.openSync(file, "r");
    const chunk = Buffer.allocUnsafe(1024 * 1024);
    let position = offset;
    let records = 0;
    try {
      while (position < size) {
        const want = Math.min(chunk.length, size - position);
        const read = fs.readSync(handle, chunk, 0, want, position);
        if (read <= 0) break;
        records += countNewlines(chunk.subarray(0, read));
        position += read;
      }
    } finally {
      fs.closeSync(handle);
    }
    return records;
  }
}
