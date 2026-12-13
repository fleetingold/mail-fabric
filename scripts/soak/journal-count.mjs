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
    const names = fs.readdirSync(this.dir).filter((name) => JOURNAL_RE.test(name)).sort();
    const seen = new Set(names);
    for (const name of [...this.files.keys()]) {
      if (!seen.has(name)) {
        this.removed.push({ name, ...this.files.get(name) });
        this.files.delete(name);
      }
    }
    const sizes = new Map(names.map((name) => [name, fs.statSync(path.join(this.dir, name)).size]));
    // A sealed segment that appeared in this scan is the previous active file under
    // its new name; its size identifies a rotation, so the shrunken active file is
    // reset rather than counted as a truncation.
    const newSealed = names.filter((name) => name !== ACTIVE_JOURNAL && !this.files.has(name));
    for (const name of names) {
      const size = sizes.get(name);
      let state = this.files.get(name);
      if (state === undefined) {
        state = { name, offset: 0, records: 0, bytes: 0, rescans: 0 };
        this.files.set(name, state);
        if (name !== ACTIVE_JOURNAL) this.rotations += 1;
      }
      if (size < state.offset) {
        // A sealed segment that appeared in this scan can only come from renaming
        // the old active file, and the counter's last offset lags the broker's
        // appends, so compare presence rather than exact size.
        const rotated = name === ACTIVE_JOURNAL && newSealed.length > 0;
        state.offset = 0;
        state.records = 0;
        if (!rotated) {
          state.rescans += 1;
          this.rescans += 1;
        }
      }
      if (size > state.offset) {
        state.records += this.#countFrom(path.join(this.dir, name), state.offset, size);
        state.offset = size;
      }
      state.bytes = size;
    }

    const files = [...this.files.values()].map((state) => ({
      name: state.name,
      bytes: state.bytes,
      records: state.records,
      active: state.name === ACTIVE_JOURNAL,
    }));
    return {
      bytes: files.reduce((total, file) => total + file.bytes, 0),
      records: files.reduce((total, file) => total + file.records, 0),
      files,
      segments: files.length,
      active_bytes: files.filter((file) => file.active).reduce((total, file) => total + file.bytes, 0),
      rescans: this.rescans,
      rotations: this.rotations,
      removed: this.removed,
    };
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
