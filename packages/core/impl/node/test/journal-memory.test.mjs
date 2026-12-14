// Resident-memory guard for the M5.2a journal fix.
//
// The journal must keep an index (dedup keys + the bounded replay cache + segment
// aggregates), not every parsed record and its serialised line. This test opens a
// synthetic journal in a *fresh* process with --expose-gc and compares the retained
// heap against a process that opens an empty directory. The threshold is per
// record, so a regression back to per-record bodies (or to slices that pin the
// whole line) fails by an order of magnitude instead of a few percent.
//
// Measured 2026-12-14 (Node 24.14, 4,000 records / ~10.8 MB): open retains
// ~0.8 MiB heap (~210 B/record with a 1,000-entry replay cache). The pre-fix shape
// retained the parsed record and its line (~6 KiB/record, ~24 MiB), and a reopen
// additionally grew the V8 heap by a large multiple of the file size.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { Journal, JOURNAL_FILE } from "../src/transport/journal.mjs";

const LIB = fileURLToPath(new URL("../src/transport/journal.mjs", import.meta.url));
const RECORDS = 4000;
const BODY = "x".repeat(1024);
const CERT = "A".repeat(1180);
const MAX_HEAP_BYTES_PER_RECORD = 1024;

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-journal-memory-${tag}-`));
}

function recordLine(index, baseMs) {
  const id = `0193f1a2-7c4d-7e8f-9a01-${String(index).padStart(12, "0")}`;
  return `${JSON.stringify({
    v: 0,
    type: "accepted",
    key: `win-a:${id}`,
    msg_id: id,
    origin_realm: "win-a",
    received_at: new Date(baseMs + index).toISOString(),
    envelope: {
      id,
      from: { realm: "win-a", key_id: "rik-win-a-1" },
      nonce: `N${String(index).padStart(21, "0")}`,
      topic: "journal-memory",
      body_type: "text",
      body: BODY,
      cert: CERT,
    },
  })}\n`;
}

// One sealed segment plus the active file, so the reader crosses the same
// segment boundary a rotated soak journal has.
function writeJournal(dir) {
  fs.mkdirSync(dir, { recursive: true });
  // Recent timestamps keep the replay cache populated regardless of wall clock.
  const baseMs = Date.now() - 60_000;
  const half = RECORDS / 2;
  let sealed = "";
  let active = "";
  for (let index = 1; index <= RECORDS; index++) {
    const line = recordLine(index, baseMs);
    if (index <= half) sealed += line;
    else active += line;
  }
  fs.writeFileSync(path.join(dir, "transport-journal.000001.jsonl"), sealed);
  fs.writeFileSync(path.join(dir, "transport-journal.jsonl"), active);
  return baseMs;
}

const PROBE = `import { pathToFileURL } from "node:url";
const dir = process.argv[2];
const lib = process.argv[3];
const { Journal } = await import(pathToFileURL(lib).href);
global.gc();
global.gc();
const baseline = process.memoryUsage().heapUsed;
const journal = Journal.open(dir, { replayTtlMs: 24 * 60 * 60 * 1000, replayCapacity: 1000 });
const records = journal.size;
const listed = journal.list().length;
global.gc();
global.gc();
const heap = process.memoryUsage().heapUsed;
console.log(JSON.stringify({ records, listed, baseline, heap }));
`;

function probeHeap(dir, probeFile) {
  const result = spawnSync(process.execPath, ["--expose-gc", probeFile, dir, LIB], {
    encoding: "utf8",
    windowsHide: true,
  });
  assert.equal(result.status, 0, result.stderr);
  const lines = result.stdout.trim().split(/\r?\n/);
  return JSON.parse(lines[lines.length - 1]);
}

test("opening a journal retains an index, not every record body", () => {
  const root = tempDir("open");
  try {
    const populated = path.join(root, "populated");
    const empty = path.join(root, "empty");
    fs.mkdirSync(empty);
    writeJournal(populated);
    const probeFile = path.join(root, "probe.mjs");
    fs.writeFileSync(probeFile, PROBE);

    const emptyResult = probeHeap(empty, probeFile);
    const populatedResult = probeHeap(populated, probeFile);
    assert.equal(populatedResult.records, RECORDS);
    assert.equal(populatedResult.listed, RECORDS, "bodies are read on demand in journal order");

    const retained = populatedResult.heap - emptyResult.heap;
    const perRecord = retained / RECORDS;
    assert.ok(
      perRecord <= MAX_HEAP_BYTES_PER_RECORD,
      `retained ${retained} B for ${RECORDS} records (${perRecord.toFixed(1)} B/record); ` +
        `limit ${MAX_HEAP_BYTES_PER_RECORD} B/record — the journal is keeping record bodies`
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

// Byte-exactness guard for the reused append buffer. The journal line is a
// measured quantity (bytes-per-record in the soak report), so the buffer path must
// write exactly what `JSON.stringify(record) + "\n"` used to write: no raw wire
// bytes, no extra whitespace, no escaping change. The third envelope is larger
// than the initial scratch buffer, which forces the grow path.
test("accept writes exactly JSON.stringify(record) + newline, including scratch growth", () => {
  const dir = tempDir("bytes");
  try {
    const journal = Journal.open(dir);
    const baseMs = Date.parse("2026-12-14T00:00:00.000Z");
    const envelopes = [
      {
        id: "0193f1a2-7c4d-7e8f-9a01-000000000001",
        from: { realm: "win-a", key_id: "rik-win-a-1" },
        nonce: "N000000000000000000001",
        topic: "journal-bytes",
        body_type: "text",
        body: "plain",
      },
      {
        id: "0193f1a2-7c4d-7e8f-9a01-000000000002",
        from: { realm: "win-a", key_id: "rik-win-a-1" },
        nonce: "N000000000000000000002",
        topic: "journal-bytes",
        body_type: "text",
        body: "line\n\"quoted\" \\ \u00e9 \u4e2d \ud83d\ude00",
        ext: { nested: { flag: true, n: 1.5 } },
      },
      {
        id: "0193f1a2-7c4d-7e8f-9a01-000000000003",
        from: { realm: "win-a", key_id: "rik-win-a-1" },
        nonce: "N000000000000000000003",
        topic: "journal-bytes",
        body_type: "text",
        body: "y".repeat(20 * 1024),
        cert: "A".repeat(1180),
      },
    ];
    const expected = [];
    for (const [index, envelope] of envelopes.entries()) {
      const receivedAt = new Date(baseMs + index * 1000).toISOString();
      journal.accept({
        originRealm: "win-a",
        msgId: envelope.id,
        keyId: "rik-win-a-1",
        nonce: envelope.nonce,
        envelope,
        receivedAt,
        now: new Date(receivedAt),
      });
      expected.push(
        `${JSON.stringify({
          v: 0,
          type: "accepted",
          key: `win-a:${envelope.id}`,
          msg_id: envelope.id,
          origin_realm: "win-a",
          received_at: receivedAt,
          envelope,
        })}\n`
      );
    }
    const actual = fs.readFileSync(path.join(dir, JOURNAL_FILE));
    assert.equal(actual.equals(Buffer.from(expected.join(""), "utf8")), true, "journal bytes changed");
    const reopened = Journal.open(dir);
    assert.deepEqual(
      reopened.list().map((item) => item.msg_id),
      envelopes.map((envelope) => envelope.id)
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
