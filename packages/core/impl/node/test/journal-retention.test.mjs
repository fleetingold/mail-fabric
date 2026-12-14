// Journal retention / rotation / compaction tests (P2 state, synthetic data).
// No mailbox, role, credential or production path is read; every state
// directory is a fresh OS temp directory.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { Journal, JournalError, JOURNAL_FILE } from "../src/transport/journal.mjs";
import {
  JournalPolicyError,
  defaultJournalPolicy,
  loadJournalPolicy,
  normalizeJournalPolicy,
} from "../src/transport/journal-policy.mjs";
import { startServer } from "../src/transport/server.mjs";
import { TrustStore } from "../src/transport/trust.mjs";
import { makeRik, trustDocument } from "../../../conformance/l3/fixtures.mjs";

// Keep the fixture inside the default 24 h replay TTL. A fixed calendar date made
// this test fail by design one day after it was written (the replay cache is rebuilt
// against the wall clock during Journal.open()).
const BASE_MS = Date.now() - 60_000;
const DAY_MS = 24 * 60 * 60 * 1000;
const MAIN = fileURLToPath(new URL("../src/main.mjs", import.meta.url));

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-journal-${tag}-`));
}

function envelopeFor(index, extra = {}) {
  return {
    id: `0193f1a2-7c4d-7e8f-9a01-${String(index).padStart(12, "0")}`,
    from: { realm: "win-a", key_id: "rik-win-a-1" },
    nonce: `N${String(index).padStart(21, "0")}`,
    topic: "journal-test",
    body: `message-${index}`,
    body_type: "text",
    ...extra,
  };
}

function argsFor(index, atMs, extra) {
  const envelope = envelopeFor(index, extra);
  return {
    originRealm: "win-a",
    msgId: envelope.id,
    keyId: "rik-win-a-1",
    nonce: envelope.nonce,
    envelope,
    receivedAt: new Date(atMs).toISOString(),
    now: new Date(atMs),
  };
}

function acceptAt(journal, index, atMs, extra) {
  const result = journal.accept(argsFor(index, atMs, extra));
  assert.equal(result.duplicate, false);
  assert.equal(result.replay, undefined);
  return result;
}

function sealedNames(dir) {
  return fs
    .readdirSync(dir)
    .filter((name) => name !== JOURNAL_FILE && /^transport-journal\.[0-9]+\.jsonl$/.test(name))
    .sort();
}

function snapshotDir(dir) {
  return fs
    .readdirSync(dir)
    .sort()
    .map((name) => ({ name, base64: fs.readFileSync(path.join(dir, name)).toString("base64") }));
}

function expectedLine(index, atMs, extra) {
  const envelope = envelopeFor(index, extra);
  return `${JSON.stringify({
    v: 0,
    type: "accepted",
    key: `win-a:${envelope.id}`,
    msg_id: envelope.id,
    origin_realm: "win-a",
    received_at: new Date(atMs).toISOString(),
    envelope,
  })}\n`;
}

function hasTemporaryFiles(dir) {
  return fs.readdirSync(dir).some((name) => name.endsWith(".tmp"));
}

test("journal policy has conservative defaults and explicit limits", () => {
  const defaults = defaultJournalPolicy();
  assert.equal(defaults.v, 0);
  assert.equal(defaults.segment_max_bytes, 64 * 1024 * 1024);
  assert.equal(defaults.retention.max_age_days, 0);
  assert.equal(defaults.retention.max_total_bytes, 0);
  assert.equal(defaults.retention.apply_on_open, false);

  const dir = tempDir("policy");
  try {
    const file = path.join(dir, "journal-policy.json");
    fs.writeFileSync(
      file,
      JSON.stringify({
        v: 0,
        segment_max_bytes: 4096,
        retention: { max_age_days: 7, max_total_bytes: 8192, apply_on_open: true },
      })
    );
    const loaded = loadJournalPolicy(file);
    assert.equal(loaded.segment_max_bytes, 4096);
    assert.equal(loaded.retention.max_age_days, 7);
    assert.equal(loaded.retention.max_total_bytes, 8192);
    assert.equal(loaded.retention.apply_on_open, true);

    const invalid = [
      null,
      [],
      { v: 1 },
      { segment_max_bytes: 1023 },
      { segment_max_bytes: 1024 * 1024 * 1024 + 1 },
      { segment_max_bytes: 1.5 },
      { segment_max_bytes: 4096, retention: { max_age_days: -1 } },
      { segment_max_bytes: 4096, retention: { max_age_days: 3651 } },
      { segment_max_bytes: 4096, retention: { max_age_days: 1.5 } },
      { segment_max_bytes: 4096, retention: { max_total_bytes: 4095 } },
      { segment_max_bytes: 4096, retention: { max_total_bytes: 2048 } },
      { segment_max_bytes: 4096, retention: { apply_on_open: "yes" } },
      { segment_max_bytes: 4096, retention: { unknown: 1 } },
      { segment_max_bytes: 4096, unknown: 1 },
    ];
    for (const document of invalid) {
      assert.throws(() => normalizeJournalPolicy(document), JournalPolicyError, JSON.stringify(document));
    }
    fs.writeFileSync(file, '{"segment_max_bytes":4096,"segment_max_bytes":8192}');
    assert.throws(() => loadJournalPolicy(file), JournalPolicyError);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("rotation bounds segment size and preserves dedup, spool order and replay", () => {
  const dir = tempDir("rotation");
  try {
    const policy = normalizeJournalPolicy({ segment_max_bytes: 1024 });
    const journal = Journal.open(dir, { policy });
    for (let index = 1; index <= 10; index++) {
      acceptAt(journal, index, BASE_MS + index * 1000);
    }
    const sealed = sealedNames(dir);
    assert.ok(sealed.length >= 2, `expected multiple sealed segments, got ${sealed.join(",")}`);
    for (const name of sealed) {
      const bytes = fs.statSync(path.join(dir, name)).size;
      assert.ok(bytes <= 1024, `${name} is ${bytes} bytes`);
      assert.equal(fs.readFileSync(path.join(dir, name)).at(-1), 0x0a);
    }
    assert.ok(fs.statSync(path.join(dir, JOURNAL_FILE)).size <= 1024);

    // Open on the test's synthetic clock: the replay cache follows the 24 h TTL,
    // so opening with wall-clock "now" made this test fail once real time passed
    // BASE_MS + 24 h (reproduced on the unmodified base branch at 2026-12-14
    // 08:26 +08). The reopen belongs to the same scenario, not the machine clock.
    const reopened = Journal.open(dir, { policy, now: new Date(BASE_MS + 20000) });
    assert.equal(reopened.size, 10);
    assert.deepEqual(
      reopened.list().map((item) => item.msg_id),
      Array.from({ length: 10 }, (_, index) => envelopeFor(index + 1).id)
    );
    assert.deepEqual(reopened.accept(argsFor(1, BASE_MS + 1000)), { duplicate: true });
    assert.deepEqual(reopened.accept(argsFor(10, BASE_MS + 10000)), { duplicate: true });
    assert.equal(reopened.isReplay("win-a", "rik-win-a-1", envelopeFor(5).nonce, new Date(BASE_MS + 20000)), true);

    const replayId = envelopeFor(11).id;
    const replayEnvelope = { ...envelopeFor(11), nonce: envelopeFor(5).nonce };
    const replay = reopened.accept({
      originRealm: "win-a",
      msgId: replayId,
      keyId: "rik-win-a-1",
      nonce: replayEnvelope.nonce,
      envelope: replayEnvelope,
      receivedAt: new Date(BASE_MS + 11000).toISOString(),
      now: new Date(BASE_MS + 11000),
    });
    assert.equal(replay.replay, true);
    assert.equal(reopened.size, 10);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("age retention is cutoff-exact, dry-run is read-only, apply deletes and compacts", () => {
  const dir = tempDir("age");
  try {
    const policy = normalizeJournalPolicy({
      segment_max_bytes: 1024,
      retention: { max_age_days: 2 },
    });
    const journal = Journal.open(dir, { policy });
    const ages = [10, 9, 5, 2, 1]; // five records, two per sealed segment
    ages.forEach((age, offset) => acceptAt(journal, offset + 1, BASE_MS - age * DAY_MS));
    assert.equal(sealedNames(dir).length, 2);

    const before = snapshotDir(dir);
    const dry = journal.maintain({ apply: false, now: new Date(BASE_MS) });
    assert.equal(dry.dry_run, true);
    assert.equal(dry.deletes.length, 1);
    assert.equal(dry.deletes[0].name, sealedNames(dir)[0]);
    assert.equal(dry.deletes[0].reason, "retention_age");
    assert.equal(dry.compactions.length, 1);
    assert.equal(dry.compactions[0].records_before, 2);
    assert.equal(dry.compactions[0].records_after, 1);
    assert.equal(dry.compactions[0].expired_records, 1);
    assert.equal(dry.totals.records, 5);
    assert.equal(dry.totals.projected_records, 2);
    assert.deepEqual(snapshotDir(dir), before);

    const applied = journal.maintain({ apply: true, now: new Date(BASE_MS) });
    assert.equal(applied.ok, true, JSON.stringify(applied.applied.errors));
    assert.equal(applied.applied.reloaded, true);
    assert.equal(applied.applied.deleted.length, 1);
    assert.equal(applied.applied.compacted.length, 1);
    assert.equal(applied.applied.errors.length, 0);
    assert.equal(journal.size, 2);
    assert.equal(journal.has("win-a", envelopeFor(1).id), false);
    assert.equal(journal.has("win-a", envelopeFor(4).id), true); // exactly 2 days old
    assert.equal(journal.has("win-a", envelopeFor(5).id), true);
    assert.equal(hasTemporaryFiles(dir), false);

    const boundarySegment = path.join(dir, applied.applied.compacted[0].name);
    assert.equal(fs.readFileSync(boundarySegment, "utf8"), expectedLine(4, BASE_MS - 2 * DAY_MS));
    assert.equal(journal.accept(argsFor(4, BASE_MS - 2 * DAY_MS)).duplicate, true);

    // Retention bounds the dedup window: a record removed with its segment can
    // be accepted again. This is reported by the plan, never implicit.
    const reaccepted = journal.accept(argsFor(1, BASE_MS + 1000));
    assert.equal(reaccepted.duplicate, false);
    assert.equal(journal.has("win-a", envelopeFor(1).id), true);

    const reopened = Journal.open(dir, { policy });
    assert.equal(reopened.size, 3);
    assert.deepEqual(
      reopened.list().map((item) => item.msg_id),
      [envelopeFor(4).id, envelopeFor(5).id, envelopeFor(1).id]
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("active journal is compacted in place for age retention and never deleted", () => {
  const dir = tempDir("active");
  try {
    const policy = normalizeJournalPolicy({ retention: { max_age_days: 1 } });
    const journal = Journal.open(dir, { policy });
    const ages = [5, 4, 2, 1, 0.5];
    ages.forEach((age, offset) => acceptAt(journal, offset + 1, BASE_MS - age * DAY_MS));
    assert.equal(sealedNames(dir).length, 0);

    const applied = journal.maintain({ apply: true, now: new Date(BASE_MS) });
    assert.equal(applied.ok, true, JSON.stringify(applied.applied.errors));
    assert.equal(applied.applied.deleted.length, 0);
    assert.equal(applied.applied.compacted.length, 1);
    assert.equal(applied.applied.compacted[0].active, true);
    assert.equal(applied.applied.compacted[0].records_before, 5);
    assert.equal(applied.applied.compacted[0].records_after, 2);
    assert.equal(fs.existsSync(path.join(dir, JOURNAL_FILE)), true);
    assert.equal(
      fs.readFileSync(path.join(dir, JOURNAL_FILE), "utf8"),
      expectedLine(4, BASE_MS - 1 * DAY_MS) + expectedLine(5, BASE_MS - 0.5 * DAY_MS)
    );
    assert.equal(journal.size, 2);
    assert.equal(journal.has("win-a", envelopeFor(4).id), true); // exactly 1 day old
    assert.equal(journal.has("win-a", envelopeFor(5).id), true);
    assert.equal(journal.has("win-a", envelopeFor(1).id), false);
    assert.equal(hasTemporaryFiles(dir), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("size retention deletes oldest sealed segments and never the active file", () => {
  const dir = tempDir("size");
  try {
    const policy = normalizeJournalPolicy({
      segment_max_bytes: 1024,
      retention: { max_total_bytes: 2048 },
    });
    const journal = Journal.open(dir, { policy });
    for (let index = 1; index <= 10; index++) {
      acceptAt(journal, index, BASE_MS + index * 1000);
    }
    const sealedBefore = sealedNames(dir);
    assert.equal(sealedBefore.length, 4);

    const applied = journal.maintain({ apply: true, now: new Date(BASE_MS + 20000) });
    assert.equal(applied.ok, true, JSON.stringify(applied.applied.errors));
    assert.deepEqual(
      applied.applied.deleted.map((item) => item.name),
      sealedBefore.slice(0, 3)
    );
    assert.equal(applied.over_cap, false);
    assert.equal(fs.existsSync(path.join(dir, JOURNAL_FILE)), true);
    assert.equal(journal.size, 4);
    assert.deepEqual(
      journal.list().map((item) => item.msg_id),
      [7, 8, 9, 10].map((index) => envelopeFor(index).id)
    );
    assert.equal(journal.has("win-a", envelopeFor(1).id), false);
    assert.equal(journal.has("win-a", envelopeFor(7).id), true);
    assert.equal(journal.segmentInventory().find((segment) => segment.active).records, 2);

    const reopened = Journal.open(dir, { policy });
    assert.equal(reopened.size, 4);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a single oversized active segment is reported over-cap and left intact", () => {
  const dir = tempDir("overcap");
  try {
    const policy = normalizeJournalPolicy({
      segment_max_bytes: 1024,
      retention: { max_total_bytes: 1024 },
    });
    const journal = Journal.open(dir, { policy });
    acceptAt(journal, 1, BASE_MS, { body: "x".repeat(800) });
    const before = fs.readFileSync(path.join(dir, JOURNAL_FILE));
    assert.ok(before.length > 1024);

    const report = journal.maintain({ apply: true, now: new Date(BASE_MS) });
    assert.equal(report.ok, true);
    assert.equal(report.over_cap, true);
    assert.ok(report.over_cap_bytes > 0);
    assert.equal(report.applied.deleted.length, 0);
    assert.equal(report.applied.compacted.length, 0);
    assert.deepEqual(fs.readFileSync(path.join(dir, JOURNAL_FILE)), before);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("sealed segment damage fails closed while the active tail still recovers", () => {
  const dir = tempDir("damage");
  try {
    const policy = normalizeJournalPolicy({ segment_max_bytes: 1024 });
    const journal = Journal.open(dir, { policy });
    acceptAt(journal, 1, BASE_MS + 1000);
    acceptAt(journal, 2, BASE_MS + 2000);
    acceptAt(journal, 3, BASE_MS + 3000);
    assert.equal(sealedNames(dir).length, 1);
    const sealedFile = path.join(dir, sealedNames(dir)[0]);
    const sealedBefore = fs.readFileSync(sealedFile);
    fs.appendFileSync(sealedFile, '{"partial":');
    assert.throws(() => Journal.open(dir, { policy }), JournalError);
    assert.deepEqual(fs.readFileSync(sealedFile), Buffer.concat([sealedBefore, Buffer.from('{"partial":')]));

    // The active file has no committed rotation to protect; the unacknowledged
    // trailing fragment is truncated and reported.
    fs.writeFileSync(sealedFile, sealedBefore);
    fs.appendFileSync(path.join(dir, JOURNAL_FILE), '{"partial":');
    const recovered = Journal.open(dir, { policy });
    assert.equal(recovered.size, 3);
    assert.ok(recovered.recovery.truncated_bytes > 0);
    assert.equal(recovered.has("win-a", envelopeFor(1).id), true);
    assert.equal(recovered.has("win-a", envelopeFor(2).id), true);
    assert.equal(recovered.has("win-a", envelopeFor(3).id), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("transport-journal-maintain CLI defaults to dry-run and applies with --apply", () => {
  const dir = tempDir("cli");
  try {
    const policyFile = path.join(dir, "journal-policy.json");
    fs.writeFileSync(
      policyFile,
      JSON.stringify({ v: 0, segment_max_bytes: 1024, retention: { max_age_days: 2 } })
    );
    const policy = loadJournalPolicy(policyFile);
    const journal = Journal.open(dir, { policy });
    [10, 9, 5, 2, 1].forEach((age, offset) => acceptAt(journal, offset + 1, BASE_MS - age * DAY_MS));
    const before = snapshotDir(dir);
    const now = new Date(BASE_MS).toISOString();

    const dry = spawnSync(
      process.execPath,
      [MAIN, "transport-journal-maintain", "--state-dir", dir, "--journal-policy", policyFile, "--now", now],
      { encoding: "utf8" }
    );
    assert.equal(dry.status, 0, dry.stderr);
    const dryReport = JSON.parse(dry.stdout);
    assert.equal(dryReport.dry_run, true);
    assert.equal(dryReport.deletes.length, 1);
    assert.deepEqual(snapshotDir(dir), before);

    const apply = spawnSync(
      process.execPath,
      [
        MAIN,
        "transport-journal-maintain",
        "--state-dir",
        dir,
        "--journal-policy",
        policyFile,
        "--apply",
        "--now",
        now,
      ],
      { encoding: "utf8" }
    );
    assert.equal(apply.status, 0, apply.stderr);
    const applyReport = JSON.parse(apply.stdout);
    assert.equal(applyReport.dry_run, false);
    assert.equal(applyReport.ok, true);
    assert.equal(applyReport.applied.reloaded, true);
    const reopened = Journal.open(dir, { policy });
    assert.equal(reopened.size, 2);
    assert.equal(reopened.has("win-a", envelopeFor(4).id), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("server applies retention at open only when apply_on_open is set", async () => {
  const dir = tempDir("server-open");
  try {
    const policy = normalizeJournalPolicy({
      segment_max_bytes: 1024,
      retention: { max_age_days: 2, apply_on_open: true },
    });
    const seed = Journal.open(dir, { policy, now: new Date(BASE_MS) });
    acceptAt(seed, 1, BASE_MS - 10 * DAY_MS);
    acceptAt(seed, 2, BASE_MS - 9 * DAY_MS);
    assert.equal(seed.size, 2);
    const trust = new TrustStore(trustDocument([makeRik("win-a", "rik-win-a-1")]));
    const server = await startServer({
      listen: "tcp://127.0.0.1:0",
      trust,
      stateDir: dir,
      journalPolicy: policy,
      now: () => new Date(BASE_MS),
    });
    try {
      assert.equal(server.journal.size, 0);
      assert.equal(server.journal.has("win-a", envelopeFor(1).id), false);
      assert.equal(fs.existsSync(path.join(dir, JOURNAL_FILE)), true);
      const summary = server.journal.summary(new Date(BASE_MS));
      assert.equal(summary.records, 0);
      assert.equal(summary.retention.deletes.length, 0);
      assert.equal(summary.retention.compactions.length, 0);
      assert.equal(summary.last_maintenance.ok, true);
      assert.equal(summary.last_maintenance.applied.compacted.length, 1);
    } finally {
      await server.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("server reports but does not apply retention when apply_on_open is false", async () => {
  const dir = tempDir("server-report");
  try {
    const policy = normalizeJournalPolicy({
      segment_max_bytes: 1024,
      retention: { max_age_days: 2 },
    });
    const seed = Journal.open(dir, { policy, now: new Date(BASE_MS) });
    acceptAt(seed, 1, BASE_MS - 10 * DAY_MS);
    acceptAt(seed, 2, BASE_MS - 9 * DAY_MS);
    assert.equal(seed.size, 2);
    const before = snapshotDir(dir);
    const trust = new TrustStore(trustDocument([makeRik("win-a", "rik-win-a-1")]));
    const server = await startServer({
      listen: "tcp://127.0.0.1:0",
      trust,
      stateDir: dir,
      journalPolicy: policy,
      now: () => new Date(BASE_MS),
    });
    try {
      // The dry-run plan is visible, but no file was deleted, rewritten or
      // created: an operator must pass --apply (or opt in with apply_on_open).
      assert.equal(server.journal.size, 2);
      const summary = server.journal.summary(new Date(BASE_MS));
      assert.equal(summary.records, 2);
      assert.equal(summary.retention.deletes.length, 0);
      assert.equal(summary.retention.compactions.length, 1);
      // Dry-run maintenance only reports; `last_maintenance` is reserved for an
      // applied run, so it stays null here.
      assert.equal(summary.last_maintenance, null);
      assert.deepEqual(snapshotDir(dir), before);
      assert.equal(server.journal.has("win-a", envelopeFor(1).id), true);
    } finally {
      await server.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
