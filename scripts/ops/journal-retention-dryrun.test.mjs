import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { makeEnvelope, makeIdentity, makeRik } from "../../packages/core/conformance/l3/fixtures.mjs";
import { Journal } from "../../packages/core/impl/node/src/transport/journal.mjs";

const SCRIPT = path.join(import.meta.dirname, "journal-retention-dryrun.mjs");
const SCRIPT_SOURCE = fs.readFileSync(SCRIPT, "utf8");
const NOW = "2026-12-14T00:00:00.000Z";

function tempRoot(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-journal-dryrun-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function writeJournal(stateDir, count = 3) {
  fs.mkdirSync(stateDir, { recursive: true });
  const rik = makeRik("dryrun-realm");
  const identity = makeIdentity({ rik, subject: { kind: "agent", id: "dryrun-sender" } });
  const journal = Journal.open(stateDir);
  for (let index = 1; index <= count; index += 1) {
    const envelope = makeEnvelope(identity, { seq: index, body: "dry-run fixture" });
    journal.accept({
      originRealm: rik.realm,
      msgId: envelope.id,
      keyId: envelope.from.key_id,
      nonce: envelope.nonce,
      envelope,
      receivedAt: "2026-12-01T00:00:00.000Z",
    });
  }
}

function writePolicy(dir, retention = { max_age_days: 1, max_total_bytes: 0, apply_on_open: false }) {
  const file = path.join(dir, "journal-policy.json");
  fs.writeFileSync(
    file,
    `${JSON.stringify({ v: 0, segment_max_bytes: 1024 * 1024, retention }, null, 2)}\n`,
    "utf8"
  );
  return file;
}

function run(args) {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], { encoding: "utf8", timeout: 120_000 });
  let json = null;
  try {
    json = JSON.parse((result.stdout ?? "").trim());
  } catch {
    // The assertions below surface the raw streams when this happens.
  }
  return { status: result.status, stdout: result.stdout, stderr: result.stderr, json };
}

test("dry run reports the plan and leaves every journal byte unchanged", (t) => {
  const root = tempRoot(t);
  const stateDir = path.join(root, "state");
  writeJournal(stateDir);
  const policy = writePolicy(root);
  const result = run(["--state-dir", stateDir, "--journal-policy", policy, "--now", NOW]);

  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.json.ok, true);
  assert.equal(result.json.checks.length, 1);
  const check = result.json.checks[0];
  assert.equal(check.ok, true, JSON.stringify(check.errors));
  assert.equal(check.report.dry_run, true);
  assert.deepEqual(check.report.applied, { deleted: [], compacted: [], errors: [], reloaded: false });
  assert.ok(check.plan.compactions >= 1, "the expired active records should be a compaction candidate");
  assert.equal(check.changes.length, 0);
  assert.equal(check.snapshot_before.digest, check.snapshot_after.digest);
  assert.equal(check.snapshot_before.journal_files, check.snapshot_after.journal_files);

  const journalBytes = fs.readFileSync(path.join(stateDir, "transport-journal.jsonl"), "utf8");
  assert.equal(journalBytes.trim().split("\n").length, 3);
});

test("--require-enabled fails without changing the state directory", (t) => {
  const root = tempRoot(t);
  const stateDir = path.join(root, "state");
  writeJournal(stateDir, 1);
  const result = run(["--state-dir", stateDir, "--now", NOW, "--require-enabled"]);

  assert.equal(result.status, 1);
  assert.equal(result.json.ok, false);
  const check = result.json.checks[0];
  assert.equal(check.report.enabled, false);
  assert.match(check.errors.join("\n"), /retention is disabled/);
  assert.equal(check.changes.length, 0);
});

test("a missing policy file is a usage error and runs no CLI", (t) => {
  const root = tempRoot(t);
  const stateDir = path.join(root, "state");
  writeJournal(stateDir, 1);
  const result = run(["--state-dir", stateDir, "--journal-policy", path.join(root, "nope.json")]);

  assert.equal(result.status, 2);
  assert.equal(result.json.ok, false);
  assert.equal(result.json.error.code, "E_USAGE");
  assert.equal(fs.readdirSync(stateDir).filter((name) => name.endsWith(".tmp")).length, 0);
});

test("a CLI that mutates the state directory is rejected", (t) => {
  const root = tempRoot(t);
  const stateDir = path.join(root, "state");
  writeJournal(stateDir, 1);
  const fakeEntry = path.join(root, "fake-entry.mjs");
  fs.writeFileSync(
    fakeEntry,
    `import fs from "node:fs";\n` +
      `import path from "node:path";\n` +
      `const index = process.argv.indexOf("--state-dir");\n` +
      `const dir = process.argv[index + 1];\n` +
      `fs.appendFileSync(path.join(dir, "transport-journal.jsonl"), "tampered\\n");\n` +
      `console.log(JSON.stringify({ ok: true, dry_run: true, enabled: false, deletes: [], compactions: [], applied: { deleted: [], compacted: [], errors: [], reloaded: false } }));\n`,
    "utf8"
  );
  const result = run(["--state-dir", stateDir, "--node-entry", fakeEntry, "--now", NOW]);

  assert.equal(result.status, 1);
  assert.equal(result.json.ok, false);
  const check = result.json.checks[0];
  assert.ok(check.changes.length >= 1, "the wrapper must detect the mutation");
  assert.match(check.errors.join("\n"), /state directory changed/);
});

test("an unexecutable broker binary is an invocation error", (t) => {
  const root = tempRoot(t);
  const stateDir = path.join(root, "state");
  writeJournal(stateDir, 1);
  const fakeBin = path.join(root, "not-a-program.bin");
  fs.writeFileSync(fakeBin, "this is not an executable\n", { mode: 0o600 });
  const result = run(["--state-dir", stateDir, "--impl", "go", "--bin", fakeBin, "--now", NOW]);

  assert.equal(result.status, 2, result.stderr);
  assert.equal(result.json.ok, false);
  assert.equal(result.json.checks[0].fatal, true);
  assert.equal(result.json.checks[0].changes.length, 0);
});

test("refuses an incomplete active tail without truncating it", (t) => {
  const root = tempRoot(t);
  const stateDir = path.join(root, "state");
  writeJournal(stateDir, 1);
  const active = path.join(stateDir, "transport-journal.jsonl");
  const before = fs.statSync(active).size;
  fs.appendFileSync(active, '{"v":0', "utf8");
  const withTail = fs.statSync(active).size;

  const result = run(["--state-dir", stateDir, "--now", NOW]);

  assert.equal(result.status, 1);
  assert.equal(result.json.ok, false);
  const check = result.json.checks[0];
  assert.match(check.errors.join("\n"), /incomplete trailing line/);
  assert.match(check.errors.join("\n"), /open-time recovery would truncate/);
  assert.equal(check.changes.length, 0);
  assert.equal(fs.statSync(active).size, withTail);
  assert.ok(fs.statSync(active).size > before);
});

test("apply can never be selected by this wrapper", () => {
  assert.equal(SCRIPT_SOURCE.includes('"--apply"'), false);
  assert.equal(SCRIPT_SOURCE.includes("'--apply'"), false);
});
