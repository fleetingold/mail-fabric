import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";

const SCRIPT = path.join(import.meta.dirname, "cold-standby-drill.mjs");
const REPO_ROOT = path.resolve(import.meta.dirname, "..", "..");

function tempRoot(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-cold-standby-test-"));
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });
  return dir;
}

function run(args, { timeoutMs = 240_000 } = {}) {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 32 * 1024 * 1024,
    windowsHide: true,
  });
  let report = null;
  const line = String(result.stdout ?? "")
    .trim()
    .split(/\r?\n/)
    .filter(Boolean)
    .pop();
  if (line) {
    try {
      report = JSON.parse(line);
    } catch {
      // The assertions below include both streams when this happens.
    }
  }
  return { status: result.status, stdout: result.stdout ?? "", stderr: result.stderr ?? "", report };
}

function sha256File(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

test("drill refuses a runtime root inside the repository checkout", () => {
  const root = path.join(REPO_ROOT, "scripts", "ops", "cold-standby-tmp-must-not-exist");
  const result = run(["--root", root, "--messages", "2"]);
  assert.equal(result.status, 2);
  assert.match(result.stderr, /outside.*repository|repository checkout/);
  assert.equal(fs.existsSync(root), false, "the refused root must not be created");
});

test("drill refuses fewer than two messages (no sealed segment can exist)", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "mf-cold-standby-usage-"));
  try {
    const result = run(["--root", root, "--messages", "1"]);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /--messages must be 2\.\.200/);
  } finally {
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});

test(
  "cold standby drill restores messages/cursor/RIK/quota and fails closed on mutated copies",
  { timeout: 240_000 },
  (t) => {
    const root = tempRoot(t);
    const evidenceDir = path.join(root, "evidence");
    const result = run([
      "--root",
      root,
      "--evidence-dir",
      evidenceDir,
      "--run-id",
      `test-${Date.now().toString(36)}`,
      "--messages",
      "2",
    ]);
    assert.equal(result.status, 0, `${result.stderr}\n${result.stdout.slice(0, 8000)}`);
    assert.ok(result.report, `drill produced no JSON report: ${result.stdout.slice(0, 2000)}`);
    const report = result.report;

    assert.equal(report.ok, true, JSON.stringify(report.checks.filter((check) => !check.ok)));
    assert.ok(report.checks.length >= 20, "the drill must emit a real check list");
    assert.ok(
      report.checks.every((check) => check.ok === true),
      JSON.stringify(report.checks.filter((check) => !check.ok))
    );

    assert.equal(report.rpo.lost_records, 0);
    assert.equal(report.rpo.duplicate_consumption, 0);
    assert.equal(report.cursor.prefix_preserved, true);
    assert.equal(report.cursor.advanced_by, 2);
    assert.equal(report.cursor.dedup_retry, "duplicate");
    assert.ok(report.rto.detect_to_verified_ms >= 0);
    assert.ok(report.rto.detect_to_verified_ms <= 30 * 60 * 1000);

    assert.equal(report.scope.loopback_only, true);
    assert.equal(report.scope.production, false);

    const byId = new Map(report.negatives.map((entry) => [entry.id, entry]));
    assert.equal(byId.size, 7, "every fail-closed mutation case must be present");
    for (const id of [
      "truncated_sealed",
      "missing_sealed",
      "permission_open_denied",
      "version_journal",
      "version_policy",
      "version_quota",
      "missing_quota",
    ]) {
      assert.equal(byId.get(id)?.pass, true, `negative case ${id} did not pass`);
    }

    const truncated = byId.get("truncated_sealed");
    assert.equal(truncated.restore_verify.ok, false);
    assert.equal(truncated.broker_start.ok, false);
    assert.match(truncated.broker_start.stderr_tail, /incomplete trailing line|journal/i);

    const missing = byId.get("missing_sealed");
    assert.equal(missing.restore_verify.ok, false);
    assert.equal(missing.restore_verify.reason, "missing_file");

    const permission = byId.get("permission_open_denied");
    assert.equal(permission.restore_verify.ok, false);
    assert.match(permission.restore_verify.reason, /read_failed/);
    assert.equal(permission.broker_start.ok, false);

    assert.equal(byId.get("version_journal").broker_start.ok, false);
    assert.match(byId.get("version_journal").broker_start.stderr_tail, /unsupported record type/i);
    assert.equal(byId.get("version_policy").broker_start.ok, false);
    assert.match(byId.get("version_policy").broker_start.stdout_tail, /E_POLICY/);

    for (const id of ["version_quota", "missing_quota"]) {
      const entry = byId.get(id);
      assert.equal(entry.broker_start.ok, true, `${id} should exercise the admit path, not startup`);
      assert.equal(entry.ack.state, "rejected");
      assert.equal(entry.ack.code, "E_UNAVAILABLE");
      assert.equal(entry.records_before.records, entry.records_after.records, `${id} must append nothing`);
    }

    assert.ok(fs.existsSync(path.join(evidenceDir, "MANIFEST.md")), "evidence manifest must exist");
    const manifest = fs.readFileSync(path.join(evidenceDir, "MANIFEST.md"), "utf8");
    const drillLine = manifest.split(/\r?\n/).find((line) => line.includes("`drill.json`"));
    assert.ok(drillLine, "drill.json must be in the evidence manifest");
    const expectedHash = drillLine.split("`")[1];
    assert.equal(sha256File(path.join(evidenceDir, "drill.json")), expectedHash);
  }
);
