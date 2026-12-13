// Node <-> Go parity for the local quota CLI. Both implementations are driven
// with the same deterministic sequence; every JSON decision/report must be
// deeply equal. State files are not compared byte-for-byte because Go marshals
// maps in key order while Node preserves insertion order; the semantic checks
// are the decision, counters, buckets and audit.
//
// If the Go toolchain is unavailable this test is skipped with an explicit
// reason (no silent pass).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../../../../..", import.meta.url)));
const NODE_CLI = fileURLToPath(new URL("../src/quota-cli.mjs", import.meta.url));
const GO_DIR = path.join(REPO_ROOT, "packages/core/impl/go");
const T0 = "2026-12-13T04:00:00.000Z";
const T60 = "2026-12-13T04:01:00.000Z";

const COMMANDS = [
  ["init", "--realm", "win-a", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T60],
  ["check", "--topic", "task", "--now", T0, "--dry-run"],
  ["report", "--now", T60],
  ["show", "--now", T60],
  ["verify"],
];

function run(command, args, stateDir, binary) {
  return spawnSync(
    binary ? binary : process.execPath,
    binary ? [command, ...args, "--state-dir", stateDir] : [NODE_CLI, command, ...args, "--state-dir", stateDir],
    { encoding: "utf8" }
  );
}

test("Node and Go quota CLIs return semantically identical decisions", (t) => {
  const goProbe = spawnSync("go", ["version"], { encoding: "utf8" });
  if (goProbe.status !== 0) {
    t.skip("Go toolchain is unavailable; quota CLI parity was not verified on this host");
    return;
  }
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-quota-parity-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const binary = path.join(work, process.platform === "win32" ? "mf-quota.exe" : "mf-quota");
  const build = spawnSync("go", ["build", "-trimpath", "-o", binary, "./cmd/mf-quota"], {
    cwd: GO_DIR,
    encoding: "utf8",
  });
  assert.equal(build.status, 0, `go build failed: ${build.stderr}`);
  const nodeDir = path.join(work, "node-store");
  const goDir = path.join(work, "go-store");

  for (const [command, ...args] of COMMANDS) {
    const nodeRun = run(command, args, nodeDir, null);
    const goRun = run(command, args, goDir, binary);
    assert.equal(nodeRun.status, goRun.status, `${command}: exit status differs: ${nodeRun.status} vs ${goRun.status}`);
    const nodeResult = JSON.parse(nodeRun.stdout);
    const goResult = JSON.parse(goRun.stdout);
    assert.deepEqual(goResult, nodeResult, `${command}: JSON result differs`);
  }

  // Error path: an uninitialized store is the same fail-closed decision in both
  // implementations (exit 2, E_UNAVAILABLE/quota_not_initialized).
  const missingNode = run("check", ["--principal", "alice", "--now", T0], path.join(work, "absent"), null);
  const missingGo = run("check", ["--principal", "alice", "--now", T0], path.join(work, "absent"), binary);
  assert.equal(missingNode.status, 2);
  assert.equal(missingGo.status, 2);
  const nodeError = JSON.parse(missingNode.stdout);
  const goError = JSON.parse(missingGo.stdout);
  assert.equal(nodeError.error.code, "E_UNAVAILABLE");
  assert.equal(goError.error.code, "E_UNAVAILABLE");
  assert.equal(nodeError.error.reason, "quota_not_initialized");
  assert.equal(goError.error.reason, "quota_not_initialized");
});

test("Node and Go quota CLIs agree on the report counters", (t) => {
  const goProbe = spawnSync("go", ["version"], { encoding: "utf8" });
  if (goProbe.status !== 0) {
    t.skip("Go toolchain is unavailable; quota CLI parity was not verified on this host");
    return;
  }
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-quota-parity-counters-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const binary = path.join(work, process.platform === "win32" ? "mf-quota.exe" : "mf-quota");
  const build = spawnSync("go", ["build", "-trimpath", "-o", binary, "./cmd/mf-quota"], {
    cwd: GO_DIR,
    encoding: "utf8",
  });
  assert.equal(build.status, 0, `go build failed: ${build.stderr}`);
  const nodeDir = path.join(work, "node-store");
  const goDir = path.join(work, "go-store");

  for (const [command, ...args] of COMMANDS.slice(0, 9)) {
    assert.equal(run(command, args, nodeDir, null).status, 0);
    assert.equal(run(command, args, goDir, binary).status, 0);
  }
  const nodeReport = JSON.parse(run("report", ["--now", T60], nodeDir, null).stdout);
  const goReport = JSON.parse(run("report", ["--now", T60], goDir, binary).stdout);
  assert.deepEqual(goReport, nodeReport);
  assert.equal(nodeReport.counters.accepted, 6);
  assert.equal(nodeReport.counters.rejected, 2);
  assert.equal(nodeReport.audit.filter((entry) => entry.decision === "reject").length, 2);
});
