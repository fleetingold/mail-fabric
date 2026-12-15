// M2.4 VM second-host probe tool tests. They use temporary directories and the
// synthetic peer fixture; no real VM, production, WSL or 3090 path is touched.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const SCRIPT = path.join(REPO_ROOT, "scripts", "ops", "m24-vm-probe.mjs");
const FAKE_PEER = path.join(
  REPO_ROOT,
  "packages",
  "core",
  "impl",
  "node",
  "test",
  "fixtures",
  "probe-fake-peer.mjs"
);
const T0 = "2026-12-15T09:00:00.000Z";

function tempDir(t, prefix = "mf-vm-probe-test-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runScript(args, env = {}) {
  const result = spawnSync(process.execPath, [SCRIPT, ...args], {
    encoding: "utf8",
    timeout: 30_000,
    windowsHide: true,
    env: { ...process.env, ...env },
  });
  const line = result.stdout.trim().split(/\r?\n/).filter(Boolean).join("\n");
  let json = null;
  try {
    json = JSON.parse(result.stdout);
  } catch {
    json = null;
  }
  return { status: result.status, json, stdout: result.stdout, stderr: result.stderr, line };
}

function peerCmd() {
  return JSON.stringify([process.execPath, FAKE_PEER]);
}

test("check reports the availability checklist and NOT_RUN probe status", () => {
  const result = runScript(["check"]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.json.format, "mf-m24-vm-probe-check/1");
  assert.equal(result.json.probe_status, "NOT_RUN");
  assert.equal(result.json.host, os.hostname());
  assert.equal(typeof result.json.available, "boolean");
  assert.ok(Array.isArray(result.json.blockers));
  assert.ok(Array.isArray(result.json.owner_actions));
  assert.ok(result.json.owner_actions.some((line) => line.includes("SMB")));
  assert.ok(result.json.owner_actions.some((line) => line.includes("--peer-cmd")));
  assert.ok(result.json.backends.hyperv);
  assert.ok(result.json.backends.vmware);
  assert.ok(result.json.backends.virtualbox);
  assert.ok(result.json.backends.qemu);
});

test("probe without peer command stays NOT_RUN and cleans the isolated directory", (t) => {
  const shareRoot = tempDir(t);
  const result = runScript(["probe", "--share-root", shareRoot, "--now", T0]);
  assert.equal(result.status, 2);
  assert.equal(result.json.format, "mf-m24-vm-probe/1");
  assert.equal(result.json.status, "NOT_RUN");
  assert.equal(result.json.probe.status, "NOT_RUN");
  assert.equal(result.json.probe.scope, "multi-host");
  assert.equal(result.json.cleanup.removed, true);
  assert.equal(result.json.isolated_dir_created, true);
  assert.equal(fs.existsSync(result.json.isolated_dir), false);
  assert.deepEqual(fs.readdirSync(shareRoot), []);
});

test("probe verifies a synthetic distinct peer PASS and writes evidence", (t) => {
  const shareRoot = tempDir(t);
  const evidenceDir = tempDir(t);
  const result = runScript(
    [
      "probe",
      "--share-root",
      shareRoot,
      "--vm-host",
      "fixture-second-host.invalid",
      "--peer-share-root",
      shareRoot,
      "--peer-cmd",
      peerCmd(),
      "--evidence-dir",
      evidenceDir,
      "--now",
      T0,
    ],
    { MF_PROBE_PEER_FAKE: "pass" }
  );
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.json.status, "PASS");
  assert.equal(result.json.peer_host, "fixture-second-host.invalid");
  assert.equal(result.json.verification.ok, true);
  assert.equal(result.json.verification.vm_host_distinct, true);
  assert.equal(result.json.verification.vm_host_matches, true);
  assert.equal(result.json.verification.visibility.ok, true);
  assert.equal(result.json.verification.bidirectional.ok, true);
  assert.equal(result.json.verification.lock.ok, true);
  assert.equal(result.json.verification.stale_takeover.ok, true);
  assert.equal(result.json.verification.clock.ok, true);
  assert.equal(result.json.cleanup.removed, true);
  assert.equal(fs.existsSync(result.json.isolated_dir), false);
  assert.equal(fs.existsSync(path.join(evidenceDir, "vm-probe-result.json")), true);
  assert.equal(fs.existsSync(path.join(evidenceDir, "probe-result.json")), true);
  const stored = JSON.parse(fs.readFileSync(path.join(evidenceDir, "vm-probe-result.json"), "utf8"));
  assert.equal(stored.status, "PASS");
});

test("probe fails a same-host synthetic peer", (t) => {
  const shareRoot = tempDir(t);
  const result = runScript(
    [
      "probe",
      "--share-root",
      shareRoot,
      "--vm-host",
      "fixture-second-host.invalid",
      "--peer-share-root",
      shareRoot,
      "--peer-cmd",
      peerCmd(),
      "--now",
      T0,
    ],
    { MF_PROBE_PEER_FAKE: "same_host" }
  );
  assert.equal(result.status, 2);
  assert.equal(result.json.status, "FAIL");
  assert.equal(result.json.reason, "peer is the same host");
  assert.equal(result.json.cleanup.removed, true);
  assert.equal(fs.existsSync(result.json.isolated_dir), false);
});

test("probe fails when the peer hostname does not match --vm-host", (t) => {
  const shareRoot = tempDir(t);
  const result = runScript(
    [
      "probe",
      "--share-root",
      shareRoot,
      "--vm-host",
      "expected-other-host.invalid",
      "--peer-share-root",
      shareRoot,
      "--peer-cmd",
      peerCmd(),
      "--now",
      T0,
    ],
    { MF_PROBE_PEER_FAKE: "pass" }
  );
  assert.equal(result.status, 2);
  assert.equal(result.json.status, "FAIL");
  assert.equal(result.json.reason, "verification_failed");
  assert.equal(result.json.verification.vm_host_matches, false);
  assert.ok(result.json.failures.some((line) => line.includes("does not match expected vm host")));
  assert.equal(result.json.cleanup.removed, true);
});

test("probe rejects --vm-host equal to the local host before running", (t) => {
  const shareRoot = tempDir(t);
  const result = runScript([
    "probe",
    "--share-root",
    shareRoot,
    "--vm-host",
    os.hostname(),
    "--peer-cmd",
    peerCmd(),
    "--now",
    T0,
  ]);
  assert.equal(result.status, 2);
  assert.equal(result.json.status, "FAIL");
  assert.equal(result.json.reason, "same_host");
  assert.equal(result.json.isolated_dir_created, false);
  assert.deepEqual(fs.readdirSync(shareRoot), []);
});

test("probe refuses WSL/3090/production share roots without creating directories", (t) => {
  const forbidden = [
    path.join(os.tmpdir(), "m24-vm-probe-3090-guard"),
    path.join(os.tmpdir(), "production", "m24-vm-probe-guard"),
    "\\\\wsl$\\Ubuntu\\m24-vm-probe-guard",
  ];
  for (const shareRoot of forbidden) {
    const result = runScript(["probe", "--share-root", shareRoot, "--now", T0]);
    assert.equal(result.status, 2, shareRoot);
    assert.equal(result.json.status, "FAIL", shareRoot);
    assert.match(result.json.reason, /^forbidden_share_root:/);
    assert.equal(result.json.isolated_dir_created, false);
  }
  assert.equal(fs.existsSync(path.join(os.tmpdir(), "m24-vm-probe-3090-guard")), false);
  assert.equal(fs.existsSync(path.join(os.tmpdir(), "production", "m24-vm-probe-guard")), false);
});
