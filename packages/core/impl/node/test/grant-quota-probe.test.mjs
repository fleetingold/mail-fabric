// M2.4 shared-volume capability probe tests. They use temporary directories
// and a fake child process; no DSH/mailbox/production state is read.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  GRANT_WINDOW_MS,
  checkGrantQuota,
  defaultSharedConfig,
  grantConfigPath,
  initGrantQuota,
  normalizeConfig,
  reportGrantQuota,
  serializeConfig,
  showGrantQuota,
  verifyGrantQuota,
} from "../src/grant-quota.mjs";
import {
  PROBE_FORMAT,
  REQUIRED_SAME_HOST_CHECKS,
  checkProbeGate,
  probeFilePath,
  readProbeEvidence,
  runVolumeProbe,
} from "../src/grant-quota-probe.mjs";

const CLI = fileURLToPath(new URL("../src/quota-cli.mjs", import.meta.url));
const FAKE_CHILD = fileURLToPath(new URL("./fixtures/probe-fake-child.mjs", import.meta.url));
const REAL_PEER = fileURLToPath(new URL("../src/grant-quota-probe-peer.mjs", import.meta.url));
const FAKE_PEER = fileURLToPath(new URL("./fixtures/probe-fake-peer.mjs", import.meta.url));
const T0 = "2026-12-14T04:00:00.000Z";
const T1 = "2026-12-14T04:00:01.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-probe-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function roleLease() {
  return {
    role: "ops",
    role_epoch: 1,
    fence: 1,
    lease_id: LEASE,
    expires_at: new Date(Date.parse(T0) + 4 * GRANT_WINDOW_MS).toISOString(),
  };
}

function sharedConfig() {
  return defaultSharedConfig({ mode: "enforce", shardCount: 1 });
}

function withFakeMode(mode, fn) {
  const previous = process.env.MF_PROBE_FAKE;
  process.env.MF_PROBE_FAKE = mode;
  try {
    return fn();
  } finally {
    if (previous === undefined) delete process.env.MF_PROBE_FAKE;
    else process.env.MF_PROBE_FAKE = previous;
  }
}

function withFakePeerMode(mode, fn) {
  const previous = process.env.MF_PROBE_PEER_FAKE;
  process.env.MF_PROBE_PEER_FAKE = mode;
  try {
    return fn();
  } finally {
    if (previous === undefined) delete process.env.MF_PROBE_PEER_FAKE;
    else process.env.MF_PROBE_PEER_FAKE = previous;
  }
}

function runCli(args, extraEnv = {}) {
  const result = spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
    env: { ...process.env, ...extraEnv },
  });
  const line = result.stdout.trim().split(/\r?\n/).filter(Boolean).pop() ?? "";
  let json = null;
  if (line) {
    try {
      json = JSON.parse(line);
    } catch {
      json = null;
    }
  }
  return { status: result.status, json, stdout: result.stdout, stderr: result.stderr };
}

test("probe passes on a local writable directory and persists evidence", (t) => {
  const dir = tempDir(t);
  const shared = path.join(dir, "shared");
  const result = runVolumeProbe(shared);
  assert.equal(result.format, PROBE_FORMAT);
  assert.equal(result.status, "PASS");
  assert.equal(result.scope, "same-host");
  assert.equal(result.persisted, true);
  assert.equal(result.checks.length, 15);
  const ids = result.checks.map((entry) => entry.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const id of REQUIRED_SAME_HOST_CHECKS) {
    const entry = result.checks.find((candidate) => candidate.id === id);
    assert.equal(entry.status, "PASS", `${id} should pass: ${JSON.stringify(entry.detail)}`);
  }
  const dirFsync = result.checks.find((entry) => entry.id === "dir_fsync");
  assert.ok(["PASS", "UNSUPPORTED"].includes(dirFsync.status));
  for (const id of ["cross_host_visibility", "cross_host_clock_offset"]) {
    assert.equal(result.checks.find((entry) => entry.id === id).status, "NOT_RUN");
  }
  assert.equal(fs.existsSync(probeFilePath(dir)), true);
  const leftovers = fs.readdirSync(shared).filter((name) => name.startsWith(".probe-"));
  assert.deepEqual(leftovers, []);
  const loaded = readProbeEvidence(dir);
  assert.equal(loaded.present, true);
  assert.equal(loaded.valid, true);
  assert.equal(loaded.evidence.status, "PASS");
  assert.equal(checkProbeGate(dir).ok, true);
});

test("probe fails closed when the shared path is not a directory", (t) => {
  const dir = tempDir(t);
  fs.writeFileSync(path.join(dir, "shared"), "not a directory", "utf8");
  const result = runVolumeProbe(path.join(dir, "shared"));
  assert.equal(result.status, "FAIL");
  assert.equal(result.checks.find((entry) => entry.id === "store_dir").status, "FAIL");
  assert.equal(result.persisted, false);
  const gate = checkProbeGate(dir);
  assert.equal(gate.ok, false);
  assert.equal(gate.reason, "probe_missing");
  assert.throws(
    () => initGrantQuota(dir, { realm: "win-a", now: T0, config: sharedConfig() }),
    (err) => {
      assert.equal(err.code, "E_POLICY");
      assert.equal(err.reason, "quota_store_unsupported");
      return true;
    }
  );
});

test("a child that reports no cross-process visibility makes the probe FAIL", (t) => {
  const dir = tempDir(t);
  const result = withFakeMode("visibility_fail", () =>
    runVolumeProbe(path.join(dir, "shared"), { childPath: FAKE_CHILD })
  );
  assert.equal(result.status, "FAIL");
  assert.equal(result.checks.find((entry) => entry.id === "multi_process_visibility").status, "FAIL");
  assert.equal(result.persisted, true);
  assert.equal(readProbeEvidence(dir).evidence.status, "FAIL");
  assert.equal(checkProbeGate(dir).ok, false);
  assert.equal(checkProbeGate(dir).reason, "probe_not_pass");
});

test("a child clock far from the parent makes the probe FAIL", (t) => {
  const dir = tempDir(t);
  const result = withFakeMode("clock_fail", () =>
    runVolumeProbe(path.join(dir, "shared"), { childPath: FAKE_CHILD })
  );
  assert.equal(result.status, "FAIL");
  const offset = result.checks.find((entry) => entry.id === "cross_process_clock_offset");
  assert.equal(offset.status, "FAIL");
  assert.ok(offset.detail.offset_ms >= 60_000 - 5_000);
});

test("a crashed child fails the cross-process checks", (t) => {
  const dir = tempDir(t);
  const result = withFakeMode("crash", () =>
    runVolumeProbe(path.join(dir, "shared"), { childPath: FAKE_CHILD })
  );
  assert.equal(result.status, "FAIL");
  for (const id of [
    "multi_process_visibility",
    "exclusive_lock",
    "lock_timeout",
    "stale_takeover",
    "cross_process_clock_offset",
  ]) {
    assert.equal(result.checks.find((entry) => entry.id === id).status, "FAIL", id);
  }
});

test("multi-host probe is NOT_RUN without a second host and does not overwrite same-host evidence", (t) => {
  const dir = tempDir(t);
  const sameHost = runVolumeProbe(path.join(dir, "shared"));
  assert.equal(sameHost.status, "PASS");
  const multiHost = runVolumeProbe(path.join(dir, "shared"), { scope: "multi-host" });
  assert.equal(multiHost.scope, "multi-host");
  assert.equal(multiHost.status, "NOT_RUN");
  for (const id of ["cross_host_visibility", "cross_host_clock_offset"]) {
    assert.equal(multiHost.checks.find((entry) => entry.id === id).status, "NOT_RUN");
  }
  const evidence = readProbeEvidence(dir);
  assert.equal(evidence.evidence.status, "PASS");
  assert.equal(fs.existsSync(path.join(dir, "shared", "probe.multi-host.json")), true);
});

test("real peer worker performs capability, visibility and clock checks on the shared directory", (t) => {
  const dir = tempDir(t);
  const shared = path.join(dir, "shared");
  fs.mkdirSync(shared, { recursive: true });
  const token = "worker-unit-token";
  const prefix = path.join(shared, `.probe-${token}`);
  fs.writeFileSync(
    `${prefix}.request.json`,
    JSON.stringify({
      format: "mf-grant-quota-probe-peer-request/1",
      token,
      expected_value: `${token}:peer-value`,
      reads: 64,
      stale_ms: 1000,
      created_at: new Date().toISOString(),
    }),
    "utf8"
  );
  fs.writeFileSync(
    `${prefix}.parent-value.json`,
    JSON.stringify({ token, value: `${token}:peer-value` }),
    "utf8"
  );
  fs.writeFileSync(`${prefix}.parent.lock`, JSON.stringify({ owner: "probe-parent", token }), "utf8");
  fs.writeFileSync(`${prefix}.stale.lock`, JSON.stringify({ owner: "stale", token: "stale" }), "utf8");
  const staleTime = new Date(Date.now() - 10_000);
  fs.utimesSync(`${prefix}.stale.lock`, staleTime, staleTime);
  const spawned = spawnSync(process.execPath, [REAL_PEER, shared, token], { encoding: "utf8" });
  assert.equal(spawned.status, 0, spawned.stderr);
  const result = JSON.parse(spawned.stdout.trim().split(/\r?\n/).pop());
  assert.equal(result.format, "mf-grant-quota-probe-peer-result/1");
  assert.equal(result.ok, true);
  assert.equal(result.token, token);
  assert.equal(result.host, os.hostname());
  assert.equal(result.visibility.ok, true);
  assert.equal(result.visibility.reads, 64);
  assert.equal(result.visibility.mismatches, 0);
  assert.equal(result.visibility.partial_reads, 0);
  for (const id of [
    "store_dir",
    "exclusive_create",
    "atomic_replace",
    "file_fsync",
    "exclusive_lock",
    "stale_takeover",
  ]) {
    assert.equal(result.capabilities[id].ok, true, id);
  }
  assert.ok(["PASS", "UNSUPPORTED"].includes(result.capabilities.dir_fsync.status));
  assert.equal(result.monotonic.ok, true);
  assert.equal(result.wall_monotonic.ok, true);
  const stale = JSON.parse(fs.readFileSync(`${prefix}.stale.lock`, "utf8"));
  assert.equal(stale.owner, "probe-peer");
  assert.equal(stale.token, token);
  const childValue = JSON.parse(fs.readFileSync(`${prefix}.child-value.json`, "utf8"));
  assert.equal(childValue.token, token);
  assert.equal(childValue.host, os.hostname());
});

test("multi-host probe passes with a distinct peer command and persists separate evidence", (t) => {
  const dir = tempDir(t);
  const shared = path.join(dir, "shared");
  const sameHost = runVolumeProbe(shared);
  assert.equal(sameHost.status, "PASS");
  const result = withFakePeerMode("pass", () =>
    runVolumeProbe(shared, {
      scope: "multi-host",
      peer: "host-b",
      peerCmd: [process.execPath, FAKE_PEER],
    })
  );
  assert.equal(result.scope, "multi-host");
  assert.equal(result.status, "PASS");
  assert.equal(result.persisted, true);
  for (const id of ["cross_host_visibility", "cross_host_clock_offset"]) {
    const entry = result.checks.find((candidate) => candidate.id === id);
    assert.equal(entry.status, "PASS", `${id}: ${JSON.stringify(entry.detail)}`);
    assert.equal(entry.detail.peer_host, "fixture-second-host.invalid");
  }
  assert.deepEqual(fs.readdirSync(shared).filter((name) => name.startsWith(".probe-")), []);
  const multiEvidence = JSON.parse(
    fs.readFileSync(path.join(shared, "probe.multi-host.json"), "utf8")
  );
  assert.equal(multiEvidence.status, "PASS");
  assert.equal(multiEvidence.scope, "multi-host");
  assert.equal(readProbeEvidence(dir).evidence.status, "PASS");
});

test("multi-host probe rejects using the local host as the second host", (t) => {
  const dir = tempDir(t);
  const result = runVolumeProbe(path.join(dir, "shared"), {
    scope: "multi-host",
    peer: "host-b",
    peerCmd: [process.execPath, REAL_PEER],
  });
  assert.equal(result.status, "FAIL");
  for (const id of ["cross_host_visibility", "cross_host_clock_offset"]) {
    const entry = result.checks.find((candidate) => candidate.id === id);
    assert.equal(entry.status, "FAIL", id);
    assert.equal(entry.detail.error, "peer is the same host");
  }
  assert.equal(
    fs.existsSync(path.join(dir, "shared", "probe.multi-host.json")),
    true
  );
  const stored = JSON.parse(fs.readFileSync(path.join(dir, "shared", "probe.multi-host.json"), "utf8"));
  assert.equal(stored.status, "FAIL");
  assert.deepEqual(
    fs.readdirSync(path.join(dir, "shared")).filter((name) => name.startsWith(".probe-")),
    []
  );
});

test("multi-host probe fails on peer visibility, capability and clock faults", (t) => {
  for (const mode of ["visibility_fail", "capability_fail", "no_child_value", "stale_not_taken"]) {
    const dir = tempDir(t);
    const result = withFakePeerMode(mode, () =>
      runVolumeProbe(path.join(dir, "shared"), {
        scope: "multi-host",
        peer: "host-b",
        peerCmd: [process.execPath, FAKE_PEER],
      })
    );
    assert.equal(result.status, "FAIL", mode);
    assert.equal(
      result.checks.find((entry) => entry.id === "cross_host_visibility").status,
      "FAIL",
      mode
    );
    assert.equal(
      result.checks.find((entry) => entry.id === "cross_host_clock_offset").status,
      "PASS",
      mode
    );
  }
  for (const mode of ["clock_fail", "wall_monotonic_fail"]) {
    const dir = tempDir(t);
    const result = withFakePeerMode(mode, () =>
      runVolumeProbe(path.join(dir, "shared"), {
        scope: "multi-host",
        peer: "host-b",
        peerCmd: [process.execPath, FAKE_PEER],
      })
    );
    assert.equal(result.status, "FAIL", mode);
    assert.equal(
      result.checks.find((entry) => entry.id === "cross_host_visibility").status,
      "PASS",
      mode
    );
    assert.equal(
      result.checks.find((entry) => entry.id === "cross_host_clock_offset").status,
      "FAIL",
      mode
    );
  }
  const dir = tempDir(t);
  const crashed = withFakePeerMode("crash", () =>
    runVolumeProbe(path.join(dir, "shared"), {
      scope: "multi-host",
      peer: "host-b",
      peerCmd: [process.execPath, FAKE_PEER],
    })
  );
  assert.equal(crashed.status, "FAIL");
  for (const id of ["cross_host_visibility", "cross_host_clock_offset"]) {
    assert.equal(crashed.checks.find((entry) => entry.id === id).status, "FAIL", id);
  }
});

test("shared mode requires PASS probe evidence and fails closed without it", (t) => {
  const dir = tempDir(t);
  initGrantQuota(dir, { realm: "win-a", now: T0, config: sharedConfig() });
  const request = { grant_id: GRANT, limit: 1, role_lease: roleLease() };
  assert.equal(checkGrantQuota(dir, request, { now: T1, brokerId: "p" }).allowed, true);

  const evidencePath = probeFilePath(dir);
  fs.unlinkSync(evidencePath);
  assert.throws(
    () => checkGrantQuota(dir, request, { now: T1, brokerId: "p" }),
    (err) => {
      assert.equal(err.code, "E_POLICY");
      assert.equal(err.reason, "quota_store_unsupported");
      assert.equal(err.detail.reason, "probe_missing");
      return true;
    }
  );

  fs.writeFileSync(evidencePath, "{not json", "utf8");
  assert.throws(
    () => checkGrantQuota(dir, request, { now: T1, brokerId: "p" }),
    (err) => {
      assert.equal(err.detail.reason, "probe_invalid");
      return true;
    }
  );

  const failed = runVolumeProbe(path.join(dir, "shared"));
  assert.equal(failed.status, "PASS");
  const parsed = JSON.parse(fs.readFileSync(evidencePath, "utf8"));
  parsed.status = "FAIL";
  fs.writeFileSync(evidencePath, `${JSON.stringify(parsed)}\n`, "utf8");
  assert.throws(
    () => checkGrantQuota(dir, request, { now: T1, brokerId: "p" }),
    (err) => {
      assert.equal(err.detail.reason, "probe_not_pass");
      return true;
    }
  );
});

test("shared deployment config selects the probe scope and defaults legacy configs to same-host", (t) => {
  const base = defaultSharedConfig({ mode: "enforce", shardCount: 1 });
  assert.equal(base.shared.deployment, "same-host");
  assert.equal(serializeConfig(base).shared.deployment, "same-host");
  const legacyRaw = {
    format: "mf-grant-quota-config/1",
    mode: "enforce",
    window_ms: GRANT_WINDOW_MS,
    absent: "unlimited",
    default_limit: null,
    store: { kind: "shared" },
    shared: {
      shard_count: 1,
      lease_ttl_ms: 5_000,
      renew_ms: 1_000,
      reserve_block: 0,
      lock_timeout_ms: 2_000,
    },
    metrics: { enabled: true },
  };
  assert.equal(normalizeConfig(legacyRaw).shared.deployment, "same-host");
  const multi = defaultSharedConfig({ mode: "enforce", shardCount: 1, deployment: "multi-host" });
  assert.equal(multi.shared.deployment, "multi-host");
  assert.equal(serializeConfig(multi).shared.deployment, "multi-host");
  assert.throws(
    () =>
      normalizeConfig({
        ...legacyRaw,
        shared: { ...legacyRaw.shared, deployment: "global" },
      }),
    (err) => {
      assert.equal(err.code, "E_POLICY");
      assert.equal(err.reason, "grant_quota_config_invalid");
      return true;
    }
  );
  const legacyDir = tempDir(t);
  const legacyInit = initGrantQuota(legacyDir, { realm: "win-a", now: T0, config: legacyRaw });
  assert.equal(legacyInit.store, "shared");
  assert.equal(legacyInit.probe_scope, "same-host");
  assert.equal(legacyInit.probe_status, "PASS");
  const legacyOnDisk = JSON.parse(fs.readFileSync(grantConfigPath(legacyDir), "utf8"));
  assert.equal(legacyOnDisk.shared.deployment, "same-host");
});

test("multi-host shared deployment requires multi-host PASS and rejects same-host evidence", (t) => {
  const dir = tempDir(t);
  const config = defaultSharedConfig({
    mode: "enforce",
    shardCount: 1,
    deployment: "multi-host",
  });
  const expectUnsupported = (fn, expected) =>
    assert.throws(fn, (err) => {
      assert.equal(err.code, "E_POLICY");
      assert.equal(err.reason, "quota_store_unsupported");
      assert.equal(err.detail.scope, "multi-host");
      assert.equal(err.detail.reason, expected.reason);
      assert.equal(err.detail.probe_status, expected.probe_status);
      return true;
    });

  expectUnsupported(
    () => initGrantQuota(dir, { realm: "win-a", now: T0, config }),
    { reason: "probe_missing", probe_status: null }
  );
  // A same-host PASS cannot authorize a multi-host deployment.
  const sameHost = runVolumeProbe(path.join(dir, "shared"));
  assert.equal(sameHost.status, "PASS");
  expectUnsupported(
    () => initGrantQuota(dir, { realm: "win-a", now: T0 }),
    { reason: "probe_missing", probe_status: null }
  );
  // A multi-host probe without a second host stays visibly NOT_RUN.
  const multiNotRun = runVolumeProbe(path.join(dir, "shared"), { scope: "multi-host" });
  assert.equal(multiNotRun.status, "NOT_RUN");
  expectUnsupported(
    () => initGrantQuota(dir, { realm: "win-a", now: T0 }),
    { reason: "probe_not_pass", probe_status: "NOT_RUN" }
  );
  // Synthetic distinct peer gives a multi-host PASS, which authorizes init.
  const multiPass = withFakePeerMode("pass", () =>
    runVolumeProbe(path.join(dir, "shared"), {
      scope: "multi-host",
      peer: "host-b",
      peerCmd: [process.execPath, FAKE_PEER],
    })
  );
  assert.equal(multiPass.status, "PASS");
  // Multi-host init does not require the same-host probe file.
  fs.unlinkSync(path.join(dir, "shared", "probe.json"));
  const init = initGrantQuota(dir, { realm: "win-a", now: T0 });
  assert.equal(init.store, "shared");
  assert.equal(init.probe_status, "PASS");
  assert.equal(init.probe_scope, "multi-host");
  assert.equal(
    checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T1, brokerId: "p" }).allowed,
    true
  );
  const configOnDisk = JSON.parse(fs.readFileSync(grantConfigPath(dir), "utf8"));
  assert.equal(configOnDisk.shared.deployment, "multi-host");

  // All shared read paths gate on the multi-host file, not same-host probe.json.
  assert.equal(runVolumeProbe(path.join(dir, "shared")).status, "PASS");
  fs.unlinkSync(path.join(dir, "shared", "probe.multi-host.json"));
  const readPaths = [
    () => checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T1, brokerId: "p" }),
    () => reportGrantQuota(dir, { now: T1 }),
    () => showGrantQuota(dir, { now: T1 }),
    () => verifyGrantQuota(dir),
  ];
  for (const fn of readPaths) {
    expectUnsupported(fn, { reason: "probe_missing", probe_status: null });
  }
  runVolumeProbe(path.join(dir, "shared"), { scope: "multi-host" });
  for (const fn of readPaths) {
    expectUnsupported(fn, { reason: "probe_not_pass", probe_status: "NOT_RUN" });
  }
});

test("same-host shared deployment does not accept multi-host evidence", (t) => {
  const dir = tempDir(t);
  initGrantQuota(dir, {
    realm: "win-a",
    now: T0,
    config: defaultSharedConfig({ mode: "enforce", shardCount: 1 }),
  });
  const multiPass = withFakePeerMode("pass", () =>
    runVolumeProbe(path.join(dir, "shared"), {
      scope: "multi-host",
      peer: "host-b",
      peerCmd: [process.execPath, FAKE_PEER],
    })
  );
  assert.equal(multiPass.status, "PASS");
  fs.unlinkSync(path.join(dir, "shared", "probe.json"));
  for (const fn of [
    () => checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T1, brokerId: "p" }),
    () => reportGrantQuota(dir, { now: T1 }),
    () => showGrantQuota(dir, { now: T1 }),
    () => verifyGrantQuota(dir),
  ]) {
    assert.throws(fn, (err) => {
      assert.equal(err.code, "E_POLICY");
      assert.equal(err.reason, "quota_store_unsupported");
      assert.equal(err.detail.scope, "same-host");
      assert.equal(err.detail.reason, "probe_missing");
      assert.equal(err.detail.probe_status, null);
      return true;
    });
  }
});

test("grant-init CLI selects the gate from shared.deployment and exposes NOT_RUN", (t) => {
  const dir = tempDir(t);
  const configPath = path.join(dir, "multi-config.json");
  fs.writeFileSync(
    configPath,
    JSON.stringify(defaultSharedConfig({ mode: "enforce", shardCount: 1, deployment: "multi-host" })),
    "utf8"
  );
  const refused = runCli(["grant-init", "--grant-state-dir", dir, "--realm", "win-a", "--now", T0, "--config", configPath]);
  assert.equal(refused.status, 2);
  assert.equal(refused.json.error.code, "E_POLICY");
  assert.equal(refused.json.error.reason, "quota_store_unsupported");
  assert.equal(refused.json.error.detail.scope, "multi-host");
  assert.equal(refused.json.error.detail.reason, "probe_missing");

  const probe = runCli(["grant-probe", "--grant-state-dir", dir, "--scope", "multi-host", "--now", T0]);
  assert.equal(probe.status, 2);
  assert.equal(probe.json.status, "NOT_RUN");
  const notRunRefused = runCli(["grant-init", "--grant-state-dir", dir, "--now", T0]);
  assert.equal(notRunRefused.status, 2);
  assert.equal(notRunRefused.json.error.detail.reason, "probe_not_pass");
  assert.equal(notRunRefused.json.error.detail.probe_status, "NOT_RUN");

  const peerProbe = runCli(
    [
      "grant-probe",
      "--grant-state-dir",
      dir,
      "--scope",
      "multi-host",
      "--peer",
      "host-b",
      "--peer-cmd",
      JSON.stringify([process.execPath, FAKE_PEER]),
      "--now",
      T0,
    ],
    { MF_PROBE_PEER_FAKE: "pass" }
  );
  assert.equal(peerProbe.status, 0);
  const initialized = runCli(["grant-init", "--grant-state-dir", dir, "--realm", "win-a", "--now", T0]);
  assert.equal(initialized.status, 0, initialized.stderr);
  assert.equal(initialized.json.ok, true);
  assert.equal(initialized.json.probe_scope, "multi-host");
  assert.equal(initialized.json.probe_status, "PASS");
});

test("grant-probe CLI reports PASS/NOT_RUN and exits 2 when not PASS", (t) => {
  const dir = tempDir(t);
  const pass = runCli(["grant-probe", "--grant-state-dir", dir, "--now", T0]);
  assert.equal(pass.status, 0);
  assert.equal(pass.json.ok, true);
  assert.equal(pass.json.status, "PASS");
  assert.equal(pass.json.scope, "same-host");
  assert.equal(pass.json.peer, null);
  assert.equal(pass.json.op, "grant.probe");

  const multi = runCli(["grant-probe", "--grant-state-dir", dir, "--scope", "multi-host", "--peer", "host-b", "--now", T0]);
  assert.equal(multi.status, 2);
  assert.equal(multi.json.ok, false);
  assert.equal(multi.json.status, "NOT_RUN");
  assert.equal(multi.json.peer, "host-b");
  assert.equal(multi.json.checks.find((entry) => entry.id === "cross_host_visibility").status, "NOT_RUN");

  const invalid = runCli(["grant-probe", "--grant-state-dir", dir, "--scope", "planetary"]);
  assert.equal(invalid.status, 2);
  assert.equal(invalid.json.error.reason, "invalid_probe_scope");

  const invalidCommand = runCli([
    "grant-probe",
    "--grant-state-dir",
    dir,
    "--scope",
    "multi-host",
    "--peer-cmd",
    "not-json",
  ]);
  assert.equal(invalidCommand.status, 2);
  assert.equal(invalidCommand.json.error.reason, "invalid_probe_peer_command");

  const multiPass = runCli(
    [
      "grant-probe",
      "--grant-state-dir",
      dir,
      "--scope",
      "multi-host",
      "--peer",
      "host-b",
      "--peer-cmd",
      JSON.stringify([process.execPath, FAKE_PEER]),
      "--now",
      T0,
    ],
    { MF_PROBE_PEER_FAKE: "pass" }
  );
  assert.equal(multiPass.status, 0);
  assert.equal(multiPass.json.ok, true);
  assert.equal(multiPass.json.status, "PASS");
  assert.equal(multiPass.json.scope, "multi-host");
  assert.equal(multiPass.json.peer, "host-b");

  const multiSameHost = runCli([
    "grant-probe",
    "--grant-state-dir",
    dir,
    "--scope",
    "multi-host",
    "--peer",
    "host-b",
    "--peer-cmd",
    JSON.stringify([process.execPath, REAL_PEER]),
  ]);
  assert.equal(multiSameHost.status, 2);
  assert.equal(multiSameHost.json.status, "FAIL");
  assert.equal(
    multiSameHost.json.checks.find((entry) => entry.id === "cross_host_visibility").detail.error,
    "peer is the same host"
  );

  const unknown = runCli(["grant-probe", "--grant-state-dir", dir, "--bogus", "1"]);
  assert.equal(unknown.status, 3);
});

test("probe evidence has bounded, exact check ids and canonical timestamps", (t) => {
  const dir = tempDir(t);
  const result = runVolumeProbe(path.join(dir, "shared"));
  assert.match(result.started_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.match(result.finished_at, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
  assert.ok(result.elapsed_ms >= 0);
  assert.equal(result.checks.length, 15);
  for (const entry of result.checks) {
    assert.equal(typeof entry.id, "string");
    assert.ok(["PASS", "FAIL", "NOT_RUN", "UNSUPPORTED"].includes(entry.status));
  }
});
