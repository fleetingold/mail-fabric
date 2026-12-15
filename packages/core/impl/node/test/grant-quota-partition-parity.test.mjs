// Node <-> Go parity for the M2.4 partitioned store and probe.
//
// Both implementations are driven with the same deterministic sequence over
// separate state directories and identical config files. Every parsed JSON
// result must be deeply equal, except the probe where only the status/scope/
// check-status projection is compared (host/pid/timing are inherently local).
// Go is skipped with an explicit reason when the toolchain is missing.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../../../../..", import.meta.url)));
const NODE_CLI = fileURLToPath(new URL("../src/quota-cli.mjs", import.meta.url));
const NODE_REGISTRY_CLI = fileURLToPath(new URL("../src/registry-cli.mjs", import.meta.url));
const REAL_PEER = fileURLToPath(new URL("../src/grant-quota-probe-peer.mjs", import.meta.url));
const FAKE_PEER = fileURLToPath(new URL("./fixtures/probe-fake-peer.mjs", import.meta.url));
const GO_DIR = path.join(REPO_ROOT, "packages/core/impl/go");
const T0 = "2026-12-14T04:00:00.000Z";
const T1 = "2026-12-14T04:00:01.000Z";
const T2 = "2026-12-14T04:00:02.000Z";
const REALM = "win-a";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

function goBinary(t, work) {
  const probe = spawnSync("go", ["version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    t.skip("Go toolchain is unavailable; M2.4 parity was not verified on this host");
    return null;
  }
  const binary = path.join(work, process.platform === "win32" ? "mf-quota.exe" : "mf-quota");
  const build = spawnSync("go", ["build", "-trimpath", "-o", binary, "./cmd/mf-quota"], {
    cwd: GO_DIR,
    encoding: "utf8",
  });
  assert.equal(build.status, 0, `go build failed: ${build.stderr}`);
  return binary;
}

function run(binary, args, extraEnv = {}) {
  const env = { ...process.env, ...extraEnv };
  const result =
    binary === null
      ? spawnSync(process.execPath, [NODE_CLI, ...args], { encoding: "utf8", env })
      : spawnSync(binary, args, { encoding: "utf8", env });
  const line = result.stdout.trim().split(/\r?\n/).pop();
  let json = null;
  if (line) {
    try {
      json = JSON.parse(line);
    } catch {
      json = null;
    }
  }
  return { status: result.status, json, stderr: result.stderr };
}

function registryFixture(work) {
  const registryDir = path.join(work, "registry");
  const call = (args) => {
    const result = spawnSync(process.execPath, [NODE_REGISTRY_CLI, ...args], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  call(["init", "--state-dir", registryDir, "--realm", REALM, "--now", T0]);
  call([
    "lease-claim",
    "--state-dir", registryDir,
    "--role", "ops",
    "--holder", "alice",
    "--expected-epoch", "0",
    "--lease-id", LEASE,
    "--topics", "task,info",
    "--ttl-ms", "600000",
    "--now", T0,
  ]);
  return registryDir;
}

function partitionConfig(brokerCount = 4, brokerIndex = 1) {
  return {
    format: "mf-grant-quota-config/1",
    mode: "enforce",
    window_ms: 60000,
    absent: "unlimited",
    default_limit: null,
    store: { kind: "partitioned" },
    partition: { broker_count: brokerCount, broker_index: brokerIndex },
    metrics: { enabled: true },
  };
}

function normalizeProbe(json) {
  return {
    ok: json.ok,
    status: json.status,
    scope: json.scope,
    checks: json.checks.map((entry) => ({ id: entry.id, status: entry.status })),
  };
}

test("Node and Go partitioned CLIs and probes return the same results", (t) => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-partition-parity-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const binary = goBinary(t, work);
  if (binary === null) return;
  const registryDir = registryFixture(work);
  const nodeDir = path.join(work, "node-grant");
  const goDir = path.join(work, "go-grant");
  const nodeConfig = path.join(work, "node-config.json");
  const goConfig = path.join(work, "go-config.json");
  fs.writeFileSync(nodeConfig, JSON.stringify(partitionConfig()), "utf8");
  fs.writeFileSync(goConfig, JSON.stringify(partitionConfig()), "utf8");

  function compare(nodeArgs, goArgs, options = {}) {
    const node = run(null, nodeArgs, options.env);
    const go = run(binary, goArgs, options.env);
    assert.equal(go.status, node.status, `exit differs: ${nodeArgs.join(" ")}\nnode=${node.stderr}\ngo=${go.stderr}`);
    if (options.normalize) {
      assert.deepEqual(options.normalize(go.json), options.normalize(node.json), `JSON differs: ${nodeArgs.join(" ")}`);
    } else {
      assert.deepEqual(go.json, node.json, `JSON differs: ${nodeArgs.join(" ")}`);
    }
    return node;
  }

  compare(
    ["grant-init", "--grant-state-dir", nodeDir, "--realm", REALM, "--now", T0, "--config", nodeConfig],
    ["grant-init", "--grant-state-dir", goDir, "--realm", REALM, "--now", T0, "--config", goConfig]
  );
  for (let index = 0; index < 4; index += 1) {
    compare(
      ["grant-check", "--grant-state-dir", nodeDir, "--grant-id", GRANT, "--grant-limit", "10",
        "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T1],
      ["grant-check", "--grant-state-dir", goDir, "--grant-id", GRANT, "--grant-limit", "10",
        "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T1]
    );
  }
  compare(
    ["grant-report", "--grant-state-dir", nodeDir, "--now", T2],
    ["grant-report", "--grant-state-dir", goDir, "--now", T2]
  );
  compare(
    ["grant-show", "--grant-state-dir", nodeDir, "--now", T2],
    ["grant-show", "--grant-state-dir", goDir, "--now", T2]
  );
  compare(
    ["grant-verify", "--grant-state-dir", nodeDir],
    ["grant-verify", "--grant-state-dir", goDir]
  );

  compare(
    ["grant-probe", "--grant-state-dir", nodeDir, "--now", T0],
    ["grant-probe", "--grant-state-dir", goDir, "--now", T0],
    { normalize: normalizeProbe }
  );
  compare(
    ["grant-probe", "--grant-state-dir", nodeDir, "--scope", "multi-host", "--now", T0],
    ["grant-probe", "--grant-state-dir", goDir, "--scope", "multi-host", "--now", T0],
    { normalize: normalizeProbe }
  );

  // Cross-host probe protocol parity with a synthetic distinct peer.
  const fakePeerCmd = JSON.stringify([process.execPath, FAKE_PEER]);
  compare(
    ["grant-probe", "--grant-state-dir", nodeDir, "--scope", "multi-host", "--peer", "host-b",
      "--peer-dir", path.join(nodeDir, "shared"), "--peer-cmd", fakePeerCmd, "--now", T0],
    ["grant-probe", "--grant-state-dir", goDir, "--scope", "multi-host", "--peer", "host-b",
      "--peer-dir", path.join(goDir, "shared"), "--peer-cmd", fakePeerCmd, "--now", T0],
    { normalize: normalizeProbe, env: { MF_PROBE_PEER_FAKE: "pass" } }
  );
  compare(
    ["grant-probe", "--grant-state-dir", nodeDir, "--scope", "multi-host", "--peer", "host-b",
      "--peer-dir", path.join(nodeDir, "shared"), "--peer-cmd", fakePeerCmd, "--now", T0],
    ["grant-probe", "--grant-state-dir", goDir, "--scope", "multi-host", "--peer", "host-b",
      "--peer-dir", path.join(goDir, "shared"), "--peer-cmd", fakePeerCmd, "--now", T0],
    { normalize: normalizeProbe, env: { MF_PROBE_PEER_FAKE: "clock_fail" } }
  );
  // Both reject a local process posing as the second host.
  const realPeerCmd = JSON.stringify([process.execPath, REAL_PEER]);
  compare(
    ["grant-probe", "--grant-state-dir", nodeDir, "--scope", "multi-host", "--peer", "host-b",
      "--peer-dir", path.join(nodeDir, "shared"), "--peer-cmd", realPeerCmd, "--now", T0],
    ["grant-probe", "--grant-state-dir", goDir, "--scope", "multi-host", "--peer", "host-b",
      "--peer-dir", path.join(goDir, "shared"), "--peer-cmd", realPeerCmd, "--now", T0],
    { normalize: normalizeProbe }
  );
  const goPeerCmd = JSON.stringify([binary, "__probe-peer"]);
  compare(
    ["grant-probe", "--grant-state-dir", nodeDir, "--scope", "multi-host", "--peer", "host-b",
      "--peer-dir", path.join(nodeDir, "shared"), "--peer-cmd", goPeerCmd, "--now", T0],
    ["grant-probe", "--grant-state-dir", goDir, "--scope", "multi-host", "--peer", "host-b",
      "--peer-dir", path.join(goDir, "shared"), "--peer-cmd", goPeerCmd, "--now", T0],
    { normalize: normalizeProbe }
  );
  compare(
    ["grant-probe", "--grant-state-dir", nodeDir, "--scope", "multi-host", "--peer-cmd", "not-json"],
    ["grant-probe", "--grant-state-dir", goDir, "--scope", "multi-host", "--peer-cmd", "not-json"]
  );
  compare(
    ["grant-probe", "--grant-state-dir", nodeDir, "--scope", "multi-host", "--peer-dir", ""],
    ["grant-probe", "--grant-state-dir", goDir, "--scope", "multi-host", "--peer-dir", ""]
  );

  // A count/index change is the same fail-closed boundary in both.
  const nodeConfigRaw = JSON.parse(fs.readFileSync(path.join(nodeDir, "grant-quota-config.json"), "utf8"));
  const goConfigRaw = JSON.parse(fs.readFileSync(path.join(goDir, "grant-quota-config.json"), "utf8"));
  fs.writeFileSync(path.join(nodeDir, "grant-quota-config.json"), JSON.stringify({ ...nodeConfigRaw, partition: { broker_count: 4, broker_index: 2 } }), "utf8");
  fs.writeFileSync(path.join(goDir, "grant-quota-config.json"), JSON.stringify({ ...goConfigRaw, partition: { broker_count: 4, broker_index: 2 } }), "utf8");
  const nodeError = run(null, ["grant-check", "--grant-state-dir", nodeDir, "--grant-id", GRANT, "--grant-limit", "10", "--now", T1]);
  const goError = run(binary, ["grant-check", "--grant-state-dir", goDir, "--grant-id", GRANT, "--grant-limit", "10", "--now", T1]);
  assert.equal(nodeError.status, 2);
  assert.equal(goError.status, 2);
  assert.equal(goError.json.error.code, nodeError.json.error.code);
  assert.equal(goError.json.error.reason, nodeError.json.error.reason);
  assert.equal(nodeError.json.error.reason, "quota_partition_mismatch");
});
