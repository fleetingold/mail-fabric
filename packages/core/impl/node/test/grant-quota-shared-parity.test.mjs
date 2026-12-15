// Node <-> Go parity for the Shape B same-host shared-shard grant CLI.
// Both implementations are driven with the same deterministic sequence over
// separate state directories and identical shared config files. Every parsed
// JSON result must be deeply equal. Go is skipped with an explicit reason when
// the toolchain is missing.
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
const T0 = "2026-12-14T04:00:00.000Z";
const T1 = "2026-12-14T04:00:01.000Z";
const T2 = "2026-12-14T04:00:02.000Z";
const T60 = "2026-12-14T04:01:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

function goBinary(t, work) {
  const probe = spawnSync("go", ["version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    t.skip("Go toolchain is unavailable; shared grant CLI parity was not verified on this host");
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

function run(binary, args) {
  const result =
    binary === null
      ? spawnSync(process.execPath, [NODE_CLI, ...args], { encoding: "utf8" })
      : spawnSync(binary, args, { encoding: "utf8" });
  const line = result.stdout.trim().split(/\r?\n/).pop();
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

function config() {
  return {
    format: "mf-grant-quota-config/1",
    mode: "enforce",
    window_ms: 60000,
    absent: "unlimited",
    default_limit: null,
    store: { kind: "shared" },
    shared: {
      shard_count: 4,
      lease_ttl_ms: 5000,
      renew_ms: 1000,
      reserve_block: 1,
      lock_timeout_ms: 5000,
    },
    metrics: { enabled: true },
  };
}

test("Node and Go shared-shard grant CLIs return semantically identical results", (t) => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-grant-shared-parity-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const binary = goBinary(t, work);
  if (binary === null) return;
  const nodeDir = path.join(work, "node-grant");
  const goDir = path.join(work, "go-grant");
  const nodeConfig = path.join(work, "node-config.json");
  const goConfig = path.join(work, "go-config.json");
  fs.writeFileSync(nodeConfig, JSON.stringify(config()), "utf8");
  fs.writeFileSync(goConfig, JSON.stringify(config()), "utf8");

  function compare(nodeArgs, goArgs) {
    const node = run(null, nodeArgs);
    const go = run(binary, goArgs);
    assert.equal(go.status, node.status, `exit differs: ${nodeArgs.join(" ")}`);
    assert.deepEqual(go.json, node.json, `JSON differs: ${nodeArgs.join(" ")}`);
    return node;
  }

  compare(
    ["grant-init", "--grant-state-dir", nodeDir, "--realm", "win-a", "--now", T0, "--config", nodeConfig],
    ["grant-init", "--grant-state-dir", goDir, "--realm", "win-a", "--now", T0, "--config", goConfig]
  );
  for (let index = 0; index < 4; index += 1) {
    compare(
      ["grant-check", "--grant-state-dir", nodeDir, "--grant-id", GRANT, "--grant-limit", "3",
        "--broker-id", "proc-a", "--now", T1],
      ["grant-check", "--grant-state-dir", goDir, "--grant-id", GRANT, "--grant-limit", "3",
        "--broker-id", "proc-a", "--now", T1]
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

  // Observe mode never writes a shard and never denies.
  const nodeObserve = path.join(work, "node-observe");
  const goObserve = path.join(work, "go-observe");
  const observeConfig = path.join(work, "observe-config.json");
  const observeRaw = { ...config(), mode: "observe" };
  fs.writeFileSync(observeConfig, JSON.stringify(observeRaw), "utf8");
  compare(
    ["grant-init", "--grant-state-dir", nodeObserve, "--now", T0, "--config", observeConfig],
    ["grant-init", "--grant-state-dir", goObserve, "--now", T0, "--config", observeConfig]
  );
  for (let index = 0; index < 2; index += 1) {
    compare(
      ["grant-check", "--grant-state-dir", nodeObserve, "--grant-id", GRANT, "--grant-limit", "1",
        "--broker-id", "observer", "--now", T1],
      ["grant-check", "--grant-state-dir", goObserve, "--grant-id", GRANT, "--grant-limit", "1",
        "--broker-id", "observer", "--now", T1]
    );
  }
  compare(
    ["grant-show", "--grant-state-dir", nodeObserve, "--now", T1],
    ["grant-show", "--grant-state-dir", goObserve, "--now", T1]
  );

  // A live lock and a missing manifest are the same fail-closed boundary.
  const nodeError = run(null, ["grant-check", "--grant-state-dir", path.join(work, "absent"), "--now", T0]);
  const goError = run(binary, ["grant-check", "--grant-state-dir", path.join(work, "go-absent"), "--now", T0]);
  assert.equal(nodeError.status, 2);
  assert.equal(goError.status, 2);
  assert.equal(goError.json.error.code, nodeError.json.error.code);
  assert.equal(goError.json.error.reason, nodeError.json.error.reason);

  // multi-host deployment selection is the same fail-closed gate in both.
  const multiConfigRaw = config();
  multiConfigRaw.shared = { ...multiConfigRaw.shared, deployment: "multi-host" };
  const nodeMultiConfig = path.join(work, "node-multi-config.json");
  const goMultiConfig = path.join(work, "go-multi-config.json");
  fs.writeFileSync(nodeMultiConfig, JSON.stringify(multiConfigRaw), "utf8");
  fs.writeFileSync(goMultiConfig, JSON.stringify(multiConfigRaw), "utf8");
  const nodeMulti = path.join(work, "node-multi-grant");
  const goMulti = path.join(work, "go-multi-grant");
  const expectMultiGate = (nodeArgs, goArgs, expected) => {
    const node = run(null, nodeArgs);
    const go = run(binary, goArgs);
    assert.equal(node.status, expected.status, node.stderr);
    assert.equal(go.status, expected.status, go.stderr);
    for (const result of [node, go]) {
      assert.equal(result.json.error.code, "E_POLICY");
      assert.equal(result.json.error.reason, "quota_store_unsupported");
      assert.equal(result.json.error.detail.scope, "multi-host");
      assert.equal(result.json.error.detail.reason, expected.reason);
      assert.equal(result.json.error.detail.probe_status, expected.probeStatus);
    }
  };
  expectMultiGate(
    ["grant-init", "--grant-state-dir", nodeMulti, "--realm", "win-a", "--now", T0, "--config", nodeMultiConfig],
    ["grant-init", "--grant-state-dir", goMulti, "--realm", "win-a", "--now", T0, "--config", goMultiConfig],
    { status: 2, reason: "probe_missing", probeStatus: null }
  );
  // Same-host PASS is not accepted as multi-host evidence in either implementation.
  const nodeSame = run(null, ["grant-probe", "--grant-state-dir", nodeMulti, "--scope", "same-host", "--now", T0]);
  const goSame = run(binary, ["grant-probe", "--grant-state-dir", goMulti, "--scope", "same-host", "--now", T0]);
  assert.equal(nodeSame.status, 0, nodeSame.stderr);
  assert.equal(goSame.status, 0, goSame.stderr);
  assert.equal(nodeSame.json.status, "PASS");
  assert.equal(goSame.json.status, "PASS");
  expectMultiGate(
    ["grant-init", "--grant-state-dir", nodeMulti, "--now", T0],
    ["grant-init", "--grant-state-dir", goMulti, "--now", T0],
    { status: 2, reason: "probe_missing", probeStatus: null }
  );
  // No real second host: multi-host probe is NOT_RUN and remains visible.
  const nodeNotRun = run(null, ["grant-probe", "--grant-state-dir", nodeMulti, "--scope", "multi-host", "--now", T0]);
  const goNotRun = run(binary, ["grant-probe", "--grant-state-dir", goMulti, "--scope", "multi-host", "--now", T0]);
  assert.equal(nodeNotRun.status, 2);
  assert.equal(goNotRun.status, 2);
  assert.equal(nodeNotRun.json.status, "NOT_RUN");
  assert.equal(goNotRun.json.status, "NOT_RUN");
  expectMultiGate(
    ["grant-init", "--grant-state-dir", nodeMulti, "--now", T0],
    ["grant-init", "--grant-state-dir", goMulti, "--now", T0],
    { status: 2, reason: "probe_not_pass", probeStatus: "NOT_RUN" }
  );
});
