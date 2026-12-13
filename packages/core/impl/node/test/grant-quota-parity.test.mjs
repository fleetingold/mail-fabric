// Node <-> Go parity for the grant quota (Shape A) CLI. Both implementations
// are driven with the same deterministic sequence over separate state dirs and
// a shared local registry fixture; every JSON decision/report must be deeply
// equal. Go is skipped with an explicit reason when the toolchain is missing.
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
const GO_DIR = path.join(REPO_ROOT, "packages/core/impl/go");
const REALM = "win-a";
const T0 = "2026-12-14T04:00:00.000Z";
const T1 = "2026-12-14T04:00:59.999Z";
const T60 = "2026-12-14T04:01:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

function goBinary(t, work) {  const probe = spawnSync("go", ["version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    t.skip("Go toolchain is unavailable; grant quota CLI parity was not verified on this host");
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
  return { status: result.status, json, stderr: result.stderr };
}

function registryFixture(work) {
  const registryDir = path.join(work, "registry");
  const init = (args) => {
    const result = spawnSync(process.execPath, [NODE_REGISTRY_CLI, ...args], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout);
  };
  init(["init", "--state-dir", registryDir, "--realm", REALM, "--now", T0]);
  init([
    "lease-claim",
    "--state-dir",
    registryDir,
    "--role",
    "ops",
    "--holder",
    "alice",
    "--expected-epoch",
    "0",
    "--lease-id",
    LEASE,
    "--topics",
    "task,info",
    "--ttl-ms",
    "600000",
    "--now",
    T0,
  ]);
  return registryDir;
}

function quotaConfig(file, limit) {
  const dimensions = {};
  for (const dimension of ["peer", "realm", "role", "topic", "principal"]) {
    dimensions[dimension] = {
      algorithm: "fixed_window",
      limit,
      burst: 0,
      window_ms: 60_000,
      mode: "enforce",
    };
  }
  fs.writeFileSync(file, JSON.stringify({ quota: "mf-quota-config/1", realm: REALM, dimensions, overrides: [] }), "utf8");
}

test("Node and Go grant-quota CLIs return semantically identical decisions", (t) => {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-grant-quota-parity-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const binary = goBinary(t, work);
  if (binary === null) return;
  const registryDir = registryFixture(work);

  const nodeDir = path.join(work, "node-grant");
  const goDir = path.join(work, "go-grant");
  const nodeQuota = path.join(work, "node-quota");
  const goQuota = path.join(work, "go-quota");
  const nodeConfig = path.join(work, "node-quota.json");
  const goConfig = path.join(work, "go-quota.json");

  // Separate dirs per implementation; the command arguments below are identical.
  // compareDirs substitutes each implementation's state directory in lockstep.
  function compareDirs(argsNode, argsGo) {
    const node = run(null, argsNode);
    const go = run(binary, argsGo);
    assert.equal(go.status, node.status, `exit differs: ${argsNode.join(" ")}`);
    assert.deepEqual(go.json, node.json, `JSON differs: ${argsNode.join(" ")}`);
    return node;
  }

  compareDirs(["grant-init", "--grant-state-dir", nodeDir, "--realm", REALM, "--mode", "enforce", "--now", T0],
    ["grant-init", "--grant-state-dir", goDir, "--realm", REALM, "--mode", "enforce", "--now", T0]);
  compareDirs(["grant-check", "--grant-state-dir", nodeDir, "--now", T0],
    ["grant-check", "--grant-state-dir", goDir, "--now", T0]);
  compareDirs(["grant-check", "--grant-state-dir", nodeDir, "--grant-id", GRANT, "--now", T0],
    ["grant-check", "--grant-state-dir", goDir, "--grant-id", GRANT, "--now", T0]);

  for (let index = 0; index < 3; index += 1) {
    compareDirs(
      ["grant-check", "--grant-state-dir", nodeDir, "--grant-id", GRANT, "--grant-limit", "2",
        "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T0],
      ["grant-check", "--grant-state-dir", goDir, "--grant-id", GRANT, "--grant-limit", "2",
        "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T0]
    );
  }
  compareDirs(
    ["grant-check", "--grant-state-dir", nodeDir, "--grant-id", GRANT, "--grant-limit", "2",
      "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T1],
    ["grant-check", "--grant-state-dir", goDir, "--grant-id", GRANT, "--grant-limit", "2",
      "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T1]
  );
  compareDirs(
    ["grant-check", "--grant-state-dir", nodeDir, "--grant-id", GRANT, "--grant-limit", "2",
      "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T60, "--dry-run"],
    ["grant-check", "--grant-state-dir", goDir, "--grant-id", GRANT, "--grant-limit", "2",
      "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T60, "--dry-run"]
  );
  compareDirs(["grant-report", "--grant-state-dir", nodeDir, "--now", T60],
    ["grant-report", "--grant-state-dir", goDir, "--now", T60]);
  compareDirs(["grant-show", "--grant-state-dir", nodeDir, "--now", T60],
    ["grant-show", "--grant-state-dir", goDir, "--now", T60]);
  compareDirs(["grant-verify", "--grant-state-dir", nodeDir],
    ["grant-verify", "--grant-state-dir", goDir]);
  compareDirs(["grant-report", "--grant-state-dir", nodeDir, "--now", T0],
    ["grant-report", "--grant-state-dir", goDir, "--now", T0]);

  // Observe mode: shadow counters advance, the real counter does not.
  const nodeObserve = path.join(work, "node-observe");
  const goObserve = path.join(work, "go-observe");
  compareDirs(["grant-init", "--grant-state-dir", nodeObserve, "--mode", "observe", "--now", T0],
    ["grant-init", "--grant-state-dir", goObserve, "--mode", "observe", "--now", T0]);
  for (let index = 0; index < 2; index += 1) {
    const node = compareDirs(
      ["grant-check", "--grant-state-dir", nodeObserve, "--grant-id", GRANT, "--grant-limit", "1",
        "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T0],
      ["grant-check", "--grant-state-dir", goObserve, "--grant-id", GRANT, "--grant-limit", "1",
        "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T0]
    );
    assert.equal(node.json.allowed, true);
  }
  compareDirs(["grant-show", "--grant-state-dir", nodeObserve, "--now", T0],
    ["grant-show", "--grant-state-dir", goObserve, "--now", T0]);

  // Composition with the v1 five dimensions: grant first, local denial does not
  // refund the grant unit, and a later check is denied by the grant layer.
  quotaConfig(nodeConfig, 1);
  quotaConfig(goConfig, 1);
  compareDirs(["init", "--state-dir", nodeQuota, "--config", nodeConfig, "--now", T60],
    ["init", "--state-dir", goQuota, "--config", goConfig, "--now", T60]);
  const composeNode = path.join(work, "node-compose");
  const composeGo = path.join(work, "go-compose");
  compareDirs(["grant-init", "--grant-state-dir", composeNode, "--mode", "enforce", "--now", T60],
    ["grant-init", "--grant-state-dir", composeGo, "--mode", "enforce", "--now", T60]);
  for (const expected of [
    { allowed: true, dimension: undefined },
    { allowed: false, dimension: "principal" },
    { allowed: false, dimension: "grant" },
  ]) {
    const node = compareDirs(
      ["check", "--state-dir", nodeQuota, "--grant-state-dir", composeNode, "--principal", "alice",
        "--grant-id", GRANT, "--grant-limit", "2", "--grant-role", "ops",
        "--registry-state-dir", registryDir, "--now", T60],
      ["check", "--state-dir", goQuota, "--grant-state-dir", composeGo, "--principal", "alice",
        "--grant-id", GRANT, "--grant-limit", "2", "--grant-role", "ops",
        "--registry-state-dir", registryDir, "--now", T60]
    );
    assert.equal(node.json.allowed, expected.allowed);
    if (expected.dimension) assert.equal(node.json.dimension, expected.dimension);
  }
  compareDirs(["report", "--state-dir", nodeQuota, "--now", T60],
    ["report", "--state-dir", goQuota, "--now", T60]);

  // Fail-closed error paths.
  compareErrorForDirs(
    ["grant-check", "--grant-state-dir", path.join(work, "node-absent"), "--now", T0],
    ["grant-check", "--grant-state-dir", path.join(work, "go-absent"), "--now", T0],
    "E_UNAVAILABLE",
    "grant_quota_config_not_found"
  );
  compareErrorForDirs(
    ["grant-check", "--grant-state-dir", nodeDir, "--grant-id", GRANT, "--grant-limit", "0",
      "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T0],
    ["grant-check", "--grant-state-dir", goDir, "--grant-id", GRANT, "--grant-limit", "0",
      "--grant-role", "ops", "--registry-state-dir", registryDir, "--now", T0],
    "E_POLICY",
    "grant_quota_invalid"
  );

  function compareErrorForDirs(nodeArgs, goArgs, code, reason) {
    const node = run(null, nodeArgs);
    const go = run(binary, goArgs);
    assert.equal(go.status, node.status, `exit differs: ${nodeArgs.join(" ")}`);
    assert.equal(node.status, 2);
    assert.equal(node.json.ok, false);
    assert.equal(node.json.error.code, code);
    assert.equal(go.json.error.code, node.json.error.code);
    assert.equal(go.json.error.reason, node.json.error.reason);
    if (reason !== undefined) assert.equal(node.json.error.reason, reason);
  }
});
