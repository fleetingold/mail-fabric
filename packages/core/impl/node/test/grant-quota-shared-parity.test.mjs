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
});
