// Live Node <-> Rust parity for the local (Shape A) grant quota CLI.
//
// The same deterministic command sequence runs against separate state
// directories and one shared local registry fixture. Every exit status and
// parsed JSON result must be deeply equal. A cross-implementation lock case
// proves that a Node-held grant lock makes Rust time out with the same reason.
//
// Explicit skip: if cargo is unavailable the script says so and does not report
// a pass.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUST_DIR = path.resolve(HERE, "..");
const REPO_ROOT = path.resolve(HERE, "../../../../..");
const NODE_CLI = path.join(REPO_ROOT, "packages/core/impl/node/src/quota-cli.mjs");
const NODE_REGISTRY_CLI = path.join(REPO_ROOT, "packages/core/impl/node/src/registry-cli.mjs");
const LOCK_HOLDER = path.join(REPO_ROOT, "packages/core/impl/node/test/fixtures/quota-lock-holder.mjs");
const IS_WINDOWS = process.platform === "win32";

const REALM = "win-a";
const T0 = "2026-12-14T04:00:00.000Z";
const T1 = "2026-12-14T04:00:01.000Z";
const T2 = "2026-12-14T04:00:02.000Z";
const T60 = "2026-12-14T04:01:00.000Z";
const T120 = "2026-12-14T04:02:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

function buildRust(work) {
  const probe = spawnSync("cargo", ["--version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    console.log("SKIP: cargo is unavailable; Node<->Rust grant parity was not verified");
    process.exit(0);
  }
  const build = spawnSync("cargo", ["build", "--locked", "--bin", "mf-quota"], {
    cwd: RUST_DIR,
    encoding: "utf8",
  });
  if (build.status !== 0) throw new Error(`cargo build failed:\n${build.stdout}\n${build.stderr}`);
  const bin = path.join(RUST_DIR, "target", "debug", `mf-quota${IS_WINDOWS ? ".exe" : ""}`);
  if (!fs.existsSync(bin)) throw new Error(`Rust binary missing: ${bin}`);
  return bin;
}

function runNode(args) {
  const result = spawnSync(process.execPath, [NODE_CLI, ...args], { encoding: "utf8" });
  return settle(result);
}

function runRust(bin, args) {
  const result = spawnSync(bin, args, { encoding: "utf8" });
  return settle(result);
}

function settle(result) {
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

function compare(node, rust, label) {
  assert.equal(rust.status, node.status, `exit differs for ${label}:\nnode=${node.stdout}\nrust=${rust.stdout}`);
  assert.deepEqual(rust.json, node.json, `JSON differs for ${label}`);
  return node;
}

function registryFixture(work) {
  const dir = path.join(work, "registry");
  const call = (args) => {
    const result = spawnSync(process.execPath, [NODE_REGISTRY_CLI, ...args], { encoding: "utf8" });
    assert.equal(result.status, 0, result.stderr);
  };
  call(["init", "--state-dir", dir, "--realm", REALM, "--now", T0]);
  call([
    "lease-claim",
    "--state-dir",
    dir,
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
  return dir;
}

function grantArgs(command, stateDir, extra = []) {
  return [command, "--grant-state-dir", stateDir, ...extra];
}

function main() {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-grant-rust-parity-"));
  try {
    const rustBin = buildRust(work);
    const registry = registryFixture(work);
    const nodeDir = path.join(work, "node-grant");
    const rustDir = path.join(work, "rust-grant");
    let node;
    let rust;

    const both = (command, extra = []) => {
      node = compare(
        runNode(grantArgs(command, nodeDir, extra)),
        runRust(rustBin, grantArgs(command, rustDir, extra)),
        `${command} ${extra.join(" ")}`
      );
      return node;
    };

    both("grant-init", ["--realm", REALM, "--mode", "enforce", "--now", T0]);
    both("grant-check", ["--now", T0]);
    both("grant-check", ["--grant-id", GRANT, "--now", T0]);
    both("grant-check", ["--grant-id", GRANT, "--grant-limit", "2", "--now", T0]);
    for (let index = 0; index < 3; index += 1) {
      both("grant-check", [
        "--grant-id",
        GRANT,
        "--grant-limit",
        "2",
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registry,
        "--now",
        T1,
      ]);
    }
    both("grant-check", [
      "--grant-id",
      GRANT,
      "--grant-limit",
      "2",
      "--grant-role",
      "ops",
      "--registry-state-dir",
      registry,
      "--now",
      T1,
      "--dry-run",
    ]);
    both("grant-report", ["--now", T60]);
    both("grant-show", ["--now", T60]);
    both("grant-verify");

    // Window boundary and retry clamp.
    both("grant-check", [
      "--grant-id",
      GRANT,
      "--grant-limit",
      "2",
      "--grant-role",
      "ops",
      "--registry-state-dir",
      registry,
      "--now",
      T60,
    ]);
    both("grant-report", ["--now", T60]);

    // Observe mode is a separate pair of stores.
    const nodeObserve = path.join(work, "node-observe");
    const rustObserve = path.join(work, "rust-observe");
    const observe = (command, extra = []) => {
      compare(
        runNode(grantArgs(command, nodeObserve, extra)),
        runRust(rustBin, grantArgs(command, rustObserve, extra)),
        `observe ${command}`
      );
    };
    observe("grant-init", ["--mode", "observe", "--now", T0]);
    for (let index = 0; index < 2; index += 1) {
      observe("grant-check", [
        "--grant-id",
        GRANT,
        "--grant-limit",
        "1",
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registry,
        "--now",
        T1,
      ]);
    }
    observe("grant-show", ["--now", T1]);

    // Fail-closed error paths.
    const absent = path.join(work, "absent");
    const nodeError = runNode(grantArgs("grant-check", absent, ["--now", T0]));
    const rustError = runRust(rustBin, grantArgs("grant-check", absent, ["--now", T0]));
    assert.equal(nodeError.status, 2);
    assert.equal(rustError.status, 2);
    assert.equal(rustError.json.error.code, nodeError.json.error.code);
    assert.equal(rustError.json.error.reason, nodeError.json.error.reason);
    const nodeInvalid = runNode(
      grantArgs("grant-check", nodeDir, [
        "--grant-id",
        GRANT,
        "--grant-limit",
        "0",
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registry,
        "--now",
        T0,
      ])
    );
    const rustInvalid = runRust(
      rustBin,
      grantArgs("grant-check", rustDir, [
        "--grant-id",
        GRANT,
        "--grant-limit",
        "0",
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registry,
        "--now",
        T0,
      ])
    );
    assert.equal(nodeInvalid.status, 2);
    assert.equal(rustInvalid.status, 2);
    assert.equal(rustInvalid.json.error.reason, nodeInvalid.json.error.reason);

    // Cross-implementation lock boundary: Node holds the grant lock, Rust must
    // time out with the same reason rather than proceeding.
    const lockPath = path.join(rustDir, "grant-quota.lock");
    const holder = spawn(process.execPath, [LOCK_HOLDER, lockPath], {
      stdio: ["ignore", "pipe", "pipe"],
      encoding: "utf8",
    });
    try {
      const deadline = Date.now() + 5_000;
      while (!fs.existsSync(lockPath)) {
        if (Date.now() > deadline) throw new Error("lock holder did not create the lock");
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
      }
      const locked = runRust(
        rustBin,
        grantArgs("grant-check", rustDir, [
          "--grant-id",
          GRANT,
          "--grant-limit",
          "2",
          "--grant-role",
          "ops",
          "--registry-state-dir",
          registry,
          "--now",
          T2,
          "--lock-timeout-ms",
          "100",
        ])
      );
      assert.equal(locked.status, 2);
      assert.equal(locked.json.error.code, "E_UNAVAILABLE");
      assert.equal(locked.json.error.reason, "grant_quota_lock_timeout");
    } finally {
      holder.kill();
    }

    // The output of the last comparison is intentionally unused.
    void node;
    void rust;
    console.log("PASS: Node<->Rust local grant quota parity, observe mode, errors and lock boundary");
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

main();
