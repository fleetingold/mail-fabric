// Live Node <-> Go <-> Rust parity for the local quota CLI.
//
// The same deterministic command sequence is run by all three implementations,
// each in its own state directory. Every exit status and parsed JSON result is
// compared, and the resulting `quota.json` / `quota-config.json` files are
// compared semantically (the Node/Go map order differs by design).
//
// Also covers the two cross-implementation failure boundaries: an absent store
// (E_UNAVAILABLE/quota_not_initialized) and a live/stale `quota.lock`.
//
// Explicit skip: if the Go or Rust toolchain is unavailable the script says so
// and does not report a pass.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUST_DIR = path.resolve(HERE, "..");
const REPO_ROOT = path.resolve(HERE, "../../../../..");
const NODE_CLI = path.join(REPO_ROOT, "packages/core/impl/node/src/quota-cli.mjs");
const GO_DIR = path.join(REPO_ROOT, "packages/core/impl/go");
const IS_WINDOWS = process.platform === "win32";

const T0 = "2026-12-13T04:00:00.000Z";
const T10 = "2026-12-13T04:00:10.000Z";
const T20 = "2026-12-13T04:00:20.000Z";
const T30 = "2026-12-13T04:00:30.000Z";
const T40 = "2026-12-13T04:00:40.000Z";
const T60 = "2026-12-13T04:01:00.000Z";
const T120 = "2026-12-13T04:02:00.000Z";
const T180 = "2026-12-13T04:03:00.000Z";

const CONFIG = {
  quota: "mf-quota-config/1",
  realm: "win-a",
  dimensions: {
    peer: { algorithm: "token_bucket", limit: 1, burst: 2, window_ms: 60000, mode: "enforce" },
    realm: { algorithm: "token_bucket", limit: 10, burst: 2, window_ms: 60000, mode: "enforce" },
    role: { algorithm: "token_bucket", limit: 10, burst: 2, window_ms: 60000, mode: "enforce" },
    topic: { algorithm: "token_bucket", limit: 10, burst: 2, window_ms: 60000, mode: "enforce" },
    principal: { algorithm: "token_bucket", limit: 1, burst: 2, window_ms: 60000, mode: "enforce" },
  },
  overrides: [
    {
      id: "topic:task",
      dimension: "topic",
      value: "task",
      algorithm: "fixed_window",
      limit: 2,
      burst: 0,
      window_ms: 60000,
      mode: "enforce",
    },
    {
      id: "principal-skipme",
      dimension: "principal",
      value: "skipme",
      algorithm: "token_bucket",
      limit: 1,
      burst: 1,
      window_ms: 60000,
      mode: "off",
    },
  ],
};

const COMMANDS = [
  ["init", "--realm", "win-a", "--now", T0, "--config", "{config}"],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--peer", "node-a", "--role", "main", "--now", T0],
  ["check", "--topic", "task", "--now", T10],
  ["check", "--topic", "task", "--now", T20],
  ["check", "--topic", "task", "--now", T30],
  ["check", "--principal", "skipme", "--now", T0],
  ["check", "--peer", "node-a", "--realm", "win-a", "--role", "main", "--topic", "task", "--principal", "alice", "--now", T0],
  ["check", "--peer", "node-a", "--role", "main", "--now", T0],
  ["check", "--topic", "task", "--now", T40, "--dry-run"],
  ["report", "--now", T60],
  ["show", "--now", T60],
  ["verify"],
  ["check", "--principal", "alice", "--now", T60],
  ["check", "--principal", "alice", "--now", T120],
  ["report", "--now", T120],
];

function build(work) {
  const go = spawnSync("go", ["build", "-trimpath", "-o", path.join(work, `mf-quota-go${IS_WINDOWS ? ".exe" : ""}`), "./cmd/mf-quota"], {
    cwd: GO_DIR,
    encoding: "utf8",
  });
  if (go.status !== 0) throw new Error(`go build failed:\n${go.stdout}\n${go.stderr}`);

  const cargo = spawnSync("cargo", ["build", "--locked", "--bin", "mf-quota"], {
    cwd: RUST_DIR,
    encoding: "utf8",
  });
  if (cargo.status !== 0) throw new Error(`cargo build failed:\n${cargo.stdout}\n${cargo.stderr}`);
  const rustBin = path.join(RUST_DIR, "target", "debug", `mf-quota${IS_WINDOWS ? ".exe" : ""}`);
  if (!fs.existsSync(rustBin)) throw new Error(`Rust binary missing: ${rustBin}`);
  return { goBin: path.join(work, `mf-quota-go${IS_WINDOWS ? ".exe" : ""}`), rustBin };
}

function run(impl, bin, args, stateDir) {
  const full = [...args, "--state-dir", stateDir];
  if (impl === "node") {
    return spawnSync(process.execPath, [NODE_CLI, ...full], { encoding: "utf8" });
  }
  return spawnSync(bin, full, { encoding: "utf8" });
}

function parse(output, label) {
  try {
    return JSON.parse(output.stdout);
  } catch (error) {
    throw new Error(`${label}: stdout is not JSON: ${error.message}\n${output.stdout}`);
  }
}

const goProbe = spawnSync("go", ["version"], { encoding: "utf8" });
if (goProbe.status !== 0) {
  console.log("SKIP: Go toolchain is unavailable; three-way quota parity was not verified");
  process.exit(0);
}
const cargoProbe = spawnSync("cargo", ["--version"], { encoding: "utf8" });
if (cargoProbe.status !== 0) {
  console.log("SKIP: cargo is unavailable; three-way quota parity was not verified");
  process.exit(0);
}

const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-quota-threeway-"));
let failures = 0;
let steps = 0;

try {
  const configPath = path.join(work, "config.json");
  fs.writeFileSync(configPath, `${JSON.stringify(CONFIG, null, 2)}\n`, "utf8");
  const { goBin, rustBin } = build(work);
  const bins = { go: goBin, rust: rustBin };
  const dirs = {
    node: path.join(work, "node"),
    go: path.join(work, "go"),
    rust: path.join(work, "rust"),
  };

  for (const [index, rawArgs] of COMMANDS.entries()) {
    const args = rawArgs.map((arg) => (arg === "{config}" ? configPath : arg));
    const runs = {
      node: run("node", null, args, dirs.node),
      go: run("go", bins.go, args, dirs.go),
      rust: run("rust", bins.rust, args, dirs.rust),
    };
    steps += 1;
    const reference = runs.node;
    const referenceJson = parse(reference, `node step ${index}`);
    for (const impl of ["go", "rust"]) {
      const candidate = runs[impl];
      if (candidate.status !== reference.status) {
        failures += 1;
        console.error(`step ${index} (${args[0]}): ${impl} exit ${candidate.status} != node ${reference.status}`);
      }
      try {
        assert.deepEqual(parse(candidate, `${impl} step ${index}`), referenceJson);
      } catch (error) {
        failures += 1;
        console.error(`step ${index} (${args[0]}): ${impl} JSON differs from node: ${error.message}`);
      }
      if (impl === "rust" && candidate.stderr !== "") {
        failures += 1;
        console.error(`step ${index}: Rust wrote stderr: ${candidate.stderr.trim()}`);
      }
    }
  }

  const stateFiles = ["quota.json", "quota-config.json"];
  for (const name of stateFiles) {
    const values = Object.fromEntries(
      ["node", "go", "rust"].map((impl) => [
        impl,
        JSON.parse(fs.readFileSync(path.join(dirs[impl], name), "utf8")),
      ])
    );
    for (const impl of ["go", "rust"]) {
      try {
        assert.deepEqual(values[impl], values.node);
      } catch (error) {
        failures += 1;
        console.error(`${name}: ${impl} differs from node: ${error.message}`);
      }
    }
  }

  // Error boundary: an absent store is the same fail-closed decision. The
  // detail.path legitimately contains the per-implementation directory.
  for (const impl of ["node", "go", "rust"]) {
    const absent = path.join(work, `${impl}-absent`);
    const output = run(impl, bins[impl], ["check", "--principal", "alice", "--now", T0], absent);
    const value = parse(output, `${impl} absent store`);
    if (output.status !== 2 || value?.error?.code !== "E_UNAVAILABLE" || value?.error?.reason !== "quota_not_initialized") {
      failures += 1;
      console.error(`${impl} absent store: unexpected result: ${output.stdout.trim()}`);
    }
  }

  // Lock boundary: a live lock times out in every implementation; a stale lock
  // is taken over and released. The lock file is plain JSON, so it is
  // interoperable between Node/Go/Rust.
  const lockPayload = JSON.stringify({
    pid: 999999,
    token: "cross-impl-holder",
    at: T0,
  });
  for (const impl of ["node", "go", "rust"]) {
    fs.writeFileSync(path.join(dirs[impl], "quota.lock"), `${lockPayload}\n`, "utf8");
  }
  for (const impl of ["node", "go", "rust"]) {
    const output = run(impl, bins[impl], ["check", "--principal", "alice", "--now", T180], dirs[impl]);
    const value = parse(output, `${impl} live lock`);
    if (output.status !== 2 || value?.error?.code !== "E_UNAVAILABLE" || value?.error?.reason !== "quota_lock_timeout") {
      failures += 1;
      console.error(`${impl} live lock: unexpected result: ${output.stdout.trim()}`);
    }
  }
  const old = new Date(Date.now() - 3_600_000);
  for (const impl of ["node", "go", "rust"]) {
    fs.utimesSync(path.join(dirs[impl], "quota.lock"), old, old);
  }
  for (const impl of ["node", "go", "rust"]) {
    const output = run(impl, bins[impl], ["check", "--principal", "alice", "--now", T180], dirs[impl]);
    const value = parse(output, `${impl} stale lock`);
    if (output.status !== 0 || value?.allowed !== true) {
      failures += 1;
      console.error(`${impl} stale lock: unexpected result: ${output.stdout.trim()}`);
    }
    if (fs.existsSync(path.join(dirs[impl], "quota.lock"))) {
      failures += 1;
      console.error(`${impl} stale lock: lock was not released`);
    }
  }
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}

if (failures !== 0) {
  console.error(`FAIL: ${failures} parity difference(s) across ${steps} commands`);
  process.exit(1);
}
console.log(`PASS: ${steps} Node/Go/Rust quota commands identical, state semantically identical, lock boundary identical`);
