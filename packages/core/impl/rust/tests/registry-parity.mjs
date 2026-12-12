// Live Node <-> Rust parity for the registry management CLI.
//
// Drives both implementations with the committed deterministic command
// fixture, comparing every stdout byte and every `registry.json` snapshot.
// The Rust binary is built on demand when it is missing; if neither a binary
// nor a cargo toolchain is available the script skips explicitly (never a
// silent pass).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUST_DIR = path.resolve(HERE, "..");
const REPO_ROOT = path.resolve(HERE, "../../../../..");
const NODE_CLI = path.join(REPO_ROOT, "packages/core/impl/node/src/registry-cli.mjs");
const FIXTURE = path.join(HERE, "fixtures/registry");
const RUST_BIN = path.join(
  RUST_DIR,
  "target",
  "debug",
  process.platform === "win32" ? "mf-registry.exe" : "mf-registry"
);

function ensureBinary() {
  if (fs.existsSync(RUST_BIN)) return true;
  const probe = spawnSync("cargo", ["--version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    console.log("SKIP: Rust binary is absent and cargo is unavailable; parity was not verified");
    return false;
  }
  const build = spawnSync("cargo", ["build", "--bins"], { cwd: RUST_DIR, encoding: "utf8" });
  if (build.status !== 0) {
    console.error(`cargo build failed:\n${build.stdout}\n${build.stderr}`);
    process.exit(1);
  }
  return fs.existsSync(RUST_BIN);
}

if (!ensureBinary()) process.exit(0);

const fixture = JSON.parse(fs.readFileSync(path.join(FIXTURE, "commands.json"), "utf8"));
const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-rust-parity-"));
const nodeDir = path.join(work, "node-store");
const rustDir = path.join(work, "rust-store");
let failures = 0;

for (let index = 0; index < fixture.commands.length; index += 1) {
  const command = fixture.commands[index];
  const args = [...command.args, "--state-dir"];
  const nodeRun = spawnSync(process.execPath, [NODE_CLI, ...args, nodeDir], { encoding: "utf8" });
  const rustRun = spawnSync(RUST_BIN, [...args, rustDir], { encoding: "utf8" });
  if (nodeRun.status !== command.status) {
    failures += 1;
    console.error(`step ${index}: Node status ${nodeRun.status} != fixture ${command.status}`);
  }
  if (nodeRun.stdout !== command.stdout) {
    failures += 1;
    console.error(`step ${index}: Node stdout drifted from the fixture`);
  }
  if (rustRun.status !== nodeRun.status) {
    failures += 1;
    console.error(`step ${index}: status differs: Node ${nodeRun.status} vs Rust ${rustRun.status}`);
  }
  if (rustRun.stdout !== nodeRun.stdout) {
    failures += 1;
    console.error(`step ${index}: stdout differs`);
    console.error(`  Node: ${nodeRun.stdout.trim()}`);
    console.error(`  Rust: ${rustRun.stdout.trim()}`);
  }
  if (rustRun.stderr !== "") {
    failures += 1;
    console.error(`step ${index}: Rust wrote stderr: ${rustRun.stderr.trim()}`);
  }
  const nodeFile = path.join(nodeDir, "registry.json");
  const rustFile = path.join(rustDir, "registry.json");
  if (fs.existsSync(nodeFile) || fs.existsSync(rustFile)) {
    const nodeBytes = fs.existsSync(nodeFile) ? fs.readFileSync(nodeFile) : Buffer.alloc(0);
    const rustBytes = fs.existsSync(rustFile) ? fs.readFileSync(rustFile) : Buffer.alloc(0);
    if (!nodeBytes.equals(rustBytes)) {
      failures += 1;
      console.error(`step ${index}: registry.json bytes differ`);
    }
  }
}

fs.rmSync(work, { recursive: true, force: true });
if (failures !== 0) {
  console.error(`FAIL: ${failures} parity difference(s)`);
  process.exit(1);
}
console.log(`PASS: ${fixture.commands.length} Node/Rust registry steps byte-identical`);
