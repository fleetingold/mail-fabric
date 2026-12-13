// Live Node <-> Rust parity for the RIK issuer signing and bundle import core.
//
// 1. Every committed `fixtures/rik-cli/cases.json` case is replayed through
//    both real CLIs; exit code, stdout JSON, store bytes and audit bytes must
//    be identical.
// 2. The same `fixtures/rik-issuer` registry is signed by both CLIs; the
//    emitted bundle bytes and stdout must be identical.
// 3. The receiver import of those signed bundles must produce byte-identical
//    stores/audits in both implementations.
//
// If neither a Rust binary nor cargo is available the script skips explicitly
// (never a silent pass).

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUST_DIR = path.resolve(HERE, "..");
const CORE = path.resolve(HERE, "../..");
const NODE_CLI = path.join(CORE, "node/src/rik-cli.mjs");
const FIXTURE = path.join(CORE, "fixtures/rik-cli");
const ISSUER = path.join(CORE, "fixtures/rik-issuer");
const CROSS = path.join(CORE, "fixtures/cross-realm-rik");
const TRUST = path.join(CROSS, "trust.json");
const SEED_A = path.join(ISSUER, "rik-seed-a.hex");
const RUST_BIN = path.join(
  RUST_DIR,
  "target",
  "debug",
  process.platform === "win32" ? "mf-rik.exe" : "mf-rik"
);
const NOW = "2026-12-13T04:00:00.000Z";
const EXPIRES = "2026-12-14T04:00:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const GRANT_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90";
const REVOKE_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f91";

function ensureBinary() {
  if (fs.existsSync(RUST_BIN)) return true;
  const probe = spawnSync("cargo", ["--version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    console.log("SKIP: Rust binary is absent and cargo is unavailable; parity was not verified");
    return false;
  }
  const build = spawnSync("cargo", ["build", "--bin", "mf-rik"], {
    cwd: RUST_DIR,
    encoding: "utf8",
  });
  if (build.status !== 0) {
    console.error(`cargo build failed:\n${build.stdout}\n${build.stderr}`);
    process.exit(1);
  }
  return fs.existsSync(RUST_BIN);
}

function runNode(args) {
  return spawnSync(process.execPath, [NODE_CLI, ...args], { encoding: "utf8" });
}

function runRust(args) {
  return spawnSync(RUST_BIN, args, { encoding: "utf8" });
}

function readOrNull(file) {
  try {
    return fs.readFileSync(file);
  } catch {
    return null;
  }
}

function sameBytes(left, right) {
  return left === null ? right === null : right !== null && left.equals(right);
}

let failures = 0;
let checks = 0;

function fail(label, detail) {
  failures += 1;
  console.error(`FAIL ${label}: ${detail}`);
}

function normalizedStdout(text) {
  try {
    const value = JSON.parse(text);
    if (value && value.error) delete value.error.message;
    return JSON.stringify(value);
  } catch {
    return text;
  }
}

function compare(label, node, rust) {
  checks += 1;
  if (node.status !== rust.status) {
    fail(label, `exit ${node.status} (Node) vs ${rust.status} (Rust)`);
    return;
  }
  const nodeOut = normalizedStdout(node.stdout);
  const rustOut = normalizedStdout(rust.stdout);
  if (nodeOut !== rustOut) {
    fail(label, `stdout differs\nNode: ${node.stdout}\nRust: ${rust.stdout}`);
    return;
  }
  if (node.stderr !== rust.stderr) {
    fail(label, `stderr differs\nNode: ${node.stderr}\nRust: ${rust.stderr}`);
  }
}

function compareState(label, nodeDir, rustDir) {
  checks += 1;
  const nodeStore = readOrNull(path.join(nodeDir, "peer-grants.json"));
  const rustStore = readOrNull(path.join(rustDir, "peer-grants.json"));
  const nodeAudit = readOrNull(path.join(nodeDir, "peer-grants-audit.jsonl"));
  const rustAudit = readOrNull(path.join(rustDir, "peer-grants-audit.jsonl"));
  if (!sameBytes(nodeStore, rustStore)) {
    fail(label, "store bytes differ");
    return;
  }
  if (!sameBytes(nodeAudit, rustAudit)) {
    fail(label, "audit bytes differ");
  }
}

function replayFixtureCases(work) {
  const cases = JSON.parse(fs.readFileSync(path.join(FIXTURE, "cases.json"), "utf8"));
  for (const [index, caseSpec] of cases.cases.entries()) {
    const nodeDir = path.join(work, `case-${index}-node`);
    const rustDir = path.join(work, `case-${index}-rust`);
    fs.mkdirSync(nodeDir, { recursive: true });
    fs.mkdirSync(rustDir, { recursive: true });
    if (caseSpec.setup_store) {
      for (const dir of [nodeDir, rustDir]) {
        fs.copyFileSync(path.join(FIXTURE, caseSpec.setup_store), path.join(dir, "peer-grants.json"));
      }
    }
    const args = [
      caseSpec.command,
      "--state-dir",
      null,
      "--realm",
      "win-b",
      "--trust",
      TRUST,
      "--bundle",
      path.join(FIXTURE, caseSpec.bundle),
      "--now",
      caseSpec.now ?? NOW,
    ];
    const nodeArgs = args.map((arg) => (arg === null ? nodeDir : arg));
    const rustArgs = args.map((arg) => (arg === null ? rustDir : arg));
    if (caseSpec.dry_run) {
      nodeArgs.push("--dry-run");
      rustArgs.push("--dry-run");
    }
    const node = runNode(nodeArgs);
    const rust = runRust(rustArgs);
    compare(`fixture ${caseSpec.name}`, node, rust);
    compareState(`fixture ${caseSpec.name}`, nodeDir, rustDir);
  }
}

function replayEpochUpdate(work) {
  const nodeDir = path.join(work, "update-node");
  const rustDir = path.join(work, "update-rust");
  fs.mkdirSync(nodeDir, { recursive: true });
  fs.mkdirSync(rustDir, { recursive: true });
  for (const dir of [nodeDir, rustDir]) {
    fs.copyFileSync(path.join(FIXTURE, "store-grant-only.json"), path.join(dir, "peer-grants.json"));
  }
  const args = [
    "grant-import",
    "--state-dir",
    null,
    "--realm",
    "win-b",
    "--trust",
    TRUST,
    "--bundle",
    path.join(FIXTURE, "bundle-grant-epoch-8.json"),
    "--now",
    NOW,
  ];
  const node = runNode(args.map((arg) => (arg === null ? nodeDir : arg)));
  const rust = runRust(args.map((arg) => (arg === null ? rustDir : arg)));
  compare("epoch update import", node, rust);
  compareState("epoch update import", nodeDir, rustDir);
}

function signParity(work, label, command, registryFixture, bundleId, extra = []) {
  const nodeRegistry = path.join(work, `${label}-node-registry`);
  const rustRegistry = path.join(work, `${label}-rust-registry`);
  fs.mkdirSync(nodeRegistry, { recursive: true });
  fs.mkdirSync(rustRegistry, { recursive: true });
  fs.copyFileSync(path.join(ISSUER, registryFixture), path.join(nodeRegistry, "registry.json"));
  fs.copyFileSync(path.join(ISSUER, registryFixture), path.join(rustRegistry, "registry.json"));
  const out = path.join(work, `${label}-bundle.json`);
  const base = [
    command,
    "--state-dir",
    null,
    "--realm",
    "win-a",
    "--trust",
    TRUST,
    "--rik-key",
    SEED_A,
    "--rik-key-id",
    "rik-win-a-1",
    "--grant-id",
    GRANT,
    "--out",
    out,
    "--now",
    NOW,
    "--expires-at",
    EXPIRES,
    "--bundle-id",
    bundleId,
  ];
  for (const value of extra) base.push(value);
  const node = runNode(base.map((arg) => (arg === null ? nodeRegistry : arg)));
  const nodeBytes = readOrNull(out);
  fs.rmSync(out, { force: true });
  const rust = runRust(base.map((arg) => (arg === null ? rustRegistry : arg)));
  const rustBytes = readOrNull(out);
  compare(`${label} sign`, node, rust);
  checks += 1;
  if (!sameBytes(nodeBytes, rustBytes)) {
    fail(`${label} sign`, "bundle bytes differ");
  } else {
    console.log(`PASS ${label} sign: ${nodeBytes.length} bytes identical`);
  }
  return out;
}

function importParity(work, label, bundle) {
  const nodeDir = path.join(work, `${label}-node-import`);
  const rustDir = path.join(work, `${label}-rust-import`);
  fs.mkdirSync(nodeDir, { recursive: true });
  fs.mkdirSync(rustDir, { recursive: true });
  const args = [
    label.startsWith("revoke") ? "revoke-import" : "grant-import",
    "--state-dir",
    null,
    "--realm",
    "win-b",
    "--trust",
    TRUST,
    "--bundle",
    bundle,
    "--now",
    NOW,
  ];
  const first = runNode(args.map((arg) => (arg === null ? nodeDir : arg)));
  const second = runRust(args.map((arg) => (arg === null ? rustDir : arg)));
  compare(`${label} import`, first, second);
  compareState(`${label} import`, nodeDir, rustDir);
  return { nodeDir, rustDir };
}

if (!ensureBinary()) process.exit(0);

const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-rik-issuer-parity-"));
try {
  replayFixtureCases(work);
  replayEpochUpdate(work);
  const grantBundle = signParity(work, "grant", "grant-sign", "registry.json", GRANT_BUNDLE_ID);
  const principalBundle = signParity(
    work,
    "principal",
    "grant-sign",
    "registry.json",
    "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f92",
    ["--from-principal", "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"]
  );
  const revokeBundle = signParity(
    work,
    "revoke",
    "revoke-sign",
    "registry-revoked.json",
    REVOKE_BUNDLE_ID
  );
  importParity(work, "grant", grantBundle);
  importParity(work, "principal", principalBundle);
  importParity(work, "revoke", revokeBundle);
  // Cross order: grant then revoke into the same store, in both implementations.
  const mixed = path.join(work, "mixed");
  importParity(mixed, "grant-first", grantBundle);
  const mixedNode = path.join(mixed, "grant-first-node-import");
  const mixedRust = path.join(mixed, "grant-first-rust-import");
  const revokeArgs = [
    "revoke-import",
    "--state-dir",
    null,
    "--realm",
    "win-b",
    "--trust",
    TRUST,
    "--bundle",
    revokeBundle,
    "--now",
    NOW,
  ];
  const nodeRevoke = runNode(revokeArgs.map((arg) => (arg === null ? mixedNode : arg)));
  const rustRevoke = runRust(revokeArgs.map((arg) => (arg === null ? mixedRust : arg)));
  compare("grant-then-revoke import", nodeRevoke, rustRevoke);
  compareState("grant-then-revoke import", mixedNode, mixedRust);
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}

if (failures > 0) {
  console.error(`FAIL: ${failures} RIK issuer/import parity check(s) failed`);
  process.exit(1);
}
console.log(`PASS: ${checks} Node/Rust RIK issuer+import parity checks are byte-identical`);
