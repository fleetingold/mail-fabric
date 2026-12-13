// Live Node <-> Rust parity for the RIK offline bundle export.
//
// The fixture generator (Node) signs the expected bundle with fixed synthetic
// seeds. This script runs the real Rust `mf-rik` CLI against the same confirmed
// store and clock/id inputs, compares the exported bytes byte for byte, and
// independently verifies the Node fixture bundle signature. If neither a Rust
// binary nor cargo is available the script skips explicitly (never a silent
// pass).

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { canonicalizeBytes } from "../../node/src/jcs.mjs";
import { loadTrustFile } from "../../node/src/transport/trust.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUST_DIR = path.resolve(HERE, "..");
const CORE = path.resolve(HERE, "../..");
const FIXTURE = path.join(CORE, "fixtures/rik-cli");
const CROSS = path.join(CORE, "fixtures/cross-realm-rik");
const TRUST = path.join(CROSS, "trust.json");
const SEED = path.join(FIXTURE, "rik-seed-b.hex");
const RUST_BIN = path.join(
  RUST_DIR,
  "target",
  "debug",
  process.platform === "win32" ? "mf-rik.exe" : "mf-rik"
);

const BUNDLE_BODY_KEYS = [
  "format",
  "bundle_id",
  "signer_realm",
  "realm",
  "created_at",
  "expires_at",
  "grants",
  "revokes",
];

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

function bodyOf(record, keys) {
  return Object.fromEntries(keys.map((key) => [key, record[key]]));
}

function verifyBundleSignature(trust, bundle) {
  const signer = trust.realms.get(bundle.signer_realm);
  if (!signer || bundle.sig.key_id !== signer.rikKeyId) return false;
  const key = crypto.createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: signer.rikPub.toString("base64url") },
    format: "jwk",
  });
  return crypto.verify(
    null,
    canonicalizeBytes(bodyOf(bundle, BUNDLE_BODY_KEYS)),
    key,
    Buffer.from(bundle.sig.value, "base64url")
  );
}

if (!ensureBinary()) process.exit(0);

const cases = JSON.parse(fs.readFileSync(path.join(FIXTURE, "cases.json"), "utf8"));
const trust = loadTrustFile(TRUST);
const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-rik-export-parity-"));
let failures = 0;

function check(label, command, exportSpec) {
  const stateDir = path.join(work, `${label}-state`);
  const out = path.join(work, `${label}.json`);
  fs.mkdirSync(stateDir, { recursive: true });
  const storeSource = path.resolve(FIXTURE, exportSpec.store);
  fs.copyFileSync(storeSource, path.join(stateDir, "peer-grants.json"));

  const args = [
    command,
    "--state-dir",
    stateDir,
    "--realm",
    "win-b",
    "--trust",
    TRUST,
    "--rik-key",
    SEED,
    "--rik-key-id",
    "rik-win-b-1",
    "--out",
    out,
    "--all",
    "--now",
    exportSpec.now,
    "--expires-at",
    exportSpec.expires_at,
    "--bundle-id",
    exportSpec.bundle_id,
  ];
  const run = spawnSync(RUST_BIN, args, { encoding: "utf8" });
  if (run.status !== 0) {
    failures += 1;
    console.error(`${label}: Rust export failed (${run.status})\n${run.stdout}\n${run.stderr}`);
    return;
  }
  if (run.stderr !== "") {
    failures += 1;
    console.error(`${label}: Rust wrote stderr: ${run.stderr.trim()}`);
  }
  const expectedFile = path.join(FIXTURE, exportSpec.out);
  const expectedBytes = fs.readFileSync(expectedFile);
  const actualBytes = fs.readFileSync(out);
  if (!actualBytes.equals(expectedBytes)) {
    failures += 1;
    console.error(`${label}: exported bytes differ from the Node fixture`);
    return;
  }
  const bundle = JSON.parse(actualBytes.toString("utf8"));
  if (!verifyBundleSignature(trust, bundle)) {
    failures += 1;
    console.error(`${label}: Node failed to verify the Rust-exported bundle signature`);
    return;
  }
  console.log(`PASS ${label}: ${actualBytes.length} bytes byte-identical, Node signature valid`);
}

check("grant-export", "grant-export", cases.export);
check("revoke-export", "revoke-export", cases.export_revoke);

fs.rmSync(work, { recursive: true, force: true });
if (failures > 0) {
  console.error(`FAIL: ${failures} RIK export parity check(s) failed`);
  process.exit(1);
}
console.log("PASS: Rust export matches the Node-generated signed bundles");
