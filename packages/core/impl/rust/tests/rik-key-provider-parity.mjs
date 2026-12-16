// Live Node <-> Rust <-> Go parity for the M1.4 RIK DPAPI key provider.
//
// 1. Node protects the committed synthetic issuer seed with real Windows DPAPI
//    (CurrentUser).
// 2. Node and Rust `mf-rik` sign the same grant with that DPAPI blob; the emitted
//    bundle bytes and stdout sha256 must be identical to each other and to the
//    committed Node-generated plaintext fixture.
// 3. Go loads the same Node-produced DPAPI blob through `internal/rik` and must
//    derive the same public key as the plaintext seed.
//
// On non-Windows or when a toolchain is absent the script skips explicitly
// (never a silent pass). It never prints the seed or blob bytes.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { dpapiProtectBytes } from "../../node/src/rik/key-provider.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const RUST_DIR = path.resolve(HERE, "..");
const GO_DIR = path.resolve(HERE, "../../go");
const CORE = path.resolve(HERE, "../..");
const NODE_CLI = path.join(CORE, "node/src/rik-cli.mjs");
const ISSUER = path.join(CORE, "fixtures/rik-issuer");
const CROSS = path.join(CORE, "fixtures/cross-realm-rik");
const TRUST = path.join(CROSS, "trust.json");
const SEED_A = path.join(ISSUER, "rik-seed-a.hex");
const REGISTRY = path.join(ISSUER, "registry.json");
const EXPECTED_BUNDLE = path.join(ISSUER, "bundle-grant-signed.json");
const RUST_BIN = path.join(
  RUST_DIR,
  "target",
  "debug",
  process.platform === "win32" ? "mf-rik.exe" : "mf-rik"
);
const NOW = "2026-12-13T04:00:00.000Z";
const EXPIRES = "2026-12-14T04:00:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90";

function ensureRustBinary() {
  if (fs.existsSync(RUST_BIN)) return true;
  const probe = spawnSync("cargo", ["--version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    console.log("SKIP: Rust binary is absent and cargo is unavailable; parity was not verified");
    return false;
  }
  const build = spawnSync("cargo", ["build", "--locked", "--bin", "mf-rik"], {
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

function signArgs(seedFile, provider, out) {
  const args = [
    "grant-sign",
    "--state-dir",
    ISSUER,
    "--realm",
    "win-a",
    "--trust",
    TRUST,
    "--rik-key",
    seedFile,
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
    BUNDLE_ID,
  ];
  if (provider !== null) args.push("--rik-key-provider", provider);
  return args;
}

let failures = 0;
let checks = 0;

function fail(label, detail) {
  failures += 1;
  console.error(`FAIL ${label}: ${detail}`);
}

function check(label, condition, detail) {
  checks += 1;
  if (!condition) fail(label, detail);
}

if (process.platform !== "win32") {
  console.log("SKIP: Windows DPAPI is only available on win32; parity was not verified");
  process.exit(0);
}
if (!ensureRustBinary()) process.exit(0);

const seedText = fs.readFileSync(SEED_A, "utf8").trim();
const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-m14-dpapi-parity-"));
try {
  const protectedFile = path.join(work, "rik-seed-a.dpapi");
  fs.writeFileSync(protectedFile, dpapiProtectBytes(Buffer.from(seedText, "utf8")));

  const nodePlainOut = path.join(work, "node-plain.json");
  const nodeDpapiOut = path.join(work, "node-dpapi.json");
  const rustDpapiOut = path.join(work, "rust-dpapi.json");

  const nodePlain = runNode(signArgs(SEED_A, null, nodePlainOut));
  const nodeDpapi = runNode(signArgs(protectedFile, "dpapi", nodeDpapiOut));
  const rustDpapi = runRust(signArgs(protectedFile, "dpapi", rustDpapiOut));

  check("node plaintext grant-sign", nodePlain.status === 0, `exit ${nodePlain.status}`);
  check("node DPAPI grant-sign", nodeDpapi.status === 0, `exit ${nodeDpapi.status}`);
  check("rust DPAPI grant-sign", rustDpapi.status === 0, `exit ${rustDpapi.status}`);

  if (nodePlain.status === 0 && nodeDpapi.status === 0 && rustDpapi.status === 0) {
    const nodePlainJson = JSON.parse(nodePlain.stdout);
    const nodeDpapiJson = JSON.parse(nodeDpapi.stdout);
    const rustDpapiJson = JSON.parse(rustDpapi.stdout);
    const expected = fs.readFileSync(EXPECTED_BUNDLE);
    const nodePlainBytes = fs.readFileSync(nodePlainOut);
    const nodeDpapiBytes = fs.readFileSync(nodeDpapiOut);
    const rustDpapiBytes = fs.readFileSync(rustDpapiOut);

    check(
      "Node plaintext == committed fixture",
      nodePlainBytes.equals(expected),
      "bytes differ"
    );
    check("Node DPAPI == Node plaintext", nodeDpapiBytes.equals(nodePlainBytes), "bytes differ");
    check("Rust DPAPI == Node DPAPI", rustDpapiBytes.equals(nodeDpapiBytes), "bytes differ");
    check(
      "stdout sha256 parity",
      nodePlainJson.sha256 === nodeDpapiJson.sha256 &&
        nodeDpapiJson.sha256 === rustDpapiJson.sha256,
      "sha256 differs"
    );
    check(
      "bundle sha256 matches bytes",
      crypto.createHash("sha256").update(rustDpapiBytes).digest("hex") ===
        rustDpapiJson.sha256,
      "sha256 does not match emitted bytes"
    );
    for (const [label, output] of [
      ["node plaintext", nodePlain],
      ["node DPAPI", nodeDpapi],
      ["rust DPAPI", rustDpapi],
    ]) {
      check(
        `${label} output has no seed`,
        !output.stdout.includes(seedText) && !output.stderr.includes(seedText),
        "seed text appeared in process output"
      );
    }
  }

  const goProbe = spawnSync("go", ["version"], { encoding: "utf8" });
  if (goProbe.status !== 0) {
    console.log("SKIP: Go toolchain is unavailable; Go interop was not verified");
  } else {
    const go = spawnSync(
      "go",
      [
        "test",
        "-tags",
        "dpapi_interop",
        "./internal/rik",
        "-run",
        "TestNodeDPAPIBlobInterop",
        "-count=1",
      ],
      {
        cwd: GO_DIR,
        encoding: "utf8",
        env: {
          ...process.env,
          MF_M14_NODE_DPAPI_BLOB: protectedFile,
          MF_M14_NODE_DPAPI_SEED: SEED_A,
          MF_M14_NODE_DPAPI_KEY_ID: "rik-win-a-1",
        },
      }
    );
    checks += 1;
    if (go.status !== 0) {
      fail("Go reads Node DPAPI blob", `exit ${go.status}\n${go.stdout}\n${go.stderr}`);
    }
  }
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}

if (failures > 0) {
  console.error(`FAIL: ${failures} of ${checks} parity checks failed`);
  process.exit(1);
}
console.log(`PASS: ${checks} parity checks passed (Node/Rust/Go on Windows CurrentUser DPAPI)`);
