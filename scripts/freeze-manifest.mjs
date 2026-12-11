#!/usr/bin/env node
// Generate or verify the frozen protocol release manifest (mf/1.0.0).
//
// The manifest binds every spec artifact (protocol, schemas, vectors, error table,
// conformance/control contracts) to a SHA256. `--check` also rejects unrecorded files,
// so a worktree cannot quietly add a vector or alter a schema while claiming the same
// frozen release.
//
// Usage:
//   node scripts/freeze-manifest.mjs            # write spec/freeze-mf-1.0.0.json
//   node scripts/freeze-manifest.mjs --check    # verify the current spec tree
//   node scripts/freeze-manifest.mjs --check --root <dir>
//
// --root points at a directory that contains `spec/`; it is used by the negative
// tamper check in scripts/freeze-evidence.ps1.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const RELEASE = "mf/1.0.0";
const PROTOCOL = "mf/0";
const WIRE_MAJOR = 0;
const OWNER_MAIL = "20261211-145228-d2d9e43c";
const EXECUTION_MAIL = "20261211-145535-e7b25e08";
const P1_INPUT = {
  repo: "mingyee_framework",
  commit: "c807ec59a1e37edf1fce8c3cfb03bc65d7e7629e",
  path: "docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md",
  sha256: "f3e0dbf1ce898ecb04714d6dbc9d9a4b44cac7e4130a248da5a29713d498f1c1",
};
const P0_BASELINE = {
  repo: "mingyee_framework",
  commit: "cfa1868eb79aa992c05ad2ba888122d6caf2f972",
};

const args = process.argv.slice(2);
const check = args.includes("--check");
const rootFlag = args.indexOf("--root");
const root = rootFlag >= 0 ? path.resolve(args[rootFlag + 1]) : path.resolve(import.meta.dirname, "..");
const specDir = path.join(root, "spec");
const manifestPath = path.join(specDir, "freeze-mf-1.0.0.json");

if (rootFlag >= 0 && !args[rootFlag + 1]) {
  console.error("freeze-manifest: --root needs a directory");
  process.exit(3);
}
if (!fs.existsSync(specDir)) {
  console.error(`freeze-manifest: no spec directory under ${root}`);
  process.exit(3);
}

function walk(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full));
    else if (entry.isFile()) out.push(full);
  }
  return out;
}

const rel = (file) => path.relative(root, file).split(path.sep).join("/");
const sha256 = (file) => crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");

const artifacts = walk(specDir)
  .filter((file) => path.resolve(file) !== path.resolve(manifestPath))
  .map((file) => ({ path: rel(file), sha256: sha256(file) }))
  .sort((a, b) => a.path.localeCompare(b.path));

if (check) {
  if (!fs.existsSync(manifestPath)) {
    console.error(`freeze-manifest: missing ${rel(manifestPath)}`);
    process.exit(2);
  }
  const doc = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const failures = [];
  if (doc.release !== RELEASE) failures.push(`release: expected ${RELEASE}, got ${doc.release}`);
  if (doc.protocol !== PROTOCOL) failures.push(`protocol: expected ${PROTOCOL}, got ${doc.protocol}`);
  if (doc.wire_major !== WIRE_MAJOR) failures.push(`wire_major: expected ${WIRE_MAJOR}, got ${doc.wire_major}`);
  if (!Array.isArray(doc.artifacts)) failures.push("artifacts: missing or not an array");

  const expected = new Map((doc.artifacts ?? []).map((a) => [a.path, a.sha256]));
  const actual = new Map(artifacts.map((a) => [a.path, a.sha256]));
  for (const [file, hash] of expected) {
    if (!actual.has(file)) failures.push(`missing: ${file}`);
    else if (actual.get(file) !== hash) failures.push(`changed: ${file}`);
  }
  for (const file of actual.keys()) {
    if (!expected.has(file)) failures.push(`unrecorded: ${file}`);
  }

  if (failures.length > 0) {
    console.error(`FAIL ${RELEASE} spec tree does not match the freeze manifest:`);
    for (const failure of failures) console.error(`  ${failure}`);
    process.exit(2);
  }
  console.log(`PASS ${RELEASE}: ${artifacts.length} spec artifacts match ${rel(manifestPath)}`);
  console.log(`manifest_sha256 ${sha256(manifestPath)}`);
  process.exit(0);
}

const manifest = {
  release: RELEASE,
  protocol: PROTOCOL,
  wire_major: WIRE_MAJOR,
  status: "frozen",
  frozen_at: new Date().toISOString(),
  owner_decision: {
    decision: "D1-D18 all A",
    owner_mail: OWNER_MAIL,
    execution_mail: EXECUTION_MAIL,
    p1_input: P1_INPUT,
  },
  p0_baseline: P0_BASELINE,
  artifacts,
};

fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
console.log(`wrote ${rel(manifestPath)} (${artifacts.length} artifacts)`);
console.log(`manifest_sha256 ${sha256(manifestPath)}`);
