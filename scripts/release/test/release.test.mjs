// Release tooling tests. These run in the required `Release tooling` CI job
// and do not need network access or a full git history.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const SCRIPTS = path.join(ROOT, "scripts/release");

function run(script, args = []) {
  return spawnSync(process.execPath, [path.join(SCRIPTS, script), ...args], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "mf-release-test-"));
}

test("version surfaces agree and are SemVer", () => {
  const result = run("verify-version.mjs", ["--json"]);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.result, "pass");
  assert.equal(report.versions.length, 1);
  assert.match(report.version, /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/);
});

test("SBOM is SPDX 2.3 with a valid relationship graph", () => {
  const dir = tempDir();
  try {
    const out = path.join(dir, "sbom.spdx.json");
    const result = run("sbom.mjs", [
      "--out",
      out,
      "--version",
      "0.1.0-alpha.2",
      "--commit",
      "0123456789abcdef0123456789abcdef01234567",
    ]);
    assert.equal(result.status, 0, result.stderr);
    const doc = JSON.parse(fs.readFileSync(out, "utf8"));
    assert.equal(doc.spdxVersion, "SPDX-2.3");
    assert.equal(doc.dataLicense, "CC0-1.0");
    assert.equal(doc.SPDXID, "SPDXRef-DOCUMENT");
    assert.ok(doc.packages.length > 50, "expected a resolved dependency inventory");
    assert.ok(doc.relationships.length > 100);

    const ids = new Set(doc.packages.map((pkg) => pkg.SPDXID));
    assert.equal(ids.size, doc.packages.length, "SPDX ids must be unique");
    assert.ok(doc.documentDescribes.every((id) => ids.has(id)));
    for (const relationship of doc.relationships) {
      assert.ok(ids.has(relationship.spdxElementId), relationship.spdxElementId);
      assert.ok(ids.has(relationship.relatedSpdxElement), relationship.relatedSpdxElement);
    }

    const purls = doc.packages.flatMap((pkg) =>
      (pkg.externalRefs ?? []).map((ref) => ref.referenceLocator)
    );
    assert.ok(purls.some((purl) => purl.startsWith("pkg:npm/%40mail-fabric/core@")));
    assert.ok(purls.some((purl) => purl.startsWith("pkg:golang/github.com/quic-go/quic-go@")));
    assert.ok(purls.some((purl) => purl.startsWith("pkg:cargo/quinn@")));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("checksums generate, verify, and detect tampering", () => {
  const dir = tempDir();
  const out = path.join(dir, "SHA256SUMS");
  try {
    fs.writeFileSync(path.join(dir, "artifact-a.txt"), "a\n");
    fs.writeFileSync(path.join(dir, "artifact-b.bin"), Buffer.from([0, 1, 2, 3]));

    const generated = run("checksums.mjs", ["--dir", dir, "--out", out]);
    assert.equal(generated.status, 0, generated.stderr);
    assert.match(fs.readFileSync(out, "utf8"), /^[0-9a-f]{64} {2}artifact-a\.txt$/m);

    const verified = run("checksums.mjs", ["--dir", dir, "--out", out, "--verify"]);
    assert.equal(verified.status, 0, verified.stderr);

    fs.writeFileSync(path.join(dir, "artifact-a.txt"), "tampered\n");
    const tampered = run("checksums.mjs", ["--dir", dir, "--out", out, "--verify"]);
    assert.equal(tampered.status, 1);
    assert.match(tampered.stdout, /changed artifact-a\.txt/);

    fs.writeFileSync(path.join(dir, "artifact-c.txt"), "extra\n");
    const extra = run("checksums.mjs", ["--dir", dir, "--out", out, "--verify"]);
    assert.equal(extra.status, 1);
    assert.match(extra.stdout, /unlisted file artifact-c\.txt/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("required-check manifest matches the workflow job names", () => {
  const result = run("required-checks.mjs", ["--json"]);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.result, "pass");
  assert.deepEqual(report.required, report.expected);
  assert.ok(report.required.includes("Release tooling"));
});

test("npm source tarball excludes build output and stays small", () => {
  const result = run("check-package.mjs", ["--json"]);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.result, "pass");
  assert.ok(report.size < 5 * 1024 * 1024, `tarball is ${report.size} bytes`);
  assert.ok(report.fileCount > 0);
});

test("release-notes template renders without unresolved placeholders", () => {
  const dir = tempDir();
  try {
    const out = path.join(dir, "notes.md");
    const result = run("release-notes.mjs", [
      "--version",
      "0.1.0-alpha.3",
      "--from",
      "HEAD",
      "--to",
      "HEAD",
      "--out",
      out,
    ]);
    assert.equal(result.status, 0, result.stderr);
    const text = fs.readFileSync(out, "utf8");
    assert.match(text, /^# mail-fabric 0\.1\.0-alpha\.3$/m);
    assert.doesNotMatch(text, /\{\{[A-Z0-9_]+\}\}/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
