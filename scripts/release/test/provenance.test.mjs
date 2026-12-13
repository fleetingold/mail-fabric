// Provenance/signing tests. They use disposable keys generated outside the
// repository; no private key material is committed or reused.

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const SCRIPTS = path.join(ROOT, "scripts/release");
const POLICY = path.join(SCRIPTS, "policies/artifact-provenance.json");

function run(script, args = []) {
  return spawnSync(process.execPath, [path.join(SCRIPTS, script), ...args], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "mf-provenance-test-"));
}

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function createFixture(dir) {
  const artifactDir = path.join(dir, "dist");
  fs.mkdirSync(artifactDir, { recursive: true });
  fs.writeFileSync(path.join(artifactDir, "artifact-a.txt"), "a\n");
  fs.writeFileSync(path.join(artifactDir, "artifact-b.bin"), Buffer.from([0, 1, 2, 3]));
  fs.writeFileSync(
    path.join(artifactDir, "sbom.spdx.json"),
    JSON.stringify({ spdxVersion: "SPDX-2.3" })
  );
  return artifactDir;
}

function createStatement(dir, artifactDir, extra = []) {
  const out = path.join(artifactDir, "provenance.intoto.json");
  const result = run("provenance.mjs", [
    "create",
    "--dir",
    artifactDir,
    "--version",
    "0.1.0-beta.1",
    "--tag",
    "v0.1.0-beta.1",
    "--commit",
    "0123456789abcdef0123456789abcdef01234567",
    "--workflow",
    "test",
    "--run-id",
    "run-1",
    "--builder",
    "test-builder",
    "--started-on",
    "2026-12-14T00:00:00Z",
    "--finished-on",
    "2026-12-14T00:05:00Z",
    "--out",
    out,
    ...extra,
  ]);
  assert.equal(result.status, 0, result.stderr);
  return out;
}

function generateKey(dir) {
  const result = run("provenance.mjs", ["generate-key", "--out", dir, "--json"]);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

test("provenance statement is in-toto/SLSA v1 with exact artifact digests", () => {
  const dir = tempDir();
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(dir, artifactDir);
    const statement = JSON.parse(fs.readFileSync(statementPath, "utf8"));
    assert.equal(statement._type, "https://in-toto.io/Statement/v1");
    assert.equal(statement.predicateType, "https://slsa.dev/provenance/v1");
    assert.equal(statement.subject.length, 3);
    assert.deepEqual(
      statement.subject.map((subject) => subject.name),
      ["artifact-a.txt", "artifact-b.bin", "sbom.spdx.json"]
    );
    for (const subject of statement.subject) {
      assert.match(subject.digest.sha256, /^[0-9a-f]{64}$/);
      assert.equal(
        subject.digest.sha256,
        sha256(path.join(artifactDir, subject.name))
      );
    }
    const external =
      statement.predicate.buildDefinition.externalParameters;
    assert.equal(external.version, "0.1.0-beta.1");
    assert.equal(external.tag, "v0.1.0-beta.1");
    assert.equal(external.commit, "0123456789abcdef0123456789abcdef01234567");
    assert.equal(
      statement.predicate.runDetails.builder.id,
      "test-builder"
    );

    const verified = run("provenance.mjs", [
      "verify",
      "--statement",
      statementPath,
      "--dir",
      artifactDir,
      "--json",
    ]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    const report = JSON.parse(verified.stdout);
    assert.equal(report.result, "pass");
    assert.equal(report.signature.present, false);
    assert.equal(report.artifacts.checked.length, 3);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("provenance verification detects changed, missing and unlisted artifacts", () => {
  const dir = tempDir();
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(dir, artifactDir);
    const verify = () =>
      run("provenance.mjs", [
        "verify",
        "--statement",
        statementPath,
        "--dir",
        artifactDir,
      ]);

    fs.writeFileSync(path.join(artifactDir, "artifact-a.txt"), "tampered\n");
    let result = verify();
    assert.equal(result.status, 1);
    assert.match(result.stdout, /changed artifact: artifact-a\.txt/);

    fs.rmSync(path.join(artifactDir, "artifact-b.bin"));
    result = verify();
    assert.equal(result.status, 1);
    assert.match(result.stdout, /missing artifact: artifact-b\.bin/);

    fs.writeFileSync(path.join(artifactDir, "artifact-b.bin"), Buffer.from([0, 1, 2, 3]));
    fs.writeFileSync(path.join(artifactDir, "unlisted.txt"), "not attested\n");
    result = verify();
    assert.equal(result.status, 1);
    assert.match(result.stdout, /unlisted artifact: unlisted\.txt/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("DSSE Ed25519 signature covers the statement and detects tampering", () => {
  const dir = tempDir();
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(dir, artifactDir);
    const keyDir = path.join(dir, "keys");
    const keys = generateKey(keyDir);
    const signaturePath = path.join(artifactDir, "provenance.dsse.json");

    let result = run("provenance.mjs", [
      "sign",
      "--statement",
      statementPath,
      "--key",
      keys.privateKey,
      "--out",
      signaturePath,
    ]);
    assert.equal(result.status, 0, result.stderr);
    const envelope = JSON.parse(fs.readFileSync(signaturePath, "utf8"));
    assert.equal(envelope.payloadType, "application/vnd.in-toto+json");
    assert.equal(envelope.signatures.length, 1);
    assert.match(envelope.signatures[0].keyid, /^sha256:[0-9a-f]{64}$/);

    const verify = () =>
      run("provenance.mjs", [
        "verify",
        "--statement",
        statementPath,
        "--signature",
        signaturePath,
        "--public-key",
        keys.publicKey,
        "--dir",
        artifactDir,
        "--require-signature",
      ]);
    result = verify();
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /signature: VERIFIED/);

    fs.writeFileSync(path.join(artifactDir, "artifact-a.txt"), "tampered\n");
    result = verify();
    assert.equal(result.status, 1);
    assert.match(result.stdout, /changed artifact: artifact-a\.txt/);
    fs.writeFileSync(path.join(artifactDir, "artifact-a.txt"), "a\n");

    const statement = JSON.parse(fs.readFileSync(statementPath, "utf8"));
    statement.predicate.buildDefinition.externalParameters.version = "9.9.9";
    fs.writeFileSync(statementPath, `${JSON.stringify(statement, null, 2)}\n`);
    result = verify();
    assert.equal(result.status, 1);
    assert.match(result.stdout, /payload does not match the statement file/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("wrong key and missing signature fail closed", () => {
  const dir = tempDir();
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(dir, artifactDir);
    const keys = generateKey(path.join(dir, "keys"));
    const other = generateKey(path.join(dir, "other-keys"));
    const signaturePath = path.join(artifactDir, "provenance.dsse.json");
    let result = run("provenance.mjs", [
      "sign",
      "--statement",
      statementPath,
      "--key",
      keys.privateKey,
      "--out",
      signaturePath,
    ]);
    assert.equal(result.status, 0, result.stderr);

    result = run("provenance.mjs", [
      "verify",
      "--statement",
      statementPath,
      "--signature",
      signaturePath,
      "--public-key",
      other.publicKey,
      "--dir",
      artifactDir,
      "--require-signature",
    ]);
    assert.equal(result.status, 1);
    assert.match(result.stdout, /key id .* != sha256:/);

    fs.rmSync(signaturePath);
    result = run("provenance.mjs", [
      "verify",
      "--statement",
      statementPath,
      "--dir",
      artifactDir,
      "--require-signature",
    ]);
    assert.equal(result.status, 1);
    assert.match(result.stdout, /signature is required/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("signing refuses a repository key unless --test-key is explicit", () => {
  fs.mkdirSync(path.join(ROOT, "dist"), { recursive: true });
  const repoKeyDir = fs.mkdtempSync(path.join(ROOT, "dist", "provenance-key-test-"));
  const dir = tempDir();
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(dir, artifactDir);
    const keyResult = run("provenance.mjs", [
      "generate-key",
      "--out",
      repoKeyDir,
      "--allow-repo-test-key",
      "--json",
    ]);
    assert.equal(keyResult.status, 0, keyResult.stderr);
    const keys = JSON.parse(keyResult.stdout);

    const rejected = run("provenance.mjs", [
      "sign",
      "--statement",
      statementPath,
      "--key",
      keys.privateKey,
    ]);
    assert.equal(rejected.status, 2);
    assert.match(rejected.stderr, /key inside the repository/);

    const tracked = run("provenance.mjs", [
      "sign",
      "--statement",
      statementPath,
      "--key",
      path.join(ROOT, "package.json"),
      "--test-key",
    ]);
    assert.equal(tracked.status, 2);
    assert.match(tracked.stderr, /tracked by git/);

    const accepted = run("provenance.mjs", [
      "sign",
      "--statement",
      statementPath,
      "--key",
      keys.privateKey,
      "--test-key",
      "--out",
      path.join(artifactDir, "provenance.dsse.json"),
    ]);
    assert.equal(accepted.status, 0, accepted.stderr);
    assert.match(accepted.stdout, /TEST KEY ONLY/);
  } finally {
    fs.rmSync(repoKeyDir, { recursive: true, force: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("policy mismatch is rejected before signing", () => {
  const dir = tempDir();
  try {
    const policy = JSON.parse(fs.readFileSync(POLICY, "utf8"));
    policy.signature.algorithm = "RSA";
    const policyPath = path.join(dir, "bad-policy.json");
    fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`);
    const artifactDir = createFixture(dir);
    const result = run("provenance.mjs", [
      "create",
      "--dir",
      artifactDir,
      "--version",
      "0.1.0-beta.1",
      "--commit",
      "0123456789abcdef0123456789abcdef01234567",
      "--policy",
      policyPath,
    ]);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /signature\.algorithm must be Ed25519/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--public-release requires a signature and signing rejects a malformed statement", () => {
  const dir = tempDir();
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(dir, artifactDir);

    let result = run("provenance.mjs", [
      "verify",
      "--statement",
      statementPath,
      "--dir",
      artifactDir,
      "--public-release",
    ]);
    assert.equal(result.status, 1);
    assert.match(result.stdout, /signature is required/);

    const keys = generateKey(path.join(dir, "keys"));
    const statement = JSON.parse(fs.readFileSync(statementPath, "utf8"));
    statement._type = "https://in-toto.io/Statement/v0";
    fs.writeFileSync(statementPath, `${JSON.stringify(statement, null, 2)}\n`);
    result = run("provenance.mjs", [
      "sign",
      "--statement",
      statementPath,
      "--key",
      keys.privateKey,
    ]);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /refusing to sign a non-conforming statement/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
