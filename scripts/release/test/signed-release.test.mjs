// Fail-closed signed-release tests.
//
// These tests do not use a production key. They generate disposable Ed25519
// keys outside the repository, and when a test needs the committed-key path it
// copies only the *public* half into a uniquely named file under
// scripts/release/keys/ and removes it again.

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
const POLICY_KEY_DIR = path.join(SCRIPTS, "keys");
const WORKFLOW = path.join(ROOT, ".github/workflows/release.yml");

function run(script, args = [], options = {}) {
  return spawnSync(process.execPath, [path.join(SCRIPTS, script), ...args], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    env: { ...process.env, ...(options.env ?? {}) },
  });
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "mf-signed-release-test-"));
}

function createFixture(dir) {
  const artifactDir = path.join(dir, "dist");
  fs.mkdirSync(artifactDir, { recursive: true });
  fs.writeFileSync(path.join(artifactDir, "artifact-a.txt"), "a\n");
  fs.writeFileSync(path.join(artifactDir, "artifact-b.bin"), Buffer.from([0, 1, 2, 3]));
  return artifactDir;
}

function createStatement(artifactDir) {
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
  ]);
  assert.equal(result.status, 0, result.stderr);
  return out;
}

function generateKey(dir) {
  const result = run("provenance.mjs", ["generate-key", "--out", dir, "--json"]);
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

function sign(statementPath, keyPath, signaturePath) {
  const result = run("provenance.mjs", [
    "sign",
    "--statement",
    statementPath,
    "--key",
    keyPath,
    "--out",
    signaturePath,
  ]);
  assert.equal(result.status, 0, result.stderr);
  return result;
}

function readPolicy() {
  return JSON.parse(fs.readFileSync(POLICY, "utf8"));
}

test("the release workflow has no unsigned success path", () => {
  const text = fs.readFileSync(WORKFLOW, "utf8");
  assert.doesNotMatch(text, /UNSIGNED: internal candidate only/);
  assert.doesNotMatch(text, /rm -f dist\/provenance\.dsse\.json/);
  assert.match(
    text,
    /RELEASE_PROVENANCE_KEY is not configured; unsigned releases are refused/
  );
  assert.match(text, /signed provenance is mandatory/);
  assert.match(text, /MF_REQUIRE_SIGNED_RELEASE/);
  assert.match(text, /--public-release/);
  assert.match(text, /public-key-path/);
  assert.ok(
    text.indexOf("Preflight signed-release configuration") <
      text.indexOf("Sign and verify artifact provenance"),
    "the signing preflight must run before the build/sign path"
  );
  assert.ok(
    text.indexOf("Sign and verify artifact provenance") <
      text.indexOf("Generate and verify checksums"),
    "the signature must be verified before checksums are generated"
  );
  assert.ok(
    text.indexOf("Assert the provenance report is a verified signature") <
      text.indexOf("Upload release artifacts"),
    "the signed report must be asserted before artifacts are uploaded"
  );
});

test("an unsigned artifact set fails the public-release gate", () => {
  const dir = tempDir();
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(artifactDir);
    const result = run("provenance.mjs", [
      "verify",
      "--statement",
      statementPath,
      "--dir",
      artifactDir,
      "--public-release",
    ]);
    assert.equal(result.status, 1);
    assert.match(result.stdout, /signature is required/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a missing in-repo release public key fails closed", () => {
  const dir = tempDir();
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(artifactDir);
    const keys = generateKey(path.join(dir, "keys"));
    const signaturePath = path.join(artifactDir, "provenance.dsse.json");
    sign(statementPath, keys.privateKey, signaturePath);

    const policy = readPolicy();
    policy.releaseKey = {
      publicKeyPath:
        "scripts/release/keys/missing-test-" +
        `${process.pid}-${crypto.randomBytes(4).toString("hex")}.pub.pem`,
      keyId: null,
    };
    const policyPath = path.join(dir, "missing-key-policy.json");
    fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`);

    const result = run("provenance.mjs", [
      "verify",
      "--policy",
      policyPath,
      "--statement",
      statementPath,
      "--signature",
      signaturePath,
      "--dir",
      artifactDir,
      "--public-release",
    ]);
    assert.equal(result.status, 1);
    assert.match(result.stdout, /release public key not found:/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a committed public key verifies the signature and the policy key id pins it", (t) => {
  const dir = tempDir();
  const keyName =
    "provenance-test-" +
    `${process.pid}-${crypto.randomBytes(6).toString("hex")}.pub.pem`;
  const repoKeyPath = path.join(POLICY_KEY_DIR, keyName);
  try {
    const artifactDir = createFixture(dir);
    const statementPath = createStatement(artifactDir);
    const keys = generateKey(path.join(dir, "keys"));
    const signaturePath = path.join(artifactDir, "provenance.dsse.json");
    sign(statementPath, keys.privateKey, signaturePath);

    fs.mkdirSync(POLICY_KEY_DIR, { recursive: true });
    fs.copyFileSync(keys.publicKey, repoKeyPath);

    const policy = readPolicy();
    policy.releaseKey = {
      publicKeyPath: `scripts/release/keys/${keyName}`,
      keyId: keys.keyId,
    };
    const policyPath = path.join(dir, "committed-key-policy.json");
    fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`);
    const reportPath = path.join(dir, "provenance.verify.json");

    let result = run("provenance.mjs", [
      "verify",
      "--policy",
      policyPath,
      "--statement",
      statementPath,
      "--signature",
      signaturePath,
      "--dir",
      artifactDir,
      "--public-release",
      "--out",
      reportPath,
    ]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.match(result.stdout, /signature: VERIFIED/);
    const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
    assert.equal(report.result, "pass");
    assert.equal(report.signature.verified, true);
    assert.equal(report.signature.keyId, keys.keyId);

    policy.releaseKey.keyId = `sha256:${"0".repeat(64)}`;
    fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`);
    result = run("provenance.mjs", [
      "verify",
      "--policy",
      policyPath,
      "--statement",
      statementPath,
      "--signature",
      signaturePath,
      "--dir",
      artifactDir,
      "--public-release",
    ]);
    assert.equal(result.status, 1);
    assert.match(result.stdout, /release key id .* != policy releaseKey\.keyId/);
  } finally {
    fs.rmSync(repoKeyPath, { force: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("export-public refuses to replace the policy trust anchor with a different key", () => {
  const dir = tempDir();
  const keyName =
    "provenance-test-" +
    `${process.pid}-${crypto.randomBytes(6).toString("hex")}.pub.pem`;
  const repoKeyPath = path.join(POLICY_KEY_DIR, keyName);
  try {
    const keys = generateKey(path.join(dir, "keys"));
    const policy = readPolicy();
    policy.releaseKey = {
      publicKeyPath: `scripts/release/keys/${keyName}`,
      keyId: `sha256:${"0".repeat(64)}`,
    };
    const policyPath = path.join(dir, "policy.json");
    fs.writeFileSync(policyPath, `${JSON.stringify(policy, null, 2)}\n`);
    const result = run("provenance.mjs", [
      "export-public",
      "--policy",
      policyPath,
      "--key",
      keys.privateKey,
      "--out",
      repoKeyPath,
    ]);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /does not match policy releaseKey\.keyId/);
    assert.ok(!fs.existsSync(repoKeyPath));
  } finally {
    fs.rmSync(repoKeyPath, { force: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("export-public writes only the public key and matches a test signature", () => {
  const dir = tempDir();
  try {
    const keys = generateKey(path.join(dir, "keys"));
    const publicPath = path.join(dir, "exported.pub.pem");
    const result = run("provenance.mjs", [
      "export-public",
      "--key",
      keys.privateKey,
      "--out",
      publicPath,
      "--json",
    ]);
    assert.equal(result.status, 0, result.stderr);
    assert.doesNotMatch(result.stdout, /PRIVATE KEY/);
    const exported = JSON.parse(result.stdout);
    assert.equal(exported.keyId, keys.keyId);
    const publicPem = fs.readFileSync(publicPath, "utf8");
    assert.match(publicPem, /^-----BEGIN PUBLIC KEY-----\n/);
    assert.doesNotMatch(publicPem, /PRIVATE KEY/);

    const artifactDir = createFixture(dir);
    const statementPath = createStatement(artifactDir);
    const signaturePath = path.join(artifactDir, "provenance.dsse.json");
    sign(statementPath, keys.privateKey, signaturePath);
    const verified = run("provenance.mjs", [
      "verify",
      "--statement",
      statementPath,
      "--signature",
      signaturePath,
      "--public-key",
      publicPath,
      "--dir",
      artifactDir,
      "--public-release",
    ]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    assert.match(verified.stdout, /signature: VERIFIED/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("the policy requires a signature for public and candidate artifacts", () => {
  const policy = readPolicy();
  assert.equal(policy.signature.requiredForPublicRelease, true);
  assert.equal(policy.signature.requiredForInternalCandidate, true);
  assert.equal(policy.verification.requireSignatureForPublicRelease, true);
  assert.equal(
    policy.releaseKey.publicKeyPath,
    "scripts/release/keys/provenance-release.pub.pem"
  );
});

test("the committed release public key is an Ed25519 key matching releaseKey.keyId", () => {
  const policy = readPolicy();
  assert.match(policy.releaseKey.keyId, /^sha256:[0-9a-f]{64}$/);
  const publicPath = path.join(ROOT, policy.releaseKey.publicKeyPath);
  assert.ok(fs.existsSync(publicPath), `missing committed public key: ${publicPath}`);
  const result = run("provenance.mjs", ["keyid", "--public-key", publicPath]);
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), policy.releaseKey.keyId);
});
