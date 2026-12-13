// Release key generator tests.
//
// The tests generate disposable Ed25519 keys outside the repository and point a
// temporary policy at a uniquely named public-key path under
// scripts/release/keys/. No production key material is used or read.

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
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
  return fs.mkdtempSync(path.join(os.tmpdir(), "mf-keygen-test-"));
}

function keyName() {
  return `provenance-keygen-test-${process.pid}-${crypto
    .randomBytes(4)
    .toString("hex")}.pub.pem`;
}

function writePolicy(dir, publicKeyPath, keyId = null) {
  const policy = JSON.parse(fs.readFileSync(POLICY, "utf8"));
  policy.releaseKey = { publicKeyPath, keyId };
  const file = path.join(dir, "policy.json");
  fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
  return file;
}

function createStatement(dir, artifactDir, policyPath) {
  fs.mkdirSync(artifactDir, { recursive: true });
  fs.writeFileSync(path.join(artifactDir, "artifact-a.txt"), "a\n");
  fs.writeFileSync(path.join(artifactDir, "artifact-b.bin"), Buffer.from([0, 1, 2, 3]));
  const out = path.join(artifactDir, "provenance.intoto.json");
  const result = run("provenance.mjs", [
    "create",
    "--policy",
    policyPath,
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
}

function powershellCandidates() {
  const candidates = [];
  const programFiles = process.env.ProgramFiles;
  if (programFiles) {
    candidates.push(path.join(programFiles, "PowerShell", "7", "pwsh.exe"));
  }
  try {
    const found = execFileSync("where.exe", ["pwsh"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    for (const line of found.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) candidates.push(trimmed);
    }
  } catch {
    // pwsh is optional; Windows PowerShell is the fallback.
  }
  const systemRoot = process.env.SystemRoot ?? "C:\\Windows";
  candidates.push(
    path.join(
      systemRoot,
      "System32",
      "WindowsPowerShell",
      "v1.0",
      "powershell.exe"
    )
  );
  return [...new Set(candidates)].filter((candidate) =>
    fs.existsSync(candidate)
  );
}

function readWindowsAcl(file) {
  const script = [
    "$ErrorActionPreference='Stop';",
    "$a=Get-Acl -LiteralPath $env:MF_KEYGEN_TEST_FILE;",
    "$aces=@($a.Access | ForEach-Object {",
    "  [pscustomobject]@{",
    "    identity=$_.IdentityReference.Value;",
    "    rights=$_.FileSystemRights.ToString();",
    "    inherited=[bool]$_.IsInherited;",
    "    type=$_.AccessControlType.ToString()",
    "  }",
    "});",
    "[pscustomobject]@{ owner=$a.Owner; aces=$aces } |",
    "  ConvertTo-Json -Compress -Depth 4",
  ].join(" ");
  let output = null;
  let lastError = null;
  for (const shell of powershellCandidates()) {
    try {
      output = execFileSync(
        shell,
        ["-NoProfile", "-NonInteractive", "-Command", script],
        {
          encoding: "utf8",
          env: { ...process.env, MF_KEYGEN_TEST_FILE: file },
        }
      );
      break;
    } catch (error) {
      lastError = error;
    }
  }
  if (output === null) {
    throw lastError ?? new Error("no PowerShell host available");
  }
  const parsed = JSON.parse(output.trim());
  return {
    owner: String(parsed.owner ?? ""),
    aces: Array.isArray(parsed.aces)
      ? parsed.aces
      : parsed.aces
        ? [parsed.aces]
        : [],
  };
}

test("keygen writes only the public key at the policy path and prints no key material", () => {
  const dir = tempDir();
  const publicRel = `scripts/release/keys/${keyName()}`;
  const publicPath = path.join(ROOT, publicRel);
  const privatePath = path.join(dir, "secrets", "release-test-key.pem");
  const policyPath = writePolicy(dir, publicRel);
  try {
    const result = run("keygen.mjs", [
      "--policy",
      policyPath,
      "--private-out",
      privatePath,
      "--json",
    ]);
    assert.equal(result.status, 0, result.stdout + result.stderr);
    assert.doesNotMatch(result.stdout, /PRIVATE KEY/);
    assert.doesNotMatch(result.stderr, /PRIVATE KEY/);
    assert.ok(!result.stdout.includes(privatePath), "stdout must not echo the private path");
    assert.ok(
      !result.stdout.includes(path.basename(privatePath)),
      "stdout must not echo the private filename"
    );

    const out = JSON.parse(result.stdout);
    assert.equal(out.algorithm, "Ed25519");
    assert.equal(out.publicKeyPath, publicRel);
    assert.match(out.keyId, /^sha256:[0-9a-f]{64}$/);
    assert.equal(out.fingerprint, out.keyId);
    assert.equal(out.privateKeyStored, true);
    assert.equal(out.privateKeyOutsideRepo, true);
    assert.equal(out.privateKeyContentPrinted, false);
    assert.equal(out.privateKeyPathPrinted, false);
    assert.equal(out.privateKeyAclVerified, true);
    assert.ok(["owner-only", "0600"].includes(out.privateKeyAcl));
    assert.equal(out.policyKeyId, null);
    assert.equal(out.policyUpdateRequired, true);
    assert.equal(out.result, "PASS");

    assert.ok(fs.existsSync(privatePath), "private key must exist outside the repo");
    const privateText = fs.readFileSync(privatePath, "utf8");
    assert.ok(privateText.startsWith("-----BEGIN " + "PRIVATE KEY-----"));
    assert.doesNotMatch(privateText, /PUBLIC KEY/);
    const publicText = fs.readFileSync(publicPath, "utf8");
    assert.match(publicText, /^-----BEGIN PUBLIC KEY-----/);
    assert.doesNotMatch(publicText, /PRIVATE KEY/);

    const keyid = run("provenance.mjs", ["keyid", "--public-key", publicPath]);
    assert.equal(keyid.status, 0, keyid.stderr);
    assert.equal(keyid.stdout.trim(), out.keyId);

    if (process.platform === "win32") {
      const acl = readWindowsAcl(privatePath);
      assert.equal(acl.owner.toLowerCase(), out.privateKeyOwner.toLowerCase());
      assert.equal(acl.aces.length, 1);
      assert.equal(acl.aces[0].identity.toLowerCase(), acl.owner.toLowerCase());
      assert.equal(acl.aces[0].inherited, false);
      assert.match(acl.aces[0].rights, /FullControl/);
    } else {
      assert.equal(fs.statSync(privatePath).mode & 0o777, 0o600);
    }

    // The public key written at the policy path verifies a signature made with
    // the generated private key, and a wrong policy key id fails closed.
    const artifactDir = path.join(dir, "dist");
    const statementPath = createStatement(dir, artifactDir, policyPath);
    const signaturePath = path.join(artifactDir, "provenance.dsse.json");
    sign(statementPath, privatePath, signaturePath);

    const pinnedPolicy = writePolicy(dir, publicRel, out.keyId);
    const verified = run("provenance.mjs", [
      "verify",
      "--policy",
      pinnedPolicy,
      "--statement",
      statementPath,
      "--signature",
      signaturePath,
      "--dir",
      artifactDir,
      "--public-release",
    ]);
    assert.equal(verified.status, 0, verified.stdout + verified.stderr);
    assert.match(verified.stdout, /signature: VERIFIED/);

    const wrongPolicy = writePolicy(dir, publicRel, `sha256:${"0".repeat(64)}`);
    const failed = run("provenance.mjs", [
      "verify",
      "--policy",
      wrongPolicy,
      "--statement",
      statementPath,
      "--signature",
      signaturePath,
      "--dir",
      artifactDir,
      "--public-release",
    ]);
    assert.equal(failed.status, 1);
    assert.match(
      failed.stdout,
      /release key id .* != policy releaseKey\.keyId/
    );
  } finally {
    fs.rmSync(publicPath, { force: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("keygen refuses a private key path inside the repository", () => {
  const dir = tempDir();
  const publicRel = `scripts/release/keys/${keyName()}`;
  const publicPath = path.join(ROOT, publicRel);
  const privatePath = path.join(
    SCRIPTS,
    "keys",
    `private-keygen-test-${process.pid}-${crypto
      .randomBytes(4)
      .toString("hex")}.pem`
  );
  const policyPath = writePolicy(dir, publicRel);
  try {
    const result = run("keygen.mjs", [
      "--policy",
      policyPath,
      "--private-out",
      privatePath,
      "--json",
    ]);
    assert.equal(result.status, 2);
    assert.match(result.stderr, /outside the repository/);
    assert.ok(!fs.existsSync(privatePath));
    assert.ok(!fs.existsSync(publicPath));
  } finally {
    fs.rmSync(privatePath, { force: true });
    fs.rmSync(publicPath, { force: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("keygen refuses to overwrite without --force and rotates with it", () => {
  const dir = tempDir();
  const publicRel = `scripts/release/keys/${keyName()}`;
  const publicPath = path.join(ROOT, publicRel);
  const privatePath = path.join(dir, "secrets", "release-test-key.pem");
  const policyPath = writePolicy(dir, publicRel);
  const args = [
    "--policy",
    policyPath,
    "--private-out",
    privatePath,
    "--json",
  ];
  try {
    const first = run("keygen.mjs", args);
    assert.equal(first.status, 0, first.stdout + first.stderr);
    const firstResult = JSON.parse(first.stdout);
    const firstPrivate = fs.readFileSync(privatePath, "utf8");
    const firstPublic = fs.readFileSync(publicPath, "utf8");

    const refused = run("keygen.mjs", args);
    assert.equal(refused.status, 2);
    assert.match(refused.stderr, /already exists/);
    assert.equal(fs.readFileSync(privatePath, "utf8"), firstPrivate);
    assert.equal(fs.readFileSync(publicPath, "utf8"), firstPublic);

    const rotated = run("keygen.mjs", [...args, "--force"]);
    assert.equal(rotated.status, 0, rotated.stdout + rotated.stderr);
    const rotatedResult = JSON.parse(rotated.stdout);
    assert.match(rotatedResult.keyId, /^sha256:[0-9a-f]{64}$/);
    assert.notEqual(rotatedResult.keyId, firstResult.keyId);
    assert.notEqual(fs.readFileSync(publicPath, "utf8"), firstPublic);
    assert.notEqual(fs.readFileSync(privatePath, "utf8"), firstPrivate);
  } finally {
    fs.rmSync(publicPath, { force: true });
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
