// M1.4 key-provider tests: RIK seed reading through `plaintext` and Windows
// DPAPI (CurrentUser).
//
// TEST MATERIAL ONLY: synthetic Ed25519 seed text, no realm/mailbox/production
// key. The DPAPI cases protect a synthetic seed under the current Windows user,
// read it back through the same provider the CLI uses, and prove the private
// key never appears in an error, CLI output or evidence string. A real second
// Windows profile is not available in this environment, so the "foreign user"
// case rewrites the DPAPI master-key GUID to point at another master key; DPAPI
// resolves it exactly like a blob from a different user and fails closed.

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  KEY_PROVIDER_DPAPI,
  KEY_PROVIDER_PLAINTEXT,
  dpapiProtectBytes,
  dpapiUnprotectBytes,
  normalizeKeyProvider,
  readSeedBytes,
} from "../src/rik/key-provider.mjs";
import { loadRikKey } from "../src/rik/issuer.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, "../src/rik-cli.mjs");
const ISSUER_FIXTURES = path.resolve(HERE, "../../fixtures/rik-issuer");
const CROSS_FIXTURES = path.resolve(HERE, "../../fixtures/cross-realm-rik");
const ROTATION_FIXTURES = path.resolve(HERE, "../../fixtures/rik-revoke-rotation");
const TRUST_FILE = path.join(CROSS_FIXTURES, "trust.json");
const REGISTRY = path.join(ISSUER_FIXTURES, "registry.json");
const SEED_A = path.join(ISSUER_FIXTURES, "rik-seed-a.hex");
const NOW = "2026-12-13T04:00:00.000Z";
const EXPIRES = "2026-12-14T04:00:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90";
const WINDOWS = process.platform === "win32";
const DPAPI_SKIP = WINDOWS ? false : "Windows DPAPI is only available on win32";
// Distinctive synthetic seed so a leak assertion cannot collide with a hash.
const SYNTHETIC_SEED = "feedfacecafebeef".repeat(4);

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-m14-key-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function protectedSeedFile(t, seedText = SYNTHETIC_SEED) {
  const dir = tempDir(t);
  const file = path.join(dir, "rik-seed.dpapi");
  fs.writeFileSync(file, dpapiProtectBytes(Buffer.from(seedText, "utf8")));
  return file;
}

function readSeedText(file) {
  return fs.readFileSync(file, "utf8").trim();
}

function runCli(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}

function signArgs(seedFile, provider, out, overrides = {}) {
  const args = [
    "grant-sign",
    "--state-dir",
    overrides.stateDir ?? path.dirname(REGISTRY),
    "--realm",
    "win-a",
    "--trust",
    TRUST_FILE,
    "--rik-key",
    seedFile,
    "--rik-key-id",
    "rik-win-a-1",
    "--out",
    out,
    "--now",
    NOW,
    "--expires-at",
    EXPIRES,
    "--bundle-id",
    BUNDLE_ID,
    "--grant-id",
    GRANT,
  ];
  if (provider !== null) args.push("--rik-key-provider", provider);
  return args;
}

function assertNoSeedLeak(text, message) {
  assert.equal(
    typeof text === "string" && text.includes(SYNTHETIC_SEED),
    false,
    `${message}: output contains the decrypted seed`
  );
}

// ---------------------------------------------------------------------------
// Provider selection and plaintext compatibility
// ---------------------------------------------------------------------------

test("plaintext remains the default and keeps the historical seed read", () => {
  assert.equal(normalizeKeyProvider(undefined), KEY_PROVIDER_PLAINTEXT);
  assert.equal(normalizeKeyProvider(null), KEY_PROVIDER_PLAINTEXT);
  assert.equal(normalizeKeyProvider(""), KEY_PROVIDER_PLAINTEXT);
  assert.equal(normalizeKeyProvider(KEY_PROVIDER_PLAINTEXT), KEY_PROVIDER_PLAINTEXT);
  assert.equal(normalizeKeyProvider(KEY_PROVIDER_DPAPI), KEY_PROVIDER_DPAPI);
  assert.throws(
    () => normalizeKeyProvider("kms"),
    (err) => err.code === "E_PROTO" && err.reason === "rik_key_provider_invalid"
  );

  const seed = Buffer.from(readSeedText(SEED_A), "hex");
  const expectedPrivate = crypto.createPrivateKey({
    key: Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      seed,
    ]),
    format: "der",
    type: "pkcs8",
  });
  const expectedPublic = Buffer.from(
    crypto.createPublicKey(expectedPrivate).export({ format: "jwk" }).x,
    "base64url"
  );
  const loaded = loadRikKey(SEED_A, "rik-win-a-1");
  const explicit = loadRikKey(SEED_A, "rik-win-a-1", "plaintext");
  assert.deepEqual(readSeedBytes(SEED_A), fs.readFileSync(SEED_A));
  assert.ok(loaded.publicKey.equals(expectedPublic));
  assert.ok(loaded.publicKey.equals(explicit.publicKey));
  assert.equal(loaded.keyId, "rik-win-a-1");
});

test("plaintext missing or malformed seed fails closed", (t) => {
  const dir = tempDir(t);
  assert.throws(
    () => loadRikKey(path.join(dir, "missing.hex"), "rik-win-a-1"),
    (err) => err.code === "E_PROTO" && err.reason === "rik_key_unreadable"
  );
  const bad = path.join(dir, "bad.hex");
  fs.writeFileSync(bad, "not-a-seed\n");
  assert.throws(
    () => loadRikKey(bad, "rik-win-a-1"),
    (err) => err.code === "E_PROTO" && err.reason === "rik_key_invalid"
  );
  const tooLarge = path.join(dir, "large.hex");
  fs.writeFileSync(tooLarge, "a".repeat(4097));
  assert.throws(
    () => loadRikKey(tooLarge, "rik-win-a-1"),
    (err) => err.code === "E_PROTO" && err.reason === "rik_key_too_large"
  );
});

// ---------------------------------------------------------------------------
// DPAPI round-trip
// ---------------------------------------------------------------------------

test("DPAPI CurrentUser round-trip yields the same Ed25519 key", { skip: DPAPI_SKIP }, (t) => {
  const seedFile = protectedSeedFile(t);
  assert.deepEqual(dpapiUnprotectBytes(fs.readFileSync(seedFile)), Buffer.from(SYNTHETIC_SEED, "utf8"));
  const viaDpapi = loadRikKey(seedFile, "rik-win-a-1", "dpapi");

  const plainDir = tempDir(t);
  const plainSeed = path.join(plainDir, "seed.hex");
  fs.writeFileSync(plainSeed, `${SYNTHETIC_SEED}\n`);
  const viaPlaintext = loadRikKey(plainSeed, "rik-win-a-1", "plaintext");
  assert.ok(viaDpapi.publicKey.equals(viaPlaintext.publicKey));
  assert.equal(viaDpapi.keyId, "rik-win-a-1");
});

test("DPAPI round-trip is deterministic across two blobs", { skip: DPAPI_SKIP }, (t) => {
  const first = loadRikKey(protectedSeedFile(t), "key", "dpapi");
  const second = loadRikKey(protectedSeedFile(t), "key", "dpapi");
  assert.ok(first.publicKey.equals(second.publicKey));
  const message = Buffer.from("m14-dpapi-round-trip");
  const signature = crypto.sign(null, message, first.privateKey);
  assert.ok(crypto.verify(null, message, crypto.createPublicKey(first.privateKey), signature));
});

// ---------------------------------------------------------------------------
// DPAPI fail-closed paths
// ---------------------------------------------------------------------------

test("missing DPAPI blob fails closed", (t) => {
  const dir = tempDir(t);
  assert.throws(
    () => readSeedBytes(path.join(dir, "absent.dpapi"), "dpapi"),
    (err) => err.code === "E_PROTO" && err.reason === "rik_dpapi_unreadable"
  );
});

test("oversized DPAPI blob is rejected before decryption", (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, "huge.dpapi");
  fs.writeFileSync(file, Buffer.alloc(16385, 0x41));
  assert.throws(
    () => readSeedBytes(file, "dpapi"),
    (err) => err.code === "E_PROTO" && err.reason === "rik_dpapi_too_large"
  );
});

test("a blob with a foreign header is rejected", { skip: DPAPI_SKIP }, (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, "foreign-header.dpapi");
  const blob = dpapiProtectBytes(Buffer.from(SYNTHETIC_SEED, "utf8"));
  blob[4] = 0x00;
  fs.writeFileSync(file, blob);
  assert.throws(
    () => readSeedBytes(file, "dpapi"),
    (err) => err.code === "E_PROTO" && err.reason === "rik_dpapi_blob_invalid"
  );
});

test("corrupted, truncated and foreign-master-key blobs fail closed", { skip: DPAPI_SKIP }, (t) => {
  const blob = dpapiProtectBytes(Buffer.from(SYNTHETIC_SEED, "utf8"));
  const cases = [];

  const corrupted = Buffer.from(blob);
  corrupted[corrupted.length - 1] ^= 0xff;
  cases.push(["corrupted ciphertext", corrupted]);

  const truncated = blob.subarray(0, blob.length - 16);
  cases.push(["truncated", truncated]);

  // Simulated foreign user: the master-key GUID at offset 24 points at a key
  // this user cannot read, exactly the DPAPI failure a second Windows profile
  // would produce. The provider must not fall back to the plaintext bytes.
  const foreignKey = Buffer.from(blob);
  foreignKey.fill(0xaa, 24, 40);
  cases.push(["foreign master key", foreignKey]);

  for (const [label, bytes] of cases) {
    const dir = tempDir(t);
    const file = path.join(dir, "bad.dpapi");
    fs.writeFileSync(file, bytes);
    assert.throws(
      () => readSeedBytes(file, "dpapi"),
      (err) =>
        err.code === "E_PROTO" &&
        err.reason === "rik_dpapi_unprotect_failed" &&
        !String(err.message).includes(SYNTHETIC_SEED),
      `${label} must fail closed without key material`
    );
  }
});

test("a DPAPI blob that decrypts to a non-seed is still invalid", { skip: DPAPI_SKIP }, (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, "not-a-seed.dpapi");
  fs.writeFileSync(file, dpapiProtectBytes(Buffer.from("not-a-seed\n", "utf8")));
  assert.throws(
    () => loadRikKey(file, "rik-win-a-1", "dpapi"),
    (err) => err.code === "E_PROTO" && err.reason === "rik_key_invalid"
  );
});

test("the DPAPI path does not leak plaintext into errors", { skip: DPAPI_SKIP }, (t) => {
  const blob = dpapiProtectBytes(Buffer.from(SYNTHETIC_SEED, "utf8"));
  blob[blob.length - 1] ^= 0xff;
  const dir = tempDir(t);
  const file = path.join(dir, "bad.dpapi");
  fs.writeFileSync(file, blob);
  try {
    readSeedBytes(file, "dpapi");
    assert.fail("corrupted DPAPI blob must fail");
  } catch (err) {
    const serialized = JSON.stringify({ code: err.code, reason: err.reason, message: err.message });
    assertNoSeedLeak(serialized, "error object");
  }
});

// ---------------------------------------------------------------------------
// CLI wiring
// ---------------------------------------------------------------------------

test("grant-sign with a DPAPI key produces the same bundle bytes", { skip: DPAPI_SKIP }, (t) => {
  const dir = tempDir(t);
  const plainOut = path.join(dir, "plain.json");
  const dpapiOut = path.join(dir, "dpapi.json");

  // The fixture trust pins the fixture seed, so both runs must use that seed;
  // the synthetic seed is reserved for the provider-level cases.
  const plainSeed = path.join(ISSUER_FIXTURES, "rik-seed-a.hex");
  const plain = runCli(signArgs(plainSeed, null, plainOut));
  assert.equal(plain.status, 0, plain.stderr);
  assert.equal(JSON.parse(plain.stdout).ok, true);

  const dpapiSeed = protectedSeedFile(t, readSeedText(plainSeed));
  const dpapi = runCli(signArgs(dpapiSeed, "dpapi", dpapiOut));
  assert.equal(dpapi.status, 0, dpapi.stderr);
  const plainJson = JSON.parse(plain.stdout);
  const dpapiJson = JSON.parse(dpapi.stdout);
  assert.equal(dpapiJson.sha256, plainJson.sha256);
  assert.deepEqual(fs.readFileSync(dpapiOut), fs.readFileSync(plainOut));
  assertNoSeedLeak(dpapi.stdout, "successful DPAPI sign");
  assertNoSeedLeak(dpapi.stderr, "successful DPAPI sign");
});

test("a missing DPAPI blob rejects the sign before any output", { skip: DPAPI_SKIP }, (t) => {
  const dir = tempDir(t);
  const out = path.join(dir, "grant.json");
  const result = runCli(signArgs(path.join(dir, "absent.dpapi"), "dpapi", out));
  assert.equal(result.status, 2);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.ok, false);
  assert.equal(payload.error.code, "E_PROTO");
  assert.equal(payload.error.reason, "rik_dpapi_unreadable");
  assert.equal(fs.existsSync(out), false);
});

test("a corrupt DPAPI blob fails the CLI before writing a bundle", { skip: DPAPI_SKIP }, (t) => {
  const dir = tempDir(t);
  const file = path.join(dir, "bad.dpapi");
  fs.writeFileSync(file, Buffer.from("this is not a dpapi blob", "utf8"));
  const out = path.join(dir, "grant.json");
  const result = runCli(signArgs(file, "dpapi", out));
  assert.equal(result.status, 2);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.ok, false);
  assert.equal(payload.error.code, "E_PROTO");
  assert.equal(payload.error.reason, "rik_dpapi_blob_invalid");
  assert.equal(fs.existsSync(out), false);
  assertNoSeedLeak(result.stdout, "failed DPAPI CLI");
  assertNoSeedLeak(result.stderr, "failed DPAPI CLI");
});

test("an unknown key provider is rejected by the CLI", (t) => {
  const dir = tempDir(t);
  const out = path.join(dir, "grant.json");
  const result = runCli(signArgs(SEED_A, "kms", out));
  assert.equal(result.status, 2);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.ok, false);
  assert.equal(payload.error.code, "E_PROTO");
  assert.equal(payload.error.reason, "rik_key_provider_invalid");
  assert.equal(fs.existsSync(out), false);
});

test("a failed DPAPI rotation writes no keyring", { skip: DPAPI_SKIP }, (t) => {
  const dir = tempDir(t);
  const keyringFile = path.join(dir, "keyring.json");
  const result = runCli([
    "rotate",
    "--state-dir",
    dir,
    "--realm",
    "win-a",
    "--trust",
    path.join(ROTATION_FIXTURES, "trust.json"),
    "--keyring",
    keyringFile,
    "--old-key",
    path.join(ROTATION_FIXTURES, "rik-seed-old.hex"),
    "--old-key-id",
    "rik-win-a-1",
    "--old-key-provider",
    "plaintext",
    "--new-key",
    path.join(dir, "absent.dpapi"),
    "--new-key-id",
    "rik-win-a-2",
    "--new-key-provider",
    "dpapi",
    "--now",
    NOW,
    "--overlap-seconds",
    "86400",
  ]);
  assert.equal(result.status, 2);
  const payload = JSON.parse(result.stdout);
  assert.equal(payload.ok, false);
  assert.equal(payload.error.reason, "rik_dpapi_unreadable");
  assert.equal(fs.existsSync(keyringFile), false);
});

test("rotate and rollback accept mixed plaintext/DPAPI providers", { skip: DPAPI_SKIP }, (t) => {
  const dir = tempDir(t);
  const keyringFile = path.join(dir, "keyring.json");
  const base = [
    "--state-dir",
    dir,
    "--realm",
    "win-a",
    "--trust",
    path.join(ROTATION_FIXTURES, "trust.json"),
    "--keyring",
    keyringFile,
    "--now",
    NOW,
    "--overlap-seconds",
    "86400",
  ];
  const newSeed = protectedSeedFile(t, readSeedText(path.join(ROTATION_FIXTURES, "rik-seed-new.hex")));
  const rotated = runCli([
    "rotate",
    ...base,
    "--old-key",
    path.join(ROTATION_FIXTURES, "rik-seed-old.hex"),
    "--old-key-id",
    "rik-win-a-1",
    "--old-key-provider",
    "plaintext",
    "--new-key",
    newSeed,
    "--new-key-id",
    "rik-win-a-2",
    "--new-key-provider",
    "dpapi",
  ]);
  assert.equal(rotated.status, 0, rotated.stderr);
  const rotatedJson = JSON.parse(rotated.stdout);
  assert.equal(rotatedJson.active_key_id, "rik-win-a-2");
  assert.equal(fs.existsSync(keyringFile), true);

  const rolled = runCli([
    "rollback",
    ...base,
    "--key",
    newSeed,
    "--key-id",
    "rik-win-a-2",
    "--key-provider",
    "dpapi",
    "--to-key",
    path.join(ROTATION_FIXTURES, "rik-seed-old.hex"),
    "--to-key-id",
    "rik-win-a-1",
    "--to-key-provider",
    "plaintext",
  ]);
  assert.equal(rolled.status, 0, rolled.stderr);
  assert.equal(JSON.parse(rolled.stdout).active_key_id, "rik-win-a-1");
});
