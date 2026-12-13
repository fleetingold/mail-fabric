// Issuer-side RIK signing + end-to-end import tests (Node reference).
//
// The committed issuer fixture builds a real `mf-registry/1` store through the
// registry operations and signs one grant and one revoke bundle with the Node
// reference signer. These tests prove the issuer path is usable end to end:
// sign -> import into the receiving realm -> the existing inbound verifier
// authorizes the grant, and the signed revoke denies it.
//
// TEST MATERIAL ONLY: fixed synthetic Ed25519 seed, no realm/mailbox/production
// key.

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { canonicalizeBytes } from "../src/jcs.mjs";
import { loadPeerGrantStore, verifyInboundGrant } from "../src/transport/peer-grants.mjs";
import { loadTrustFile } from "../src/transport/trust.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, "../src/rik-cli.mjs");
const FIXTURE = path.resolve(HERE, "../../fixtures/rik-issuer");
const CROSS = path.resolve(HERE, "../../fixtures/cross-realm-rik");
const RIK_CLI = path.resolve(HERE, "../../fixtures/rik-cli");
const TRUST_FILE = path.join(CROSS, "trust.json");
const SEED_A = path.join(FIXTURE, "rik-seed-a.hex");
const SEED_B = path.join(RIK_CLI, "rik-seed-b.hex");
const NOW = "2026-12-13T04:00:00.000Z";
const EXPIRES = "2026-12-14T04:00:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const GRANT_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90";
const REVOKE_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f91";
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

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function makeDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-rik-issuer-${tag}-`));
}

function registryDir(tag, fixtureName = "registry.json") {
  const dir = makeDir(tag);
  fs.copyFileSync(path.join(FIXTURE, fixtureName), path.join(dir, "registry.json"));
  return dir;
}

function runCli(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}

function jsonOf(output) {
  try {
    return JSON.parse(output.stdout);
  } catch (error) {
    assert.fail(`stdout is not JSON: ${error.message}\n${output.stdout}\n${output.stderr}`);
  }
}

function signArgs(command, registry, out, overrides = {}) {
  const args = [
    command,
    "--state-dir",
    registry,
    "--realm",
    overrides.realm ?? "win-a",
    "--trust",
    TRUST_FILE,
    "--rik-key",
    overrides.seed ?? SEED_A,
    "--rik-key-id",
    overrides.keyId ?? "rik-win-a-1",
    "--out",
    out,
    "--now",
    overrides.now ?? NOW,
    "--expires-at",
    overrides.expiresAt ?? EXPIRES,
    "--bundle-id",
    overrides.bundleId ?? (command === "grant-sign" ? GRANT_BUNDLE_ID : REVOKE_BUNDLE_ID),
  ];
  if (overrides.grantId !== undefined) args.push("--grant-id", overrides.grantId);
  if (overrides.fromPrincipal !== undefined) args.push("--from-principal", overrides.fromPrincipal);
  if (overrides.selector) {
    args.push(
      "--from-role",
      overrides.selector.fromRole,
      "--to-realm",
      overrides.selector.toRealm,
      "--to-role",
      overrides.selector.toRole,
      "--topics",
      overrides.selector.topics,
      "--valid-from",
      overrides.selector.validFrom,
      "--valid-until",
      overrides.selector.validUntil
    );
  }
  if (overrides.dryRun) args.push("--dry-run");
  return args;
}

function importArgs(state, bundle) {
  return [
    "grant-import",
    "--state-dir",
    state,
    "--realm",
    "win-b",
    "--trust",
    TRUST_FILE,
    "--bundle",
    bundle,
    "--now",
    NOW,
  ];
}

function verifyBundleSignature(bundle) {
  const trust = loadTrustFile(TRUST_FILE);
  const signer = trust.realm(bundle.signer_realm);
  if (!signer || bundle.sig.key_id !== signer.rikKeyId) return false;
  const key = crypto.createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: signer.rikPub.toString("base64url") },
    format: "jwk",
  });
  return crypto.verify(
    null,
    canonicalizeBytes(Object.fromEntries(BUNDLE_BODY_KEYS.map((k) => [k, bundle[k]]))),
    key,
    Buffer.from(bundle.sig.value, "base64url")
  );
}

function verifyGrantRecordSignature(record) {
  const trust = loadTrustFile(TRUST_FILE);
  const issuer = trust.realm(record.from_realm);
  if (!issuer || record.sig.key_id !== issuer.rikKeyId) return false;
  const key = crypto.createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: issuer.rikPub.toString("base64url") },
    format: "jwk",
  });
  const body = { ...record };
  delete body.sig;
  return crypto.verify(null, canonicalizeBytes(body), key, Buffer.from(record.sig.value, "base64url"));
}

function importGrantBundle(state, bundleFile = path.join(FIXTURE, "bundle-grant-signed.json")) {
  const output = runCli(importArgs(state, bundleFile));
  assert.equal(output.status, 0, `import failed\n${output.stdout}${output.stderr}`);
  return jsonOf(output);
}

function verifySharedEnvelope(state) {
  const trust = loadTrustFile(TRUST_FILE);
  const { store, error } = loadPeerGrantStore(state, "win-b");
  assert.equal(error, null, "imported store must parse strictly");
  const cases = readJson(path.join(CROSS, "cases.json"));
  const envelope = cases.cases.find((entry) => entry.name === "valid").envelope;
  return verifyInboundGrant({ envelope, store, storeError: null, trust, localRealm: "win-b", now: NOW });
}

test("grant-sign reproduces the committed bundle and authorizes through the existing verifier", () => {
  const registry = registryDir("grant");
  const state = makeDir("grant-import");
  const out = path.join(makeDir("grant-out"), "bundle.json");
  try {
    const output = runCli(
      signArgs("grant-sign", registry, out, { grantId: GRANT })
    );
    assert.equal(output.status, 0, `${output.stdout}${output.stderr}`);
    assert.equal(output.stderr, "");
    const value = jsonOf(output);
    assert.equal(value.ok, true);
    assert.equal(value.written, true);
    assert.equal(value.signer_realm, "win-a");
    assert.equal(value.realm, "win-b");
    assert.equal(value.counts.grants, 1);
    assert.equal(value.records[0].role_epoch, 7);
    assert.equal(value.records[0].registry_epoch, 12);

    const bytes = fs.readFileSync(out);
    assert.deepEqual(bytes, fs.readFileSync(path.join(FIXTURE, "bundle-grant-signed.json")));
    assert.equal(value.sha256, crypto.createHash("sha256").update(bytes).digest("hex"));

    const bundle = readJson(out);
    assert.equal(verifyBundleSignature(bundle), true, "bundle signature");
    assert.equal(verifyGrantRecordSignature(bundle.grants[0]), true, "record signature");

    importGrantBundle(state);
    assert.deepEqual(verifySharedEnvelope(state), { allowed: true });
  } finally {
    fs.rmSync(registry, { recursive: true, force: true });
    fs.rmSync(state, { recursive: true, force: true });
    fs.rmSync(path.dirname(out), { recursive: true, force: true });
  }
});

test("revoke-sign reproduces the committed bundle and makes the grant sticky-revoked", () => {
  const registry = registryDir("revoke", "registry-revoked.json");
  const state = makeDir("revoke-import");
  const outDir = makeDir("revoke-out");
  try {
    importGrantBundle(state);
    assert.deepEqual(verifySharedEnvelope(state), { allowed: true });
    const output = runCli(signArgs("revoke-sign", registry, path.join(outDir, "revoke.json"), { grantId: GRANT }));
    assert.equal(output.status, 0, `${output.stdout}${output.stderr}`);
    const value = jsonOf(output);
    assert.equal(value.counts.revokes, 1);
    assert.deepEqual(
      fs.readFileSync(path.join(outDir, "revoke.json")),
      fs.readFileSync(path.join(FIXTURE, "bundle-revoke-signed.json"))
    );
    const revoke = runCli([
      "revoke-import",
      "--state-dir",
      state,
      "--realm",
      "win-b",
      "--trust",
      TRUST_FILE,
      "--bundle",
      path.join(outDir, "revoke.json"),
      "--now",
      NOW,
    ]);
    assert.equal(revoke.status, 0, `${revoke.stdout}${revoke.stderr}`);
    assert.deepEqual(verifySharedEnvelope(state), {
      allowed: false,
      code: "E_REALM_DENIED",
      reason: "grant_revoked",
    });
    // Replaying the old grant after the revoke must not resurrect it.
    const replayState = makeDir("revoke-replay");
    try {
      fs.copyFileSync(path.join(state, "peer-grants.json"), path.join(replayState, "peer-grants.json"));
      importGrantBundle(replayState);
      assert.deepEqual(verifySharedEnvelope(replayState), {
        allowed: false,
        code: "E_REALM_DENIED",
        reason: "grant_revoked",
      });
    } finally {
      fs.rmSync(replayState, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(registry, { recursive: true, force: true });
    fs.rmSync(state, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test("grant-sign selector mode is identical to --grant-id and dry-run writes nothing", () => {
  const registry = registryDir("selector");
  const outDir = makeDir("selector-out");
  try {
    const byId = path.join(outDir, "by-id.json");
    const bySelector = path.join(outDir, "by-selector.json");
    let output = runCli(signArgs("grant-sign", registry, byId, { grantId: GRANT }));
    assert.equal(output.status, 0, output.stderr);
    output = runCli(
      signArgs("grant-sign", registry, bySelector, {
        selector: {
          fromRole: "main",
          toRealm: "win-b",
          toRole: "main",
          topics: "task,info",
          validFrom: "2026-12-13T03:00:00.000Z",
          validUntil: "2026-12-13T05:00:00.000Z",
        },
      })
    );
    assert.equal(output.status, 0, output.stderr);
    assert.deepEqual(fs.readFileSync(byId), fs.readFileSync(bySelector));

    const dryOut = path.join(outDir, "never.json");
    const dry = runCli(
      signArgs("grant-sign", registry, dryOut, { grantId: GRANT, dryRun: true })
    );
    assert.equal(dry.status, 0, dry.stderr);
    const value = jsonOf(dry);
    assert.equal(value.dry_run, true);
    assert.equal(value.written, false);
    assert.equal(value.sha256, crypto.createHash("sha256").update(fs.readFileSync(byId)).digest("hex"));
    assert.equal(fs.existsSync(dryOut), false);
  } finally {
    fs.rmSync(registry, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test("principal-bound grant is carried into the signed record", () => {
  const registry = registryDir("principal");
  const outDir = makeDir("principal-out");
  try {
    const out = path.join(outDir, "bundle.json");
    const output = runCli(
      signArgs("grant-sign", registry, out, {
        grantId: GRANT,
        fromPrincipal: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      })
    );
    assert.equal(output.status, 0, output.stderr);
    const bundle = readJson(out);
    assert.equal(bundle.grants[0].from_principal, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70");
    assert.equal(verifyGrantRecordSignature(bundle.grants[0]), true);
    const state = makeDir("principal-import");
    try {
      importGrantBundle(state, out);
      assert.deepEqual(verifySharedEnvelope(state), { allowed: true });
    } finally {
      fs.rmSync(state, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(registry, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test("signer rejects revoked/active mismatch, wrong keys, unknown grants and bad timestamps", () => {
  const active = registryDir("neg-active");
  const revoked = registryDir("neg-revoked", "registry-revoked.json");
  const outDir = makeDir("neg-out");
  const out = path.join(outDir, "bundle.json");
  try {
    let output = runCli(signArgs("grant-sign", revoked, out, { grantId: GRANT }));
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "grant_revoked");

    output = runCli(signArgs("revoke-sign", active, out, { grantId: GRANT }));
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "grant_not_revoked");

    output = runCli(
      signArgs("grant-sign", active, out, { grantId: GRANT, seed: SEED_B })
    );
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "bundle_key_mismatch");

    output = runCli(
      signArgs("grant-sign", active, out, { grantId: "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99" })
    );
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "grant_unknown");

    output = runCli(signArgs("grant-sign", active, out, { realm: "win-b", grantId: GRANT }));
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "registry_realm_mismatch");

    output = runCli(
      signArgs("grant-sign", active, out, { grantId: GRANT, expiresAt: "2026-12-13T03:59:59.000Z" })
    );
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "bundle_timestamp");

    output = runCli(
      signArgs("grant-sign", active, out, { grantId: GRANT, expiresAt: "2027-02-01T00:00:00.000Z" })
    );
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.code, "E_POLICY");

    output = runCli(
      signArgs("grant-sign", active, out, { grantId: GRANT, bundleId: "bundle-nope" })
    );
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "bundle_id");

    output = runCli(
      signArgs("grant-sign", active, out, { grantId: GRANT, now: "2026-12-13T06:00:00.000Z" })
    );
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "grant_expired");

    output = runCli(
      signArgs("grant-sign", active, out, { grantId: GRANT, fromPrincipal: "bad principal" })
    );
    assert.equal(output.status, 2);
    assert.equal(jsonOf(output).error.reason, "invalid_principal");
    assert.equal(fs.existsSync(out), false, "rejections must not write the output");
  } finally {
    fs.rmSync(active, { recursive: true, force: true });
    fs.rmSync(revoked, { recursive: true, force: true });
    fs.rmSync(outDir, { recursive: true, force: true });
  }
});

test("tampered bundle and wrong receiver realm are rejected without store writes", () => {
  const outDir = makeDir("tamper-out");
  const state = makeDir("tamper-state");
  try {
    const out = path.join(outDir, "bundle.json");
    const registry = registryDir("tamper");
    try {
      const output = runCli(signArgs("grant-sign", registry, out, { grantId: GRANT }));
      assert.equal(output.status, 0, output.stderr);
    } finally {
      fs.rmSync(registry, { recursive: true, force: true });
    }
    const bundle = readJson(out);
    bundle.grants[0].topics = ["task"];
    const tampered = path.join(outDir, "tampered.json");
    fs.writeFileSync(tampered, `${JSON.stringify(bundle, null, 2)}\n`);
    let result = runCli(importArgs(state, tampered));
    assert.equal(result.status, 2);
    assert.equal(jsonOf(result).error.reason, "bundle_signature_invalid");
    assert.equal(fs.existsSync(path.join(state, "peer-grants.json")), false);

    result = runCli([
      "grant-import",
      "--state-dir",
      state,
      "--realm",
      "win-a",
      "--trust",
      TRUST_FILE,
      "--bundle",
      out,
      "--now",
      NOW,
    ]);
    assert.equal(result.status, 2);
    assert.equal(jsonOf(result).error.reason, "bundle_realm_mismatch");
    assert.equal(fs.existsSync(path.join(state, "peer-grants.json")), false);
  } finally {
    fs.rmSync(outDir, { recursive: true, force: true });
    fs.rmSync(state, { recursive: true, force: true });
  }
});
