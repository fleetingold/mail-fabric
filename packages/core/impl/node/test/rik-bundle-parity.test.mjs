// Node-side parity check for the Rust RIK offline bundle fixtures.
//
// The bundles in packages/core/impl/fixtures/rik-cli are generated with Node's
// RFC 8785 canonicalizer + Ed25519. The Rust `mf-rik` CLI imports the same
// committed bytes. This test independently verifies the bundle and record
// signatures in Node and asserts the same cryptographic verdict every case
// encodes, so the two implementations cannot drift on signed bytes.

import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { canonicalizeBytes } from "../src/jcs.mjs";
import { parseStrictJson } from "../src/transport/strict-json.mjs";
import { loadTrustFile } from "../src/transport/trust.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE = path.resolve(HERE, "../../fixtures/rik-cli");
const CROSS = path.resolve(HERE, "../../fixtures/cross-realm-rik");
const TRUST_FILE = path.join(CROSS, "trust.json");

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
const GRANT_BODY_KEYS = [
  "type",
  "v",
  "grant_id",
  "from_realm",
  "to_realm",
  "from_role",
  "to_role",
  "topics",
  "role_epoch",
  "registry_epoch",
  "from_principal",
  "valid_from",
  "valid_until",
  "issued_at",
];
const REVOKE_BODY_KEYS = [
  "type",
  "v",
  "grant_id",
  "from_realm",
  "to_realm",
  "from_role",
  "to_role",
  "revoked_at",
];

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function bodyOf(record, keys) {
  return Object.fromEntries(keys.map((key) => [key, record[key]]));
}

function verifyDetached(publicKey, message, signature) {
  try {
    const key = crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: publicKey.toString("base64url") },
      format: "jwk",
    });
    return crypto.verify(null, message, key, Buffer.from(signature, "base64url"));
  } catch {
    return false;
  }
}

function verifyBundleSignature(trust, bundle) {
  const signer = trust.realms.get(bundle.signer_realm);
  if (!signer || bundle.sig.key_id !== signer.rikKeyId) return false;
  return verifyDetached(
    signer.rikPub,
    canonicalizeBytes(bodyOf(bundle, BUNDLE_BODY_KEYS)),
    bundle.sig.value
  );
}

function verifyRecordSignature(trust, record) {
  const issuer = trust.realms.get(record.from_realm);
  if (!issuer || record.sig.key_id !== issuer.rikKeyId) return false;
  const isGrant = record.type === "role-grant";
  return verifyDetached(
    issuer.rikPub,
    canonicalizeBytes(bodyOf(record, isGrant ? GRANT_BODY_KEYS : REVOKE_BODY_KEYS)),
    record.sig.value
  );
}

function recordsOf(bundle) {
  return [...(bundle.grants ?? []), ...(bundle.revokes ?? [])];
}

test("Node and Rust agree on every fixture bundle signature", () => {
  const trust = loadTrustFile(TRUST_FILE);
  const fixture = readJson(path.join(FIXTURE, "cases.json"));
  let checked = 0;
  for (const entry of fixture.cases) {
    const cryptoExpectation = entry.crypto;
    if (!cryptoExpectation) continue;
    const bundle = readJson(path.join(FIXTURE, entry.bundle));
    checked += 1;
    const signerPinned = trust.realms.has(bundle.signer_realm);
    if (signerPinned) {
      assert.equal(
        verifyBundleSignature(trust, bundle),
        cryptoExpectation.bundle_sig,
        `${entry.name}: Node bundle-signature verdict`
      );
    } else {
      assert.equal(cryptoExpectation.bundle_sig, false, `${entry.name}: unpinned signer must not verify`);
    }
    for (const record of recordsOf(bundle)) {
      const issuerPinned = trust.realms.has(record.from_realm);
      if (!issuerPinned) continue;
      assert.equal(
        verifyRecordSignature(trust, record),
        cryptoExpectation.records_sig,
        `${entry.name}: Node record-signature verdict for ${record.grant_id}`
      );
    }
    // The Rust expectations encoded in the fixture must line up with the Node
    // cryptographic verdict: a bad bundle signature can only be a signature
    // rejection, a bad record signature can only be a record rejection.
    if (cryptoExpectation.bundle_sig === false) {
      assert.equal(entry.expected.ok, false, `${entry.name}: forged bundle must be rejected`);
      assert.match(
        entry.expected.reason,
        /bundle_(signature_invalid|key_mismatch|signer_unpinned)/,
        `${entry.name}: forged bundle reason`
      );
    }
    if (cryptoExpectation.records_sig === false) {
      assert.equal(entry.expected.ok, false, `${entry.name}: forged record must be rejected`);
      assert.match(
        entry.expected.reason,
        /(grant|revoke)_signature_invalid/,
        `${entry.name}: forged record reason`
      );
    }
  }
  assert.equal(checked, 14, "checked signature-bearing cases");
});

test("strict parse rejects the corrupted fixture bundles like Rust does", () => {
  const fixture = readJson(path.join(FIXTURE, "cases.json"));
  for (const name of ["bundle-corrupt.json", "bundle-duplicate-key.json"]) {
    const entry = fixture.cases.find((candidate) => candidate.bundle === name);
    assert.ok(entry, `${name} has a fixture case`);
    assert.equal(entry.expected.ok, false);
    assert.throws(
      () => parseStrictJson(fs.readFileSync(path.join(FIXTURE, name)), { requireObject: true }),
      `${name} must not parse strictly`
    );
  }
});

test("the Node-generated export target is a valid signed bundle", () => {
  const trust = loadTrustFile(TRUST_FILE);
  const bundle = readJson(path.join(FIXTURE, "bundle-export-valid.json"));
  assert.equal(bundle.format, "mf-rik-bundle/1");
  assert.equal(bundle.signer_realm, "win-b");
  assert.equal(bundle.realm, "win-b");
  assert.equal(bundle.bundle_id, "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70");
  assert.equal(verifyBundleSignature(trust, bundle), true);
  assert.equal(bundle.grants.length, 2);
  assert.equal(bundle.revokes.length, 0);
  for (const record of bundle.grants) {
    assert.equal(verifyRecordSignature(trust, record), true);
  }
  const ids = bundle.grants.map((record) => record.grant_id);
  assert.deepEqual(ids, [...ids].sort(), "records are sorted by grant_id");
  const store = readJson(path.join(CROSS, "store-valid.json"));
  assert.deepEqual(ids.sort(), Object.keys(store.grants).sort());
});
