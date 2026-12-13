#!/usr/bin/env node
// Generate the committed M1.3 rotation fixture set.
//
// Fixed synthetic seeds only; no production key, mailbox, DSH or credential is
// read. The generated files are public test material (seeds are deliberately
// public) used by both the Node and Go rotation tests:
//   trust.json, keyring-rotated.json, keyring-rolledback.json,
//   bundle-grant-old.json, bundle-grant-new.json,
//   bundle-revoke-old.json, bundle-revoke-new.json, cases.json
//
// Run from this directory: node generate.mjs

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { signBundle, signRecord } from "../../node/src/rik/announce.mjs";
import {
  createKeyring,
  rollbackKeyring,
  rotateKeyring,
  saveKeyring,
} from "../../node/src/rik/keyring.mjs";
import { fingerprintOfPublicKey } from "../../node/src/transport/trust.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const NOW = "2026-12-13T04:00:00.000Z";
const ROLLBACK_NOW = "2026-12-13T05:00:00.000Z";
const OVERLAP_UNTIL = "2026-12-20T04:00:00.000Z";
const ROLLBACK_OVERLAP_UNTIL = "2026-12-20T05:00:00.000Z";
const AFTER_OVERLAP = "2026-12-22T04:00:00.000Z";
const BUNDLE_EXPIRES = "2027-01-11T04:00:00.000Z";
const PKCS8 = Buffer.from("302e020100300506032b657004220420", "hex");

function keyFromSeed(hex, keyId) {
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8, Buffer.from(hex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = Buffer.from(
    crypto.createPublicKey(privateKey).export({ format: "jwk" }).x,
    "base64url"
  );
  return { privateKey, publicKey, keyId };
}

const oldKey = keyFromSeed("a1".repeat(32), "rik-win-a-1");
const newKey = keyFromSeed("b2".repeat(32), "rik-win-a-2");
const peerKey = keyFromSeed("22".repeat(32), "rik-win-b-1");

const trust = {
  v: 0,
  realms: {
    "win-a": {
      rik_key_id: oldKey.keyId,
      rik_pub: oldKey.publicKey.toString("base64url"),
      rik_fingerprint: fingerprintOfPublicKey(oldKey.publicKey),
    },
    "win-b": {
      rik_key_id: peerKey.keyId,
      rik_pub: peerKey.publicKey.toString("base64url"),
      rik_fingerprint: fingerprintOfPublicKey(peerKey.publicKey),
    },
  },
};
const trustStore = {
  realm(name) {
    const entry = trust.realms[name];
    if (!entry) return null;
    return {
      realm: name,
      rikKeyId: entry.rik_key_id,
      rikPub: Buffer.from(entry.rik_pub, "base64url"),
      rikFingerprint: entry.rik_fingerprint,
      revokedKeyIds: new Set(),
      revokedSakPubs: new Set(),
    };
  },
};

function write(name, value) {
  fs.writeFileSync(path.join(HERE, name), typeof value === "string" ? value : `${JSON.stringify(value, null, 2)}\n`);
}

write("trust.json", trust);
fs.writeFileSync(path.join(HERE, "rik-seed-old.hex"), `${"a1".repeat(32)}\n`);
fs.writeFileSync(path.join(HERE, "rik-seed-new.hex"), `${"b2".repeat(32)}\n`);

const grant80 = {
  type: "role-grant",
  v: 0,
  grant_id: "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80",
  from_realm: "win-a",
  to_realm: "win-b",
  from_role: "main",
  to_role: "main",
  topics: ["task", "info"],
  role_epoch: 7,
  registry_epoch: 12,
  from_principal: null,
  valid_from: "2026-12-13T03:00:00.000Z",
  valid_until: "2027-01-11T04:00:00.000Z",
  issued_at: NOW,
};
const revoke80 = {
  type: "role-grant-revoke",
  v: 0,
  grant_id: grant80.grant_id,
  from_realm: "win-a",
  to_realm: "win-b",
  from_role: "main",
  to_role: "main",
  revoked_at: NOW,
};

function bundle({ id, key, grants = [], revokes = [] }) {
  return signBundle({
    key,
    signerRealm: "win-a",
    targetRealm: "win-b",
    now: NOW,
    expiresAt: BUNDLE_EXPIRES,
    bundleId: id,
    grants,
    revokes,
  }).bytes;
}

fs.writeFileSync(
  path.join(HERE, "bundle-grant-old.json"),
  bundle({ id: "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa0", key: oldKey, grants: [signRecord(oldKey, grant80)] })
);
fs.writeFileSync(
  path.join(HERE, "bundle-grant-new.json"),
  bundle({ id: "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa1", key: newKey, grants: [signRecord(newKey, grant80)] })
);
fs.writeFileSync(
  path.join(HERE, "bundle-revoke-old.json"),
  bundle({ id: "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa2", key: oldKey, revokes: [signRecord(oldKey, revoke80)] })
);
fs.writeFileSync(
  path.join(HERE, "bundle-revoke-new.json"),
  bundle({ id: "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa3", key: newKey, revokes: [signRecord(newKey, revoke80)] })
);

const base = createKeyring({ trust: trustStore, realm: "win-a", now: NOW });
const rotated = rotateKeyring({
  document: base,
  trust: trustStore,
  realm: "win-a",
  oldKey,
  newKey,
  now: NOW,
  overlapUntil: OVERLAP_UNTIL,
});
saveKeyring(path.join(HERE, "keyring-rotated.json"), rotated.document);

const rolled = rollbackKeyring({
  document: rotated.document,
  trust: trustStore,
  realm: "win-a",
  currentKey: newKey,
  targetKey: oldKey,
  now: ROLLBACK_NOW,
  overlapUntil: ROLLBACK_OVERLAP_UNTIL,
});
saveKeyring(path.join(HERE, "keyring-rolledback.json"), rolled.document);

const cases = {
  format: "mf-rik-rotation-cases/1",
  now: NOW,
  after_overlap: AFTER_OVERLAP,
  rollback_now: ROLLBACK_NOW,
  realm: "win-b",
  trust: "trust.json",
  keyrings: {
    rotated: "keyring-rotated.json",
    rolledback: "keyring-rolledback.json",
  },
  bundles: {
    grant_old: "bundle-grant-old.json",
    grant_new: "bundle-grant-new.json",
    revoke_old: "bundle-revoke-old.json",
    revoke_new: "bundle-revoke-new.json",
  },
  cases: [
    { id: "rotated-old-overlap", keyring: "rotated", bundle: "grant_old", at: "now", ok: true },
    { id: "rotated-old-expired", keyring: "rotated", bundle: "grant_old", at: "after_overlap", ok: false, reason: "bundle_key_retired" },
    { id: "rotated-new", keyring: "rotated", bundle: "grant_new", at: "now", ok: true },
    { id: "rotated-new-after-overlap", keyring: "rotated", bundle: "grant_new", at: "after_overlap", ok: true },
    { id: "no-keyring-old", keyring: null, bundle: "grant_old", at: "now", ok: true },
    { id: "no-keyring-new", keyring: null, bundle: "grant_new", at: "now", ok: false, reason: "bundle_key_mismatch" },
    { id: "rolledback-new-overlap", keyring: "rolledback", bundle: "grant_new", at: "rollback_now", ok: true },
    { id: "rolledback-new-retired", keyring: "rolledback", bundle: "grant_new", at: "after_overlap", ok: false, reason: "bundle_key_retired" },
    { id: "rolledback-old-active", keyring: "rolledback", bundle: "grant_old", at: "after_overlap", ok: true },
    { id: "rotated-revoke-old-overlap", keyring: "rotated", bundle: "revoke_old", at: "now", ok: true, kind: "revoke" },
    { id: "rotated-revoke-new", keyring: "rotated", bundle: "revoke_new", at: "now", ok: true, kind: "revoke" },
  ],
};
write("cases.json", cases);
write("README.md", "# M1.3 rotation fixture\n\nGenerated by `generate.mjs` from fixed public synthetic seeds. Node and Go replay `cases.json`.");
