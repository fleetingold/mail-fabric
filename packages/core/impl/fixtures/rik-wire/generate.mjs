// Deterministic fixtures for the RIK wire observe slice.
//
// TEST MATERIAL ONLY. The Ed25519 seeds are fixed synthetic identities (0x11
// for win-a, 0x22 for win-b), the same test RIKs pinned in
// `fixtures/cross-realm-rik/trust.json`; they are never realm, mailbox or
// production keys.
//
// Regenerate with:
//   node packages/core/impl/fixtures/rik-wire/generate.mjs
//
// Every envelope is a real signed `mf/0` envelope; every bundle/sync body is a
// real signed document. The wire tests replay these bytes through the Node and
// Go receivers and assert the same ack / audit / sidecar outcome.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalizeBytes } from "../../node/src/jcs.mjs";
import { signBundle, signRecord, sortValue, storeStateDigest } from "../../node/src/rik/announce.mjs";
import { loadRikKey } from "../../node/src/rik/issuer.mjs";
import { makeEnvelope, makeIdentity, trustDocument } from "../../../conformance/l3/fixtures.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const NOW = "2026-12-13T04:00:00.000Z";
const ENVELOPE_EXPIRES = "2026-12-13T05:00:00.000Z";
const BUNDLE_EXPIRES = "2026-12-14T04:00:00.000Z";
const REALM_A = "win-a";
const REALM_B = "win-b";
const SENDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const GRANT_ID = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const GRANT_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90";
const REVOKE_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f91";
const OFFLINE_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f92";
const SAME_ID_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f93";
const EPOCH6_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f94";
const SYNC_DIGEST = "sync-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa0";
const SYNC_MANIFEST = "sync-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa1";
const SYNC_REQUEST = "sync-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa2";
const SYNC_COMPLETE = "sync-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa3";

function writeJson(name, value) {
  fs.writeFileSync(path.join(HERE, name), `${JSON.stringify(sortValue(value), null, 2)}\n`, "utf8");
}

function writeText(name, text) {
  fs.writeFileSync(path.join(HERE, name), text, "utf8");
}

// The wire body is the bundle/sync JSON text without the file's trailing
// newline; hashes in manifests are over exactly those bytes.
function wireBytes(text) {
  return Buffer.from(text.endsWith("\n") ? text.slice(0, -1) : text, "utf8");
}

function wireSha(text) {
  return crypto.createHash("sha256").update(wireBytes(text)).digest("hex");
}

function readJson(name) {
  return JSON.parse(fs.readFileSync(path.join(HERE, name), "utf8"));
}

function fixedUuidV7(label) {
  const bytes = crypto.createHash("sha256").update(label).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function fixedNonce(label) {
  return crypto.createHash("sha256").update(`nonce:${label}`).digest().subarray(0, 16).toString("base64url");
}

// 0x11 repeated 32 times (win-a) and 0x22 (win-b), matching the committed
// cross-realm trust fixture.
writeText("rik-seed-a.hex", `${"11".repeat(32)}\n`);
writeText("rik-seed-b.hex", `${"22".repeat(32)}\n`);
writeText("rik-seed-sak.hex", `${"33".repeat(32)}\n`);

const keyA = loadRikKey(path.join(HERE, "rik-seed-a.hex"), "rik-win-a-1");
const keyB = loadRikKey(path.join(HERE, "rik-seed-b.hex"), "rik-win-b-1");
const keySak = loadRikKey(path.join(HERE, "rik-seed-sak.hex"), "sak-win-a-wire");
const rikA = {
  realm: REALM_A,
  keyId: "rik-win-a-1",
  privateKey: keyA.privateKey,
  publicKey: keyA.publicKey,
  publicKeyB64: keyA.publicKey.toString("base64url"),
  fingerprint: `SHA256:${crypto.createHash("sha256").update(keyA.publicKey).digest("hex")}`,
};
const rikB = {
  realm: REALM_B,
  keyId: "rik-win-b-1",
  privateKey: keyB.privateKey,
  publicKey: keyB.publicKey,
  publicKeyB64: keyB.publicKey.toString("base64url"),
  fingerprint: `SHA256:${crypto.createHash("sha256").update(keyB.publicKey).digest("hex")}`,
};
writeJson("trust.json", trustDocument([rikA, rikB]));

// The identity's SAK certificate must cover the fixed test now and the fixed
// envelope issue time.
const identity = makeIdentity({
  rik: rikA,
  subject: { kind: "session", id: SENDER },
  capabilities: ["send"],
  validFrom: new Date("2026-12-12T00:00:00.000Z"),
  validUntil: new Date("2027-01-01T00:00:00.000Z"),
  // Fixed SAK seed: regenerating the fixture set must be byte-stable.
  sak: {
    privateKey: keySak.privateKey,
    publicKeyB64: keySak.publicKey.toString("base64url"),
  },
});

// ---------------------------------------------------------------------------
// Bundles
// ---------------------------------------------------------------------------

const sourceGrant = readJson("../rik-issuer/bundle-grant-signed.json");
const sourceRevoke = readJson("../rik-issuer/bundle-revoke-signed.json");
const grantRecord = sourceGrant.grants[0];
const revokeRecord = sourceRevoke.revokes[0];

function writeBundle(name, bundle) {
  const text = `${JSON.stringify(sortValue(bundle), null, 2)}\n`;
  writeText(name, text);
  return {
    name,
    bytes: wireBytes(text),
    sha256: wireSha(text),
    bundle,
  };
}

// Baseline grant and revoke bundles are the committed issuer fixtures: same
// grant id, same epoch, same issuer, so the wire receiver accepts the same
// records as the offline import.
const grantBundle = writeBundle("bundle-grant.json", sourceGrant);
const revokeBundle = writeBundle("bundle-revoke.json", sourceRevoke);

const reSignedRecord = (record, overrides) => {
  const { sig: _sig, ...body } = record;
  return signRecord(keyA, { ...body, ...overrides });
};

{
  const signed = signBundle({
    key: keyA,
    signerRealm: REALM_A,
    targetRealm: REALM_B,
    now: "2026-12-12T12:00:00.000Z",
    expiresAt: "2026-12-14T12:00:00.000Z",
    bundleId: OFFLINE_BUNDLE_ID,
    grants: [grantRecord],
    revokes: [],
  });
  writeText("bundle-grant-offline.json", signed.bytes);
  grantBundle.offline = { bytes: signed.bytes, sha256: wireSha(signed.bytes.toString("utf8")) };
}

{
  const conflict = signBundle({
    key: keyA,
    signerRealm: REALM_A,
    targetRealm: REALM_B,
    now: NOW,
    expiresAt: "2026-12-14T05:00:00.000Z",
    bundleId: GRANT_BUNDLE_ID,
    grants: [grantRecord],
    revokes: [],
  });
  writeText("bundle-grant-same-id.json", conflict.bytes);
  grantBundle.sameId = { bytes: conflict.bytes, sha256: conflict.sha256 };
}

{
  const epoch6 = reSignedRecord(grantRecord, { role_epoch: 6 });
  const signed = signBundle({
    key: keyA,
    signerRealm: REALM_A,
    targetRealm: REALM_B,
    now: NOW,
    expiresAt: BUNDLE_EXPIRES,
    bundleId: EPOCH6_BUNDLE_ID,
    grants: [epoch6],
    revokes: [],
  });
  writeText("bundle-grant-epoch6.json", signed.bytes);
  grantBundle.epoch6 = { bytes: signed.bytes, sha256: wireSha(signed.bytes.toString("utf8")) };
}

// Forged bundle signature: keep the document, flip one signature byte.
{
  const forged = structuredClone(grantBundle.bundle);
  const bytes = Buffer.from(forged.sig.value, "base64url");
  bytes[0] ^= 0x01;
  forged.sig.value = bytes.toString("base64url");
  writeBundle("bundle-grant-forged.json", forged);
}

// Forged record signature: the bundle signature covers the forged record, so
// the bundle verifies but the record does not.
{
  const record = structuredClone(grantRecord);
  const bytes = Buffer.from(record.sig.value, "base64url");
  bytes[0] ^= 0x01;
  record.sig.value = bytes.toString("base64url");
  const signed = signBundle({
    key: keyA,
    signerRealm: REALM_A,
    targetRealm: REALM_B,
    now: NOW,
    expiresAt: BUNDLE_EXPIRES,
    bundleId: "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f95",
    grants: [record],
    revokes: [],
  });
  writeText("bundle-grant-forged-record.json", signed.bytes);
}

// Relay: win-b signs a bundle carrying a win-a record. Both signatures are
// valid; the wire W5 rule rejects the relay.
{
  const signed = signBundle({
    key: keyB,
    signerRealm: REALM_B,
    targetRealm: REALM_B,
    now: NOW,
    expiresAt: BUNDLE_EXPIRES,
    bundleId: "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f96",
    grants: [grantRecord],
    revokes: [],
  });
  writeText("bundle-relay.json", signed.bytes);
}

writeText("bundle-corrupt.json", '{"format":"mf-rik-bundle/1","grants":[');

// ---------------------------------------------------------------------------
// Sync documents
// ---------------------------------------------------------------------------

const emptyStore = { grants: new Map(), revokes: new Map() };
const grantStore = { grants: new Map([[grantRecord.grant_id, grantRecord]]), revokes: new Map() };
const fullStore = {
  grants: new Map([[grantRecord.grant_id, grantRecord]]),
  revokes: new Map([[revokeRecord.grant_id, revokeRecord]]),
};
const emptyDigest = storeStateDigest(emptyStore);
const grantDigest = storeStateDigest(grantStore);
const fullDigest = storeStateDigest(fullStore);

function writeSync(name, { syncId, op, stateDigest, bundles }) {
  const body = {
    format: "mf-rik-sync/1",
    sync_id: syncId,
    signer_realm: REALM_A,
    realm: REALM_B,
    op,
    created_at: NOW,
    expires_at: BUNDLE_EXPIRES,
    state_digest: stateDigest,
    bundles,
  };
  const document = {
    ...body,
    sig: {
      alg: "Ed25519",
      key_id: "rik-win-a-1",
      value: crypto.sign(null, canonicalizeBytes(body), keyA.privateKey).toString("base64url"),
    },
  };
  const text = `${JSON.stringify(sortValue(document), null, 2)}\n`;
  writeText(name, text);
  return { bytes: wireBytes(text), sha256: wireSha(text) };
}

const grantEntry = {
  bundle_id: GRANT_BUNDLE_ID,
  sha256: grantBundle.sha256,
  kind: "grant",
  records: 1,
};
const revokeEntry = {
  bundle_id: REVOKE_BUNDLE_ID,
  sha256: revokeBundle.sha256,
  kind: "revoke",
  records: 1,
};
const offlineEntry = {
  bundle_id: OFFLINE_BUNDLE_ID,
  sha256: grantBundle.offline.sha256,
  kind: "grant",
  records: 1,
};

writeSync("sync-digest-empty.json", {
  syncId: SYNC_DIGEST,
  op: "digest",
  stateDigest: emptyDigest,
  bundles: [],
});
writeSync("sync-digest-grant.json", {
  syncId: "sync-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fa4",
  op: "digest",
  stateDigest: grantDigest,
  bundles: [],
});
writeSync("sync-manifest.json", {
  syncId: SYNC_MANIFEST,
  op: "manifest",
  stateDigest: fullDigest,
  bundles: [grantEntry, revokeEntry, offlineEntry],
});
writeSync("sync-request.json", {
  syncId: SYNC_REQUEST,
  op: "request",
  stateDigest: null,
  bundles: [revokeEntry, offlineEntry],
});
writeSync("sync-complete.json", {
  syncId: SYNC_COMPLETE,
  op: "complete",
  stateDigest: null,
  bundles: [],
});

// ---------------------------------------------------------------------------
// Envelopes
// ---------------------------------------------------------------------------

function envelopeFor(label, body, { issuedAt = NOW, expiresAt = ENVELOPE_EXPIRES } = {}) {
  return makeEnvelope(identity, {
    id: fixedUuidV7(`envelope:${label}`),
    issued_at: issuedAt,
    expires_at: expiresAt,
    from: { realm: REALM_A, kind: "session", id: SENDER, key_id: identity.keyId },
    to: { realm: REALM_B, kind: "role", id: "mf-authority" },
    topic: "peer",
    body,
    body_type: "application/json",
    reply_to: null,
    expect: "ack",
    seq: 1,
    nonce: fixedNonce(label),
    headers: { classification: "internal" },
    ext: {},
  });
}

function writeEnvelope(name, label, bodyFile) {
  const body = fs.readFileSync(path.join(HERE, bodyFile), "utf8").replace(/\n$/, "");
  const envelope = envelopeFor(label, body);
  writeJson(name, envelope);
  return envelope;
}

const envelopes = {
  grant: writeEnvelope("envelope-grant.json", "grant", "bundle-grant.json"),
  grantCopy: writeEnvelope("envelope-grant-copy.json", "grant-copy", "bundle-grant.json"),
  revoke: writeEnvelope("envelope-revoke.json", "revoke", "bundle-revoke.json"),
  offline: writeEnvelope("envelope-grant-offline.json", "grant-offline", "bundle-grant-offline.json"),
  sameId: writeEnvelope("envelope-grant-same-id.json", "grant-same-id", "bundle-grant-same-id.json"),
  epoch6: writeEnvelope("envelope-grant-epoch6.json", "grant-epoch6", "bundle-grant-epoch6.json"),
  forged: writeEnvelope("envelope-grant-forged.json", "grant-forged", "bundle-grant-forged.json"),
  forgedRecord: writeEnvelope("envelope-grant-forged-record.json", "grant-forged-record", "bundle-grant-forged-record.json"),
  relay: writeEnvelope("envelope-relay.json", "relay", "bundle-relay.json"),
  corrupt: writeEnvelope("envelope-corrupt.json", "corrupt", "bundle-corrupt.json"),
  digestEmpty: writeEnvelope("envelope-digest-empty.json", "digest-empty", "sync-digest-empty.json"),
  digestGrant: writeEnvelope("envelope-digest-grant.json", "digest-grant", "sync-digest-grant.json"),
  manifest: writeEnvelope("envelope-manifest.json", "manifest", "sync-manifest.json"),
  request: writeEnvelope("envelope-request.json", "request", "sync-request.json"),
  complete: writeEnvelope("envelope-complete.json", "complete", "sync-complete.json"),
};

// ---------------------------------------------------------------------------
// Store/sidecar seeds
// ---------------------------------------------------------------------------

writeText("store-valid.json", fs.readFileSync(path.join(HERE, "../cross-realm-rik/store-valid.json"), "utf8"));
writeText("store-revoked.json", fs.readFileSync(path.join(HERE, "../cross-realm-rik/store-revoked.json"), "utf8"));
// A store seed whose grant byte-for-byte equals `bundle-grant.json` and whose
// revoke equals `bundle-revoke.json`: the out-of-order case starts from an
// already-confirmed revoke and replays the old signed grant.
writeJson("store-revoked-bundle.json", {
  format: "mf-peer-grants/1",
  realm: REALM_B,
  updated_at: NOW,
  grants: { [grantRecord.grant_id]: grantRecord },
  revokes: { [revokeRecord.grant_id]: revokeRecord },
});
writeText("store-corrupt.json", '{"format":"mf-peer-grants/1","realm":"win-b"');
writeText("sidecar-corrupt.json", '{"format":"mf-peer-announce/1","realm":"win-b"');
writeText(
  "store-empty.json",
  `${JSON.stringify(
    {
      format: "mf-peer-grants/1",
      realm: REALM_B,
      updated_at: NOW,
      grants: {},
      revokes: {},
    },
    null,
    2
  )}\n`
);

// ---------------------------------------------------------------------------
// cases.json
// ---------------------------------------------------------------------------

const caseList = [
  {
    id: "valid-grant",
    mode: "observe",
    steps: [
      {
        envelope: "envelope-grant.json",
        ack: "accepted",
        decision: "would-apply",
        bundle_id: GRANT_BUNDLE_ID,
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 1 },
  },
  {
    id: "valid-revoke",
    mode: "observe",
    steps: [
      {
        envelope: "envelope-revoke.json",
        ack: "accepted",
        decision: "would-apply",
        bundle_id: REVOKE_BUNDLE_ID,
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 1 },
  },
  {
    id: "replay-envelope",
    mode: "observe",
    steps: [
      { envelope: "envelope-grant.json", ack: "accepted", decision: "would-apply" },
      { envelope: "envelope-grant.json", ack: "duplicate", decision: null },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 1 },
  },
  {
    id: "replay-bundle-new-envelope",
    mode: "observe",
    steps: [
      { envelope: "envelope-grant.json", ack: "accepted", decision: "would-apply" },
      { envelope: "envelope-grant-copy.json", ack: "accepted", decision: "duplicate" },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 2 },
  },
  {
    id: "forged-bundle",
    mode: "observe",
    steps: [
      {
        envelope: "envelope-grant-forged.json",
        ack: "rejected",
        code: "E_SIGNATURE",
        reason: "bundle_signature_invalid",
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
  {
    id: "forged-record",
    mode: "observe",
    steps: [
      {
        envelope: "envelope-grant-forged-record.json",
        ack: "rejected",
        code: "E_SIGNATURE",
        reason: "record_signature_invalid",
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
  {
    id: "relay",
    mode: "observe",
    steps: [
      {
        envelope: "envelope-relay.json",
        ack: "rejected",
        code: "E_POLICY",
        reason: "bundle_relay_unsupported",
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
  {
    id: "corrupt-body",
    mode: "observe",
    steps: [
      {
        envelope: "envelope-corrupt.json",
        ack: "rejected",
        code: "E_PROTO",
        reason: "bundle_json",
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
  {
    id: "bundle-id-conflict",
    mode: "observe",
    steps: [
      { envelope: "envelope-grant.json", ack: "accepted", decision: "would-apply" },
      {
        envelope: "envelope-grant-same-id.json",
        ack: "rejected",
        code: "E_POLICY",
        reason: "bundle_id_conflict",
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 2 },
  },
  {
    id: "epoch-rollback",
    mode: "observe",
    seed: { store: "store-valid.json" },
    steps: [
      {
        envelope: "envelope-grant-epoch6.json",
        ack: "rejected",
        code: "E_FENCE_STALE",
        reason: "grant_epoch_rollback",
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
  {
    id: "offline-bundle",
    mode: "observe",
    steps: [
      {
        envelope: "envelope-grant-offline.json",
        ack: "accepted",
        decision: "would-apply",
        bundle_id: OFFLINE_BUNDLE_ID,
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 1 },
  },
  {
    id: "out-of-order-revoke-first",
    mode: "observe",
    seed: { store: "store-revoked-bundle.json" },
    steps: [
      {
        envelope: "envelope-grant.json",
        ack: "accepted",
        decision: "would-apply",
        revoked: true,
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 1 },
  },
  {
    id: "digest-match",
    mode: "observe",
    steps: [
      { envelope: "envelope-digest-empty.json", ack: "accepted", decision: "sync-digest", match: true },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
  {
    id: "digest-mismatch",
    mode: "observe",
    steps: [
      { envelope: "envelope-digest-grant.json", ack: "accepted", decision: "sync-digest", match: false },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
  {
    id: "manifest-incomplete",
    mode: "observe",
    steps: [
      { envelope: "envelope-grant.json", ack: "accepted", decision: "would-apply" },
      { envelope: "envelope-manifest.json", ack: "accepted", decision: "sync-manifest", match: false, missing: [REVOKE_BUNDLE_ID, OFFLINE_BUNDLE_ID] },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 2 },
  },
  {
    id: "manifest-complete",
    mode: "observe",
    steps: [
      { envelope: "envelope-grant.json", ack: "accepted", decision: "would-apply" },
      { envelope: "envelope-revoke.json", ack: "accepted", decision: "would-apply" },
      { envelope: "envelope-grant-offline.json", ack: "accepted", decision: "would-apply" },
      { envelope: "envelope-manifest.json", ack: "accepted", decision: "sync-manifest", match: false, missing: [] },
    ],
    expect: { store_unchanged: true, seen_bundles: 3, audits: 4 },
  },
  {
    id: "request-complete",
    mode: "observe",
    steps: [
      { envelope: "envelope-request.json", ack: "accepted", decision: "sync-request" },
      { envelope: "envelope-complete.json", ack: "accepted", decision: "sync-complete" },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 2 },
  },
  {
    id: "announce-off",
    mode: "off",
    steps: [
      {
        envelope: "envelope-grant.json",
        ack: "rejected",
        code: "E_UNSUPPORTED",
        reason: "announce_disabled",
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
  {
    id: "corrupt-sidecar",
    mode: "observe",
    seed: { sidecar: "sidecar-corrupt.json" },
    steps: [
      { envelope: "envelope-grant.json", ack: "accepted", decision: "would-apply" },
    ],
    expect: { store_unchanged: true, seen_bundles: 1, audits: 1, sidecar_warning: "announce_sidecar_corrupt" },
  },
  {
    id: "corrupt-store",
    mode: "observe",
    seed: { store: "store-corrupt.json" },
    steps: [
      {
        envelope: "envelope-grant.json",
        ack: "rejected",
        code: "E_UNAVAILABLE",
        reason: "peer_grant_store_invalid",
      },
    ],
    expect: { store_unchanged: true, seen_bundles: 0, audits: 1 },
  },
];

writeJson("cases.json", {
  format: "mf-rik-wire-cases/1",
  realm: REALM_B,
  now: NOW,
  trust: "trust.json",
  grants: {
    grant_id: GRANT_ID,
    grant_bundle_id: GRANT_BUNDLE_ID,
    revoke_bundle_id: REVOKE_BUNDLE_ID,
    offline_bundle_id: OFFLINE_BUNDLE_ID,
    empty_state_digest: emptyDigest,
    grant_state_digest: grantDigest,
  },
  cases: caseList,
});

// Keep a committed manifest of every generated byte for audit purposes.
const files = fs
  .readdirSync(HERE)
  .filter((name) => fs.statSync(path.join(HERE, name)).isFile())
  .filter((name) => name !== "manifest.json")
  .sort();
writeJson("manifest.json", {
  format: "mf-rik-wire-fixture-manifest/1",
  now: NOW,
  files: Object.fromEntries(
    files.map((name) => [name, crypto.createHash("sha256").update(fs.readFileSync(path.join(HERE, name))).digest("hex")])
  ),
});

console.log(`rik-wire fixtures written to ${HERE}`);
void envelopes;
