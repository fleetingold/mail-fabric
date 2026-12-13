// M1.3 online revoke: enforce-revoke applies verified revoke bundles to the
// local confirmed store, leaves grants in observe mode and keeps the revoke
// sticky across a rollback to observe.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { loadTrustFile } from "../src/transport/trust.mjs";
import { startServer } from "../src/transport/server.mjs";
import { TransportClient } from "../src/transport/client.mjs";
import { handleAnnounceEnvelope } from "../src/rik/wire.mjs";
import { importBundle, signBundle, signRecord } from "../src/rik/announce.mjs";
import { loadRikKey } from "../src/rik/issuer.mjs";
import { loadPeerGrantStore, verifyInboundGrant } from "../src/transport/peer-grants.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.resolve(HERE, "../../fixtures/rik-wire");
const CASES = JSON.parse(fs.readFileSync(path.join(FIXTURES, "cases.json"), "utf8"));
const NOW = CASES.now;
const REALM = CASES.realm;
const TRUST = loadTrustFile(path.join(FIXTURES, CASES.trust));
const OLD_KEY = loadRikKey(path.join(FIXTURES, "rik-seed-a.hex"), "rik-win-a-1");
const GRANT_ID = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const SECOND_GRANT_ID = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f81";

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-enforce-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function readJson(name, dir = FIXTURES) {
  return JSON.parse(fs.readFileSync(path.join(dir, name), "utf8"));
}

function seedStore(dir, name) {
  fs.copyFileSync(path.join(FIXTURES, name), path.join(dir, "peer-grants.json"));
}

function auditsOf(dir) {
  const file = path.join(dir, "peer-announce-audit.jsonl");
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function peerAuditsOf(dir) {
  const file = path.join(dir, "peer-grants-audit.jsonl");
  if (!fs.existsSync(file)) return [];
  return fs
    .readFileSync(file, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function envelopeFor(bundle, id) {
  return {
    v: 0,
    id: id ?? "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f7a",
    issued_at: NOW,
    expires_at: "2026-12-20T04:00:00.000Z",
    from: {
      realm: "win-a",
      kind: "session",
      id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      key_id: "sak-win-a-1",
    },
    to: { realm: REALM, kind: "role", id: "mf-authority" },
    topic: "peer",
    body_type: "application/json",
    body: JSON.stringify(bundle),
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    headers: {},
    sig: { alg: "Ed25519", key_id: "sak-win-a-1", value: "AA" },
    cert: { sak_cert: "x", rik_fingerprint: `SHA256:${"0".repeat(64)}` },
  };
}

function revokeBundle(grantId, bundleId) {
  const body = {
    type: "role-grant-revoke",
    v: 0,
    grant_id: grantId,
    from_realm: "win-a",
    to_realm: "win-b",
    from_role: "main",
    to_role: "main",
    revoked_at: NOW,
  };
  return JSON.parse(
    signBundle({
      key: OLD_KEY,
      signerRealm: "win-a",
      targetRealm: "win-b",
      now: NOW,
      expiresAt: "2026-12-20T04:00:00.000Z",
      bundleId,
      grants: [],
      revokes: [signRecord(OLD_KEY, body)],
    }).bytes.toString("utf8")
  );
}

function handle(envelope, dir, mode = "enforce-revoke") {
  return handleAnnounceEnvelope({
    envelope,
    stateDir: dir,
    realm: REALM,
    trust: TRUST,
    mode,
    now: NOW,
  });
}

function policyEnvelope(grantId = GRANT_ID) {
  return {
    from: {
      realm: "win-a",
      kind: "session",
      id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      key_id: "sak-win-a-1",
    },
    to: { realm: "win-b", kind: "role", id: "main" },
    topic: "task",
    policy: {
      grant_id: grantId,
      role: "main",
      role_epoch: 7,
      registry_epoch: 12,
      topic_scope: ["task"],
    },
  };
}

function verify(dir, grantId = GRANT_ID, keyring = null) {
  const loaded = loadPeerGrantStore(dir, REALM);
  return verifyInboundGrant({
    envelope: policyEnvelope(grantId),
    store: loaded.store,
    storeError: loaded.error,
    trust: TRUST,
    localRealm: REALM,
    now: NOW,
    rikKeyring: keyring,
  });
}

// ---------------------------------------------------------------------------
// enforce-revoke semantics
// ---------------------------------------------------------------------------

test("a verified revoke is applied to the store, sidecar and audits", (t) => {
  const dir = tempDir(t);
  seedStore(dir, "store-valid.json");
  const result = handle(readJson("envelope-revoke.json"), dir);
  assert.equal(result.state, "accepted");
  assert.equal(result.detail.mode, "enforce-revoke");
  assert.equal(result.detail.decision, "applied");
  assert.equal(result.detail.applied, true);

  const store = loadPeerGrantStore(dir, REALM);
  assert.equal(store.error, null);
  assert.ok(store.store.revokes.has(GRANT_ID));
  assert.deepEqual(verify(dir), {
    allowed: false,
    code: "E_REALM_DENIED",
    reason: "grant_revoked",
  });

  const sidecar = JSON.parse(fs.readFileSync(path.join(dir, "peer-announce.json"), "utf8"));
  assert.equal(sidecar.issuers["win-a"].local_denies[GRANT_ID].reason, "revoked");
  assert.equal(auditsOf(dir).length, 1);
  const peer = peerAuditsOf(dir);
  assert.equal(peer.length, 1);
  assert.equal(peer[0].op, "peer-grants.revoke-import");
  assert.equal(peer[0].source, "wire");
  assert.equal(peer[0].changed, true);
});

test("grant bundles stay observe-only in enforce-revoke mode", (t) => {
  const dir = tempDir(t);
  const result = handle(readJson("envelope-grant.json"), dir);
  assert.equal(result.state, "accepted");
  assert.equal(result.detail.decision, "would-apply");
  assert.equal(Object.prototype.hasOwnProperty.call(result.detail, "applied"), false);
  assert.equal(fs.existsSync(path.join(dir, "peer-grants.json")), false);
  assert.equal(peerAuditsOf(dir).length, 0);
});

test("a duplicate bundle does not re-apply or re-audit the peer store", (t) => {
  const dir = tempDir(t);
  seedStore(dir, "store-valid.json");
  const envelope = readJson("envelope-revoke.json");
  assert.equal(handle(envelope, dir).detail.decision, "applied");
  const storeAfterFirst = fs.readFileSync(path.join(dir, "peer-grants.json"));
  const second = handle(envelope, dir);
  assert.equal(second.state, "accepted");
  assert.equal(second.detail.decision, "duplicate");
  assert.deepEqual(fs.readFileSync(path.join(dir, "peer-grants.json")), storeAfterFirst);
  assert.equal(peerAuditsOf(dir).length, 1);
  assert.equal(auditsOf(dir).length, 2);
});

test("a new bundle carrying an already-applied revoke is applied=false and byte-stable", (t) => {
  const dir = tempDir(t);
  seedStore(dir, "store-valid.json");
  assert.equal(handle(readJson("envelope-revoke.json"), dir).detail.applied, true);
  const before = fs.readFileSync(path.join(dir, "peer-grants.json"));
  const same = revokeBundle(GRANT_ID, "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fb0");
  const result = handle(envelopeFor(same, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f7b"), dir);
  assert.equal(result.detail.decision, "applied");
  assert.equal(result.detail.applied, false);
  assert.equal(result.detail.changed, false);
  assert.deepEqual(fs.readFileSync(path.join(dir, "peer-grants.json")), before);
  assert.equal(peerAuditsOf(dir).length, 2);
});

test("a forged revoke and a corrupt store are rejected without writes", (t) => {
  const forgedDir = tempDir(t);
  seedStore(forgedDir, "store-valid.json");
  const forgedBundle = structuredClone(readJson("bundle-revoke.json"));
  const signature = Buffer.from(forgedBundle.sig.value, "base64url");
  signature[0] ^= 0x01;
  forgedBundle.sig.value = signature.toString("base64url");
  const forged = handle(envelopeFor(forgedBundle), forgedDir);
  assert.equal(forged.state, "rejected");
  assert.equal(forged.code, "E_SIGNATURE");
  assert.deepEqual(fs.readFileSync(path.join(forgedDir, "peer-grants.json")), fs.readFileSync(path.join(FIXTURES, "store-valid.json")));

  const corruptDir = tempDir(t);
  fs.writeFileSync(path.join(corruptDir, "peer-grants.json"), '{"format":"mf-peer-grants/1"', "utf8");
  const corrupt = handle(readJson("envelope-revoke.json"), corruptDir);
  assert.equal(corrupt.state, "rejected");
  assert.equal(corrupt.code, "E_UNAVAILABLE");
  assert.equal(corrupt.detail.reason, "peer_grant_store_invalid");
});

test("revoke-before-grant stays sticky and an old grant replay never revives it", (t) => {
  const dir = tempDir(t);
  const result = handle(readJson("envelope-revoke.json"), dir);
  assert.equal(result.detail.applied, true);
  // The offline grant import may still add the grant record, but the tombstone
  // wins at verification time.
  importBundle({
    stateDir: dir,
    realm: REALM,
    trust: TRUST,
    kind: "grant",
    raw: Buffer.from(readJson("envelope-grant.json").body, "utf8"),
    now: NOW,
  });
  const store = loadPeerGrantStore(dir, REALM);
  assert.ok(store.store.grants.has(GRANT_ID));
  assert.ok(store.store.revokes.has(GRANT_ID));
  assert.deepEqual(verify(dir), {
    allowed: false,
    code: "E_REALM_DENIED",
    reason: "grant_revoked",
  });
});

test("switching back to observe stops applying new revokes but keeps the applied tombstone", (t) => {
  const dir = tempDir(t);
  seedStore(dir, "store-valid.json");
  assert.equal(handle(readJson("envelope-revoke.json"), dir).detail.applied, true);
  const before = fs.readFileSync(path.join(dir, "peer-grants.json"));

  const other = revokeBundle(SECOND_GRANT_ID, "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6fb1");
  const observed = handle(envelopeFor(other, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f7c"), dir, "observe");
  assert.equal(observed.state, "accepted");
  assert.equal(observed.detail.decision, "would-apply");
  assert.deepEqual(fs.readFileSync(path.join(dir, "peer-grants.json")), before);
  assert.deepEqual(verify(dir), {
    allowed: false,
    code: "E_REALM_DENIED",
    reason: "grant_revoked",
  });
});

test("epoch rollback is still rejected in enforce-revoke mode", (t) => {
  const dir = tempDir(t);
  seedStore(dir, "store-valid.json");
  const before = fs.readFileSync(path.join(dir, "peer-grants.json"));
  const result = handle(readJson("envelope-grant-epoch6.json"), dir);
  assert.equal(result.state, "rejected");
  assert.equal(result.code, "E_FENCE_STALE");
  assert.equal(result.detail.reason, "grant_epoch_rollback");
  assert.deepEqual(fs.readFileSync(path.join(dir, "peer-grants.json")), before);
});

test("loopback: enforce-revoke applies a real envelope end to end", async (t) => {
  const dir = tempDir(t);
  seedStore(dir, "store-valid.json");
  const server = await startServer({
    listen: "tcp://127.0.0.1:0",
    trust: TRUST,
    stateDir: dir,
    realm: REALM,
    announceMode: "enforce-revoke",
    now: () => new Date(NOW),
  });
  t.after(async () => server.close());
  const client = await TransportClient.connect({ endpoint: server.endpoint });
  t.after(() => client.close());
  const ack = await client.sendEnvelope(readJson("envelope-revoke.json"));
  assert.equal(ack.payload.state, "accepted");
  assert.equal(ack.payload.detail.mode, "enforce-revoke");
  assert.equal(ack.payload.detail.decision, "applied");
  assert.equal(ack.payload.detail.applied, true);
  assert.ok(loadPeerGrantStore(dir, REALM).store.revokes.has(GRANT_ID));
  assert.deepEqual(verify(dir), {
    allowed: false,
    code: "E_REALM_DENIED",
    reason: "grant_revoked",
  });
});
