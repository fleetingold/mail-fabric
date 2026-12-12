// Cross-realm inbound authorization: RIK-signed grants verified against the
// peer RIK, plus the Node half of the shared fixture replay (the same signed
// bytes are replayed by the Go suite).
//
// All keys are synthetic and generated in-process (fixtures) or fixed TEST
// seeds (the committed fixture directory). No DSH, mailbox, credential or
// production state is read or written.

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalizeBytes } from "../src/jcs.mjs";
import { initRegistry } from "../src/registry.mjs";
import { startServer } from "../src/transport/server.mjs";
import { TransportClient } from "../src/transport/client.mjs";
import { TrustStore } from "../src/transport/trust.mjs";
import { createPolicyGate } from "../src/transport/policy-gate.mjs";
import {
  createInboundGrantVerifier,
  parsePeerGrantStore,
  verifyInboundGrant,
} from "../src/transport/peer-grants.mjs";
import {
  makeEnvelope,
  makeIdentity,
  makeRik,
  trustDocument,
  SESSION_ID,
  SIGNED_FIELDS,
} from "../../../conformance/l3/fixtures.mjs";

const FIXTURES = new URL("../../fixtures/cross-realm-rik/", import.meta.url);
const REALM_A = "win-a";
const REALM_B = "win-b";
const ROLE = "main";
const T0 = "2026-12-13T04:00:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

const casesFile = JSON.parse(fs.readFileSync(new URL("cases.json", FIXTURES), "utf8"));
const fixtureTrust = new TrustStore(JSON.parse(fs.readFileSync(new URL("trust.json", FIXTURES), "utf8")));

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-rik-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function fixtureTrustFor(name) {
  if (!name) return fixtureTrust;
  return new TrustStore(JSON.parse(fs.readFileSync(new URL(name, FIXTURES), "utf8")));
}

function storeFromFixture(name) {
  const raw = fs.readFileSync(new URL(name, FIXTURES));
  return parsePeerGrantStore(raw, casesFile.realm);
}

function writePeerGrantStore(dir, realm, grants, revokes = {}, updatedAt = new Date().toISOString()) {
  fs.writeFileSync(
    path.join(dir, "peer-grants.json"),
    `${JSON.stringify({ format: "mf-peer-grants/1", realm, updated_at: updatedAt, grants, revokes }, null, 2)}\n`,
    "utf8"
  );
}

function signGrant(rik, body) {
  return {
    ...body,
    sig: {
      alg: "Ed25519",
      key_id: rik.keyId,
      value: crypto.sign(null, canonicalizeBytes(body), rik.privateKey).toString("base64url"),
    },
  };
}

function grantBody({ grantId = GRANT, fromRealm = REALM_A, toRealm = REALM_B, role = ROLE, window } = {}) {
  const validFrom = window?.from ?? new Date(Date.now() - 60 * 60 * 1000).toISOString();
  const validUntil = window?.until ?? new Date(Date.now() + 60 * 60 * 1000).toISOString();
  return {
    type: "role-grant",
    v: 0,
    grant_id: grantId,
    from_realm: fromRealm,
    to_realm: toRealm,
    from_role: role,
    to_role: role,
    topics: ["task", "info"],
    role_epoch: 7,
    registry_epoch: 12,
    from_principal: null,
    valid_from: validFrom,
    valid_until: validUntil,
    issued_at: validFrom,
  };
}

function policy({ grantId = GRANT, role = ROLE, roleEpoch = 7, registryEpoch = 12 } = {}) {
  return {
    v: 1,
    role,
    lease_id: LEASE,
    role_epoch: roleEpoch,
    registry_epoch: registryEpoch,
    topic_scope: ["task"],
    grant_id: grantId,
  };
}

// Fixtures sign the v0 field set; a policy/1 envelope must also sign `policy`.
function signEnvelopeWithPolicy(env, identity) {
  const signed = {};
  for (const field of SIGNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(env, field)) signed[field] = env[field];
  }
  signed.policy = env.policy;
  env.sig = {
    alg: "Ed25519",
    key_id: identity.keyId,
    value: crypto.sign(null, canonicalizeBytes(signed), identity.sak.privateKey).toString("base64url"),
  };
  return env;
}

// ---------------------------------------------------------------------------
// Shared fixture replay: both implementations must agree on these decisions.
// ---------------------------------------------------------------------------

for (const testCase of casesFile.cases) {
  test(`fixture replay: ${testCase.name}`, () => {
    const { store, error } = storeFromFixture(testCase.store);
    const decision = verifyInboundGrant({
      envelope: testCase.envelope,
      store,
      storeError: error,
      trust: fixtureTrustFor(testCase.trust),
      localRealm: casesFile.realm,
      now: testCase.now ?? casesFile.now,
    });
    assert.ok(decision !== null, "a referenced grant must produce a decision");
    assert.deepEqual(
      {
        allowed: decision.allowed,
        code: decision.code ?? null,
        reason: decision.reason ?? null,
      },
      {
        allowed: testCase.expected.allowed,
        code: testCase.expected.code ?? null,
        reason: testCase.expected.reason ?? null,
      }
    );
  });
}

// ---------------------------------------------------------------------------
// Gate wiring: a verified grant flips inbound cross-realm from default-deny.
// ---------------------------------------------------------------------------

function gatedFixture(t, storeName, trustFor = null) {
  const dir = tempDir(t);
  initRegistry(dir, { realm: REALM_B, now: T0 });
  const source = storeName === null ? null : storeFromFixture(storeName);
  if (source !== null) {
    const raw = JSON.parse(fs.readFileSync(new URL(storeName, FIXTURES), "utf8"));
    writePeerGrantStore(dir, REALM_B, raw.grants, raw.revokes, raw.updated_at);
  }
  return createPolicyGate({
    mode: "enforce",
    realm: REALM_B,
    stateDir: dir,
    inboundGrantVerifier: createInboundGrantVerifier({
      stateDir: dir,
      realm: REALM_B,
      trust: fixtureTrustFor(trustFor),
      now: () => new Date(T0),
    }),
    now: () => new Date(T0),
  });
}

function crossEnvelope(overrides = {}) {
  const base = {
    v: 0,
    id: "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
    issued_at: T0,
    expires_at: "2026-12-20T04:00:00.000Z",
    from: { realm: REALM_A, kind: "session", id: SESSION_ID, key_id: "key-a" },
    to: { realm: REALM_B, kind: "role", id: ROLE },
    topic: "task",
    body: "anchor",
    body_type: "text/plain",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    policy: policy(),
  };
  return { ...base, ...overrides };
}

test("gate: a valid RIK-signed grant allows inbound cross-realm role delivery", (t) => {
  const gate = gatedFixture(t, "store-valid.json");
  const decision = gate.evaluate({
    envelope: crossEnvelope(),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(decision.allowed, true, JSON.stringify(decision));
  assert.equal(decision.checks.realm, "cross_realm_granted");
});

test("gate: an unknown grant stays denied", (t) => {
  const gate = gatedFixture(t, "store-valid.json");
  const decision = gate.evaluate({
    envelope: crossEnvelope({ policy: policy({ grantId: "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90" }) }),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, "E_REALM_DENIED");
  assert.equal(decision.detail.reason, "grant_unknown");
});

test("gate: a forged grant signature denies, never falls back to allow", (t) => {
  const gate = gatedFixture(t, "store-forged.json");
  const decision = gate.evaluate({
    envelope: crossEnvelope(),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.detail.reason, "grant_signature_invalid");
});

test("gate: a revoked grant denies even when the signed grant is replayed", (t) => {
  const gate = gatedFixture(t, "store-revoked.json");
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const decision = gate.evaluate({
      envelope: crossEnvelope(),
      direction: "receive",
      peerCapabilities: ["policy/1"],
    });
    assert.equal(decision.allowed, false, `attempt ${attempt}`);
    assert.equal(decision.detail.reason, "grant_revoked", `attempt ${attempt}`);
  }
});

test("gate: a missing peer-grant store fails closed", (t) => {
  const gate = gatedFixture(t, null);
  const decision = gate.evaluate({
    envelope: crossEnvelope(),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.detail.reason, "grant_unknown");
});

// ---------------------------------------------------------------------------
// Real accept path: valid accepted, forged/revoked rejected before the journal.
// ---------------------------------------------------------------------------

async function runServerCase(t, { rikA, rikB, identity, grantId, grants, revokes }) {
  const trust = new TrustStore(trustDocument([rikA, rikB]));
  const dir = tempDir(t);
  initRegistry(dir, { realm: REALM_B, now: new Date().toISOString() });
  writePeerGrantStore(dir, REALM_B, grants, revokes);

  const server = await startServer({ stateDir: dir, trust, realm: REALM_B, policyMode: "enforce" });
  try {
    const client = await TransportClient.connect({
      endpoint: server.endpoint,
      capabilities: ["ack", "dedup", "policy/1"],
    });
    try {
      const envelope = makeEnvelope(identity, {
        to: { realm: REALM_B, kind: "role", id: ROLE },
        topic: "task",
      });
      envelope.policy = policy({ grantId });
      signEnvelopeWithPolicy(envelope, identity);
      const ack = await client.sendEnvelope(envelope);
      return { ack, dir };
    } finally {
      client.close();
    }
  } finally {
    await server.close();
  }
}

test("server accept path: a confirmed RIK-signed grant is accepted", async (t) => {
  const rikA = makeRik(REALM_A, "rik-win-a-1");
  const rikB = makeRik(REALM_B, "rik-win-b-1");
  const identity = makeIdentity({ rik: rikA, subject: { kind: "session", id: SESSION_ID } });
  const grant = signGrant(rikA, grantBody());
  const { ack } = await runServerCase(t, {
    rikA,
    rikB,
    identity,
    grantId: GRANT,
    grants: { [GRANT]: grant },
    revokes: {},
  });
  assert.equal(ack.payload.state, "accepted", JSON.stringify(ack));
});

test("server accept path: a forged grant is rejected and never journaled", async (t) => {
  const rikA = makeRik(REALM_A, "rik-win-a-1");
  const rikB = makeRik(REALM_B, "rik-win-b-1");
  const identity = makeIdentity({ rik: rikA, subject: { kind: "session", id: SESSION_ID } });
  const attacker = makeRik(REALM_A, "rik-win-a-1");
  const forged = signGrant(attacker, grantBody());
  const { ack, dir } = await runServerCase(t, {
    rikA,
    rikB,
    identity,
    grantId: GRANT,
    grants: { [GRANT]: forged },
    revokes: {},
  });
  assert.equal(ack.payload.state, "rejected", JSON.stringify(ack));
  assert.equal(ack.payload.code, "E_REALM_DENIED");
  assert.equal(fs.existsSync(path.join(dir, "journal.log")), false);
});

test("server accept path: a revoked grant is rejected", async (t) => {
  const rikA = makeRik(REALM_A, "rik-win-a-1");
  const rikB = makeRik(REALM_B, "rik-win-b-1");
  const identity = makeIdentity({ rik: rikA, subject: { kind: "session", id: SESSION_ID } });
  const grant = signGrant(rikA, grantBody());
  const revoke = signGrant(rikA, {
    type: "role-grant-revoke",
    v: 0,
    grant_id: GRANT,
    from_realm: REALM_A,
    to_realm: REALM_B,
    from_role: ROLE,
    to_role: ROLE,
    revoked_at: new Date().toISOString(),
  });
  const { ack } = await runServerCase(t, {
    rikA,
    rikB,
    identity,
    grantId: GRANT,
    grants: { [GRANT]: grant },
    revokes: { [GRANT]: revoke },
  });
  assert.equal(ack.payload.state, "rejected", JSON.stringify(ack));
  assert.equal(ack.payload.code, "E_REALM_DENIED");
});
