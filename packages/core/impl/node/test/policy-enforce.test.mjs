// policy/1 enforce wiring: off/observe/enforce switching, the O10 authorization
// gate on the switch itself, and the real transport seams (accept + send).
//
// Every fixture is literal or built from the L3 synthetic identity fixtures; no
// test reads DSH session state, the mailbox, credentials or a production path.

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { evaluatePolicy, policyInfo } from "../src/policy.mjs";
import { createPolicyGate } from "../src/transport/policy-gate.mjs";
import { loadPolicyMode, readAudit, setPolicyMode, PolicyStateError } from "../src/policy-state.mjs";
import { initRegistry, runRegistryOp } from "../src/registry.mjs";
import { startServer } from "../src/transport/server.mjs";
import { TransportClient } from "../src/transport/client.mjs";
import { Outbox, deliver } from "../src/transport/outbox.mjs";
import { TrustStore } from "../src/transport/trust.mjs";
import { canonicalizeBytes } from "../src/jcs.mjs";
import {
  makeIdentity,
  makeRik,
  makeEnvelope,
  trustDocument,
  SIGNED_FIELDS,
  SESSION_ID,
} from "../../../conformance/l3/fixtures.mjs";

const REALM = "win-a";
const HOLDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const OTHER_HOLDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const T0 = "2026-12-13T04:00:00.000Z";
const T1 = "2026-12-13T04:00:30.000Z";
const RIK_KEY_ID = "rik-win-a-1";
const MAIN = fileURLToPath(new URL("../src/main.mjs", import.meta.url));
const execFileAsync = promisify(execFile);
const RIK_FINGERPRINT = "SHA256:0000000000000000000000000000000000000000000=";

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-enforce-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function policy(overrides = {}) {
  return {
    v: 1,
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    registry_epoch: 1,
    topic_scope: ["task", "info"],
    grant_id: null,
    ...overrides,
  };
}

function envelope(overrides = {}) {
  return {
    v: 0,
    id: "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
    issued_at: T0,
    expires_at: "2026-12-20T04:00:00.000Z",
    from: { realm: REALM, kind: "session", id: HOLDER, key_id: "key-a" },
    to: { realm: REALM, kind: "role", id: "main" },
    topic: "task",
    body: "anchor",
    body_type: "text/plain",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    ...overrides,
  };
}

// A registry store with `main` owned by HOLDER, one active lease.
function seededRegistry(dir, { topics = ["task", "info"], holder = HOLDER, now = T0, ttlMs = null } = {}) {
  initRegistry(dir, { realm: REALM, now });
  runRegistryOp(dir, "lease-claim", {
    role: "main",
    holder,
    expected_epoch: 0,
    topics,
    lease_id: LEASE,
    now,
    ...(ttlMs === null ? {} : { ttl_ms: ttlMs }),
  });
  return dir;
}

// A live-time registry for tests that run the real server with its own clock:
// the fixed T0 lease would be expired by the time the transport test executes.
function liveRegistry(t, holder = SESSION_ID) {
  const dir = tempDir(t);
  return seededRegistry(dir, { holder, now: new Date().toISOString(), ttlMs: 60 * 60 * 1000 });
}

// Fixtures sign the v0 field set; a policy/1 envelope must also sign `policy`
// so the server's verify step (which includes the additive field) accepts it.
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

function policyEnvelope(identity, overrides = {}) {
  const env = makeEnvelope(identity, {
    to: { realm: REALM, kind: "role", id: "main" },
    topic: "task",
    policy: policy({ topic_scope: ["task"] }),
    ...overrides,
  });
  return signEnvelopeWithPolicy(env, identity);
}

function gateFrom(dir, mode, overrides = {}) {
  return createPolicyGate({ mode, realm: REALM, stateDir: dir, now: () => new Date(T0), ...overrides });
}

function expectPolicyState(fn, code, reason = null) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof PolicyStateError, `expected PolicyStateError, got ${err}`);
    assert.equal(err.code, code, err.message);
    if (reason !== null) assert.equal(err.reason, reason, err.message);
    return true;
  });
}

// ---------------------------------------------------------------------------
// O10: the mode switch is realm-authority gated and audited
// ---------------------------------------------------------------------------

test("mode switch is refused without the realm authority key", (t) => {
  const dir = tempDir(t);
  expectPolicyState(
    () => setPolicyMode(dir, { realm: REALM, mode: "enforce", actor: "someone", rikKeyId: RIK_KEY_ID, apply: true }),
    "E_POLICY",
    "mode_switch_not_authorized"
  );
  // No pinned RIK means there is nothing to authorize against: refuse, never default-allow.
  expectPolicyState(
    () => setPolicyMode(dir, { realm: REALM, mode: "enforce", actor: RIK_KEY_ID, rikKeyId: null, apply: true }),
    "E_POLICY",
    "mode_switch_authority_unknown"
  );
  // The local realm is the only realm whose mode this broker may switch.
  expectPolicyState(
    () =>
      setPolicyMode(dir, {
        realm: "win-b",
        mode: "enforce",
        actor: RIK_KEY_ID,
        rikKeyId: RIK_KEY_ID,
        localRealm: REALM,
        apply: true,
      }),
    "E_REALM_DENIED",
    "mode_switch_foreign_realm"
  );
  assert.equal(loadPolicyMode(dir).persisted, false, "a refused switch must not write a mode file");
});

test("an authorized switch persists and is audited with actor/from/to", (t) => {
  const dir = tempDir(t);
  const preview = setPolicyMode(dir, {
    realm: REALM,
    mode: "observe",
    actor: RIK_KEY_ID,
    rikKeyId: RIK_KEY_ID,
    now: T0,
  });
  assert.equal(preview.applied, false);
  assert.equal(preview.to, "observe");
  assert.equal(loadPolicyMode(dir).persisted, false, "preview must not persist");

  const applied = setPolicyMode(dir, {
    realm: REALM,
    mode: "observe",
    actor: RIK_KEY_ID,
    rikKeyId: RIK_KEY_ID,
    now: T0,
    apply: true,
  });
  assert.equal(applied.applied, true);
  // No persisted mode existed, so the effective prior mode was the default
  // (observe) and this switch to observe changes nothing.
  assert.equal(applied.changed, false);
  const loaded = loadPolicyMode(dir);
  assert.equal(loaded.persisted, true);
  assert.equal(loaded.mode, "observe");
  assert.equal(loaded.revision, 1);
  assert.equal(loaded.actor, RIK_KEY_ID);

  const downgraded = setPolicyMode(dir, {
    realm: REALM,
    mode: "enforce",
    actor: RIK_KEY_ID,
    rikKeyId: RIK_KEY_ID,
    now: T1,
    apply: true,
  });
  assert.equal(downgraded.from, "observe");
  assert.equal(downgraded.to, "enforce");
  assert.equal(downgraded.revision, 2);

  const audit = readAudit(dir).filter((entry) => entry.op === "policy.set-mode");
  assert.equal(audit.length, 2);
  assert.deepEqual(
    audit.map((entry) => [entry.from, entry.to, entry.actor, entry.realm]),
    [
      ["observe", "observe", RIK_KEY_ID, REALM],
      ["observe", "enforce", RIK_KEY_ID, REALM],
    ]
  );
});

test("a corrupt mode file is an error, not a silent fall back to the default", (t) => {
  const dir = tempDir(t);
  fs.writeFileSync(path.join(dir, "policy-mode.json"), "{not json");
  expectPolicyState(() => loadPolicyMode(dir), "E_POLICY", "policy_mode_corrupt");
});

test("policy info advertises three modes and the implemented RIK verification", () => {
  const info = policyInfo();
  assert.deepEqual(info.modes, ["off", "observe", "enforce"]);
  assert.equal(info.enforce, "IMPLEMENTED");
  assert.equal(info.grant_rik_signature, "IMPLEMENTED");
  assert.equal(info.grant, "INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND");
});

// ---------------------------------------------------------------------------
// The gate: same-realm enforce is real, registry problems fail closed
// ---------------------------------------------------------------------------

test("observe records a forged role, enforce blocks the same input", (t) => {
  const dir = seededRegistry(tempDir(t));
  const forged = envelope({ from: { ...envelope().from, id: OTHER_HOLDER }, policy: policy() });

  const observed = gateFrom(dir, "observe").evaluate({
    envelope: forged,
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(observed.decision, "would-deny");
  assert.equal(observed.allowed, true);
  assert.equal(observed.code, "E_ROLE_FORBIDDEN");

  const enforced = gateFrom(dir, "enforce").evaluate({
    envelope: forged,
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(enforced.decision, "deny");
  assert.equal(enforced.allowed, false);
  assert.equal(enforced.code, "E_ROLE_FORBIDDEN");

  // Both are audited; an allow is not.
  const denials = readAudit(dir).filter((entry) => entry.op === "policy.decision");
  assert.equal(denials.length, 2);
  assert.deepEqual(
    denials.map((entry) => entry.decision),
    ["would-deny", "deny"]
  );
  assert.equal(JSON.stringify(denials).includes(OTHER_HOLDER), true, "the audit keeps the principal anchor");

  const allowed = gateFrom(dir, "enforce").evaluate({
    envelope: envelope({ policy: policy() }),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(allowed.allowed, true);
  assert.equal(readAudit(dir).filter((entry) => entry.op === "policy.decision").length, 2);
});

test("off is inert: no registry read, no audit, everything allowed", (t) => {
  const dir = tempDir(t); // deliberately no registry at all
  const decision = gateFrom(dir, "off").evaluate({
    envelope: envelope(),
    direction: "receive",
    peerCapabilities: [],
  });
  assert.equal(decision.allowed, true);
  assert.equal(decision.decision, "allow");
  assert.equal(readAudit(dir).length, 0);
});

test("a missing registry fails closed for role addressing in both modes", (t) => {
  const dir = tempDir(t);
  for (const mode of ["observe", "enforce"]) {
    const decision = gateFrom(dir, mode).evaluate({
      envelope: envelope(),
      direction: "receive",
      peerCapabilities: [],
    });
    assert.equal(decision.allowed, false, `${mode} must not deliver without a registry`);
    assert.equal(decision.code, "E_UNAVAILABLE");
    assert.equal(decision.retryable, true);
    assert.equal(decision.detail.reason, "registry_unavailable");
  }
});

test("enforce denies an expired lease and a revoked role", (t) => {
  const expiredDir = seededRegistry(tempDir(t));
  const expired = gateFrom(expiredDir, "enforce", { now: () => new Date("2026-12-13T04:05:00.000Z") }).evaluate({
    envelope: envelope({ policy: policy() }),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(expired.allowed, false);
  assert.equal(expired.code, "E_LEASE_EXPIRED");
  assert.equal(expired.detail.reason, "lease_expired");

  const revokedDir = seededRegistry(tempDir(t));
  runRegistryOp(revokedDir, "lease-revoke", { role: "main", lease_id: LEASE, now: T1 });
  const revoked = gateFrom(revokedDir, "enforce", { now: () => new Date(T1) }).evaluate({
    envelope: envelope({ policy: policy({ role_epoch: 2 }) }),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(revoked.allowed, false);
  assert.ok(
    ["E_POLICY", "E_LEASE_EXPIRED", "E_ROLE_FORBIDDEN"].includes(revoked.code),
    `revoked role must be denied, got ${revoked.code}`
  );
});

test("enforce denies stale epochs", (t) => {
  const dir = seededRegistry(tempDir(t));
  const decision = gateFrom(dir, "enforce").evaluate({
    envelope: envelope({ policy: policy({ role_epoch: 99 }) }),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, "E_FENCE_STALE");
});

test("topic enumeration: out-of-scope and unknown topics are indistinguishable", (t) => {
  const dir = seededRegistry(tempDir(t));
  const gate = gateFrom(dir, "enforce");
  const unauthorized = gate.evaluate({
    envelope: envelope({ topic: "audit", policy: policy() }),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  const unknownCustom = gate.evaluate({
    envelope: envelope({ topic: "x-vendor-not-registered", policy: policy() }),
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(unauthorized.code, "E_ROLE_FORBIDDEN");
  assert.equal(unknownCustom.code, "E_ROLE_FORBIDDEN");
  assert.equal(unauthorized.allowed, false);
  assert.equal(unknownCustom.allowed, false);
  // Byte-identical: no topic echo, no check-shape difference.
  assert.deepEqual(unauthorized, unknownCustom);
  assert.equal(JSON.stringify(unauthorized.detail), JSON.stringify({ reason: "topic_scope_denied" }));
  assert.equal(JSON.stringify(unauthorized.detail).includes("x-vendor"), false);
  assert.equal(JSON.stringify(unauthorized.detail).includes("audit"), false);
});

test("inbound cross-realm without a RIK verifier fails closed, not open", (t) => {
  const dir = seededRegistry(tempDir(t));
  const cross = envelope({
    from: { realm: "win-b", kind: "session", id: OTHER_HOLDER, key_id: "key-b" },
    to: { realm: REALM, kind: "role", id: "main" },
    policy: policy({ grant_id: GRANT }),
  });
  const decision = gateFrom(dir, "enforce").evaluate({
    envelope: cross,
    direction: "receive",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, "E_REALM_DENIED");
  assert.equal(decision.detail.reason, "grant_rik_verifier_missing");
});

test("an outbound cross-realm grant is resolved from the local store", (t) => {
  const dir = seededRegistry(tempDir(t));
  runRegistryOp(dir, "grant-create", {
    from_realm: REALM,
    to_realm: "win-b",
    from_role: "main",
    to_role: "ops",
    topics: ["task"],
    valid_from: T0,
    valid_until: "2026-12-20T04:00:00.000Z",
    grant_id: GRANT,
    now: T0,
  });
  const cross = envelope({
    to: { realm: "win-b", kind: "role", id: "ops" },
    policy: policy({ grant_id: GRANT }),
  });
  const gate = gateFrom(dir, "enforce");

  const allowed = gate.evaluate({ envelope: cross, direction: "send", peerCapabilities: ["policy/1"] });
  assert.equal(allowed.allowed, true, JSON.stringify(allowed));
  assert.equal(allowed.checks.realm, "cross_realm_granted");

  const wrongTopic = gate.evaluate({
    envelope: { ...cross, topic: "info" },
    direction: "send",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(wrongTopic.allowed, false);
  assert.equal(wrongTopic.code, "E_ROLE_FORBIDDEN");
  assert.equal(wrongTopic.detail.reason, "topic_scope_denied");

  const missingGrant = gate.evaluate({
    envelope: { ...cross, policy: policy() },
    direction: "send",
    peerCapabilities: ["policy/1"],
  });
  assert.equal(missingGrant.allowed, false);
  assert.equal(missingGrant.detail.reason, "grant_missing");
});

test("R4 refuses to hand a role-addressed envelope to a v0-only target", (t) => {
  const dir = seededRegistry(tempDir(t));
  const gate = gateFrom(dir, "observe");
  const v0Envelope = envelope();
  delete v0Envelope.policy;
  const decision = gate.evaluate({
    envelope: v0Envelope,
    direction: "send",
    peerCapabilities: [],
  });
  assert.equal(decision.allowed, false, "a downgrade is refused even in observe");
  assert.equal(decision.code, "E_UNSUPPORTED");
  assert.equal(decision.detail.reason, "send_target_capability_missing");
});

test("deliver applies R4 after hello and never sends the envelope", async (t) => {
  const dir = seededRegistry(tempDir(t));
  const outbox = new Outbox(tempDir(t));
  let sent = 0;
  let closed = 0;
  const fakeConnect = async () => ({
    hello: { capabilities: [] },
    async sendEnvelope() {
      sent += 1;
      return { type: "ack", payload: { state: "accepted" } };
    },
    close() {
      closed += 1;
    },
  });
  const record = await deliver(
    outbox,
    envelope({ policy: policy(), to: { realm: REALM, kind: "role", id: "main" } }),
    {
      endpoint: "tcp://127.0.0.1:1",
      connect: fakeConnect,
      clock: () => new Date(T0),
      policyGate: gateFrom(dir, "enforce"),
    }
  );
  assert.equal(sent, 0, "R4 must stop the envelope locally");
  assert.equal(closed, 1);
  assert.equal(record.state, "rejected");
  assert.equal(record.last_ack_code, "E_UNSUPPORTED");
});

// ---------------------------------------------------------------------------
// Real server: the accept path honours the switch
// ---------------------------------------------------------------------------

test("server accept path: enforce rejects what observe accepts", async (t) => {
  const rik = makeRik(REALM, RIK_KEY_ID);
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = new TrustStore(trustDocument([rik]));
  const roleEnvelope = makeEnvelope(identity, {
    to: { realm: REALM, kind: "role", id: "main" },
    // No policy block: a v0 sender addressing a role is exactly the C8 case.
  });

  async function run(mode) {
    const dir = seededRegistry(tempDir(t));
    const server = await startServer({ stateDir: dir, trust, realm: REALM, policyMode: mode });
    try {
      const client = await TransportClient.connect({ endpoint: server.endpoint });
      try {
        return await client.sendEnvelope(roleEnvelope);
      } finally {
        client.close();
      }
    } finally {
      await server.close();
    }
  }

  const observed = await run("observe");
  assert.equal(observed.payload.state, "accepted", JSON.stringify(observed));

  const enforced = await run("enforce");
  assert.equal(enforced.payload.state, "rejected");
  assert.equal(enforced.payload.code, "E_ROLE_FORBIDDEN");

  // A denied envelope must not reach the journal.
  const deniedDir = tempDir(t);
  const server = await startServer({ stateDir: deniedDir, trust, realm: REALM, policyMode: "enforce" });
  try {
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    await client.sendEnvelope(roleEnvelope);
    client.close();
  } finally {
    await server.close();
  }
  assert.equal(fs.existsSync(path.join(deniedDir, "journal.log")), false, "denied envelopes are not journaled");
});

test("server accept path: enforce still accepts plain session traffic", async (t) => {
  const rik = makeRik(REALM, RIK_KEY_ID);
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = new TrustStore(trustDocument([rik]));
  const dir = tempDir(t);
  const server = await startServer({ stateDir: dir, trust, realm: REALM, policyMode: "enforce" });
  try {
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    const envelope = makeEnvelope(identity, { to: { realm: REALM, kind: "session", id: HOLDER } });
    const ack = await client.sendEnvelope(envelope);
    client.close();
    assert.equal(ack.payload.state, "accepted", JSON.stringify(ack));
  } finally {
    await server.close();
  }
});

test("server accept path: a registry is required for role traffic in enforce", async (t) => {
  const rik = makeRik(REALM, RIK_KEY_ID);
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = new TrustStore(trustDocument([rik]));
  const dir = tempDir(t);
  const server = await startServer({ stateDir: dir, trust, realm: REALM, policyMode: "enforce" });
  try {
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    // The sender declares no policy/1 and there is no registry: fail closed.
    const ack = await client.sendEnvelope(
      makeEnvelope(identity, { to: { realm: REALM, kind: "role", id: "main" } })
    );
    client.close();
    assert.equal(ack.payload.state, "rejected");
    assert.ok(
      ["E_UNAVAILABLE", "E_ROLE_FORBIDDEN"].includes(ack.payload.code),
      `expected a fail-closed code, got ${ack.payload.code}`
    );
  } finally {
    await server.close();
  }
});

test("server hello advertises policy/1 only when a mode is enabled", async (t) => {
  const rik = makeRik(REALM, RIK_KEY_ID);
  const trust = new TrustStore(trustDocument([rik]));
  for (const [mode, expected] of [
    ["off", false],
    ["observe", true],
    ["enforce", true],
  ]) {
    const dir = liveRegistry(t);
    const server = await startServer({ stateDir: dir, trust, realm: REALM, policyMode: mode });
    try {
      assert.equal(server.policy.mode, mode);
      assert.equal(server.policy.capabilities.includes("policy/1"), expected, `${mode}: server declaration`);
      const client = await TransportClient.connect({ endpoint: server.endpoint });
      try {
        assert.equal(
          client.hello.capabilities.includes("policy/1"),
          expected,
          `${mode}: hello capabilities ${JSON.stringify(client.hello.capabilities)}`
        );
      } finally {
        client.close();
      }
    } finally {
      await server.close();
    }
  }
});

test("server accept path: a bound policy/1 envelope is accepted; a forged role is only blocked in enforce", async (t) => {
  const rik = makeRik(REALM, RIK_KEY_ID);
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const forgedIdentity = makeIdentity({ rik, subject: { kind: "session", id: OTHER_HOLDER } });
  const trust = new TrustStore(trustDocument([rik]));
  const valid = policyEnvelope(identity);
  const forged = policyEnvelope(forgedIdentity);

  for (const [mode, forgedState] of [
    ["observe", "accepted"],
    ["enforce", "rejected"],
  ]) {
    const dir = liveRegistry(t);
    const server = await startServer({ stateDir: dir, trust, realm: REALM, policyMode: mode });
    try {
      // The sender declares policy/1 in its hello; without it R2 rejects the
      // envelope even though the signature and policy block are valid.
      const client = await TransportClient.connect({
        endpoint: server.endpoint,
        capabilities: ["ack", "dedup", "policy/1"],
      });
      try {
        const validAck = await client.sendEnvelope(valid);
        assert.equal(validAck.payload.state, "accepted", `${mode}: ${JSON.stringify(validAck)}`);
        const forgedAck = await client.sendEnvelope(forged);
        assert.equal(forgedAck.payload.state, forgedState, `${mode}: ${JSON.stringify(forgedAck)}`);
        if (mode === "enforce") assert.equal(forgedAck.payload.code, "E_ROLE_FORBIDDEN");
      } finally {
        client.close();
      }
    } finally {
      await server.close();
    }
  }
});

test("server accept path: R2 rejects a policy/1 envelope from a peer that did not declare the capability", async (t) => {
  const rik = makeRik(REALM, RIK_KEY_ID);
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = new TrustStore(trustDocument([rik]));
  const dir = liveRegistry(t);
  const server = await startServer({ stateDir: dir, trust, realm: REALM, policyMode: "observe" });
  try {
    // Default client capabilities deliberately omit policy/1.
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    try {
      const ack = await client.sendEnvelope(policyEnvelope(identity));
      assert.equal(ack.payload.state, "rejected", JSON.stringify(ack));
      assert.equal(ack.payload.code, "E_UNSUPPORTED");
    } finally {
      client.close();
    }
  } finally {
    await server.close();
  }
});

test("server accept path: R3 pinned policy/1 rejects a peer without it, even for session traffic", async (t) => {
  const rik = makeRik(REALM, RIK_KEY_ID);
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = new TrustStore(trustDocument([rik]));
  const dir = liveRegistry(t);
  const server = await startServer({
    stateDir: dir,
    trust,
    realm: REALM,
    policyMode: "enforce",
    requiredCapabilities: ["policy/1"],
  });
  try {
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    try {
      const ack = await client.sendEnvelope(
        makeEnvelope(identity, { to: { realm: REALM, kind: "session", id: HOLDER } })
      );
      assert.equal(ack.payload.state, "rejected", JSON.stringify(ack));
      assert.equal(ack.payload.code, "E_POLICY");
    } finally {
      client.close();
    }
  } finally {
    await server.close();
  }
});

test("transport-send applies the policy gate after hello and does not put a denied envelope on the wire", async (t) => {
  const rik = makeRik(REALM, RIK_KEY_ID);
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const forgedIdentity = makeIdentity({ rik, subject: { kind: "session", id: OTHER_HOLDER } });
  const trust = new TrustStore(trustDocument([rik]));
  const dir = liveRegistry(t);
  const server = await startServer({ stateDir: dir, trust, realm: REALM, policyMode: "enforce" });
  const validFile = path.join(dir, "send-valid.json");
  const forgedFile = path.join(dir, "send-forged.json");
  fs.writeFileSync(validFile, `${JSON.stringify(policyEnvelope(identity))}\n`);
  fs.writeFileSync(forgedFile, `${JSON.stringify(policyEnvelope(forgedIdentity))}\n`);

  const sendArgs = (file) => [
    "transport-send",
    "--endpoint",
    server.endpoint,
    "--envelope-file",
    file,
    "--state-dir",
    dir,
    "--policy-mode",
    "enforce",
    "--realm",
    REALM,
  ];
  try {
    const allowed = await execFileAsync(process.execPath, [MAIN, ...sendArgs(validFile)], {
      encoding: "utf8",
      timeout: 15000,
    });
    const allowedOut = JSON.parse(allowed.stdout);
    assert.equal(allowedOut.ok, true, allowed.stdout);
    assert.equal(server.journal.list().length, 1, "the allowed envelope reaches the journal");

    let deniedError = null;
    try {
      await execFileAsync(process.execPath, [MAIN, ...sendArgs(forgedFile)], {
        encoding: "utf8",
        timeout: 15000,
      });
    } catch (err) {
      deniedError = err;
    }
    assert.ok(deniedError, "the forged send must exit non-zero");
    assert.equal(deniedError.code, 2, deniedError.stderr || deniedError.stdout);
    const denied = JSON.parse(deniedError.stdout);
    assert.equal(denied.ok, false);
    assert.equal(denied.policy.mode, "enforce");
    assert.equal(denied.error.code, "E_ROLE_FORBIDDEN");
    assert.equal(server.journal.list().length, 1, "a locally denied envelope is never sent");
  } finally {
    await server.close();
  }
});

// Sanity: the evaluator itself is untouched by the gate's registry reads.
test("gate decisions match a direct evaluator call", (t) => {
  const dir = seededRegistry(tempDir(t));
  const env = envelope({ policy: policy() });
  const gate = gateFrom(dir, "enforce");
  const viaGate = gate.evaluate({ envelope: env, direction: "receive", peerCapabilities: ["policy/1"] });
  const direct = evaluatePolicy(env, {
    mode: "enforce",
    direction: "receive",
    local_realm: REALM,
    now: T0,
    peer: { capabilities: ["policy/1"], required_capabilities: [] },
    grant: null,
    registry: {
      available: true,
      registry_epoch: 1,
      roles: {
        main: {
          holder: HOLDER,
          role_epoch: 1,
          lease_id: LEASE,
          lease_expires_at: "2026-12-13T04:01:00.000Z",
          topics: ["task", "info"],
          revoked: false,
        },
      },
    },
  });
  assert.deepEqual(viaGate, direct);
});

// The evaluator must also match the shared vector file the Go side replays
// (packages/core/conformance/policy-parity/vectors.json). Regenerate it with
// `node packages/core/conformance/policy-parity/generate.mjs` after a semantic
// change; both test suites fail on a stale or divergent vector.
test("Node evaluator matches the shared Node<->Go parity vectors", () => {
  const file = fileURLToPath(
    new URL("../../../conformance/policy-parity/vectors.json", import.meta.url)
  );
  const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  assert.equal(parsed.format, "mf-policy-parity/1");
  assert.ok(parsed.vectors.length >= 20, `unexpected coverage: ${parsed.vectors.length}`);
  for (const vector of parsed.vectors) {
    const decision = evaluatePolicy(vector.envelope, vector.context);
    const actual = {
      decision: decision.decision,
      allowed: decision.allowed,
      code: decision.code,
      retryable: decision.retryable,
      reason: decision.detail ? decision.detail.reason : null,
      checks: decision.checks,
      audit_kinds: decision.audit.map((record) => record.kind),
    };
    assert.deepEqual(actual, vector.expected, `${vector.name}: Node decision drifted`);
  }
});
