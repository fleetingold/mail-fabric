import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { evaluatePolicy, policyInfo, PolicyInputError } from "../src/policy.mjs";
import { verifyEnvelope } from "../src/l2.mjs";
import { canonicalizeBytes } from "../src/jcs.mjs";

const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE_OTHER = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const SENDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const OTHER_SENDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99";
const NOW = "2026-12-13T04:00:00.000Z";

const SIGNED_FIELDS = [
  "v",
  "id",
  "issued_at",
  "expires_at",
  "from",
  "to",
  "topic",
  "body",
  "body_type",
  "reply_to",
  "expect",
  "seq",
  "nonce",
  "headers",
  "ext",
  "policy",
];

function envelope(overrides = {}) {
  return {
    v: 0,
    id: "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
    issued_at: NOW,
    expires_at: "2026-12-20T04:00:00.000Z",
    from: { realm: "win-a", kind: "session", id: SENDER, key_id: "key-a" },
    to: { realm: "win-a", kind: "role", id: "main" },
    topic: "task",
    body: "anchor: docs/plan/x.md",
    body_type: "text/markdown",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    ...overrides,
  };
}

function policy(overrides = {}) {
  return {
    v: 1,
    role: "main",
    lease_id: LEASE,
    role_epoch: 7,
    registry_epoch: 12,
    topic_scope: ["task", "info"],
    grant_id: null,
    ...overrides,
  };
}

function role(overrides = {}) {
  return {
    holder: SENDER,
    role_epoch: 7,
    lease_id: LEASE,
    lease_expires_at: "2026-12-13T04:01:00.000Z",
    topics: ["task", "info"],
    ...overrides,
  };
}

function context(overrides = {}) {
  return {
    mode: "observe",
    direction: "receive",
    local_realm: "win-a",
    now: NOW,
    peer: { capabilities: ["policy/1"], required_capabilities: [] },
    registry: {
      available: true,
      registry_epoch: 12,
      roles: { main: role() },
    },
    ...overrides,
  };
}

function withEnvelopePolicy(overrides = {}) {
  return envelope({ policy: policy(), ...overrides });
}

function signEnvelope(value, privateKey) {
  const signed = {};
  for (const field of SIGNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(value, field)) signed[field] = value[field];
  }
  const signature = crypto.sign(null, canonicalizeBytes(signed), privateKey);
  return {
    ...value,
    sig: { alg: "Ed25519", key_id: value.from.key_id, value: signature.toString("base64url") },
  };
}

test("policy info reports the three-state policy/1 layer", () => {
  const info = policyInfo();
  assert.equal(info.v, 1);
  assert.equal(info.capability, "policy/1");
  assert.deepEqual(info.modes, ["off", "observe", "enforce"]);
  assert.equal(info.enforce, "IMPLEMENTED");
  assert.equal(info.grant, "INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND");
  assert.equal(info.grant_rik_signature, "IMPLEMENTED");
  assert.equal(info.default_mode, "observe");
});

test("valid policy/1 envelope passes in observe mode", () => {
  const result = evaluatePolicy(withEnvelopePolicy(), context());
  assert.equal(result.allowed, true);
  assert.equal(result.decision, "allow");
  assert.equal(result.code, null);
  assert.deepEqual(result.checks, {
    policy_present: true,
    version: "v1",
    capability: "ok",
    role: "ok",
    epoch: "ok",
    lease: "ok",
    topic: "ok",
    realm: "same_realm",
    registry: "available",
  });
  assert.deepEqual(result.audit, []);
});

test("missing policy is would-deny in observe", () => {
  const observed = evaluatePolicy(envelope(), context());
  assert.equal(observed.allowed, true);
  assert.equal(observed.decision, "would-deny");
  assert.equal(observed.code, "E_ROLE_FORBIDDEN");
  assert.equal(observed.detail.reason, "role_policy_missing");
  assert.equal(observed.checks.role, "policy_missing");
  assert.equal(observed.audit.at(-1).kind, "would-deny");
});

test("enforce mode denies authorization failures that observe only records", () => {
  // Same forged-role input, three modes: off allows, observe records, enforce blocks.
  const forged = envelope({
    from: { ...envelope().from, id: OTHER_SENDER },
    policy: policy(),
  });
  const off = evaluatePolicy(forged, context({ mode: "off" }));
  assert.equal(off.allowed, true);
  assert.equal(off.decision, "allow");
  assert.equal(off.code, null);

  const observed = evaluatePolicy(forged, context({ mode: "observe" }));
  assert.equal(observed.allowed, true);
  assert.equal(observed.decision, "would-deny");

  const enforced = evaluatePolicy(forged, context({ mode: "enforce" }));
  assert.equal(enforced.allowed, false);
  assert.equal(enforced.decision, "deny");
  assert.equal(enforced.code, "E_ROLE_FORBIDDEN");
  assert.equal(enforced.audit.at(-1).kind, "deny");
});

test("enforce keeps hard R1-R4 failures hard", () => {
  const downgrade = evaluatePolicy(withEnvelopePolicy(), context({ mode: "enforce", peer: { capabilities: [] } }));
  assert.equal(downgrade.allowed, false);
  assert.equal(downgrade.code, "E_UNSUPPORTED");
  assert.equal(downgrade.detail.reason, "peer_capability_missing");
});

test("enforce denies a forged role while a bound role still passes", () => {
  const valid = evaluatePolicy(withEnvelopePolicy(), context({ mode: "enforce" }));
  assert.equal(valid.allowed, true);
  assert.equal(valid.decision, "allow");

  const forged = evaluatePolicy(
    envelope({
      from: { ...withEnvelopePolicy().from, id: OTHER_SENDER },
      policy: policy(),
    }),
    context({ mode: "enforce" })
  );
  assert.equal(forged.allowed, false);
  assert.equal(forged.code, "E_ROLE_FORBIDDEN");
  assert.equal(forged.detail.reason, "role_not_bound");
});

test("enforce denies an unknown/unsupported mode string", () => {
  assert.throws(
    () => evaluatePolicy(envelope(), context({ mode: "block" })),
    (err) => err instanceof PolicyInputError && err.code === "E_PROTO"
  );
});

test("unknown or missing policy.v is a hard E_UNSUPPORTED, never ignored", () => {
  for (const raw of [{ ...policy(), v: 2 }, { role: "main", lease_id: LEASE, role_epoch: 7, registry_epoch: 12 }]) {
    const result = evaluatePolicy(envelope({ policy: raw }), context());
    assert.equal(result.allowed, false);
    assert.equal(result.decision, "deny");
    assert.equal(result.code, "E_UNSUPPORTED");
    assert.equal(result.checks.version, raw.v === undefined ? "unsupported" : "unsupported");
  }
  const stringVersion = evaluatePolicy(envelope({ policy: { ...policy(), v: "1" } }), context());
  assert.equal(stringVersion.code, "E_UNSUPPORTED");
  assert.equal(stringVersion.allowed, false);
});

test("policy: null and malformed v1 fields are hard E_POLICY", () => {
  for (const raw of [
    null,
    { ...policy(), role: "Main" },
    { ...policy(), lease_id: "lease-not-a-uuid" },
    { ...policy(), role_epoch: 0 },
    { ...policy(), registry_epoch: 1.5 },
    { ...policy(), extra: true },
  ]) {
    const result = evaluatePolicy(envelope({ policy: raw }), context());
    assert.equal(result.allowed, false, JSON.stringify(raw));
    assert.equal(result.code, "E_POLICY", JSON.stringify(raw));
  }
});

test("R2: a peer without policy/1 cannot send a policy envelope", () => {
  const result = evaluatePolicy(
    withEnvelopePolicy(),
    context({ peer: { capabilities: [], required_capabilities: [] } })
  );
  assert.equal(result.allowed, false);
  assert.equal(result.code, "E_UNSUPPORTED");
  assert.equal(result.detail.reason, "peer_capability_missing");
  assert.equal(result.checks.capability, "missing");
});

test("R3: a pinned policy/1 peer that is missing the capability is E_POLICY", () => {
  const result = evaluatePolicy(
    envelope(),
    context({ peer: { capabilities: [], required_capabilities: ["policy/1"] } })
  );
  assert.equal(result.allowed, false);
  assert.equal(result.code, "E_POLICY");
  assert.equal(result.detail.reason, "peer_pinned_capability_missing");
});

test("R4: sending a role-addressed envelope to a v0-only peer is refused locally", () => {
  const result = evaluatePolicy(
    envelope(),
    context({ direction: "send", peer: { capabilities: [], required_capabilities: [] } })
  );
  assert.equal(result.allowed, false);
  assert.equal(result.code, "E_UNSUPPORTED");
  assert.equal(result.detail.reason, "send_target_capability_missing");

  const sameRealmSession = evaluatePolicy(
    envelope({ to: { realm: "win-a", kind: "session", id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71" } }),
    context({ direction: "send", peer: { capabilities: [], required_capabilities: [] } })
  );
  assert.equal(sameRealmSession.allowed, true);
});

test("forged role: holder mismatch is indistinguishable from an unknown role", () => {
  const mismatched = evaluatePolicy(
    withEnvelopePolicy(),
    context({ registry: { available: true, registry_epoch: 12, roles: { main: role({ holder: OTHER_SENDER }) } } })
  );
  const unknown = evaluatePolicy(
    withEnvelopePolicy({ policy: policy({ role: "split" }) }),
    context({ registry: { available: true, registry_epoch: 12, roles: { main: role() } } })
  );
  assert.equal(mismatched.allowed, true);
  assert.equal(mismatched.code, "E_ROLE_FORBIDDEN");
  assert.deepEqual(mismatched, unknown);
});

test("role_epoch and registry_epoch mismatches are E_FENCE_STALE", () => {
  const roleEpoch = evaluatePolicy(
    withEnvelopePolicy({ policy: policy({ role_epoch: 8 }) }),
    context()
  );
  assert.equal(roleEpoch.code, "E_FENCE_STALE");
  assert.equal(roleEpoch.detail.reason, "role_epoch_stale");

  const registryEpoch = evaluatePolicy(
    withEnvelopePolicy({ policy: policy({ registry_epoch: 11 }) }),
    context()
  );
  assert.equal(registryEpoch.code, "E_FENCE_STALE");
  assert.equal(registryEpoch.detail.reason, "registry_epoch_stale");
});

test("lease mismatch and expiry are E_LEASE_EXPIRED", () => {
  const mismatch = evaluatePolicy(
    withEnvelopePolicy({ policy: policy({ lease_id: LEASE_OTHER }) }),
    context()
  );
  assert.equal(mismatch.code, "E_LEASE_EXPIRED");
  assert.equal(mismatch.detail.reason, "lease_mismatch");

  const expired = evaluatePolicy(
    withEnvelopePolicy(),
    context({ now: "2026-12-13T04:02:00.000Z" })
  );
  assert.equal(expired.code, "E_LEASE_EXPIRED");
  assert.equal(expired.detail.reason, "lease_expired");
});

test("cross-realm role delivery is denied: grant missing and grant unchecked", () => {
  const cross = envelope({
    to: { realm: "win-b", kind: "role", id: "main" },
    policy: policy(),
  });
  const missing = evaluatePolicy(cross, context({ direction: "send" }));
  assert.equal(missing.allowed, true);
  assert.equal(missing.code, "E_REALM_DENIED");
  assert.equal(missing.detail.reason, "grant_missing");

  // A syntactically valid grant reference proves nothing on its own: the caller
  // must resolve it and pass a decision. Unresolved stays denied.
  const unchecked = evaluatePolicy(
    envelope({ to: { realm: "win-b", kind: "role", id: "main" }, policy: policy({ grant_id: GRANT }) }),
    context({ direction: "send" })
  );
  assert.equal(unchecked.code, "E_REALM_DENIED");
  assert.equal(unchecked.detail.reason, "grant_unchecked");
  assert.equal(unchecked.allowed, true);
});

test("cross-realm follows the caller-supplied grant decision", () => {
  const cross = envelope({ to: { realm: "win-b", kind: "role", id: "main" }, policy: policy({ grant_id: GRANT }) });
  const allowed = evaluatePolicy(
    cross,
    context({ mode: "enforce", direction: "send", grant: { allowed: true, code: null, reason: null } })
  );
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.decision, "allow");
  assert.equal(allowed.checks.realm, "cross_realm_granted");

  const denied = evaluatePolicy(
    cross,
    context({ mode: "enforce", direction: "send", grant: { allowed: false, code: "E_REALM_DENIED", reason: "grant_expired" } })
  );
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, "E_REALM_DENIED");
  assert.equal(denied.detail.reason, "grant_expired");

  // Observe still only records the grant denial.
  const observed = evaluatePolicy(
    cross,
    context({ direction: "send", grant: { allowed: false, code: "E_REALM_DENIED", reason: "grant_expired" } })
  );
  assert.equal(observed.allowed, true);
  assert.equal(observed.decision, "would-deny");
});

test("topic scope: default deny, no wildcard, and enumeration-resistant detail", () => {
  const unauthorized = evaluatePolicy(
    withEnvelopePolicy({ topic: "audit" }),
    context()
  );
  const unknownCustom = evaluatePolicy(
    withEnvelopePolicy({ topic: "x-vendor-not-registered" }),
    context()
  );
  assert.equal(unauthorized.code, "E_ROLE_FORBIDDEN");
  assert.equal(unknownCustom.code, "E_ROLE_FORBIDDEN");
  assert.deepEqual(unauthorized, unknownCustom);
  assert.equal(JSON.stringify(unauthorized).includes("x-vendor-not-registered"), false);

  const wildcard = evaluatePolicy(
    withEnvelopePolicy({ policy: policy({ topic_scope: ["*"] }) }),
    context()
  );
  assert.equal(wildcard.allowed, false);
  assert.equal(wildcard.code, "E_POLICY");

  const narrowed = evaluatePolicy(
    withEnvelopePolicy({ policy: policy({ topic_scope: ["task"] }) }),
    context()
  );
  assert.equal(narrowed.allowed, true);

  const outsideNarrowed = evaluatePolicy(
    withEnvelopePolicy({ topic: "info", policy: policy({ topic_scope: ["task"] }) }),
    context()
  );
  assert.equal(outsideNarrowed.code, "E_ROLE_FORBIDDEN");
});

test("custom x- topics need an explicit scope even session-to-session", () => {
  const custom = envelope({
    to: { realm: "win-a", kind: "session", id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71" },
    topic: "x-vendor-report",
  });
  const denied = evaluatePolicy(custom, context());
  assert.equal(denied.code, "E_POLICY");
  assert.equal(denied.detail.reason, "custom_topic_requires_scope");

  const allowed = evaluatePolicy(
    envelope({
      to: { realm: "win-a", kind: "session", id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71" },
      topic: "x-vendor-report",
      policy: policy({ topic_scope: ["x-vendor-report"] }),
    }),
    context({
      registry: {
        available: true,
        registry_epoch: 12,
        roles: { main: role({ topics: ["task", "info", "x-vendor-report"] }) },
      },
    })
  );
  assert.equal(allowed.allowed, true);
});

test("registry unavailable is fail-closed even in observe mode", () => {
  const down = context({ registry: { available: false, registry_epoch: 12, roles: {} } });
  const result = evaluatePolicy(withEnvelopePolicy(), down);
  assert.equal(result.allowed, false);
  assert.equal(result.decision, "deny");
  assert.equal(result.code, "E_UNAVAILABLE");
  assert.equal(result.retryable, true);
  assert.equal(result.checks.registry, "unavailable");

  // Role addressing needs the registry even without a policy claim.
  const noPolicy = evaluatePolicy(envelope(), down);
  assert.equal(noPolicy.allowed, false);
  assert.equal(noPolicy.code, "E_UNAVAILABLE");
});

test("ext.policy and headers.role_epoch are audited but never authorize", () => {
  const viaHeader = envelope({ headers: { role_epoch: 7 } });
  const headerResult = evaluatePolicy(viaHeader, context());
  assert.equal(headerResult.code, "E_ROLE_FORBIDDEN");
  assert.equal(headerResult.detail.reason, "role_policy_missing");
  assert.deepEqual(headerResult.audit[0], { kind: "ignored-authz-input", source: "headers.role_epoch" });

  const viaExt = envelope({ ext: { policy: policy() } });
  const extResult = evaluatePolicy(viaExt, context());
  assert.equal(extResult.code, "E_ROLE_FORBIDDEN");
  assert.deepEqual(extResult.audit[0], { kind: "ignored-authz-input", source: "ext.policy" });
});

test("policy field is inside the signed set; tampering breaks verification", () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyB64 = publicKey.export({ format: "jwk" }).x;
  const signed = signEnvelope(withEnvelopePolicy(), privateKey);
  assert.deepEqual(verifyEnvelope(signed, publicKeyB64), { valid: true });

  const tampered = { ...signed, policy: { ...signed.policy, role_epoch: 8 } };
  const result = verifyEnvelope(tampered, publicKeyB64);
  assert.equal(result.valid, false);
  assert.equal(result.code, "E_SIGNATURE");

  // An envelope without policy canonicalizes exactly as before, so removing the
  // optional field does not change the v0 signed set.
  const withoutPolicy = envelope();
  const signedV0 = signEnvelope(withoutPolicy, privateKey);
  assert.deepEqual(verifyEnvelope(signedV0, publicKeyB64), { valid: true });
});

test("invalid context shape is E_PROTO", () => {
  assert.throws(() => evaluatePolicy(null, context()), (err) => err instanceof PolicyInputError && err.code === "E_PROTO");
  assert.throws(
    () => evaluatePolicy(envelope(), context({ mode: "sometimes" })),
    (err) => err instanceof PolicyInputError && err.code === "E_PROTO"
  );
});
