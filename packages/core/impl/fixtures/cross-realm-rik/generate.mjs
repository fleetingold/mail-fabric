// Deterministic fixture generator for cross-realm RIK grant verification.
//
// TEST MATERIAL ONLY. The Ed25519 seeds below are fixed so the committed
// fixtures verify identically in the Node and Go suites; they are synthetic
// test identities, not realm keys, and are never used outside this test tree.
// Regenerate with: node packages/core/impl/fixtures/cross-realm-rik/generate.mjs

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalizeBytes } from "../../node/src/jcs.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const T0 = "2026-12-13T04:00:00.000Z";
const FROM = "2026-12-13T03:00:00.000Z";
const UNTIL = "2026-12-13T05:00:00.000Z";
const REALM_A = "win-a";
const REALM_B = "win-b";
const SENDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const OTHER_SENDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const PRINCIPAL_GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f81";
const UNKNOWN_GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90";
const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

function keyFromSeed(seedByte) {
  const seed = Buffer.alloc(32, seedByte);
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([PKCS8_ED25519_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = crypto.createPublicKey(privateKey);
  const raw = Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
  return {
    privateKey,
    publicKey: raw,
    fingerprint: `SHA256:${crypto.createHash("sha256").update(raw).digest("hex")}`,
  };
}

const rikA = { ...keyFromSeed(0x11), realm: REALM_A, keyId: "rik-win-a-1" };
const rikB = { ...keyFromSeed(0x22), realm: REALM_B, keyId: "rik-win-b-1" };
const attacker = { ...keyFromSeed(0x33), realm: REALM_A, keyId: "rik-win-a-1" };

function trustEntry(rik) {
  return {
    rik_key_id: rik.keyId,
    rik_pub: rik.publicKey.toString("base64url"),
    rik_fingerprint: rik.fingerprint,
  };
}

function sign(rik, body) {
  return {
    ...body,
    sig: {
      alg: "Ed25519",
      key_id: rik.keyId,
      value: crypto.sign(null, canonicalizeBytes(body), rik.privateKey).toString("base64url"),
    },
  };
}

function grantBody(overrides = {}) {
  return {
    type: "role-grant",
    v: 0,
    grant_id: GRANT,
    from_realm: REALM_A,
    to_realm: REALM_B,
    from_role: "main",
    to_role: "main",
    topics: ["task", "info"],
    role_epoch: 7,
    registry_epoch: 12,
    from_principal: null,
    valid_from: FROM,
    valid_until: UNTIL,
    issued_at: FROM,
    ...overrides,
  };
}

function revokeBody(overrides = {}) {
  return {
    type: "role-grant-revoke",
    v: 0,
    grant_id: GRANT,
    from_realm: REALM_A,
    to_realm: REALM_B,
    from_role: "main",
    to_role: "main",
    revoked_at: T0,
    ...overrides,
  };
}

function policy(overrides = {}) {
  return {
    v: 1,
    role: "main",
    lease_id: "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
    role_epoch: 7,
    registry_epoch: 12,
    topic_scope: ["task"],
    grant_id: GRANT,
    ...overrides,
  };
}

function envelope(overrides = {}) {
  return {
    v: 0,
    id: "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
    issued_at: T0,
    expires_at: "2026-12-20T04:00:00.000Z",
    from: { realm: REALM_A, kind: "session", id: SENDER, key_id: "key-a" },
    to: { realm: REALM_B, kind: "role", id: "main" },
    topic: "task",
    body: "anchor",
    body_type: "text/plain",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    policy: policy(),
    ...overrides,
  };
}

function store(realm, grants, revokes = {}) {
  return {
    format: "mf-peer-grants/1",
    realm,
    updated_at: T0,
    grants,
    revokes,
  };
}

function write(name, value) {
  const file = path.join(HERE, name);
  const raw = typeof value === "string" ? value : `${JSON.stringify(value, null, 2)}\n`;
  fs.writeFileSync(file, raw, "utf8");
}

const validGrant = sign(rikA, grantBody());
const principalGrant = sign(rikA, grantBody({ grant_id: PRINCIPAL_GRANT, from_principal: SENDER }));
const revokedGrant = sign(rikA, grantBody());
const validRevoke = sign(rikA, revokeBody());
const forgedGrant = sign(attacker, grantBody());
const tamperedGrant = (() => {
  const signed = sign(rikA, grantBody());
  return { ...signed, topics: ["task", "info", "audit"] };
})();
const forgedRevoke = sign(attacker, revokeBody());

write("trust.json", {
  v: 0,
  realms: { [REALM_A]: trustEntry(rikA), [REALM_B]: trustEntry(rikB) },
});
write("trust-b-only.json", { v: 0, realms: { [REALM_B]: trustEntry(rikB) } });
write("store-valid.json", store(REALM_B, { [GRANT]: validGrant, [PRINCIPAL_GRANT]: principalGrant }));
write("store-revoked.json", store(REALM_B, { [GRANT]: revokedGrant }, { [GRANT]: validRevoke }));
write("store-forged.json", store(REALM_B, { [GRANT]: forgedGrant }));
write("store-tampered.json", store(REALM_B, { [GRANT]: tamperedGrant }));
write("store-forged-revoke.json", store(REALM_B, { [GRANT]: validGrant }, { [GRANT]: forgedRevoke }));
write("store-corrupt.json", "{not json\n");

const revokedReplay = envelope({ policy: policy() });
const cases = [
  { name: "valid", store: "store-valid.json", envelope: envelope(), expected: { allowed: true } },
  {
    name: "unknown-grant",
    store: "store-valid.json",
    envelope: envelope({ policy: policy({ grant_id: UNKNOWN_GRANT }) }),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_unknown" },
  },
  {
    name: "expired-window",
    store: "store-valid.json",
    now: "2026-12-13T05:30:00.000Z",
    envelope: envelope(),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_expired" },
  },
  {
    name: "not-yet-valid",
    store: "store-valid.json",
    now: "2026-12-13T02:00:00.000Z",
    envelope: envelope(),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_not_yet_valid" },
  },
  {
    name: "forged-rik",
    store: "store-forged.json",
    envelope: envelope(),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_signature_invalid" },
  },
  {
    name: "tampered-body",
    store: "store-tampered.json",
    envelope: envelope(),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_signature_invalid" },
  },
  {
    name: "role-forgery",
    store: "store-valid.json",
    envelope: envelope({ policy: policy({ role: "ops" }) }),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_role_mismatch" },
  },
  {
    name: "target-role-mismatch",
    store: "store-valid.json",
    envelope: envelope({ to: { realm: REALM_B, kind: "role", id: "ops" } }),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_target_mismatch" },
  },
  {
    name: "principal-mismatch",
    store: "store-valid.json",
    envelope: envelope({
      from: { realm: REALM_A, kind: "session", id: OTHER_SENDER, key_id: "key-a" },
      policy: policy({ grant_id: PRINCIPAL_GRANT }),
    }),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_principal_mismatch" },
  },
  {
    name: "principal-bound-valid",
    store: "store-valid.json",
    envelope: envelope({ policy: policy({ grant_id: PRINCIPAL_GRANT }) }),
    expected: { allowed: true },
  },
  {
    name: "epoch-stale",
    store: "store-valid.json",
    envelope: envelope({ policy: policy({ role_epoch: 8 }) }),
    expected: { allowed: false, code: "E_FENCE_STALE", reason: "grant_role_epoch_stale" },
  },
  {
    name: "registry-rollback",
    store: "store-valid.json",
    envelope: envelope({ policy: policy({ registry_epoch: 11 }) }),
    expected: { allowed: false, code: "E_FENCE_STALE", reason: "grant_registry_epoch_stale" },
  },
  {
    name: "topic-denied",
    store: "store-valid.json",
    envelope: envelope({ topic: "blocker" }),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_topic_denied" },
  },
  {
    name: "topic-scope-escapes-grant",
    store: "store-valid.json",
    envelope: envelope({ policy: policy({ topic_scope: ["task", "audit"] }) }),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_topic_scope_denied" },
  },
  {
    name: "revoked",
    store: "store-revoked.json",
    envelope: revokedReplay,
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_revoked" },
  },
  {
    name: "revoked-replay",
    store: "store-revoked.json",
    envelope: revokedReplay,
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_revoked" },
  },
  {
    name: "forged-revoke",
    store: "store-forged-revoke.json",
    envelope: envelope(),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_revoke_invalid" },
  },
  {
    name: "corrupt-store",
    store: "store-corrupt.json",
    envelope: envelope(),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_store_invalid" },
  },
  {
    name: "unpinned-issuer",
    store: "store-valid.json",
    trust: "trust-b-only.json",
    envelope: envelope(),
    expected: { allowed: false, code: "E_REALM_DENIED", reason: "grant_issuer_unpinned" },
  },
];

write("cases.json", {
  format: "mf-cross-realm-rik-cases/1",
  realm: REALM_B,
  now: T0,
  trust: "trust.json",
  cases,
});
write("README.md", `# Cross-realm RIK fixture

Generated by \`generate.mjs\`; TEST MATERIAL ONLY (fixed synthetic Ed25519
seeds, no realm, mailbox or production key). \`cases.json\` is replayed by both
\`packages/core/impl/node/test/cross-realm-rik.test.mjs\` and
\`packages/core/impl/go/internal/transport/peer_grants_test.go\`, so the two
implementations must agree on the same signed bytes.
`);
