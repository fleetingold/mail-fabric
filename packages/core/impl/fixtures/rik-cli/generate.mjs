// Deterministic fixture generator for the Rust RIK offline bundle CLI.
//
// TEST MATERIAL ONLY. The Ed25519 seeds below are fixed so the committed
// bundles verify identically in Node and Rust; they are synthetic test
// identities, not realm keys, and are never used outside this test tree.
// Regenerate with: node packages/core/impl/fixtures/rik-cli/generate.mjs

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { canonicalizeBytes } from "../../node/src/jcs.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const T0 = "2026-12-13T04:00:00.000Z";
const T1 = "2026-12-14T04:00:00.000Z";
const FROM = "2026-12-13T03:00:00.000Z";
const UNTIL = "2026-12-13T05:00:00.000Z";
const EXPIRED_UNTIL = "2026-12-13T03:30:00.000Z";
const EARLIER = "2026-12-13T02:00:00.000Z";
const REALM_A = "win-a";
const REALM_B = "win-b";
const REALM_C = "win-c";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const PRINCIPAL_GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f81";
const BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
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
    seedHex: seed.toString("hex"),
    fingerprint: `SHA256:${crypto.createHash("sha256").update(raw).digest("hex")}`,
  };
}

const rikA = { ...keyFromSeed(0x11), realm: REALM_A, keyId: "rik-win-a-1" };
const rikB = { ...keyFromSeed(0x22), realm: REALM_B, keyId: "rik-win-b-1" };
const rikC = { ...keyFromSeed(0x44), realm: REALM_C, keyId: "rik-win-c-1" };
const attackerA = { ...keyFromSeed(0x33), realm: REALM_A, keyId: "rik-win-a-1" };
const attackerB = { ...keyFromSeed(0x55), realm: REALM_B, keyId: "rik-win-b-1" };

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

function bundleBody(overrides = {}) {
  return {
    format: "mf-rik-bundle/1",
    bundle_id: BUNDLE_ID,
    signer_realm: REALM_B,
    realm: REALM_B,
    created_at: T0,
    expires_at: T1,
    grants: [],
    revokes: [],
    ...overrides,
  };
}

function sortValue(value) {
  if (Array.isArray(value)) return value.map(sortValue);
  if (value !== null && typeof value === "object") {
    const sorted = {};
    for (const key of Object.keys(value).sort()) sorted[key] = sortValue(value[key]);
    return sorted;
  }
  return value;
}

function writeJson(name, value) {
  fs.writeFileSync(path.join(HERE, name), `${JSON.stringify(sortValue(value), null, 2)}\n`, "utf8");
}

function writeRaw(name, text) {
  fs.writeFileSync(path.join(HERE, name), text, "utf8");
}

function writeBundle(name, rik, body, signer = rik) {
  writeJson(name, sign(signer, body));
}

const validGrant = sign(rikA, grantBody());
const principalGrant = sign(rikA, grantBody({ grant_id: PRINCIPAL_GRANT, from_principal: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70" }));
const expiredGrant = sign(rikA, grantBody({ grant_id: "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f82", valid_until: EXPIRED_UNTIL }));
const epoch8Grant = sign(rikA, grantBody({ role_epoch: 8 }));
const epoch7Grant = sign(rikA, grantBody({ role_epoch: 7 }));
const validRevoke = sign(rikA, revokeBody());
const forgedRecordGrant = sign(attackerA, grantBody());
const tamperedSigned = sign(rikA, grantBody());
const tamperedGrant = { ...tamperedSigned, topics: ["task", "info", "audit"] };
const duplicateConflictGrant = sign(rikA, grantBody({ topics: ["task"] }));
const foreignTargetGrant = sign(rikA, grantBody({ to_realm: REALM_C }));
const unpinnedIssuerGrant = sign(rikC, grantBody({ from_realm: REALM_C, to_realm: REALM_B }));
const forgedRecordRevoke = sign(attackerA, revokeBody());

// Granted records are exported by the receiver realm (win-b) as a signed
// replica snapshot; the record signatures remain those of the issuer (win-a).
writeBundle("bundle-grant-valid.json", rikB, bundleBody({ grants: [validGrant] }));
writeBundle("bundle-grant-principal.json", rikB, bundleBody({ grants: [principalGrant] }));
writeBundle("bundle-grant-duplicate.json", rikB, bundleBody({ grants: [validGrant, validGrant] }));
writeBundle("bundle-grant-duplicate-conflict.json", rikB, bundleBody({ grants: [validGrant, duplicateConflictGrant] }));
writeBundle("bundle-grant-forged-bundle.json", rikB, bundleBody({ grants: [validGrant] }), attackerB);
writeBundle("bundle-grant-forged-record.json", rikB, bundleBody({ grants: [forgedRecordGrant] }));
writeBundle("bundle-grant-tampered-record.json", rikB, bundleBody({ grants: [tamperedGrant] }));
writeBundle("bundle-grant-expired-window.json", rikB, bundleBody({ grants: [expiredGrant] }));
writeBundle("bundle-grant-foreign-target.json", rikB, bundleBody({ grants: [foreignTargetGrant] }));
writeBundle("bundle-grant-unpinned-issuer.json", rikB, bundleBody({ grants: [unpinnedIssuerGrant] }));
writeBundle("bundle-grant-epoch-7.json", rikB, bundleBody({ grants: [epoch7Grant] }));
writeBundle("bundle-grant-epoch-8.json", rikB, bundleBody({ grants: [epoch8Grant] }));
writeBundle("bundle-expired.json", rikB, bundleBody({ grants: [validGrant], created_at: EARLIER, expires_at: FROM }));
writeBundle("bundle-foreign-realm.json", rikB, bundleBody({ realm: REALM_A, grants: [validGrant] }));
writeBundle("bundle-unpinned-signer.json", rikC, bundleBody({ signer_realm: REALM_C, grants: [validGrant] }));
writeBundle("bundle-revoke-valid.json", rikB, bundleBody({ revokes: [validRevoke] }));
writeBundle("bundle-revoke-forged.json", rikB, bundleBody({ revokes: [forgedRecordRevoke] }));
writeRaw("bundle-corrupt.json", "{not json\n");
writeRaw(
  "bundle-duplicate-key.json",
  '{"format":"mf-rik-bundle/1","format":"mf-rik-bundle/1","bundle_id":"bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70","signer_realm":"win-b","realm":"win-b","created_at":"2026-12-13T04:00:00.000Z","expires_at":"2026-12-14T04:00:00.000Z","grants":[],"revokes":[],"sig":{"alg":"Ed25519","key_id":"rik-win-b-1","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}\n'
);

// The export parity target: `mf-rik grant-export --all` on the shared
// store-valid fixture with fixed clock/id must reproduce these bytes exactly.
const exportGrantBody = bundleBody({
  grants: [validGrant, principalGrant].sort((left, right) => left.grant_id.localeCompare(right.grant_id)),
  revokes: [],
});
writeJson("bundle-export-valid.json", sign(rikB, exportGrantBody));

const exportRevokeBody = bundleBody({
  bundle_id: "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71",
  grants: [],
  revokes: [validRevoke],
});
writeJson("bundle-export-revoke.json", sign(rikB, exportRevokeBody));

writeRaw("rik-seed-b.hex", `${rikB.seedHex}\n`);
writeRaw("rik-seed-c.hex", `${rikC.seedHex}\n`);

function store(realm, grants, revokes = {}, updatedAt = T0) {
  return { format: "mf-peer-grants/1", realm, updated_at: updatedAt, grants, revokes };
}
writeJson("store-empty.json", store(REALM_B, {}, {}));
writeJson("store-epoch-8.json", store(REALM_B, { [GRANT]: epoch8Grant }, {}));
writeJson("store-revoke-only.json", store(REALM_B, {}, { [GRANT]: validRevoke }));
writeJson("store-grant-only.json", store(REALM_B, { [GRANT]: validGrant }, {}));

const validEnvelopeCase = JSON.parse(
  fs.readFileSync(path.resolve(HERE, "../cross-realm-rik/cases.json"), "utf8")
).cases.find((entry) => entry.name === "valid");
const validEnvelope = validEnvelopeCase.envelope;

const cases = [
  {
    name: "grant-valid",
    command: "grant-import",
    bundle: "bundle-grant-valid.json",
    expected: { ok: true, changed: true, counts: { grants_added: 1 } },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "grant-valid-dry-run",
    command: "grant-import",
    bundle: "bundle-grant-valid.json",
    dry_run: true,
    expected: { ok: true, changed: true, applied: false },
  },
  {
    name: "grant-principal",
    command: "grant-import",
    bundle: "bundle-grant-principal.json",
    expected: { ok: true, changed: true, counts: { grants_added: 1 } },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "grant-duplicate",
    command: "grant-import",
    bundle: "bundle-grant-duplicate.json",
    expected: { ok: true, changed: true, counts: { grants_added: 1, grants_duplicate: 1 } },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "grant-duplicate-conflict",
    command: "grant-import",
    bundle: "bundle-grant-duplicate-conflict.json",
    expected: { ok: false, code: "E_PROTO", reason: "bundle_duplicate_conflict" },
  },
  {
    name: "grant-forged-bundle",
    command: "grant-import",
    bundle: "bundle-grant-forged-bundle.json",
    expected: { ok: false, code: "E_REALM_DENIED", reason: "bundle_signature_invalid" },
    crypto: { bundle_sig: false, records_sig: true },
  },
  {
    name: "grant-forged-record",
    command: "grant-import",
    bundle: "bundle-grant-forged-record.json",
    expected: { ok: false, code: "E_REALM_DENIED", reason: "grant_signature_invalid" },
    crypto: { bundle_sig: true, records_sig: false },
  },
  {
    name: "grant-tampered-record",
    command: "grant-import",
    bundle: "bundle-grant-tampered-record.json",
    expected: { ok: false, code: "E_REALM_DENIED", reason: "grant_signature_invalid" },
    crypto: { bundle_sig: true, records_sig: false },
  },
  {
    name: "grant-expired-window",
    command: "grant-import",
    bundle: "bundle-grant-expired-window.json",
    expected: { ok: false, code: "E_POLICY", reason: "grant_expired" },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "grant-foreign-target",
    command: "grant-import",
    bundle: "bundle-grant-foreign-target.json",
    expected: { ok: false, code: "E_REALM_DENIED", reason: "grant_target_mismatch" },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "grant-unpinned-issuer",
    command: "grant-import",
    bundle: "bundle-grant-unpinned-issuer.json",
    expected: { ok: false, code: "E_REALM_DENIED", reason: "grant_issuer_unpinned" },
  },
  {
    name: "bundle-expired",
    command: "grant-import",
    bundle: "bundle-expired.json",
    expected: { ok: false, code: "E_POLICY", reason: "bundle_expired" },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "bundle-foreign-realm",
    command: "grant-import",
    bundle: "bundle-foreign-realm.json",
    expected: { ok: false, code: "E_POLICY", reason: "bundle_realm_mismatch" },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "bundle-unpinned-signer",
    command: "grant-import",
    bundle: "bundle-unpinned-signer.json",
    expected: { ok: false, code: "E_REALM_DENIED", reason: "bundle_signer_unpinned" },
  },
  {
    name: "bundle-corrupt",
    command: "grant-import",
    bundle: "bundle-corrupt.json",
    expected: { ok: false, code: "E_PROTO", reason: "bundle_json" },
  },
  {
    name: "bundle-duplicate-key",
    command: "grant-import",
    bundle: "bundle-duplicate-key.json",
    expected: { ok: false, code: "E_PROTO", reason: "bundle_json" },
  },
  {
    name: "bundle-scope",
    command: "grant-import",
    bundle: "bundle-revoke-valid.json",
    expected: { ok: false, code: "E_PROTO", reason: "bundle_scope" },
  },
  {
    name: "grant-epoch-rollback",
    command: "grant-import",
    bundle: "bundle-grant-epoch-7.json",
    setup_store: "store-epoch-8.json",
    expected: { ok: false, code: "E_FENCE_STALE", reason: "grant_epoch_rollback" },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "revoke-valid",
    command: "revoke-import",
    bundle: "bundle-revoke-valid.json",
    setup_store: "store-grant-only.json",
    expected: { ok: true, changed: true, counts: { revokes_added: 1 } },
    verify: { envelope: validEnvelope, allowed: false, code: "E_REALM_DENIED", reason: "grant_revoked" },
    crypto: { bundle_sig: true, records_sig: true },
  },
  {
    name: "revoke-forged",
    command: "revoke-import",
    bundle: "bundle-revoke-forged.json",
    setup_store: "store-grant-only.json",
    expected: { ok: false, code: "E_REALM_DENIED", reason: "revoke_signature_invalid" },
    crypto: { bundle_sig: true, records_sig: false },
  },
  {
    name: "revoke-scope",
    command: "revoke-import",
    bundle: "bundle-grant-valid.json",
    expected: { ok: false, code: "E_PROTO", reason: "bundle_scope" },
  },
  {
    name: "revoke-replay",
    command: "grant-import",
    bundle: "bundle-grant-valid.json",
    setup_store: "store-revoke-only.json",
    expected: { ok: true, changed: true, counts: { grants_added: 1 } },
    verify: { envelope: validEnvelope, allowed: false, code: "E_REALM_DENIED", reason: "grant_revoked" },
    crypto: { bundle_sig: true, records_sig: true },
  },
];

writeJson("cases.json", {
  format: "mf-rik-cli-cases/1",
  realm: REALM_B,
  now: T0,
  trust: "../cross-realm-rik/trust.json",
  export: {
    store: "../cross-realm-rik/store-valid.json",
    now: T0,
    expires_at: T1,
    bundle_id: BUNDLE_ID,
    out: "bundle-export-valid.json",
  },
  export_revoke: {
    store: "../cross-realm-rik/store-revoked.json",
    now: T0,
    expires_at: T1,
    bundle_id: "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71",
    out: "bundle-export-revoke.json",
  },
  cases,
});

writeRaw(
  "README.md",
  `# RIK offline bundle fixture

Generated by \`generate.mjs\`; TEST MATERIAL ONLY (fixed synthetic Ed25519
seeds, no realm, mailbox or production key). The bundles are signed with
Node's JCS + Ed25519 and replayed by the Rust \`mf-rik\` CLI; the export targets
are compared byte for byte against \`mf-rik grant-export\`.

Regenerate with:
\`node packages/core/impl/fixtures/rik-cli/generate.mjs\`
`
);
