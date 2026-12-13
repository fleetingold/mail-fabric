// Inbound cross-realm grants: RIK-signed records confirmed by this realm.
//
// The wire only carries a proof reference (`envelope.policy.grant_id`). The
// grant record itself is issued by the sending realm's RIK and confirmed out of
// band into `<stateDir>/peer-grants.json`; every inbound decision re-verifies
// the Ed25519 signature against the peer RIK pinned in the trust store, then the
// realm / role / principal / grant / epoch / expiry / topic binding.
//
// Fail-closed rules (docs/policy-design-20261213.md §2.4, O7):
//   - a missing, corrupt or foreign store never authorizes anything;
//   - an unpinned issuer realm, a key id that is not the pinned RIK, a bad
//     signature and any binding mismatch deny with E_REALM_DENIED;
//   - a stale role/registry epoch denies with E_FENCE_STALE;
//   - revokes are separate RIK-signed records and are sticky: once a valid
//     revoke is in the store, replaying the old signed grant stays denied.
//
// This module never holds a private key, never signs, and never reads a mailbox,
// DSH state, credentials or a production path.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { canonicalizeBytes } from "../jcs.mjs";
import { isValidTopic, normalizeTimestamp } from "../registry.mjs";
import { RikError } from "../rik/errors.mjs";
import { acceptedKeysFor, knownKeysFor } from "../rik/keyring.mjs";
import { isRealm } from "./trust.mjs";
import { parseStrictJson } from "./strict-json.mjs";

export const PEER_GRANTS_FORMAT = "mf-peer-grants/1";
export const PEER_GRANTS_FILE = "peer-grants.json";

const GRANT_ID = /^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ROLE = /^[a-z][a-z0-9-]{1,31}$/;
const PRINCIPAL = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const TIMESTAMP_CANONICAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const MAX_TOPICS = 64;

const STORE_KEYS = ["format", "realm", "updated_at", "grants", "revokes"];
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
const GRANT_KEYS = [...GRANT_BODY_KEYS, "sig"];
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
const REVOKE_KEYS = [...REVOKE_BODY_KEYS, "sig"];
const SIG_KEYS = ["alg", "key_id", "value"];

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function hasExactKeys(object, keys) {
  if (!isObject(object)) return false;
  const allowed = new Set(keys);
  for (const key of Object.keys(object)) {
    if (!allowed.has(key)) return false;
  }
  for (const key of keys) {
    if (!Object.prototype.hasOwnProperty.call(object, key)) return false;
  }
  return true;
}

function isCanonicalTimestamp(value) {
  if (typeof value !== "string" || !TIMESTAMP_CANONICAL.test(value)) return false;
  try {
    return normalizeTimestamp(value, "timestamp") === value;
  } catch {
    return false;
  }
}

function isSafeEpoch(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

/**
 * Validate one grant record (strict keys, canonical timestamps, bounded epoch).
 * Returns an error string, or null when the record is well formed. Structural
 * validity says nothing about who signed it.
 */
export function validateGrantRecord(record) {
  if (!hasExactKeys(record, GRANT_KEYS)) return "grant_shape";
  if (record.type !== "role-grant" || record.v !== 0) return "grant_type";
  if (typeof record.grant_id !== "string" || !GRANT_ID.test(record.grant_id)) return "grant_id";
  if (!isRealm(record.from_realm) || !isRealm(record.to_realm)) return "grant_realm";
  if (record.from_realm === record.to_realm) return "grant_realm";
  if (typeof record.from_role !== "string" || !ROLE.test(record.from_role)) return "grant_role";
  if (typeof record.to_role !== "string" || !ROLE.test(record.to_role)) return "grant_role";
  if (!isSafeEpoch(record.role_epoch) || !isSafeEpoch(record.registry_epoch)) return "grant_epoch";
  if (record.from_principal !== null && (typeof record.from_principal !== "string" || !PRINCIPAL.test(record.from_principal))) {
    return "grant_principal";
  }
  if (!Array.isArray(record.topics) || record.topics.length === 0 || record.topics.length > MAX_TOPICS) {
    return "grant_topics";
  }
  const seen = new Set();
  for (const topic of record.topics) {
    if (!isValidTopic(topic) || seen.has(topic)) return "grant_topics";
    seen.add(topic);
  }
  for (const field of ["valid_from", "valid_until", "issued_at"]) {
    if (!isCanonicalTimestamp(record[field])) return "grant_timestamp";
  }
  if (record.valid_from > record.valid_until) return "grant_window";
  if (record.issued_at > record.valid_until) return "grant_window";
  if (!hasExactKeys(record.sig, SIG_KEYS)) return "grant_signature_shape";
  if (record.sig.alg !== "Ed25519") return "grant_signature_shape";
  if (typeof record.sig.key_id !== "string" || record.sig.key_id.length === 0 || record.sig.key_id.length > 128) {
    return "grant_signature_shape";
  }
  if (typeof record.sig.value !== "string" || !B64URL.test(record.sig.value)) return "grant_signature_shape";
  if (Buffer.from(record.sig.value, "base64url").length !== 64) return "grant_signature_shape";
  return null;
}

/** Validate one revoke record. */
export function validateRevokeRecord(record) {
  if (!hasExactKeys(record, REVOKE_KEYS)) return "revoke_shape";
  if (record.type !== "role-grant-revoke" || record.v !== 0) return "revoke_type";
  if (typeof record.grant_id !== "string" || !GRANT_ID.test(record.grant_id)) return "revoke_id";
  if (!isRealm(record.from_realm) || !isRealm(record.to_realm)) return "revoke_realm";
  if (typeof record.from_role !== "string" || !ROLE.test(record.from_role)) return "revoke_role";
  if (typeof record.to_role !== "string" || !ROLE.test(record.to_role)) return "revoke_role";
  if (!isCanonicalTimestamp(record.revoked_at)) return "revoke_timestamp";
  if (!hasExactKeys(record.sig, SIG_KEYS) || record.sig.alg !== "Ed25519") return "revoke_signature_shape";
  if (typeof record.sig.key_id !== "string" || record.sig.key_id.length === 0 || record.sig.key_id.length > 128) {
    return "revoke_signature_shape";
  }
  if (typeof record.sig.value !== "string" || !B64URL.test(record.sig.value)) return "revoke_signature_shape";
  if (Buffer.from(record.sig.value, "base64url").length !== 64) return "revoke_signature_shape";
  return null;
}

function signedBody(record, keys) {
  const body = {};
  for (const key of keys) body[key] = record[key];
  return body;
}

function keyMaterialFor({ rikKeyring, trust, realm, now }) {
  return {
    accepted: acceptedKeysFor({ keyring: rikKeyring, trust, realm, now }),
    known: knownKeysFor({ keyring: rikKeyring, trust, realm }),
  };
}

function signatureProblem(material, record, bodyKeys, { missingReason, retiredReason }) {
  const keyId = record && record.sig ? record.sig.key_id : undefined;
  const key = keyId === undefined ? null : material.accepted.get(keyId);
  if (!key) {
    if (keyId !== undefined && material.known.has(keyId)) return retiredReason;
    return missingReason;
  }
  const value = Buffer.from(record.sig.value, "base64url");
  if (value.length !== 64 || !Buffer.isBuffer(key.publicKey) || key.publicKey.length !== 32) {
    return missingReason;
  }
  try {
    const publicKey = crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: key.publicKey.toString("base64url") },
      format: "jwk",
    });
    return crypto.verify(null, canonicalizeBytes(signedBody(record, bodyKeys)), publicKey, value)
      ? null
      : missingReason;
  } catch {
    return missingReason;
  }
}

/**
 * Load and strictly validate the confirmed peer-grant store.
 *
 * @returns {{store: {grants: Map<string, object>, revokes: Map<string, object>} | null, error: string | null}}
 *   `error` is "missing" or "invalid"; both fail closed.
 */
export function loadPeerGrantStore(stateDir, realm) {
  const file = path.join(stateDir, PEER_GRANTS_FILE);
  let raw;
  try {
    raw = fs.readFileSync(file);
  } catch (err) {
    return { store: null, error: err && err.code === "ENOENT" ? "missing" : "invalid" };
  }
  return parsePeerGrantStore(raw, realm);
}

/**
 * Parse and strictly validate store bytes. Exported so the Node and Go fixture
 * replays both verify the same committed records.
 */
export function parsePeerGrantStore(raw, realm) {
  let store;
  try {
    store = parseStrictJson(raw, { requireObject: true });
  } catch {
    return { store: null, error: "invalid" };
  }
  if (!hasExactKeys(store, STORE_KEYS)) return { store: null, error: "invalid" };
  if (store.format !== PEER_GRANTS_FORMAT) return { store: null, error: "invalid" };
  if (store.realm !== realm) return { store: null, error: "invalid" };
  if (!isCanonicalTimestamp(store.updated_at)) return { store: null, error: "invalid" };
  if (!isObject(store.grants) || !isObject(store.revokes)) return { store: null, error: "invalid" };

  const grants = new Map();
  for (const [key, record] of Object.entries(store.grants)) {
    if (validateGrantRecord(record) !== null || record.grant_id !== key) {
      return { store: null, error: "invalid" };
    }
    grants.set(key, record);
  }
  const revokes = new Map();
  for (const [key, record] of Object.entries(store.revokes)) {
    if (validateRevokeRecord(record) !== null || record.grant_id !== key) {
      return { store: null, error: "invalid" };
    }
    revokes.set(key, record);
  }
  return { store: { grants, revokes }, error: null };
}

function deny(code, reason) {
  return { allowed: false, code, reason };
}

function revokeBindsGrant(record, revoke) {
  for (const key of ["from_realm", "to_realm", "from_role", "to_role"]) {
    if (revoke[key] !== record[key]) return false;
  }
  return true;
}

/**
 * Verify one inbound cross-realm envelope against the confirmed store.
 *
 * @param {object} opts
 * @param {object} opts.envelope         wire envelope (already signature-admitted)
 * @param {{grants: Map, revokes: Map}|null} opts.store
 * @param {"missing"|"invalid"|null} opts.storeError
 * @param {import("./trust.mjs").TrustStore} opts.trust
 * @param {string} opts.localRealm
 * @param {string} opts.now              canonical UTC timestamp
 * @param {object|null} [opts.rikKeyring] validated `mf-rik-keyring/1` document
 * @returns {{allowed: boolean, code?: string, reason?: string}|null}
 *   null means "no grant reference": the evaluator keeps its historical
 *   cross-realm default-deny reason.
 */
export function verifyInboundGrant({
  envelope,
  store,
  storeError = null,
  trust,
  localRealm,
  now,
  rikKeyring = null,
}) {
  const policy = isObject(envelope && envelope.policy) ? envelope.policy : null;
  if (policy === null) return null;
  const grantID = policy.grant_id;
  if (typeof grantID !== "string") return null;

  if (store === null) {
    return deny("E_REALM_DENIED", storeError === "invalid" ? "grant_store_invalid" : "grant_unknown");
  }
  const record = store.grants.get(grantID) ?? null;
  if (record === null) return deny("E_REALM_DENIED", "grant_unknown");

  const from = isObject(envelope.from) ? envelope.from : {};
  const to = isObject(envelope.to) ? envelope.to : {};
  const pinned = typeof from.realm === "string" ? trust.realm(from.realm) : null;
  if (pinned === null) return deny("E_REALM_DENIED", "grant_issuer_unpinned");
  let material;
  try {
    material = keyMaterialFor({ rikKeyring, trust, realm: from.realm, now });
  } catch (err) {
    if (err instanceof RikError) return deny("E_REALM_DENIED", "keyring_invalid");
    throw err;
  }

  // Sticky revoke: a valid RIK-signed revoke beats any still-valid grant. A
  // revoke record that fails validation also denies (never ignored).
  const revoke = store.revokes.get(grantID) ?? null;
  if (revoke !== null) {
    const problem = signatureProblem(material, revoke, REVOKE_BODY_KEYS, {
      missingReason: "grant_revoke_invalid",
      retiredReason: "grant_revoke_invalid",
    });
    if (!revokeBindsGrant(record, revoke) || problem !== null) {
      return deny("E_REALM_DENIED", "grant_revoke_invalid");
    }
    return deny("E_REALM_DENIED", "grant_revoked");
  }

  // Realm binding: the grant must have been issued by the envelope's realm and
  // target this realm; a record copied to another realm authorizes nothing.
  if (record.from_realm !== from.realm) return deny("E_REALM_DENIED", "grant_issuer_mismatch");
  if (record.to_realm !== localRealm || to.realm !== localRealm) {
    return deny("E_REALM_DENIED", "grant_target_mismatch");
  }
  const grantProblem = signatureProblem(material, record, GRANT_BODY_KEYS, {
    missingReason: "grant_signature_invalid",
    retiredReason: "grant_key_retired",
  });
  if (grantProblem !== null) {
    return deny("E_REALM_DENIED", grantProblem);
  }

  // Role/principal binding: the claimed sending role must be the granted role,
  // and an optional principal binding must match the authenticated sender.
  if (policy.role !== record.from_role) return deny("E_REALM_DENIED", "grant_role_mismatch");
  if (record.from_principal !== null && record.from_principal !== from.id) {
    return deny("E_REALM_DENIED", "grant_principal_mismatch");
  }
  if (to.kind !== "role" || to.id !== record.to_role) {
    return deny("E_REALM_DENIED", "grant_target_mismatch");
  }

  // Epoch binding: the sender's policy block must be at the granted role epoch
  // and must not roll the issuer registry back below grant issuance.
  if (policy.role_epoch !== record.role_epoch) {
    return deny("E_FENCE_STALE", "grant_role_epoch_stale");
  }
  if (policy.registry_epoch < record.registry_epoch) {
    return deny("E_FENCE_STALE", "grant_registry_epoch_stale");
  }

  // Topic binding: the grant's topic set is the authority. An explicit
  // topic_scope must be a subset of it; a denial never echoes the topic.
  const topic = typeof envelope.topic === "string" ? envelope.topic : "";
  if (!record.topics.includes(topic)) return deny("E_REALM_DENIED", "grant_topic_denied");
  if (Array.isArray(policy.topic_scope)) {
    for (const scoped of policy.topic_scope) {
      if (!record.topics.includes(scoped)) return deny("E_REALM_DENIED", "grant_topic_scope_denied");
    }
    if (!policy.topic_scope.includes(topic)) return deny("E_REALM_DENIED", "grant_topic_denied");
  }

  // Expiry: the grant window is independent of the envelope TTL.
  if (now < record.valid_from) return deny("E_REALM_DENIED", "grant_not_yet_valid");
  if (now > record.valid_until) return deny("E_REALM_DENIED", "grant_expired");

  return { allowed: true };
}

/**
 * Build the gate-side verifier. A missing/corrupt store is fail-closed: the
 * returned decision is a denial, never null-as-allow.
 */
export function createInboundGrantVerifier({
  stateDir,
  realm,
  trust,
  rikKeyring = null,
  now = () => new Date(),
}) {
  return function verify(envelope) {
    const at = now().toISOString();
    const { store, error } = loadPeerGrantStore(stateDir, realm);
    return verifyInboundGrant({
      envelope,
      store,
      storeError: error,
      trust,
      localRealm: realm,
      now: at,
      rikKeyring,
    });
  };
}
