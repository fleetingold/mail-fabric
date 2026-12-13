// Offline RIK-signed grant/revoke bundle import core (Node reference).
//
// The wire never carries a bundle in this slice: a bundle is a file. This module
// strictly parses `mf-rik-bundle/1`, verifies the bundle signature (JCS +
// Ed25519 over the eight body keys) and every record signature, then plans and
// applies the import against `<state-dir>/peer-grants.json`.
//
// Invariants (docs/rik-wire-design-20261213.md §5.3):
//   - I1 sticky revoke: a valid revoke can never be undone by a later grant;
//   - I2 monotonic epochs: a grant update must raise role or registry epoch;
//   - I3 whole-bundle atomicity: every check runs before one atomic store write;
//   - I4 dry-run: no store and no audit write;
//   - I7 replay: identical records are a no-op but still audited.
//
// Fail-closed: a corrupt store, an unpinned signer/issuer, a bad signature or
// any binding mismatch rejects before any write. This module never reads a
// mailbox, DSH state, a credential or a production path.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { canonicalizeBytes } from "../jcs.mjs";
import { parseStrictJson } from "../transport/strict-json.mjs";
import { isRealm, isUuidV7 } from "../transport/trust.mjs";
import {
  loadPeerGrantStore,
  validateGrantRecord,
  validateRevokeRecord,
} from "../transport/peer-grants.mjs";
import { RikError } from "./errors.mjs";
import { acceptedKeysFor, knownKeysFor } from "./keyring.mjs";

export { RikError };

export const BUNDLE_FORMAT = "mf-rik-bundle/1";
export const PEER_GRANTS_FORMAT = "mf-peer-grants/1";
export const PEER_GRANTS_FILE = "peer-grants.json";
export const PEER_GRANTS_AUDIT_FILE = "peer-grants-audit.jsonl";
export const MAX_BUNDLE_BYTES = 4 * 1024 * 1024;

const MAX_BUNDLE_RECORDS = 1024;
const DEFAULT_BUNDLE_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_BUNDLE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const TIMESTAMP_CANONICAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const BUNDLE_KEYS = [
  "format",
  "bundle_id",
  "signer_realm",
  "realm",
  "created_at",
  "expires_at",
  "grants",
  "revokes",
  "sig",
];
const BUNDLE_BODY_KEYS = BUNDLE_KEYS.slice(0, 8);
const SIG_KEYS = ["alg", "key_id", "value"];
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

function proto(reason, message) {
  return new RikError("E_PROTO", reason, message);
}

function policy(reason, message) {
  return new RikError("E_POLICY", reason, message);
}

function denied(reason, message) {
  return new RikError("E_REALM_DENIED", reason, message);
}

function fence(reason, message) {
  return new RikError("E_FENCE_STALE", reason, message);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exactKeys(object, keys) {
  if (!isObject(object)) return false;
  const actual = Object.keys(object);
  if (actual.length !== keys.length) return false;
  const allowed = new Set(keys);
  return actual.every((key) => allowed.has(key));
}

function canonicalTimestampMs(value) {
  if (typeof value !== "string" || !TIMESTAMP_CANONICAL.test(value)) return null;
  const millis = Date.parse(value);
  if (!Number.isFinite(millis)) return null;
  return new Date(millis).toISOString() === value ? millis : null;
}

function bodyOf(record, keys) {
  const body = {};
  for (const key of keys) body[key] = record[key];
  return body;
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

function keyMaterial({ rikKeyring, trust, realm, now }) {
  try {
    return {
      accepted: acceptedKeysFor({ keyring: rikKeyring, trust, realm, now }),
      known: knownKeysFor({ keyring: rikKeyring, trust, realm }),
    };
  } catch (err) {
    if (err instanceof RikError) {
      if (err.reason === "keyring_realm_unpinned") throw err;
      throw new RikError("E_UNAVAILABLE", "keyring_invalid", err.message);
    }
    throw err;
  }
}

function acceptedKey(material, keyId, { missingReason, retiredReason, label }) {
  const key = keyId === undefined ? null : material.accepted.get(keyId);
  if (key !== undefined && key !== null) return key;
  if (keyId !== undefined && material.known.has(keyId)) {
    throw denied(retiredReason, `${label} was signed by a retired RIK key`);
  }
  throw denied(missingReason, `${label} is not signed by a trusted RIK key`);
}

function recordSignatureValid(key, record, bodyKeys) {
  return verifyDetached(key.publicKey, canonicalizeBytes(bodyOf(record, bodyKeys)), record.sig.value);
}

function recordArray(root, key, maxRecords) {
  const value = root[key];
  if (!Array.isArray(value)) {
    throw proto("bundle_shape", `bundle.${key} must be an array`);
  }
  if (value.length > maxRecords) {
    throw proto(
      "bundle_too_many_records",
      `bundle.${key} has more than ${maxRecords} records`
    );
  }
  return value;
}

/**
 * Strictly parse, verify and dedupe one bundle file.
 *
 * @param {Buffer|string} raw       bundle bytes
 * @param {object} options
 * @param {string} options.localRealm  importing realm (`bundle.realm`)
 * @param {object} options.trust       TrustStore-like `{realm(name)}`
 * @param {"grant"|"revoke"|"auto"} options.kind
 * @param {string} options.now         canonical UTC timestamp
 * @param {number} [options.maxBytes]  wire limit (defaults to 4 MiB)
 * @param {number} [options.maxRecords] wire limit (defaults to 1024)
 * @param {boolean} [options.requireSignerIssuer] wire W5: reject a relay bundle
 * @param {object|null} [options.rikKeyring] validated `mf-rik-keyring/1` document
 * @returns {object} parsed bundle
 */
export function parseBundle(
  raw,
  {
    localRealm,
    trust,
    kind,
    now,
    maxBytes = MAX_BUNDLE_BYTES,
    maxRecords = MAX_BUNDLE_RECORDS,
    requireSignerIssuer = false,
    rikKeyring = null,
  }
) {
  const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
  if (bytes.length > maxBytes) {
    throw proto("bundle_too_large", `bundle is larger than ${maxBytes} bytes`);
  }
  let root;
  try {
    root = parseStrictJson(bytes, { requireObject: true });
  } catch (err) {
    throw proto("bundle_json", `bundle is not strict JSON: ${err.message}`);
  }
  if (!exactKeys(root, BUNDLE_KEYS)) {
    throw proto("bundle_shape", "bundle has unknown or missing top-level fields");
  }
  if (root.format !== BUNDLE_FORMAT) {
    throw proto("bundle_format", `bundle.format must be ${BUNDLE_FORMAT}`);
  }
  if (typeof root.bundle_id !== "string" || !root.bundle_id.startsWith("bundle-")) {
    throw proto("bundle_id", "bundle.bundle_id must be bundle-<uuidv7>");
  }
  if (!isUuidV7(root.bundle_id.slice("bundle-".length))) {
    throw proto("bundle_id", "bundle.bundle_id must be bundle-<uuidv7>");
  }
  if (!isRealm(root.signer_realm)) {
    throw proto("bundle_signer_realm", "bundle.signer_realm is not a valid realm");
  }
  if (!isRealm(root.realm)) {
    throw proto("bundle_realm", "bundle.realm is not a valid realm");
  }
  if (root.realm !== localRealm) {
    throw policy("bundle_realm_mismatch", "bundle targets another realm");
  }
  const createdMs = canonicalTimestampMs(root.created_at);
  if (createdMs === null) {
    throw proto("bundle_timestamp", "bundle.created_at is not a canonical UTC timestamp");
  }
  const expiresMs = canonicalTimestampMs(root.expires_at);
  if (expiresMs === null) {
    throw proto("bundle_timestamp", "bundle.expires_at is not a canonical UTC timestamp");
  }
  if (createdMs > expiresMs) {
    throw proto("bundle_timestamp", "bundle.created_at is after bundle.expires_at");
  }
  const nowMs = canonicalTimestampMs(now);
  if (nowMs === null) {
    throw proto("timestamp_invalid", "import time is not a canonical UTC timestamp");
  }
  if (nowMs < createdMs) {
    throw policy("bundle_not_yet_valid", "bundle.created_at is in the future");
  }
  if (nowMs > expiresMs) {
    throw policy("bundle_expired", "bundle has expired");
  }

  const grantsRaw = recordArray(root, "grants", maxRecords);
  const revokesRaw = recordArray(root, "revokes", maxRecords);
  if (grantsRaw.length + revokesRaw.length > maxRecords) {
    throw proto(
      "bundle_too_many_records",
      `bundle carries more than ${maxRecords} records`
    );
  }
  let recordKind = kind;
  if (recordKind === "auto") {
    if (grantsRaw.length > 0 && revokesRaw.length > 0) {
      throw proto("bundle_scope", "a wire bundle carries grants or revokes, never both");
    }
    recordKind = grantsRaw.length > 0 ? "grant" : "revoke";
  }
  if (recordKind === "grant" && revokesRaw.length > 0) {
    throw proto("bundle_scope", "grant import refuses a bundle that carries revokes");
  }
  if (recordKind === "revoke" && grantsRaw.length > 0) {
    throw proto("bundle_scope", "revoke import refuses a bundle that carries grants");
  }
  if (grantsRaw.length + revokesRaw.length === 0) {
    throw proto("bundle_empty", "bundle carries no records");
  }

  if (!exactKeys(root.sig, SIG_KEYS)) {
    throw proto("bundle_signature_shape", "bundle.sig must be an object");
  }
  if (root.sig.alg !== "Ed25519" || typeof root.sig.key_id !== "string" || root.sig.key_id.length === 0) {
    throw proto("bundle_signature_shape", "bundle.sig must be Ed25519 with a non-empty key_id");
  }
  if (typeof root.sig.value !== "string") {
    throw proto("bundle_signature_shape", "bundle.sig.value is required");
  }
  const keyCache = new Map();
  const keysFor = (realm) => {
    if (!keyCache.has(realm)) {
      keyCache.set(realm, keyMaterial({ rikKeyring, trust, realm, now }));
    }
    return keyCache.get(realm);
  };
  const signer = trust.realm(root.signer_realm);
  if (!signer) {
    throw denied("bundle_signer_unpinned", "bundle signer realm is not pinned in the trust store");
  }
  const signerKey = acceptedKey(keysFor(root.signer_realm), root.sig.key_id, {
    missingReason: "bundle_key_mismatch",
    retiredReason: "bundle_key_retired",
    label: "bundle signature",
  });
  if (!verifyDetached(signerKey.publicKey, canonicalizeBytes(bodyOf(root, BUNDLE_BODY_KEYS)), root.sig.value)) {
    throw denied("bundle_signature_invalid", "bundle Ed25519 signature verification failed");
  }

  const grants = [];
  const grantSeen = new Map();
  let grantDuplicates = 0;
  for (const record of grantsRaw) {
    if (!isObject(record)) throw proto("grant_invalid", "grant record must be an object");
    if (validateGrantRecord(record) !== null) {
      throw proto("grant_invalid", "grant record is invalid");
    }
    if (record.to_realm !== localRealm) {
      throw denied("grant_target_mismatch", "grant record targets another realm");
    }
    if (requireSignerIssuer && record.from_realm !== root.signer_realm) {
      throw policy(
        "bundle_relay_unsupported",
        "wire bundles require signer_realm == every record issuer"
      );
    }
    const issuer = trust.realm(record.from_realm);
    if (!issuer) {
      throw denied("grant_issuer_unpinned", "grant issuer realm is not pinned in the trust store");
    }
    const grantKey = acceptedKey(keysFor(record.from_realm), record.sig.key_id, {
      missingReason: "grant_signature_invalid",
      retiredReason: "grant_key_retired",
      label: "grant record",
    });
    if (!recordSignatureValid(grantKey, record, GRANT_BODY_KEYS)) {
      throw denied("grant_signature_invalid", "grant record Ed25519 signature verification failed");
    }
    const validUntil = canonicalTimestampMs(record.valid_until);
    if (validUntil === null) {
      throw proto("grant_invalid", "grant.valid_until is not a canonical timestamp");
    }
    if (nowMs > validUntil) {
      throw policy("grant_expired", "grant window has ended");
    }
    const canonical = canonicalizeBytes(record);
    const existing = grantSeen.get(record.grant_id);
    if (existing !== undefined) {
      if (existing.equals(canonical)) {
        grantDuplicates += 1;
        continue;
      }
      throw proto(
        "bundle_duplicate_conflict",
        "bundle carries conflicting records for one grant_id"
      );
    }
    grantSeen.set(record.grant_id, canonical);
    grants.push(record);
  }

  const revokes = [];
  const revokeSeen = new Map();
  let revokeDuplicates = 0;
  for (const record of revokesRaw) {
    if (!isObject(record)) throw proto("revoke_invalid", "revoke record must be an object");
    if (validateRevokeRecord(record) !== null) {
      throw proto("revoke_invalid", "revoke record is invalid");
    }
    if (record.to_realm !== localRealm) {
      throw denied("revoke_target_mismatch", "revoke record targets another realm");
    }
    if (requireSignerIssuer && record.from_realm !== root.signer_realm) {
      throw policy(
        "bundle_relay_unsupported",
        "wire bundles require signer_realm == every record issuer"
      );
    }
    const issuer = trust.realm(record.from_realm);
    if (!issuer) {
      throw denied("revoke_issuer_unpinned", "revoke issuer realm is not pinned in the trust store");
    }
    const revokeKey = acceptedKey(keysFor(record.from_realm), record.sig.key_id, {
      missingReason: "revoke_signature_invalid",
      retiredReason: "revoke_key_retired",
      label: "revoke record",
    });
    if (!recordSignatureValid(revokeKey, record, REVOKE_BODY_KEYS)) {
      throw denied("revoke_signature_invalid", "revoke record Ed25519 signature verification failed");
    }
    const revokedAt = canonicalTimestampMs(record.revoked_at);
    if (revokedAt === null) {
      throw proto("revoke_invalid", "revoke.revoked_at is not a canonical timestamp");
    }
    if (revokedAt > nowMs) {
      throw policy("revoke_not_yet_valid", "revoke.revoked_at is in the future");
    }
    const canonical = canonicalizeBytes(record);
    const existing = revokeSeen.get(record.grant_id);
    if (existing !== undefined) {
      if (existing.equals(canonical)) {
        revokeDuplicates += 1;
        continue;
      }
      throw proto(
        "bundle_duplicate_conflict",
        "bundle carries conflicting revoke records for one grant_id"
      );
    }
    revokeSeen.set(record.grant_id, canonical);
    revokes.push(record);
  }

  return {
    bundle_id: root.bundle_id,
    kind: recordKind,
    signer_realm: root.signer_realm,
    realm: root.realm,
    created_at: root.created_at,
    expires_at: root.expires_at,
    grants,
    revokes,
    grant_duplicates: grantDuplicates,
    revoke_duplicates: revokeDuplicates,
  };
}

function grantRevokeBinds(grant, revoke) {
  for (const key of ["from_realm", "to_realm", "from_role", "to_role"]) {
    if (grant[key] !== revoke[key]) return false;
  }
  return true;
}

function epochOf(record, key) {
  const value = record[key];
  return Number.isSafeInteger(value) ? value : 0;
}

function emptyStore() {
  return { grants: new Map(), revokes: new Map() };
}

function countsValue(counts) {
  return {
    grants_added: counts.grants_added,
    grants_updated: counts.grants_updated,
    grants_unchanged: counts.grants_unchanged,
    grants_duplicate: counts.grants_duplicate,
    revokes_added: counts.revokes_added,
    revokes_unchanged: counts.revokes_unchanged,
    revokes_duplicate: counts.revokes_duplicate,
  };
}

/**
 * Import one verified bundle into the confirmed store.
 *
 * @param {object} options
 * @param {string} options.stateDir
 * @param {string} options.realm
 * @param {object} options.trust
 * @param {"grant"|"revoke"|"auto"} options.kind
 * @param {Buffer|string} options.raw
 * @param {string} options.now
 * @param {boolean} [options.dryRun]
 * @param {object|null} [options.rikKeyring]
 */
export function importBundle({ stateDir, realm, trust, kind, raw, now, dryRun = false, rikKeyring = null }) {
  const planned = planBundle({ stateDir, realm, trust, kind, raw, now, rikKeyring });
  const { bundle, store, counts, plan, changed } = planned;
  if (!dryRun) {
    if (changed) {
      savePeerGrantStore(stateDir, realm, store, now);
    }
    appendAudit(stateDir, {
      at: now,
      op: bundle.kind === "grant" ? "peer-grants.grant-import" : "peer-grants.revoke-import",
      realm,
      bundle_id: bundle.bundle_id,
      signer_realm: bundle.signer_realm,
      bundle_created_at: bundle.created_at,
      bundle_expires_at: bundle.expires_at,
      dry_run: false,
      changed,
      counts: countsValue(counts),
      records: plan,
    });
  }

  return {
    ok: true,
    dry_run: dryRun,
    applied: changed && !dryRun,
    changed,
    bundle_id: bundle.bundle_id,
    signer_realm: bundle.signer_realm,
    realm: bundle.realm,
    created_at: bundle.created_at,
    expires_at: bundle.expires_at,
    counts: countsValue(counts),
    records: plan,
  };
}

/**
 * Parse and verify a bundle, then plan the import against the confirmed store
 * without writing anything. The wire observe path uses exactly this plan; the
 * offline CLI import applies it.
 *
 * Returns `{bundle, store, counts, plan, changed}`; `changed` is true when the
 * plan would add or update at least one record.
 */
export function planBundle({
  stateDir,
  realm,
  trust,
  kind,
  raw,
  now,
  maxBytes = MAX_BUNDLE_BYTES,
  maxRecords = MAX_BUNDLE_RECORDS,
  requireSignerIssuer = false,
  parsedBundle = null,
  rikKeyring = null,
}) {
  const bundle =
    parsedBundle ??
    parseBundle(raw, {
      localRealm: realm,
      trust,
      kind,
      now,
      maxBytes,
      maxRecords,
      requireSignerIssuer,
      rikKeyring,
    });
  const loaded = loadPeerGrantStore(stateDir, realm);
  let store;
  if (loaded.store !== null) {
    store = loaded.store;
  } else if (loaded.error === "missing") {
    store = emptyStore();
  } else {
    throw policy("peer_grant_store_invalid", "peer grant store exists but is invalid");
  }

  const counts = {
    grants_added: 0,
    grants_updated: 0,
    grants_unchanged: 0,
    grants_duplicate: bundle.grant_duplicates,
    revokes_added: 0,
    revokes_unchanged: 0,
    revokes_duplicate: bundle.revoke_duplicates,
  };
  const plan = [];

  for (const record of bundle.grants) {
    const grantId = record.grant_id;
    const revoked = store.revokes.has(grantId);
    const existingRevoke = store.revokes.get(grantId);
    if (existingRevoke !== undefined && !grantRevokeBinds(record, existingRevoke)) {
      throw policy(
        "grant_revoke_binding_mismatch",
        "grant record does not bind the revoke already on file"
      );
    }
    let action;
    const existing = store.grants.get(grantId);
    if (existing === undefined) {
      counts.grants_added += 1;
      action = "add";
    } else {
      const existingBytes = canonicalizeBytes(existing);
      const incomingBytes = canonicalizeBytes(record);
      if (existingBytes.equals(incomingBytes)) {
        counts.grants_unchanged += 1;
        action = "unchanged";
      } else {
        const existingRole = epochOf(existing, "role_epoch");
        const existingRegistry = epochOf(existing, "registry_epoch");
        const incomingRole = epochOf(record, "role_epoch");
        const incomingRegistry = epochOf(record, "registry_epoch");
        if (incomingRole < existingRole || incomingRegistry < existingRegistry) {
          throw fence(
            "grant_epoch_rollback",
            "incoming grant would roll a role/registry epoch back"
          );
        }
        if (incomingRole === existingRole && incomingRegistry === existingRegistry) {
          throw fence(
            "grant_epoch_conflict",
            "a changed grant needs a higher role or registry epoch"
          );
        }
        counts.grants_updated += 1;
        action = "update";
      }
    }
    if (action !== "unchanged") store.grants.set(grantId, record);
    plan.push({ kind: "grant", grant_id: grantId, action, revoked });
  }

  for (const record of bundle.revokes) {
    const grantId = record.grant_id;
    const existingGrant = store.grants.get(grantId);
    if (existingGrant !== undefined && !grantRevokeBinds(existingGrant, record)) {
      throw policy(
        "revoke_binding_mismatch",
        "revoke record does not bind the confirmed grant"
      );
    }
    let action;
    const existing = store.revokes.get(grantId);
    if (existing === undefined) {
      counts.revokes_added += 1;
      action = "add";
    } else {
      const existingBytes = canonicalizeBytes(existing);
      const incomingBytes = canonicalizeBytes(record);
      if (
        existingBytes.equals(incomingBytes) ||
        (grantRevokeBinds(existing, record) && grantRevokeBinds(record, existing))
      ) {
        counts.revokes_unchanged += 1;
        action = "unchanged";
      } else {
        throw policy(
          "revoke_conflict",
          "a different revoke is already on file for this grant"
        );
      }
    }
    if (action !== "unchanged") store.revokes.set(grantId, record);
    plan.push({ kind: "revoke", grant_id: grantId, action });
  }

  const changed = counts.grants_added + counts.grants_updated + counts.revokes_added > 0;
  return { bundle, store, counts, plan, changed };
}

/** SHA-256 (hex) of a record's canonical JCS bytes. */
export function recordDigest(record) {
  return crypto.createHash("sha256").update(canonicalizeBytes(record)).digest("hex");
}

/**
 * State digest used by `mf-rik-sync/1` (design §4):
 * sha256(JCS({grants:[{grant_id,role_epoch,registry_epoch,sha256(record)}...],
 *              revokes:[{grant_id,sha256(record)}...]})) with grant_id ordering.
 */
export function storeStateDigest(store) {
  const grants = [...store.grants.values()]
    .sort((left, right) => (left.grant_id < right.grant_id ? -1 : left.grant_id > right.grant_id ? 1 : 0))
    .map((record) => ({
      grant_id: record.grant_id,
      role_epoch: record.role_epoch,
      registry_epoch: record.registry_epoch,
      sha256: recordDigest(record),
    }));
  const revokes = [...store.revokes.values()]
    .sort((left, right) => (left.grant_id < right.grant_id ? -1 : left.grant_id > right.grant_id ? 1 : 0))
    .map((record) => ({ grant_id: record.grant_id, sha256: recordDigest(record) }));
  const digest = crypto
    .createHash("sha256")
    .update(canonicalizeBytes({ grants, revokes }))
    .digest("hex");
  return `sha256:${digest}`;
}

/** Compute the state digest of the on-disk store; a missing store is empty. */
export function storeStateDigestAt(stateDir, realm) {
  const loaded = loadPeerGrantStore(stateDir, realm);
  if (loaded.store !== null) return storeStateDigest(loaded.store);
  if (loaded.error === "missing") return storeStateDigest(emptyStore());
  throw new RikError("E_UNAVAILABLE", "peer_grant_store_invalid", "peer grant store is invalid");
}


// ---------------------------------------------------------------------------
// Deterministic, atomic state writers
// ---------------------------------------------------------------------------

/**
 * Recursively sort object keys. Rust's `serde_json::Map` is a `BTreeMap`, so
 * sorting here makes the Node store/bundle/audit bytes match Rust exactly.
 */
export function sortValue(value) {
  if (Array.isArray(value)) return value.map(sortValue);
  if (isObject(value)) {
    const ordered = {};
    for (const key of Object.keys(value).sort()) ordered[key] = sortValue(value[key]);
    return ordered;
  }
  return value;
}

function fsyncDirectory(directory) {
  let fd;
  try {
    fd = fs.openSync(directory, "r");
    fs.fsyncSync(fd);
  } catch {
    // Directory fsync is best effort on platforms that do not support it.
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Atomically write a file: same-directory temp, 0600, fsync, rename, dir fsync.
 * A failed write removes the temp file and never touches the destination.
 */
export function writeFileAtomic(file, bytes, { reason = "bundle_write_failed" } = {}) {
  const target = path.resolve(file);
  const directory = path.dirname(target);
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const temp = `${target}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  let fd;
  try {
    fd = fs.openSync(temp, "wx", 0o600);
    fs.writeFileSync(fd, bytes);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temp, target);
    fsyncDirectory(directory);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(temp);
    } catch {
      // temp may not exist
    }
    throw new RikError("E_UNAVAILABLE", reason, `cannot write ${target}: ${err.message}`);
  }
}

/** Strictly validate and atomically persist the confirmed peer-grant store. */
export function savePeerGrantStore(stateDir, realm, store, updatedAt) {
  if (!isRealm(realm)) {
    throw policy("peer_grant_store_invalid", "peer grant store realm is invalid");
  }
  if (canonicalTimestampMs(updatedAt) === null) {
    throw policy("peer_grant_store_invalid", "peer grant store updated_at is not canonical");
  }
  const grants = {};
  for (const [key, record] of store.grants) {
    if (validateGrantRecord(record) !== null || record.grant_id !== key) {
      throw policy("peer_grant_store_invalid", "peer grant store contains an invalid grant");
    }
    grants[key] = record;
  }
  const revokes = {};
  for (const [key, record] of store.revokes) {
    if (validateRevokeRecord(record) !== null || record.grant_id !== key) {
      throw policy("peer_grant_store_invalid", "peer grant store contains an invalid revoke");
    }
    revokes[key] = record;
  }
  const document = sortValue({
    format: PEER_GRANTS_FORMAT,
    realm,
    updated_at: updatedAt,
    grants,
    revokes,
  });
  const text = `${JSON.stringify(document, null, 2)}\n`;
  writeFileAtomic(path.join(stateDir, PEER_GRANTS_FILE), text, {
    reason: "peer_grant_store_write_failed",
  });
}

/** Append one audit line (compact, sorted) and fsync it. */
export function appendAudit(stateDir, entry) {
  fs.mkdirSync(path.resolve(stateDir), { recursive: true, mode: 0o700 });
  const file = path.join(stateDir, PEER_GRANTS_AUDIT_FILE);
  const line = `${JSON.stringify(sortValue(entry))}\n`;
  let fd;
  try {
    fd = fs.openSync(file, "a", 0o600);
    fs.writeFileSync(fd, line);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    throw new RikError("E_UNAVAILABLE", "audit_write_failed", `cannot append audit line: ${err.message}`);
  }
}

/** Build the signed bundle body helper shared with the issuer module. */
export function signRecord(key, body) {
  return {
    ...body,
    sig: {
      alg: "Ed25519",
      key_id: key.keyId,
      value: crypto.sign(null, canonicalizeBytes(body), key.privateKey).toString("base64url"),
    },
  };
}

/** Sign and serialize one `mf-rik-bundle/1` document (bytes returned). */
export function signBundle({ key, signerRealm, targetRealm, now, expiresAt, bundleId, grants, revokes }) {
  const body = {
    format: BUNDLE_FORMAT,
    bundle_id: bundleId,
    signer_realm: signerRealm,
    realm: targetRealm,
    created_at: now,
    expires_at: expiresAt,
    grants,
    revokes,
  };
  const document = {
    ...body,
    sig: {
      alg: "Ed25519",
      key_id: key.keyId,
      value: crypto.sign(null, canonicalizeBytes(body), key.privateKey).toString("base64url"),
    },
  };
  const bytes = Buffer.from(`${JSON.stringify(sortValue(document), null, 2)}\n`, "utf8");
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  return { bytes, sha256 };
}

export { DEFAULT_BUNDLE_TTL_MS, MAX_BUNDLE_TTL_MS };
