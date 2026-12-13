// RIK key rotation records and the per-realm rotation keyring.
//
// Anchoring model (docs/rik-revoke-rotation-20261214.md §2):
//   - the trust file pins the ROOT RIK of each peer realm; it is never
//     rewritten by this slice;
//   - `mf-rik-rotation/1` is a JCS + Ed25519 statement signed by BOTH the old
//     and the new key, proving continuity;
//   - `mf-rik-keyring/1` is a sidecar that chains those records from the trust
//     pin and names the active key;
//   - a retired key stays accepted for the overlap window of the rotation that
//     retired it, then fails closed (`*_key_retired`);
//   - rollback is just the reverse rotation: history is appended, never
//     truncated, and the keyring can rotate forward again.
//
// This module holds public keys and rotation records only. It never holds a
// private key, never reads a mailbox/DSH/production path, and never writes the
// trust file or the confirmed peer-grant store.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { canonicalizeBytes } from "../jcs.mjs";
import { parseStrictJson } from "../transport/strict-json.mjs";
import {
  decodeBase64Url,
  fingerprintOfPublicKey,
  isRealm,
} from "../transport/trust.mjs";
import { RikError } from "./errors.mjs";

export const KEYRING_FORMAT = "mf-rik-keyring/1";
export const ROTATION_FORMAT = "mf-rik-rotation/1";
export const KEYRING_FILE = "rik-keyring.json";

export const MIN_OVERLAP_MS = 60 * 60 * 1000;
export const MAX_OVERLAP_MS = 30 * 24 * 60 * 60 * 1000;
export const DEFAULT_OVERLAP_MS = 7 * 24 * 60 * 60 * 1000;
const CLOCK_SKEW_MS = 5 * 60 * 1000;
const MAX_ROTATIONS = 1024;

const TIMESTAMP_CANONICAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const FINGERPRINT = /^SHA256:[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;

const KEYRING_KEYS = ["format", "v", "realms", "updated_at"];
const REALM_KEYS = ["root_key_id", "active_key_id", "keys", "rotations"];
const KEY_KEYS = ["rik_pub", "rik_fingerprint"];
const ROTATION_KEYS = [
  "format",
  "v",
  "realm",
  "old_key_id",
  "old_pub",
  "old_fingerprint",
  "new_key_id",
  "new_pub",
  "new_fingerprint",
  "rotated_at",
  "overlap_until",
  "sig_old",
  "sig_new",
];
const ROTATION_BODY_KEYS = ROTATION_KEYS.slice(0, 11);
const SIG_KEYS = ["alg", "key_id", "value"];

function proto(reason, message) {
  return new RikError("E_PROTO", reason, message);
}

function denied(reason, message) {
  return new RikError("E_REALM_DENIED", reason, message);
}

function policy(reason, message) {
  return new RikError("E_POLICY", reason, message);
}

function unavailable(reason, message) {
  return new RikError("E_UNAVAILABLE", reason, message);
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

function canonicalMs(value) {
  if (typeof value !== "string" || !TIMESTAMP_CANONICAL.test(value)) return null;
  const millis = Date.parse(value);
  if (!Number.isFinite(millis)) return null;
  return new Date(millis).toISOString() === value ? millis : null;
}

function canonicalTimestamp(value, label) {
  if (canonicalMs(value) === null) throw proto("timestamp_invalid", `${label} is not a canonical UTC timestamp`);
  return value;
}

function validKeyId(value) {
  return typeof value === "string" && value.length > 0 && value.length <= 128;
}

function publicKeyOf(text, label) {
  try {
    return decodeBase64Url(text, 32, label);
  } catch (err) {
    throw proto("rotation_key_invalid", err.message);
  }
}

function fingerprintMatches(publicKey, fingerprint, label) {
  if (typeof fingerprint !== "string" || !FINGERPRINT.test(fingerprint)) {
    throw proto("rotation_key_invalid", `${label} is not a SHA256 fingerprint`);
  }
  const actual = fingerprintOfPublicKey(publicKey);
  if (actual !== fingerprint) {
    throw proto("rotation_key_invalid", `${label} does not match the public key (${actual})`);
  }
}

function signDetached(privateKey, message) {
  return crypto.sign(null, message, privateKey).toString("base64url");
}

function verifyDetached(publicKey, message, signature) {
  try {
    return crypto.verify(
      null,
      message,
      crypto.createPublicKey({
        key: { kty: "OKP", crv: "Ed25519", x: publicKey.toString("base64url") },
        format: "jwk",
      }),
      Buffer.from(signature, "base64url")
    );
  } catch {
    return false;
  }
}

function rotationBody(record) {
  const body = {};
  for (const key of ROTATION_BODY_KEYS) body[key] = record[key];
  return body;
}

function validateRotationSignature(sig, expectedKeyId, message, publicKey, label) {
  if (!exactKeys(sig, SIG_KEYS) || sig.alg !== "Ed25519") {
    throw proto("rotation_signature_invalid", `${label} must be Ed25519`);
  }
  if (sig.key_id !== expectedKeyId) {
    throw proto("rotation_signature_invalid", `${label}.key_id must equal ${expectedKeyId}`);
  }
  if (typeof sig.value !== "string" || !B64URL.test(sig.value)) {
    throw proto("rotation_signature_invalid", `${label}.value is not base64url`);
  }
  if (Buffer.from(sig.value, "base64url").length !== 64) {
    throw proto("rotation_signature_invalid", `${label}.value is not a 64-byte signature`);
  }
  if (!verifyDetached(publicKey, message, sig.value)) {
    throw denied("rotation_signature_invalid", `${label} Ed25519 verification failed`);
  }
}

/**
 * Strictly validate one `mf-rik-rotation/1` record, including both signatures.
 *
 * @param {object} record
 * @param {{now?: string, verify?: boolean}} [options]
 */
export function parseRotation(record, { now = null, verify = true } = {}) {
  if (!exactKeys(record, ROTATION_KEYS)) {
    throw proto("rotation_shape", "rotation record has unknown or missing fields");
  }
  if (record.format !== ROTATION_FORMAT) {
    throw proto("rotation_format", `rotation.format must be ${ROTATION_FORMAT}`);
  }
  if (record.v !== 0) throw proto("rotation_version", "rotation.v must be 0");
  if (!isRealm(record.realm)) throw proto("rotation_realm", "rotation.realm is invalid");
  if (!validKeyId(record.old_key_id) || !validKeyId(record.new_key_id)) {
    throw proto("rotation_key_invalid", "rotation key ids must be 1..=128 characters");
  }
  if (record.old_key_id === record.new_key_id) {
    throw proto("rotation_key_same", "a rotation must change the key id");
  }
  const oldPub = publicKeyOf(record.old_pub, "rotation.old_pub");
  const newPub = publicKeyOf(record.new_pub, "rotation.new_pub");
  fingerprintMatches(oldPub, record.old_fingerprint, "rotation.old_fingerprint");
  fingerprintMatches(newPub, record.new_fingerprint, "rotation.new_fingerprint");
  if (oldPub.equals(newPub)) {
    throw proto("rotation_key_same", "a rotation must change the public key");
  }
  const rotatedMs = canonicalMs(record.rotated_at);
  const untilMs = canonicalMs(record.overlap_until);
  if (rotatedMs === null || untilMs === null) {
    throw proto("rotation_timestamp", "rotation timestamps are not canonical UTC");
  }
  if (rotatedMs > untilMs) {
    throw proto("rotation_timestamp", "rotation.rotated_at is after overlap_until");
  }
  const overlap = untilMs - rotatedMs;
  if (overlap < MIN_OVERLAP_MS || overlap > MAX_OVERLAP_MS) {
    throw proto("rotation_timestamp", "rotation overlap must be between 1 hour and 30 days");
  }
  if (now !== null) {
    const nowMs = canonicalMs(now);
    if (nowMs === null) throw proto("timestamp_invalid", "rotation check time is not canonical");
    if (rotatedMs > nowMs + CLOCK_SKEW_MS) {
      throw policy("rotation_not_yet_valid", "rotation.rotated_at is in the future");
    }
  }
  if (verify) {
    const message = canonicalizeBytes(rotationBody(record));
    validateRotationSignature(record.sig_old, record.old_key_id, message, oldPub, "rotation.sig_old");
    validateRotationSignature(record.sig_new, record.new_key_id, message, newPub, "rotation.sig_new");
  }
  return {
    format: ROTATION_FORMAT,
    v: 0,
    realm: record.realm,
    old_key_id: record.old_key_id,
    old_pub: record.old_pub,
    old_fingerprint: record.old_fingerprint,
    new_key_id: record.new_key_id,
    new_pub: record.new_pub,
    new_fingerprint: record.new_fingerprint,
    rotated_at: record.rotated_at,
    overlap_until: record.overlap_until,
    sig_old: record.sig_old,
    sig_new: record.sig_new,
  };
}

function keyEntryFromPublic(publicKey, fingerprint) {
  return {
    rik_pub: publicKey.toString("base64url"),
    rik_fingerprint: fingerprint,
  };
}

function validateKeyEntry(entry, label) {
  if (!exactKeys(entry, KEY_KEYS)) {
    throw proto("keyring_key_shape", `${label} has unknown or missing fields`);
  }
  const publicKey = publicKeyOf(entry.rik_pub, `${label}.rik_pub`);
  fingerprintMatches(publicKey, entry.rik_fingerprint, `${label}.rik_fingerprint`);
  return publicKey;
}

function trustPin(trust, realm) {
  const pinned = trust.realm(realm);
  if (!pinned) throw denied("keyring_realm_unpinned", `realm ${realm} is not pinned in the trust store`);
  return pinned;
}

function samePublicKey(text, publicKey) {
  try {
    return decodeBase64Url(text, 32, "key").equals(publicKey);
  } catch {
    return false;
  }
}

/**
 * Validate one realm entry of `mf-rik-keyring/1` against the trust root.
 *
 * @returns {{rootKeyId:string, activeKeyId:string, keys:Map, rotations:object[], updatedAt:string}}
 */
function validateRealmEntry(realm, entry, trust, now) {
  if (!exactKeys(entry, REALM_KEYS)) {
    throw proto("keyring_realm_shape", `keyring.realms.${realm} has unknown or missing fields`);
  }
  if (!validKeyId(entry.root_key_id) || !validKeyId(entry.active_key_id)) {
    throw proto("keyring_realm_shape", `keyring.realms.${realm} key ids are invalid`);
  }
  if (!isObject(entry.keys) || Object.keys(entry.keys).length === 0) {
    throw proto("keyring_realm_shape", `keyring.realms.${realm}.keys must be a non-empty object`);
  }
  if (!Array.isArray(entry.rotations) || entry.rotations.length > MAX_ROTATIONS) {
    throw proto("keyring_realm_shape", `keyring.realms.${realm}.rotations must be an array`);
  }

  const pinned = trustPin(trust, realm);
  const keys = new Map();
  for (const [keyId, keyEntry] of Object.entries(entry.keys)) {
    if (!validKeyId(keyId)) throw proto("keyring_key_invalid", "keyring key id is invalid");
    keys.set(keyId, { keyId, publicKey: validateKeyEntry(keyEntry, `keyring.realms.${realm}.keys.${keyId}`), ...keyEntry });
  }
  const rootKey = keys.get(entry.root_key_id);
  if (!rootKey) throw proto("keyring_root_missing", "the root key is missing from the keyring");
  if (entry.root_key_id !== pinned.rikKeyId || !rootKey.publicKey.equals(pinned.rikPub)) {
    throw denied("keyring_pin_mismatch", "keyring root does not match the trust-pinned RIK");
  }
  if (rootKey.rik_fingerprint !== pinned.rikFingerprint) {
    throw denied("keyring_pin_mismatch", "keyring root fingerprint does not match the trust pin");
  }

  const rotations = [];
  let previousKeyId = entry.root_key_id;
  let previousMs = null;
  for (const raw of entry.rotations) {
    const rotation = parseRotation(raw, { now, verify: true });
    if (rotation.realm !== realm) {
      throw proto("keyring_rotation_realm", "a rotation record targets another realm");
    }
    if (rotation.old_key_id !== previousKeyId) {
      throw denied("keyring_chain_broken", "rotation chain does not continue from the previous key");
    }
    const oldKey = keys.get(rotation.old_key_id);
    const newKey = keys.get(rotation.new_key_id);
    if (!oldKey || !newKey) {
      throw proto("keyring_chain_broken", "a rotation references a key missing from the keyring");
    }
    if (!samePublicKey(rotation.old_pub, oldKey.publicKey) || !samePublicKey(rotation.new_pub, newKey.publicKey)) {
      throw proto("keyring_chain_broken", "a rotation public key does not match the keyring entry");
    }
    if (rotation.old_fingerprint !== oldKey.rik_fingerprint || rotation.new_fingerprint !== newKey.rik_fingerprint) {
      throw proto("keyring_chain_broken", "a rotation fingerprint does not match the keyring entry");
    }
    const rotatedMs = canonicalMs(rotation.rotated_at);
    if (previousMs !== null && rotatedMs < previousMs) {
      throw proto("keyring_chain_order", "rotation history is not monotonic");
    }
    previousMs = rotatedMs;
    previousKeyId = rotation.new_key_id;
    rotations.push(rotation);
  }

  if (entry.active_key_id !== previousKeyId) {
    throw denied("keyring_active_mismatch", "active_key_id must equal the last rotation target");
  }

  const expected = new Set([entry.root_key_id]);
  for (const rotation of rotations) expected.add(rotation.new_key_id);
  if (expected.size !== keys.size) {
    throw proto("keyring_key_unused", "keyring contains a key not linked by the rotation history");
  }
  for (const keyId of keys.keys()) {
    if (!expected.has(keyId)) throw proto("keyring_key_unused", "keyring contains an unlinked key");
  }
  return {
    rootKeyId: entry.root_key_id,
    activeKeyId: entry.active_key_id,
    keys,
    rotations,
  };
}

/** Parse and validate one `mf-rik-keyring/1` document against a trust store. */
export function parseKeyring(raw, { trust, now }) {
  let root;
  try {
    if (Buffer.isBuffer(raw)) {
      root = parseStrictJson(raw, { requireObject: true });
    } else if (typeof raw === "string") {
      root = parseStrictJson(Buffer.from(raw), { requireObject: true });
    } else {
      root = raw;
    }
  } catch (err) {
    throw proto("keyring_json", `keyring is not strict JSON: ${err.message}`);
  }
  if (!exactKeys(root, KEYRING_KEYS)) {
    throw proto("keyring_shape", "keyring has unknown or missing fields");
  }
  if (root.format !== KEYRING_FORMAT) {
    throw proto("keyring_format", `keyring.format must be ${KEYRING_FORMAT}`);
  }
  if (root.v !== 0) throw proto("keyring_version", "keyring.v must be 0");
  if (!isObject(root.realms)) throw proto("keyring_shape", "keyring.realms must be an object");
  const updatedAt = canonicalTimestamp(root.updated_at, "keyring.updated_at");
  const realms = new Map();
  let latest = null;
  for (const [realm, entry] of Object.entries(root.realms)) {
    if (!isRealm(realm)) throw proto("keyring_realm", "keyring realm is invalid");
    const validated = validateRealmEntry(realm, entry, trust, now);
    realms.set(realm, validated);
    const last = validated.rotations.at(-1);
    if (last && (latest === null || canonicalMs(last.rotated_at) > latest)) latest = canonicalMs(last.rotated_at);
  }
  if (latest !== null && canonicalMs(updatedAt) < latest) {
    throw proto("keyring_timestamp", "keyring.updated_at predates its last rotation");
  }
  return { format: KEYRING_FORMAT, v: 0, realms, updatedAt, document: root };
}

/** Load and validate a keyring file. Missing/corrupt files fail closed. */
export function loadKeyringFile(file, { trust, now }) {
  let raw;
  try {
    raw = fs.readFileSync(file);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      throw unavailable("keyring_missing", `keyring file does not exist: ${file}`);
    }
    throw unavailable("keyring_unreadable", `cannot read keyring file: ${err.message}`);
  }
  return parseKeyring(raw, { trust, now });
}

/** Load a keyring file if it exists; `null` when it does not. */
export function loadKeyringIfExists(file, { trust, now }) {
  try {
    return loadKeyringFile(file, { trust, now });
  } catch (err) {
    if (err instanceof RikError && err.reason === "keyring_missing") return null;
    throw err;
  }
}

/**
 * Accepted signing keys for one realm at `now`. With no keyring (or no entry
 * for this realm) this is exactly the trust-pinned key, preserving M1.2.
 *
 * @returns {Map<string, {keyId:string, publicKey:Buffer, active:boolean, acceptedUntil:string|null}>}
 */
export function acceptedKeysFor({ keyring = null, trust, realm, now }) {
  const pinned = trustPin(trust, realm);
  const entry = keyring === null ? null : keyring.realms.get(realm) ?? null;
  if (entry === null) {
    return new Map([
      [pinned.rikKeyId, { keyId: pinned.rikKeyId, publicKey: pinned.rikPub, active: true, acceptedUntil: null }],
    ]);
  }
  if (entry.rootKeyId !== pinned.rikKeyId) {
    throw denied("keyring_pin_mismatch", "keyring root does not match the trust-pinned RIK");
  }
  const nowMs = canonicalMs(now);
  if (nowMs === null) throw proto("timestamp_invalid", "keyring check time is not canonical");
  const retiredUntil = new Map();
  for (const rotation of entry.rotations) {
    retiredUntil.set(rotation.old_key_id, rotation.overlap_until);
  }
  const accepted = new Map();
  for (const [keyId, key] of entry.keys) {
    if (keyId === entry.activeKeyId) {
      accepted.set(keyId, { keyId, publicKey: key.publicKey, active: true, acceptedUntil: null });
      continue;
    }
    const until = retiredUntil.get(keyId);
    if (until !== undefined && nowMs <= canonicalMs(until)) {
      accepted.set(keyId, { keyId, publicKey: key.publicKey, active: false, acceptedUntil: until });
    }
  }
  return accepted;
}

/** Every key the keyring knows for a realm (accepted or retired), minus the trust pin. */
export function knownKeysFor({ keyring = null, trust, realm }) {
  const pinned = trustPin(trust, realm);
  const known = new Map([
    [pinned.rikKeyId, { keyId: pinned.rikKeyId, publicKey: pinned.rikPub }],
  ]);
  const entry = keyring === null ? null : keyring.realms.get(realm) ?? null;
  if (entry !== null) {
    for (const [keyId, key] of entry.keys) {
      known.set(keyId, { keyId, publicKey: key.publicKey });
    }
  }
  return known;
}

/** Return the key intended to sign new records for a realm. */
export function activeKeyIdFor({ keyring = null, trust, realm }) {
  const pinned = trustPin(trust, realm);
  const entry = keyring === null ? null : keyring.realms.get(realm) ?? null;
  return entry === null ? pinned.rikKeyId : entry.activeKeyId;
}

/** Build a dual-signed `mf-rik-rotation/1` record. */
export function buildRotation({ realm, oldKey, newKey, rotatedAt, overlapUntil }) {
  if (!isRealm(realm)) throw proto("rotation_realm", "rotation realm is invalid");
  if (oldKey.keyId === newKey.keyId) throw proto("rotation_key_same", "old and new key ids are equal");
  if (oldKey.publicKey.equals(newKey.publicKey)) {
    throw proto("rotation_key_same", "old and new public keys are equal");
  }
  const rotated = canonicalTimestamp(rotatedAt, "rotated_at");
  const until = canonicalTimestamp(overlapUntil, "overlap_until");
  const rotatedMs = canonicalMs(rotated);
  const untilMs = canonicalMs(until);
  if (untilMs <= rotatedMs) throw proto("rotation_timestamp", "overlap_until must be after rotated_at");
  const overlap = untilMs - rotatedMs;
  if (overlap < MIN_OVERLAP_MS || overlap > MAX_OVERLAP_MS) {
    throw proto("rotation_timestamp", "rotation overlap must be between 1 hour and 30 days");
  }
  const body = {
    format: ROTATION_FORMAT,
    v: 0,
    realm,
    old_key_id: oldKey.keyId,
    old_pub: oldKey.publicKey.toString("base64url"),
    old_fingerprint: fingerprintOfPublicKey(oldKey.publicKey),
    new_key_id: newKey.keyId,
    new_pub: newKey.publicKey.toString("base64url"),
    new_fingerprint: fingerprintOfPublicKey(newKey.publicKey),
    rotated_at: rotated,
    overlap_until: until,
  };
  const message = canonicalizeBytes(body);
  return {
    ...body,
    sig_old: {
      alg: "Ed25519",
      key_id: oldKey.keyId,
      value: signDetached(oldKey.privateKey, message),
    },
    sig_new: {
      alg: "Ed25519",
      key_id: newKey.keyId,
      value: signDetached(newKey.privateKey, message),
    },
  };
}

/** Create an empty keyring document anchored at the trust pin. */
export function createKeyring({ trust, realm, now }) {
  const pinned = trustPin(trust, realm);
  canonicalTimestamp(now, "keyring.updated_at");
  return {
    format: KEYRING_FORMAT,
    v: 0,
    realms: {
      [realm]: {
        root_key_id: pinned.rikKeyId,
        active_key_id: pinned.rikKeyId,
        keys: {
          [pinned.rikKeyId]: keyEntryFromPublic(pinned.rikPub, pinned.rikFingerprint),
        },
        rotations: [],
      },
    },
    updated_at: now,
  };
}

function cloneDocument(document) {
  return structuredClone(document);
}

/** Accept either a raw keyring document or a parsed keyring (`{document}`). */
function keyringDocument(value) {
  if (value === null || value === undefined) return null;
  return value.document ?? value;
}

/**
 * Append one old->new rotation and switch the active key.
 * The keyring document is returned; the caller persists it.
 */
export function rotateKeyring({ document, trust, realm, oldKey, newKey, now, overlapUntil }) {
  const rotatedAt = canonicalTimestamp(now, "rotated_at");
  const next = document === null || document === undefined
    ? createKeyring({ trust, realm, now: rotatedAt })
    : cloneDocument(keyringDocument(document));
  if (!next.realms || typeof next.realms !== "object") {
    throw proto("keyring_shape", "keyring.realms must be an object");
  }
  let rawEntry = next.realms[realm];
  if (rawEntry === undefined) {
    const created = createKeyring({ trust, realm, now: rotatedAt });
    rawEntry = created.realms[realm];
  }
  // Validate the current chain against the trust root before extending it.
  const validated = validateRealmEntry(realm, rawEntry, trust, rotatedAt);
  if (validated.activeKeyId !== oldKey.keyId) {
    throw denied("rotation_old_key_mismatch", "the old key is not the active key in the keyring");
  }
  const oldEntry = validated.keys.get(oldKey.keyId);
  if (!oldEntry || !oldEntry.publicKey.equals(oldKey.publicKey)) {
    throw denied("rotation_old_key_mismatch", "the old key seed does not match the keyring entry");
  }
  if (validated.keys.has(newKey.keyId)) {
    throw policy("rotation_key_exists", "the new key id is already present; use rollback to re-activate a prior key");
  }
  const rotation = buildRotation({ realm, oldKey, newKey, rotatedAt, overlapUntil });
  rawEntry = cloneDocument(rawEntry);
  rawEntry.keys[newKey.keyId] = keyEntryFromPublic(
    newKey.publicKey,
    fingerprintOfPublicKey(newKey.publicKey)
  );
  rawEntry.rotations.push(rotation);
  rawEntry.active_key_id = newKey.keyId;
  next.realms[realm] = rawEntry;
  next.updated_at = rotatedAt;
  // Full re-validation catches a forged/inconsistent extension.
  parseKeyring(next, { trust, now: rotatedAt });
  return { document: next, rotation };
}

/**
 * Append a reverse rotation (current -> target) and switch the active key back.
 * The target must already be part of the validated chain.
 */
export function rollbackKeyring({ document, trust, realm, currentKey, targetKey, now, overlapUntil }) {
  const rotatedAt = canonicalTimestamp(now, "rotated_at");
  if (document === null || document === undefined) throw proto("keyring_missing", "rollback requires an existing keyring");
  const next = cloneDocument(keyringDocument(document));
  let rawEntry = next.realms[realm];
  if (!rawEntry) throw proto("keyring_missing", "rollback requires an existing realm entry");
  const validated = validateRealmEntry(realm, rawEntry, trust, rotatedAt);
  if (validated.activeKeyId !== currentKey.keyId) {
    throw denied("rotation_old_key_mismatch", "the current key is not the active key in the keyring");
  }
  const currentEntry = validated.keys.get(currentKey.keyId);
  if (!currentEntry || !currentEntry.publicKey.equals(currentKey.publicKey)) {
    throw denied("rotation_old_key_mismatch", "the current key seed does not match the keyring entry");
  }
  const targetEntry = validated.keys.get(targetKey.keyId);
  if (!targetEntry) throw policy("rotation_target_unknown", "the rollback target is not in the keyring");
  if (!targetEntry.publicKey.equals(targetKey.publicKey)) {
    throw denied("rotation_target_mismatch", "the rollback target seed does not match the keyring entry");
  }
  if (targetKey.keyId === currentKey.keyId) {
    throw policy("rotation_target_same", "the rollback target is already active");
  }
  const rotation = buildRotation({
    realm,
    oldKey: currentKey,
    newKey: targetKey,
    rotatedAt,
    overlapUntil,
  });
  rawEntry = cloneDocument(rawEntry);
  rawEntry.rotations.push(rotation);
  rawEntry.active_key_id = targetKey.keyId;
  next.realms[realm] = rawEntry;
  next.updated_at = rotatedAt;
  parseKeyring(next, { trust, now: rotatedAt });
  return { document: next, rotation };
}

/** Deterministic, sorted serialization used for the file and its sha256. */
export function serializeKeyring(document) {
  return `${JSON.stringify(sortValue(document), null, 2)}\n`;
}

export function keyringSha256(document) {
  return crypto.createHash("sha256").update(Buffer.from(serializeKeyring(document))).digest("hex");
}

function sortValue(value) {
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
    // best effort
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

/** Atomically write the keyring sidecar (same-dir temp + fsync + rename, 0600). */
export function saveKeyring(file, document) {
  const target = path.resolve(file);
  const directory = path.dirname(target);
  fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
  const bytes = Buffer.from(serializeKeyring(document));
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
    throw unavailable("keyring_write_failed", `cannot write keyring: ${err.message}`);
  }
}


