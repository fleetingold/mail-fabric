// RIK wire receive side: `topic=peer` announcements (observe / enforce-revoke).
//
// A control message is a normal `mf/0` envelope whose `body` is the JSON text of
// either `mf-rik-bundle/1` or `mf-rik-sync/1`. The envelope signature only proves
// "this SAK belongs to realm A"; the bundle / sync signature proves the RIK
// authority. This module verifies both (the envelope is already admitted by the
// transport) and then:
//
//   - dedupes at three layers: envelope (journal, by the caller), bundle
//     (`peer-announce.json` seen_bundles) and record (confirmed store plan);
//   - in observe mode writes only the sidecar and the audit line, never the
//     confirmed `peer-grants.json`;
//   - in enforce-revoke mode applies verified REVOKE records atomically to
//     `peer-grants.json` + `local_denies`; grant bundles stay would-apply (the
//     full enforce slice is deferred);
//   - rejects relay bundles (signer_realm != record issuer) and every wire
//     document over the 512 KiB / 256-record wire limits;
//   - verifies RIK signatures against the trust pin plus the optional
//     `mf-rik-keyring/1` rotation chain (old keys only inside their overlap);
//   - handles the minimal `mf-rik-sync/1` digest/manifest/request/complete set:
//     verify, compare `state_digest`, record the manifest difference in
//     `pending_sets`.
//
// It does not send anything, does not import grants into the store, never holds
// a private key and never reads a mailbox, DSH state, credential or production
// path.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { canonicalizeBytes } from "../jcs.mjs";
import { parseStrictJson } from "../transport/strict-json.mjs";
import { isRealm, isUuidV7 } from "../transport/trust.mjs";
import {
  RikError,
  appendAudit,
  parseBundle,
  planBundle,
  savePeerGrantStore,
  storeStateDigestAt,
  writeFileAtomic,
  sortValue,
} from "./announce.mjs";
import { acceptedKeysFor, knownKeysFor } from "./keyring.mjs";

export const ANNOUNCE_FORMAT = "mf-peer-announce/1";
export const ANNOUNCE_FILE = "peer-announce.json";
export const ANNOUNCE_AUDIT_FILE = "peer-announce-audit.jsonl";
export const SYNC_FORMAT = "mf-rik-sync/1";
export const WIRE_MAX_BUNDLE_BYTES = 512 * 1024;
export const WIRE_MAX_RECORDS = 256;
export const AUTHORITY_ROLE = "mf-authority";
export const ANNOUNCE_MODES = ["off", "observe", "enforce-revoke"];
export const SEEN_BUNDLES_LIMIT = 100_000;

const SYNC_OPS = ["digest", "manifest", "request", "complete"];
const BUNDLE_ID = /^bundle-[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SYNC_ID = /^sync-[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA256_HEX = /^[0-9a-f]{64}$/;
const SHA256_PREFIXED = /^sha256:[0-9a-f]{64}$/;
const TIMESTAMP_CANONICAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const MAX_SYNC_BYTES = 512 * 1024;
const RETAIN_AFTER_EXPIRY_MS = 7 * 24 * 60 * 60 * 1000;

const SIDECAR_KEYS = ["format", "realm", "updated_at", "issuers"];
const ISSUER_KEYS = ["last_digest", "seen_bundles", "pending_sets", "local_denies"];
const SEEN_KEYS = ["at", "expires_at", "kind", "records", "sha256"];
const PENDING_KEYS = ["seen", "expected", "expires_at"];
const DENY_KEYS = ["at", "reason"];
const SYNC_KEYS = [
  "format",
  "sync_id",
  "signer_realm",
  "realm",
  "op",
  "created_at",
  "expires_at",
  "state_digest",
  "bundles",
  "sig",
];
const SYNC_BODY_KEYS = SYNC_KEYS.slice(0, 9);
const SYNC_BUNDLE_KEYS = ["bundle_id", "sha256", "kind", "records"];
const SIG_KEYS = ["alg", "key_id", "value"];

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

function protoError(reason, message) {
  return new RikError("E_PROTO", reason, message);
}

function policyError(reason, message) {
  return new RikError("E_POLICY", reason, message);
}

function deniedError(reason, message) {
  return new RikError("E_REALM_DENIED", reason, message);
}

function unavailableError(reason, message) {
  return new RikError("E_UNAVAILABLE", reason, message);
}

function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function bodyBytes(body) {
  return Buffer.from(body, "utf8");
}

/**
 * True when an admitted envelope is the reserved announcement control message.
 * `body_type` and the reserved role are part of the discriminator, so an
 * ordinary `topic=peer` message to another role is untouched.
 */
export function isAnnounceEnvelope(envelope) {
  if (!isObject(envelope)) return false;
  if (envelope.topic !== "peer") return false;
  if (envelope.body_type !== "application/json") return false;
  if (typeof envelope.body !== "string") return false;
  const to = envelope.to;
  return isObject(to) && to.kind === "role" && to.id === AUTHORITY_ROLE;
}

// ---------------------------------------------------------------------------
// Sidecar mf-peer-announce/1
// ---------------------------------------------------------------------------

function emptySidecar(realm, updatedAt) {
  return { format: ANNOUNCE_FORMAT, realm, updated_at: updatedAt, issuers: {} };
}

function validateSidecar(document, realm) {
  if (!exactKeys(document, SIDECAR_KEYS)) return false;
  if (document.format !== ANNOUNCE_FORMAT || document.realm !== realm) return false;
  if (canonicalTimestampMs(document.updated_at) === null) return false;
  if (!isObject(document.issuers)) return false;
  for (const [issuerRealm, issuer] of Object.entries(document.issuers)) {
    if (!isRealm(issuerRealm) || !exactKeys(issuer, ISSUER_KEYS)) return false;
    if (issuer.last_digest !== null && (typeof issuer.last_digest !== "string" || !SHA256_PREFIXED.test(issuer.last_digest))) {
      return false;
    }
    if (!isObject(issuer.seen_bundles) || !isObject(issuer.pending_sets) || !isObject(issuer.local_denies)) {
      return false;
    }
    for (const [bundleId, entry] of Object.entries(issuer.seen_bundles)) {
      if (!BUNDLE_ID.test(bundleId) || !exactKeys(entry, SEEN_KEYS)) return false;
      if (canonicalTimestampMs(entry.at) === null || canonicalTimestampMs(entry.expires_at) === null) return false;
      if (entry.kind !== "grant" && entry.kind !== "revoke") return false;
      if (!Number.isSafeInteger(entry.records) || entry.records < 1 || entry.records > WIRE_MAX_RECORDS) {
        return false;
      }
      if (typeof entry.sha256 !== "string" || !SHA256_HEX.test(entry.sha256)) return false;
    }
    for (const [syncId, pending] of Object.entries(issuer.pending_sets)) {
      if (!SYNC_ID.test(syncId) || !exactKeys(pending, PENDING_KEYS)) return false;
      if (!Array.isArray(pending.seen) || !pending.seen.every((id) => typeof id === "string" && BUNDLE_ID.test(id))) {
        return false;
      }
      if (!Number.isSafeInteger(pending.expected) || pending.expected < 0) return false;
      if (canonicalTimestampMs(pending.expires_at) === null) return false;
    }
    for (const [grantId, deny] of Object.entries(issuer.local_denies)) {
      if (typeof grantId !== "string" || !exactKeys(deny, DENY_KEYS)) return false;
      if (canonicalTimestampMs(deny.at) === null || typeof deny.reason !== "string") return false;
    }
  }
  return true;
}

/** Load and strictly validate the wire sidecar. A corrupt file is a rebuild, not a store error. */
export function loadAnnounceSidecar(stateDir, realm, now) {
  const file = path.join(stateDir, ANNOUNCE_FILE);
  let raw;
  try {
    raw = fs.readFileSync(file);
  } catch (err) {
    return { sidecar: emptySidecar(realm, now), error: err && err.code === "ENOENT" ? "missing" : "invalid" };
  }
  let document;
  try {
    document = parseStrictJson(raw, { requireObject: true });
  } catch {
    return { sidecar: emptySidecar(realm, now), error: "invalid" };
  }
  if (!validateSidecar(document, realm)) {
    return { sidecar: emptySidecar(realm, now), error: "invalid" };
  }
  return { sidecar: document, error: null };
}

function issuerEntry(sidecar, issuerRealm) {
  let entry = sidecar.issuers[issuerRealm];
  if (!entry) {
    entry = { last_digest: null, seen_bundles: {}, pending_sets: {}, local_denies: {} };
    sidecar.issuers[issuerRealm] = entry;
  }
  return entry;
}

function pruneSeenBundles(sidecar, nowMs) {
  let removed = 0;
  for (const issuer of Object.values(sidecar.issuers)) {
    for (const [bundleId, entry] of Object.entries(issuer.seen_bundles)) {
      const expires = canonicalTimestampMs(entry.expires_at);
      if (expires !== null && expires + RETAIN_AFTER_EXPIRY_MS < nowMs) {
        delete issuer.seen_bundles[bundleId];
        removed += 1;
      }
    }
    for (const [syncId, pending] of Object.entries(issuer.pending_sets)) {
      const expires = canonicalTimestampMs(pending.expires_at);
      if (expires !== null && expires < nowMs) {
        delete issuer.pending_sets[syncId];
        removed += 1;
      }
    }
  }
  return removed;
}

function seenBundleCount(sidecar) {
  let count = 0;
  for (const issuer of Object.values(sidecar.issuers)) count += Object.keys(issuer.seen_bundles).length;
  return count;
}

/** Persist the sidecar deterministically (sorted keys, 0600, tmp+fsync+rename). */
export function saveAnnounceSidecar(stateDir, realm, sidecar, now) {
  const nowMs = canonicalTimestampMs(now);
  if (nowMs === null) throw unavailableError("announce_persist_failed", "sidecar time is not canonical");
  pruneSeenBundles(sidecar, nowMs);
  if (seenBundleCount(sidecar) > SEEN_BUNDLES_LIMIT) {
    throw unavailableError("announce_cache_full", "the seen-bundle cache is full and nothing is prunable");
  }
  sidecar.format = ANNOUNCE_FORMAT;
  sidecar.realm = realm;
  sidecar.updated_at = now;
  const text = `${JSON.stringify(sortValue(sidecar), null, 2)}\n`;
  writeFileAtomic(path.join(stateDir, ANNOUNCE_FILE), text, { reason: "announce_persist_failed" });
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

function appendAnnounceAudit(stateDir, entry) {
  fs.mkdirSync(path.resolve(stateDir), { recursive: true, mode: 0o700 });
  const file = path.join(stateDir, ANNOUNCE_AUDIT_FILE);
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
    throw unavailableError("audit_write_failed", `cannot append announce audit line: ${err.message}`);
  }
}

// ---------------------------------------------------------------------------
// mf-rik-sync/1
// ---------------------------------------------------------------------------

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

/**
 * Strictly parse and verify one `mf-rik-sync/1` control document (design §4).
 * The caller dispatches on `format` and checks that the signer realm matches
 * the envelope `from.realm`.
 */
export function parseSyncDocument(raw, { localRealm, trust, now, rikKeyring = null }) {
  const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
  if (bytes.length > MAX_SYNC_BYTES) throw protoError("announce_too_large", "sync document is too large");
  let root;
  try {
    root = parseStrictJson(bytes, { requireObject: true });
  } catch (err) {
    throw protoError("announce_json", `sync document is not strict JSON: ${err.message}`);
  }
  if (!exactKeys(root, SYNC_KEYS)) throw protoError("announce_shape", "sync document has unknown or missing fields");
  if (root.format !== SYNC_FORMAT) throw protoError("announce_format", `sync format must be ${SYNC_FORMAT}`);
  if (typeof root.sync_id !== "string" || !SYNC_ID.test(root.sync_id)) {
    throw protoError("announce_sync_id", "sync_id must be sync-<uuidv7>");
  }
  if (!isRealm(root.signer_realm) || !isRealm(root.realm)) {
    throw protoError("announce_realm", "sync realms are invalid");
  }
  if (root.realm !== localRealm) throw policyError("announce_wrong_realm", "sync targets another realm");
  if (!SYNC_OPS.includes(root.op)) throw protoError("announce_op", "sync op is invalid");
  const createdMs = canonicalTimestampMs(root.created_at);
  const expiresMs = canonicalTimestampMs(root.expires_at);
  if (createdMs === null || expiresMs === null || createdMs > expiresMs) {
    throw protoError("announce_timestamp", "sync timestamps are invalid");
  }
  const nowMs = canonicalTimestampMs(now);
  if (nowMs === null) throw protoError("timestamp_invalid", "sync check time is not canonical");
  if (nowMs < createdMs) throw policyError("announce_not_yet_valid", "sync document is not yet valid");
  if (nowMs > expiresMs) throw policyError("announce_expired", "sync document has expired");

  if (root.state_digest !== null) {
    if (typeof root.state_digest !== "string" || !SHA256_PREFIXED.test(root.state_digest)) {
      throw protoError("announce_digest", "state_digest must be sha256:<64 hex> or null");
    }
  } else if (root.op === "digest" || root.op === "manifest") {
    throw protoError("announce_digest", `${root.op} requires state_digest`);
  }

  if (!Array.isArray(root.bundles) || root.bundles.length > WIRE_MAX_RECORDS) {
    throw protoError("announce_bundles", "bundles must be an array of at most 256 entries");
  }
  const bundles = [];
  const seenIds = new Set();
  for (const item of root.bundles) {
    if (!exactKeys(item, SYNC_BUNDLE_KEYS)) throw protoError("announce_bundles", "bundle entry has wrong fields");
    if (typeof item.bundle_id !== "string" || !BUNDLE_ID.test(item.bundle_id)) {
      throw protoError("announce_bundles", "bundle entry id is invalid");
    }
    if (seenIds.has(item.bundle_id)) throw protoError("announce_bundles", "bundle entry is duplicated");
    seenIds.add(item.bundle_id);
    if (typeof item.sha256 !== "string" || !SHA256_HEX.test(item.sha256)) {
      throw protoError("announce_bundles", "bundle entry sha256 is invalid");
    }
    if (item.kind !== "grant" && item.kind !== "revoke") {
      throw protoError("announce_bundles", "bundle entry kind is invalid");
    }
    if (!Number.isSafeInteger(item.records) || item.records < 1 || item.records > WIRE_MAX_RECORDS) {
      throw protoError("announce_bundles", "bundle entry records is invalid");
    }
    bundles.push({ bundle_id: item.bundle_id, sha256: item.sha256, kind: item.kind, records: item.records });
  }

  if (!exactKeys(root.sig, SIG_KEYS) || root.sig.alg !== "Ed25519") {
    throw deniedError("announce_signature_invalid", "sync sig must be Ed25519");
  }
  if (typeof root.sig.key_id !== "string" || root.sig.key_id.length === 0 || typeof root.sig.value !== "string") {
    throw deniedError("announce_signature_invalid", "sync sig is invalid");
  }
  const signer = trust.realm(root.signer_realm);
  if (!signer) throw deniedError("announce_signer_unpinned", "sync signer realm is not pinned");
  let accepted;
  let known;
  try {
    accepted = acceptedKeysFor({ keyring: rikKeyring, trust, realm: root.signer_realm, now });
    known = knownKeysFor({ keyring: rikKeyring, trust, realm: root.signer_realm });
  } catch {
    throw unavailableError("keyring_invalid", "the RIK keyring is invalid");
  }
  const signerKey = accepted.get(root.sig.key_id);
  if (!signerKey) {
    throw deniedError(
      known.has(root.sig.key_id) ? "announce_key_retired" : "announce_signature_invalid",
      known.has(root.sig.key_id)
        ? "sync sig.key_id is a retired RIK"
        : "sync sig.key_id is not a trusted RIK"
    );
  }
  const body = {};
  for (const key of SYNC_BODY_KEYS) body[key] = root[key];
  if (!verifyDetached(signerKey.publicKey, canonicalizeBytes(body), root.sig.value)) {
    throw deniedError("announce_signature_invalid", "sync Ed25519 signature verification failed");
  }

  return {
    kind: "sync",
    sync_id: root.sync_id,
    signer_realm: root.signer_realm,
    realm: root.realm,
    op: root.op,
    created_at: root.created_at,
    expires_at: root.expires_at,
    state_digest: root.state_digest,
    bundles,
  };
}

// ---------------------------------------------------------------------------
// Error mapping (design §7: reuse frozen codes, split by detail.reason)
// ---------------------------------------------------------------------------

const PROTO_REASONS = new Set([
  "bundle_json",
  "bundle_shape",
  "bundle_format",
  "bundle_id",
  "bundle_signature_shape",
  "bundle_timestamp",
  "bundle_empty",
  "bundle_too_large",
  "bundle_too_many_records",
  "grant_invalid",
  "revoke_invalid",
  "timestamp_invalid",
]);
const SIGNATURE_REASONS = new Set([
  "bundle_signature_invalid",
  "grant_signature_invalid",
  "revoke_signature_invalid",
  "rotation_signature_invalid",
]);
const POLICY_REASONS = new Set([
  "bundle_expired",
  "bundle_not_yet_valid",
  "bundle_id_conflict",
  "bundle_relay_unsupported",
  "bundle_scope",
  "grant_expired",
  "grant_revoked",
  "revoke_not_yet_valid",
  "grant_revoke_binding_mismatch",
  "revoke_binding_mismatch",
  "revoke_conflict",
]);
const DENIED_REASONS = new Set([
  "bundle_signer_unpinned",
  "bundle_key_mismatch",
  "bundle_key_retired",
  "bundle_realm_mismatch",
  "grant_issuer_unpinned",
  "grant_key_retired",
  "revoke_issuer_unpinned",
  "revoke_key_retired",
  "grant_target_mismatch",
  "revoke_target_mismatch",
  "announce_signer_unpinned",
  "announce_key_retired",
  "announce_key_mismatch",
  "keyring_pin_mismatch",
  "keyring_chain_broken",
  "keyring_active_mismatch",
  "keyring_realm_unpinned",
]);

function mapWireError(err) {
  if (!(err instanceof RikError)) {
    return { code: "E_INTERNAL", reason: "announce_internal", message: err.message };
  }
  let code = err.code;
  let reason = err.reason;
  if (reason === "grant_signature_invalid" || reason === "revoke_signature_invalid") {
    // Design §7 exposes one record-level reason on the wire.
    reason = "record_signature_invalid";
  }
  if (SIGNATURE_REASONS.has(err.reason)) code = "E_SIGNATURE";
  else if (DENIED_REASONS.has(err.reason)) code = "E_REALM_DENIED";
  else if (POLICY_REASONS.has(err.reason)) code = "E_POLICY";
  else if (PROTO_REASONS.has(err.reason)) code = "E_PROTO";
  else if (err.reason === "peer_grant_store_invalid") code = "E_UNAVAILABLE";
  else if (err.reason === "keyring_invalid" || err.reason === "keyring_unreadable") code = "E_UNAVAILABLE";
  return { code, reason, message: err.message };
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

function rejectResult(code, reason, message, extra = {}) {
  return {
    state: "rejected",
    code,
    detail: { reason, ...extra },
    audit: { decision: "rejected", code, reason, message },
  };
}

function auditRejected({ stateDir, realm, envelope, mode, now, result }) {
  try {
    appendAnnounceAudit(stateDir, {
      at: now,
      op: "peer-announce.received",
      realm,
      mode,
      envelope_id: envelope.id,
      signer_realm: isObject(envelope.from) ? envelope.from.realm : null,
      decision: result.audit.decision,
      code: result.audit.code,
      reason: result.audit.reason,
    });
  } catch {
    // A refused message stays refused; a failed audit line must not turn a
    // rejection into an acceptance.
  }
}

function handleBundle({
  envelope,
  bodyBytes: bytes,
  stateDir,
  realm,
  trust,
  mode,
  now,
  sidecar,
  sidecarError,
  rikKeyring = null,
}) {
  const sha256 = sha256Hex(bytes);
  const bundle = parseBundle(bytes, {
    localRealm: realm,
    trust,
    kind: "auto",
    now,
    maxBytes: WIRE_MAX_BUNDLE_BYTES,
    maxRecords: WIRE_MAX_RECORDS,
    requireSignerIssuer: true,
    rikKeyring,
  });
  if (bundle.signer_realm !== envelope.from.realm) {
    throw deniedError(
      "announce_signer_mismatch",
      "bundle.signer_realm must equal envelope.from.realm (no relay)"
    );
  }
  const issuer = issuerEntry(sidecar, bundle.signer_realm);
  const seen = issuer.seen_bundles[bundle.bundle_id];
  if (seen !== undefined) {
    if (seen.sha256 !== sha256) {
      throw policyError("bundle_id_conflict", "the same bundle_id was seen with different bytes");
    }
    return {
      state: "accepted",
      code: null,
      detail: {
        mode,
        decision: "duplicate",
        duplicate: true,
        bundle_id: bundle.bundle_id,
        signer_realm: bundle.signer_realm,
        sha256,
      },
      audit: {
        decision: "duplicate",
        bundle_id: bundle.bundle_id,
        signer_realm: bundle.signer_realm,
        sha256,
      },
      sidecarChanged: sidecarError === "invalid",
      seen_bundle: true,
    };
  }

  // Only a non-duplicate bundle reads the confirmed store. A corrupt store
  // never breaks the idempotent replay of a bundle already recorded in the
  // sidecar.
  const planned = planBundle({
    stateDir,
    realm,
    trust,
    kind: "auto",
    raw: bytes,
    now,
    maxBytes: WIRE_MAX_BUNDLE_BYTES,
    maxRecords: WIRE_MAX_RECORDS,
    requireSignerIssuer: true,
    parsedBundle: bundle,
    rikKeyring,
  });
  const counts = planned.counts;
  const applyRevokes = mode === "enforce-revoke" && bundle.kind === "revoke";
  if (applyRevokes) {
    // Local propagation: one atomic store write, then the sidecar tombstone and
    // the peer-grant audit line. The announcement sidecar itself is persisted
    // by the caller after this handler returns.
    if (planned.changed) {
      savePeerGrantStore(stateDir, realm, planned.store, now);
    }
    for (const record of bundle.revokes) {
      issuer.local_denies[record.grant_id] = { at: now, reason: "revoked" };
    }
    appendAudit(stateDir, {
      at: now,
      op: "peer-grants.revoke-import",
      realm,
      source: "wire",
      bundle_id: bundle.bundle_id,
      signer_realm: bundle.signer_realm,
      bundle_created_at: bundle.created_at,
      bundle_expires_at: bundle.expires_at,
      dry_run: false,
      changed: planned.changed,
      counts: {
        grants_added: counts.grants_added,
        grants_updated: counts.grants_updated,
        grants_unchanged: counts.grants_unchanged,
        grants_duplicate: counts.grants_duplicate,
        revokes_added: counts.revokes_added,
        revokes_unchanged: counts.revokes_unchanged,
        revokes_duplicate: counts.revokes_duplicate,
      },
      records: planned.plan,
    });
  }
  issuer.seen_bundles[bundle.bundle_id] = {
    at: now,
    expires_at: bundle.expires_at,
    kind: bundle.kind,
    records: bundle.grants.length + bundle.revokes.length,
    sha256,
  };
  return {
    state: "accepted",
    code: null,
    detail: {
      mode,
      decision: applyRevokes ? "applied" : "would-apply",
      ...(applyRevokes ? { applied: planned.changed } : {}),
      duplicate: false,
      bundle_id: bundle.bundle_id,
      signer_realm: bundle.signer_realm,
      sha256,
      changed: planned.changed,
      counts: {
        grants_added: counts.grants_added,
        grants_updated: counts.grants_updated,
        grants_unchanged: counts.grants_unchanged,
        revokes_added: counts.revokes_added,
        revokes_unchanged: counts.revokes_unchanged,
      },
      records: planned.plan,
    },
    audit: {
      decision: applyRevokes ? "applied" : "would-apply",
      ...(applyRevokes ? { applied: planned.changed } : {}),
      bundle_id: bundle.bundle_id,
      signer_realm: bundle.signer_realm,
      bundle_kind: bundle.kind,
      bundle_expires_at: bundle.expires_at,
      sha256,
      changed: planned.changed,
      counts: planned.counts,
      records: planned.plan,
    },
    sidecarChanged: true,
    seen_bundle: true,
    planned,
  };
}

function handleSync({ envelope, parsed, stateDir, realm, mode, now, sidecar, sidecarError }) {
  if (parsed.signer_realm !== envelope.from.realm) {
    throw deniedError("announce_signer_mismatch", "sync signer must equal envelope.from.realm");
  }
  const issuer = issuerEntry(sidecar, parsed.signer_realm);
  const audit = {
    decision: `sync-${parsed.op}`,
    sync_id: parsed.sync_id,
    signer_realm: parsed.signer_realm,
  };
  let detail;

  if (parsed.op === "digest") {
    const localDigest = storeStateDigestAt(stateDir, realm);
    const match = localDigest === parsed.state_digest;
    issuer.last_digest = parsed.state_digest;
    detail = {
      mode,
      decision: "sync-digest",
      sync_id: parsed.sync_id,
      match,
      state_digest: parsed.state_digest,
      local_digest: localDigest,
    };
    Object.assign(audit, {
      state_digest: parsed.state_digest,
      local_digest: localDigest,
      match,
      warning: match ? null : "announce_digest_mismatch",
    });
  } else if (parsed.op === "manifest") {
    const localDigest = storeStateDigestAt(stateDir, realm);
    const match = localDigest === parsed.state_digest;
    const seen = [];
    const missing = [];
    for (const item of parsed.bundles) {
      const entry = issuer.seen_bundles[item.bundle_id];
      if (entry !== undefined && entry.sha256 === item.sha256) seen.push(item.bundle_id);
      else missing.push(item.bundle_id);
    }
    issuer.last_digest = parsed.state_digest;
    issuer.pending_sets[parsed.sync_id] = {
      seen,
      expected: parsed.bundles.length,
      expires_at: parsed.expires_at,
    };
    detail = {
      mode,
      decision: "sync-manifest",
      sync_id: parsed.sync_id,
      match,
      total: parsed.bundles.length,
      seen,
      missing,
      complete: missing.length === 0,
    };
    Object.assign(audit, {
      state_digest: parsed.state_digest,
      local_digest: localDigest,
      match,
      total: parsed.bundles.length,
      seen_count: seen.length,
      missing,
      warning: missing.length === 0 ? null : "announce_sync_incomplete",
    });
  } else if (parsed.op === "request") {
    const missing = parsed.bundles.map((item) => item.bundle_id);
    issuer.pending_sets[parsed.sync_id] = {
      seen: [],
      expected: missing.length,
      expires_at: parsed.expires_at,
    };
    detail = {
      mode,
      decision: "sync-request",
      sync_id: parsed.sync_id,
      requested: missing,
    };
    Object.assign(audit, { requested: missing });
  } else {
    const existed = Object.prototype.hasOwnProperty.call(issuer.pending_sets, parsed.sync_id);
    delete issuer.pending_sets[parsed.sync_id];
    detail = {
      mode,
      decision: "sync-complete",
      sync_id: parsed.sync_id,
      cleared: existed,
    };
    Object.assign(audit, { cleared: existed });
  }

  return {
    state: "accepted",
    code: null,
    detail,
    audit,
    sidecarChanged: true,
    parsed,
    sidecarError,
  };
}

/**
 * Handle one announcement envelope. The caller has already admitted the
 * envelope and recorded its dedup key; this function writes the confirmed
 * store only for a revoke bundle in enforce-revoke mode.
 *
 * @returns {{state:"accepted"|"rejected", code:string|null, detail:object}}
 */
export function handleAnnounceEnvelope({
  envelope,
  stateDir,
  announceStateDir = stateDir,
  realm,
  trust,
  mode = "observe",
  now,
  rikKeyring = null,
}) {
  const at = now;
  if (!ANNOUNCE_MODES.includes(mode)) {
    const result = rejectResult("E_UNSUPPORTED", "announce_mode", "unknown announcement mode");
    auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
    return { state: result.state, code: result.code, detail: result.detail };
  }
  if (mode === "off") {
    const result = rejectResult("E_UNSUPPORTED", "announce_disabled", "announcements are disabled in this realm");
    auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
    return { state: result.state, code: result.code, detail: result.detail };
  }
  if (!isAnnounceEnvelope(envelope)) {
    const result = rejectResult("E_UNSUPPORTED", "announce_unsupported", "not an announcement control message");
    auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
    return { state: result.state, code: result.code, detail: result.detail };
  }
  const to = envelope.to;
  if (to.realm !== realm) {
    const result = rejectResult("E_REALM_DENIED", "announce_wrong_realm", "control message targets another realm");
    auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
    return { state: result.state, code: result.code, detail: result.detail };
  }

  let sidecarLoad;
  try {
    sidecarLoad = loadAnnounceSidecar(announceStateDir, realm, at);
  } catch (err) {
    const mapped = mapWireError(err);
    const result = rejectResult(mapped.code, mapped.reason, mapped.message);
    auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
    return { state: result.state, code: result.code, detail: result.detail };
  }
  const { sidecar, error: sidecarError } = sidecarLoad;
  const sidecarWarning = sidecarError === "invalid" ? "announce_sidecar_corrupt" : null;

  const bytes = bodyBytes(envelope.body);
  let root;
  try {
    root = parseStrictJson(bytes, { requireObject: true });
  } catch (err) {
    const result = rejectResult("E_PROTO", "bundle_json", `announcement body is not strict JSON: ${err.message}`);
    auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
    return { state: result.state, code: result.code, detail: result.detail };
  }
  const format = root.format;
  if (format !== "mf-rik-bundle/1" && format !== SYNC_FORMAT) {
    const result = rejectResult("E_UNSUPPORTED", "announce_version", "unsupported announcement format");
    auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
    return { state: result.state, code: result.code, detail: result.detail };
  }

  let handled;
  try {
    handled =
      format === SYNC_FORMAT
        ? handleSync({
            envelope,
            parsed: parseSyncDocument(bytes, { localRealm: realm, trust, now: at, rikKeyring }),
            stateDir,
            realm,
            mode,
            now: at,
            sidecar,
            sidecarError,
          })
        : handleBundle({
            envelope,
            bodyBytes: bytes,
            stateDir,
            realm,
            trust,
            mode,
            now: at,
            sidecar,
            sidecarError,
            rikKeyring,
          });
  } catch (err) {
    const mapped = mapWireError(err);
    const result = rejectResult(mapped.code, mapped.reason, mapped.message, sidecarWarning ? { warning: sidecarWarning } : {});
    auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
    return { state: result.state, code: result.code, detail: result.detail };
  }

  if (handled.sidecarChanged) {
    try {
      saveAnnounceSidecar(announceStateDir, realm, sidecar, at);
    } catch (err) {
      const mapped = mapWireError(err);
      const result = rejectResult(mapped.code, mapped.reason, mapped.message);
      auditRejected({ stateDir: announceStateDir, realm, envelope, mode, now: at, result });
      return { state: result.state, code: result.code, detail: result.detail };
    }
  }

  try {
    appendAnnounceAudit(announceStateDir, {
      at,
      op: "peer-announce.received",
      realm,
      mode,
      envelope_id: envelope.id,
      signer_realm: isObject(envelope.from) ? envelope.from.realm : null,
      ...handled.audit,
      ...(sidecarWarning === null ? {} : { warning: sidecarWarning }),
    });
  } catch (err) {
    const mapped = mapWireError(err);
    const result = rejectResult(mapped.code, mapped.reason, mapped.message);
    return { state: result.state, code: result.code, detail: result.detail };
  }

  return { state: handled.state, code: handled.code, detail: handled.detail };
}

/**
 * Capabilities this receiver advertises in hello. A mode other than off claims
 * both wire formats; an off receiver claims neither (silent-downgrade guard).
 */
export function announceCapabilities(mode) {
  if (mode === "off") return [];
  return ["rik-bundle/1", "rik-sync/1"];
}

/** Read the sidecar for diagnostics/tests; never creates it. */
export function inspectAnnounceSidecar(stateDir, realm, now) {
  const loaded = loadAnnounceSidecar(stateDir, realm, now);
  return { ...loaded, path: path.join(stateDir, ANNOUNCE_FILE), corrupt: loaded.error === "invalid" };
}

export { sortValue, storeStateDigestAt };
