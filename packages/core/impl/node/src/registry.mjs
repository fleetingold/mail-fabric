// Local realm registry: role/principal/topic bindings, leases, epochs/fence and
// cross-realm grants. This is *internal management state*, not the frozen mf/0
// wire protocol. The store is one strict-JSON file written atomically; a corrupt
// or missing store fails closed and is never overwritten by a mutation.
//
// Deliberate limits of this slice (O9 second segment):
//   - no transport/data-plane enforcement, no policy/1 evaluator changes;
//   - grants are local authority records, RIK signature verification is later;
//   - no mailbox/DSH/production state is read or written.
//
// The same schema and operation semantics are implemented in
// packages/core/impl/go/internal/registry; the two CLIs are compared in tests.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { parseStrictJson } from "./transport/strict-json.mjs";

export const REGISTRY_FORMAT = "mf-registry/1";
export const REGISTRY_FILE = "registry.json";
export const DEFAULT_LEASE_TTL_MS = 60_000;
export const MIN_LEASE_TTL_MS = 1_000;
export const MAX_LEASE_TTL_MS = 24 * 60 * 60 * 1000;
export const CLOCK_SKEW_MS = 5 * 60 * 1000;
export const TOMBSTONE_MIN_RETENTION_MS = 180 * 24 * 60 * 60 * 1000;
export const MAX_GRANT_VALIDITY_MS = 3650 * 24 * 60 * 60 * 1000;
export const MAX_TOPICS = 64;
export const MAX_AUDIT = 10_000;
export const MAX_AUDIT_AGE_MS = 180 * 24 * 60 * 60 * 1000;

export const BUILTIN_TOPICS = Object.freeze([
  "task",
  "info",
  "ack",
  "receipt",
  "blocker",
  "question-for-owner",
  "delivery-failed",
  "lease",
  "peer",
  "key",
  "audit",
]);

const BUILTIN = new Set(BUILTIN_TOPICS);
const ROLE_RE = /^[a-z][a-z0-9-]{1,31}$/;
const REALM_RE = /^[a-z][a-z0-9-]{2,31}$/;
const PRINCIPAL_RE = /^[a-z][a-z0-9-]{2,127}$/;
const TOPIC_CUSTOM_RE = /^x-[a-z0-9]+-[a-z0-9-]{1,48}$/;
const LEASE_RE = /^lease-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const GRANT_RE = /^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const HOLDER_HINT_RE = /^[a-z][a-z0-9-]{2,127}$/;
const TIMESTAMP_INPUT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$/;
const TIMESTAMP_CANONICAL_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const HANDOVER = new Set(["pending", "drop"]);
const TOMBSTONE_REASONS = new Set(["released", "transferred", "revoked", "expired"]);
const MUTATION_OPS = new Set([
  "lease-claim",
  "lease-renew",
  "lease-release",
  "lease-transfer",
  "lease-revoke",
  "grant-create",
  "grant-revoke",
  "maintain",
]);
const AUDIT_OPS = new Set([
  "init",
  "lease.claim",
  "lease.renew",
  "lease.release",
  "lease.transfer",
  "lease.revoke",
  "grant.create",
  "grant.revoke",
  "registry.maintain",
]);

const STORE_KEYS = ["registry", "realm", "registry_epoch", "updated_at", "roles", "grants", "tombstones", "audit"];
const ROLE_KEYS = [
  "role",
  "holder",
  "lease_id",
  "role_epoch",
  "fence",
  "topics",
  "lease_ttl_ms",
  "expires_at",
  "handover",
  "revoked",
  "updated_at",
];
const GRANT_KEYS = [
  "grant_id",
  "from_realm",
  "to_realm",
  "from_role",
  "to_role",
  "topics",
  "valid_from",
  "valid_until",
  "revoked",
  "revoked_at",
  "created_at",
  "updated_at",
];
const LEASE_TOMBSTONE_KEYS = ["kind", "lease_id", "role", "role_epoch", "reason", "at", "retain_until"];
const GRANT_TOMBSTONE_KEYS = ["kind", "grant_id", "reason", "at", "retain_until"];
const AUDIT_KEYS = ["seq", "at", "op", "registry_epoch", "role", "lease_id", "grant_id", "role_epoch"];

export class RegistryError extends Error {
  constructor(code, message, { reason = null, retryable = false, detail = null } = {}) {
    super(message);
    this.name = "RegistryError";
    this.code = code;
    this.reason = reason;
    this.retryable = retryable;
    this.detail = detail;
  }

  toJSON() {
    const error = { code: this.code, message: this.message, retryable: this.retryable };
    if (this.reason !== null) error.reason = this.reason;
    if (this.detail !== null) error.detail = this.detail;
    return error;
  }
}

export class RegistryCorruptError extends RegistryError {
  constructor(detail) {
    super("E_UNAVAILABLE", `registry store is corrupt: ${detail}`, {
      reason: "registry_corrupt",
      retryable: true,
    });
    this.name = "RegistryCorruptError";
  }
}

function fail(code, message, opts = {}) {
  throw new RegistryError(code, message, opts);
}

function corrupt(detail) {
  throw new RegistryCorruptError(detail);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isSafeInt(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function hasOwn(object, key) {
  return Object.prototype.hasOwnProperty.call(object, key);
}

function checkKeys(object, keys, label, onError) {
  if (!isObject(object)) onError(`${label} must be an object`);
  for (const key of Object.keys(object)) {
    if (!keys.includes(key)) onError(`${label} has unknown field ${JSON.stringify(key)}`);
  }
  for (const key of keys) {
    if (!hasOwn(object, key)) onError(`${label} is missing field ${JSON.stringify(key)}`);
  }
}

function checkTimeString(value, label, onError) {
  if (typeof value !== "string" || !TIMESTAMP_CANONICAL_RE.test(value)) {
    onError(`${label} must be a canonical UTC timestamp`);
  }
  const date = new Date(value);
  if (!Number.isFinite(date.getTime()) || date.toISOString() !== value) {
    onError(`${label} is not a valid timestamp`);
  }
  return date;
}

export function normalizeTimestamp(value, label = "timestamp") {
  if (typeof value !== "string" || !TIMESTAMP_INPUT_RE.test(value)) {
    fail("E_PROTO", `${label} must be an RFC 3339 timestamp`, { reason: "invalid_timestamp" });
  }
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) {
    fail("E_PROTO", `${label} is not a valid timestamp`, { reason: "invalid_timestamp" });
  }
  return date.toISOString();
}

export function isValidTopic(topic) {
  return typeof topic === "string" && (BUILTIN.has(topic) || TOPIC_CUSTOM_RE.test(topic));
}

export function normalizeTopics(topics, label = "topics") {
  if (!Array.isArray(topics)) {
    fail("E_PROTO", `${label} must be an array`, { reason: "invalid_topics" });
  }
  if (topics.length === 0 || topics.length > MAX_TOPICS) {
    fail("E_PROTO", `${label} must contain 1..${MAX_TOPICS} topics`, { reason: "invalid_topics" });
  }
  const seen = new Set();
  for (const topic of topics) {
    // No wildcards in v1: exact built-in or x-<vendor>-<name> names only.
    if (!isValidTopic(topic)) {
      fail("E_POLICY", "invalid topic", { reason: "invalid_topic" });
    }
    if (seen.has(topic)) {
      fail("E_POLICY", "duplicate topic", { reason: "invalid_topic" });
    }
    seen.add(topic);
  }
  return topics.slice();
}

export function registryPath(stateDir) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "state directory is required", { reason: "missing_state_dir" });
  }
  return path.join(stateDir, REGISTRY_FILE);
}

function emptyStore(realm, now) {
  return {
    registry: REGISTRY_FORMAT,
    realm,
    registry_epoch: 0,
    updated_at: now,
    roles: {},
    grants: {},
    tombstones: {},
    audit: [],
  };
}

function roleKey(leaseId) {
  return `lease:${leaseId}`;
}

function grantKey(grantId) {
  return `grant:${grantId}`;
}

// ---------------------------------------------------------------------------
// Load / validate / save
// ---------------------------------------------------------------------------

function validateRole(role, realm, now) {
  checkKeys(role, ROLE_KEYS, "role record", corrupt);
  if (typeof role.role !== "string" || !ROLE_RE.test(role.role)) corrupt("invalid role name");
  if (role.holder !== null && (typeof role.holder !== "string" || !PRINCIPAL_RE.test(role.holder))) {
    corrupt("invalid role holder");
  }
  if (role.lease_id !== null && (typeof role.lease_id !== "string" || !LEASE_RE.test(role.lease_id))) {
    corrupt("invalid role lease id");
  }
  if (!isSafeInt(role.role_epoch) || role.role_epoch < 1) corrupt("invalid role epoch");
  if (!isSafeInt(role.fence) || role.fence !== role.role_epoch) corrupt("role fence must equal role epoch");
  if (!Array.isArray(role.topics) || role.topics.length === 0 || role.topics.length > MAX_TOPICS) {
    corrupt("invalid role topics");
  }
  const seen = new Set();
  for (const topic of role.topics) {
    if (!isValidTopic(topic) || seen.has(topic)) corrupt("invalid role topic");
    seen.add(topic);
  }
  if (!isSafeInt(role.lease_ttl_ms) || role.lease_ttl_ms < MIN_LEASE_TTL_MS || role.lease_ttl_ms > MAX_LEASE_TTL_MS) {
    corrupt("invalid role lease ttl");
  }
  if (role.expires_at !== null) checkTimeString(role.expires_at, "role expires_at", corrupt);
  if (!HANDOVER.has(role.handover)) corrupt("invalid role handover");
  if (typeof role.revoked !== "boolean") corrupt("invalid role revoked flag");
  checkTimeString(role.updated_at, "role updated_at", corrupt);
  const bound = role.holder !== null || role.lease_id !== null || role.expires_at !== null;
  if (bound && (role.holder === null || role.lease_id === null || role.expires_at === null)) {
    corrupt("role holder/lease/expiry must be all set or all null");
  }
  if (role.revoked && role.holder !== null) corrupt("revoked role must not have a holder");
  if (!bound && role.revoked) {
    // revoked + unowned is the post-revoke state and is valid.
  }
  if (role.expires_at !== null) {
    const expires = new Date(role.expires_at).getTime();
    const updated = new Date(role.updated_at).getTime();
    if (expires > updated + MAX_LEASE_TTL_MS) corrupt("role expiry exceeds maximum lease ttl");
  }
  return role;
}

function validateGrant(grant, store) {
  checkKeys(grant, GRANT_KEYS, "grant record", corrupt);
  if (typeof grant.grant_id !== "string" || !GRANT_RE.test(grant.grant_id)) corrupt("invalid grant id");
  if (grant.from_realm !== store.realm) corrupt("grant from_realm must match registry realm");
  if (typeof grant.to_realm !== "string" || !REALM_RE.test(grant.to_realm)) corrupt("invalid grant to_realm");
  if (grant.to_realm === grant.from_realm) corrupt("grant to_realm must differ from from_realm");
  if (typeof grant.from_role !== "string" || !ROLE_RE.test(grant.from_role)) corrupt("invalid grant from_role");
  if (typeof grant.to_role !== "string" || !ROLE_RE.test(grant.to_role)) corrupt("invalid grant to_role");
  if (!Array.isArray(grant.topics) || grant.topics.length === 0 || grant.topics.length > MAX_TOPICS) {
    corrupt("invalid grant topics");
  }
  const seen = new Set();
  for (const topic of grant.topics) {
    if (!isValidTopic(topic) || seen.has(topic)) corrupt("invalid grant topic");
    seen.add(topic);
  }
  const from = checkTimeString(grant.valid_from, "grant valid_from", corrupt);
  const until = checkTimeString(grant.valid_until, "grant valid_until", corrupt);
  const validity = until.getTime() - from.getTime();
  if (validity <= 0 || validity > MAX_GRANT_VALIDITY_MS) corrupt("invalid grant validity window");
  if (typeof grant.revoked !== "boolean") corrupt("invalid grant revoked flag");
  if (grant.revoked) {
    checkTimeString(grant.revoked_at, "grant revoked_at", corrupt);
  } else if (grant.revoked_at !== null) {
    corrupt("grant revoked_at must be null when not revoked");
  }
  checkTimeString(grant.created_at, "grant created_at", corrupt);
  checkTimeString(grant.updated_at, "grant updated_at", corrupt);
  const role = store.roles[grant.from_role];
  if (!role) corrupt("grant references an unknown local role");
  for (const topic of grant.topics) {
    if (!role.topics.includes(topic)) corrupt("grant widens the local role topic scope");
  }
  return grant;
}

function validateTombstone(tombstone, key) {
  if (!isObject(tombstone)) corrupt("tombstone must be an object");
  const kind = tombstone.kind;
  if (kind === "lease") {
    checkKeys(tombstone, LEASE_TOMBSTONE_KEYS, "lease tombstone", corrupt);
    if (typeof tombstone.lease_id !== "string" || !LEASE_RE.test(tombstone.lease_id)) corrupt("invalid tombstone lease id");
    if (key !== roleKey(tombstone.lease_id)) corrupt("tombstone key does not match lease id");
    if (typeof tombstone.role !== "string" || !ROLE_RE.test(tombstone.role)) corrupt("invalid tombstone role");
    if (!isSafeInt(tombstone.role_epoch) || tombstone.role_epoch < 1) corrupt("invalid tombstone role epoch");
  } else if (kind === "grant") {
    checkKeys(tombstone, GRANT_TOMBSTONE_KEYS, "grant tombstone", corrupt);
    if (typeof tombstone.grant_id !== "string" || !GRANT_RE.test(tombstone.grant_id)) corrupt("invalid tombstone grant id");
    if (key !== grantKey(tombstone.grant_id)) corrupt("tombstone key does not match grant id");
  } else {
    corrupt("invalid tombstone kind");
  }
  if (!TOMBSTONE_REASONS.has(tombstone.reason)) corrupt("invalid tombstone reason");
  const at = checkTimeString(tombstone.at, "tombstone at", corrupt);
  const retain = checkTimeString(tombstone.retain_until, "tombstone retain_until", corrupt);
  if (retain.getTime() - at.getTime() < TOMBSTONE_MIN_RETENTION_MS) {
    corrupt("tombstone retention is shorter than 180 days");
  }
  return tombstone;
}

function validateAuditEntry(entry, previousSeq) {
  checkKeys(entry, AUDIT_KEYS, "audit entry", corrupt);
  if (!isSafeInt(entry.seq) || entry.seq < 1) corrupt("invalid audit seq");
  if (entry.seq <= previousSeq) corrupt("audit seq must be strictly increasing");
  checkTimeString(entry.at, "audit at", corrupt);
  if (typeof entry.op !== "string" || !AUDIT_OPS.has(entry.op)) corrupt("invalid audit op");
  if (!isSafeInt(entry.registry_epoch) || entry.registry_epoch < 0) corrupt("invalid audit registry epoch");
  if (entry.op !== "init" && entry.registry_epoch < 1) corrupt("invalid audit registry epoch");
  for (const field of ["role", "lease_id", "grant_id"]) {
    if (entry[field] !== null && typeof entry[field] !== "string") corrupt(`invalid audit ${field}`);
  }
  if (entry.role !== null && !ROLE_RE.test(entry.role)) corrupt("invalid audit role");
  if (entry.lease_id !== null && !LEASE_RE.test(entry.lease_id)) corrupt("invalid audit lease id");
  if (entry.grant_id !== null && !GRANT_RE.test(entry.grant_id)) corrupt("invalid audit grant id");
  if (entry.role_epoch !== null && (!isSafeInt(entry.role_epoch) || entry.role_epoch < 1)) {
    corrupt("invalid audit role epoch");
  }
}

export function validateStore(store) {
  if (!isObject(store)) corrupt("registry store must be a JSON object");
  checkKeys(store, STORE_KEYS, "registry store", corrupt);
  if (store.registry !== REGISTRY_FORMAT) corrupt("unsupported registry format");
  if (typeof store.realm !== "string" || !REALM_RE.test(store.realm)) corrupt("invalid registry realm");
  if (!isSafeInt(store.registry_epoch) || store.registry_epoch < 0) corrupt("invalid registry epoch");
  checkTimeString(store.updated_at, "registry updated_at", corrupt);
  if (!isObject(store.roles)) corrupt("registry roles must be an object");
  if (!isObject(store.grants)) corrupt("registry grants must be an object");
  if (!isObject(store.tombstones)) corrupt("registry tombstones must be an object");
  if (!Array.isArray(store.audit) || store.audit.length > MAX_AUDIT) corrupt("invalid registry audit");
  for (const [name, role] of Object.entries(store.roles)) {
    if (!ROLE_RE.test(name)) corrupt("invalid role map key");
    validateRole(role, store.realm, store.updated_at);
    if (role.role !== name) corrupt("role map key does not match record");
  }
  for (const [id, grant] of Object.entries(store.grants)) {
    validateGrant(grant, store);
    if (grant.grant_id !== id) corrupt("grant map key does not match record");
  }
  for (const [key, tombstone] of Object.entries(store.tombstones)) {
    validateTombstone(tombstone, key);
  }
  let previousSeq = 0;
  for (const entry of store.audit) {
    validateAuditEntry(entry, previousSeq);
    previousSeq = entry.seq;
  }
  if (store.registry_epoch > 0 && store.audit.length === 0) {
    // A mutated registry without any audit trail is not acceptable.
    corrupt("registry epoch advanced without audit entries");
  }
  if (store.registry_epoch === 0 && (Object.keys(store.roles).length > 0 || Object.keys(store.grants).length > 0 || Object.keys(store.tombstones).length > 0)) {
    corrupt("registry state exists at epoch 0");
  }
  if (store.registry_epoch > 0 && store.audit[store.audit.length - 1].registry_epoch !== store.registry_epoch) {
    corrupt("audit registry epoch does not match the store");
  }
  for (const [key, tombstone] of Object.entries(store.tombstones)) {
    if (tombstone.kind === "lease") {
      const role = store.roles[tombstone.role];
      if (!role) corrupt("lease tombstone references an unknown role");
      if (tombstone.role_epoch >= role.role_epoch) {
        corrupt("lease tombstone epoch is not behind the role epoch");
      }
    } else {
      const grant = store.grants[tombstone.grant_id];
      if (!grant || !grant.revoked) corrupt("grant tombstone references a non-revoked grant");
    }
    void key;
  }
  const lastAuditEpoch = store.audit.length > 0 ? store.audit[store.audit.length - 1].registry_epoch : 0;
  if (lastAuditEpoch > store.registry_epoch) corrupt("audit registry epoch is ahead of store");
  return store;
}

export function loadRegistry(stateDir) {
  const file = registryPath(stateDir);
  let raw;
  try {
    raw = fs.readFileSync(file);
  } catch (err) {
    if (err && err.code === "ENOENT") {
      fail("E_UNAVAILABLE", "registry is not initialized", {
        reason: "registry_not_initialized",
        retryable: true,
      });
    }
    fail("E_UNAVAILABLE", "registry store cannot be read", { reason: "registry_unreadable", retryable: true });
  }
  let store;
  try {
    store = parseStrictJson(raw, { requireObject: true });
  } catch (err) {
    throw new RegistryCorruptError(err.message);
  }
  return validateStore(store);
}

function orderedRole(role) {
  return {
    role: role.role,
    holder: role.holder,
    lease_id: role.lease_id,
    role_epoch: role.role_epoch,
    fence: role.fence,
    topics: role.topics,
    lease_ttl_ms: role.lease_ttl_ms,
    expires_at: role.expires_at,
    handover: role.handover,
    revoked: role.revoked,
    updated_at: role.updated_at,
  };
}

function orderedGrant(grant) {
  return {
    grant_id: grant.grant_id,
    from_realm: grant.from_realm,
    to_realm: grant.to_realm,
    from_role: grant.from_role,
    to_role: grant.to_role,
    topics: grant.topics,
    valid_from: grant.valid_from,
    valid_until: grant.valid_until,
    revoked: grant.revoked,
    revoked_at: grant.revoked_at,
    created_at: grant.created_at,
    updated_at: grant.updated_at,
  };
}

function orderedTombstone(tombstone) {
  if (tombstone.kind === "lease") {
    return {
      kind: tombstone.kind,
      lease_id: tombstone.lease_id,
      role: tombstone.role,
      role_epoch: tombstone.role_epoch,
      reason: tombstone.reason,
      at: tombstone.at,
      retain_until: tombstone.retain_until,
    };
  }
  return {
    kind: tombstone.kind,
    grant_id: tombstone.grant_id,
    reason: tombstone.reason,
    at: tombstone.at,
    retain_until: tombstone.retain_until,
  };
}

function orderedAudit(entry) {
  return {
    seq: entry.seq,
    at: entry.at,
    op: entry.op,
    registry_epoch: entry.registry_epoch,
    role: entry.role,
    lease_id: entry.lease_id,
    grant_id: entry.grant_id,
    role_epoch: entry.role_epoch,
  };
}

// The field order mirrors the Go structs so both implementations can emit a
// byte-identical snapshot; map keys are sorted on both sides.
export function serializeRegistry(store) {
  const roles = {};
  for (const key of Object.keys(store.roles).sort()) roles[key] = orderedRole(store.roles[key]);
  const grants = {};
  for (const key of Object.keys(store.grants).sort()) grants[key] = orderedGrant(store.grants[key]);
  const tombstones = {};
  for (const key of Object.keys(store.tombstones).sort()) tombstones[key] = orderedTombstone(store.tombstones[key]);
  const ordered = {
    registry: store.registry,
    realm: store.realm,
    registry_epoch: store.registry_epoch,
    updated_at: store.updated_at,
    roles,
    grants,
    tombstones,
    audit: store.audit.map(orderedAudit),
  };
  return `${JSON.stringify(ordered, null, 2)}\n`;
}

function fsyncDirectory(dir) {
  let fd;
  try {
    fd = fs.openSync(dir, "r");
    fs.fsyncSync(fd);
  } catch {
    // Directory fsync is best-effort on platforms that do not support it.
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
}

export function saveRegistry(stateDir, store) {
  validateStore(store);
  const dir = path.resolve(stateDir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = registryPath(dir);
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`;
  let fd;
  try {
    fd = fs.openSync(tmp, "wx", 0o600);
    fs.writeFileSync(fd, serializeRegistry(store));
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp, file);
    fsyncDirectory(dir);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      fs.unlinkSync(tmp);
    } catch {
      // temp file may not exist
    }
    if (err instanceof RegistryError) throw err;
    fail("E_UNAVAILABLE", "registry store cannot be written", { reason: "registry_write_failed", retryable: true });
  }
}

// ---------------------------------------------------------------------------
// Read views
// ---------------------------------------------------------------------------

function isActive(role, nowMs) {
  return (
    role.holder !== null &&
    role.lease_id !== null &&
    role.expires_at !== null &&
    nowMs < new Date(role.expires_at).getTime()
  );
}

export function roleState(role, nowMs) {
  const active = isActive(role, nowMs);
  return {
    role: role.role,
    holder: role.holder,
    lease_id: role.lease_id,
    role_epoch: role.role_epoch,
    fence: role.fence,
    topics: role.topics.slice(),
    lease_ttl_ms: role.lease_ttl_ms,
    expires_at: role.expires_at,
    handover: role.handover,
    revoked: role.revoked,
    state: role.holder === null ? "unowned" : active ? "active" : "expired",
    updated_at: role.updated_at,
  };
}

export function policyView(store, { now = new Date().toISOString() } = {}) {
  const nowMs = new Date(normalizeTimestamp(now, "now")).getTime();
  const roles = {};
  for (const role of Object.values(store.roles)) {
    const state = roleState(role, nowMs);
    roles[role.role] = {
      holder: state.holder,
      role_epoch: state.role_epoch,
      lease_id: state.lease_id,
      lease_expires_at: state.expires_at,
      topics: state.topics,
      revoked: role.revoked,
    };
  }
  return { available: true, registry_epoch: store.registry_epoch, roles };
}

function tombstoneSummary(tombstone) {
  return { ...tombstone };
}

function activeTombstone(store, key, nowMs) {
  const tombstone = store.tombstones[key];
  if (!tombstone) return false;
  return nowMs < new Date(tombstone.retain_until).getTime();
}

export function grantTombstoneLive(store, grantId, nowMs) {
  return activeTombstone(store, grantKey(grantId), nowMs);
}

function denial(code, reason, message) {
  return { allowed: false, code, reason, message };
}

export function checkGrant(store, { grant_id, to_realm, to_role, topic, now }) {
  const nowMs = new Date(normalizeTimestamp(now, "now")).getTime();
  if (typeof grant_id !== "string" || !GRANT_RE.test(grant_id)) {
    fail("E_PROTO", "grant id is invalid", { reason: "invalid_grant_id" });
  }
  if (typeof to_realm !== "string" || !REALM_RE.test(to_realm)) {
    fail("E_PROTO", "target realm is invalid", { reason: "invalid_realm" });
  }
  if (typeof to_role !== "string" || !ROLE_RE.test(to_role)) {
    fail("E_PROTO", "target role is invalid", { reason: "invalid_role" });
  }
  if (!isValidTopic(topic)) {
    fail("E_PROTO", "topic is invalid", { reason: "invalid_topic" });
  }
  const grant = store.grants[grant_id];
  // Unknown grant and wrong target deliberately share one code so a caller
  // cannot enumerate grants by error shape.
  if (!grant) {
    return denial("E_REALM_DENIED", "grant_unknown", "no usable cross-realm grant");
  }
  if (grant.revoked || activeTombstone(store, grantKey(grant_id), nowMs)) {
    return denial("E_REALM_DENIED", "grant_revoked", "no usable cross-realm grant");
  }
  if (grant.to_realm !== to_realm || grant.to_role !== to_role) {
    return denial("E_REALM_DENIED", "grant_target_mismatch", "no usable cross-realm grant");
  }
  const from = new Date(grant.valid_from).getTime();
  const until = new Date(grant.valid_until).getTime();
  if (nowMs < from) {
    return denial("E_REALM_DENIED", "grant_not_yet_valid", "no usable cross-realm grant");
  }
  if (nowMs >= until) {
    return denial("E_REALM_DENIED", "grant_expired", "no usable cross-realm grant");
  }
  if (!grant.topics.includes(topic)) {
    // Same code/reason as a local role topic denial; the topic is never echoed.
    return denial("E_ROLE_FORBIDDEN", "topic_scope_denied", "topic is not authorized");
  }
  return { allowed: true, code: null, reason: null, message: null, grant_id };
}

// ---------------------------------------------------------------------------
// Mutation helpers
// ---------------------------------------------------------------------------

function requireRoleName(value) {
  if (typeof value !== "string" || !ROLE_RE.test(value)) {
    fail("E_PROTO", "role is invalid", { reason: "invalid_role" });
  }
  return value;
}

function requirePrincipal(value, label = "holder") {
  if (typeof value !== "string" || !PRINCIPAL_RE.test(value)) {
    fail("E_PROTO", `${label} is invalid`, { reason: "invalid_principal" });
  }
  return value;
}

function requireLeaseId(value) {
  if (typeof value !== "string" || !LEASE_RE.test(value)) {
    fail("E_PROTO", "lease id is invalid", { reason: "invalid_lease_id" });
  }
  return value;
}

function requireEpoch(value, label = "role_epoch") {
  if (!isSafeInt(value) || value < 0) {
    fail("E_PROTO", `${label} must be a non-negative integer`, { reason: "invalid_epoch" });
  }
  return value;
}

function requireTtl(value) {
  if (value === undefined || value === null) return DEFAULT_LEASE_TTL_MS;
  if (!isSafeInt(value) || value < MIN_LEASE_TTL_MS || value > MAX_LEASE_TTL_MS) {
    fail("E_PROTO", `ttl must be ${MIN_LEASE_TTL_MS}..${MAX_LEASE_TTL_MS} milliseconds`, {
      reason: "invalid_ttl",
    });
  }
  return value;
}

function requireHandover(value) {
  if (value === undefined || value === null) return null;
  if (!HANDOVER.has(value)) {
    fail("E_PROTO", "handover must be pending or drop", { reason: "invalid_handover" });
  }
  return value;
}

function newLeaseId() {
  return `lease-${crypto.randomUUID()}`;
}

function newGrantId() {
  return `grant-${crypto.randomUUID()}`;
}

function leaseTombstone(store, role, now, reason) {
  const at = now;
  const base = Math.max(role.lease_ttl_ms, DEFAULT_LEASE_TTL_MS) + CLOCK_SKEW_MS;
  const retainUntil = new Date(
    Math.max(new Date(at).getTime() + base, new Date(at).getTime() + TOMBSTONE_MIN_RETENTION_MS)
  ).toISOString();
  const tombstone = {
    kind: "lease",
    lease_id: role.lease_id,
    role: role.role,
    role_epoch: role.role_epoch,
    reason,
    at,
    retain_until: retainUntil,
  };
  store.tombstones[roleKey(role.lease_id)] = tombstone;
  return tombstone;
}

function grantTombstone(store, grant, now, reason) {
  const at = now;
  const validity = new Date(grant.valid_until).getTime() - new Date(grant.valid_from).getTime();
  const role = store.roles[grant.from_role];
  const leaseTtl = role ? role.lease_ttl_ms : DEFAULT_LEASE_TTL_MS;
  const base = Math.max(leaseTtl, validity) + CLOCK_SKEW_MS;
  const atMs = new Date(at).getTime();
  const retainUntil = new Date(
    Math.max(
      atMs + base,
      atMs + TOMBSTONE_MIN_RETENTION_MS,
      new Date(grant.valid_until).getTime() + CLOCK_SKEW_MS
    )
  ).toISOString();
  const tombstone = {
    kind: "grant",
    grant_id: grant.grant_id,
    reason,
    at,
    retain_until: retainUntil,
  };
  store.tombstones[grantKey(grant.grant_id)] = tombstone;
  return tombstone;
}

function appendAudit(store, params, op, { role = null, leaseId = null, grantId = null, roleEpoch = null } = {}) {
  const last = store.audit.length > 0 ? store.audit[store.audit.length - 1].seq : 0;
  const entry = {
    seq: last + 1,
    at: params.now,
    op,
    registry_epoch: store.registry_epoch,
    role,
    lease_id: leaseId,
    grant_id: grantId,
    role_epoch: roleEpoch,
  };
  if (entry.role === null && role !== null) entry.role = role;
  store.audit.push(entry);
  if (store.audit.length > MAX_AUDIT) store.audit.splice(0, store.audit.length - MAX_AUDIT);
}

function advance(store, params) {
  store.registry_epoch += 1;
  store.updated_at = params.now;
}

function currentRole(store, roleName) {
  const role = store.roles[roleName];
  if (!role) fail("E_ROLE_FORBIDDEN", "role is not registered", { reason: "role_unknown" });
  return role;
}

function checkLeaseBinding(role, leaseId, epoch, nowMs) {
  if (role.lease_id !== leaseId) {
    fail("E_LEASE_EXPIRED", "lease is not current", { reason: "lease_mismatch" });
  }
  if (role.role_epoch !== epoch) {
    fail("E_FENCE_STALE", "role epoch is stale", { reason: "role_epoch_stale" });
  }
  if (!isActive(role, nowMs)) {
    fail("E_LEASE_EXPIRED", "lease has expired", { reason: "lease_expired" });
  }
}

// ---------------------------------------------------------------------------
// Operations
// ---------------------------------------------------------------------------

function opShow(store, params) {
  const nowMs = new Date(params.now).getTime();
  const byName = (left, right) => (left < right ? -1 : left > right ? 1 : 0);
  return {
    op: "registry.show",
    realm: store.realm,
    registry_epoch: store.registry_epoch,
    updated_at: store.updated_at,
    roles: Object.keys(store.roles)
      .sort(byName)
      .map((key) => roleState(store.roles[key], nowMs)),
    grants: Object.keys(store.grants)
      .sort(byName)
      .map((key) => ({ ...store.grants[key] })),
    tombstones: Object.keys(store.tombstones)
      .sort(byName)
      .map((key) => tombstoneSummary(store.tombstones[key])),
    audit_count: store.audit.length,
  };
}

function opRoleList(store, params) {
  const nowMs = new Date(params.now).getTime();
  return {
    op: "role.list",
    roles: Object.values(store.roles)
      .sort((left, right) => (left.role < right.role ? -1 : left.role > right.role ? 1 : 0))
      .map((role) => roleState(role, nowMs)),
  };
}

function opRoleGet(store, params) {
  const role = currentRole(store, requireRoleName(params.role));
  return { op: "role.get", role: roleState(role, new Date(params.now).getTime()) };
}

function opLeaseClaim(store, params) {
  const roleName = requireRoleName(params.role);
  const holder = requirePrincipal(params.holder);
  const ttl = requireTtl(params.ttl_ms);
  const expectedEpoch = requireEpoch(params.expected_epoch, "expected_epoch");
  const handover = requireHandover(params.handover);
  const topics = params.topics === undefined || params.topics === null ? null : normalizeTopics(params.topics);
  const leaseId = params.lease_id === undefined || params.lease_id === null ? newLeaseId() : requireLeaseId(params.lease_id);
  const nowMs = new Date(params.now).getTime();
  const expiresAt = new Date(nowMs + ttl).toISOString();
  const existing = store.roles[roleName];
  let tombstone = null;
  let roleEpoch;

  if (!existing) {
    if (expectedEpoch !== 0) {
      fail("E_FENCE_STALE", "expected epoch does not match the registry", { reason: "expected_epoch_mismatch" });
    }
    roleEpoch = 1;
    store.roles[roleName] = {
      role: roleName,
      holder,
      lease_id: leaseId,
      role_epoch: roleEpoch,
      fence: roleEpoch,
      topics: topics ?? BUILTIN_TOPICS.slice(),
      lease_ttl_ms: ttl,
      expires_at: expiresAt,
      handover: handover ?? "pending",
      revoked: false,
      updated_at: params.now,
    };
  } else {
    if (existing.role_epoch !== expectedEpoch) {
      fail("E_FENCE_STALE", "expected epoch does not match the registry", {
        reason: "expected_epoch_mismatch",
        detail: { current_epoch: existing.role_epoch },
      });
    }
    if (isActive(existing, nowMs)) {
      const hint = existing.holder ? `${existing.holder.slice(0, 16)}…` : "unknown";
      fail("E_ROLE_CONFLICT", "role already has an active lease", {
        reason: "role_conflict",
        detail: { current_epoch: existing.role_epoch, holder_hint: hint },
      });
    }
    if (existing.lease_id !== null) {
      tombstone = leaseTombstone(store, existing, params.now, "expired");
    }
    roleEpoch = existing.role_epoch + 1;
    store.roles[roleName] = {
      role: roleName,
      holder,
      lease_id: leaseId,
      role_epoch: roleEpoch,
      fence: roleEpoch,
      topics: topics ?? existing.topics,
      lease_ttl_ms: ttl,
      expires_at: expiresAt,
      handover: handover ?? existing.handover,
      revoked: false,
      updated_at: params.now,
    };
  }
  advance(store, params);
  appendAudit(store, params, "lease.claim", { role: roleName, leaseId, roleEpoch });
  return {
    op: "lease.claim",
    role: roleState(store.roles[roleName], nowMs),
    tombstone,
    registry_epoch: store.registry_epoch,
  };
}

function opLeaseRenew(store, params) {
  const roleName = requireRoleName(params.role);
  const leaseId = requireLeaseId(params.lease_id);
  const epoch = requireEpoch(params.role_epoch);
  const ttl = requireTtl(params.ttl_ms);
  const role = currentRole(store, roleName);
  const nowMs = new Date(params.now).getTime();
  checkLeaseBinding(role, leaseId, epoch, nowMs);
  role.lease_ttl_ms = ttl;
  role.expires_at = new Date(nowMs + ttl).toISOString();
  role.updated_at = params.now;
  advance(store, params);
  appendAudit(store, params, "lease.renew", { role: roleName, leaseId, roleEpoch: role.role_epoch });
  return { op: "lease.renew", role: roleState(role, nowMs), registry_epoch: store.registry_epoch };
}

function opLeaseRelease(store, params) {
  const roleName = requireRoleName(params.role);
  const leaseId = requireLeaseId(params.lease_id);
  const epoch = requireEpoch(params.role_epoch);
  const role = currentRole(store, roleName);
  const nowMs = new Date(params.now).getTime();
  checkLeaseBinding(role, leaseId, epoch, nowMs);
  const tombstone = leaseTombstone(store, role, params.now, "released");
  role.holder = null;
  role.lease_id = null;
  role.expires_at = null;
  role.role_epoch += 1;
  role.fence = role.role_epoch;
  role.updated_at = params.now;
  advance(store, params);
  appendAudit(store, params, "lease.release", { role: roleName, leaseId, roleEpoch: role.role_epoch });
  return {
    op: "lease.release",
    role: roleState(role, nowMs),
    tombstone,
    registry_epoch: store.registry_epoch,
  };
}

function opLeaseTransfer(store, params) {
  const roleName = requireRoleName(params.role);
  const leaseId = requireLeaseId(params.lease_id);
  const epoch = requireEpoch(params.role_epoch);
  const holder = requirePrincipal(params.holder);
  const ttl = requireTtl(params.ttl_ms);
  const role = currentRole(store, roleName);
  const nowMs = new Date(params.now).getTime();
  checkLeaseBinding(role, leaseId, epoch, nowMs);
  const tombstone = leaseTombstone(store, role, params.now, "transferred");
  role.holder = holder;
  role.lease_id = newLeaseId();
  role.role_epoch += 1;
  role.fence = role.role_epoch;
  role.lease_ttl_ms = ttl;
  role.expires_at = new Date(nowMs + ttl).toISOString();
  role.updated_at = params.now;
  advance(store, params);
  appendAudit(store, params, "lease.transfer", { role: roleName, leaseId: role.lease_id, roleEpoch: role.role_epoch });
  return {
    op: "lease.transfer",
    role: roleState(role, nowMs),
    previous_tombstone: tombstone,
    registry_epoch: store.registry_epoch,
  };
}

function opLeaseRevoke(store, params) {
  const roleName = requireRoleName(params.role);
  const role = currentRole(store, roleName);
  const leaseId = requireLeaseId(params.lease_id);
  const epoch = params.role_epoch === undefined ? null : requireEpoch(params.role_epoch);
  const nowMs = new Date(params.now).getTime();
  const tombstone = store.tombstones[roleKey(leaseId)];
  if (role.revoked && role.holder === null && tombstone && tombstone.reason === "revoked") {
    return {
      op: "lease.revoke",
      idempotent: true,
      role: roleState(role, nowMs),
      tombstone: tombstoneSummary(tombstone),
      registry_epoch: store.registry_epoch,
    };
  }
  if (role.lease_id !== leaseId) {
    fail("E_LEASE_EXPIRED", "lease is not current", { reason: "lease_mismatch" });
  }
  if (epoch !== null && role.role_epoch !== epoch) {
    fail("E_FENCE_STALE", "role epoch is stale", { reason: "role_epoch_stale" });
  }
  if (!isActive(role, nowMs)) {
    fail("E_LEASE_EXPIRED", "lease has expired", { reason: "lease_expired" });
  }
  const created = leaseTombstone(store, role, params.now, "revoked");
  role.holder = null;
  role.lease_id = null;
  role.expires_at = null;
  role.role_epoch += 1;
  role.fence = role.role_epoch;
  role.revoked = true;
  role.updated_at = params.now;
  advance(store, params);
  appendAudit(store, params, "lease.revoke", { role: roleName, leaseId, roleEpoch: role.role_epoch });
  return {
    op: "lease.revoke",
    idempotent: false,
    role: roleState(role, nowMs),
    tombstone: created,
    registry_epoch: store.registry_epoch,
  };
}

function opGrantCreate(store, params) {
  const fromRealm = params.from_realm;
  if (typeof fromRealm !== "string" || !REALM_RE.test(fromRealm)) {
    fail("E_PROTO", "from_realm is invalid", { reason: "invalid_realm" });
  }
  if (fromRealm !== store.realm) {
    fail("E_REALM_DENIED", "only the local realm authority can issue a grant", { reason: "grant_issuer_not_local" });
  }
  const toRealm = params.to_realm;
  if (typeof toRealm !== "string" || !REALM_RE.test(toRealm)) {
    fail("E_PROTO", "to_realm is invalid", { reason: "invalid_realm" });
  }
  if (toRealm === store.realm) {
    fail("E_POLICY", "a cross-realm grant must target another realm", { reason: "grant_target_local" });
  }
  const fromRoleName = requireRoleName(params.from_role);
  const toRole = requireRoleName(params.to_role);
  const role = currentRole(store, fromRoleName);
  const topics = normalizeTopics(params.topics);
  for (const topic of topics) {
    if (!role.topics.includes(topic)) {
      fail("E_POLICY", "grant topics must be a subset of the local role scope", { reason: "grant_scope_widening" });
    }
  }
  const validFrom = normalizeTimestamp(params.valid_from, "valid_from");
  const validUntil = normalizeTimestamp(params.valid_until, "valid_until");
  const validity = new Date(validUntil).getTime() - new Date(validFrom).getTime();
  if (validity <= 0 || validity > MAX_GRANT_VALIDITY_MS) {
    fail("E_POLICY", "grant validity window is invalid", { reason: "invalid_grant_window" });
  }
  if (new Date(validUntil).getTime() <= new Date(params.now).getTime()) {
    fail("E_POLICY", "grant validity window is already closed", { reason: "invalid_grant_window" });
  }
  const grantId = params.grant_id === undefined || params.grant_id === null ? newGrantId() : params.grant_id;
  if (typeof grantId !== "string" || !GRANT_RE.test(grantId)) {
    fail("E_PROTO", "grant id is invalid", { reason: "invalid_grant_id" });
  }
  if (store.grants[grantId] || activeTombstone(store, grantKey(grantId), new Date(params.now).getTime())) {
    fail("E_POLICY", "grant id is already in use or tombstoned", { reason: "grant_exists" });
  }
  const grant = {
    grant_id: grantId,
    from_realm: store.realm,
    to_realm: toRealm,
    from_role: fromRoleName,
    to_role: toRole,
    topics,
    valid_from: validFrom,
    valid_until: validUntil,
    revoked: false,
    revoked_at: null,
    created_at: params.now,
    updated_at: params.now,
  };
  store.grants[grantId] = grant;
  advance(store, params);
  appendAudit(store, params, "grant.create", { role: fromRoleName, grantId });
  return { op: "grant.create", grant: { ...grant }, registry_epoch: store.registry_epoch };
}

function opGrantRevoke(store, params) {
  if (typeof params.grant_id !== "string" || !GRANT_RE.test(params.grant_id)) {
    fail("E_PROTO", "grant id is invalid", { reason: "invalid_grant_id" });
  }
  const grant = store.grants[params.grant_id];
  if (!grant) {
    fail("E_REALM_DENIED", "grant is unknown", { reason: "grant_unknown" });
  }
  if (grant.revoked) {
    return {
      op: "grant.revoke",
      idempotent: true,
      grant: { ...grant },
      tombstone: store.tombstones[grantKey(grant.grant_id)] ?? null,
      registry_epoch: store.registry_epoch,
    };
  }
  grant.revoked = true;
  grant.revoked_at = params.now;
  grant.updated_at = params.now;
  const tombstone = grantTombstone(store, grant, params.now, "revoked");
  advance(store, params);
  appendAudit(store, params, "grant.revoke", { grantId: grant.grant_id });
  return {
    op: "grant.revoke",
    idempotent: false,
    grant: { ...grant },
    tombstone,
    registry_epoch: store.registry_epoch,
  };
}

function opGrantList(store, params) {
  const nowMs = new Date(params.now).getTime();
  const includeRevoked = params.all === true;
  return {
    op: "grant.list",
    grants: Object.values(store.grants)
      .filter((grant) => includeRevoked || !grant.revoked)
      .sort((left, right) => (left.grant_id < right.grant_id ? -1 : left.grant_id > right.grant_id ? 1 : 0))
      .map((grant) => ({
        ...grant,
        state: grant.revoked ? "revoked" : nowMs >= new Date(grant.valid_until).getTime()
          ? "expired"
          : nowMs < new Date(grant.valid_from).getTime()
            ? "not_yet_valid"
            : "active",
      })),
  };
}

function opGrantCheck(store, params) {
  const decision = checkGrant(store, params);
  if (!decision.allowed) {
    fail(decision.code, decision.message, { reason: decision.reason });
  }
  return { op: "grant.check", allowed: true, grant_id: decision.grant_id, at: params.now };
}

function opReport(store, params) {
  const nowMs = new Date(params.now).getTime();
  const roles = Object.values(store.roles);
  const grants = Object.values(store.grants);
  const tombstones = Object.values(store.tombstones);
  const problems = [];
  for (const role of roles) {
    if (role.holder !== null && !isActive(role, nowMs)) problems.push({ kind: "lease_expired", role: role.role });
    if (role.revoked) problems.push({ kind: "role_revoked", role: role.role });
  }
  for (const grant of grants) {
    if (grant.revoked) continue;
    if (nowMs >= new Date(grant.valid_until).getTime()) problems.push({ kind: "grant_expired", grant_id: grant.grant_id });
    if (nowMs < new Date(grant.valid_from).getTime()) problems.push({ kind: "grant_not_yet_valid", grant_id: grant.grant_id });
  }
  return {
    op: "registry.report",
    realm: store.realm,
    registry_epoch: store.registry_epoch,
    updated_at: store.updated_at,
    roles: {
      total: roles.length,
      active: roles.filter((role) => isActive(role, nowMs)).length,
      expired: roles.filter((role) => role.holder !== null && !isActive(role, nowMs)).length,
      unowned: roles.filter((role) => role.holder === null).length,
      revoked: roles.filter((role) => role.revoked).length,
    },
    grants: {
      total: grants.length,
      active: grants.filter(
        (grant) =>
          !grant.revoked &&
          nowMs >= new Date(grant.valid_from).getTime() &&
          nowMs < new Date(grant.valid_until).getTime()
      ).length,
      revoked: grants.filter((grant) => grant.revoked).length,
    },
    tombstones: {
      total: tombstones.length,
      live: tombstones.filter((tombstone) => nowMs < new Date(tombstone.retain_until).getTime()).length,
      retention_floor_days: TOMBSTONE_MIN_RETENTION_MS / (24 * 60 * 60 * 1000),
    },
    audit_count: store.audit.length,
    problems,
  };
}

function opAudit(store, params) {
  const limit = params.limit === undefined ? 100 : params.limit;
  if (!isSafeInt(limit) || limit < 1 || limit > MAX_AUDIT) {
    fail("E_PROTO", "limit must be a positive integer", { reason: "invalid_limit" });
  }
  const entries = store.audit.slice(-limit).map((entry) => ({ ...entry }));
  return { op: "registry.audit", entries, total: store.audit.length };
}

function opVerify(store) {
  // loadRegistry already validates strict JSON, schema, ranges and invariants.
  return {
    op: "registry.verify",
    ok: true,
    realm: store.realm,
    registry_epoch: store.registry_epoch,
    checks: {
      strict_json: "ok",
      schema: "ok",
      epochs_monotonic: "ok",
      fence_matches_epoch: "ok",
      tombstone_retention: "ok",
      grant_scope_subset: "ok",
    },
  };
}

function opMaintain(store, params, apply) {
  const nowMs = new Date(params.now).getTime();
  const removedTombstones = [];
  for (const [key, tombstone] of Object.entries(store.tombstones)) {
    if (nowMs >= new Date(tombstone.retain_until).getTime()) {
      removedTombstones.push(key);
      if (apply) delete store.tombstones[key];
    }
  }
  let removedAudit = 0;
  const keep = [];
  for (const entry of store.audit) {
    if (nowMs >= new Date(entry.at).getTime() + MAX_AUDIT_AGE_MS) {
      removedAudit += 1;
    } else {
      keep.push(entry);
    }
  }
  if (apply && removedAudit > 0) store.audit = keep;
  const changed = removedTombstones.length > 0 || removedAudit > 0;
  if (apply && changed) {
    advance(store, params);
    appendAudit(store, params, "registry.maintain", {});
  }
  return {
    op: "registry.maintain",
    applied: apply,
    dry_run: !apply,
    changed,
    would_remove_tombstones: removedTombstones,
    removed_tombstones: apply ? removedTombstones : [],
    would_remove_audit: removedAudit,
    removed_audit: apply ? removedAudit : 0,
    retained_tombstones: Object.keys(store.tombstones).length,
    retained_audit: store.audit.length,
    registry_epoch: store.registry_epoch,
  };
}

function applyOperation(store, op, params, { apply }) {
  switch (op) {
    case "show":
      return opShow(store, params);
    case "verify":
      return opVerify(store);
    case "role-list":
      return opRoleList(store, params);
    case "role-get":
      return opRoleGet(store, params);
    case "lease-claim":
      return opLeaseClaim(store, params);
    case "lease-renew":
      return opLeaseRenew(store, params);
    case "lease-release":
      return opLeaseRelease(store, params);
    case "lease-transfer":
      return opLeaseTransfer(store, params);
    case "lease-revoke":
      return opLeaseRevoke(store, params);
    case "grant-create":
      return opGrantCreate(store, params);
    case "grant-revoke":
      return opGrantRevoke(store, params);
    case "grant-list":
      return opGrantList(store, params);
    case "grant-check":
      return opGrantCheck(store, params);
    case "report":
      return opReport(store, params);
    case "audit":
      return opAudit(store, params);
    case "maintain":
      return opMaintain(store, params, apply);
    default:
      fail("E_UNSUPPORTED", `unsupported registry operation: ${op}`, { reason: "unsupported_operation" });
  }
}

const READ_OPS = new Set([
  "show",
  "verify",
  "role-list",
  "role-get",
  "grant-list",
  "grant-check",
  "report",
  "audit",
]);

export function runRegistryOp(stateDir, op, params = {}) {
  const normalized = { ...params };
  normalized.now = normalizeTimestamp(params.now ?? new Date().toISOString(), "now");
  const dryRun = params.dry_run === true;
  const apply = params.apply === true;
  if (dryRun && apply) {
    fail("E_PROTO", "--dry-run and --apply are mutually exclusive", { reason: "conflicting_flags" });
  }
  if (!READ_OPS.has(op) && !MUTATION_OPS.has(op)) {
    fail("E_UNSUPPORTED", `unsupported registry operation: ${op}`, { reason: "unsupported_operation" });
  }
  const current = loadRegistry(stateDir);
  const working = structuredClone(current);
  const result = applyOperation(working, op, normalized, { apply });
  const effectiveDryRun = READ_OPS.has(op) ? false : op === "maintain" ? !apply : dryRun;
  let applied = false;
  if (!READ_OPS.has(op) && !effectiveDryRun && result.idempotent !== true) {
    if (op !== "maintain" || result.changed) {
      saveRegistry(stateDir, working);
      applied = true;
    }
  }
  return {
    ok: true,
    dry_run: effectiveDryRun,
    applied,
    ...result,
  };
}

export function initRegistry(stateDir, { realm, now = new Date().toISOString(), actor = null } = {}) {
  const at = normalizeTimestamp(now, "now");
  if (typeof realm !== "string" || !REALM_RE.test(realm)) {
    fail("E_PROTO", "realm is invalid", { reason: "invalid_realm" });
  }
  const file = registryPath(stateDir);
  if (fs.existsSync(file)) {
    fail("E_POLICY", "registry is already initialized", { reason: "registry_exists" });
  }
  const store = emptyStore(realm, at);
  const entry = {
    seq: 1,
    at,
    op: "init",
    registry_epoch: 0,
    role: null,
    lease_id: null,
    grant_id: null,
    role_epoch: null,
  };
  if (actor !== null) {
    requirePrincipal(actor, "actor");
  }
  store.audit.push(entry);
  store.registry_epoch = 0;
  saveRegistry(stateDir, store);
  return {
    ok: true,
    op: "registry.init",
    realm,
    registry_epoch: 0,
  };
}

// ---------------------------------------------------------------------------
// CLI argument vocabulary (shared by the Node and Go CLIs)
// ---------------------------------------------------------------------------

export function registryOpNames() {
  return [
    "init",
    "show",
    "verify",
    "role-list",
    "role-get",
    "lease-claim",
    "lease-renew",
    "lease-release",
    "lease-transfer",
    "lease-revoke",
    "grant-create",
    "grant-revoke",
    "grant-list",
    "grant-check",
    "report",
    "maintain",
    "audit",
  ];
}
