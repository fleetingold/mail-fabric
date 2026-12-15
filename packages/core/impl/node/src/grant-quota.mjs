// Local grant quota (Shape A) for the mail-fabric Node implementation.
//
// Scope (docs/quota-distributed-design-20261213.md §3, docs/grant-quota-20261214.md):
// a separate per-grant, fixed-window layer. It uses its own files
// (grant-quota-config.json, grant-quota.json, grant-quota.lock) and never
// changes the v1 quota state/config semantics.
//
// Shape A exactness: a grant targets one role; the broker may only count the
// grant while it holds that role's current lease/fence. The role lease view is
// read from the local registry (lease_id, role_epoch, fence, expires_at) and is
// bound into the bucket. A missing/expired lease, or a lease change inside one
// window, fails closed instead of spending from a bucket whose authority is no
// longer exclusive. This is the zero-new-machinery shape: no Redis, no DB, no
// shared volume, no wire change.
//
// Fail-closed rules:
//   - missing/corrupt config or state is E_UNAVAILABLE, never "allow";
//   - a live lock times out as E_UNAVAILABLE/grant_quota_lock_timeout;
//   - a grant without max_msgs_per_min is unlimited (G5) and writes no bucket;
//   - a no-grant message (no grant_id) is not a grant-quota decision;
//   - a rejection is counted and appended to a bounded audit trail.
//
// Error codes are the frozen spec set: E_RATE_LIMIT for window exhaustion,
// E_UNAVAILABLE for store/lease unavailability, E_POLICY for invalid config or
// limit, E_PROTO for a malformed check request.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { checkQuota } from "./quota.mjs";
import {
  checkSharedGrantQuota,
  initSharedStore,
  reportSharedGrantQuota,
  showSharedGrantQuota,
  verifySharedGrantQuota,
} from "./grant-quota-shared.mjs";
import { runVolumeProbe } from "./grant-quota-probe.mjs";

export const GRANT_QUOTA_FORMAT = "mf-grant-quota/1";
export const GRANT_CONFIG_FORMAT = "mf-grant-quota-config/1";
export const GRANT_SHARED_FORMAT = "mf-grant-quota-shared/1";
export const GRANT_SHARD_FORMAT = "mf-grant-quota-shard/1";
export const GRANT_LEASE_FORMAT = "mf-grant-quota-lease/1";
export const GRANT_PARTITION_FORMAT = "mf-grant-quota-partition/1";
export const GRANT_STATE_FILE = "grant-quota.json";
export const GRANT_CONFIG_FILE = "grant-quota-config.json";
export const GRANT_LOCK_FILE = "grant-quota.lock";
export const GRANT_SHARED_DIR = "shared";
export const GRANT_PARTITION_DIR = "partitioned";

export const GRANT_WINDOW_MS = 60_000;
export const GRANT_MIN_LIMIT = 1;
export const GRANT_MAX_LIMIT = 60_000;
export const GRANT_MODES = ["off", "observe", "enforce"];
export const GRANT_ABSENT_POLICIES = ["unlimited", "default"];

export const GRANT_LIMITS = Object.freeze({
  window_ms: GRANT_WINDOW_MS,
  max_audit: 1_000,
  default_lock_timeout_ms: 2_000,
  default_lock_stale_ms: 30_000,
  lock_retry_ms: 20,
  role_lease_retry_ms: 1_000,
  max_retry_after_ms: GRANT_WINDOW_MS,
  min_retry_after_ms: 100,
  shared_reservation_ring: 64,
  shared_max_shards: 256,
  shared_max_reserve_block: 256,
  partition_max_brokers: 256,
});

const MODE_SET = new Set(GRANT_MODES);
const ABSENT_SET = new Set(GRANT_ABSENT_POLICIES);
const GRANT_RE = /^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const ROLE_RE = /^[a-z][a-z0-9-]{1,31}$/;
const LEASE_RE = /^lease-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const BROKER_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/;
const BOOT_RE = /^[A-Za-z0-9-]{8,64}$/;
const TIMESTAMP_IN_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$/;
const TIMESTAMP_CANONICAL_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const CONFIG_KEYS = ["format", "mode", "window_ms", "absent", "default_limit", "store", "metrics"];
const CONFIG_OPTIONAL_KEYS = ["shared", "partition"];
const STORE_KEYS = ["kind"];
const SHARED_KEYS = ["shard_count", "lease_ttl_ms", "renew_ms", "reserve_block", "lock_timeout_ms"];
const SHARED_OPTIONAL_KEYS = ["deployment"];
const SHARED_DEPLOYMENTS = ["same-host", "multi-host"];
const PARTITION_KEYS = ["broker_count", "broker_index"];
const METRICS_KEYS = ["enabled"];
const STATE_KEYS = ["format", "realm", "updated_at", "buckets", "counters", "audit"];
const BUCKET_KEYS = [
  "grant_id",
  "role",
  "role_epoch",
  "lease_id",
  "window_ms",
  "window_start_ms",
  "limit",
  "used",
  "remaining",
  "shadow_used",
  "updated_at",
];
const COUNTER_KEYS = ["accepted", "rejected", "would_deny", "unavailable", "clock_rollback", "by_code"];
const AUDIT_KEYS = [
  "seq",
  "at",
  "op",
  "decision",
  "code",
  "reason",
  "grant_id",
  "role",
  "role_epoch",
  "lease_id",
  "retry_after_ms",
];
const REQUEST_KEYS = ["grant_id", "limit", "role_lease"];
const ROLE_LEASE_KEYS = ["role", "role_epoch", "lease_id", "fence", "expires_at"];
const MANIFEST_KEYS = ["format", "shard_count", "window_ms", "realm", "created_at", "updated_at"];
const SHARD_KEYS = [
  "format",
  "shard",
  "shard_count",
  "epoch",
  "seq",
  "updated_at",
  "buckets",
  "recent_reservations",
  "counters",
];
const SHARD_BUCKET_KEYS = ["window_start_ms", "limit", "used", "remaining"];
const RESERVATION_KEYS = ["reservation_id", "key", "window_start_ms", "count", "epoch"];
const SHARD_COUNTER_KEYS = [
  "rejected",
  "would_deny",
  "unavailable",
  "clock_rollback",
  "reserved_waste",
  "reservations",
  "by_code",
];
const LEASE_KEYS = [
  "format",
  "shard",
  "owner",
  "owner_boot",
  "epoch",
  "acquired_at",
  "renewed_at",
  "expires_at",
  "ttl_ms",
];
const PARTITION_MANIFEST_KEYS = [
  "format",
  "broker_count",
  "broker_index",
  "realm",
  "created_at",
  "updated_at",
];

const sleepBuffer = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  if (ms > 0) Atomics.wait(sleepBuffer, 0, 0, ms);
}

export class GrantQuotaError extends Error {
  constructor(code, reason, message, { retryable = false, detail = null, retryAfterMs = null } = {}) {
    super(message);
    this.name = "GrantQuotaError";
    this.code = code;
    this.reason = reason;
    this.retryable = retryable;
    this.detail = detail;
    this.retry_after_ms = retryAfterMs;
  }

  toJSON() {
    return {
      code: this.code,
      reason: this.reason,
      message: this.message,
      retryable: this.retryable,
      detail: this.detail,
    };
  }
}

function fail(code, reason, message, options) {
  throw new GrantQuotaError(code, reason, message, options);
}

function unavailable(reason, message, detail = null) {
  fail("E_UNAVAILABLE", reason, message, { retryable: true, detail });
}

function invalidConfig(message) {
  fail("E_POLICY", "grant_quota_config_invalid", `grant quota config is invalid: ${message}`);
}

function corruptState(message) {
  unavailable("grant_quota_state_corrupt", `grant quota state is corrupt: ${message}`);
}

function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertObject(value, label) {
  if (!isObject(value)) corruptState(`${label} must be an object`);
  return value;
}

function assertExactKeys(object, allowed, label) {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(object)) {
    if (!allowedSet.has(key)) corruptState(`${label} has unknown field ${JSON.stringify(key)}`);
  }
  for (const key of allowed) {
    if (!Object.prototype.hasOwnProperty.call(object, key)) {
      corruptState(`${label} is missing field ${JSON.stringify(key)}`);
    }
  }
}

function assertConfigExactKeys(object, allowed, label, optional = []) {
  const allowedSet = new Set([...allowed, ...optional]);
  for (const key of Object.keys(object)) {
    if (!allowedSet.has(key)) invalidConfig(`${label} has unknown field ${JSON.stringify(key)}`);
  }
  for (const key of allowed) {
    if (!Object.prototype.hasOwnProperty.call(object, key)) {
      invalidConfig(`${label} is missing field ${JSON.stringify(key)}`);
    }
  }
}

function isSafeInteger(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

export function canonicalTimestamp(ms) {
  return new Date(ms).toISOString();
}

export function normalizeTimestamp(value, label = "now") {
  if (typeof value !== "string" || !TIMESTAMP_IN_RE.test(value)) {
    fail("E_PROTO", "invalid_timestamp", `${label} must be an RFC 3339 timestamp`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    fail("E_PROTO", "invalid_timestamp", `${label} is not a valid timestamp`);
  }
  const iso = canonicalTimestamp(ms);
  if (!TIMESTAMP_CANONICAL_RE.test(iso)) {
    fail("E_PROTO", "invalid_timestamp", `${label} is not a canonical timestamp`);
  }
  return { ms, iso };
}

export function normalizeNow(now) {
  if (now instanceof Date) return normalizeTimestamp(now.toISOString());
  return normalizeTimestamp(now);
}

export function stateTimestamp(value, label) {
  if (typeof value !== "string" || !TIMESTAMP_CANONICAL_RE.test(value)) {
    corruptState(`${label} is not canonical`);
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms) || canonicalTimestamp(ms) !== value) {
    corruptState(`${label} is not a valid timestamp`);
  }
  return value;
}

export function stateInteger(value, label, min, max = Number.MAX_SAFE_INTEGER) {
  if (!isSafeInteger(value) || value < min || value > max) {
    corruptState(`${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

export function clampRetryAfter(value) {
  if (!Number.isFinite(value)) return GRANT_LIMITS.role_lease_retry_ms;
  return Math.min(
    GRANT_LIMITS.max_retry_after_ms,
    Math.max(GRANT_LIMITS.min_retry_after_ms, Math.trunc(value))
  );
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

export function normalizeConfig(raw) {
  if (!isObject(raw)) invalidConfig("config must be an object");
  assertConfigExactKeys(raw, CONFIG_KEYS, "config", CONFIG_OPTIONAL_KEYS);
  if (raw.format !== GRANT_CONFIG_FORMAT) {
    invalidConfig(`config.format must be ${GRANT_CONFIG_FORMAT}`);
  }
  if (!MODE_SET.has(raw.mode)) invalidConfig(`config.mode must be one of ${GRANT_MODES.join(", ")}`);
  if (!isSafeInteger(raw.window_ms) || raw.window_ms !== GRANT_WINDOW_MS) {
    invalidConfig(`config.window_ms must be ${GRANT_WINDOW_MS} (fixed window)`);
  }
  if (!ABSENT_SET.has(raw.absent)) {
    invalidConfig(`config.absent must be one of ${GRANT_ABSENT_POLICIES.join(", ")}`);
  }
  let defaultLimit = null;
  if (raw.absent === "default") {
    if (!isSafeInteger(raw.default_limit) || raw.default_limit < GRANT_MIN_LIMIT || raw.default_limit > GRANT_MAX_LIMIT) {
      invalidConfig(
        `config.default_limit must be an integer in [${GRANT_MIN_LIMIT}, ${GRANT_MAX_LIMIT}] when absent=default`
      );
    }
    defaultLimit = raw.default_limit;
  } else if (raw.default_limit !== null) {
    invalidConfig("config.default_limit must be null when absent=unlimited");
  }
  if (!isObject(raw.store)) invalidConfig("config.store must be an object");
  assertConfigExactKeys(raw.store, STORE_KEYS, "config.store");
  let store;
  let shared = null;
  let partition = null;
  if (raw.store.kind === "local") {
    if (raw.shared !== undefined && raw.shared !== null) {
      invalidConfig("config.shared must be absent/null when store.kind=local");
    }
    if (raw.partition !== undefined && raw.partition !== null) {
      invalidConfig("config.partition must be absent/null when store.kind=local");
    }
    store = { kind: "local" };
  } else if (raw.store.kind === "shared") {
    if (!isObject(raw.shared)) {
      invalidConfig("config.shared is required when store.kind=shared");
    }
    if (raw.partition !== undefined && raw.partition !== null) {
      invalidConfig("config.partition must be absent/null when store.kind=shared");
    }
    store = { kind: "shared" };
    shared = normalizeSharedConfig(raw.shared);
  } else if (raw.store.kind === "partitioned") {
    if (!isObject(raw.partition)) {
      invalidConfig("config.partition is required when store.kind=partitioned");
    }
    if (raw.shared !== undefined && raw.shared !== null) {
      invalidConfig("config.shared must be absent/null when store.kind=partitioned");
    }
    store = { kind: "partitioned" };
    partition = normalizePartitionConfig(raw.partition);
  } else {
    invalidConfig("config.store.kind must be local, shared or partitioned");
  }
  if (!isObject(raw.metrics)) invalidConfig("config.metrics must be an object");
  assertConfigExactKeys(raw.metrics, METRICS_KEYS, "config.metrics");
  if (typeof raw.metrics.enabled !== "boolean") invalidConfig("config.metrics.enabled must be a boolean");
  return {
    format: GRANT_CONFIG_FORMAT,
    mode: raw.mode,
    window_ms: GRANT_WINDOW_MS,
    absent: raw.absent,
    default_limit: defaultLimit,
    store,
    shared,
    partition,
    metrics: { enabled: raw.metrics.enabled },
  };
}

function normalizePartitionConfig(raw) {
  if (!isObject(raw)) invalidConfig("config.partition must be an object");
  assertConfigExactKeys(raw, PARTITION_KEYS, "config.partition");
  const brokerCount = raw.broker_count;
  if (!isSafeInteger(brokerCount) || brokerCount < 1 || brokerCount > GRANT_LIMITS.partition_max_brokers) {
    invalidConfig(
      `config.partition.broker_count must be an integer in [1, ${GRANT_LIMITS.partition_max_brokers}]`
    );
  }
  const brokerIndex = raw.broker_index;
  if (!isSafeInteger(brokerIndex) || brokerIndex < 0 || brokerIndex >= brokerCount) {
    invalidConfig("config.partition.broker_index must be an integer in [0, broker_count)");
  }
  return { broker_count: brokerCount, broker_index: brokerIndex };
}

function normalizeSharedConfig(raw) {
  if (!isObject(raw)) invalidConfig("config.shared must be an object");
  assertConfigExactKeys(raw, SHARED_KEYS, "config.shared", SHARED_OPTIONAL_KEYS);
  let deployment = "same-host";
  if (raw.deployment !== undefined && raw.deployment !== null && raw.deployment !== "") {
    if (!SHARED_DEPLOYMENTS.includes(raw.deployment)) {
      invalidConfig("config.shared.deployment must be same-host or multi-host");
    }
    deployment = raw.deployment;
  }
  const shardCount = raw.shard_count;
  if (!isSafeInteger(shardCount) || shardCount < 1 || shardCount > GRANT_LIMITS.shared_max_shards) {
    invalidConfig(`config.shared.shard_count must be an integer in [1, ${GRANT_LIMITS.shared_max_shards}]`);
  }
  const leaseTtl = raw.lease_ttl_ms;
  if (!isSafeInteger(leaseTtl) || leaseTtl < 1_000 || leaseTtl > GRANT_WINDOW_MS) {
    invalidConfig(`config.shared.lease_ttl_ms must be an integer in [1000, ${GRANT_WINDOW_MS}]`);
  }
  const renew = raw.renew_ms;
  if (!isSafeInteger(renew) || renew < 100 || renew > Math.floor(leaseTtl / 2)) {
    invalidConfig("config.shared.renew_ms must be an integer in [100, lease_ttl_ms/2]");
  }
  const reserveBlock = raw.reserve_block;
  if (
    !isSafeInteger(reserveBlock) ||
    reserveBlock < 0 ||
    reserveBlock > GRANT_LIMITS.shared_max_reserve_block
  ) {
    invalidConfig(
      `config.shared.reserve_block must be an integer in [0, ${GRANT_LIMITS.shared_max_reserve_block}]`
    );
  }
  const lockTimeout = raw.lock_timeout_ms;
  if (!isSafeInteger(lockTimeout) || lockTimeout < 1 || lockTimeout > 30_000) {
    invalidConfig("config.shared.lock_timeout_ms must be an integer in [1, 30000]");
  }
  return {
    deployment,
    shard_count: shardCount,
    lease_ttl_ms: leaseTtl,
    renew_ms: renew,
    reserve_block: reserveBlock,
    lock_timeout_ms: lockTimeout,
  };
}

export function defaultConfig({ mode = "off" } = {}) {
  return normalizeConfig({
    format: GRANT_CONFIG_FORMAT,
    mode,
    window_ms: GRANT_WINDOW_MS,
    absent: "unlimited",
    default_limit: null,
    store: { kind: "local" },
    metrics: { enabled: true },
  });
}

export function defaultSharedConfig({ mode = "off", shardCount = 16, deployment = "same-host" } = {}) {
  return normalizeConfig({
    format: GRANT_CONFIG_FORMAT,
    mode,
    window_ms: GRANT_WINDOW_MS,
    absent: "unlimited",
    default_limit: null,
    store: { kind: "shared" },
    shared: {
      deployment,
      shard_count: shardCount,
      lease_ttl_ms: 5_000,
      renew_ms: 1_000,
      reserve_block: 0,
      lock_timeout_ms: GRANT_LIMITS.default_lock_timeout_ms,
    },
    metrics: { enabled: true },
  });
}

export function defaultPartitionConfig({ mode = "off", brokerCount = 2, brokerIndex = 0 } = {}) {
  return normalizeConfig({
    format: GRANT_CONFIG_FORMAT,
    mode,
    window_ms: GRANT_WINDOW_MS,
    absent: "unlimited",
    default_limit: null,
    store: { kind: "partitioned" },
    partition: { broker_count: brokerCount, broker_index: brokerIndex },
    metrics: { enabled: true },
  });
}

export function serializeConfig(config) {
  const out = {
    format: GRANT_CONFIG_FORMAT,
    mode: config.mode,
    window_ms: GRANT_WINDOW_MS,
    absent: config.absent,
    default_limit: config.default_limit,
    store: { kind: config.store.kind },
  };
  if (config.store.kind === "shared") {
    out.shared = {
      deployment: config.shared.deployment,
      shard_count: config.shared.shard_count,
      lease_ttl_ms: config.shared.lease_ttl_ms,
      renew_ms: config.shared.renew_ms,
      reserve_block: config.shared.reserve_block,
      lock_timeout_ms: config.shared.lock_timeout_ms,
    };
  }
  if (config.store.kind === "partitioned") {
    out.partition = {
      broker_count: config.partition.broker_count,
      broker_index: config.partition.broker_index,
    };
  }
  out.metrics = { enabled: config.metrics.enabled };
  return out;
}

export function grantQuotaPath(stateDir) {
  return path.join(stateDir, GRANT_STATE_FILE);
}

export function grantConfigPath(stateDir) {
  return path.join(stateDir, GRANT_CONFIG_FILE);
}

export function grantLockPath(stateDir) {
  return path.join(stateDir, GRANT_LOCK_FILE);
}

export function sharedDirPath(stateDir) {
  return path.join(stateDir, GRANT_SHARED_DIR);
}

export function sharedManifestPath(stateDir) {
  return path.join(sharedDirPath(stateDir), "manifest.json");
}

export function shardPath(stateDir, shard) {
  return path.join(sharedDirPath(stateDir), `shard-${String(shard).padStart(2, "0")}.json`);
}

export function shardLockPath(stateDir, shard) {
  return path.join(sharedDirPath(stateDir), `shard-${String(shard).padStart(2, "0")}.lock`);
}

export function shardLeasePath(stateDir, shard) {
  return path.join(sharedDirPath(stateDir), `shard-${String(shard).padStart(2, "0")}.lease`);
}

export function partitionDirPath(stateDir) {
  return path.join(stateDir, GRANT_PARTITION_DIR);
}

export function partitionManifestPath(stateDir) {
  return path.join(partitionDirPath(stateDir), "partition.json");
}

export function partitionQuotaPath(stateDir) {
  return path.join(partitionDirPath(stateDir), GRANT_STATE_FILE);
}

export function partitionLockPath(stateDir) {
  return path.join(partitionDirPath(stateDir), GRANT_LOCK_FILE);
}

/**
 * Static partition share (Shape D): floor(limit/N) plus one for the first
 * `limit % N` brokers. Every share is <= ceil(limit/N) and the shares sum to
 * exactly `limit`, so N brokers cannot admit more than the global limit.
 * A share can be 0 when limit < broker_count; that broker admits nothing.
 */
export function partitionShare(limit, brokerCount, brokerIndex) {
  if (limit === null) return null;
  if (!isSafeInteger(limit) || limit < GRANT_MIN_LIMIT || limit > GRANT_MAX_LIMIT) {
    fail("E_PROTO", "invalid_partition_limit", `partition limit must be an integer in [${GRANT_MIN_LIMIT}, ${GRANT_MAX_LIMIT}]`);
  }
  if (!isSafeInteger(brokerCount) || brokerCount < 1 || brokerCount > GRANT_LIMITS.partition_max_brokers) {
    fail("E_PROTO", "invalid_partition", "partition broker_count is invalid");
  }
  if (!isSafeInteger(brokerIndex) || brokerIndex < 0 || brokerIndex >= brokerCount) {
    fail("E_PROTO", "invalid_partition", "partition broker_index is invalid");
  }
  const base = Math.floor(limit / brokerCount);
  const remainder = limit % brokerCount;
  return base + (brokerIndex < remainder ? 1 : 0);
}

/** FNV-1a-64 over the UTF-8 bytes of `text`. */
export function fnv1a64(text) {
  if (typeof text !== "string" || text.length === 0) {
    fail("E_PROTO", "invalid_hash_input", "FNV-1a input must be a non-empty string");
  }
  let hash = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = 0xffffffffffffffffn;
  for (const byte of Buffer.from(text, "utf8")) {
    hash ^= BigInt(byte);
    hash = (hash * prime) & mask;
  }
  return hash;
}

/** The shard index for a grant key, using the design's FNV-1a-64 modulus. */
export function grantShard(grantId, shardCount) {
  if (!isSafeInteger(shardCount) || shardCount < 1) {
    invalidConfig("shared shard count is invalid");
  }
  return Number(fnv1a64(`grant:${grantId}`) % BigInt(shardCount));
}

function fsyncDirBestEffort(dir) {
  try {
    const fd = fs.openSync(dir, "r");
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    // Windows does not allow fsync on directories; file fsync + rename is the
    // durability boundary this local store promises.
  }
}

export function atomicWriteJson(file, value) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const temporary = path.join(dir, `.${path.basename(file)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  const data = `${JSON.stringify(value, null, 2)}\n`;
  let fd = null;
  try {
    fd = fs.openSync(temporary, "wx", 0o600);
    fs.writeFileSync(fd, data, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(temporary, file);
    fsyncDirBestEffort(dir);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // best effort
      }
    }
    try {
      fs.unlinkSync(temporary);
    } catch {
      // best effort
    }
    unavailable("grant_quota_store_unavailable", `grant quota store cannot be written: ${err.message}`);
  }
}

export function readJsonFile(file, missingReason, label) {
  let raw;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (err) {
    if (err.code === "ENOENT") {
      unavailable(missingReason, `${label} is not initialized`, { path: file });
    }
    unavailable("grant_quota_store_unavailable", `${label} cannot be read`, { path: file });
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    if (label === "grant quota config") invalidConfig(`cannot parse ${GRANT_CONFIG_FILE}: ${err.message}`);
    corruptState(`cannot parse ${GRANT_STATE_FILE}: ${err.message}`);
  }
}

export function loadConfig(stateDir) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "grant quota state directory is required");
  }
  const file = grantConfigPath(stateDir);
  if (!fs.existsSync(file)) {
    unavailable("grant_quota_config_not_found", "grant quota config is not initialized", { path: file });
  }
  return normalizeConfig(readJsonFile(file, "grant_quota_config_not_found", "grant quota config"));
}

export function saveConfig(stateDir, config) {
  atomicWriteJson(grantConfigPath(stateDir), serializeConfig(normalizeConfig(config)));
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

export function newState({ realm = null, now }) {
  const at = normalizeTimestamp(now, "now").iso;
  return {
    format: GRANT_QUOTA_FORMAT,
    realm,
    updated_at: at,
    buckets: {},
    counters: {
      accepted: 0,
      rejected: 0,
      would_deny: 0,
      unavailable: 0,
      clock_rollback: 0,
      by_code: {},
    },
    audit: [
      {
        seq: 1,
        at,
        op: "init",
        decision: null,
        code: null,
        reason: null,
        grant_id: null,
        role: null,
        role_epoch: null,
        lease_id: null,
        retry_after_ms: null,
      },
    ],
  };
}

function validateBucket(key, raw) {
  assertObject(raw, `bucket ${key}`);
  assertExactKeys(raw, BUCKET_KEYS, `bucket ${key}`);
  if (typeof raw.grant_id !== "string" || !GRANT_RE.test(raw.grant_id)) {
    corruptState(`bucket ${key} has an invalid grant_id`);
  }
  if (key !== `grant:${raw.grant_id}`) corruptState(`bucket key ${key} does not match its grant_id`);
  if (typeof raw.role !== "string" || !ROLE_RE.test(raw.role)) {
    corruptState(`bucket ${key} has an invalid role`);
  }
  const roleEpoch = stateInteger(raw.role_epoch, `bucket ${key}.role_epoch`, 1);
  if (typeof raw.lease_id !== "string" || !LEASE_RE.test(raw.lease_id)) {
    corruptState(`bucket ${key} has an invalid lease_id`);
  }
  if (raw.window_ms !== GRANT_WINDOW_MS) corruptState(`bucket ${key}.window_ms must be ${GRANT_WINDOW_MS}`);
  const windowStart = stateInteger(raw.window_start_ms, `bucket ${key}.window_start_ms`, 0);
  if (windowStart % GRANT_WINDOW_MS !== 0) corruptState(`bucket ${key}.window_start_ms is not aligned`);
  const limit = stateInteger(raw.limit, `bucket ${key}.limit`, GRANT_MIN_LIMIT, GRANT_MAX_LIMIT);
  const used = stateInteger(raw.used, `bucket ${key}.used`, 0, limit);
  const remaining = stateInteger(raw.remaining, `bucket ${key}.remaining`, 0, limit);
  if (used + remaining !== limit) corruptState(`bucket ${key} used + remaining must equal limit`);
  // Observe counters are a shadow tally; they never authorize a spend.
  stateInteger(raw.shadow_used, `bucket ${key}.shadow_used`, 0, limit);
  stateTimestamp(raw.updated_at, `bucket ${key}.updated_at`);
  void roleEpoch;
  return raw;
}

function validateCounters(counters) {
  assertObject(counters, "counters");
  assertExactKeys(counters, COUNTER_KEYS, "counters");
  for (const key of ["accepted", "rejected", "would_deny", "unavailable", "clock_rollback"]) {
    stateInteger(counters[key], `counters.${key}`, 0);
  }
  assertObject(counters.by_code, "counters.by_code");
  for (const [code, count] of Object.entries(counters.by_code)) {
    if (code !== "E_RATE_LIMIT" && code !== "E_UNAVAILABLE") {
      corruptState(`counters.by_code has an unknown code ${JSON.stringify(code)}`);
    }
    stateInteger(count, `counters.by_code.${code}`, 0);
  }
}

function validateState(store) {
  assertObject(store, "grant quota state");
  assertExactKeys(store, STATE_KEYS, "grant quota state");
  if (store.format !== GRANT_QUOTA_FORMAT) corruptState("unsupported grant quota format");
  if (store.realm !== null && (typeof store.realm !== "string" || store.realm.length === 0 || store.realm.length > 64)) {
    corruptState("grant quota realm is invalid");
  }
  stateTimestamp(store.updated_at, "grant quota updated_at");
  assertObject(store.buckets, "buckets");
  for (const [key, bucket] of Object.entries(store.buckets)) validateBucket(key, bucket);
  validateCounters(store.counters);
  if (!Array.isArray(store.audit) || store.audit.length > GRANT_LIMITS.max_audit) {
    corruptState("grant quota audit must be a bounded array");
  }
  let previous = 0;
  for (const entry of store.audit) {
    assertObject(entry, "audit entry");
    assertExactKeys(entry, AUDIT_KEYS, "audit entry");
    stateInteger(entry.seq, "audit seq", 1);
    if (entry.seq <= previous) corruptState("audit seq must be strictly increasing");
    previous = entry.seq;
    stateTimestamp(entry.at, "audit at");
    if (entry.op !== "init" && entry.op !== "check") corruptState("audit op is invalid");
    if (entry.decision !== null && entry.decision !== "reject" && entry.decision !== "would_reject") {
      corruptState("audit decision is invalid");
    }
    if (entry.code !== null && entry.code !== "E_RATE_LIMIT" && entry.code !== "E_UNAVAILABLE") {
      corruptState("audit code is invalid");
    }
    if (entry.reason !== null && typeof entry.reason !== "string") corruptState("audit reason is invalid");
    if (entry.grant_id !== null && (typeof entry.grant_id !== "string" || !GRANT_RE.test(entry.grant_id))) {
      corruptState("audit grant_id is invalid");
    }
    if (entry.role !== null && (typeof entry.role !== "string" || !ROLE_RE.test(entry.role))) {
      corruptState("audit role is invalid");
    }
    if (entry.role_epoch !== null) stateInteger(entry.role_epoch, "audit role_epoch", 1);
    if (entry.lease_id !== null && (typeof entry.lease_id !== "string" || !LEASE_RE.test(entry.lease_id))) {
      corruptState("audit lease_id is invalid");
    }
    if (entry.retry_after_ms !== null) stateInteger(entry.retry_after_ms, "audit retry_after_ms", 0);
  }
  return store;
}

export function loadGrantQuota(stateDir) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "grant quota state directory is required");
  }
  const file = grantQuotaPath(stateDir);
  if (!fs.existsSync(file)) {
    unavailable("grant_quota_not_initialized", "grant quota store is not initialized", { path: file });
  }
  return validateState(readJsonFile(file, "grant_quota_not_initialized", "grant quota state"));
}

export function saveGrantQuota(stateDir, store) {
  atomicWriteJson(grantQuotaPath(stateDir), validateState(store));
}

function validatePartitionManifest(raw, config = null) {
  assertObject(raw, "grant quota partition manifest");
  assertExactKeys(raw, PARTITION_MANIFEST_KEYS, "grant quota partition manifest");
  if (raw.format !== GRANT_PARTITION_FORMAT) corruptState("unsupported partition manifest format");
  if (
    !isSafeInteger(raw.broker_count) ||
    raw.broker_count < 1 ||
    raw.broker_count > GRANT_LIMITS.partition_max_brokers
  ) {
    corruptState("partition manifest broker_count is invalid");
  }
  if (!isSafeInteger(raw.broker_index) || raw.broker_index < 0 || raw.broker_index >= raw.broker_count) {
    corruptState("partition manifest broker_index is invalid");
  }
  if (raw.realm !== null && (typeof raw.realm !== "string" || raw.realm.length === 0 || raw.realm.length > 64)) {
    corruptState("partition manifest realm is invalid");
  }
  stateTimestamp(raw.created_at, "partition manifest created_at");
  stateTimestamp(raw.updated_at, "partition manifest updated_at");
  if (config !== null) {
    if (
      raw.broker_count !== config.partition.broker_count ||
      raw.broker_index !== config.partition.broker_index
    ) {
      fail(
        "E_POLICY",
        "quota_partition_mismatch",
        `partitioned store is broker ${raw.broker_index}/${raw.broker_count}, config is ${config.partition.broker_index}/${config.partition.broker_count}; rebasing requires a new directory`
      );
    }
  }
  return raw;
}

export function loadPartitionManifest(stateDir, config = null) {
  const file = partitionManifestPath(stateDir);
  if (!fs.existsSync(file)) {
    unavailable("grant_quota_not_initialized", "partitioned grant quota store is not initialized", {
      path: file,
    });
  }
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    if (err.code === "ENOENT") {
      unavailable("grant_quota_not_initialized", "partitioned grant quota store is not initialized", {
        path: file,
      });
    }
    corruptState(`cannot parse partition manifest: ${err.message}`);
  }
  return validatePartitionManifest(raw, config);
}

export function initPartitionStore(stateDir, config, { realm = null, now }) {
  const at = normalizeNow(now);
  if (fs.existsSync(partitionManifestPath(stateDir))) {
    fail("E_POLICY", "grant_quota_exists", "partitioned grant quota store is already initialized");
  }
  const manifest = {
    format: GRANT_PARTITION_FORMAT,
    broker_count: config.partition.broker_count,
    broker_index: config.partition.broker_index,
    realm,
    created_at: at.iso,
    updated_at: at.iso,
  };
  saveGrantQuota(partitionDirPath(stateDir), newState({ realm, now: at.iso }));
  atomicWriteJson(partitionManifestPath(stateDir), validatePartitionManifest(manifest));
  return manifest;
}

export function acquireLockFile(
  file,
  {
    timeoutMs = GRANT_LIMITS.default_lock_timeout_ms,
    staleMs = GRANT_LIMITS.default_lock_stale_ms,
    retryMs = GRANT_LIMITS.lock_retry_ms,
    now = () => Date.now(),
    detail = null,
  } = {}
) {
  const started = now();
  const token = crypto.randomUUID();
  for (;;) {
    let fd = null;
    try {
      fd = fs.openSync(file, "wx", 0o600);
      fs.writeFileSync(fd, `${JSON.stringify({ pid: process.pid, token, at: new Date(now()).toISOString() })}\n`, "utf8");
      fs.closeSync(fd);
      fd = null;
      let released = false;
      return {
        token,
        release() {
          if (released) return;
          released = true;
          try {
            const raw = fs.readFileSync(file, "utf8");
            const parsed = JSON.parse(raw);
            if (parsed && parsed.token === token) fs.unlinkSync(file);
          } catch {
            // A missing/replaced lock is not ours to delete.
          }
        },
      };
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // best effort
        }
      }
      if (err.code !== "EEXIST") {
        unavailable("grant_quota_lock_unavailable", "grant quota lock cannot be created", {
          path: file,
          ...(detail ?? {}),
        });
      }
      let stat = null;
      try {
        stat = fs.statSync(file);
      } catch (statErr) {
        if (statErr.code === "ENOENT") continue;
        unavailable("grant_quota_lock_unavailable", "grant quota lock cannot be inspected", {
          path: file,
          ...(detail ?? {}),
        });
      }
      if (now() - stat.mtimeMs > staleMs) {
        try {
          fs.unlinkSync(file);
        } catch {
          // Another process may have taken it over; retry either way.
        }
        continue;
      }
      if (now() - started >= timeoutMs) {
        unavailable("grant_quota_lock_timeout", "grant quota lock is held by another process", {
          retry_after_ms: 100,
          ...(detail ?? {}),
        });
      }
      sleepSync(retryMs);
    }
  }
}

export function acquireGrantLock(stateDir, options = {}) {
  return acquireLockFile(grantLockPath(stateDir), options);
}

// ---------------------------------------------------------------------------
// Request normalization
// ---------------------------------------------------------------------------

function normalizeRoleLease(raw) {
  if (!isObject(raw)) {
    fail("E_PROTO", "invalid_role_lease", "role lease must be an object");
  }
  const allowed = new Set(ROLE_LEASE_KEYS);
  for (const key of Object.keys(raw)) {
    if (!allowed.has(key)) fail("E_PROTO", "invalid_role_lease", `role lease has unknown field ${key}`);
  }
  for (const key of ROLE_LEASE_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(raw, key)) {
      fail("E_PROTO", "invalid_role_lease", `role lease is missing field ${key}`);
    }
  }
  if (typeof raw.role !== "string" || !ROLE_RE.test(raw.role)) {
    fail("E_PROTO", "invalid_role_lease", "role lease role is invalid");
  }
  if (!isSafeInteger(raw.role_epoch) || raw.role_epoch < 1) {
    fail("E_PROTO", "invalid_role_lease", "role lease role_epoch is invalid");
  }
  if (!isSafeInteger(raw.fence) || raw.fence !== raw.role_epoch) {
    fail("E_PROTO", "invalid_role_lease", "role lease fence must equal role_epoch");
  }
  if (typeof raw.lease_id !== "string" || !LEASE_RE.test(raw.lease_id)) {
    fail("E_PROTO", "invalid_role_lease", "role lease lease_id is invalid");
  }
  const expires = normalizeTimestamp(raw.expires_at, "role lease expires_at");
  return {
    role: raw.role,
    role_epoch: raw.role_epoch,
    fence: raw.fence,
    lease_id: raw.lease_id,
    expires_at: expires.iso,
    expires_at_ms: expires.ms,
  };
}

function normalizeRequest(request) {
  if (!isObject(request)) fail("E_PROTO", "invalid_grant_quota_request", "grant quota request must be an object");
  const allowed = new Set(REQUEST_KEYS);
  for (const key of Object.keys(request)) {
    if (!allowed.has(key)) {
      fail("E_PROTO", "invalid_grant_quota_request", `grant quota request has unknown field ${key}`);
    }
  }
  let grantId = null;
  if (request.grant_id !== undefined && request.grant_id !== null && request.grant_id !== "") {
    if (typeof request.grant_id !== "string" || !GRANT_RE.test(request.grant_id)) {
      fail("E_PROTO", "invalid_grant_id", "grant id is invalid");
    }
    grantId = request.grant_id;
  }
  let limit = null;
  if (request.limit !== undefined && request.limit !== null) {
    if (!isSafeInteger(request.limit) || request.limit < GRANT_MIN_LIMIT || request.limit > GRANT_MAX_LIMIT) {
      fail(
        "E_POLICY",
        "grant_quota_invalid",
        `grant quota limit must be an integer in [${GRANT_MIN_LIMIT}, ${GRANT_MAX_LIMIT}]`
      );
    }
    limit = request.limit;
  }
  let roleLease = null;
  if (request.role_lease !== undefined && request.role_lease !== null) {
    roleLease = normalizeRoleLease(request.role_lease);
  }
  if (limit !== null && grantId === null) {
    fail("E_PROTO", "invalid_grant_quota_request", "a grant limit requires a grant id");
  }
  return { grant_id: grantId, limit, role_lease: roleLease };
}

// ---------------------------------------------------------------------------
// Decisions
// ---------------------------------------------------------------------------

export function grantSummary(status, request, options) {
  const summary = {
    status,
    grant_id: request?.grant_id ?? null,
    limit: null,
    role: null,
    role_epoch: null,
    lease_id: null,
    window_ms: GRANT_WINDOW_MS,
    window_start_ms: null,
    used: null,
    remaining: null,
    shadow_used: null,
    counted: false,
    would_deny: false,
    dry_run: options.dryRun === true,
  };
  return summary;
}

function applyBucketToSummary(summary, bucket) {
  summary.role = bucket.role;
  summary.role_epoch = bucket.role_epoch;
  summary.lease_id = bucket.lease_id;
  summary.window_start_ms = bucket.window_start_ms;
  summary.limit = bucket.limit;
  summary.used = bucket.used;
  summary.remaining = bucket.remaining;
  summary.shadow_used = bucket.shadow_used;
  return summary;
}

export function makeDecision({
  allowed,
  code = null,
  reason = null,
  retryable = false,
  retryAfterMs = 0,
  now,
  summary,
}) {
  return {
    ok: true,
    allowed,
    decision: allowed ? "allow" : "reject",
    code,
    reason,
    retryable,
    retry_after_ms: allowed ? 0 : retryAfterMs,
    now,
    grant: summary,
  };
}

function rememberAudit(state, entry) {
  const seq = state.audit.length === 0 ? 1 : state.audit[state.audit.length - 1].seq + 1;
  state.audit.push({ seq, ...entry });
  if (state.audit.length > GRANT_LIMITS.max_audit) {
    state.audit.splice(0, state.audit.length - GRANT_LIMITS.max_audit);
  }
}

function incrementByCode(state, code) {
  state.counters.by_code[code] = (state.counters.by_code[code] ?? 0) + 1;
}

function auditDenial(state, at, request, lease, code, reason, retryAfterMs, decision = "reject") {
  rememberAudit(state, {
    at,
    op: "check",
    decision,
    code,
    reason,
    grant_id: request.grant_id,
    role: lease?.role ?? null,
    role_epoch: lease?.role_epoch ?? null,
    lease_id: lease?.lease_id ?? null,
    retry_after_ms: retryAfterMs,
  });
}

function persist(state, stateDir, dryRun) {
  if (dryRun) return;
  saveGrantQuota(stateDir, state);
}

/**
 * Evaluate one grant quota check.
 *
 * @param {string} stateDir grant quota state directory
 * @param {{grant_id?: string, limit?: number, role_lease?: object}} request
 * @param {{now?: string|Date, dryRun?: boolean, lockTimeoutMs?: number, lockStaleMs?: number}} [options]
 */
export function checkGrantQuota(stateDir, request, options = {}) {
  const dryRun = options.dryRun === true;
  const now = normalizeNow(options.now ?? new Date().toISOString());
  const req = normalizeRequest(request);
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "grant quota state directory is required");
  }
  const config = loadConfig(stateDir);

  if (config.mode === "off") {
    return makeDecision({
      allowed: true,
      now: now.iso,
      summary: grantSummary("off", req, options),
    });
  }
  if (req.grant_id === null) {
    return makeDecision({
      allowed: true,
      now: now.iso,
      summary: grantSummary("absent", req, options),
    });
  }
  const limit =
    req.limit !== null ? req.limit : config.absent === "default" ? config.default_limit : null;
  if (limit === null) {
    return makeDecision({
      allowed: true,
      now: now.iso,
      summary: grantSummary("unlimited", req, options),
    });
  }

  if (config.store.kind === "shared") {
    return checkSharedGrantQuota(stateDir, config, req, limit, now, options);
  }

  let storeDir = stateDir;
  let storeLimit = limit;
  if (config.store.kind === "partitioned") {
    const manifest = loadPartitionManifest(stateDir, config);
    storeLimit = partitionShare(limit, manifest.broker_count, manifest.broker_index);
    storeDir = partitionDirPath(stateDir);
  }

  if (!fs.existsSync(storeDir)) {
    unavailable("grant_quota_not_initialized", "grant quota store is not initialized", { path: storeDir });
  }
  const lock = acquireGrantLock(storeDir, {
    timeoutMs: options.lockTimeoutMs ?? GRANT_LIMITS.default_lock_timeout_ms,
    staleMs: options.lockStaleMs ?? GRANT_LIMITS.default_lock_stale_ms,
  });
  try {
    const state = loadGrantQuota(storeDir);
    const lease = req.role_lease;
    const key = `grant:${req.grant_id}`;
    const bucket = state.buckets[key] ?? null;
    const candidateStart = Math.floor(now.ms / GRANT_WINDOW_MS) * GRANT_WINDOW_MS;

    let windowStart = candidateStart;
    let rolledBack = false;
    if (bucket && candidateStart < bucket.window_start_ms) {
      // A clock rollback never resets or extends the current window.
      windowStart = bucket.window_start_ms;
      rolledBack = true;
      state.counters.clock_rollback += 1;
    }

    const hasCurrentWindowBucket = bucket !== null && bucket.window_start_ms === windowStart;
    let fenceDenied = false;
    let leaseDenied = null;
    if (!lease) {
      leaseDenied = { reason: "quota_role_lease_unavailable", retry: GRANT_LIMITS.role_lease_retry_ms };
    } else if (now.ms >= lease.expires_at_ms) {
      leaseDenied = { reason: "quota_role_lease_expired", retry: GRANT_LIMITS.role_lease_retry_ms };
    } else if (
      hasCurrentWindowBucket &&
      (bucket.role !== lease.role ||
        bucket.role_epoch !== lease.role_epoch ||
        bucket.lease_id !== lease.lease_id)
    ) {
      fenceDenied = true;
    }

    if (leaseDenied || fenceDenied) {
      const reason = leaseDenied ? leaseDenied.reason : "quota_role_fence_changed";
      const retryAfter = leaseDenied ? leaseDenied.retry : GRANT_LIMITS.role_lease_retry_ms;
      if (config.mode === "observe") {
        state.counters.would_deny += 1;
        incrementByCode(state, "E_UNAVAILABLE");
        auditDenial(state, now.iso, req, lease, "E_UNAVAILABLE", reason, retryAfter, "would_reject");
        state.updated_at = now.iso;
        persist(state, storeDir, dryRun);
        const summary = grantSummary("observe", req, options);
        if (bucket) applyBucketToSummary(summary, bucket);
        summary.would_deny = true;
        return makeDecision({ allowed: true, now: now.iso, summary });
      }
      state.counters.unavailable += 1;
      incrementByCode(state, "E_UNAVAILABLE");
      auditDenial(state, now.iso, req, lease, "E_UNAVAILABLE", reason, retryAfter, "reject");
      state.updated_at = now.iso;
      persist(state, storeDir, dryRun);
      const summary = grantSummary("denied", req, options);
      if (bucket) applyBucketToSummary(summary, bucket);
      return makeDecision({
        allowed: false,
        code: "E_UNAVAILABLE",
        reason,
        retryable: true,
        retryAfterMs: retryAfter,
        now: now.iso,
        summary,
      });
    }

    const effectiveLimit = hasCurrentWindowBucket ? Math.min(bucket.limit, storeLimit) : storeLimit;
    const used = hasCurrentWindowBucket ? bucket.used : 0;

    if (config.mode === "observe") {
      // Observe never authorizes a spend: it only advances a shadow tally so
      // `would_deny` is meaningful before enforce is switched on.
      const shadowUsed = hasCurrentWindowBucket ? bucket.shadow_used : 0;
      const wouldDeny = used + shadowUsed >= effectiveLimit;
      const nextShadow = wouldDeny ? shadowUsed : shadowUsed + 1;
      if (!wouldDeny) {
        state.buckets[key] = {
          grant_id: req.grant_id,
          role: lease.role,
          role_epoch: lease.role_epoch,
          lease_id: lease.lease_id,
          window_ms: GRANT_WINDOW_MS,
          window_start_ms: windowStart,
          limit: effectiveLimit,
          used,
          remaining: effectiveLimit - used,
          shadow_used: nextShadow,
          updated_at: now.iso,
        };
      }
      if (wouldDeny) {
        state.counters.would_deny += 1;
        incrementByCode(state, "E_RATE_LIMIT");
        auditDenial(
          state,
          now.iso,
          req,
          lease,
          "E_RATE_LIMIT",
          "grant_rate_limit_exceeded",
          clampRetryAfter(windowStart + GRANT_WINDOW_MS - now.ms),
          "would_reject"
        );
      }
      state.updated_at = now.iso;
      persist(state, storeDir, dryRun);
      const summary = grantSummary("observe", req, options);
      summary.role = lease.role;
      summary.role_epoch = lease.role_epoch;
      summary.lease_id = lease.lease_id;
      summary.window_start_ms = windowStart;
      summary.limit = effectiveLimit;
      summary.used = used;
      summary.shadow_used = nextShadow;
      summary.remaining = Math.max(0, effectiveLimit - used - nextShadow);
      summary.would_deny = wouldDeny;
      return makeDecision({ allowed: true, now: now.iso, summary });
    }

    if (used >= effectiveLimit) {
      const retryAfter = clampRetryAfter(windowStart + GRANT_WINDOW_MS - now.ms);
      state.counters.rejected += 1;
      incrementByCode(state, "E_RATE_LIMIT");
      auditDenial(state, now.iso, req, lease, "E_RATE_LIMIT", "grant_rate_limit_exceeded", retryAfter);
      state.updated_at = now.iso;
      persist(state, storeDir, dryRun);
      const summary = grantSummary("denied", req, options);
      if (bucket) applyBucketToSummary(summary, bucket);
      summary.limit = effectiveLimit;
      summary.used = effectiveLimit;
      summary.remaining = 0;
      return makeDecision({
        allowed: false,
        code: "E_RATE_LIMIT",
        reason: "grant_rate_limit_exceeded",
        retryable: true,
        retryAfterMs: retryAfter,
        now: now.iso,
        summary,
      });
    }

    const nextUsed = used + 1;
    state.buckets[key] = {
      grant_id: req.grant_id,
      role: lease.role,
      role_epoch: lease.role_epoch,
      lease_id: lease.lease_id,
      window_ms: GRANT_WINDOW_MS,
      window_start_ms: windowStart,
      limit: effectiveLimit,
      used: nextUsed,
      remaining: effectiveLimit - nextUsed,
      shadow_used: hasCurrentWindowBucket ? bucket.shadow_used : 0,
      updated_at: now.iso,
    };
    state.counters.accepted += 1;
    state.updated_at = now.iso;
    persist(state, storeDir, dryRun);
    const summary = grantSummary("allowed", req, options);
    applyBucketToSummary(summary, state.buckets[key]);
    summary.counted = !dryRun;
    return makeDecision({ allowed: true, now: now.iso, summary });
  } finally {
    lock.release();
  }
}

/**
 * Compose the grant layer with the v1 five-dimension quota check.
 *
 * Decision order (design §3.4): grant first, then the existing dimensions. If
 * the second step denies, the grant unit is already consumed and is not
 * refunded; the waste is bounded to one unit per local denial.
 *
 * @param {string} quotaStateDir v1 quota state directory
 * @param {string} grantStateDir grant quota state directory
 * @param {object} request v1 dimensions plus grant_id/limit/role_lease
 * @param {object} [options]
 */
export function checkCombined(quotaStateDir, grantStateDir, request, options = {}) {
  const dimensions = {};
  for (const dimension of ["peer", "realm", "role", "topic", "principal"]) {
    if (request[dimension] !== undefined && request[dimension] !== null && request[dimension] !== "") {
      dimensions[dimension] = request[dimension];
    }
  }
  const grantDecision = checkGrantQuota(
    grantStateDir,
    {
      grant_id: request.grant_id,
      limit: request.limit,
      role_lease: request.role_lease,
    },
    options
  );
  if (!grantDecision.allowed) {
    const grantKey = request.grant_id ? `grant:${request.grant_id}` : null;
    return {
      ok: true,
      allowed: false,
      decision: "reject",
      code: grantDecision.code,
      reason: grantDecision.reason,
      retryable: grantDecision.retryable,
      retry_after_ms: grantDecision.retry_after_ms,
      dimension: "grant",
      rule_id: grantKey,
      key: grantKey,
      window_ms: GRANT_WINDOW_MS,
      limit: grantDecision.grant.limit,
      burst: 0,
      denied_dimensions: ["grant"],
      dry_run: options.dryRun === true,
      now: grantDecision.now,
      counted: [],
      grant: grantDecision.grant,
    };
  }
  const local = checkQuota(quotaStateDir, dimensions, options);
  return { ...local, grant: grantDecision.grant };
}

// ---------------------------------------------------------------------------
// Init / report / show / verify
// ---------------------------------------------------------------------------

export function initGrantQuota(
  stateDir,
  { realm = null, now = new Date().toISOString(), config = null, mode = null } = {}
) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "grant quota state directory is required");
  }
  const at = normalizeNow(now);
  if (fs.existsSync(grantQuotaPath(stateDir))) {
    fail("E_POLICY", "grant_quota_exists", "grant quota store is already initialized");
  }
  let normalized;
  let wroteConfig = false;
  if (config !== null) {
    if (fs.existsSync(grantConfigPath(stateDir))) {
      fail("E_POLICY", "grant_quota_config_exists", "grant quota config is already initialized");
    }
    normalized = normalizeConfig(config);
    if (mode !== null) {
      normalized = normalizeConfig({ ...serializeConfig(normalized), mode });
    }
    saveConfig(stateDir, normalized);
    wroteConfig = true;
  } else if (fs.existsSync(grantConfigPath(stateDir))) {
    normalized = loadConfig(stateDir);
    if (mode !== null) {
      normalized = normalizeConfig({ ...serializeConfig(normalized), mode });
      saveConfig(stateDir, normalized);
      wroteConfig = true;
    }
  } else {
    normalized = defaultConfig({ mode: mode ?? "off" });
    saveConfig(stateDir, normalized);
    wroteConfig = true;
  }
  if (normalized.store.kind === "shared") {
    const manifest = initSharedStore(stateDir, normalized, { realm, now: at.iso });
    return {
      ok: true,
      op: "grant.init",
      realm,
      mode: normalized.mode,
      window_ms: GRANT_WINDOW_MS,
      absent: normalized.absent,
      default_limit: normalized.default_limit,
      config_written: wroteConfig,
      store: "shared",
      shard_count: manifest.shard_count,
      probe_status: "PASS",
      probe_scope: normalized.shared.deployment,
    };
  }
  if (normalized.store.kind === "partitioned") {
    const manifest = initPartitionStore(stateDir, normalized, { realm, now: at.iso });
    return {
      ok: true,
      op: "grant.init",
      realm,
      mode: normalized.mode,
      window_ms: GRANT_WINDOW_MS,
      absent: normalized.absent,
      default_limit: normalized.default_limit,
      config_written: wroteConfig,
      store: "partitioned",
      broker_count: manifest.broker_count,
      broker_index: manifest.broker_index,
    };
  }
  const store = newState({ realm, now: at.iso });
  saveGrantQuota(stateDir, store);
  return {
    ok: true,
    op: "grant.init",
    realm,
    mode: normalized.mode,
    window_ms: GRANT_WINDOW_MS,
    absent: normalized.absent,
    default_limit: normalized.default_limit,
    config_written: wroteConfig,
  };
}

function sortedObject(object) {
  const out = {};
  for (const key of Object.keys(object).sort()) out[key] = object[key];
  return out;
}

function bucketSummary(key, bucket) {
  return {
    key,
    grant_id: bucket.grant_id,
    role: bucket.role,
    role_epoch: bucket.role_epoch,
    lease_id: bucket.lease_id,
    window_ms: bucket.window_ms,
    window_start_ms: bucket.window_start_ms,
    limit: bucket.limit,
    used: bucket.used,
    remaining: bucket.remaining,
    shadow_used: bucket.shadow_used,
    updated_at: bucket.updated_at,
  };
}

function summarizeState(state) {
  return {
    format: GRANT_QUOTA_FORMAT,
    realm: state.realm,
    updated_at: state.updated_at,
    buckets: Object.keys(state.buckets)
      .sort()
      .map((key) => bucketSummary(key, state.buckets[key])),
    counters: {
      accepted: state.counters.accepted,
      rejected: state.counters.rejected,
      would_deny: state.counters.would_deny,
      unavailable: state.counters.unavailable,
      clock_rollback: state.counters.clock_rollback,
      by_code: sortedObject(state.counters.by_code),
    },
    audit: state.audit.slice(-20),
  };
}

function partitionManifestSummary(manifest) {
  return {
    format: manifest.format,
    broker_count: manifest.broker_count,
    broker_index: manifest.broker_index,
    realm: manifest.realm,
    created_at: manifest.created_at,
    updated_at: manifest.updated_at,
  };
}

export function reportGrantQuota(stateDir, { now = new Date().toISOString() } = {}) {
  const at = normalizeNow(now);
  const config = loadConfig(stateDir);
  if (config.store.kind === "shared") {
    return reportSharedGrantQuota(stateDir, config, { now: at.iso });
  }
  if (config.store.kind === "partitioned") {
    const manifest = loadPartitionManifest(stateDir, config);
    const state = loadGrantQuota(partitionDirPath(stateDir));
    return {
      ok: true,
      ...summarizeState(state),
      store: "partitioned",
      partition: partitionManifestSummary(manifest),
      config: {
        mode: config.mode,
        window_ms: GRANT_WINDOW_MS,
        absent: config.absent,
        default_limit: config.default_limit,
        store: { kind: "partitioned" },
        partition: {
          broker_count: config.partition.broker_count,
          broker_index: config.partition.broker_index,
        },
      },
      now: at.iso,
    };
  }
  const state = loadGrantQuota(stateDir);
  return {
    ok: true,
    ...summarizeState(state),
    config: {
      mode: config.mode,
      window_ms: GRANT_WINDOW_MS,
      absent: config.absent,
      default_limit: config.default_limit,
      store: { kind: config.store.kind },
    },
    now: at.iso,
  };
}

export function showGrantQuota(stateDir, { now = new Date().toISOString() } = {}) {
  const at = normalizeNow(now);
  const config = loadConfig(stateDir);
  if (config.store.kind === "shared") {
    return showSharedGrantQuota(stateDir, config, { now: at.iso });
  }
  if (config.store.kind === "partitioned") {
    const manifest = loadPartitionManifest(stateDir, config);
    const state = loadGrantQuota(partitionDirPath(stateDir));
    return {
      ok: true,
      config: serializeConfig(config),
      state: { ...summarizeState(state), store: "partitioned" },
      partition: partitionManifestSummary(manifest),
      now: at.iso,
    };
  }
  const state = loadGrantQuota(stateDir);
  return {
    ok: true,
    config: serializeConfig(config),
    state: summarizeState(state),
    now: at.iso,
  };
}

export function verifyGrantQuota(stateDir) {
  const config = loadConfig(stateDir);
  if (config.store.kind === "shared") {
    return verifySharedGrantQuota(stateDir, config);
  }
  if (config.store.kind === "partitioned") {
    const manifest = loadPartitionManifest(stateDir, config);
    const state = loadGrantQuota(partitionDirPath(stateDir));
    return {
      ok: true,
      valid: true,
      store: "partitioned",
      mode: config.mode,
      window_ms: GRANT_WINDOW_MS,
      absent: config.absent,
      realm: manifest.realm,
      broker_count: manifest.broker_count,
      broker_index: manifest.broker_index,
      buckets: Object.keys(state.buckets).length,
      audit: state.audit.length,
    };
  }
  const state = loadGrantQuota(stateDir);
  return {
    ok: true,
    valid: true,
    mode: config.mode,
    window_ms: GRANT_WINDOW_MS,
    absent: config.absent,
    realm: state.realm,
    buckets: Object.keys(state.buckets).length,
    audit: state.audit.length,
  };
}

export function probeGrantQuotaStore(
  stateDir,
  { scope = "same-host", peer = null, peerDir = null, peerCmd = null, now = new Date().toISOString() } = {}
) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "grant quota state directory is required");
  }
  if (scope !== "same-host" && scope !== "multi-host") {
    fail("E_PROTO", "invalid_probe_scope", "probe scope must be same-host or multi-host");
  }
  if (peer !== null && (typeof peer !== "string" || peer.length === 0 || peer.length > 255)) {
    fail("E_PROTO", "invalid_probe_peer", "probe peer must be a non-empty string");
  }
  if (
    peerDir !== null &&
    (typeof peerDir !== "string" ||
      peerDir.length === 0 ||
      peerDir.length > 4096 ||
      peerDir.includes("\u0000"))
  ) {
    fail("E_PROTO", "invalid_probe_peer_dir", "probe peer dir must be a non-empty path string");
  }
  if (peerCmd !== null) {
    const valid =
      Array.isArray(peerCmd) &&
      peerCmd.length >= 1 &&
      peerCmd.length <= 64 &&
      peerCmd.every(
        (part) =>
          typeof part === "string" &&
          part.length > 0 &&
          part.length <= 4096 &&
          !part.includes("\u0000")
      );
    if (!valid) {
      fail(
        "E_PROTO",
        "invalid_probe_peer_command",
        "probe peer command must be a non-empty JSON array of strings"
      );
    }
  }
  const at = normalizeNow(now);
  const result = runVolumeProbe(sharedDirPath(stateDir), { scope, peer, peerDir, peerCmd });
  return { ok: result.status === "PASS", op: "grant.probe", scope, peer, ...result, now: at.iso };
}

export function runGrantQuotaOp(stateDir, op, params = {}) {
  switch (op) {
    case "init":
      return initGrantQuota(stateDir, {
        realm: params.realm ?? null,
        now: params.now ?? new Date().toISOString(),
        config: params.config ?? null,
        mode: params.mode ?? null,
      });
    case "probe":
      return probeGrantQuotaStore(stateDir, {
        scope: params.scope ?? "same-host",
        peer: params.peer ?? null,
        peerDir: params.peerDir ?? null,
        peerCmd: params.peerCmd ?? null,
        now: params.now ?? new Date().toISOString(),
      });
    case "report":
      return reportGrantQuota(stateDir, { now: params.now ?? new Date().toISOString() });
    case "show":
      return showGrantQuota(stateDir, { now: params.now ?? new Date().toISOString() });
    case "verify":
      return verifyGrantQuota(stateDir);
    default:
      fail("E_PROTO", "unknown_op", `unknown grant quota op: ${String(op)}`);
  }
}
