// Local quota / rate-limit policy for the mail-fabric Node implementation.
//
// Scope (docs/quota-rate-limit-20261213.md): local CLI/policy only. No wire
// announcement, no protocol change, no registry read. The five dimensions are
// peer, realm, role, topic and principal; every present dimension is checked
// with a token bucket or a fixed window. One unit is consumed from all matching
// buckets atomically: if any denied, none is consumed.
//
// Fail-closed rules:
//   - missing/corrupt config or state is E_UNAVAILABLE, never "allow";
//   - the lock is O_EXCL with stale takeover; a live holder times out as
//     E_UNAVAILABLE/quota_lock_timeout;
//   - a rejection is never silent: it is counted and appended to a bounded
//     audit trail.
//
// Error codes are the frozen spec set. There is no E_LIMIT in
// spec/errors.v0.json; rate/window exhaustion is E_RATE_LIMIT (retryable,
// retry_after_ms) and quota state unavailability is E_UNAVAILABLE.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const QUOTA_FORMAT = "mf-quota/1";
export const CONFIG_FORMAT = "mf-quota-config/1";
export const QUOTA_FILE = "quota.json";
export const CONFIG_FILE = "quota-config.json";
export const LOCK_FILE = "quota.lock";

export const DIMENSIONS = ["peer", "realm", "role", "topic", "principal"];
export const ALGORITHMS = ["token_bucket", "fixed_window"];

export const DEFAULT_DIMENSION = Object.freeze({
  algorithm: "token_bucket",
  limit: 30,
  burst: 5,
  window_ms: 60_000,
  mode: "enforce",
});

export const LIMITS = Object.freeze({
  max_limit: 1_000_000,
  max_burst: 1_000_000,
  min_window_ms: 1_000,
  max_window_ms: 24 * 60 * 60 * 1000,
  max_audit: 1_000,
  max_value_length: 256,
  default_lock_timeout_ms: 2_000,
  default_lock_stale_ms: 30_000,
  lock_retry_ms: 20,
});

const DIMENSION_SET = new Set(DIMENSIONS);
const ALGORITHM_SET = new Set(ALGORITHMS);
const MODE_SET = new Set(["enforce", "off"]);
const VALUE_RE = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,255}$/;
const RULE_ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/;
const TIMESTAMP_IN_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$/;
const TIMESTAMP_CANONICAL_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const REQUEST_FIELDS = new Set(DIMENSIONS);

const CONFIG_KEYS = ["quota", "realm", "dimensions", "overrides"];
const DIMENSION_RULE_KEYS = ["algorithm", "limit", "burst", "window_ms", "mode"];
const OVERRIDE_KEYS = ["id", "dimension", "value", "algorithm", "limit", "burst", "window_ms", "mode"];
const BUCKET_KEYS = [
  "dimension",
  "value",
  "rule_id",
  "algorithm",
  "limit",
  "burst",
  "window_ms",
  "tokens_milli",
  "last_refill_ms",
  "window_start_ms",
  "count",
  "updated_at",
];
const COUNTER_KEYS = ["accepted", "rejected", "by_dimension", "by_rule", "by_code"];
const AUDIT_KEYS = [
  "seq",
  "at",
  "op",
  "decision",
  "code",
  "reason",
  "dimension",
  "rule_id",
  "key",
  "retry_after_ms",
];
const STATE_KEYS = ["quota", "realm", "updated_at", "buckets", "counters", "audit"];

const sleepBuffer = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  if (ms > 0) Atomics.wait(sleepBuffer, 0, 0, ms);
}

export class QuotaError extends Error {
  constructor(code, reason, message, { retryable = false, detail = null } = {}) {
    super(message);
    this.name = "QuotaError";
    this.code = code;
    this.reason = reason;
    this.retryable = retryable;
    this.detail = detail;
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
  throw new QuotaError(code, reason, message, options);
}

function unavailable(reason, message, detail = null) {
  fail("E_UNAVAILABLE", reason, message, { retryable: true, detail });
}

function invalidConfig(message) {
  fail("E_POLICY", "quota_config_invalid", `quota config is invalid: ${message}`);
}

function corruptState(message) {
  unavailable("quota_state_corrupt", `quota state is corrupt: ${message}`);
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

function assertConfigExactKeys(object, allowed, label) {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(object)) {
    if (!allowedSet.has(key)) invalidConfig(`${label} has unknown field ${JSON.stringify(key)}`);
  }
  for (const key of allowed) {
    if (!Object.prototype.hasOwnProperty.call(object, key)) {
      invalidConfig(`${label} is missing field ${JSON.stringify(key)}`);
    }
  }
}

function integer(value, label, min, max) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    invalidConfig(`${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function stateInteger(value, label, min, max = Number.MAX_SAFE_INTEGER) {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    corruptState(`${label} must be an integer in [${min}, ${max}]`);
  }
  return value;
}

function isValue(value) {
  return typeof value === "string" && VALUE_RE.test(value);
}

function canonicalTimestamp(ms) {
  return new Date(ms).toISOString();
}

export function normalizeTimestamp(value, label = "now") {
  if (typeof value === "string" && TIMESTAMP_IN_RE.test(value)) {
    const ms = Date.parse(value);
    if (Number.isFinite(ms)) {
      const iso = canonicalTimestamp(ms);
      if (TIMESTAMP_CANONICAL_RE.test(iso)) return { ms, iso };
    }
  }
  fail("E_PROTO", "invalid_timestamp", `${label} must be an RFC 3339 timestamp`);
}

function normalizeNow(now) {
  if (now instanceof Date) return normalizeTimestamp(now.toISOString());
  return normalizeTimestamp(now);
}

function checkRealmValue(realm) {
  if (realm === null) return null;
  if (!isValue(realm)) invalidConfig("realm must be null or a valid identifier");
  return realm;
}

function normalizeRule(raw, label) {
  if (!isObject(raw)) invalidConfig(`${label} must be an object`);
  assertConfigExactKeys(raw, DIMENSION_RULE_KEYS, label);
  if (!ALGORITHM_SET.has(raw.algorithm)) invalidConfig(`${label}.algorithm must be token_bucket or fixed_window`);
  if (!MODE_SET.has(raw.mode)) invalidConfig(`${label}.mode must be enforce or off`);
  integer(raw.limit, `${label}.limit`, 1, LIMITS.max_limit);
  integer(raw.window_ms, `${label}.window_ms`, LIMITS.min_window_ms, LIMITS.max_window_ms);
  let burst = 0;
  if (raw.algorithm === "token_bucket") {
    burst = integer(raw.burst, `${label}.burst`, 1, LIMITS.max_burst);
  } else if (raw.burst !== 0) {
    invalidConfig(`${label}.burst must be 0 for fixed_window`);
  }
  return {
    algorithm: raw.algorithm,
    limit: raw.limit,
    burst,
    window_ms: raw.window_ms,
    mode: raw.mode,
  };
}

function normalizeOverride(raw, index) {
  const label = `overrides[${index}]`;
  if (!isObject(raw)) invalidConfig(`${label} must be an object`);
  assertConfigExactKeys(raw, OVERRIDE_KEYS, label);
  if (!DIMENSION_SET.has(raw.dimension)) invalidConfig(`${label}.dimension is invalid`);
  if (!isValue(raw.value)) invalidConfig(`${label}.value is invalid`);
  const id = raw.id ?? `${raw.dimension}:${raw.value}`;
  if (typeof id !== "string" || !RULE_ID_RE.test(id)) invalidConfig(`${label}.id is invalid`);
  if (!ALGORITHM_SET.has(raw.algorithm)) invalidConfig(`${label}.algorithm must be token_bucket or fixed_window`);
  if (!MODE_SET.has(raw.mode)) invalidConfig(`${label}.mode must be enforce or off`);
  integer(raw.limit, `${label}.limit`, 1, LIMITS.max_limit);
  integer(raw.window_ms, `${label}.window_ms`, LIMITS.min_window_ms, LIMITS.max_window_ms);
  let burst = 0;
  if (raw.algorithm === "token_bucket") {
    burst = integer(raw.burst, `${label}.burst`, 1, LIMITS.max_burst);
  } else if (raw.burst !== 0) {
    invalidConfig(`${label}.burst must be 0 for fixed_window`);
  }
  // Every override field is explicit so the file is auditable.
  return {
    id,
    dimension: raw.dimension,
    value: raw.value,
    algorithm: raw.algorithm,
    limit: raw.limit,
    burst,
    window_ms: raw.window_ms,
    mode: raw.mode,
  };
}

export function normalizeConfig(raw) {
  if (!isObject(raw)) invalidConfig("config must be an object");
  assertConfigExactKeys(raw, CONFIG_KEYS, "config");
  if (raw.quota !== CONFIG_FORMAT) invalidConfig(`config.quota must be ${CONFIG_FORMAT}`);
  const realm = checkRealmValue(raw.realm);
  if (!isObject(raw.dimensions)) invalidConfig("config.dimensions must be an object");
  for (const key of Object.keys(raw.dimensions)) {
    if (!DIMENSION_SET.has(key)) invalidConfig(`config.dimensions has unknown dimension ${JSON.stringify(key)}`);
  }
  const dimensions = {};
  for (const dimension of DIMENSIONS) {
    if (!Object.prototype.hasOwnProperty.call(raw.dimensions, dimension)) {
      invalidConfig(`config.dimensions is missing ${dimension}`);
    }
    dimensions[dimension] = normalizeRule(raw.dimensions[dimension], `dimensions.${dimension}`);
  }
  if (!Array.isArray(raw.overrides)) invalidConfig("config.overrides must be an array");
  const overrides = raw.overrides.map((item, index) => normalizeOverride(item, index));
  const ids = new Set();
  const keys = new Set();
  for (const override of overrides) {
    if (ids.has(override.id)) invalidConfig(`duplicate override id ${JSON.stringify(override.id)}`);
    ids.add(override.id);
    const key = `${override.dimension}:${override.value}`;
    if (keys.has(key)) invalidConfig(`duplicate override for ${key}`);
    keys.add(key);
  }
  const overrideIndex = new Map();
  for (const override of overrides) overrideIndex.set(`${override.dimension}:${override.value}`, override);
  return { realm, dimensions, overrides, overrideIndex };
}

export function defaultConfig({ realm = null } = {}) {
  const dimensions = {};
  for (const dimension of DIMENSIONS) dimensions[dimension] = { ...DEFAULT_DIMENSION };
  return normalizeConfig({ quota: CONFIG_FORMAT, realm, dimensions, overrides: [] });
}

export function serializeConfig(config) {
  const dimensions = {};
  for (const dimension of DIMENSIONS) {
    const rule = config.dimensions[dimension];
    dimensions[dimension] = {
      algorithm: rule.algorithm,
      limit: rule.limit,
      burst: rule.burst,
      window_ms: rule.window_ms,
      mode: rule.mode,
    };
  }
  return {
    quota: CONFIG_FORMAT,
    realm: config.realm,
    dimensions,
    overrides: config.overrides.map((override) => ({
      id: override.id,
      dimension: override.dimension,
      value: override.value,
      algorithm: override.algorithm,
      limit: override.limit,
      burst: override.burst,
      window_ms: override.window_ms,
      mode: override.mode,
    })),
  };
}

export function configPath(stateDir) {
  return path.join(stateDir, CONFIG_FILE);
}

export function quotaPath(stateDir) {
  return path.join(stateDir, QUOTA_FILE);
}

export function lockPath(stateDir) {
  return path.join(stateDir, LOCK_FILE);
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
    // Windows does not allow fsync on directories; the file fsync + rename is
    // still the durability boundary this local store promises.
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
    unavailable("quota_store_unavailable", `quota store cannot be written: ${err.message}`);
  }
}

function readJsonFile(file, missingReason, label) {
  let raw;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (err) {
    if (err.code === "ENOENT") {
      unavailable(missingReason, `${label} is not initialized`, { path: file });
    }
    unavailable("quota_store_unavailable", `${label} cannot be read`, { path: file });
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    if (label === "quota config") invalidConfig(`cannot parse ${CONFIG_FILE}: ${err.message}`);
    corruptState(`cannot parse ${QUOTA_FILE}: ${err.message}`);
  }
}

export function loadConfig(stateDir) {
  const file = configPath(stateDir);
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "quota state directory is required");
  }
  if (!fs.existsSync(file)) {
    unavailable("quota_config_not_found", "quota config is not initialized", { path: file });
  }
  const raw = readJsonFile(file, "quota_config_not_found", "quota config");
  return normalizeConfig(raw);
}

export function saveConfig(stateDir, config) {
  atomicWriteJson(configPath(stateDir), serializeConfig(config));
}

export function newState({ realm = null, now }) {
  const at = normalizeTimestamp(now, "now").iso;
  const byDimension = {};
  for (const dimension of DIMENSIONS) byDimension[dimension] = { accepted: 0, rejected: 0 };
  return {
    quota: QUOTA_FORMAT,
    realm,
    updated_at: at,
    buckets: {},
    counters: {
      accepted: 0,
      rejected: 0,
      by_dimension: byDimension,
      by_rule: {},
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
        dimension: null,
        rule_id: null,
        key: null,
        retry_after_ms: null,
      },
    ],
  };
}

function validateBucket(key, raw) {
  assertObject(raw, `bucket ${key}`);
  assertExactKeys(raw, BUCKET_KEYS, `bucket ${key}`);
  if (!DIMENSION_SET.has(raw.dimension)) corruptState(`bucket ${key} has an invalid dimension`);
  if (!isValue(raw.value)) corruptState(`bucket ${key} has an invalid value`);
  if (key !== `${raw.dimension}:${raw.value}`) corruptState(`bucket key ${key} does not match its record`);
  if (typeof raw.rule_id !== "string" || !RULE_ID_RE.test(raw.rule_id)) {
    corruptState(`bucket ${key} has an invalid rule_id`);
  }
  if (!ALGORITHM_SET.has(raw.algorithm)) corruptState(`bucket ${key} has an invalid algorithm`);
  const limit = stateInteger(raw.limit, `bucket ${key}.limit`, 1, LIMITS.max_limit);
  const windowMs = stateInteger(raw.window_ms, `bucket ${key}.window_ms`, LIMITS.min_window_ms, LIMITS.max_window_ms);
  const burst = stateInteger(raw.burst, `bucket ${key}.burst`, 0, LIMITS.max_burst);
  if (raw.algorithm === "token_bucket") {
    if (burst < 1) corruptState(`bucket ${key} burst must be positive for token_bucket`);
    stateInteger(raw.tokens_milli, `bucket ${key}.tokens_milli`, 0, burst * 1000);
    stateInteger(raw.last_refill_ms, `bucket ${key}.last_refill_ms`, 0);
    if (raw.window_start_ms !== 0 || raw.count !== 0) {
      corruptState(`bucket ${key} has fixed-window fields set`);
    }
  } else {
    if (burst !== 0) corruptState(`bucket ${key} burst must be 0 for fixed_window`);
    if (raw.tokens_milli !== 0 || raw.last_refill_ms !== 0) {
      corruptState(`bucket ${key} has token-bucket fields set`);
    }
    const start = stateInteger(raw.window_start_ms, `bucket ${key}.window_start_ms`, 0);
    if (start % windowMs !== 0) corruptState(`bucket ${key}.window_start_ms is not aligned`);
    stateInteger(raw.count, `bucket ${key}.count`, 0);
    void limit;
  }
  if (typeof raw.updated_at !== "string" || !TIMESTAMP_CANONICAL_RE.test(raw.updated_at)) {
    corruptState(`bucket ${key}.updated_at is not canonical`);
  }
  return raw;
}

function validateCounters(counters) {
  assertObject(counters, "counters");
  assertExactKeys(counters, COUNTER_KEYS, "counters");
  stateInteger(counters.accepted, "counters.accepted", 0);
  stateInteger(counters.rejected, "counters.rejected", 0);
  assertObject(counters.by_dimension, "counters.by_dimension");
  for (const dimension of Object.keys(counters.by_dimension)) {
    if (!DIMENSION_SET.has(dimension)) corruptState(`counters.by_dimension has unknown ${JSON.stringify(dimension)}`);
    const entry = counters.by_dimension[dimension];
    assertObject(entry, `counters.by_dimension.${dimension}`);
    assertExactKeys(entry, ["accepted", "rejected"], `counters.by_dimension.${dimension}`);
    stateInteger(entry.accepted, `counters.by_dimension.${dimension}.accepted`, 0);
    stateInteger(entry.rejected, `counters.by_dimension.${dimension}.rejected`, 0);
  }
  for (const [name, collection] of [
    ["by_rule", counters.by_rule],
    ["by_code", counters.by_code],
  ]) {
    assertObject(collection, `counters.${name}`);
    for (const key of Object.keys(collection)) {
      if (key.length === 0 || key.length > 256) corruptState(`counters.${name} has an invalid key`);
      stateInteger(collection[key], `counters.${name}.${key}`, 0);
    }
  }
}

function validateState(store) {
  assertObject(store, "quota state");
  assertExactKeys(store, STATE_KEYS, "quota state");
  if (store.quota !== QUOTA_FORMAT) corruptState("unsupported quota format");
  if (store.realm !== null && !isValue(store.realm)) corruptState("quota realm is invalid");
  if (typeof store.updated_at !== "string" || !TIMESTAMP_CANONICAL_RE.test(store.updated_at)) {
    corruptState("quota updated_at is not canonical");
  }
  assertObject(store.buckets, "buckets");
  for (const [key, bucket] of Object.entries(store.buckets)) validateBucket(key, bucket);
  validateCounters(store.counters);
  if (!Array.isArray(store.audit) || store.audit.length > LIMITS.max_audit) {
    corruptState("quota audit must be a bounded array");
  }
  let previous = 0;
  for (const entry of store.audit) {
    assertObject(entry, "audit entry");
    assertExactKeys(entry, AUDIT_KEYS, "audit entry");
    stateInteger(entry.seq, "audit seq", 1);
    if (entry.seq <= previous) corruptState("audit seq must be strictly increasing");
    previous = entry.seq;
    if (typeof entry.at !== "string" || !TIMESTAMP_CANONICAL_RE.test(entry.at)) {
      corruptState("audit at is not canonical");
    }
    if (entry.op !== "init" && entry.op !== "check") corruptState("audit op is invalid");
    if (entry.decision !== null && entry.decision !== "reject") corruptState("audit decision is invalid");
    if (entry.code !== null && entry.code !== "E_RATE_LIMIT") corruptState("audit code is invalid");
    if (entry.reason !== null && typeof entry.reason !== "string") corruptState("audit reason is invalid");
    if (entry.dimension !== null && !DIMENSION_SET.has(entry.dimension)) corruptState("audit dimension is invalid");
    if (entry.rule_id !== null && (typeof entry.rule_id !== "string" || !RULE_ID_RE.test(entry.rule_id))) {
      corruptState("audit rule_id is invalid");
    }
    if (entry.key !== null && typeof entry.key !== "string") corruptState("audit key is invalid");
    if (entry.retry_after_ms !== null) stateInteger(entry.retry_after_ms, "audit retry_after_ms", 0);
  }
  if (store.audit.length > 0) {
    const last = store.audit[store.audit.length - 1];
    if (last.seq < 1) corruptState("audit seq is invalid");
  }
  return store;
}

export function loadQuota(stateDir) {
  const file = quotaPath(stateDir);
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "quota state directory is required");
  }
  if (!fs.existsSync(file)) {
    unavailable("quota_not_initialized", "quota store is not initialized", { path: file });
  }
  const raw = readJsonFile(file, "quota_not_initialized", "quota state");
  return validateState(raw);
}

export function saveQuota(stateDir, store) {
  atomicWriteJson(quotaPath(stateDir), validateState(store));
}

export function acquireLock(
  stateDir,
  {
    timeoutMs = LIMITS.default_lock_timeout_ms,
    staleMs = LIMITS.default_lock_stale_ms,
    retryMs = LIMITS.lock_retry_ms,
    now = () => Date.now(),
  } = {}
) {
  const file = lockPath(stateDir);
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
        unavailable("quota_lock_unavailable", "quota lock cannot be created", { path: file });
      }
      let stat = null;
      try {
        stat = fs.statSync(file);
      } catch (statErr) {
        if (statErr.code === "ENOENT") continue;
        unavailable("quota_lock_unavailable", "quota lock cannot be inspected", { path: file });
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
        unavailable("quota_lock_timeout", "quota lock is held by another process", { retry_after_ms: 100 });
      }
      sleepSync(retryMs);
    }
  }
}

function resolveRule(config, dimension, value) {
  return config.overrideIndex.get(`${dimension}:${value}`) ?? config.dimensions[dimension];
}

function ceilingDiv(numerator, denominator) {
  return Number((BigInt(numerator) + BigInt(denominator) - 1n) / BigInt(denominator));
}

function projectTokenBucket(bucket, rule, nowMs) {
  const capacityMilli = rule.burst * 1000;
  let tokens = bucket ? bucket.tokens_milli : capacityMilli;
  if (tokens > capacityMilli) tokens = capacityMilli;
  let last = bucket ? bucket.last_refill_ms : nowMs;
  if (last > nowMs) last = nowMs;
  const elapsed = nowMs - last;
  if (elapsed > 0) {
    const added = Number(
      (BigInt(elapsed) * BigInt(rule.limit) * 1000n) / BigInt(rule.window_ms)
    );
    if (tokens + added >= capacityMilli) {
      tokens = capacityMilli;
      last = nowMs;
    } else if (added > 0) {
      tokens += added;
      const advanced = Number(
        (BigInt(added) * BigInt(rule.window_ms)) / (BigInt(rule.limit) * 1000n)
      );
      last = Math.min(nowMs, last + advanced);
    }
  }
  return { tokens, last, capacityMilli };
}

function evaluateTokenBucket(bucket, rule, nowMs, at) {
  const { tokens, last, capacityMilli } = projectTokenBucket(bucket, rule, nowMs);
  let allowed = false;
  let retryAfterMs = 0;
  let nextTokens = tokens;
  if (tokens >= 1000) {
    nextTokens = tokens - 1000;
    allowed = true;
  } else {
    retryAfterMs = ceilingDiv((1000 - tokens) * rule.window_ms, rule.limit * 1000);
    if (retryAfterMs < 1) retryAfterMs = 1;
  }
  return {
    allowed,
    retryAfterMs,
    remaining: Math.floor(nextTokens / 1000),
    record: {
      dimension: null,
      value: null,
      rule_id: rule.id ?? null,
      algorithm: rule.algorithm,
      limit: rule.limit,
      burst: rule.burst,
      window_ms: rule.window_ms,
      tokens_milli: nextTokens,
      last_refill_ms: last,
      window_start_ms: 0,
      count: 0,
      updated_at: at,
    },
    projected: { tokens, last, capacityMilli },
  };
}

function projectFixedWindow(bucket, rule, nowMs) {
  const start = Math.floor(nowMs / rule.window_ms) * rule.window_ms;
  if (!bucket) return { start, count: 0, nextAllowedAt: start };
  let windowStart = bucket.window_start_ms;
  let count = bucket.count;
  if (windowStart % rule.window_ms !== 0) {
    // A config edit changed the window size; never persist an unaligned start.
    windowStart = start;
    count = 0;
  } else if (nowMs >= windowStart + rule.window_ms) {
    windowStart = start;
    count = 0;
  }
  return { start: windowStart, count, nextAllowedAt: windowStart + rule.window_ms };
}

function evaluateFixedWindow(bucket, rule, nowMs, at, dimension, value) {
  const { start, count, nextAllowedAt } = projectFixedWindow(bucket, rule, nowMs);
  let allowed = false;
  let retryAfterMs = 0;
  let nextCount = count;
  if (count + 1 <= rule.limit) {
    nextCount = count + 1;
    allowed = true;
  } else {
    retryAfterMs = Math.max(1, nextAllowedAt - nowMs);
  }
  return {
    allowed,
    retryAfterMs,
    remaining: Math.max(0, rule.limit - nextCount),
    record: {
      dimension,
      value,
      rule_id: rule.id ?? null,
      algorithm: rule.algorithm,
      limit: rule.limit,
      burst: 0,
      window_ms: rule.window_ms,
      tokens_milli: 0,
      last_refill_ms: 0,
      window_start_ms: start,
      count: nextCount,
      updated_at: at,
    },
    projected: { start, count, nextAllowedAt },
  };
}

function normalizeRequest(request) {
  if (!isObject(request)) fail("E_PROTO", "invalid_quota_request", "quota request must be an object");
  for (const key of Object.keys(request)) {
    if (!REQUEST_FIELDS.has(key)) fail("E_PROTO", "invalid_quota_request", `quota request has unknown field ${key}`);
  }
  const present = [];
  for (const dimension of DIMENSIONS) {
    if (!Object.prototype.hasOwnProperty.call(request, dimension)) continue;
    const value = request[dimension];
    if (value === undefined || value === null || value === "") continue;
    if (!isValue(value)) {
      fail("E_PROTO", "invalid_quota_request", `quota request ${dimension} is invalid`);
    }
    present.push({ dimension, value });
  }
  if (present.length === 0) {
    fail("E_PROTO", "invalid_quota_request", "quota request must carry at least one dimension");
  }
  return present;
}

function increment(map, key, amount = 1) {
  map[key] = (map[key] ?? 0) + amount;
}

function rememberRejection(store, rejection, at) {
  store.counters.rejected += 1;
  const dimensionCounters = store.counters.by_dimension[rejection.dimension];
  if (dimensionCounters) dimensionCounters.rejected += 1;
  increment(store.counters.by_rule, rejection.rule_id ?? "unknown");
  increment(store.counters.by_code, rejection.code);
  const seq = store.audit.length === 0 ? 1 : store.audit[store.audit.length - 1].seq + 1;
  store.audit.push({
    seq,
    at,
    op: "check",
    decision: "reject",
    code: rejection.code,
    reason: rejection.reason,
    dimension: rejection.dimension,
    rule_id: rejection.rule_id ?? null,
    key: rejection.key,
    retry_after_ms: rejection.retry_after_ms,
  });
  if (store.audit.length > LIMITS.max_audit) {
    store.audit.splice(0, store.audit.length - LIMITS.max_audit);
  }
}

function rememberAcceptance(store, counted) {
  store.counters.accepted += 1;
  for (const item of counted) {
    const dimensionCounters = store.counters.by_dimension[item.dimension];
    if (dimensionCounters) dimensionCounters.accepted += 1;
    increment(store.counters.by_rule, item.rule_id ?? "unknown");
  }
}

/**
 * Evaluate one quota request.
 *
 * @param {string} stateDir local quota state directory
 * @param {{peer?: string, realm?: string, role?: string, topic?: string, principal?: string}} request
 * @param {{now?: string|Date, dryRun?: boolean, lockTimeoutMs?: number, lockStaleMs?: number}} [options]
 */
export function checkQuota(stateDir, request, options = {}) {
  const { dryRun = false, lockTimeoutMs = LIMITS.default_lock_timeout_ms, lockStaleMs = LIMITS.default_lock_stale_ms } =
    options;
  const now = normalizeNow(options.now ?? new Date().toISOString());
  const present = normalizeRequest(request);
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "quota state directory is required");
  }
  if (!fs.existsSync(stateDir)) {
    unavailable("quota_not_initialized", "quota store is not initialized", { path: stateDir });
  }
  const lock = acquireLock(stateDir, {
    timeoutMs: lockTimeoutMs,
    staleMs: lockStaleMs,
    now: () => Date.now(),
  });
  try {
    const config = loadConfig(stateDir);
    const store = loadQuota(stateDir);
    const evaluations = [];
    for (const { dimension, value } of present) {
      const rule = resolveRule(config, dimension, value);
      if (rule.mode === "off") continue;
      const ruleId = rule.id ?? `${dimension}:${value}`;
      const effectiveRule = { ...rule, id: ruleId };
      const key = `${dimension}:${value}`;
      const bucket = store.buckets[key] ?? null;
      let result;
      if (rule.algorithm === "token_bucket") {
        result = evaluateTokenBucket(bucket, effectiveRule, now.ms, now.iso);
      } else {
        result = evaluateFixedWindow(bucket, effectiveRule, now.ms, now.iso, dimension, value);
      }
      result.dimension = dimension;
      result.value = value;
      result.key = key;
      result.record.dimension = dimension;
      result.record.value = value;
      result.rule = effectiveRule;
      evaluations.push(result);
    }

    const denied = evaluations.filter((item) => !item.allowed);
    if (denied.length > 0) {
      const rejection = denied[0];
      const payload = {
        ok: true,
        allowed: false,
        decision: "reject",
        code: "E_RATE_LIMIT",
        reason: "rate_limit_exceeded",
        retryable: true,
        retry_after_ms: rejection.retryAfterMs,
        dimension: rejection.dimension,
        rule_id: rejection.rule.id,
        key: rejection.key,
        window_ms: rejection.rule.window_ms,
        limit: rejection.rule.limit,
        burst: rejection.rule.burst,
        denied_dimensions: denied.map((item) => item.dimension),
        dry_run: dryRun,
        now: now.iso,
        counted: [],
      };
      if (!dryRun) {
        rememberRejection(store, payload, now.iso);
        store.updated_at = now.iso;
        saveQuota(stateDir, store);
      }
      return payload;
    }

    const counted = evaluations.map((item) => ({
      dimension: item.dimension,
      value: item.value,
      rule_id: item.rule.id,
      key: item.key,
      algorithm: item.rule.algorithm,
      limit: item.rule.limit,
      burst: item.rule.burst,
      window_ms: item.rule.window_ms,
      remaining: item.remaining,
    }));
    if (!dryRun) {
      for (const item of evaluations) store.buckets[item.key] = item.record;
      rememberAcceptance(store, counted);
      store.updated_at = now.iso;
      saveQuota(stateDir, store);
    }
    return {
      ok: true,
      allowed: true,
      decision: "allow",
      code: null,
      reason: null,
      retryable: false,
      retry_after_ms: 0,
      dry_run: dryRun,
      now: now.iso,
      counted,
      denied_dimensions: [],
    };
  } finally {
    lock.release();
  }
}

function bucketSummary(key, bucket, nowMs) {
  let remaining;
  if (bucket.algorithm === "token_bucket") {
    const projected = projectTokenBucket(bucket, bucket, nowMs);
    remaining = Math.floor(projected.tokens / 1000);
  } else {
    const projected = projectFixedWindow(bucket, bucket, nowMs);
    remaining = Math.max(0, bucket.limit - projected.count);
  }
  return {
    key,
    dimension: bucket.dimension,
    value: bucket.value,
    rule_id: bucket.rule_id,
    algorithm: bucket.algorithm,
    limit: bucket.limit,
    burst: bucket.burst,
    window_ms: bucket.window_ms,
    remaining,
    tokens_milli: bucket.tokens_milli,
    last_refill_ms: bucket.last_refill_ms,
    window_start_ms: bucket.window_start_ms,
    count: bucket.count,
    updated_at: bucket.updated_at,
  };
}

function sortedObject(object) {
  const out = {};
  for (const key of Object.keys(object).sort()) out[key] = object[key];
  return out;
}

function summarize(store, nowMs) {
  const buckets = Object.keys(store.buckets)
    .sort()
    .map((key) => bucketSummary(key, store.buckets[key], nowMs));
  const counters = {
    accepted: store.counters.accepted,
    rejected: store.counters.rejected,
    by_dimension: sortedObject(store.counters.by_dimension),
    by_rule: sortedObject(store.counters.by_rule),
    by_code: sortedObject(store.counters.by_code),
  };
  return {
    quota: QUOTA_FORMAT,
    realm: store.realm,
    updated_at: store.updated_at,
    buckets,
    counters,
    audit: store.audit.slice(-20),
  };
}

export function reportQuota(stateDir, { now = new Date().toISOString() } = {}) {
  const at = normalizeNow(now);
  const config = loadConfig(stateDir);
  const store = loadQuota(stateDir);
  const summary = summarize(store, at.ms);
  return {
    ok: true,
    ...summary,
    config: {
      realm: config.realm,
      dimensions: sortedObject(config.dimensions),
      overrides: config.overrides.slice().sort((a, b) => a.id.localeCompare(b.id)),
    },
  };
}

export function showQuota(stateDir, { now = new Date().toISOString() } = {}) {
  const at = normalizeNow(now);
  const config = loadConfig(stateDir);
  const store = loadQuota(stateDir);
  return {
    ok: true,
    config: serializeConfig(config),
    state: summarize(store, at.ms),
  };
}

export function verifyQuota(stateDir) {
  const config = loadConfig(stateDir);
  const store = loadQuota(stateDir);
  return {
    ok: true,
    valid: true,
    realm: config.realm,
    buckets: Object.keys(store.buckets).length,
    overrides: config.overrides.length,
    audit: store.audit.length,
  };
}

/**
 * Create or initialize a local quota store. Refuses to clobber an existing
 * state file. If a config file already exists it is validated and reused unless
 * an explicit config is supplied.
 */
export function initQuota(stateDir, { realm = null, now = new Date().toISOString(), config = null } = {}) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("E_PROTO", "invalid_state_dir", "quota state directory is required");
  }
  const at = normalizeNow(now);
  if (fs.existsSync(quotaPath(stateDir))) {
    fail("E_POLICY", "quota_exists", "quota store is already initialized");
  }
  let normalized;
  let wroteConfig = false;
  if (config !== null) {
    if (fs.existsSync(configPath(stateDir))) {
      fail("E_POLICY", "quota_config_exists", "quota config is already initialized");
    }
    normalized = normalizeConfig(config);
    if (realm !== null) {
      if (normalized.realm !== null && normalized.realm !== realm) {
        fail("E_POLICY", "quota_realm_mismatch", "quota config realm does not match --realm");
      }
      normalized = normalizeConfig({ ...serializeConfig(normalized), realm });
    }
    saveConfig(stateDir, normalized);
    wroteConfig = true;
  } else if (fs.existsSync(configPath(stateDir))) {
    normalized = loadConfig(stateDir);
    if (realm !== null) {
      if (normalized.realm !== null && normalized.realm !== realm) {
        fail("E_POLICY", "quota_realm_mismatch", "quota config realm does not match --realm");
      }
      normalized = normalizeConfig({ ...serializeConfig(normalized), realm });
      saveConfig(stateDir, normalized);
      wroteConfig = true;
    }
  } else {
    normalized = defaultConfig({ realm });
    saveConfig(stateDir, normalized);
    wroteConfig = true;
  }
  const store = newState({ realm: normalized.realm, now: at.iso });
  saveQuota(stateDir, store);
  return {
    ok: true,
    op: "quota.init",
    realm: normalized.realm,
    config_written: wroteConfig,
    dimensions: DIMENSIONS.slice(),
    overrides: normalized.overrides.length,
  };
}

export function runQuotaOp(stateDir, op, params = {}) {
  switch (op) {
    case "init":
      return initQuota(stateDir, {
        realm: params.realm ?? null,
        now: params.now ?? new Date().toISOString(),
        config: params.config ?? null,
      });
    case "check": {
      const request = {};
      for (const dimension of DIMENSIONS) {
        if (params[dimension] !== undefined && params[dimension] !== null && params[dimension] !== "") {
          request[dimension] = params[dimension];
        }
      }
      return checkQuota(stateDir, request, {
        now: params.now ?? new Date().toISOString(),
        dryRun: params.dry_run === true,
        lockTimeoutMs: params.lock_timeout_ms ?? LIMITS.default_lock_timeout_ms,
        lockStaleMs: params.lock_stale_ms ?? LIMITS.default_lock_stale_ms,
      });
    }
    case "report":
      return reportQuota(stateDir, { now: params.now ?? new Date().toISOString() });
    case "show":
      return showQuota(stateDir, { now: params.now ?? new Date().toISOString() });
    case "verify":
      return verifyQuota(stateDir);
    default:
      fail("E_PROTO", "unknown_op", `unknown quota op: ${String(op)}`);
  }
}
