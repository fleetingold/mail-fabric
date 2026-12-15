// Shape B (same-host shared shards) for the Node grant quota layer.
//
// This module is imported by grant-quota.mjs. The circular import is
// deliberate and safe: this module only defines functions and constants at
// evaluation time; every binding imported from grant-quota.mjs is used at call
// time, after both modules have finished evaluating.
//
// Layout (docs/quota-distributed-design-20261213.md §5):
//
//   <grant-state-dir>/shared/manifest.json       mf-grant-quota-shared/1
//   <grant-state-dir>/shared/shard-NN.json       mf-grant-quota-shard/1
//   <grant-state-dir>/shared/shard-NN.lock       O_CREATE|O_EXCL token lock
//   <grant-state-dir>/shared/shard-NN.lease      mf-grant-quota-lease/1
//
// The shard checkpoint is the durable authority: a unit is subtracted from
// `remaining` (under the shard lock and a live fenced lease) before the caller
// may spend it. A process reserves a block, spends it locally, and can only
// ever spend units that were already deducted. Expired leases leave unspent
// units as bounded waste, never overshoot. Shape C (multi-host) and Shape D
// (static partitions) are deliberately not implemented.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { checkProbeGate, runVolumeProbe } from "./grant-quota-probe.mjs";

import {
  GRANT_LEASE_FORMAT,
  GRANT_LIMITS,
  GRANT_MAX_LIMIT,
  GRANT_MIN_LIMIT,
  GRANT_QUOTA_FORMAT,
  GRANT_SHARD_FORMAT,
  GRANT_SHARED_DIR,
  GRANT_SHARED_FORMAT,
  GRANT_WINDOW_MS,
  GrantQuotaError,
  atomicWriteJson,
  canonicalTimestamp,
  clampRetryAfter,
  grantShard,
  grantSummary,
  makeDecision,
  normalizeNow,
  readJsonFile,
  stateInteger,
  stateTimestamp,
  serializeConfig,
} from "./grant-quota.mjs";

const BROKER_RE = /^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$/;
const BOOT_RE = /^[A-Za-z0-9-]{8,64}$/;
const GRANT_RE = /^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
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

const sharedRuntimes = new Map();
const sleepBuffer = new Int32Array(new SharedArrayBuffer(4));

function sleepSync(ms) {
  if (ms > 0) Atomics.wait(sleepBuffer, 0, 0, ms);
}

function fail(code, reason, message, options) {
  throw new GrantQuotaError(code, reason, message, options);
}

function unavailable(reason, message, detail = null) {
  fail("E_UNAVAILABLE", reason, message, { retryable: true, detail });
}

function isObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertObject(value, label) {
  if (!isObject(value)) sharedCorrupt(`${label} must be an object`);
  return value;
}

function assertExactKeys(object, allowed, label) {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(object)) {
    if (!allowedSet.has(key)) sharedCorrupt(`${label} has unknown field ${JSON.stringify(key)}`);
  }
  for (const key of allowed) {
    if (!Object.prototype.hasOwnProperty.call(object, key)) {
      sharedCorrupt(`${label} is missing field ${JSON.stringify(key)}`);
    }
  }
}

function isSafeInteger(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

function sortedObject(object) {
  const out = {};
  for (const key of Object.keys(object).sort()) out[key] = object[key];
  return out;
}

function sharedCorrupt(message) {
  unavailable("grant_quota_state_corrupt", `shared grant quota state is corrupt: ${message}`);
}

function manifestUnavailable(message, detail = null) {
  unavailable("grant_quota_shared_not_initialized", message, detail);
}

function acquireLockFile(file, { timeoutMs, staleMs, retryMs = GRANT_LIMITS.lock_retry_ms } = {}) {
  const started = Date.now();
  const token = crypto.randomUUID();
  for (;;) {
    let fd = null;
    try {
      fd = fs.openSync(file, "wx", 0o600);
      fs.writeFileSync(fd, `${JSON.stringify({ pid: process.pid, token, at: new Date().toISOString() })}\n`, "utf8");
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
        unavailable("grant_quota_lock_unavailable", "shared grant quota lock cannot be created", {
          path: file,
        });
      }
      let stat = null;
      try {
        stat = fs.statSync(file);
      } catch (statErr) {
        if (statErr.code === "ENOENT") continue;
        unavailable("grant_quota_lock_unavailable", "shared grant quota lock cannot be inspected", {
          path: file,
        });
      }
      if (Date.now() - stat.mtimeMs > staleMs) {
        try {
          fs.unlinkSync(file);
        } catch {
          // Another process may have taken it over; retry either way.
        }
        continue;
      }
      if (Date.now() - started >= timeoutMs) {
        unavailable("grant_quota_lock_timeout", "shared grant quota lock is held by another process", {
          retry_after_ms: 100,
          path: file,
        });
      }
      const buffer = new Int32Array(new SharedArrayBuffer(4));
      Atomics.wait(buffer, 0, 0, retryMs);
    }
  }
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

function sharedDeploymentScope(config) {
  return config !== null &&
    config !== undefined &&
    config.shared !== null &&
    config.shared !== undefined &&
    config.shared.deployment === "multi-host"
    ? "multi-host"
    : "same-host";
}

function requireProbeForInit(stateDir, config) {
  const scope = sharedDeploymentScope(config);
  if (scope === "multi-host") {
    const gate = checkProbeGate(stateDir, "multi-host");
    if (gate.ok !== true) {
      fail(
        "E_POLICY",
        "quota_store_unsupported",
        `shared grant quota store multi-host probe did not pass: ${gate.detail ?? gate.reason}`,
        {
          detail: {
            scope: "multi-host",
            reason: gate.reason,
            probe_status: gate.probe_status ?? null,
            detail: gate.detail ?? null,
          },
        }
      );
    }
    return gate.evidence;
  }
  const dir = sharedDirPath(stateDir);
  const result = runVolumeProbe(dir, { scope: "same-host" });
  if (result.status !== "PASS" || result.persisted !== true) {
    const failed = result.checks
      .filter((entry) => entry.status === "FAIL" || entry.status === "NOT_RUN")
      .map((entry) => ({ id: entry.id, status: entry.status }));
    fail(
      "E_POLICY",
      "quota_store_unsupported",
      `shared grant quota store probe did not pass in ${dir}: status=${result.status}${result.persisted === true ? "" : " (evidence was not persisted)"}`,
      {
        detail: {
          scope: "same-host",
          probe_status: result.status,
          persisted: result.persisted === true,
          checks: failed,
        },
      }
    );
  }
  return result;
}

function validateManifest(raw, config) {
  assertObject(raw, "shared grant quota manifest");
  assertExactKeys(raw, MANIFEST_KEYS, "shared grant quota manifest");
  if (raw.format !== GRANT_SHARED_FORMAT) sharedCorrupt("unsupported manifest format");
  if (!isSafeInteger(raw.shard_count) || raw.shard_count < 1 || raw.shard_count > GRANT_LIMITS.shared_max_shards) {
    sharedCorrupt("manifest shard_count is invalid");
  }
  if (raw.window_ms !== GRANT_WINDOW_MS) sharedCorrupt("manifest window_ms is invalid");
  if (raw.realm !== null && (typeof raw.realm !== "string" || raw.realm.length === 0 || raw.realm.length > 64)) {
    sharedCorrupt("manifest realm is invalid");
  }
  stateTimestamp(raw.created_at, "manifest created_at");
  stateTimestamp(raw.updated_at, "manifest updated_at");
  if (config !== null && raw.shard_count !== config.shared.shard_count) {
    fail(
      "E_POLICY",
      "quota_shard_mismatch",
      `shared store has shard_count=${raw.shard_count}, config has ${config.shared.shard_count}; resharding requires a new directory`
    );
  }
  return raw;
}

export function loadSharedManifest(stateDir, config = null) {
  const file = sharedManifestPath(stateDir);
  if (!fs.existsSync(file)) {
    manifestUnavailable("shared grant quota store is not initialized", { path: file });
  }
  const scope = sharedDeploymentScope(config);
  const gate = checkProbeGate(stateDir, scope);
  if (gate.ok !== true) {
    fail(
      "E_POLICY",
      "quota_store_unsupported",
      `shared grant quota store is not authorized by a ${scope} capability probe: ${gate.detail ?? gate.reason}`,
      {
        detail: {
          scope,
          reason: gate.reason,
          probe_status: gate.probe_status ?? null,
          detail: gate.detail ?? null,
        },
      }
    );
  }
  return validateManifest(
    readJsonFile(file, "grant_quota_shared_not_initialized", "shared grant quota manifest"),
    config
  );
}

export function initSharedStore(stateDir, config, { realm = null, now }) {
  const at = normalizeNow(now);
  if (fs.existsSync(sharedManifestPath(stateDir))) {
    fail("E_POLICY", "grant_quota_exists", "shared grant quota store is already initialized");
  }
  requireProbeForInit(stateDir, config);
  const manifest = {
    format: GRANT_SHARED_FORMAT,
    shard_count: config.shared.shard_count,
    window_ms: GRANT_WINDOW_MS,
    realm,
    created_at: at.iso,
    updated_at: at.iso,
  };
  atomicWriteJson(sharedManifestPath(stateDir), manifest);
  return manifest;
}

function newShard(shard, shardCount, epoch, at) {
  return {
    format: GRANT_SHARD_FORMAT,
    shard,
    shard_count: shardCount,
    epoch,
    seq: 0,
    updated_at: at,
    buckets: {},
    recent_reservations: [],
    counters: {
      rejected: 0,
      would_deny: 0,
      unavailable: 0,
      clock_rollback: 0,
      reserved_waste: 0,
      reservations: 0,
      by_code: {},
    },
  };
}

function validateShard(raw, expectedShard, shardCount) {
  assertObject(raw, `shard ${expectedShard}`);
  assertExactKeys(raw, SHARD_KEYS, `shard ${expectedShard}`);
  if (raw.format !== GRANT_SHARD_FORMAT) sharedCorrupt(`shard ${expectedShard} has an unsupported format`);
  if (raw.shard !== expectedShard) sharedCorrupt(`shard file ${expectedShard} declares shard ${raw.shard}`);
  if (raw.shard_count !== shardCount) sharedCorrupt(`shard ${expectedShard} has a mismatched shard_count`);
  stateInteger(raw.epoch, `shard ${expectedShard}.epoch`, 1);
  stateInteger(raw.seq, `shard ${expectedShard}.seq`, 0);
  stateTimestamp(raw.updated_at, `shard ${expectedShard}.updated_at`);
  assertObject(raw.buckets, `shard ${expectedShard}.buckets`);
  for (const [key, bucket] of Object.entries(raw.buckets)) {
    if (!key.startsWith("grant:") || !GRANT_RE.test(key.slice("grant:".length))) {
      sharedCorrupt(`shard ${expectedShard} has an invalid bucket key`);
    }
    assertObject(bucket, `shard ${expectedShard} bucket ${key}`);
    assertExactKeys(bucket, SHARD_BUCKET_KEYS, `shard ${expectedShard} bucket ${key}`);
    const windowStart = stateInteger(bucket.window_start_ms, `shard bucket ${key}.window_start_ms`, 0);
    if (windowStart % GRANT_WINDOW_MS !== 0) sharedCorrupt(`shard bucket ${key}.window_start_ms is not aligned`);
    const limit = stateInteger(bucket.limit, `shard bucket ${key}.limit`, GRANT_MIN_LIMIT, GRANT_MAX_LIMIT);
    const used = stateInteger(bucket.used, `shard bucket ${key}.used`, 0, limit);
    const remaining = stateInteger(bucket.remaining, `shard bucket ${key}.remaining`, 0, limit);
    if (used + remaining !== limit) sharedCorrupt(`shard bucket ${key} used + remaining must equal limit`);
  }
  if (!Array.isArray(raw.recent_reservations) || raw.recent_reservations.length > GRANT_LIMITS.shared_reservation_ring) {
    sharedCorrupt(`shard ${expectedShard} recent_reservations must be a bounded array`);
  }
  for (const entry of raw.recent_reservations) {
    assertObject(entry, `shard ${expectedShard} reservation`);
    assertExactKeys(entry, RESERVATION_KEYS, `shard ${expectedShard} reservation`);
    if (typeof entry.reservation_id !== "string" || !BOOT_RE.test(entry.reservation_id)) {
      sharedCorrupt(`shard ${expectedShard} reservation id is invalid`);
    }
    if (typeof entry.key !== "string" || !entry.key.startsWith("grant:") || !GRANT_RE.test(entry.key.slice(6))) {
      sharedCorrupt(`shard ${expectedShard} reservation key is invalid`);
    }
    const windowStart = stateInteger(entry.window_start_ms, "reservation window_start_ms", 0);
    if (windowStart % GRANT_WINDOW_MS !== 0) sharedCorrupt("reservation window_start_ms is not aligned");
    stateInteger(entry.count, "reservation count", 1, GRANT_MAX_LIMIT);
    stateInteger(entry.epoch, "reservation epoch", 1);
  }
  assertObject(raw.counters, `shard ${expectedShard}.counters`);
  assertExactKeys(raw.counters, SHARD_COUNTER_KEYS, `shard ${expectedShard}.counters`);
  for (const key of SHARD_COUNTER_KEYS) {
    if (key === "by_code") continue;
    stateInteger(raw.counters[key], `shard counters.${key}`, 0);
  }
  assertObject(raw.counters.by_code, `shard ${expectedShard}.counters.by_code`);
  for (const [code, count] of Object.entries(raw.counters.by_code)) {
    if (code !== "E_RATE_LIMIT" && code !== "E_UNAVAILABLE") {
      sharedCorrupt(`shard counters.by_code has an unknown code ${JSON.stringify(code)}`);
    }
    stateInteger(count, `shard counters.by_code.${code}`, 0);
  }
  return raw;
}

export function loadSharedShard(stateDir, shard, shardCount, { missingOk = false } = {}) {
  const file = shardPath(stateDir, shard);
  if (!fs.existsSync(file)) {
    if (missingOk) return null;
    manifestUnavailable("shared grant quota shard is not initialized", { path: file });
  }
  return validateShard(
    readJsonFile(file, "grant_quota_shared_not_initialized", "shared grant quota shard"),
    shard,
    shardCount
  );
}

export function saveSharedShard(stateDir, shard, shardCount, checkpoint) {
  atomicWriteJson(shardPath(stateDir, shard), validateShard(checkpoint, shard, shardCount));
}

function validateLease(raw, expectedShard) {
  assertObject(raw, `shard ${expectedShard} lease`);
  assertExactKeys(raw, LEASE_KEYS, `shard ${expectedShard} lease`);
  if (raw.format !== GRANT_LEASE_FORMAT) sharedCorrupt(`shard ${expectedShard} lease has an unsupported format`);
  if (raw.shard !== expectedShard) sharedCorrupt(`shard ${expectedShard} lease declares shard ${raw.shard}`);
  if (typeof raw.owner !== "string" || !BROKER_RE.test(raw.owner)) sharedCorrupt("lease owner is invalid");
  if (typeof raw.owner_boot !== "string" || !BOOT_RE.test(raw.owner_boot)) sharedCorrupt("lease owner_boot is invalid");
  stateInteger(raw.epoch, "lease epoch", 1);
  stateTimestamp(raw.acquired_at, "lease acquired_at");
  stateTimestamp(raw.renewed_at, "lease renewed_at");
  stateTimestamp(raw.expires_at, "lease expires_at");
  stateInteger(raw.ttl_ms, "lease ttl_ms", 1, GRANT_WINDOW_MS);
  if (Date.parse(raw.expires_at) <= Date.parse(raw.renewed_at)) {
    sharedCorrupt("lease expires_at must be after renewed_at");
  }
  return raw;
}

export function loadSharedLease(stateDir, shard) {
  const file = shardLeasePath(stateDir, shard);
  if (!fs.existsSync(file)) return null;
  return validateLease(
    readJsonFile(file, "grant_quota_shared_not_initialized", "shared grant quota lease"),
    shard
  );
}

export function saveSharedLease(stateDir, shard, lease) {
  atomicWriteJson(shardLeasePath(stateDir, shard), validateLease(lease, shard));
}

function runtimeKey(stateDir, brokerId) {
  return `${path.resolve(stateDir)}\u0000${brokerId}`;
}

function brokerIdFrom(options) {
  const brokerId = options.brokerId ?? process.env.MF_QUOTA_BROKER_ID ?? `${os.hostname()}:${process.pid}`;
  if (typeof brokerId !== "string" || !BROKER_RE.test(brokerId)) {
    fail(
      "E_PROTO",
      "invalid_broker_id",
      "shared grant quota broker id must match ^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$"
    );
  }
  return brokerId;
}

function getSharedRuntime(stateDir, config, options) {
  const brokerId = brokerIdFrom(options);
  const key = runtimeKey(stateDir, brokerId);
  const fingerprint = JSON.stringify(config.shared);
  let runtime = sharedRuntimes.get(key);
  if (runtime === undefined) {
    const boot = options.brokerBoot ?? crypto.randomUUID();
    if (typeof boot !== "string" || !BOOT_RE.test(boot)) {
      fail("E_PROTO", "invalid_broker_boot", "shared grant quota broker boot nonce is invalid");
    }
    runtime = {
      stateDir: path.resolve(stateDir),
      brokerId,
      boot,
      fingerprint,
      leases: new Map(),
      blocks: new Map(),
      config,
    };
    sharedRuntimes.set(key, runtime);
  } else {
    runtime.config = config;
    if (fingerprint !== runtime.fingerprint) {
      runtime.leases.clear();
      runtime.blocks.clear();
      runtime.fingerprint = fingerprint;
    }
  }
  return runtime;
}

function sameLeaseOwner(lease, runtime) {
  return lease.owner === runtime.brokerId && lease.owner_boot === runtime.boot;
}

function leaseIsLive(lease, nowMs) {
  return Date.parse(lease.expires_at) > nowMs;
}

function acquireOrRenewLeaseLocked(stateDir, shard, config, runtime, now) {
  const current = loadSharedLease(stateDir, shard);
  const checkpoint = loadSharedShard(stateDir, shard, config.shared.shard_count, { missingOk: true });
  const ttl = config.shared.lease_ttl_ms;
  const expiresAtMs = now.ms + ttl;
  const renewAtMs = now.ms + config.shared.renew_ms;
  if (current !== null) {
    if (current.shard !== shard) sharedCorrupt("lease shard mismatch");
    if (leaseIsLive(current, now.ms)) {
      if (!sameLeaseOwner(current, runtime)) {
        unavailable("quota_lease_held", "shared grant quota shard lease is held by another process", {
          shard,
          owner: current.owner,
          epoch: current.epoch,
          retry_after_ms: 1_000,
        });
      }
      const renewed = {
        ...current,
        renewed_at: now.iso,
        expires_at: canonicalTimestamp(expiresAtMs),
        ttl_ms: ttl,
      };
      saveSharedLease(stateDir, shard, renewed);
      runtime.leases.set(shard, { epoch: renewed.epoch, expiresAtMs, renewAtMs });
      return { epoch: renewed.epoch, expiresAtMs, renewAtMs, renewed: true };
    }
  }
  const epoch = Math.max(current?.epoch ?? 0, checkpoint?.epoch ?? 0) + 1;
  const lease = {
    format: GRANT_LEASE_FORMAT,
    shard,
    owner: runtime.brokerId,
    owner_boot: runtime.boot,
    epoch,
    acquired_at: now.iso,
    renewed_at: now.iso,
    expires_at: canonicalTimestamp(expiresAtMs),
    ttl_ms: ttl,
  };
  saveSharedLease(stateDir, shard, lease);
  runtime.leases.set(shard, { epoch, expiresAtMs, renewAtMs });
  return { epoch, expiresAtMs, renewAtMs, renewed: false };
}

function renewLeaseForBlock(stateDir, shard, config, runtime, now) {
  const lock = acquireLockFile(shardLockPath(stateDir, shard), {
    timeoutMs: config.shared.lock_timeout_ms,
    staleMs: GRANT_LIMITS.default_lock_stale_ms,
    detail: { shard },
  });
  try {
    const current = loadSharedLease(stateDir, shard);
    if (current === null || !leaseIsLive(current, now.ms) || !sameLeaseOwner(current, runtime)) {
      const reason = current !== null && leaseIsLive(current, now.ms) ? "quota_lease_held" : "quota_lease_expired";
      unavailable(reason, "shared grant quota lease is no longer held by this process", {
        shard,
        retry_after_ms: 1_000,
      });
    }
    const ttl = config.shared.lease_ttl_ms;
    const expiresAtMs = now.ms + ttl;
    const renewAtMs = now.ms + config.shared.renew_ms;
    const renewed = {
      ...current,
      renewed_at: now.iso,
      expires_at: canonicalTimestamp(expiresAtMs),
      ttl_ms: ttl,
    };
    saveSharedLease(stateDir, shard, renewed);
    runtime.leases.set(shard, { epoch: renewed.epoch, expiresAtMs, renewAtMs });
    return { epoch: renewed.epoch, expiresAtMs, renewAtMs };
  } finally {
    lock.release();
  }
}

function blockKey(shard, key, windowStart) {
  return `${shard}\u0000${key}\u0000${windowStart}`;
}

function sharedBlockSize(config, limit) {
  const configured = config.shared.reserve_block;
  if (configured > 0) return Math.min(configured, limit);
  return Math.max(1, Math.min(32, Math.floor(limit / 8)));
}

function accountWasteLocked(stateDir, shard, shardCount, epoch, units, now) {
  if (units <= 0) return;
  const checkpoint = loadSharedShard(stateDir, shard, shardCount, { missingOk: true });
  if (checkpoint === null) return;
  if (checkpoint.epoch !== epoch) return;
  checkpoint.counters.reserved_waste += units;
  checkpoint.updated_at = now.iso;
  checkpoint.seq += 1;
  saveSharedShard(stateDir, shard, shardCount, checkpoint);
}

function dropBlockWithWaste(stateDir, config, runtime, block, now) {
  runtime.blocks.delete(blockKey(block.shard, block.key, block.windowStart));
  if (block.remaining <= 0) return;
  try {
    const lock = acquireLockFile(shardLockPath(stateDir, block.shard), {
      timeoutMs: config.shared.lock_timeout_ms,
      staleMs: GRANT_LIMITS.default_lock_stale_ms,
      detail: { shard: block.shard },
    });
    try {
      const current = loadSharedLease(stateDir, block.shard);
      if (current === null || !sameLeaseOwner(current, runtime) || current.epoch !== block.epoch) return;
      accountWasteLocked(stateDir, block.shard, config.shared.shard_count, block.epoch, block.remaining, now);
    } finally {
      lock.release();
    }
  } catch {
    // Waste accounting is best effort; the units are already deducted, so a
    // failed accounting write can only under-report waste, never overshoot.
  }
}

function releaseLeaseAndWaste(stateDir, config, runtime, shard, now) {
  const blocks = [...runtime.blocks.values()].filter((block) => block.shard === shard);
  let released = false;
  let wasted = 0;
  try {
    const lock = acquireLockFile(shardLockPath(stateDir, shard), {
      timeoutMs: config.shared.lock_timeout_ms,
      staleMs: GRANT_LIMITS.default_lock_stale_ms,
      detail: { shard },
    });
    try {
      const current = loadSharedLease(stateDir, shard);
      if (current !== null && sameLeaseOwner(current, runtime)) {
        const checkpoint = loadSharedShard(stateDir, shard, config.shared.shard_count, { missingOk: true });
        for (const block of blocks) {
          if (block.remaining <= 0) continue;
          if (checkpoint !== null && checkpoint.epoch === block.epoch) {
            checkpoint.counters.reserved_waste += block.remaining;
            checkpoint.updated_at = now.iso;
            checkpoint.seq += 1;
            wasted += block.remaining;
          }
        }
        if (checkpoint !== null && wasted > 0) {
          saveSharedShard(stateDir, shard, config.shared.shard_count, checkpoint);
        }
        const releasedLease = {
          ...current,
          renewed_at: canonicalTimestamp(Math.max(0, now.ms - 1)),
          expires_at: now.iso,
          ttl_ms: current.ttl_ms,
        };
        saveSharedLease(stateDir, shard, releasedLease);
        released = true;
      }
    } finally {
      lock.release();
    }
  } catch {
    // Best effort: a failed release leaves the lease live until its TTL, which
    // is fail-closed (the next owner waits), never overshoot.
  }
  for (const block of blocks) runtime.blocks.delete(blockKey(block.shard, block.key, block.windowStart));
  runtime.leases.delete(shard);
  return { released, wasted };
}

/**
 * Release every live shard lease and account unspent reserved units as waste.
 * The CLI calls this before exiting so a one-shot check never pins a shard.
 */
export function closeSharedRuntime(stateDir, { now = new Date().toISOString(), brokerId = null } = {}) {
  const at = normalizeNow(now);
  let released = 0;
  let wasted = 0;
  for (const [key, runtime] of [...sharedRuntimes.entries()]) {
    if (runtime.stateDir !== path.resolve(stateDir)) continue;
    if (brokerId !== null && runtime.brokerId !== brokerId) continue;
    const shards = new Set([...runtime.leases.keys(), ...[...runtime.blocks.values()].map((block) => block.shard)]);
    for (const shard of shards) {
      try {
        const result = releaseLeaseAndWaste(stateDir, runtime.config, runtime, shard, at);
        released += result.released ? 1 : 0;
        wasted += result.wasted;
      } catch {
        // best effort
      }
    }
    sharedRuntimes.delete(key);
  }
  return { released, wasted };
}

export function closeAllSharedRuntimes({ now = new Date().toISOString() } = {}) {
  const at = normalizeNow(now);
  let released = 0;
  let wasted = 0;
  for (const [key, runtime] of [...sharedRuntimes.entries()]) {
    for (const shard of new Set(runtime.leases.keys())) {
      try {
        const result = releaseLeaseAndWaste(runtime.stateDir, runtime.config, runtime, shard, at);
        released += result.released ? 1 : 0;
        wasted += result.wasted;
      } catch {
        // best effort
      }
    }
    sharedRuntimes.delete(key);
  }
  return { released, wasted };
}

function reserveSharedBlock(stateDir, config, runtime, request, limit, now, options = {}) {
  const timeoutMs = options.lockTimeoutMs ?? config.shared.lock_timeout_ms;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const remaining = Math.max(1, deadline - Date.now());
    try {
      return reserveSharedBlockOnce(stateDir, config, runtime, request, limit, now, {
        ...options,
        lockTimeoutMs: remaining,
      });
    } catch (err) {
      // Design §5.8: a lease held by another broker waits up to the lock
      // timeout, then fails closed. One-shot CLI checks therefore queue behind
      // a short-lived holder instead of failing on the first collision.
      if (
        err instanceof GrantQuotaError &&
        err.reason === "quota_lease_held" &&
        Date.now() < deadline
      ) {
        sleepSync(Math.min(20, Math.max(1, deadline - Date.now())));
        continue;
      }
      throw err;
    }
  }
}

function reserveSharedBlockOnce(stateDir, config, runtime, request, limit, now, options = {}) {
  const shard = grantShard(request.grant_id, config.shared.shard_count);
  const key = `grant:${request.grant_id}`;
  const lock = acquireLockFile(shardLockPath(stateDir, shard), {
    timeoutMs: options.lockTimeoutMs ?? config.shared.lock_timeout_ms,
    staleMs: options.lockStaleMs ?? GRANT_LIMITS.default_lock_stale_ms,
    detail: { shard },
  });
  try {
    const lease = acquireOrRenewLeaseLocked(stateDir, shard, config, runtime, now);
    let checkpoint = loadSharedShard(stateDir, shard, config.shared.shard_count, { missingOk: true });
    if (checkpoint === null) {
      checkpoint = newShard(shard, config.shared.shard_count, lease.epoch, now.iso);
    }
    if (checkpoint.epoch > lease.epoch) {
      unavailable("quota_lease_stale", "shared grant quota shard epoch is ahead of the acquired lease", {
        shard,
        epoch: checkpoint.epoch,
        lease_epoch: lease.epoch,
      });
    }
    const candidate = Math.floor(now.ms / GRANT_WINDOW_MS) * GRANT_WINDOW_MS;
    const bucket = Object.prototype.hasOwnProperty.call(checkpoint.buckets, key) ? checkpoint.buckets[key] : null;
    let windowStart = candidate;
    if (bucket !== null && candidate < bucket.window_start_ms) {
      windowStart = bucket.window_start_ms;
      checkpoint.counters.clock_rollback += 1;
    }
    const hasCurrent = bucket !== null && bucket.window_start_ms === windowStart;
    const effectiveLimit = hasCurrent ? Math.min(bucket.limit, limit) : limit;
    const used = hasCurrent ? bucket.used : 0;
    const remaining = hasCurrent ? bucket.remaining : effectiveLimit;
    if (remaining <= 0) {
      checkpoint.counters.rejected += 1;
      checkpoint.counters.by_code.E_RATE_LIMIT = (checkpoint.counters.by_code.E_RATE_LIMIT ?? 0) + 1;
      checkpoint.epoch = lease.epoch;
      checkpoint.updated_at = now.iso;
      checkpoint.seq += 1;
      saveSharedShard(stateDir, shard, config.shared.shard_count, checkpoint);
      return {
        allowed: false,
        code: "E_RATE_LIMIT",
        reason: "grant_rate_limit_exceeded",
        retryAfterMs: clampRetryAfter(windowStart + GRANT_WINDOW_MS - now.ms),
        bucket: hasCurrent ? bucket : null,
        shard,
        epoch: lease.epoch,
        windowStart,
      };
    }
    const want = sharedBlockSize(config, effectiveLimit);
    const reserved = Math.min(want, remaining);
    const nextBucket = {
      window_start_ms: windowStart,
      limit: effectiveLimit,
      used: used + reserved,
      remaining: remaining - reserved,
    };
    checkpoint.buckets[key] = nextBucket;
    checkpoint.epoch = lease.epoch;
    checkpoint.updated_at = now.iso;
    checkpoint.seq += 1;
    checkpoint.counters.reservations += 1;
    checkpoint.recent_reservations.push({
      reservation_id: crypto.randomUUID(),
      key,
      window_start_ms: windowStart,
      count: reserved,
      epoch: lease.epoch,
    });
    if (checkpoint.recent_reservations.length > GRANT_LIMITS.shared_reservation_ring) {
      checkpoint.recent_reservations.splice(
        0,
        checkpoint.recent_reservations.length - GRANT_LIMITS.shared_reservation_ring
      );
    }
    saveSharedShard(stateDir, shard, config.shared.shard_count, checkpoint);
    const block = {
      shard,
      key,
      windowStart,
      limit: effectiveLimit,
      startRemaining: reserved,
      remaining: reserved,
      deadline: Math.min(windowStart + GRANT_WINDOW_MS, lease.expiresAtMs),
      renewAt: lease.renewAtMs,
      epoch: lease.epoch,
    };
    runtime.blocks.set(blockKey(shard, key, windowStart), block);
    return {
      allowed: true,
      block,
      bucket: nextBucket,
      reserved,
      shard,
      epoch: lease.epoch,
      windowStart,
    };
  } finally {
    lock.release();
  }
}

function applySharedBlockToSummary(summary, block, dryRun) {
  summary.store = "shared";
  summary.shard = block.shard;
  summary.epoch = block.epoch;
  summary.window_start_ms = block.windowStart;
  summary.limit = block.limit;
  summary.block_limit = block.startRemaining;
  summary.used = block.startRemaining - block.remaining;
  summary.remaining = block.remaining;
  summary.block_remaining = block.remaining;
  summary.shadow_used = null;
  summary.scope = "shared_block";
  summary.counted = !dryRun;
  return summary;
}

function sharedDecisionFromBlock(block, request, now, options) {
  const dryRun = options.dryRun === true;
  const summary = applySharedBlockToSummary(grantSummary("allowed", request, options), block, dryRun);
  return makeDecision({ allowed: true, now: now.iso, summary });
}

function sharedLeaseDenial(err, request, now, options) {
  if (!(err instanceof GrantQuotaError)) return null;
  if (!["quota_lease_held", "quota_lease_expired", "quota_lease_stale"].includes(err.reason)) return null;
  const summary = grantSummary("denied", request, options);
  summary.store = "shared";
  summary.shadow_used = null;
  summary.counted = false;
  summary.scope = "shared_durable";
  return makeDecision({
    allowed: false,
    code: "E_UNAVAILABLE",
    reason: err.reason,
    retryable: true,
    retryAfterMs: err.detail?.retry_after_ms ?? 1_000,
    now: now.iso,
    summary,
  });
}

export function checkSharedGrantQuota(stateDir, config, request, limit, now, options) {
  const dryRun = options.dryRun === true;
  if (config.mode === "observe") {
    return sharedObserve(stateDir, config, request, limit, now, options);
  }
  if (dryRun) {
    return sharedDryRun(stateDir, config, request, limit, now, options);
  }
  // Validate the manifest before any local block cache lookup: a config/store
  // shard-count mismatch must fail closed even for a cached grant.
  loadSharedManifest(stateDir, config);
  const runtime = getSharedRuntime(stateDir, config, options);
  const candidate = Math.floor(now.ms / GRANT_WINDOW_MS) * GRANT_WINDOW_MS;
  const key = `grant:${request.grant_id}`;
  let block = null;
  for (const candidateBlock of runtime.blocks.values()) {
    if (candidateBlock.key === key) {
      block = candidateBlock;
      break;
    }
  }
  if (block !== null && block.remaining <= 0) {
    runtime.blocks.delete(blockKey(block.shard, block.key, block.windowStart));
    block = null;
  }
  if (block !== null && block.windowStart !== candidate) {
    dropBlockWithWaste(stateDir, config, runtime, block, now);
    block = null;
  }
  if (block !== null && request.limit !== null && request.limit < block.limit) {
    dropBlockWithWaste(stateDir, config, runtime, block, now);
    block = null;
  }
  if (block !== null) {
    try {
      if (now.ms >= block.renewAt) {
        const renewed = renewLeaseForBlock(stateDir, block.shard, config, runtime, now);
        block.renewAt = renewed.renewAtMs;
        block.deadline = Math.min(block.windowStart + GRANT_WINDOW_MS, renewed.expiresAtMs);
      }
      if (now.ms >= block.deadline) {
        throw new GrantQuotaError(
          "E_UNAVAILABLE",
          "quota_lease_expired",
          "shared grant quota reservation block deadline has passed",
          { retryable: true, retryAfterMs: 1_000 }
        );
      }
    } catch (err) {
      dropBlockWithWaste(stateDir, config, runtime, block, now);
      const denial = sharedLeaseDenial(err, request, now, options);
      if (denial !== null) return denial;
      throw err;
    }
    block.remaining -= 1;
    return sharedDecisionFromBlock(block, request, now, options);
  }
  let reservation;
  try {
    reservation = reserveSharedBlock(stateDir, config, runtime, request, limit, now, options);
  } catch (err) {
    const denial = sharedLeaseDenial(err, request, now, options);
    if (denial !== null) return denial;
    throw err;
  }
  if (!reservation.allowed) {
    const summary = grantSummary("denied", request, options);
    summary.store = "shared";
    summary.shard = reservation.shard;
    summary.epoch = reservation.epoch;
    summary.window_start_ms = reservation.windowStart;
    summary.limit = reservation.bucket?.limit ?? limit;
    summary.used = reservation.bucket?.used ?? limit;
    summary.remaining = reservation.bucket?.remaining ?? 0;
    summary.shadow_used = null;
    summary.counted = false;
    return makeDecision({
      allowed: false,
      code: reservation.code,
      reason: reservation.reason,
      retryable: true,
      retryAfterMs: reservation.retryAfterMs,
      now: now.iso,
      summary,
    });
  }
  reservation.block.remaining -= 1;
  return sharedDecisionFromBlock(reservation.block, request, now, options);
}

function sharedDryRun(stateDir, config, request, limit, now, options) {
  const manifest = loadSharedManifest(stateDir, config);
  const shard = grantShard(request.grant_id, manifest.shard_count);
  const checkpoint = loadSharedShard(stateDir, shard, manifest.shard_count, { missingOk: true });
  const key = `grant:${request.grant_id}`;
  const candidate = Math.floor(now.ms / GRANT_WINDOW_MS) * GRANT_WINDOW_MS;
  const bucket = checkpoint?.buckets[key] ?? null;
  let windowStart = candidate;
  if (bucket !== null && candidate < bucket.window_start_ms) {
    windowStart = bucket.window_start_ms;
  }
  const hasCurrent = bucket !== null && bucket.window_start_ms === windowStart;
  const effectiveLimit = hasCurrent ? Math.min(bucket.limit, limit) : limit;
  const used = hasCurrent ? bucket.used : 0;
  const remaining = hasCurrent ? bucket.remaining : effectiveLimit;
  const summary = grantSummary("dry_run", request, options);
  summary.store = "shared";
  summary.shard = shard;
  summary.window_start_ms = windowStart;
  summary.limit = effectiveLimit;
  summary.used = used;
  summary.remaining = remaining;
  summary.shadow_used = null;
  summary.counted = false;
  summary.scope = "shared_durable";
  if (remaining <= 0) {
    return makeDecision({
      allowed: false,
      code: "E_RATE_LIMIT",
      reason: "grant_rate_limit_exceeded",
      retryable: true,
      retryAfterMs: clampRetryAfter(windowStart + GRANT_WINDOW_MS - now.ms),
      now: now.iso,
      summary,
    });
  }
  return makeDecision({ allowed: true, now: now.iso, summary });
}

function sharedObserve(stateDir, config, request, limit, now, options) {
  const manifest = loadSharedManifest(stateDir, config);
  const shard = grantShard(request.grant_id, manifest.shard_count);
  const checkpoint = loadSharedShard(stateDir, shard, manifest.shard_count, { missingOk: true });
  const key = `grant:${request.grant_id}`;
  const candidate = Math.floor(now.ms / GRANT_WINDOW_MS) * GRANT_WINDOW_MS;
  const bucket = checkpoint?.buckets[key] ?? null;
  let windowStart = candidate;
  if (bucket !== null && candidate < bucket.window_start_ms) {
    windowStart = bucket.window_start_ms;
  }
  const hasCurrent = bucket !== null && bucket.window_start_ms === windowStart;
  const effectiveLimit = hasCurrent ? Math.min(bucket.limit, limit) : limit;
  const used = hasCurrent ? bucket.used : 0;
  const remaining = hasCurrent ? bucket.remaining : effectiveLimit;
  const wouldDeny = remaining <= 0;
  const summary = grantSummary("observe", request, options);
  summary.store = "shared";
  summary.shard = shard;
  summary.window_start_ms = windowStart;
  summary.limit = effectiveLimit;
  summary.used = used;
  summary.remaining = remaining;
  summary.shadow_used = null;
  summary.would_deny = wouldDeny;
  summary.counted = false;
  summary.scope = "shared_durable";
  return makeDecision({ allowed: true, now: now.iso, summary });
}

function summarizeSharedState(stateDir, config) {
  const manifest = loadSharedManifest(stateDir, config);
  const buckets = [];
  const shards = [];
  const counters = {
    accepted: 0,
    rejected: 0,
    would_deny: 0,
    unavailable: 0,
    clock_rollback: 0,
    reserved_waste: 0,
    reservations: 0,
    by_code: {},
  };
  let updatedAt = manifest.updated_at;
  for (let shard = 0; shard < manifest.shard_count; shard += 1) {
    const checkpoint = loadSharedShard(stateDir, shard, manifest.shard_count, { missingOk: true });
    if (checkpoint === null) {
      shards.push({ shard, initialized: false, epoch: 0, seq: 0, buckets: 0, updated_at: null });
      continue;
    }
    if (checkpoint.updated_at > updatedAt) updatedAt = checkpoint.updated_at;
    const keys = Object.keys(checkpoint.buckets).sort();
    for (const key of keys) {
      const bucket = checkpoint.buckets[key];
      counters.accepted += bucket.used;
      buckets.push({
        key,
        grant_id: key.slice("grant:".length),
        role: null,
        role_epoch: null,
        lease_id: null,
        window_ms: GRANT_WINDOW_MS,
        window_start_ms: bucket.window_start_ms,
        limit: bucket.limit,
        used: bucket.used,
        remaining: bucket.remaining,
        shadow_used: 0,
        updated_at: checkpoint.updated_at,
        store: "shared",
        shard,
        epoch: checkpoint.epoch,
      });
    }
    counters.rejected += checkpoint.counters.rejected;
    counters.would_deny += checkpoint.counters.would_deny;
    counters.unavailable += checkpoint.counters.unavailable;
    counters.clock_rollback += checkpoint.counters.clock_rollback;
    counters.reserved_waste += checkpoint.counters.reserved_waste;
    counters.reservations += checkpoint.counters.reservations;
    for (const [code, count] of Object.entries(checkpoint.counters.by_code)) {
      counters.by_code[code] = (counters.by_code[code] ?? 0) + count;
    }
    shards.push({
      shard,
      initialized: true,
      epoch: checkpoint.epoch,
      seq: checkpoint.seq,
      buckets: keys.length,
      updated_at: checkpoint.updated_at,
    });
  }
  buckets.sort((left, right) => (left.key < right.key ? -1 : left.key > right.key ? 1 : 0));
  counters.by_code = sortedObject(counters.by_code);
  return {
    format: GRANT_QUOTA_FORMAT,
    store: "shared",
    realm: manifest.realm,
    updated_at: updatedAt,
    buckets,
    counters,
    audit: [],
    manifest: {
      format: manifest.format,
      shard_count: manifest.shard_count,
      window_ms: manifest.window_ms,
      realm: manifest.realm,
      created_at: manifest.created_at,
      updated_at: manifest.updated_at,
    },
    shards,
  };
}

export function reportSharedGrantQuota(stateDir, config, { now = new Date().toISOString() } = {}) {
  const at = normalizeNow(now);
  return {
    ok: true,
    ...summarizeSharedState(stateDir, config),
    config: {
      mode: config.mode,
      window_ms: GRANT_WINDOW_MS,
      absent: config.absent,
      default_limit: config.default_limit,
      store: { kind: "shared" },
      shared: config.shared,
    },
    now: at.iso,
  };
}

export function showSharedGrantQuota(stateDir, config, { now = new Date().toISOString() } = {}) {
  const at = normalizeNow(now);
  return {
    ok: true,
    config: serializeConfig(config),
    state: summarizeSharedState(stateDir, config),
    now: at.iso,
  };
}

export function verifySharedGrantQuota(stateDir, config) {
  const manifest = loadSharedManifest(stateDir, config);
  let initialized = 0;
  let buckets = 0;
  let reservations = 0;
  let maxEpoch = 0;
  for (let shard = 0; shard < manifest.shard_count; shard += 1) {
    const checkpoint = loadSharedShard(stateDir, shard, manifest.shard_count, { missingOk: true });
    if (checkpoint === null) continue;
    initialized += 1;
    buckets += Object.keys(checkpoint.buckets).length;
    reservations += checkpoint.recent_reservations.length;
    if (checkpoint.epoch > maxEpoch) maxEpoch = checkpoint.epoch;
  }
  return {
    ok: true,
    valid: true,
    store: "shared",
    mode: config.mode,
    window_ms: GRANT_WINDOW_MS,
    absent: config.absent,
    realm: manifest.realm,
    shard_count: manifest.shard_count,
    initialized_shards: initialized,
    max_epoch: maxEpoch,
    buckets,
    reservations,
  };
}
