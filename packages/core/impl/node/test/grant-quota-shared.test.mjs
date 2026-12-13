// Shape B (same-host shared shards) tests for the Node grant quota layer.
// They use temporary directories and fixed timestamps; no DSH/mailbox/
// production state is read. Multi-process cases spawn real Node CLI processes
// against one shared state directory.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  GRANT_QUOTA_FORMAT,
  GRANT_SHARED_FORMAT,
  GRANT_WINDOW_MS,
  checkGrantQuota,
  defaultConfig,
  defaultSharedConfig,
  fnv1a64,
  grantConfigPath,
  grantQuotaPath,
  grantShard,
  initGrantQuota,
  reportGrantQuota,
  serializeConfig,
  showGrantQuota,
  verifyGrantQuota,
} from "../src/grant-quota.mjs";
import {
  closeSharedRuntime,
  loadSharedLease,
  loadSharedManifest,
  loadSharedShard,
  shardLeasePath,
  shardLockPath,
  shardPath,
  sharedDirPath,
  sharedManifestPath,
} from "../src/grant-quota-shared.mjs";

const CLI = fileURLToPath(new URL("../src/quota-cli.mjs", import.meta.url));
const REALM = "win-a";
const T0 = "2026-12-14T04:00:00.000Z";
const T0_MS = Date.parse(T0);
const T1 = "2026-12-14T04:00:01.000Z";
const T2 = "2026-12-14T04:00:02.000Z";
const T6 = "2026-12-14T04:00:06.000Z";
const T60 = "2026-12-14T04:01:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const GRANT2 = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

function roleLease() {
  return {
    role: "ops",
    role_epoch: 1,
    fence: 1,
    lease_id: LEASE,
    expires_at: new Date(T0_MS + 4 * GRANT_WINDOW_MS).toISOString(),
  };
}

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-grant-shared-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function sharedConfig(overrides = {}, sharedOverrides = {}) {
  const base = defaultSharedConfig({ mode: "enforce" });
  return {
    ...base,
    ...overrides,
    store: { kind: "shared" },
    shared: { ...base.shared, ...sharedOverrides },
  };
}

function init(t, { mode = "enforce", shared = {}, config = null } = {}) {
  const dir = tempDir(t);
  const raw = config ?? sharedConfig({ mode }, shared);
  initGrantQuota(dir, { realm: REALM, now: T0, config: raw });
  return dir;
}

function runCli(args) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, ...args], { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("close", (code) => {
      const line = stdout.trim().split(/\r?\n/).pop();
      let json = null;
      if (line) {
        try {
          json = JSON.parse(line);
        } catch {
          json = null;
        }
      }
      resolve({ code, json, stdout, stderr });
    });
  });
}

function expectGrantError(fn, code, reason) {
  assert.throws(fn, (err) => {
    assert.equal(err.code, code, err.message);
    if (reason !== undefined) assert.equal(err.reason, reason, err.message);
    return true;
  });
}

test("FNV-1a-64 vectors and shard selection are stable", () => {
  assert.equal(fnv1a64("hello").toString(16), "a430d84680aabd0b");
  assert.equal(fnv1a64("a").toString(16), "af63dc4c8601ec8c");
  assert.equal(fnv1a64(`grant:${GRANT}`).toString(16), "477568a4aaf502ed");
  for (const count of [1, 4, 16, 64]) {
    for (const grant of [GRANT, GRANT2]) {
      const shard = grantShard(grant, count);
      assert.ok(shard >= 0 && shard < count);
      assert.equal(shard, grantShard(grant, count));
    }
  }
});

test("shared init writes config and manifest only, and refuses re-init", (t) => {
  const dir = init(t, { shared: { shard_count: 4 } });
  assert.equal(fs.existsSync(grantConfigPath(dir)), true);
  assert.equal(fs.existsSync(grantQuotaPath(dir)), false);
  assert.equal(fs.existsSync(sharedManifestPath(dir)), true);
  const manifest = loadSharedManifest(dir);
  assert.equal(manifest.format, GRANT_SHARED_FORMAT);
  assert.equal(manifest.shard_count, 4);
  assert.equal(manifest.window_ms, GRANT_WINDOW_MS);
  assert.equal(manifest.realm, REALM);
  expectGrantError(
    () => initGrantQuota(dir, { realm: REALM, now: T0 }),
    "E_POLICY",
    "grant_quota_exists"
  );
});

test("shared check counts exactly one limit with block size one", (t) => {
  const dir = init(t, { shared: { shard_count: 1, reserve_block: 1 } });
  const request = { grant_id: GRANT, limit: 2 };
  const first = checkGrantQuota(dir, request, { now: T0, brokerId: "broker-a" });
  const second = checkGrantQuota(dir, request, { now: T1, brokerId: "broker-a" });
  const third = checkGrantQuota(dir, request, { now: T2, brokerId: "broker-a" });
  assert.equal(first.allowed, true);
  assert.equal(second.allowed, true);
  assert.equal(third.allowed, false);
  assert.equal(third.code, "E_RATE_LIMIT");
  assert.equal(third.retry_after_ms, 58_000);
  assert.equal(first.grant.store, "shared");
  const report = reportGrantQuota(dir, { now: T2 });
  assert.equal(report.store, "shared");
  assert.equal(report.counters.accepted, 2);
  assert.equal(report.counters.rejected, 1);
  assert.equal(report.buckets.length, 1);
  assert.equal(report.buckets[0].used, 2);
  assert.equal(report.buckets[0].remaining, 0);
});

test("concurrent CLI processes admit exactly the grant limit", async (t) => {
  const dir = init(t, { shared: { shard_count: 1, reserve_block: 1 }, mode: "enforce" });
  const limit = 6;
  const attempts = 10;
  const results = await Promise.all(
    Array.from({ length: attempts }, (_, index) =>
      runCli([
        "grant-check",
        "--grant-state-dir",
        dir,
        "--grant-id",
        GRANT,
        "--grant-limit",
        String(limit),
        "--broker-id",
        `proc-${index}`,
        "--now",
        T0,
        "--lock-timeout-ms",
        "10000",
      ])
    )
  );
  const allowed = results.filter((result) => result.json?.allowed === true);
  const denied = results.filter((result) => result.json?.code === "E_RATE_LIMIT");
  assert.equal(allowed.length, limit, JSON.stringify(results.map((result) => result.json)));
  assert.equal(denied.length, attempts - limit);
  const report = reportGrantQuota(dir, { now: T0 });
  assert.equal(report.buckets[0].used, limit);
  assert.equal(report.buckets[0].remaining, 0);
  assert.equal(report.counters.accepted, limit);
  assert.equal(report.counters.rejected, attempts - limit);
});

test("a live shard lock times out and a stale lock is taken over", async (t) => {
  const dir = init(t, { shared: { shard_count: 1, reserve_block: 1 } });
  const shard = grantShard(GRANT, 1);
  const lock = shardLockPath(dir, shard);
  fs.writeFileSync(lock, JSON.stringify({ pid: 999999, token: "held", at: T0 }), "utf8");
  const timedOut = await runCli([
    "grant-check",
    "--grant-state-dir",
    dir,
    "--grant-id",
    GRANT,
    "--grant-limit",
    "2",
    "--broker-id",
    "proc-timeout",
    "--now",
    T0,
    "--lock-timeout-ms",
    "80",
  ]);
  assert.equal(timedOut.code, 2);
  assert.equal(timedOut.json.error.code, "E_UNAVAILABLE");
  assert.equal(timedOut.json.error.reason, "grant_quota_lock_timeout");
  assert.equal(fs.existsSync(lock), true, "the live lock must not be removed");

  const old = new Date(Date.now() - 60_000);
  fs.utimesSync(lock, old, old);
  const taken = await runCli([
    "grant-check",
    "--grant-state-dir",
    dir,
    "--grant-id",
    GRANT,
    "--grant-limit",
    "2",
    "--broker-id",
    "proc-stale",
    "--now",
    T0,
    "--lock-timeout-ms",
    "500",
    "--lock-stale-ms",
    "1000",
  ]);
  assert.equal(taken.code, 0);
  assert.equal(taken.json.allowed, true);
  assert.equal(fs.existsSync(lock), false);
});

test("a live shard lease denies another process; close releases it", (t) => {
  const dir = init(t, { shared: { shard_count: 1, reserve_block: 4, lease_ttl_ms: 5_000, renew_ms: 1_000 } });
  const first = checkGrantQuota(dir, { grant_id: GRANT, limit: 8 }, { now: T0, brokerId: "broker-a" });
  assert.equal(first.allowed, true);
  assert.equal(first.grant.shard, 0);
  const held = checkGrantQuota(
    dir,
    { grant_id: GRANT, limit: 8 },
    { now: T1, brokerId: "broker-b", lockTimeoutMs: 100 }
  );
  assert.equal(held.allowed, false);
  assert.equal(held.code, "E_UNAVAILABLE");
  assert.equal(held.reason, "quota_lease_held");

  const closed = closeSharedRuntime(dir, { now: T1, brokerId: "broker-a" });
  assert.equal(closed.released, 1);
  assert.equal(closed.wasted, 3);
  const second = checkGrantQuota(dir, { grant_id: GRANT, limit: 8 }, { now: T2, brokerId: "broker-b" });
  assert.equal(second.allowed, true);
  const report = reportGrantQuota(dir, { now: T2 });
  assert.equal(report.counters.reserved_waste, 3);
  assert.equal(report.counters.reservations, 2);
  assert.equal(report.buckets[0].used, 8);
});

test("an expired lease fails over and the global cap is never exceeded", (t) => {
  const dir = init(t, { shared: { shard_count: 1, reserve_block: 4, lease_ttl_ms: 1_000, renew_ms: 200 } });
  const first = checkGrantQuota(dir, { grant_id: GRANT, limit: 8 }, { now: T0, brokerId: "broker-a" });
  assert.equal(first.allowed, true);
  // broker-b waits for the lease deadline, then takes over the durable shard.
  const takeoverNow = T6;
  let allowed = 0;
  let denied = 0;
  for (let index = 0; index < 5; index += 1) {
    const result = checkGrantQuota(dir, { grant_id: GRANT, limit: 8 }, { now: takeoverNow, brokerId: "broker-b" });
    if (result.allowed) allowed += 1;
    else denied += 1;
  }
  assert.equal(allowed, 4, "only the four durable units left by broker-a may be admitted");
  assert.equal(denied, 1);
  // The stale owner cannot reserve after losing the lease.
  const stale = checkGrantQuota(
    dir,
    { grant_id: GRANT, limit: 8 },
    { now: T6, brokerId: "broker-a", lockTimeoutMs: 100 }
  );
  assert.equal(stale.allowed, false);
  assert.equal(stale.code, "E_UNAVAILABLE");
  assert.ok(["quota_lease_held", "quota_lease_expired"].includes(stale.reason));
  const report = reportGrantQuota(dir, { now: T6 });
  assert.equal(report.buckets[0].used, 8, "durable used must stay at the limit");
  assert.equal(report.buckets[0].remaining, 0);
  assert.ok(report.counters.reservations >= 2);
});

test("reservation waste is counted on graceful release and before a window rollover", (t) => {
  const dir = init(t, { shared: { shard_count: 1, reserve_block: 4, lease_ttl_ms: 10_000, renew_ms: 1_000 } });
  const first = checkGrantQuota(dir, { grant_id: GRANT, limit: 8 }, { now: T0, brokerId: "broker-a" });
  assert.equal(first.allowed, true);
  const rolled = checkGrantQuota(dir, { grant_id: GRANT, limit: 8 }, { now: T60, brokerId: "broker-a" });
  assert.equal(rolled.allowed, true);
  const report = reportGrantQuota(dir, { now: T60 });
  assert.equal(report.counters.reserved_waste, 3);
  assert.equal(report.counters.reservations, 2);
  assert.equal(report.buckets[0].window_start_ms, Date.parse(T60));
  assert.equal(report.buckets[0].used, 4);
});

test("observe mode in shared mode never denies and never creates shards", (t) => {
  const dir = init(t, { mode: "observe", shared: { shard_count: 2, reserve_block: 1 } });
  for (let index = 0; index < 5; index += 1) {
    const decision = checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T0, brokerId: "observer" });
    assert.equal(decision.allowed, true);
    assert.equal(decision.grant.status, "observe");
  }
  assert.equal(fs.existsSync(shardPath(dir, grantShard(GRANT, 2))), false);
  const report = reportGrantQuota(dir, { now: T0 });
  assert.equal(report.counters.accepted, 0);
  assert.equal(report.buckets.length, 0);
  assert.equal(verifyGrantQuota(dir).initialized_shards, 0);
});

test("dry-run in shared mode does not consume or write a shard", (t) => {
  const dir = init(t, { shared: { shard_count: 1, reserve_block: 1 } });
  const first = checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T0, dryRun: true, brokerId: "p" });
  const second = checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T0, dryRun: true, brokerId: "p" });
  assert.equal(first.allowed, true);
  assert.equal(second.allowed, true);
  assert.equal(first.grant.counted, false);
  assert.equal(fs.existsSync(shardPath(dir, grantShard(GRANT, 1))), false);
  const real = checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T0, brokerId: "p" });
  assert.equal(real.allowed, true);
  const denied = checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T0, dryRun: true, brokerId: "p" });
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, "E_RATE_LIMIT");
});

test("local configs remain byte-compatible and do not write a shared key", (t) => {
  const local = defaultConfig({ mode: "enforce" });
  assert.equal(Object.prototype.hasOwnProperty.call(serializeConfig(local), "shared"), false);
  assert.equal(serializeConfig(local).store.kind, "local");
  const dir = tempDir(t);
  initGrantQuota(dir, {
    realm: REALM,
    now: T0,
    config: {
      format: "mf-grant-quota-config/1",
      mode: "enforce",
      window_ms: GRANT_WINDOW_MS,
      absent: "unlimited",
      default_limit: null,
      store: { kind: "local" },
      metrics: { enabled: true },
    },
  });
  const raw = JSON.parse(fs.readFileSync(grantConfigPath(dir), "utf8"));
  assert.deepEqual(Object.keys(raw).sort(), [
    "absent",
    "default_limit",
    "format",
    "metrics",
    "mode",
    "store",
    "window_ms",
  ]);
  assert.equal(fs.existsSync(grantQuotaPath(dir)), true);
  assert.equal(
    checkGrantQuota(dir, { grant_id: GRANT, limit: 1, role_lease: roleLease() }, { now: T0, brokerId: "p" }).allowed,
    true
  );
});

test("manifest shard mismatch, corrupt shard and unsupported store fail closed", (t) => {
  const dir = init(t, { shared: { shard_count: 2, reserve_block: 1 } });
  const config = JSON.parse(fs.readFileSync(grantConfigPath(dir), "utf8"));
  config.shared.shard_count = 4;
  fs.writeFileSync(grantConfigPath(dir), JSON.stringify(config), "utf8");
  expectGrantError(
    () => checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T0, brokerId: "p" }),
    "E_POLICY",
    "quota_shard_mismatch"
  );

  const bad = tempDir(t);
  initGrantQuota(bad, { realm: REALM, now: T0, config: sharedConfig({ mode: "enforce" }, { shard_count: 1 }) });
  const shard = grantShard(GRANT, 1);
  fs.writeFileSync(shardPath(bad, shard), "{not json", "utf8");
  expectGrantError(
    () => checkGrantQuota(bad, { grant_id: GRANT, limit: 1 }, { now: T0, brokerId: "p" }),
    "E_UNAVAILABLE",
    "grant_quota_state_corrupt"
  );

  const unsupported = tempDir(t);
  fs.mkdirSync(unsupported, { recursive: true });
  fs.writeFileSync(sharedDirPath(unsupported), "not a directory", "utf8");
  expectGrantError(
    () =>
      initGrantQuota(unsupported, {
        realm: REALM,
        now: T0,
        config: sharedConfig({ mode: "enforce" }, { shard_count: 1 }),
      }),
    "E_POLICY",
    "quota_store_unsupported"
  );
});

test("report, show and verify project the shared store", (t) => {
  const dir = init(t, { shared: { shard_count: 2, reserve_block: 1 } });
  assert.equal(checkGrantQuota(dir, { grant_id: GRANT, limit: 2 }, { now: T0, brokerId: "p" }).allowed, true);
  assert.equal(checkGrantQuota(dir, { grant_id: GRANT2, limit: 1 }, { now: T0, brokerId: "p" }).allowed, true);
  const report = reportGrantQuota(dir, { now: T0 });
  assert.equal(report.format, GRANT_QUOTA_FORMAT);
  assert.equal(report.store, "shared");
  assert.equal(report.manifest.shard_count, 2);
  assert.equal(report.buckets.length, 2);
  assert.equal(report.shards.length, 2);
  const show = showGrantQuota(dir, { now: T0 });
  assert.equal(show.config.store.kind, "shared");
  assert.equal(show.state.store, "shared");
  const verify = verifyGrantQuota(dir);
  assert.equal(verify.ok, true);
  assert.equal(verify.store, "shared");
  assert.equal(verify.shard_count, 2);
  assert.equal(verify.buckets, 2);
  assert.ok(verify.max_epoch >= 1);
});

test("a lease file with a live foreign owner is visible to verify and report", (t) => {
  const dir = init(t, { shared: { shard_count: 1, reserve_block: 1 } });
  const shard = grantShard(GRANT, 1);
  const lease = {
    format: "mf-grant-quota-lease/1",
    shard,
    owner: "broker-other",
    owner_boot: "0123456789abcdef",
    epoch: 7,
    acquired_at: T0,
    renewed_at: T0,
    expires_at: T1,
    ttl_ms: 5_000,
  };
  fs.writeFileSync(shardLeasePath(dir, shard), JSON.stringify(lease), "utf8");
  const loaded = loadSharedLease(dir, shard);
  assert.equal(loaded.epoch, 7);
  assert.equal(loadSharedShard(dir, shard, 1, { missingOk: true }), null);
  const verify = verifyGrantQuota(dir);
  assert.equal(verify.initialized_shards, 0);
});
