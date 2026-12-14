// M2.4 static-partition (Shape D) tests. They use temporary directories and
// real child processes; no shared volume, DSH/mailbox or production state is
// touched.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  GRANT_PARTITION_FORMAT,
  GRANT_WINDOW_MS,
  checkGrantQuota,
  defaultPartitionConfig,
  grantConfigPath,
  initGrantQuota,
  normalizeConfig,
  partitionDirPath,
  partitionManifestPath,
  partitionShare,
  reportGrantQuota,
  serializeConfig,
  showGrantQuota,
  verifyGrantQuota,
} from "../src/grant-quota.mjs";
import { sharedDirPath } from "../src/grant-quota-shared.mjs";

const CLI = fileURLToPath(new URL("../src/quota-cli.mjs", import.meta.url));
const WORKER = fileURLToPath(new URL("./fixtures/partition-worker.mjs", import.meta.url));
const REALM = "win-a";
const T0 = "2026-12-14T04:00:00.000Z";
const T1 = "2026-12-14T04:00:01.000Z";
const T0_MS = Date.parse(T0);
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-partition-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function roleLease() {
  return {
    role: "ops",
    role_epoch: 1,
    fence: 1,
    lease_id: LEASE,
    expires_at: new Date(T0_MS + 4 * GRANT_WINDOW_MS).toISOString(),
  };
}

function partitionConfig(count, index, mode = "enforce") {
  return defaultPartitionConfig({ mode, brokerCount: count, brokerIndex: index });
}

function initBroker(t, count, index, mode = "enforce") {
  const dir = tempDir(t);
  initGrantQuota(dir, {
    realm: REALM,
    now: T0,
    config: partitionConfig(count, index, mode),
  });
  return dir;
}

function check(dir, limit, now = T1, options = {}) {
  return checkGrantQuota(
    dir,
    { grant_id: GRANT, limit, role_lease: roleLease() },
    { now, ...options }
  );
}

function runCli(args) {
  const result = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
  const line = result.stdout.trim().split(/\r?\n/).filter(Boolean).pop() ?? "";
  let json = null;
  if (line) {
    try {
      json = JSON.parse(line);
    } catch {
      json = null;
    }
  }
  return { status: result.status, json, stdout: result.stdout, stderr: result.stderr };
}

function spawnWorker(dir, limit, attempts) {
  return new Promise((resolve, reject) => {
    const child = spawn(
      process.execPath,
      [WORKER, dir, GRANT, String(limit), T1, String(attempts)],
      { stdio: ["ignore", "pipe", "pipe"] }
    );
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) {
        reject(new Error(`partition worker exited ${code}: ${stderr}`));
        return;
      }
      const line = stdout.trim().split(/\r?\n/).filter(Boolean).pop();
      resolve(JSON.parse(line));
    });
  });
}

test("partition share is a strict quotient/remainder split", () => {
  assert.deepEqual(
    [0, 1, 2, 3].map((index) => partitionShare(10, 4, index)),
    [3, 3, 2, 2]
  );
  assert.deepEqual(
    [0, 1, 2].map((index) => partitionShare(10, 3, index)),
    [4, 3, 3]
  );
  assert.deepEqual(
    [0, 1, 2, 3].map((index) => partitionShare(1, 4, index)),
    [1, 0, 0, 0]
  );
  for (const [limit, count] of [[10, 3], [10, 4], [7, 2], [1, 4], [60_000, 256]]) {
    const shares = Array.from({ length: count }, (_, index) => partitionShare(limit, count, index));
    assert.equal(shares.reduce((sum, value) => sum + value, 0), limit);
    for (const share of shares) assert.ok(share <= Math.ceil(limit / count));
  }
  assert.equal(partitionShare(null, 4, 0), null);
  assert.throws(() => partitionShare(0, 4, 0), (err) => err.code === "E_PROTO");
  assert.throws(() => partitionShare(10, 4, 4), (err) => err.code === "E_PROTO");
});

test("partitioned config is strict and additive", () => {
  const config = partitionConfig(4, 2);
  assert.deepEqual(config.store, { kind: "partitioned" });
  assert.deepEqual(config.partition, { broker_count: 4, broker_index: 2 });
  assert.deepEqual(serializeConfig(config).partition, { broker_count: 4, broker_index: 2 });
  assert.equal(serializeConfig(config).shared, undefined);

  const base = serializeConfig(partitionConfig(4, 0));
  const invalid = [
    { ...base, partition: undefined },
    { ...base, partition: { broker_count: 4, broker_index: 4 } },
    { ...base, partition: { broker_count: 0, broker_index: 0 } },
    { ...base, partition: { broker_count: 257, broker_index: 0 } },
    { ...base, partition: { broker_count: 4, broker_index: -1 } },
    { ...base, partition: { broker_count: 4, broker_index: 0, extra: true } },
    { ...base, store: { kind: "local" }, partition: { broker_count: 4, broker_index: 0 } },
    {
      ...base,
      store: { kind: "shared" },
      shared: {
        shard_count: 1,
        lease_ttl_ms: 5000,
        renew_ms: 1000,
        reserve_block: 0,
        lock_timeout_ms: 2000,
      },
      partition: { broker_count: 4, broker_index: 0 },
    },
  ];
  for (const raw of invalid) {
    assert.throws(() => normalizeConfig(raw), (err) => err.code === "E_POLICY", JSON.stringify(raw));
  }
});

test("partition init, report, show and verify write local state only", (t) => {
  const dir = tempDir(t);
  const init = initGrantQuota(dir, {
    realm: REALM,
    now: T0,
    config: partitionConfig(4, 1),
  });
  assert.equal(init.store, "partitioned");
  assert.equal(init.broker_count, 4);
  assert.equal(init.broker_index, 1);
  assert.equal(fs.existsSync(partitionManifestPath(dir)), true);
  assert.equal(fs.existsSync(path.join(partitionDirPath(dir), "grant-quota.json")), true);
  assert.equal(fs.existsSync(sharedDirPath(dir)), false);
  assert.equal(fs.existsSync(path.join(dir, "grant-quota.json")), false);
  const manifest = JSON.parse(fs.readFileSync(partitionManifestPath(dir), "utf8"));
  assert.equal(manifest.format, GRANT_PARTITION_FORMAT);
  assert.equal(manifest.broker_count, 4);
  assert.equal(manifest.broker_index, 1);

  const allowed = check(dir, 10);
  assert.equal(allowed.allowed, true);
  assert.equal(allowed.grant.limit, 3);
  assert.equal(allowed.grant.store, undefined);

  const report = reportGrantQuota(dir, { now: T0 });
  assert.equal(report.ok, true);
  assert.equal(report.store, "partitioned");
  assert.equal(report.partition.broker_count, 4);
  assert.equal(report.partition.broker_index, 1);
  assert.equal(report.config.store.kind, "partitioned");
  assert.deepEqual(report.config.partition, { broker_count: 4, broker_index: 1 });
  assert.equal(report.buckets.length, 1);
  assert.equal(report.buckets[0].limit, 3);

  const show = showGrantQuota(dir, { now: T0 });
  assert.equal(show.config.partition.broker_index, 1);
  assert.equal(show.state.store, "partitioned");
  assert.equal(show.state.buckets[0].limit, 3);

  const verify = verifyGrantQuota(dir);
  assert.equal(verify.ok, true);
  assert.equal(verify.valid, true);
  assert.equal(verify.store, "partitioned");
  assert.equal(verify.broker_count, 4);
  assert.equal(verify.broker_index, 1);
  assert.equal(verify.buckets, 1);

  assert.throws(
    () => initGrantQuota(dir, { realm: REALM, now: T0 }),
    (err) => err.code === "E_POLICY" && err.reason === "grant_quota_exists"
  );
});

test("partitioned CLI init/report/show/verify match the module projection", (t) => {
  const dir = tempDir(t);
  const configPath = path.join(dir, "config.json");
  fs.writeFileSync(configPath, JSON.stringify(partitionConfig(3, 2)), "utf8");
  const init = runCli(["grant-init", "--grant-state-dir", dir, "--realm", REALM, "--now", T0, "--config", configPath]);
  assert.equal(init.status, 0);
  assert.equal(init.json.store, "partitioned");
  assert.equal(init.json.broker_count, 3);
  assert.equal(init.json.broker_index, 2);
  const report = runCli(["grant-report", "--grant-state-dir", dir, "--now", T0]);
  assert.equal(report.status, 0);
  assert.deepEqual(report.json, reportGrantQuota(dir, { now: T0 }));
  const show = runCli(["grant-show", "--grant-state-dir", dir, "--now", T0]);
  assert.equal(show.status, 0);
  assert.deepEqual(show.json, showGrantQuota(dir, { now: T0 }));
  const verify = runCli(["grant-verify", "--grant-state-dir", dir]);
  assert.equal(verify.status, 0);
  assert.deepEqual(verify.json, verifyGrantQuota(dir));
});

test("four processes on four partition shares admit exactly the grant limit", async (t) => {
  const limit = 30;
  const count = 4;
  const attempts = 25;
  const dirs = Array.from({ length: count }, (_, index) => initBroker(t, count, index));
  const results = await Promise.all(dirs.map((dir) => spawnWorker(dir, limit, attempts)));
  const admitted = results.reduce((sum, result) => sum + result.allowed, 0);
  const denied = results.reduce((sum, result) => sum + result.denied, 0);
  assert.equal(admitted, limit);
  assert.equal(denied, count * attempts - limit);
  const shares = [partitionShare(limit, count, 0), partitionShare(limit, count, 1), partitionShare(limit, count, 2), partitionShare(limit, count, 3)];
  for (let index = 0; index < count; index += 1) {
    const report = reportGrantQuota(dirs[index], { now: T1 });
    assert.equal(report.buckets.length, 1);
    assert.equal(report.buckets[0].limit, shares[index]);
    assert.equal(report.buckets[0].used, results[index].allowed);
    assert.ok(report.buckets[0].used <= shares[index]);
  }
  assert.deepEqual(shares, [8, 8, 7, 7]);
});

test("a count/index change fails closed until a new state directory", (t) => {
  const dir = initBroker(t, 4, 0);
  const config = JSON.parse(fs.readFileSync(grantConfigPath(dir), "utf8"));
  config.partition.broker_index = 1;
  fs.writeFileSync(grantConfigPath(dir), JSON.stringify(config), "utf8");
  for (const operation of [
    () => check(dir, 10),
    () => reportGrantQuota(dir, { now: T0 }),
    () => showGrantQuota(dir, { now: T0 }),
    () => verifyGrantQuota(dir),
  ]) {
    assert.throws(operation, (err) => err.code === "E_POLICY" && err.reason === "quota_partition_mismatch");
  }
  config.partition = { broker_count: 5, broker_index: 0 };
  fs.writeFileSync(grantConfigPath(dir), JSON.stringify(config), "utf8");
  assert.throws(
    () => check(dir, 10),
    (err) => err.code === "E_POLICY" && err.reason === "quota_partition_mismatch"
  );
});

test("a zero share broker admits nothing and writes no bucket", (t) => {
  const dir = initBroker(t, 4, 3);
  const decision = check(dir, 2);
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, "E_RATE_LIMIT");
  assert.equal(decision.grant.limit, 0);
  assert.equal(decision.grant.remaining, 0);
  const report = reportGrantQuota(dir, { now: T0 });
  assert.equal(report.buckets.length, 0);
  assert.equal(report.counters.accepted, 0);
  assert.equal(report.counters.rejected, 1);
});

test("observe never spends a partition share and dry-run writes nothing", (t) => {
  const observeDir = initBroker(t, 2, 0, "observe");
  const limit = 3;
  assert.equal(partitionShare(limit, 2, 0), 2);
  const first = check(observeDir, limit);
  const second = check(observeDir, limit);
  const third = check(observeDir, limit);
  assert.equal(first.allowed, true);
  assert.equal(second.allowed, true);
  assert.equal(third.allowed, true);
  assert.equal(third.grant.would_deny, true);
  const observeReport = reportGrantQuota(observeDir, { now: T0 });
  assert.equal(observeReport.counters.accepted, 0);
  assert.equal(observeReport.counters.would_deny, 1);
  assert.equal(observeReport.buckets[0].limit, 2);
  assert.equal(observeReport.buckets[0].used, 0);
  assert.equal(observeReport.buckets[0].shadow_used, 2);

  const dryDir = initBroker(t, 2, 0);
  for (let index = 0; index < 3; index += 1) {
    assert.equal(check(dryDir, 4, T1, { dryRun: true }).allowed, true);
  }
  const dryReport = reportGrantQuota(dryDir, { now: T0 });
  assert.equal(dryReport.buckets.length, 0);
  assert.equal(dryReport.counters.accepted, 0);
});

test("partition shares follow a role-lease fence and never exceed their own cap", (t) => {
  const dir = initBroker(t, 2, 0);
  const first = check(dir, 4);
  assert.equal(first.allowed, true);
  assert.equal(first.grant.limit, 2);
  assert.equal(check(dir, 4).allowed, true);
  assert.equal(check(dir, 4).allowed, false);
  const changed = checkGrantQuota(
    dir,
    {
      grant_id: GRANT,
      limit: 4,
      role_lease: { ...roleLease(), lease_id: "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", role_epoch: 2, fence: 2 },
    },
    { now: T1 }
  );
  assert.equal(changed.allowed, false);
  assert.equal(changed.code, "E_UNAVAILABLE");
  assert.equal(changed.reason, "quota_role_fence_changed");
});
