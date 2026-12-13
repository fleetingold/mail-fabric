// Grant quota (Shape A) tests for the Node implementation. They use temporary
// directories and fixed timestamps; no DSH/mailbox/production state is read.
// The registry fixture is a temporary local store created only to prove the
// role-lease/fence binding.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  GRANT_CONFIG_FORMAT,
  GRANT_LOCK_FILE,
  GRANT_QUOTA_FORMAT,
  GRANT_WINDOW_MS,
  GrantQuotaError,
  checkCombined,
  checkGrantQuota,
  defaultConfig,
  grantConfigPath,
  grantLockPath,
  grantQuotaPath,
  initGrantQuota,
  loadGrantQuota,
  reportGrantQuota,
  showGrantQuota,
  verifyGrantQuota,
} from "../src/grant-quota.mjs";
import { defaultConfig as defaultQuotaConfig, initQuota, serializeConfig as serializeQuotaConfig } from "../src/quota.mjs";
import { initRegistry, loadRegistry, runRegistryOp } from "../src/registry.mjs";

const CLI = fileURLToPath(new URL("../src/quota-cli.mjs", import.meta.url));
const LOCK_HOLDER = fileURLToPath(new URL("./fixtures/quota-lock-holder.mjs", import.meta.url));
const REALM = "win-a";
const T0 = "2026-12-14T04:00:00.000Z";
const T0_MS = Date.parse(T0);
const T0_LAST_MS = T0_MS + 59_999;
const T60 = "2026-12-14T04:01:00.000Z";
const T120 = "2026-12-14T04:02:00.000Z";
const T180 = "2026-12-14T04:03:00.000Z";
const T240 = "2026-12-14T04:04:00.000Z";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const GRANT2 = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE2 = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE3 = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72";
const HOLDER = "alice";
const HOLDER2 = "bob";

function iso(ms) {
  return new Date(ms).toISOString();
}

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-grant-quota-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function config(overrides = {}) {
  return { ...defaultConfig({ mode: "enforce" }), ...overrides };
}

function init(t, { mode = "enforce", config: raw = null } = {}) {
  const dir = tempDir(t);
  initGrantQuota(dir, { realm: REALM, now: T0, config: raw, mode });
  return dir;
}

function lease(overrides = {}) {
  return {
    role: "ops",
    role_epoch: 1,
    fence: 1,
    lease_id: LEASE,
    expires_at: iso(T0_MS + 4 * GRANT_WINDOW_MS),
    ...overrides,
  };
}

function expectGrantError(fn, code, reason) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof GrantQuotaError, `expected GrantQuotaError, got ${err}`);
    assert.equal(err.code, code, err.message);
    if (reason !== undefined) assert.equal(err.reason, reason, err.message);
    return true;
  });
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

function waitForLine(stream, needle) {
  return new Promise((resolve, reject) => {
    let buffer = "";
    const onData = (chunk) => {
      buffer += chunk;
      if (buffer.includes(needle)) {
        stream.off("data", onData);
        resolve();
      }
    };
    stream.on("data", onData);
    stream.on("error", reject);
  });
}

test("grant config and state are strict, separate from v1 quota files", (t) => {
  const dir = init(t);
  assert.equal(fs.existsSync(grantConfigPath(dir)), true);
  assert.equal(fs.existsSync(grantQuotaPath(dir)), true);
  assert.equal(fs.existsSync(path.join(dir, "quota.json")), false);
  assert.equal(fs.existsSync(path.join(dir, "quota-config.json")), false);
  const raw = JSON.parse(fs.readFileSync(grantConfigPath(dir), "utf8"));
  assert.equal(raw.format, GRANT_CONFIG_FORMAT);
  assert.equal(raw.mode, "enforce");
  assert.equal(raw.window_ms, GRANT_WINDOW_MS);
  assert.equal(raw.store.kind, "local");
  const state = loadGrantQuota(dir);
  assert.equal(state.format, GRANT_QUOTA_FORMAT);
  assert.deepEqual(state.buckets, {});
  assert.equal(state.audit[0].op, "init");
  expectGrantError(() => initGrantQuota(dir, { realm: REALM, now: T0 }), "E_POLICY", "grant_quota_exists");

  const unknown = tempDir(t);
  fs.writeFileSync(
    grantConfigPath(unknown),
    JSON.stringify({ ...config(), extra: true }),
    "utf8"
  );
  expectGrantError(() => initGrantQuota(unknown, { now: T0, mode: "enforce" }), "E_POLICY", "grant_quota_config_invalid");
});

test("config validation rejects wrong window, absent/default and shared mistakes", (t) => {
  const cases = [
    [{ ...config(), mode: "bogus" }, "grant_quota_config_invalid"],
    [{ ...config(), window_ms: 1_000 }, "grant_quota_config_invalid"],
    [{ ...config(), absent: "default" }, "grant_quota_config_invalid"],
    [{ ...config(), absent: "unlimited", default_limit: 3 }, "grant_quota_config_invalid"],
    [{ ...config(), store: { kind: "shared" } }, "grant_quota_config_invalid"],
    [
      {
        ...config(),
        store: { kind: "shared" },
        shared: {
          shard_count: 4,
          lease_ttl_ms: 5_000,
          renew_ms: 1_000,
          reserve_block: 0,
          lock_timeout_ms: 2_000,
        },
        metrics: { enabled: "yes" },
      },
      "grant_quota_config_invalid",
    ],
    [{ ...config(), metrics: { enabled: "yes" } }, "grant_quota_config_invalid"],
  ];
  for (const [raw, reason] of cases) {
    const dir = tempDir(t);
    expectGrantError(() => initGrantQuota(dir, { now: T0, config: raw }), "E_POLICY", reason);
  }
  const defaultDir = tempDir(t);
  const result = initGrantQuota(defaultDir, {
    now: T0,
    config: { ...config(), absent: "default", default_limit: 2 },
  });
  assert.equal(result.mode, "enforce");
  assert.equal(result.absent, "default");
  assert.equal(result.default_limit, 2);
});

test("missing and unlimited grants do not create a bucket or rewrite state", (t) => {
  const dir = init(t);
  const before = fs.readFileSync(grantQuotaPath(dir));
  const absent = checkGrantQuota(dir, {}, { now: T0 });
  assert.equal(absent.allowed, true);
  assert.equal(absent.grant.status, "absent");
  assert.equal(absent.grant.grant_id, null);

  const unlimited = checkGrantQuota(dir, { grant_id: GRANT }, { now: T0 });
  assert.equal(unlimited.allowed, true);
  assert.equal(unlimited.grant.status, "unlimited");
  assert.equal(unlimited.grant.counted, false);
  assert.deepEqual(loadGrantQuota(dir).buckets, {});
  assert.deepEqual(fs.readFileSync(grantQuotaPath(dir)), before, "no-grant/unlimited checks must not write state");

  // absent=default turns the missing limit into the configured default.
  const defaulted = tempDir(t);
  initGrantQuota(defaulted, {
    realm: REALM,
    now: T0,
    config: { ...config(), absent: "default", default_limit: 2 },
  });
  assert.equal(checkGrantQuota(defaulted, { grant_id: GRANT, role_lease: lease() }, { now: T0 }).allowed, true);
  assert.equal(checkGrantQuota(defaulted, { grant_id: GRANT, role_lease: lease() }, { now: T0 }).allowed, true);
  const denied = checkGrantQuota(defaulted, { grant_id: GRANT, role_lease: lease() }, { now: T0 });
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, "E_RATE_LIMIT");
  assert.equal(loadGrantQuota(defaulted).buckets[`grant:${GRANT}`].limit, 2);
});

test("a grant is counted per fixed window and denies over the limit", (t) => {
  const dir = init(t);
  const request = { grant_id: GRANT, limit: 2, role_lease: lease() };
  assert.equal(checkGrantQuota(dir, request, { now: T0 }).grant.used, 1);
  assert.equal(checkGrantQuota(dir, request, { now: T0 }).grant.used, 2);
  const denied = checkGrantQuota(dir, request, { now: T0 });
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, "E_RATE_LIMIT");
  assert.equal(denied.reason, "grant_rate_limit_exceeded");
  assert.equal(denied.retryable, true);
  assert.equal(denied.retry_after_ms, 60_000);
  assert.equal(denied.grant.used, 2);
  assert.equal(denied.grant.remaining, 0);
  const state = loadGrantQuota(dir);
  assert.equal(state.counters.accepted, 2);
  assert.equal(state.counters.rejected, 1);
  assert.equal(state.counters.by_code.E_RATE_LIMIT, 1);
  assert.equal(state.audit.filter((entry) => entry.decision === "reject").length, 1);

  expectGrantError(
    () => checkGrantQuota(dir, { grant_id: GRANT, limit: 0, role_lease: lease() }, { now: T0 }),
    "E_POLICY",
    "grant_quota_invalid"
  );
  expectGrantError(
    () => checkGrantQuota(dir, { grant_id: GRANT, limit: 60_001, role_lease: lease() }, { now: T0 }),
    "E_POLICY",
    "grant_quota_invalid"
  );
  expectGrantError(
    () => checkGrantQuota(dir, { limit: 1, role_lease: lease() }, { now: T0 }),
    "E_PROTO",
    "invalid_grant_quota_request"
  );
  expectGrantError(
    () => checkGrantQuota(dir, { grant_id: "grant-not-a-uuid", limit: 1 }, { now: T0 }),
    "E_PROTO",
    "invalid_grant_id"
  );
});

test("window boundary, retry clamp and clock rollback keep one monotonic window", (t) => {
  const dir = init(t);
  const request = { grant_id: GRANT, limit: 1, role_lease: lease() };
  assert.equal(checkGrantQuota(dir, request, { now: T0 }).allowed, true);
  const last = checkGrantQuota(dir, request, { now: iso(T0_LAST_MS) });
  assert.equal(last.allowed, false);
  assert.equal(last.retry_after_ms, 100, "a 1 ms remainder must be clamped to 100 ms");
  assert.equal(checkGrantQuota(dir, request, { now: T60 }).allowed, true);
  assert.equal(loadGrantQuota(dir).buckets[`grant:${GRANT}`].window_start_ms, Date.parse(T60));

  // Spend two units in the later window, then roll the clock back one window.
  const later = init(t);
  const two = { grant_id: GRANT, limit: 2, role_lease: lease({ expires_at: T240 }) };
  assert.equal(checkGrantQuota(later, two, { now: T120 }).allowed, true);
  assert.equal(checkGrantQuota(later, two, { now: T120 }).allowed, true);
  const rolled = checkGrantQuota(later, two, { now: T60 });
  assert.equal(rolled.allowed, false);
  assert.equal(rolled.retry_after_ms, 60_000);
  assert.equal(rolled.grant.window_start_ms, Date.parse(T120));
  const state = loadGrantQuota(later);
  assert.equal(state.counters.clock_rollback, 1);
  assert.equal(state.buckets[`grant:${GRANT}`].window_start_ms, Date.parse(T120));
  assert.equal(checkGrantQuota(later, two, { now: T180 }).allowed, true);
});

test("role lease and fence must be exclusive; missing, expired and changed leases fail closed", (t) => {
  const dir = init(t);
  const missing = checkGrantQuota(dir, { grant_id: GRANT, limit: 1 }, { now: T0 });
  assert.equal(missing.allowed, false);
  assert.equal(missing.code, "E_UNAVAILABLE");
  assert.equal(missing.reason, "quota_role_lease_unavailable");
  assert.equal(missing.retryable, true);
  assert.equal(missing.retry_after_ms, 1_000);

  const expired = checkGrantQuota(
    dir,
    { grant_id: GRANT, limit: 1, role_lease: lease({ expires_at: T0 }) },
    { now: T0 }
  );
  assert.equal(expired.reason, "quota_role_lease_expired");

  assert.equal(
    checkGrantQuota(dir, { grant_id: GRANT, limit: 2, role_lease: lease() }, { now: T0 }).allowed,
    true
  );
  const changed = checkGrantQuota(
    dir,
    {
      grant_id: GRANT,
      limit: 2,
      role_lease: lease({ role_epoch: 2, fence: 2, lease_id: LEASE2 }),
    },
    { now: T0 }
  );
  assert.equal(changed.allowed, false);
  assert.equal(changed.code, "E_UNAVAILABLE");
  assert.equal(changed.reason, "quota_role_fence_changed");
  assert.equal(changed.retry_after_ms, 1_000);
  // The failed fence check did not consume a unit.
  assert.equal(loadGrantQuota(dir).buckets[`grant:${GRANT}`].used, 1);
  const audit = loadGrantQuota(dir).audit.filter((entry) => entry.code === "E_UNAVAILABLE");
  assert.equal(audit.length, 3);
});

test("multiple roles and grants count independently through the local registry lease", (t) => {
  const registryDir = tempDir(t);
  initRegistry(registryDir, { realm: REALM, now: T0 });
  runRegistryOp(registryDir, "lease-claim", {
    role: "ops",
    holder: HOLDER,
    expected_epoch: 0,
    lease_id: LEASE,
    topics: ["task", "info"],
    now: T0,
  });
  runRegistryOp(registryDir, "lease-claim", {
    role: "worker",
    holder: HOLDER2,
    expected_epoch: 0,
    lease_id: LEASE2,
    topics: ["task", "info"],
    now: T0,
  });
  const store = loadRegistry(registryDir);
  assert.equal(store.roles.ops.role_epoch, 1);
  assert.equal(store.roles.worker.role_epoch, 1);

  const dir = init(t);
  const opsLease = lease();
  const workerLease = lease({ role: "worker", lease_id: LEASE2 });
  const ops = { grant_id: GRANT, limit: 1, role_lease: opsLease };
  const worker = { grant_id: GRANT2, limit: 1, role_lease: workerLease };
  assert.equal(checkGrantQuota(dir, ops, { now: T0 }).allowed, true);
  assert.equal(checkGrantQuota(dir, ops, { now: T0 }).allowed, false);
  assert.equal(checkGrantQuota(dir, worker, { now: T0 }).allowed, true, "the other role must not be affected");
  assert.equal(loadGrantQuota(dir).buckets[`grant:${GRANT2}`].used, 1);

  // Transfer ops to a new holder mid-window: the old bucket is fenced.
  runRegistryOp(registryDir, "lease-transfer", {
    role: "ops",
    lease_id: LEASE,
    role_epoch: 1,
    holder: HOLDER2,
    now: T0,
  });
  const transferred = checkGrantQuota(
    dir,
    {
      grant_id: GRANT,
      limit: 1,
      role_lease: lease({ role_epoch: 2, fence: 2, lease_id: LEASE3 }),
    },
    { now: T0 }
  );
  assert.equal(transferred.allowed, false);
  assert.equal(transferred.reason, "quota_role_fence_changed");
  assert.equal(checkGrantQuota(dir, worker, { now: T0 }).allowed, false, "worker was already exhausted");
});

test("the CLI resolves the role lease from a local registry; missing registry is unavailable", async (t) => {
  const registryDir = tempDir(t);
  initRegistry(registryDir, { realm: REALM, now: T0 });
  runRegistryOp(registryDir, "lease-claim", {
    role: "ops",
    holder: HOLDER,
    expected_epoch: 0,
    lease_id: LEASE,
    topics: ["task", "info"],
    now: T0,
  });
  const dir = init(t);
  const allowed = await runCli([
    "grant-check",
    "--grant-state-dir",
    dir,
    "--grant-id",
    GRANT,
    "--grant-limit",
    "1",
    "--grant-role",
    "ops",
    "--registry-state-dir",
    registryDir,
    "--now",
    T0,
  ]);
  assert.equal(allowed.code, 0);
  assert.equal(allowed.json.allowed, true);
  assert.equal(allowed.json.grant.role_epoch, 1);
  assert.equal(allowed.json.grant.lease_id, LEASE);

  const denied = await runCli([
    "grant-check",
    "--grant-state-dir",
    dir,
    "--grant-id",
    GRANT,
    "--grant-limit",
    "1",
    "--grant-role",
    "ops",
    "--registry-state-dir",
    registryDir,
    "--now",
    T0,
  ]);
  assert.equal(denied.code, 0);
  assert.equal(denied.json.allowed, false);
  assert.equal(denied.json.code, "E_RATE_LIMIT");

  const missing = await runCli([
    "grant-check",
    "--grant-state-dir",
    dir,
    "--grant-id",
    GRANT,
    "--grant-limit",
    "1",
    "--grant-role",
    "ops",
    "--registry-state-dir",
    path.join(registryDir, "absent"),
    "--now",
    T0,
  ]);
  assert.equal(missing.code, 2);
  assert.equal(missing.json.error.code, "E_UNAVAILABLE");
  assert.equal(missing.json.error.reason, "grant_role_registry_unavailable");
});

test("observe mode never denies and never consumes", (t) => {
  const dir = init(t, { mode: "observe" });
  const request = { grant_id: GRANT, limit: 1, role_lease: lease() };
  const first = checkGrantQuota(dir, request, { now: T0 });
  const second = checkGrantQuota(dir, request, { now: T0 });
  assert.equal(first.allowed, true);
  assert.equal(second.allowed, true);
  assert.equal(second.grant.status, "observe");
  assert.equal(second.grant.shadow_used, 1);
  assert.equal(second.grant.would_deny, true);
  const state = loadGrantQuota(dir);
  assert.equal(state.buckets[`grant:${GRANT}`].used, 0, "observe must not consume the real counter");
  assert.equal(state.buckets[`grant:${GRANT}`].shadow_used, 1);
  assert.equal(state.counters.accepted, 0);
  assert.equal(state.counters.rejected, 0);
  assert.equal(state.counters.would_deny, 1);
  assert.equal(state.counters.by_code.E_RATE_LIMIT, 1);
  assert.equal(state.audit.filter((entry) => entry.decision === "would_reject").length, 1);
});

test("a live grant lock times out and a stale lock is taken over", async (t) => {
  const dir = init(t);
  const holder = spawn(process.execPath, [LOCK_HOLDER, grantLockPath(dir)], { stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => {
    if (!holder.killed) holder.kill();
  });
  await waitForLine(holder.stdout, "ready");
  try {
    expectGrantError(
      () => checkGrantQuota(dir, { grant_id: GRANT, limit: 1, role_lease: lease() }, { now: T0, lockTimeoutMs: 100 }),
      "E_UNAVAILABLE",
      "grant_quota_lock_timeout"
    );
  } finally {
    holder.kill();
    await new Promise((resolve) => holder.once("close", resolve));
  }
  try {
    fs.unlinkSync(grantLockPath(dir));
  } catch {
    // The holder may have removed it on exit.
  }
  fs.writeFileSync(grantLockPath(dir), JSON.stringify({ pid: 999999, token: "stale", at: T0 }), "utf8");
  const old = new Date(Date.now() - 30_000 - 5_000);
  fs.utimesSync(grantLockPath(dir), old, old);
  assert.equal(
    checkGrantQuota(dir, { grant_id: GRANT, limit: 1, role_lease: lease() }, { now: T0, lockStaleMs: 1_000 }).allowed,
    true
  );
  assert.equal(fs.existsSync(grantLockPath(dir)), false, "the taken-over lock must be released");
  assert.equal(fs.existsSync(path.join(dir, GRANT_LOCK_FILE)), false);
});

test("concurrent grant-check processes admit exactly the grant limit", async (t) => {
  const registryDir = tempDir(t);
  initRegistry(registryDir, { realm: REALM, now: T0 });
  runRegistryOp(registryDir, "lease-claim", {
    role: "ops",
    holder: HOLDER,
    expected_epoch: 0,
    lease_id: LEASE,
    topics: ["task", "info"],
    now: T0,
  });
  const dir = init(t);
  const runs = await Promise.all(
    Array.from({ length: 16 }, () =>
      runCli([
        "grant-check",
        "--grant-state-dir",
        dir,
        "--grant-id",
        GRANT,
        "--grant-limit",
        "10",
        "--grant-role",
        "ops",
        "--registry-state-dir",
        registryDir,
        "--now",
        T0,
        "--lock-timeout-ms",
        "30000",
      ])
    )
  );
  for (const run of runs) assert.equal(run.code, 0, run.stderr);
  const allowed = runs.filter((run) => run.json.allowed === true).length;
  const rejected = runs.filter((run) => run.json.allowed === false).length;
  assert.equal(allowed, 10, `expected exactly 10 admissions, got ${allowed}`);
  assert.equal(rejected, 6);
  const state = loadGrantQuota(dir);
  assert.equal(state.counters.accepted, 10);
  assert.equal(state.counters.rejected, 6);
  assert.equal(state.buckets[`grant:${GRANT}`].used, 10);
});

test("composed check spends the grant first and does not refund a local denial", (t) => {
  const dir = init(t);
  const quotaDir = tempDir(t);
  const quotaConfig = serializeQuotaConfig(defaultQuotaConfig({ realm: REALM }));
  for (const dimension of ["peer", "realm", "role", "topic", "principal"]) {
    quotaConfig.dimensions[dimension] = {
      algorithm: "fixed_window",
      limit: 1,
      burst: 0,
      window_ms: 60_000,
      mode: "enforce",
    };
  }
  initQuota(quotaDir, { realm: REALM, now: T0, config: quotaConfig });

  const request = {
    principal: "alice",
    grant_id: GRANT,
    limit: 2,
    role_lease: lease(),
  };
  const first = checkCombined(quotaDir, dir, request, { now: T0 });
  assert.equal(first.allowed, true);
  assert.equal(first.grant.used, 1);
  const second = checkCombined(quotaDir, dir, request, { now: T0 });
  assert.equal(second.allowed, false);
  assert.equal(second.code, "E_RATE_LIMIT");
  assert.equal(second.dimension, "principal", "the local dimension denies the second message");
  assert.equal(second.grant.used, 2, "the grant unit is consumed before the local denial");
  const third = checkCombined(quotaDir, dir, request, { now: T0 });
  assert.equal(third.allowed, false);
  assert.equal(third.dimension, "grant");
  assert.equal(third.grant.used, 2);
});

test("composed dry-run consumes neither layer and reports the grant decision", (t) => {
  const dir = init(t);
  const quotaDir = tempDir(t);
  initQuota(quotaDir, { realm: REALM, now: T0, config: null });
  const request = { principal: "alice", grant_id: GRANT, limit: 1, role_lease: lease() };
  const first = checkCombined(quotaDir, dir, request, { now: T0, dryRun: true });
  const second = checkCombined(quotaDir, dir, request, { now: T0, dryRun: true });
  assert.equal(first.allowed, true);
  assert.equal(second.allowed, true);
  assert.equal(second.grant.counted, false);
  assert.deepEqual(loadGrantQuota(dir).buckets, {});
  assert.equal(loadGrantQuota(dir).counters.accepted, 0);
});

test("CLI exit codes distinguish a decision from an unavailable store", async (t) => {
  const missing = tempDir(t);
  const unavailable = await runCli(["grant-check", "--grant-state-dir", missing, "--now", T0]);
  assert.equal(unavailable.code, 2);
  assert.equal(unavailable.json.ok, false);
  assert.equal(unavailable.json.error.code, "E_UNAVAILABLE");
  assert.equal(unavailable.json.error.reason, "grant_quota_config_not_found");

  const dir = init(t);
  const denied = await runCli([
    "grant-check",
    "--grant-state-dir",
    dir,
    "--grant-id",
    GRANT,
    "--grant-limit",
    "1",
    "--now",
    T0,
  ]);
  assert.equal(denied.code, 0);
  assert.equal(denied.json.allowed, false);
  assert.equal(denied.json.code, "E_UNAVAILABLE");
  assert.equal(denied.json.reason, "quota_role_lease_unavailable");

  const malformed = await runCli(["grant-check", "--grant-state-dir", dir, "--grant-limit", "1", "--now", T0]);
  assert.equal(malformed.code, 2, "a limit without a grant id is a malformed request");
  assert.equal(malformed.json.error.code, "E_PROTO");
  assert.equal(malformed.json.error.reason, "invalid_grant_quota_request");

  const badFlag = await runCli(["check", "--state-dir", dir, "--grant-id", GRANT, "--now", T0]);
  assert.equal(badFlag.code, 3);
  assert.match(badFlag.stderr, /--grant-\* flags require --grant-state-dir/);
});

test("report, show and verify project the grant state and config", (t) => {
  const dir = init(t);
  checkGrantQuota(dir, { grant_id: GRANT, limit: 2, role_lease: lease() }, { now: T0 });
  const report = reportGrantQuota(dir, { now: T0 });
  assert.equal(report.ok, true);
  assert.equal(report.format, GRANT_QUOTA_FORMAT);
  assert.equal(report.counters.accepted, 1);
  assert.equal(report.buckets.length, 1);
  assert.equal(report.buckets[0].grant_id, GRANT);
  assert.equal(report.config.mode, "enforce");
  const show = showGrantQuota(dir, { now: T0 });
  assert.equal(show.ok, true);
  assert.equal(show.config.window_ms, GRANT_WINDOW_MS);
  assert.equal(show.state.buckets[0].used, 1);
  const verify = verifyGrantQuota(dir);
  assert.deepEqual(verify, {
    ok: true,
    valid: true,
    mode: "enforce",
    window_ms: GRANT_WINDOW_MS,
    absent: "unlimited",
    realm: REALM,
    buckets: 1,
    audit: 1,
  });
});

test("corrupt state fails closed and is never reset", (t) => {
  const dir = init(t);
  checkGrantQuota(dir, { grant_id: GRANT, limit: 2, role_lease: lease() }, { now: T0 });
  const raw = JSON.parse(fs.readFileSync(grantQuotaPath(dir), "utf8"));
  raw.buckets[`grant:${GRANT}`].used = 99;
  fs.writeFileSync(grantQuotaPath(dir), JSON.stringify(raw), "utf8");
  expectGrantError(
    () => checkGrantQuota(dir, { grant_id: GRANT, limit: 2, role_lease: lease() }, { now: T0 }),
    "E_UNAVAILABLE",
    "grant_quota_state_corrupt"
  );
  assert.equal(JSON.parse(fs.readFileSync(grantQuotaPath(dir), "utf8")).buckets[`grant:${GRANT}`].used, 99);
});
