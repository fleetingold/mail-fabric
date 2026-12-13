// Tests for the local quota/rate-limit policy. They use only temporary
// directories and fixed timestamps; no DSH/mailbox/registry/production state is
// read except a temporary registry store created to prove the two
// E_UNAVAILABLE reasons are not confused.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  LIMITS,
  QuotaError,
  checkQuota,
  configPath,
  defaultConfig,
  initQuota,
  loadQuota,
  lockPath,
  quotaPath,
  reportQuota,
  serializeConfig,
  showQuota,
  verifyQuota,
} from "../src/quota.mjs";
import { initRegistry } from "../src/registry.mjs";
import { createPolicyGate } from "../src/transport/policy-gate.mjs";

const CLI = fileURLToPath(new URL("../src/quota-cli.mjs", import.meta.url));
const LOCK_HOLDER = fileURLToPath(new URL("./fixtures/quota-lock-holder.mjs", import.meta.url));
const REALM = "win-a";
const T0 = "2026-12-13T04:00:00.000Z";
const T10 = "2026-12-13T04:00:10.000Z";
const T20 = "2026-12-13T04:00:20.000Z";
const T30 = "2026-12-13T04:00:30.000Z";
const T40 = "2026-12-13T04:00:40.000Z";
const T60 = "2026-12-13T04:01:00.000Z";

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-quota-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function makeConfig(mutate = (config) => config) {
  const config = serializeConfig(defaultConfig({ realm: REALM }));
  mutate(config);
  return config;
}

function withRule(config, dimension, rule) {
  config.dimensions[dimension] = { ...config.dimensions[dimension], ...rule };
  return config;
}

function addOverride(config, override) {
  config.overrides.push({
    id: override.id ?? `${override.dimension}:${override.value}`,
    dimension: override.dimension,
    value: override.value,
    algorithm: "token_bucket",
    limit: 1,
    burst: 1,
    window_ms: 60_000,
    mode: "enforce",
    ...override,
  });
  return config;
}

function init(t, config) {
  const dir = tempDir(t);
  initQuota(dir, { realm: REALM, now: T0, config: config ?? makeConfig() });
  return dir;
}

function expectQuotaError(fn, code, reason) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof QuotaError, `expected QuotaError, got ${err}`);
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
      let json = null;
      const line = stdout.trim().split(/\r?\n/).pop();
      if (line) {
        try {
          json = JSON.parse(line);
        } catch {
          json = null;
        }
      }
      resolve({ code, stdout, stderr, json });
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForLine(stream, line, timeoutMs = 5_000) {
  let buffer = "";
  const deadline = Date.now() + timeoutMs;
  return new Promise((resolve, reject) => {
    const timer = setInterval(() => {
      if (buffer.includes(line)) {
        clearInterval(timer);
        stream.removeListener("data", onData);
        resolve();
      } else if (Date.now() > deadline) {
        clearInterval(timer);
        stream.removeListener("data", onData);
        reject(new Error(`timed out waiting for ${line}`));
      }
    }, 20);
    function onData(chunk) {
      buffer += chunk;
    }
    stream.on("data", onData);
  });
}

test("token bucket allows burst, rejects with E_RATE_LIMIT and refills", (t) => {
  const dir = init(t, makeConfig((config) => withRule(config, "principal", { limit: 1, burst: 2, window_ms: 60_000 })));
  const check = (now) => checkQuota(dir, { principal: "alice" }, { now });

  const first = check(T0);
  const second = check(T0);
  assert.equal(first.allowed, true);
  assert.equal(first.counted[0].remaining, 1);
  assert.equal(second.allowed, true);
  assert.equal(second.counted[0].remaining, 0);

  const third = check(T0);
  assert.equal(third.allowed, false);
  assert.equal(third.code, "E_RATE_LIMIT");
  assert.equal(third.retryable, true);
  assert.equal(third.retry_after_ms, 60_000);
  assert.equal(third.dimension, "principal");
  assert.equal(third.key, "principal:alice");
  assert.deepEqual(third.denied_dimensions, ["principal"]);

  const half = check(T30);
  assert.equal(half.allowed, false);
  assert.ok(half.retry_after_ms > 0 && half.retry_after_ms <= 30_000, `unexpected retry ${half.retry_after_ms}`);

  const refilled = check(T60);
  assert.equal(refilled.allowed, true);
  assert.equal(refilled.counted[0].remaining, 0);

  const report = reportQuota(dir, { now: T60 });
  assert.equal(report.counters.accepted, 3);
  assert.equal(report.counters.rejected, 2);
  assert.equal(report.counters.by_code.E_RATE_LIMIT, 2);
  assert.equal(report.counters.by_dimension.principal.rejected, 2);
  assert.equal(report.audit.filter((entry) => entry.decision === "reject").length, 2);
});

test("fixed window aligns to epoch windows and resets", (t) => {
  const dir = init(
    t,
    makeConfig((config) =>
      addOverride(config, { dimension: "topic", value: "task", algorithm: "fixed_window", limit: 2, burst: 0 })
    )
  );
  const check = (now) => checkQuota(dir, { topic: "task" }, { now });

  assert.equal(check(T10).allowed, true);
  assert.equal(check(T20).allowed, true);
  const denied = check(T30);
  assert.equal(denied.allowed, false);
  assert.equal(denied.code, "E_RATE_LIMIT");
  assert.equal(denied.retry_after_ms, 30_000);
  assert.equal(denied.window_ms, 60_000);
  assert.equal(denied.limit, 2);

  const reset = check(T60);
  assert.equal(reset.allowed, true);
  assert.equal(reset.counted[0].remaining, 1);
});

test("multi-dimension checks are all-or-nothing", (t) => {
  const dir = init(
    t,
    makeConfig((config) => {
      withRule(config, "principal", { limit: 1, burst: 1, window_ms: 60_000 });
      withRule(config, "topic", { limit: 2, burst: 2, window_ms: 60_000 });
    })
  );
  const request = { principal: "alice", topic: "task" };
  assert.equal(checkQuota(dir, request, { now: T0 }).allowed, true);

  const denied = checkQuota(dir, request, { now: T0 });
  assert.equal(denied.allowed, false);
  assert.equal(denied.dimension, "principal");

  // The second (denied) request must not have consumed a topic token.
  const topicOnly = checkQuota(dir, { topic: "task" }, { now: T0 });
  assert.equal(topicOnly.allowed, true);
  assert.equal(topicOnly.counted[0].remaining, 0);
});

test("dry-run previews without consuming or auditing", (t) => {
  const dir = init(t, makeConfig((config) => withRule(config, "principal", { limit: 1, burst: 1 })));
  const dry = checkQuota(dir, { principal: "alice" }, { now: T0, dryRun: true });
  assert.equal(dry.allowed, true);
  assert.equal(dry.dry_run, true);
  const dryAgain = checkQuota(dir, { principal: "alice" }, { now: T0, dryRun: true });
  assert.equal(dryAgain.allowed, true, "dry-run must not consume the bucket");

  assert.equal(checkQuota(dir, { principal: "alice" }, { now: T0 }).allowed, true);
  const rejected = checkQuota(dir, { principal: "alice" }, { now: T0 });
  assert.equal(rejected.allowed, false);

  const report = reportQuota(dir, { now: T0 });
  assert.equal(report.counters.accepted, 1);
  assert.equal(report.counters.rejected, 1);
  assert.equal(report.audit.filter((entry) => entry.op === "check").length, 1);
});

test("per-value override and per-dimension off mode", (t) => {
  const dir = init(
    t,
    makeConfig((config) => {
      addOverride(config, {
        dimension: "principal",
        value: "vip",
        id: "vip-rule",
        algorithm: "fixed_window",
        limit: 1,
        burst: 0,
      });
      withRule(config, "role", { mode: "off" });
    })
  );
  assert.equal(checkQuota(dir, { principal: "vip" }, { now: T0 }).allowed, true);
  const vipRejected = checkQuota(dir, { principal: "vip" }, { now: T0 });
  assert.equal(vipRejected.allowed, false);
  assert.equal(vipRejected.rule_id, "vip-rule");
  assert.equal(checkQuota(dir, { principal: "ordinary" }, { now: T0 }).allowed, true);

  const roleOnly = checkQuota(dir, { role: "main" }, { now: T0 });
  assert.equal(roleOnly.allowed, true);
  assert.deepEqual(roleOnly.counted, []);
  assert.equal(Object.keys(loadQuota(dir).buckets).some((key) => key.startsWith("role:")), false);
});

test("init creates conservative defaults and refuses to clobber state", (t) => {
  const dir = tempDir(t);
  const result = initQuota(dir, { realm: REALM, now: T0 });
  assert.equal(result.config_written, true);
  const config = JSON.parse(fs.readFileSync(configPath(dir), "utf8"));
  assert.equal(config.quota, "mf-quota-config/1");
  for (const dimension of ["peer", "realm", "role", "topic", "principal"]) {
    assert.deepEqual(config.dimensions[dimension], {
      algorithm: "token_bucket",
      limit: 30,
      burst: 5,
      window_ms: 60_000,
      mode: "enforce",
    });
  }
  expectQuotaError(() => initQuota(dir, { realm: REALM, now: T0 }), "E_POLICY", "quota_exists");
  assert.equal(verifyQuota(dir).valid, true);
});

test("missing and corrupt state fail closed with quota-specific reasons", (t) => {
  const missing = path.join(tempDir(t), "absent");
  expectQuotaError(() => checkQuota(missing, { principal: "alice" }, { now: T0 }), "E_UNAVAILABLE", "quota_not_initialized");

  const corrupt = init(t);
  fs.writeFileSync(quotaPath(corrupt), '{"quota":', "utf8");
  expectQuotaError(() => checkQuota(corrupt, { principal: "alice" }, { now: T0 }), "E_UNAVAILABLE", "quota_state_corrupt");

  const badConfig = init(t);
  fs.writeFileSync(configPath(badConfig), JSON.stringify({ quota: "mf-quota-config/1" }), "utf8");
  expectQuotaError(() => checkQuota(badConfig, { principal: "alice" }, { now: T0 }), "E_POLICY", "quota_config_invalid");

  assert.throws(
    () => checkQuota(missing, {}, { now: T0 }),
    (err) => err instanceof QuotaError && err.code === "E_PROTO"
  );
});

test("state and counters survive a new process (restart recovery)", async (t) => {
  const dir = init(t, makeConfig((config) => withRule(config, "principal", { limit: 1, burst: 2 })));
  assert.equal(checkQuota(dir, { principal: "alice" }, { now: T0 }).allowed, true);
  assert.equal(checkQuota(dir, { principal: "alice" }, { now: T0 }).allowed, true);

  const child = await runCli(["check", "--state-dir", dir, "--principal", "alice", "--now", T0]);
  assert.equal(child.code, 0, child.stderr);
  assert.equal(child.json.allowed, false);
  assert.equal(child.json.code, "E_RATE_LIMIT");

  const report = reportQuota(dir, { now: T0 });
  assert.equal(report.counters.accepted, 2);
  assert.equal(report.counters.rejected, 1);
});

test("concurrent processes are serialized by the cross-process lock", async (t) => {
  const dir = init(
    t,
    makeConfig((config) => withRule(config, "principal", { limit: 1, burst: 5, window_ms: 600_000 }))
  );
  const runs = await Promise.all(
    Array.from({ length: 8 }, () => runCli(["check", "--state-dir", dir, "--principal", "alice", "--now", T0]))
  );
  for (const run of runs) assert.equal(run.code, 0, run.stderr);
  const allowed = runs.filter((run) => run.json.allowed === true).length;
  const rejected = runs.filter((run) => run.json.allowed === false).length;
  assert.equal(allowed, 5, `expected exactly the burst to pass, got ${allowed}`);
  assert.equal(rejected, 3);
  const report = reportQuota(dir, { now: T0 });
  assert.equal(report.counters.accepted, 5);
  assert.equal(report.counters.rejected, 3);
});

test("a live lock times out as E_UNAVAILABLE and a stale lock is taken over", async (t) => {
  const dir = init(t);
  const holder = spawn(process.execPath, [LOCK_HOLDER, lockPath(dir)], { stdio: ["ignore", "pipe", "pipe"] });
  t.after(() => {
    if (!holder.killed) holder.kill();
  });
  await waitForLine(holder.stdout, "ready");
  try {
    expectQuotaError(
      () => checkQuota(dir, { principal: "alice" }, { now: T0, lockTimeoutMs: 100 }),
      "E_UNAVAILABLE",
      "quota_lock_timeout"
    );
  } finally {
    holder.kill();
    await new Promise((resolve) => holder.once("close", resolve));
  }
  try {
    fs.unlinkSync(lockPath(dir));
  } catch {
    // The holder may have removed it on exit.
  }
  assert.equal(checkQuota(dir, { principal: "alice" }, { now: T0 }).allowed, true);

  // Leave a stale lock behind; the next check must take it over, not fail.
  fs.writeFileSync(lockPath(dir), JSON.stringify({ pid: 999999, token: "stale", at: T0 }), "utf8");
  const old = new Date(Date.now() - LIMITS.default_lock_stale_ms - 5_000);
  fs.utimesSync(lockPath(dir), old, old);
  assert.equal(checkQuota(dir, { principal: "alice" }, { now: T0, lockStaleMs: 1_000 }).allowed, true);
  assert.equal(fs.existsSync(lockPath(dir)), false, "the taken-over lock must be released");
});

test("registry unavailability is not confused with quota unavailability", (t) => {
  const quotaOnly = tempDir(t);
  initQuota(quotaOnly, { realm: REALM, now: T0 });
  const gate = createPolicyGate({
    mode: "enforce",
    realm: REALM,
    stateDir: quotaOnly,
    now: () => new Date(T0),
  });
  const decision = gate.evaluate({
    envelope: {
      from: { realm: REALM, id: "alice" },
      to: { realm: REALM, kind: "role", id: "main" },
      topic: "task",
    },
    direction: "receive",
    peerCapabilities: [],
  });
  assert.equal(decision.allowed, false);
  assert.equal(decision.code, "E_UNAVAILABLE");
  assert.equal(decision.detail.reason, "registry_unavailable");
  // The quota path is independent of the registry and still works.
  assert.equal(checkQuota(quotaOnly, { principal: "alice" }, { now: T0 }).allowed, true);

  const registryOnly = tempDir(t);
  initRegistry(registryOnly, { realm: REALM, now: T0 });
  expectQuotaError(
    () => checkQuota(registryOnly, { principal: "alice" }, { now: T0 }),
    "E_UNAVAILABLE",
    "quota_config_not_found"
  );
});

test("CLI exit codes distinguish a decision from an unavailable store", async (t) => {
  const missing = tempDir(t);
  const unavailable = await runCli(["check", "--state-dir", missing, "--principal", "alice", "--now", T0]);
  assert.equal(unavailable.code, 2);
  assert.equal(unavailable.json.ok, false);
  assert.equal(unavailable.json.error.code, "E_UNAVAILABLE");

  const dir = init(t, makeConfig((config) => withRule(config, "principal", { limit: 1, burst: 1 })));
  const allowed = await runCli(["check", "--state-dir", dir, "--principal", "alice", "--now", T0]);
  assert.equal(allowed.code, 0);
  assert.equal(allowed.json.allowed, true);
  const rejected = await runCli(["check", "--state-dir", dir, "--principal", "alice", "--now", T0]);
  assert.equal(rejected.code, 0);
  assert.equal(rejected.json.allowed, false);
  assert.equal(rejected.json.code, "E_RATE_LIMIT");
});

test("show returns the normalized config and current bucket projection", (t) => {
  const dir = init(t);
  checkQuota(dir, { principal: "alice" }, { now: T0 });
  const shown = showQuota(dir, { now: T0 });
  assert.equal(shown.config.quota, "mf-quota-config/1");
  assert.equal(shown.state.buckets.length, 1);
  assert.equal(shown.state.buckets[0].key, "principal:alice");
  assert.equal(shown.state.buckets[0].remaining, 4);
  assert.ok(shown.state.audit.length >= 1);
});

test("a config edit adapts token capacity and fixed-window alignment", (t) => {
  const tokenDir = init(
    t,
    makeConfig((config) => withRule(config, "principal", { limit: 1, burst: 5, window_ms: 60_000 }))
  );
  assert.equal(checkQuota(tokenDir, { principal: "alice" }, { now: T0 }).allowed, true);
  const tokenShown = showQuota(tokenDir, { now: T0 });
  tokenShown.config.dimensions.principal.burst = 2;
  fs.writeFileSync(configPath(tokenDir), JSON.stringify(tokenShown.config), "utf8");
  const adapted = checkQuota(tokenDir, { principal: "alice" }, { now: T0 });
  assert.equal(adapted.allowed, true, "a reduced burst must clamp existing tokens, not corrupt state");
  assert.equal(reportQuota(tokenDir, { now: T0 }).buckets[0].tokens_milli, 1_000);

  const windowDir = init(
    t,
    makeConfig((config) =>
      addOverride(config, {
        dimension: "topic",
        value: "task",
        algorithm: "fixed_window",
        limit: 2,
        burst: 0,
        window_ms: 30_000,
      })
    )
  );
  assert.equal(checkQuota(windowDir, { topic: "task" }, { now: T30 }).allowed, true);
  const windowShown = showQuota(windowDir, { now: T30 });
  windowShown.config.overrides[0].window_ms = 60_000;
  fs.writeFileSync(configPath(windowDir), JSON.stringify(windowShown.config), "utf8");
  const realigned = checkQuota(windowDir, { topic: "task" }, { now: T40 });
  assert.equal(realigned.allowed, true);
  assert.equal(reportQuota(windowDir, { now: T40 }).buckets[0].window_start_ms % 60_000, 0);
});
