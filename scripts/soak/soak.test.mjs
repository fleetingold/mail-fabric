// Tests for the M5.2a soak runner.
//
// Three layers:
//   1. pure units (profile, pacer, journal counter, gates) — deterministic;
//   2. source-level guards that keep the runner inside its boundaries
//      (loopback endpoint, no production port, no apply against the real
//      state directory, no git write);
//   3. one short end-to-end run that starts a real loopback broker, drives it,
//      restarts it and writes evidence.
//
// The end-to-end test asserts the mechanical contract. The two gates this slice
// found to be unreachable on this build (RSS growth and the §4.1 journal constant)
// are allowed to fail there, and the test fails if any *other* gate fails — that
// keeps the known findings from masking a new regression.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { test } from "node:test";
import {
  GATE_PROFILE,
  REPO_ROOT,
  UsageError,
  deviationsFromGateProfile,
  isInsideRepo,
  journalPolicyFor,
  parseCli,
  resolveProfile,
} from "./profile.mjs";
import { Pacer, sleep } from "./pace.mjs";
import { JournalCounter } from "./journal-count.mjs";
import { evaluateGates } from "./gates.mjs";

const SOAK_MJS = path.join(REPO_ROOT, "scripts", "soak", "soak.mjs");
const SOAK_DIR = path.join(REPO_ROOT, "scripts", "soak");

function tmpDir(prefix = "mf-soak-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function defaultProfile(overrides = {}) {
  return resolveProfile({ ...parseCli([]), ...overrides });
}

// ---------------------------------------------------------------- profile

test("profile: the bare command resolves to the M5.1 gate profile", () => {
  const profile = defaultProfile();
  assert.equal(profile.rate_per_s, GATE_PROFILE.rate_per_s);
  assert.equal(profile.connections, GATE_PROFILE.connections);
  assert.equal(profile.body_bytes, GATE_PROFILE.body_bytes);
  assert.equal(profile.warmup_minutes, GATE_PROFILE.warmup_minutes);
  assert.equal(profile.duration_minutes, GATE_PROFILE.duration_minutes);
  assert.equal(profile.restart, "midpoint");
  // 35 min of load at 100 msg/s
  assert.equal(profile.planned_messages, 210_000);
  assert.equal(profile.bytes_per_record_model, 2707);
  assert.deepEqual(deviationsFromGateProfile(profile), []);
});

test("profile: --hours and --minutes override the duration, mutually exclusive", () => {
  assert.equal(resolveProfile({ ...parseCli([]), hours: 24 }).duration_minutes, 1440);
  assert.equal(resolveProfile({ ...parseCli([]), minutes: 7.5 }).duration_minutes, 7.5);
  assert.throws(() => parseCli(["run", "--minutes", "5", "--hours", "1"]), UsageError);
});

test("profile: derived journal cap is at least twice the expected growth", () => {
  const profile = defaultProfile({ minutes: 2, warmupMinutes: 0, rate: 100 });
  assert.ok(profile.journal_cap_bytes >= 2 * profile.expected_journal_bytes);
  assert.ok(profile.segment_max_bytes <= profile.journal_cap_bytes);
  assert.ok(profile.segment_max_bytes >= 1024);
  assert.equal(profile.expected_journal_bytes, profile.expected_records * profile.bytes_per_record_model);
});

test("profile: journal policy never applies retention on open", () => {
  for (const minutes of [0.5, 30, 1440]) {
    const policy = journalPolicyFor(defaultProfile({ minutes, rate: minutes === 1440 ? 10 : 100 }));
    assert.equal(policy.v, 0);
    assert.equal(policy.retention.apply_on_open, false);
    assert.equal(policy.retention.max_age_days, 1);
    assert.ok(policy.retention.max_total_bytes >= policy.segment_max_bytes);
  }
});

test("profile: invalid input is rejected", () => {
  assert.throws(() => parseCli(["run", "--rate", "0"]), UsageError);
  assert.throws(() => parseCli(["run", "--body-bytes", "65537"]), UsageError);
  assert.throws(() => parseCli(["run", "--minutes", "0"]), UsageError);
  assert.throws(() => parseCli(["run", "--restart", "sometimes"]), UsageError);
  assert.throws(() => parseCli(["stop", "--rate", "10"]), UsageError);
  assert.throws(() => parseCli(["nonsense"]), UsageError);
});

test("profile: the repo boundary check covers the repo and its worktrees' files", () => {
  assert.equal(isInsideRepo(REPO_ROOT), true);
  assert.equal(isInsideRepo(path.join(REPO_ROOT, "scripts", "soak", "soak.mjs")), true);
  assert.equal(isInsideRepo(tmpDir()), false);
});

// ---------------------------------------------------------------- pacer

test("pacer: tickets are spaced by one interval and stop at planned", () => {
  const pacer = new Pacer({ planned: 5, rate: 100, connections: 2, origin: 1000 });
  const tickets = [];
  for (;;) {
    const ticket = pacer.take();
    if (ticket === null) break;
    tickets.push(ticket);
  }
  assert.equal(tickets.length, 5);
  assert.deepEqual(
    tickets.map((ticket) => Math.round(ticket.dueAt)),
    [1000, 1010, 1020, 1030, 1040]
  );
});

test("pacer: pause parks workers, resume rebases the schedule without a catch-up burst", async () => {
  const pacer = new Pacer({ planned: 1000, rate: 100, connections: 4, origin: 0 });
  for (let index = 0; index < 10; index += 1) pacer.take();
  pacer.pause();
  assert.equal(pacer.take(), null);

  let released = false;
  const parked = pacer.ready().then((value) => {
    released = true;
    return value;
  });
  await sleep(20);
  assert.equal(released, false);
  assert.equal(pacer.parked, 1);

  const resumedAt = 5000;
  pacer.resume(resumedAt);
  assert.equal(await parked, true);
  assert.equal(pacer.parked, 0);
  const next = pacer.take();
  assert.equal(next.index, 10);
  assert.ok(Math.abs(next.dueAt - resumedAt) < 1e-9, "next ticket is due immediately after the rebase");
  assert.ok(pacer.pauseTotalMs > 0);
});

test("pacer: stop releases parked workers and ready() reports false", async () => {
  const pacer = new Pacer({ planned: 10, rate: 100, connections: 1, origin: 0 });
  pacer.pause();
  const parked = pacer.ready();
  await sleep(10);
  pacer.stop();
  assert.equal(await parked, false);
});

test("pacer: barrier waits for in-flight work and parked workers", async () => {
  const pacer = new Pacer({ planned: 10, rate: 100, connections: 2, origin: 0 });
  pacer.enter();
  const barrier = pacer.barrier({ expectedParked: 0, timeoutMs: 200, pollMs: 5 });
  await sleep(30);
  pacer.leave();
  assert.equal((await barrier).ok, true);

  const blocked = await pacer.barrier({ expectedParked: 1, timeoutMs: 30, pollMs: 5 });
  assert.equal(blocked.ok, false);
});

test("pacer: a ticket held across a pause is stale", () => {
  const pacer = new Pacer({ planned: 10, rate: 100, connections: 1, origin: 0 });
  const ticket = pacer.take();
  assert.equal(pacer.isStale(ticket, 100, 2000), false);
  assert.equal(pacer.isStale(ticket, 5000, 2000), true);
});

// ---------------------------------------------------------------- journal counter

test("journal counter: counts appended lines incrementally and detects rotation", () => {
  const dir = tmpDir();
  try {
    const active = path.join(dir, "transport-journal.jsonl");
    fs.writeFileSync(active, "a\nb\nc\n");
    const counter = new JournalCounter(dir);
    let scan = counter.scan();
    assert.equal(scan.records, 3);
    assert.equal(scan.bytes, 6);

    fs.appendFileSync(active, "d\ne\n");
    scan = counter.scan();
    assert.equal(scan.records, 5);

    // rotation: the active file is renamed and a new empty active starts, and two
    // records are appended before the next scan (the ordering that used to be
    // miscounted as a truncation)
    fs.renameSync(active, path.join(dir, "transport-journal.000001.jsonl"));
    fs.writeFileSync(active, "f\ng\n");
    scan = counter.scan();
    assert.equal(scan.records, 7);
    assert.equal(scan.rotations, 1);
    assert.equal(scan.rescans, 0);
    assert.equal(scan.segments, 2);

    // a non-empty shrink is recovery/rewrite, not rotation
    fs.writeFileSync(active, "h\n");
    scan = counter.scan();
    assert.equal(scan.rescans, 1);
    assert.equal(scan.records, 6);

    // removal (retention apply on a copy) is reported, not silently dropped
    fs.rmSync(path.join(dir, "transport-journal.000001.jsonl"));
    scan = counter.scan();
    assert.equal(scan.segments, 1);
    assert.equal(scan.records, 1);
    assert.equal(scan.removed.length, 1);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("journal counter: retries when the active file rotates during a scan", () => {
  const dir = tmpDir();
  try {
    const active = path.join(dir, "transport-journal.jsonl");
    const sealed = path.join(dir, "transport-journal.000001.jsonl");
    fs.writeFileSync(active, "a\nb\nc\n");
    const counter = new JournalCounter(dir);
    assert.equal(counter.scan().records, 3);
    fs.appendFileSync(active, "d\n");
    const realStat = fs.statSync;
    let injected = false;
    fs.statSync = function (target, ...rest) {
      if (!injected && path.resolve(String(target)) === path.resolve(active)) {
        injected = true;
        // The broker rotates between the runner's directory listing and its stat call:
        // the old active becomes a sealed segment and a fresh active already has records.
        fs.renameSync(active, sealed);
        fs.writeFileSync(active, "e\nf\n");
      }
      return realStat.call(fs, target, ...rest);
    };
    let scan;
    try {
      scan = counter.scan();
    } finally {
      fs.statSync = realStat;
    }
    assert.equal(injected, true, "the rotation hook did not run");
    assert.equal(scan.records, 6);
    assert.equal(scan.bytes, 12);
    assert.equal(scan.rotations, 1);
    assert.equal(scan.rescans, 0);
    assert.equal(scan.segments, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("journal counter: retries when the active file is renamed before it can be opened", () => {
  const dir = tmpDir();
  try {
    const active = path.join(dir, "transport-journal.jsonl");
    const sealed = path.join(dir, "transport-journal.000001.jsonl");
    fs.writeFileSync(active, "a\nb\n");
    const counter = new JournalCounter(dir);
    assert.equal(counter.scan().records, 2);
    fs.appendFileSync(active, "c\n");
    const realStat = fs.statSync;
    let injected = false;
    fs.statSync = function (target, ...rest) {
      if (!injected && path.resolve(String(target)) === path.resolve(active)) {
        injected = true;
        fs.renameSync(active, sealed);
        try {
          return realStat.call(fs, target, ...rest);
        } catch (err) {
          // No active file exists for a moment after the rename; a record arrives and
          // the broker lazily creates the next active file before the runner retries.
          fs.writeFileSync(active, "dddd\ne\n");
          throw err;
        }
      }
      return realStat.call(fs, target, ...rest);
    };
    let scan;
    try {
      scan = counter.scan();
    } finally {
      fs.statSync = realStat;
    }
    assert.equal(injected, true, "the rename hook did not run");
    assert.equal(scan.records, 5);
    assert.equal(scan.rotations, 1);
    assert.equal(scan.rescans, 0);
    assert.equal(scan.segments, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("journal counter: a new sealed segment resets the active file even after it grew past the old offset", () => {
  const dir = tmpDir();
  try {
    const active = path.join(dir, "transport-journal.jsonl");
    const sealed = path.join(dir, "transport-journal.000001.jsonl");
    fs.writeFileSync(active, "a\nb\n");
    const counter = new JournalCounter(dir);
    assert.equal(counter.scan().records, 2);
    fs.renameSync(active, sealed);
    fs.writeFileSync(active, "ccccc\nddddd\neeeee\n");
    const scan = counter.scan();
    assert.equal(scan.records, 5);
    assert.equal(scan.rotations, 1);
    assert.equal(scan.rescans, 0);
    assert.equal(scan.segments, 2);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------- gates

function passingResult(overrides = {}) {
  const profile = defaultProfile({ minutes: 30 });
  const base = {
    profile,
    loopback: { endpoint: "tls://127.0.0.1:12345", endpoints: ["tls://127.0.0.1:12345"], endpoint_ok: true },
    load: {
      planned: profile.planned_messages,
      sent: profile.planned_messages - 4,
      skipped: 4,
      accepted: profile.planned_messages - 3,
      duplicate: 0,
      rejected: 0,
      by_code: {},
      achieved_rate_per_s: 100,
      dispatch: { n: 100, p95_ms: 5, max_ms: 9 },
      errors: { total: 0, retryable: 0, unexpected: [], classified: true, list: [] },
    },
    latency: {
      measured: { n: 1000, mean_ms: 5, p50_ms: 4, p95_ms: 12, p99_ms: 20, min_ms: 1, max_ms: 40 },
      warmup: { n: 10, mean_ms: 6, p50_ms: 5, p95_ms: 10, p99_ms: 11, min_ms: 1, max_ms: 12 },
      all: { n: 1010, mean_ms: 5, p50_ms: 4, p95_ms: 12, p99_ms: 20, min_ms: 1, max_ms: 40 },
    },
    journal: {
      start: { records: 0, bytes: 0 },
      end: { records: profile.planned_messages - 3, bytes: (profile.planned_messages - 3) * 2707, segments: 5, rescans: 0, rotations: 4 },
      observed: { bytes_per_record: 2707, delta_pct: 0, expected_bytes: 0, expected_records: 0 },
      truncated_bytes: 0,
      rotation_error: null,
    },
    restart: {
      enabled: true,
      ready: true,
      ready_ms: 900,
      stop_ms: 40,
      start_ms: 900,
      pause_ms: 950,
      records_before: 100,
      records_after: 100,
      dedup: { state: "duplicate", code: null, journal_unchanged: true },
    },
    finalReopen: { records: profile.planned_messages - 3, truncated_bytes: 0, rotation_error: null },
    maintenance: {
      pre: { ok: true, exit_code: 0, changes: [], applied_empty: true, plan: { deletes: 0, over_cap: false } },
      post: { ok: true, exit_code: 0, changes: [], applied_empty: true, plan: { deletes: 0, over_cap: false } },
      apply_copy: { ok: true, deleted: 2, compacted: 0, records_after: 10, projected_records: 10 },
    },
    memory: {
      samples: 210,
      last_sample_ms: 1200,
      warmup_rss_bytes: 120 * 1024 * 1024,
      end_rss_bytes: 126 * 1024 * 1024,
      peak_rss_bytes: 130 * 1024 * 1024,
      growth_pct: 5,
      peak_growth_pct: 8.3,
    },
    disk: { initial_free_bytes: 40 * 1024 ** 3, min_free_bytes: 30 * 1024 ** 3, reserve_bytes: 1024 ** 3, over_cap: false },
  };
  const merged = { ...base, ...overrides };
  for (const [key, value] of Object.entries(overrides)) {
    if (value !== null && typeof value === "object" && !Array.isArray(value) && base[key] !== undefined) {
      merged[key] = { ...base[key], ...value };
    }
  }
  return merged;
}

function gateIds(result) {
  return result.gates.map((gate) => gate.id);
}

test("gates: the reference result passes every gate and reports no failure", () => {
  const evaluation = evaluateGates(passingResult());
  assert.deepEqual(evaluation.failures.map((gate) => gate.id), []);
  assert.equal(evaluation.status, "pass");
  assert.equal(evaluation.gates.length, 18);
});

test("gates: each injected defect flips exactly its own row", () => {
  const cases = [
    ["latency.p99", (r) => ({ ...r, latency: { ...r.latency, measured: { ...r.latency.measured, p99_ms: 900 } } })],
    ["latency.p95", (r) => ({ ...r, latency: { ...r.latency, measured: { ...r.latency.measured, p95_ms: 400 } } })],
    [
      "errors.unexpected",
      (r) => ({
        ...r,
        load: { ...r.load, errors: { ...r.load.errors, total: 1, unexpected: [{ code: "E_INTERNAL" }] } },
      }),
    ],
    [
      "data.safety.no_lost_acks",
      (r) => ({ ...r, journal: { ...r.journal, end: { ...r.journal.end, records: r.journal.end.records - 1 } } }),
    ],
    ["data.safety.dedup_retry", (r) => ({ ...r, restart: { ...r.restart, dedup: { state: "accepted", journal_unchanged: false } } })],
    ["journal.rotation_health", (r) => ({ ...r, journal: { ...r.journal, truncated_bytes: 1 } })],
    [
      "journal.model_accuracy",
      (r) => ({ ...r, journal: { ...r.journal, observed: { ...r.journal.observed, bytes_per_record: 3000, delta_pct: 17.9 } } }),
    ],
    [
      "maintenance.dryrun_immutable",
      (r) => ({ ...r, maintenance: { ...r.maintenance, post: { ...r.maintenance.post, changes: [{ name: "x", change: "size" }] } } }),
    ],
    [
      "maintenance.apply_on_copy",
      (r) => ({ ...r, maintenance: { ...r.maintenance, apply_copy: { ...r.maintenance.apply_copy, records_after: 11 } } }),
    ],
    ["memory.rss_absolute", (r) => ({ ...r, memory: { ...r.memory, peak_rss_bytes: 600 * 1024 * 1024 } })],
    ["disk.reserve", (r) => ({ ...r, disk: { ...r.disk, min_free_bytes: 1024 } })],
    ["restart.ready", (r) => ({ ...r, restart: { ...r.restart, ready: false } })],
    ["validity.loopback_only", (r) => ({ ...r, loopback: { endpoint: "tcp://0.0.0.0:1", endpoint_ok: false } })],
    ["validity.offered_rate", (r) => ({ ...r, load: { ...r.load, sent: r.load.sent - 10 } })],
    ["validity.sampler_coverage", (r) => ({ ...r, memory: { ...r.memory, samples: 0 } })],
  ];
  for (const [expected, mutate] of cases) {
    const evaluation = evaluateGates(mutate(passingResult()));
    const failed = evaluation.failures.map((gate) => gate.id);
    assert.deepEqual(failed, [expected], `expected only ${expected}, got ${JSON.stringify(failed)}`);
  }
});

test("gates: the memory gate is the absolute cap, and the retired relative bound is gone", () => {
  // a run whose RSS quadrupled from the warmup baseline but stayed under 512 MiB passes:
  // the owner retired the "end <= warmup + 10%" row on 2026-12-14 (decision A).
  const grown = evaluateGates(
    passingResult({ memory: { warmup_rss_bytes: 60 * 1024 * 1024, end_rss_bytes: 240 * 1024 * 1024, peak_rss_bytes: 250 * 1024 * 1024 } })
  );
  assert.deepEqual(grown.failures.map((gate) => gate.id), []);
  assert.equal(grown.gates.some((gate) => gate.id === "memory.rss_growth"), false, "the relative row must be retired");

  // and a run that exceeds the cap fails on exactly that row
  const over = evaluateGates(passingResult({ memory: { peak_rss_bytes: 600 * 1024 * 1024 } }));
  assert.deepEqual(over.failures.map((gate) => gate.id), ["memory.rss_absolute"]);
  assert.equal(over.gates.find((gate) => gate.id === "memory.rss_absolute").threshold, "peak RSS after warmup (reopen transients included) <= 512 MiB");
});

// ---------------------------------------------------------------- boundaries

test("profile: bounded retention sizes the cap in records and schedules the applies", () => {
  const profile = defaultProfile({ hours: 24, rate: 10, retentionCapRecords: 100_000, restartEveryMinutes: 60 });
  assert.equal(profile.retention.enabled, true);
  assert.equal(profile.retention.cap_bytes, 100_000 * 2707);
  assert.equal(profile.retention.apply_on_open, true);
  assert.equal(profile.retention.segment_bytes, Math.floor((100_000 * 2707) / 10));
  assert.equal(profile.retention.segment_records, Math.ceil(profile.retention.segment_bytes / 2707));
  assert.equal(profile.retention.effective_cap_records, 100_000 + profile.retention.segment_records);
  assert.equal(profile.restart_times_ms.length, 24);
  assert.equal(profile.restart_times_ms[0], profile.warmup_ms + 3_600_000);
  const policy = journalPolicyFor(profile);
  assert.equal(policy.retention.apply_on_open, true, "bounded retention only takes effect at open");
  assert.equal(policy.retention.max_total_bytes, profile.retention.cap_bytes);

  // the default profile keeps retention off and never applies on open
  assert.equal(defaultProfile().retention.enabled, false);
  assert.equal(journalPolicyFor(defaultProfile()).retention.apply_on_open, false);

  // a cap too small to hold one segment is refused rather than silently doing nothing
  assert.throws(() => defaultProfile({ minutes: 5, retentionCapRecords: 10, restartEveryMinutes: 0.01 }), UsageError);
});

test("gates: bounded retention swaps the durable invariant for retained + deleted", () => {
  const base = passingResult();
  const endRecords = base.journal.end.records;
  const retention = {
    enabled: true,
    cap_records: 100,
    effective_cap_records: 110,
    retained_at_open_max: 105,
    cycles: 3,
    deleted_total: 50,
    invariant_ok: true,
  };
  const accepted = endRecords + 50;
  const ok = evaluateGates({
    ...base,
    retention,
    load: { ...base.load, accepted },
    journal: { ...base.journal, end: { ...base.journal.end, records: endRecords } },
    finalReopen: { ...base.finalReopen, records: endRecords },
  });
  assert.deepEqual(ok.failures.map((gate) => gate.id), []);
  assert.equal(ok.gates.some((gate) => gate.id === "data.safety.bounded"), true, "a bounded run has the bounded gate");

  const dropped = evaluateGates({
    ...base,
    retention,
    load: { ...base.load, accepted },
    journal: { ...base.journal, end: { ...base.journal.end, records: endRecords + 1 } },
    finalReopen: { ...base.finalReopen, records: endRecords + 1 },
  });
  assert.deepEqual(dropped.failures.map((gate) => gate.id), ["data.safety.no_lost_acks"]);

  const unbounded = evaluateGates({ ...base, retention: { ...retention, retained_at_open_max: 1000 }, load: { ...base.load, accepted } });
  assert.deepEqual(unbounded.failures.map((gate) => gate.id), ["data.safety.bounded"]);

  // a run without retention keeps the strict invariant and has no bounded gate
  const plain = evaluateGates(base);
  assert.equal(plain.gates.some((gate) => gate.id === "data.safety.bounded"), false);
});

test("source: the broker can only listen on loopback TLS", () => {
  const source = fs.readFileSync(SOAK_MJS, "utf8");
  assert.match(source, /"tls:\/\/127\.0\.0\.1:0"/);
  assert.doesNotMatch(source, /"0\.0\.0\.0:/);
  assert.doesNotMatch(source, /localhost:\d{4}/);
});

test("source: no production port, no git write, no apply against the real state dir", () => {
  const files = fs.readdirSync(SOAK_DIR).filter((name) => name.endsWith(".mjs") && !name.endsWith(".test.mjs"));
  for (const name of files) {
    const source = fs.readFileSync(path.join(SOAK_DIR, name), "utf8");
    for (const port of ["3080", "3081", "3090"]) {
      assert.doesNotMatch(source, new RegExp(`\\b${port}\\b`), `${name} mentions production port ${port}`);
    }
    // only read-only git plumbing is allowed (rev-parse/describe/status)
    for (const command of ['"push"', '"commit"', '"reset"', '"checkout"', '"merge"', '"worktree"']) {
      assert.equal(source.includes(command), false, `${name} must not invoke git ${command}`);
    }
  }

  const source = fs.readFileSync(SOAK_MJS, "utf8");
  const applyOnCopy = source.slice(source.indexOf("function applyOnCopy"), source.indexOf("// ---------------------------------------------------------------- soak"));
  const soakBody = source.slice(source.indexOf("async function runSoak"));
  assert.match(applyOnCopy, /"--apply"/, "the copy check is the one place that applies retention");
  assert.doesNotMatch(soakBody, /"--apply"/, "the run path must never apply retention to the broker state directory");
  assert.match(soakBody, /runDryRun\(ctx, "pre"\)/, "the run path starts with the read-only dry-run wrapper");
  assert.match(soakBody, /runDryRun\(ctx, "post"\)/, "the run path ends with the read-only dry-run wrapper");
});

test("source: the dry-run wrapper is invoked without an apply flag", () => {
  const source = fs.readFileSync(SOAK_MJS, "utf8");
  const dryRunBody = source.slice(source.indexOf("function runDryRun"), source.indexOf("function applyOnCopy"));
  assert.doesNotMatch(dryRunBody, /--apply/);
});

// ---------------------------------------------------------------- end to end

test("end to end: a short loopback run restarts the broker and writes evidence", { timeout: 180_000 }, () => {
  const root = tmpDir("mf-soak-e2e-root-");
  const evidence = tmpDir("mf-soak-e2e-evidence-");
  try {
    const result = spawnSync(
      process.execPath,
      [
        SOAK_MJS,
        "run",
        "--minutes",
        "0.15",
        "--warmup-min",
        "0.02",
        "--rate",
        "40",
        "--connections",
        "8",
        "--sample-ms",
        "500",
        "--root",
        root,
        "--evidence",
        evidence,
        "--label",
        "e2e-test",
      ],
      { cwd: REPO_ROOT, encoding: "utf8", timeout: 150_000, windowsHide: true, maxBuffer: 16 * 1024 * 1024 }
    );
    const reportFile = path.join(evidence, "report.json");
    assert.ok(fs.existsSync(reportFile), `no report.json; stderr:\n${result.stderr}`);
    const report = JSON.parse(fs.readFileSync(reportFile, "utf8"));

    // mechanics
    assert.equal(report.load.errors.unexpected.length, 0, JSON.stringify(report.load.errors.unexpected));
    assert.equal(report.journal.end.records, report.load.accepted, "journal records must equal accepted acks");
    assert.equal(report.final_reopen.records, report.load.accepted);
    assert.equal(report.restart.dedup.state, "duplicate");
    assert.equal(report.restart.dedup.journal_unchanged, true);
    assert.equal(report.restart.ready, true);
    assert.equal(report.journal.truncated_bytes, 0);
    assert.equal(report.journal.rotation_error, null);
    assert.equal(report.load.sent + report.load.skipped, report.profile.planned_messages);

    // gates: with the absolute memory cap and the re-baselined record model, a clean
    // short run must pass every gate
    const failed = report.failures.map((gate) => gate.id);
    assert.deepEqual(failed, [], `unexpected failing gates: ${JSON.stringify(failed)}`);
    assert.equal(report.status, "pass");
    assert.equal(result.status, 0);

    // evidence completeness
    for (const name of ["report.md", "MANIFEST.md", "samples.jsonl", "acks.bin", "acks.json", "setup.json", "health.json", "retention-pre.json", "retention-post.json", "apply-copy.json", "ready-start.json", "ready-restart-01.json", "restarts.json", "ready-final-reopen.json"]) {
      assert.ok(fs.existsSync(path.join(evidence, name)), `missing evidence ${name}`);
    }
    const manifest = fs.readFileSync(path.join(evidence, "MANIFEST.md"), "utf8");
    assert.match(manifest, /report\.json/);
    assert.match(manifest, /apply-copy\.json/);
    assert.ok(report.samples_count >= 2, "no samples were captured");
    assert.equal(report.deviations_from_gate_profile.length > 0, true, "a short run must be labelled as a deviation");
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(evidence, { recursive: true, force: true });
  }
});

test("end to end: a stop request aborts before the restart without hanging", { timeout: 150_000 }, async () => {
  const root = tmpDir("mf-soak-abort-root-");
  const evidence = tmpDir("mf-soak-abort-evidence-");
  const child = spawn(
    process.execPath,
    [
      SOAK_MJS,
      "run",
      "--minutes",
      "2",
      "--warmup-min",
      "0.5",
      "--rate",
      "30",
      "--connections",
      "4",
      "--sample-ms",
      "500",
      "--root",
      root,
      "--evidence",
      evidence,
    ],
    { cwd: REPO_ROOT, windowsHide: true, stdio: "ignore" }
  );
  const exit = new Promise((resolve) => child.once("exit", (code) => resolve(code)));
  try {
    let runDir = null;
    const deadline = Date.now() + 60_000;
    while (Date.now() < deadline && runDir === null) {
      const currentFile = path.join(root, "current.json");
      if (fs.existsSync(currentFile)) {
        try {
          const current = JSON.parse(fs.readFileSync(currentFile, "utf8"));
          if (current.run_dir && fs.existsSync(path.join(current.run_dir, "logs", "broker.log"))) runDir = current.run_dir;
        } catch {
          // the runner is still writing it
        }
      }
      await sleep(200);
    }
    assert.ok(runDir !== null, "the runner never published current.json");
    await sleep(3000); // let some load accumulate
    fs.writeFileSync(path.join(runDir, ".stop-request"), "abort test\n");
    const code = await Promise.race([exit, sleep(90_000).then(() => "timeout")]);
    assert.notEqual(code, "timeout", "the runner did not stop within 90 s of the stop request");
    assert.equal(code, 1, "an aborted run exits 1");
    const report = JSON.parse(fs.readFileSync(path.join(evidence, "report.json"), "utf8"));
    assert.equal(report.status, "aborted");
    assert.equal(report.stop_reason, "stop-request");
    assert.ok(report.final_reopen !== null, "cleanup still reopened the journal");
    assert.ok(fs.existsSync(path.join(evidence, "MANIFEST.md")));
  } finally {
    if (child.exitCode === null) child.kill();
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(evidence, { recursive: true, force: true });
  }
});

test("end to end: bounded retention deletes, accounts for every deleted record and stays capped", { timeout: 180_000 }, () => {
  const root = tmpDir("mf-soak-retention-root-");
  const evidence = tmpDir("mf-soak-retention-evidence-");
  try {
    const result = spawnSync(
      process.execPath,
      [
        SOAK_MJS,
        "run",
        "--minutes",
        "0.4",
        "--warmup-min",
        "0.02",
        "--rate",
        "60",
        "--connections",
        "8",
        "--sample-ms",
        "500",
        "--retention-cap-records",
        "300",
        "--restart-every-min",
        "0.05",
        "--root",
        root,
        "--evidence",
        evidence,
        "--label",
        "retention-e2e",
      ],
      { cwd: REPO_ROOT, encoding: "utf8", timeout: 150_000, windowsHide: true, maxBuffer: 16 * 1024 * 1024 }
    );
    const reportFile = path.join(evidence, "report.json");
    assert.ok(fs.existsSync(reportFile), `no report.json; stderr:\n${result.stderr}`);
    const report = JSON.parse(fs.readFileSync(reportFile, "utf8"));

    assert.equal(report.retention.enabled, true);
    assert.ok(report.retention.deleted_total > 0, "retention never deleted anything");
    assert.ok(report.retention.cycles >= 3, `expected several retention cycles, got ${report.retention.cycles}`);
    assert.equal(report.retention.invariant_ok, true);
    assert.ok(
      report.retention.retained_at_open_max <= report.retention.effective_cap_records,
      `retained ${report.retention.retained_at_open_max} > effective cap ${report.retention.effective_cap_records}`
    );
    assert.equal(report.journal.end.records + report.retention.deleted_total, report.load.accepted);
    assert.equal(report.final_reopen.deleted, report.final_reopen.records_before - report.final_reopen.records);
    for (const cycle of report.restart.list) {
      if (cycle.reason === "retention") assert.equal(cycle.records_after, cycle.projected, `cycle ${cycle.cycle} projection mismatch`);
    }
    // The short profile restarts every 3 s, so the pause-adjusted offered-rate estimator is
    // noisy; every mechanical gate (data safety, bounded cap, dedup, projection, maintenance)
    // must still pass. The gate profile itself has one restart and is not affected.
    const unexpected = report.failures.map((gate) => gate.id).filter((id) => id !== "validity.offered_rate");
    assert.deepEqual(unexpected, [], JSON.stringify(report.failures));
    assert.equal(report.status, report.failures.length === 0 ? "pass" : "fail");
    assert.ok(fs.existsSync(path.join(evidence, "restarts.json")));
    assert.ok(fs.existsSync(path.join(evidence, "retention-cycle-01.json")));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
    fs.rmSync(evidence, { recursive: true, force: true });
  }
});

test("end to end: the runner refuses a root inside the repository", () => {
  const result = spawnSync(
    process.execPath,
    [SOAK_MJS, "run", "--minutes", "0.1", "--root", path.join(REPO_ROOT, "tmp-soak")],
    { cwd: REPO_ROOT, encoding: "utf8", timeout: 60_000, windowsHide: true }
  );
  assert.equal(result.status, 2);
  assert.match(result.stderr, /outside the repository/);
});

test("end to end: the disk preflight refuses a profile it cannot hold", () => {
  const result = spawnSync(
    process.execPath,
    [SOAK_MJS, "run", "--hours", "24", "--rate", "1000", "--dry-run"],
    { cwd: REPO_ROOT, encoding: "utf8", timeout: 60_000, windowsHide: true }
  );
  assert.equal(result.status, 2);
  assert.match(result.stderr, /insufficient free space/);
});
