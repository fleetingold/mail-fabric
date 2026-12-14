#!/usr/bin/env node
// M5.2a soak runner.
//
// Implements the soak defined in docs/ops/metrics-slo-capacity-20261214.md §5: a
// fixed client-paced offered rate over persistent mTLS connections, OS/journal
// sampling, a restart-in-place at the measured midpoint, journal/retention checks
// and the §5.2 acceptance gates.
//
// Boundaries, enforced here and in the tests:
//   - test realm only: synthetic RIK/SAK/CA under the run directory, realm
//     `win-a-test`, listener tls://127.0.0.1:<random port>, quota off, policy enforce;
//   - no production state, no live mailbox/DSH, no production service port;
//   - no spec/ protocol change, no `git push`;
//   - the runner never applies retention to the broker state directory: the only
//     maintenance path against it is the read-only dry-run wrapper, and any apply
//     happens on a copy.
//
// Usage: node scripts/soak/soak.mjs run [--minutes 30 | --hours 24] [options]
//        node scripts/soak/soak.mjs status|stop [--root <dir>]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { TransportClient } from "../../packages/core/impl/node/src/transport/client.mjs";
import * as L from "../win-a-test/lib.mjs";
import { prepareRealm, loadIdentity, REALM } from "./realm.mjs";
import { MIB, USAGE, UsageError, deviationsFromGateProfile, isInsideRepo, parseCli, resolveProfile } from "./profile.mjs";
import { Pacer, monotonicMs, sleep, sleepUntil } from "./pace.mjs";
import { JournalCounter } from "./journal-count.mjs";
import { evaluateGates } from "./gates.mjs";
import { formatBytes, listFiles, renderMarkdown, sha256File, writeJson, writeManifest, writeText } from "./report.mjs";

const READY_PREFIX = "MF_TRANSPORT_READY ";
const TOOL = "mf-soak/1";
const DRY_RUN_TOOL = path.join(L.ROOT, "scripts", "ops", "journal-retention-dryrun.mjs");
const SAMPLER_PS1 = path.join(L.ROOT, "scripts", "soak", "sample-process.ps1");
const ACK_TIMEOUT_MS = 30_000;
const CLIENT_CAPABILITIES = ["ack", "dedup", "policy/1"];
const RETRYABLE_ERRORS = new Set(["E_INTERNAL", "E_UNAVAILABLE", "E_TLS", "E_PROTO"]);
const UNEXPECTED_ERRORS = new Set(["E_INTERNAL", "E_PROTO", "E_UNKNOWN"]);

// ack slot states, also written into acks.bin
const ACK_ACCEPTED = 0;
const ACK_DUPLICATE = 1;
const ACK_REJECTED = 2;
const ACK_SKIPPED = 3;
const ACK_ERROR = 4;

// ---------------------------------------------------------------- utilities

function stamp(date = new Date()) {
  const pad = (value) => String(value).padStart(2, "0");
  return (
    `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-` +
    `${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`
  );
}

function nowIso() {
  return new Date().toISOString();
}

function pidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function stopPid(pid, { timeoutMs = 15_000 } = {}) {
  if (!pidAlive(pid)) return { pid, stopped: true, already: true };
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    // already gone
  }
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (!pidAlive(pid)) return { pid, stopped: true, already: false };
    await sleep(50);
  }
  try {
    spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true });
  } catch {
    // best effort
  }
  return { pid, stopped: !pidAlive(pid), already: false, forced: true };
}

function tail(file, lines = 15) {
  try {
    return fs.readFileSync(file, "utf8").trim().split(/\r?\n/).slice(-lines).join("\n");
  } catch {
    return "";
  }
}

async function waitForJsonLine(file, prefix, { startOffset = 0, timeoutMs = 60_000 } = {}) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (fs.existsSync(file)) {
      const size = fs.statSync(file).size;
      const from = Math.min(startOffset, size);
      const text = fs.readFileSync(file).subarray(from).toString("utf8");
      const line = text.split(/\r?\n/).find((candidate) => candidate.startsWith(prefix));
      if (line) return JSON.parse(line.slice(prefix.length));
    }
    await sleep(50);
  }
  throw new Error(`timed out waiting for ${prefix.trim()} in ${file}\n${tail(file)}`);
}

function fullScan(dir) {
  return new JournalCounter(dir).scan();
}

function runCli(args, { timeoutMs = 600_000 } = {}) {
  const result = spawnSync(process.execPath, args, {
    cwd: L.ROOT,
    encoding: "utf8",
    timeout: timeoutMs,
    windowsHide: true,
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error) throw new Error(`cannot run ${path.basename(args[1] ?? args[0])}: ${result.error.message}`);
  return result;
}

function parseCliJson(stdout) {
  const trimmed = String(stdout ?? "").trim();
  if (trimmed === "") return null;
  try {
    return JSON.parse(trimmed);
  } catch {
    const lines = trimmed.split(/\r?\n/);
    for (let index = lines.length - 1; index >= 0; index -= 1) {
      const line = lines[index].trim();
      if (!line.startsWith("{")) continue;
      try {
        return JSON.parse(line);
      } catch {
        // keep scanning
      }
    }
  }
  return null;
}

function summarize(values) {
  const n = values.length;
  if (n === 0) return null;
  const sorted = Float64Array.from(values).sort();
  const at = (q) => sorted[Math.min(n - 1, Math.max(0, Math.ceil(q * n) - 1))];
  let total = 0;
  for (let index = 0; index < n; index += 1) total += sorted[index];
  return {
    n,
    mean_ms: Number((total / n).toFixed(3)),
    p50_ms: Number(at(0.5).toFixed(3)),
    p95_ms: Number(at(0.95).toFixed(3)),
    p99_ms: Number(at(0.99).toFixed(3)),
    min_ms: Number(sorted[0].toFixed(3)),
    max_ms: Number(sorted[n - 1].toFixed(3)),
  };
}

function gitFacts() {
  const run = (args) => {
    const result = spawnSync("git", args, { cwd: L.ROOT, encoding: "utf8", timeout: 5000, windowsHide: true });
    return result.status === 0 ? result.stdout.trim() : "";
  };
  return {
    commit: run(["rev-parse", "HEAD"]),
    branch: run(["rev-parse", "--abbrev-ref", "HEAD"]),
    describe: run(["describe", "--tags", "--always"]),
    dirty: run(["status", "--porcelain"]) !== "",
  };
}

function defaultRoot() {
  const home = process.env.USERPROFILE || process.env.HOME || process.cwd();
  return process.platform === "win32"
    ? path.join(home, "AppData", "Local", "mf-soak")
    : path.join(home, ".local", "share", "mf-soak");
}

function defaultEvidenceRoot() {
  const home = process.env.USERPROFILE || process.env.HOME || process.cwd();
  return path.join(home, "obs", "evidence", "m52-soak-20261214");
}

function freeBytes(dir) {
  try {
    const stat = fs.statfsSync(dir);
    return Number(stat.bavail) * Number(stat.bsize);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------- OS sampler

function startUnixSampler(pid) {
  const sample = () => {
    const result = spawnSync("ps", ["-o", "rss=,time=", "-p", String(pid)], { encoding: "utf8", windowsHide: true });
    if (result.status !== 0 || !result.stdout.trim()) return { at: nowIso(), pid, alive: false };
    const [rssKb, clock] = result.stdout.trim().split(/\s+/);
    const parts = clock.split(":").map(Number);
    const seconds = parts.length === 3 ? parts[0] * 3600 + parts[1] * 60 + parts[2] : parts[0] * 60 + parts[1];
    return { at: nowIso(), pid, alive: true, rss_bytes: Number(rssKb) * 1024, cpu_seconds: seconds };
  };
  return { latest: null, sample, stop() {} };
}

function startOsSampler({ pid, intervalMs, onSample, onError }) {
  if (process.platform !== "win32") {
    const sampler = startUnixSampler(pid);
    const tick = () => {
      const sample = sampler.sample();
      sampler.latest = sample;
      onSample(sample);
    };
    tick();
    const timer = setInterval(tick, intervalMs);
    sampler.stop = () => clearInterval(timer);
    return sampler;
  }

  const shell = process.env.PWSH || "pwsh";
  const sampler = { latest: null, child: null, stop() {} };
  let buffer = "";
  let stderr = "";

  const attach = (child) => {
    sampler.child = child;
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      for (;;) {
        const index = buffer.indexOf("\n");
        if (index < 0) break;
        const line = buffer.slice(0, index).replace(/\r$/, "").trim();
        buffer = buffer.slice(index + 1);
        if (!line.startsWith("{")) continue;
        try {
          const sample = JSON.parse(line);
          sampler.latest = sample;
          onSample(sample);
        } catch {
          onError?.(new Error(`cannot parse sampler line: ${line.slice(0, 200)}`));
        }
      }
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
      if (stderr.length > 4000) stderr = stderr.slice(-4000);
    });
    child.once("exit", (code) => {
      if (code !== 0 && stderr.trim() !== "") onError?.(new Error(`sampler exited ${code}: ${stderr.trim().slice(0, 400)}`));
    });
  };

  const spawnSampler = (command) =>
    spawn(
      command,
      ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", SAMPLER_PS1, "-ProcessId", String(pid), "-IntervalMs", String(intervalMs)],
      { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] }
    );

  const first = spawnSampler(shell);
  first.once("error", (err) => {
    if (err.code === "ENOENT" && shell !== "powershell") attach(spawnSampler("powershell"));
    else onError?.(new Error(`cannot start process sampler: ${err.message}`));
  });
  attach(first);
  sampler.stop = () => {
    try {
      sampler.child?.kill();
    } catch {
      // already gone
    }
  };
  return sampler;
}

async function waitForSampler(sampler, timeoutMs = 8000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (sampler.latest !== null) return sampler.latest;
    await sleep(100);
  }
  return null;
}

// ---------------------------------------------------------------- broker

function brokerArgs(realm) {
  return [
    L.NODE_MAIN,
    "transport-serve",
    "--listen",
    "tls://127.0.0.1:0",
    "--trust",
    realm.paths.trust,
    "--state-dir",
    realm.dirs.broker,
    "--realm",
    REALM,
    "--tls-cert",
    realm.paths.server_cert,
    "--tls-key",
    realm.paths.server_key,
    "--tls-client-ca",
    realm.paths.ca,
    "--policy-mode",
    "enforce",
    "--quota-mode",
    "off",
    "--journal-policy",
    realm.paths.journal_policy,
  ];
}

function startBroker(realm) {
  const logFile = realm.paths.broker_log;
  L.ensureDir(path.dirname(logFile));
  const offset = fs.existsSync(logFile) ? fs.statSync(logFile).size : 0;
  const fd = fs.openSync(logFile, "a");
  let child;
  try {
    child = spawn(process.execPath, brokerArgs(realm), {
      cwd: L.ROOT,
      windowsHide: true,
      stdio: ["ignore", fd, fd],
    });
  } finally {
    fs.closeSync(fd);
  }
  const exited = new Promise((resolve) => child.once("exit", (code) => resolve(code)));
  return { child, pid: child.pid, log: logFile, offset, exited, started_at: nowIso() };
}

async function awaitReady(broker) {
  const ready = await waitForJsonLine(broker.log, READY_PREFIX, { startOffset: broker.offset, timeoutMs: 60_000 });
  broker.ready = ready;
  return ready;
}

async function closeBroker(broker) {
  if (broker === null) return { stopped: true, already: true, stop_ms: 0 };
  const started = Date.now();
  const result = await stopPid(broker.pid);
  await Promise.race([broker.exited, sleep(5000)]);
  return { ...result, stop_ms: Date.now() - started };
}

function clientOptions(realm, endpoint) {
  return {
    endpoint,
    caFile: realm.paths.ca,
    clientCertFile: realm.paths.client_cert,
    clientKeyFile: realm.paths.client_key,
    capabilities: CLIENT_CAPABILITIES,
    timeoutMs: 20_000,
  };
}

async function connectClient(realm, endpoint) {
  return TransportClient.connect(clientOptions(realm, endpoint));
}

async function connectWorkers(ctx, count) {
  const opened = [];
  try {
    for (let index = 0; index < count; index += 1) {
      opened.push(await connectClient(ctx.realm, ctx.broker.ready.endpoint));
    }
  } catch (err) {
    for (const client of opened) {
      try {
        client.close();
      } catch {
        // ignore
      }
    }
    throw err;
  }
  return opened;
}

// ---------------------------------------------------------------- maintenance

function runDryRun(ctx, phase) {
  const out = path.join(ctx.evidenceDir, `retention-${phase}.json`);
  const started = Date.now();
  const result = runCli([
    DRY_RUN_TOOL,
    "--state-dir",
    ctx.realm.dirs.broker,
    "--journal-policy",
    ctx.realm.paths.journal_policy,
    "--out",
    out,
  ]);
  const report = parseCliJson(result.stdout ?? "");
  const check = report?.checks?.[0] ?? null;
  return {
    phase,
    at: nowIso(),
    exit_code: result.status,
    elapsed_ms: Date.now() - started,
    ok: report?.ok === true && check?.ok === true,
    changes: check?.changes ?? [],
    applied_empty: check?.report?.applied
      ? ["deleted", "compacted", "errors"].every(
          (key) => Array.isArray(check.report.applied[key]) && check.report.applied[key].length === 0
        )
        && check.report.applied.reloaded !== true
      : false,
    plan: check?.plan ?? null,
    errors: check?.errors ?? (result.status === 0 ? [] : [`dry-run exited ${result.status}`]),
    warnings: check?.warnings ?? [],
    out,
  };
}

function applyOnCopy(ctx) {
  const copyDir = path.join(ctx.runDir, "apply-copy");
  const tightPolicy = path.join(ctx.runDir, "apply-copy-policy.json");
  fs.rmSync(copyDir, { recursive: true, force: true });
  // The tight cap must still be >= segment_max_bytes (journal policy hard rule),
  // so shrink the segment bound with it; existing segments stay readable.
  const tightSegment = Math.min(ctx.profile.segment_max_bytes, 4 * MIB);
  writeJson(tightPolicy, {
    v: 0,
    segment_max_bytes: tightSegment,
    retention: {
      max_age_days: 1,
      max_total_bytes: 2 * tightSegment,
      apply_on_open: false,
    },
  });
  const started = Date.now();
  fs.cpSync(ctx.realm.dirs.broker, copyDir, { recursive: true });
  const apply = runCli([L.NODE_MAIN, "transport-journal-maintain", "--state-dir", copyDir, "--journal-policy", tightPolicy, "--apply"]);
  const applyReport = parseCliJson(apply.stdout ?? "");
  const reread = runCli([L.NODE_MAIN, "transport-journal-maintain", "--state-dir", copyDir, "--journal-policy", tightPolicy]);
  const rereadReport = parseCliJson(reread.stdout ?? "");
  const result = {
    at: nowIso(),
    policy: `copy only: cap ${2 * tightSegment} B (2 x ${tightSegment} B segment), max_age 1 day, apply_on_open=false`,
    exit_code: apply.status,
    stderr: String(apply.stderr ?? "").slice(0, 600),
    elapsed_ms: Date.now() - started,
    ok:
      applyReport?.ok === true &&
      Array.isArray(applyReport?.applied?.errors) &&
      applyReport.applied.errors.length === 0 &&
      applyReport.dry_run === false,
    deleted: Array.isArray(applyReport?.applied?.deleted) ? applyReport.applied.deleted.length : null,
    compacted: Array.isArray(applyReport?.applied?.compacted) ? applyReport.applied.compacted.length : null,
    projected_records: applyReport?.totals?.projected_records ?? null,
    records_before: applyReport?.totals?.records ?? null,
    records_after: rereadReport?.totals?.records ?? null,
    rerun_ok: rereadReport?.ok === true,
    note: "the copy is this run's own test artifact; the broker state directory is never modified",
  };
  if (!ctx.keepApplyCopy) {
    fs.rmSync(copyDir, { recursive: true, force: true });
    result.copy_removed = true;
  } else {
    result.copy_removed = false;
    result.copy_dir = copyDir;
  }
  return result;
}

// ---------------------------------------------------------------- soak

async function runSoak(options) {
  const profile = resolveProfile(options);
  const root = options.root ?? defaultRoot();
  if (isInsideRepo(root)) throw new UsageError(`--root must be outside the repository: ${root}`);
  const runId = `soak-${stamp()}-${crypto.randomBytes(3).toString("hex")}`;
  const runDir = path.join(root, "runs", runId);
  const evidenceDir = path.resolve(options.evidence ?? path.join(defaultEvidenceRoot(), runId));
  if (isInsideRepo(evidenceDir)) throw new UsageError(`--evidence must be outside the repository: ${evidenceDir}`);

  L.ensureDir(root);
  const free = freeBytes(root);
  const totalMem = os.totalmem();
  const memoryWarning =
    profile.estimated_reopen_rss_bytes > totalMem * 0.5
      ? `estimated broker RSS at reopen ${formatBytes(profile.estimated_reopen_rss_bytes)} exceeds 50% of ${formatBytes(totalMem)} physical RAM; ` +
        "the Node journal keeps every retained record in memory, so lower --rate/--minutes or use a host with more RAM"
      : null;
  const preflight = {
    root,
    run_dir: runDir,
    evidence_dir: evidenceDir,
    free_bytes: free,
    disk_required_bytes: profile.disk_required_bytes,
    disk_reserve_bytes: profile.disk_reserve_bytes,
    free_ram_bytes: os.freemem(),
    total_ram_bytes: totalMem,
    estimated_broker_rss_bytes: profile.estimated_broker_rss_bytes,
    estimated_reopen_rss_bytes: profile.estimated_reopen_rss_bytes,
    memory_warning: memoryWarning,
    ok: free !== null && free >= profile.disk_required_bytes,
  };
  if (memoryWarning !== null) process.stderr.write(`[soak] WARNING ${memoryWarning}\n`);
  if (!preflight.ok) {
    throw new UsageError(
      `insufficient free space: need ${formatBytes(profile.disk_required_bytes)}, have ${formatBytes(free)} ` +
        `(journal cap ${formatBytes(profile.journal_cap_bytes)} + rotation headroom + one apply copy + reserve). ` +
        "Lower --minutes/--rate/--body-bytes, or point --root at another volume."
    );
  }

  if (options.dryRun) {
    process.stdout.write(`${JSON.stringify({ tool: TOOL, dry_run: true, profile, preflight }, null, 2)}\n`);
    return { exitCode: 0, result: null };
  }

  L.ensureDir(runDir);
  L.ensureDir(evidenceDir);
  const realm = prepareRealm({ runId, runDir, profile });
  const identity = loadIdentity(realm.paths);
  const targets = Array.from({ length: 8 }, () => ({ realm: REALM, kind: "session", id: `session-${L.uuidv7()}` }));

  const ctx = {
    profile,
    runId,
    root,
    runDir,
    evidenceDir,
    realm,
    identity,
    targets,
    clients: [],
    broker: null,
    endpoints: [],
    keepApplyCopy: options.keepApplyCopy === true,
    startedAt: nowIso(),
    wallStart: Date.now(),
    monoStart: monotonicMs(),
    timeline: [],
    samples: [],
    errors: [],
    counters: { accepted: 0, duplicate: 0, rejected: 0, sent: 0, skipped: 0, probeAccepted: 0 },
    rejectedByCode: {},
  };

  fs.writeFileSync(path.join(runDir, "run.json"), `${JSON.stringify({ run_id: runId, profile, started_at: ctx.startedAt }, null, 2)}\n`);
  writeJson(path.join(evidenceDir, "setup.json"), realm);
  writeJson(path.join(evidenceDir, "profile.json"), { profile, preflight, label: options.label ?? null });

  let sampler = null;
  let sampleTimer = null;
  let pacer = null;
  let workersAlive = 0;
  let loadStart = null;
  let loadEndMono = null;
  let restartResult = null;
  let restartError = null;
  let restartInProgress = false;
  const restarts = [];
  let deletedTotal = 0;
  let retainedAtOpenMax = 0;
  let retentionInvariantOk = true;
  let stopReason = null;
  let phasesClosed = false;
  let journal = null;
  let lastAcceptedEnvelope = null;
  let finalReopen = null;
  let maintenancePre = null;
  let maintenancePost = null;
  let applyCopy = null;
  let fatal = null;
  let watchdogTimer = null;
  let abortResolve = null;
  const abortSignal = new Promise((resolve) => {
    abortResolve = resolve;
  });
  const requestAbort = (reason) => {
    if (stopReason === null) {
      stopReason = reason;
      abortResolve(reason);
    }
  };

  const samplesFile = path.join(evidenceDir, "samples.jsonl");
  fs.writeFileSync(samplesFile, "");
  const acksFile = path.join(evidenceDir, "acks.bin");
  const slots = profile.planned_messages + 8;
  const ackState = new Uint8Array(slots);
  const ackLatency = new Float64Array(slots);
  const ackLateness = new Float32Array(slots);
  const ackAt = new Float64Array(slots);
  let ackCount = 0;

  const event = (name, detail = null) => {
    const entry = { at: nowIso(), ms: Math.round(monotonicMs() - ctx.monoStart), event: name };
    if (detail !== null) entry.detail = detail;
    ctx.timeline.push(entry);
    process.stderr.write(`[soak] ${entry.at} ${name}${detail === null ? "" : ` ${JSON.stringify(detail).slice(0, 220)}`}\n`);
  };

  const noteError = (err) => {
    const code = err?.code ?? "E_UNKNOWN";
    ctx.errors.push({ at: nowIso(), code, message: String(err?.message ?? err).slice(0, 400), unexpected: UNEXPECTED_ERRORS.has(code) });
    return code;
  };

  const writeCurrent = (status) => {
    writeJson(path.join(root, "current.json"), {
      run_id: runId,
      run_dir: runDir,
      evidence_dir: evidenceDir,
      runner_pid: process.pid,
      broker_pid: ctx.broker?.pid ?? null,
      status,
      started_at: ctx.startedAt,
      updated_at: nowIso(),
    });
  };

  const sampleTick = () => {
    if (stopReason === null && fs.existsSync(path.join(runDir, ".stop-request"))) {
      event("abort.stop_request");
      requestAbort("stop-request");
    }
    const scan = journal === null ? null : journal.scan();
    const usage = process.cpuUsage();
    const entry = {
      at: nowIso(),
      elapsed_ms: Math.round(monotonicMs() - ctx.monoStart),
      load_ms: loadStart === null ? null : Math.round(monotonicMs() - loadStart),
      journal: scan === null ? null : { records: scan.records, bytes: scan.bytes, segments: scan.segments, active_bytes: scan.active_bytes },
      os: sampler?.latest ?? null,
      disk_free_bytes: freeBytes(root),
      client: { rss_bytes: process.memoryUsage().rss, cpu_seconds: Number(((usage.user + usage.system) / 1e6).toFixed(3)) },
      pacer: pacer === null ? null : { sent: ctx.counters.sent, skipped: ctx.counters.skipped, in_flight: pacer.inFlight, parked: pacer.parked },
    };
    ctx.samples.push(entry);
    fs.appendFileSync(samplesFile, `${JSON.stringify(entry)}\n`);
    const os = entry.os;
    if (os !== null && os.alive === false && restartInProgress === false && phasesClosed === false && loadStart !== null) {
      event("abort.broker_gone", { pid: os.pid ?? null });
      requestAbort("broker-exited");
    }
  };

  const signEnvelope = (index) => {
    const now = Date.now();
    return L.makeEnvelope(identity, {
      now,
      seq: index + 1,
      id: L.uuidv7(now),
      nonce: L.randomNonce(),
      to: targets[index % targets.length],
      topic: "info",
      body: "x".repeat(profile.body_bytes),
      body_type: "text/plain",
      ext: { synthetic: true, soak: true },
    });
  };

  const worker = async (slot) => {
    try {
      for (;;) {
        if (!(await pacer.ready())) return;
        const ticket = pacer.take();
        if (ticket === null) {
          if (pacer.paused) continue;
          return;
        }
        pacer.enter();
        try {
          await sleepUntil(ticket.dueAt);
          if (pacer.stopped) return;
          if (pacer.paused) {
            ackState[ticket.index] = ACK_SKIPPED;
            pacer.noteSkipped(1);
            ctx.counters.skipped += 1;
            continue;
          }
          const lateness = Math.max(0, monotonicMs() - ticket.dueAt);
          const envelope = signEnvelope(ticket.index);
          const sentAt = monotonicMs() - loadStart;
          const startedAt = monotonicMs();
          const client = ctx.clients[slot];
          if (client === undefined) {
            ackState[ticket.index] = ACK_ERROR;
            pacer.noteSkipped(1);
            ctx.counters.skipped += 1;
            continue;
          }
          let frame;
          try {
            frame = await client.sendEnvelope(envelope, { timeoutMs: ACK_TIMEOUT_MS });
          } catch (err) {
            ackState[ticket.index] = ACK_ERROR;
            ackAt[ticket.index] = sentAt;
            ctx.counters.sent += 1;
            noteError(err);
            if (ticket.index + 1 > ackCount) ackCount = ticket.index + 1;
            return;
          }
          const latencyMs = monotonicMs() - startedAt;
          const ack = frame?.payload ?? {};
          ackAt[ticket.index] = sentAt;
          ackLatency[ticket.index] = latencyMs;
          ackLateness[ticket.index] = lateness;
          ctx.counters.sent += 1;
          if (ack.state === "accepted") {
            ackState[ticket.index] = ACK_ACCEPTED;
            ctx.counters.accepted += 1;
            lastAcceptedEnvelope = envelope;
          } else if (ack.state === "duplicate") {
            ackState[ticket.index] = ACK_DUPLICATE;
            ctx.counters.duplicate += 1;
          } else {
            ackState[ticket.index] = ACK_REJECTED;
            ctx.counters.rejected += 1;
            const code = ack.code ?? "E_UNKNOWN";
            ctx.rejectedByCode[code] = (ctx.rejectedByCode[code] ?? 0) + 1;
            if (ctx.errors.length < 5000) {
              ctx.errors.push({ at: nowIso(), code, state: ack.state ?? null, kind: "ack", unexpected: false });
            }
          }
          if (ticket.index + 1 > ackCount) ackCount = ticket.index + 1;
        } finally {
          pacer.leave();
        }
      }
    } catch (err) {
      noteError(err);
    } finally {
      workersAlive -= 1;
      try {
        ctx.clients[slot]?.close();
      } catch {
        // ignore
      }
    }
  };

  const closeClients = () => {
    for (const client of ctx.clients) {
      try {
        client.close();
      } catch {
        // ignore
      }
    }
    ctx.clients = [];
  };

  const performRestart = async (cycle) => {
    restartInProgress = true;
    const began = monotonicMs();
    const reason = profile.retention.enabled ? "retention" : "midpoint";
    event("restart.begin", { cycle, reason });
    pacer.pause();
    const barrier = await pacer.barrier({ expectedParked: workersAlive, timeoutMs: 60_000 });
    if (!barrier.ok) throw new Error(`pacer barrier timed out: in_flight=${barrier.in_flight} parked=${barrier.parked}`);
    const pauseMs = monotonicMs() - began;
    sampler?.stop();
    sampler = null;
    closeClients();
    // Authoritative count: a fresh full scan. The incremental counter is cheap enough
    // for 10 s samples but its offsets can drift by a line across a rotate+apply cycle,
    // and the retention invariant must not depend on that.
    const recordsBefore = fullScan(realm.dirs.broker).records;
    const stopped = await closeBroker(ctx.broker);
    ctx.broker = null;
    event("restart.stopped", { cycle, records: recordsBefore, stop_ms: stopped.stop_ms });
    if (!stopped.stopped) throw new Error(`broker ${stopped.pid} did not stop`);

    // Bounded retention: the broker applies the cap at open (`apply_on_open`), so the
    // read-only dry-run runs here, between stop and start, while the directory is
    // quiescent. Its projected record count is the S6 check for the apply that follows.
    let plan = null;
    let projected = null;
    if (profile.retention.enabled) {
      const phase = `cycle-${String(cycle).padStart(2, "0")}`;
      plan = runDryRun(ctx, phase);
      writeJson(path.join(evidenceDir, `retention-${phase}.json`), plan);
      if (!plan.ok) throw new Error(`cycle ${cycle}: retention dry-run failed: ${plan.errors.join("; ")}`);
      projected = plan.plan?.totals?.projected_records ?? null;
      if (projected === null) throw new Error(`cycle ${cycle}: retention dry-run carried no projected_records`);
      event("retention.pre_apply", { cycle, records: recordsBefore, projected, deletes: plan.plan?.deletes ?? null });
    }

    const startBegan = Date.now();
    ctx.broker = startBroker(realm);
    writeCurrent("restarting");
    const newReady = await awaitReady(ctx.broker);
    const startMs = Date.now() - startBegan;
    ctx.endpoints.push(newReady.endpoint ?? null);
    writeJson(path.join(evidenceDir, `ready-restart-${String(cycle).padStart(2, "0")}.json`), newReady);
    event("restart.ready", { cycle, endpoint: newReady.endpoint, start_ms: startMs, records: newReady.journal?.records ?? null });
    if (!/^tls:\/\/127\.0\.0\.1:\d+$/.test(newReady.endpoint ?? "")) {
      throw new Error(`restart endpoint is not loopback TLS: ${newReady.endpoint}`);
    }
    sampler = startOsSampler({
      pid: ctx.broker.pid,
      intervalMs: profile.sample_ms,
      onSample: () => {},
      onError: (err) => noteError(err),
    });
    await waitForSampler(sampler, 8000);

    const recordsAfter = newReady.journal?.records ?? null;
    let deleted = 0;
    if (projected !== null) {
      if (recordsAfter !== projected) {
        throw new Error(`cycle ${cycle}: broker reopened with ${recordsAfter} records, dry-run projected ${projected}`);
      }
      deleted = recordsBefore - recordsAfter;
      deletedTotal += deleted;
      retainedAtOpenMax = Math.max(retainedAtOpenMax, recordsAfter);
      const invariantOk = recordsAfter + deletedTotal === ctx.counters.accepted;
      retentionInvariantOk = retentionInvariantOk && invariantOk;
      if (!invariantOk) {
        throw new Error(
          `cycle ${cycle}: retention accounting mismatch: retained ${recordsAfter} + deleted ${deletedTotal} != accepted ${ctx.counters.accepted}`
        );
      }
      event("retention.applied", { cycle, deleted, deleted_total: deletedTotal, retained: recordsAfter });
    }
    const retryClient = await connectClient(realm, newReady.endpoint);
    let dedup;
    try {
      const retryFrame = await retryClient.sendEnvelope(lastAcceptedEnvelope, { timeoutMs: ACK_TIMEOUT_MS });
      const retryAck = retryFrame?.payload ?? {};
      const recordsAfterRetry = journal.scan().records;
      const fresh = signEnvelope(profile.planned_messages + 1);
      const freshFrame = await retryClient.sendEnvelope(fresh, { timeoutMs: ACK_TIMEOUT_MS });
      const freshAck = freshFrame?.payload ?? {};
      if (freshAck.state === "accepted") {
        ctx.counters.accepted += 1;
        ctx.counters.probeAccepted += 1;
      }
      dedup = {
        state: retryAck.state ?? null,
        code: retryAck.code ?? null,
        journal_unchanged: recordsAfterRetry === recordsAfter,
        records_before_retry: recordsAfter,
        records_after_retry: recordsAfterRetry,
        retry_id: lastAcceptedEnvelope?.id ?? null,
        probe: { state: freshAck.state ?? null, code: freshAck.code ?? null },
      };
    } finally {
      retryClient.close();
    }
    event("restart.dedup_retry", dedup);

    ctx.clients = await connectWorkers(ctx, profile.connections);
    pacer.resume();
    restartInProgress = false;
    writeCurrent("running");
    event("restart.resume", { pause_ms: pauseMs });
    return {
      cycle,
      reason,
      enabled: true,
      ready: true,
      endpoint: newReady.endpoint,
      stop_ms: stopped.stop_ms,
      start_ms: startMs,
      ready_ms: startMs,
      pause_ms: pauseMs,
      records_before: recordsBefore,
      records_after: recordsAfter,
      deleted,
      projected,
      dedup,
      journal_at_restart: {
        truncated_bytes: newReady.journal?.truncated_bytes ?? null,
        rotation_error: newReady.journal?.rotation_error ?? null,
        retention: newReady.journal?.retention ?? null,
        segments: newReady.journal?.segments?.length ?? null,
      },
    };
  };

  const onSigint = () => {
    event("abort.sigint");
    requestAbort("sigint");
  };
  process.on("SIGINT", onSigint);

  try {
    event("setup.complete", { realm: realm.realm, device: realm.device.id, journal_cap: profile.journal_cap_bytes });
    maintenancePre = runDryRun(ctx, "pre");
    writeJson(path.join(evidenceDir, "retention-pre.json"), maintenancePre);
    event("maintenance.pre", { ok: maintenancePre.ok, changes: maintenancePre.changes.length });
    if (!maintenancePre.ok) throw new Error(`pre-run retention dry-run failed: ${maintenancePre.errors.join("; ")}`);

    ctx.broker = startBroker(realm);
    writeCurrent("starting");
    const ready = await awaitReady(ctx.broker);
    ctx.endpoints.push(ready.endpoint ?? null);
    event("broker.started", { pid: ctx.broker.pid, endpoint: ready.endpoint });
    writeJson(path.join(evidenceDir, "ready-start.json"), ready);
    if (!/^tls:\/\/127\.0\.0\.1:\d+$/.test(ready.endpoint ?? "")) {
      throw new Error(`broker endpoint is not loopback TLS: ${ready.endpoint}`);
    }
    if (ready.tls?.client_cert_required !== true) throw new Error("listener did not require a client certificate");
    if (ready.policy?.mode !== "enforce") throw new Error(`policy mode is ${ready.policy?.mode}, expected enforce`);

    const healthClient = await connectClient(realm, ready.endpoint);
    const hello = healthClient.hello ?? {};
    healthClient.close();
    const health = {
      at: nowIso(),
      endpoint: ready.endpoint,
      hello,
      client_cert_required: ready.tls?.client_cert_required === true,
      policy_mode: ready.policy?.mode ?? null,
      quota_mode: ready.quota?.mode ?? null,
      capabilities: hello.capabilities ?? [],
      ready_pid: ready.pid,
    };
    writeJson(path.join(evidenceDir, "health.json"), health);
    event("broker.health", { realm: hello.realm, capabilities: health.capabilities });
    if (hello.realm !== REALM || !(hello.capabilities ?? []).includes("policy/1")) {
      throw new Error(`unexpected hello: realm=${hello.realm} capabilities=${JSON.stringify(hello.capabilities)}`);
    }

    journal = new JournalCounter(realm.dirs.broker);
    journal.scan();
    sampler = startOsSampler({
      pid: ctx.broker.pid,
      intervalMs: profile.sample_ms,
      onSample: () => {},
      onError: (err) => noteError(err),
    });
    const firstSample = await waitForSampler(sampler, 8000);
    if (firstSample === null) throw new Error("process sampler produced no sample");
    writeCurrent("running");
    sampleTimer = setInterval(sampleTick, profile.sample_ms);
    sampleTick();

    ctx.clients = await connectWorkers(ctx, profile.connections);
    event("clients.connected", { connections: ctx.clients.length });

    pacer = new Pacer({ planned: profile.planned_messages, rate: profile.rate_per_s, connections: profile.connections, origin: 0 });
    workersAlive = profile.connections;
    loadStart = monotonicMs();
    pacer.origin = loadStart;
    event("load.start", { planned: profile.planned_messages, rate: profile.rate_per_s, warmup_ms: profile.warmup_ms });

    const workers = ctx.clients.map((_, slot) => worker(slot));
    const loadPromise = Promise.allSettled(workers);

    const restartSchedule = profile.restart_times_ms ?? [];
    const restartLoop = (async () => {
      for (let index = 0; index < restartSchedule.length; index += 1) {
        // Wait in one-second slices so an abort never leaves a multi-hour timer behind:
        // a pending `sleep(3600000)` keeps the process alive long after its report.
        const target = loadStart + restartSchedule[index];
        let aborted = false;
        while (monotonicMs() < target) {
          if (stopReason !== null || phasesClosed) {
            aborted = true;
            break;
          }
          await sleep(Math.min(1000, target - monotonicMs()));
        }
        if (aborted || stopReason !== null || phasesClosed) return;
        try {
          const value = await performRestart(index + 1);
          restarts.push(value);
          restartResult = value;
        } catch (err) {
          restartError = err;
          restartInProgress = false;
          noteError(err);
          pacer.stop();
          return;
        }
      }
    })();

    const watchdog = new Promise((resolve) => {
      const limit = profile.load_ms * 2 + 30 * 60_000;
      watchdogTimer = setTimeout(() => {
        watchdogTimer = null;
        resolve("watchdog");
      }, limit);
    });

    const outcome = await Promise.race([
      Promise.all([loadPromise, restartLoop]).then(() => "done"),
      abortSignal.then(() => "abort"),
      watchdog,
    ]);
    loadEndMono = monotonicMs();
    if (outcome === "watchdog") {
      requestAbort("watchdog");
      event("abort.watchdog", { load_ms: Math.round(loadEndMono - loadStart) });
    }
    if (outcome === "abort") event("abort.stop", { reason: stopReason });
    phasesClosed = true;
    pacer.stop();
    await loadPromise;
    await restartLoop;
    if (restartError !== null && stopReason === null) throw restartError;
    event("load.end", {
      sent: ctx.counters.sent,
      accepted: ctx.counters.accepted,
      skipped: ctx.counters.skipped,
      reason: outcome,
      elapsed_ms: Math.round(loadEndMono - loadStart),
    });

    closeClients();
    clearInterval(sampleTimer);
    sampleTimer = null;
    sampleTick(); // last sample while the broker is still up
    sampler?.stop();
    sampler = null;

    const stopped = await closeBroker(ctx.broker);
    ctx.broker = null;
    event("broker.stopped", stopped);
    if (!stopped.stopped) throw new Error(`broker ${stopped.pid} did not stop after the load`);
    const recordsBeforeFinal = fullScan(realm.dirs.broker).records;

    // Post-run dry-run while the directory is quiescent, before the final reopen: it is
    // the plan the final open's `apply_on_open` (when retention is bounded) will carry
    // out, so every apply in the run has a preceding dry-run and a projection check.
    maintenancePost = runDryRun(ctx, "post");
    writeJson(path.join(evidenceDir, "retention-post.json"), maintenancePost);
    event("maintenance.post", {
      ok: maintenancePost.ok,
      changes: maintenancePost.changes.length,
      over_cap: maintenancePost.plan?.over_cap ?? null,
      deletes: maintenancePost.plan?.deletes ?? null,
    });
    if (!maintenancePost.ok) throw new Error(`post-run retention dry-run failed: ${maintenancePost.errors.join("; ")}`);
    const projectedFinal = maintenancePost.plan?.totals?.projected_records ?? null;

    // Final reopen: the strongest durability check — the broker recounts the journal
    // from disk and reports recovery facts, applying the capped retention if enabled.
    ctx.broker = startBroker(realm);
    const reopenReady = await awaitReady(ctx.broker);
    writeJson(path.join(evidenceDir, "ready-final-reopen.json"), reopenReady);
    finalReopen = {
      at: nowIso(),
      ok: true,
      records: reopenReady.journal?.records ?? null,
      records_before: recordsBeforeFinal,
      projected: projectedFinal,
      truncated_bytes: reopenReady.journal?.truncated_bytes ?? null,
      rotation_error: reopenReady.journal?.rotation_error ?? null,
      retention: reopenReady.journal?.retention ?? null,
      segments: reopenReady.journal?.segments?.length ?? null,
      pid: reopenReady.pid,
    };
    if (profile.retention.enabled && projectedFinal !== null) {
      if (finalReopen.records !== projectedFinal) {
        throw new Error(`final reopen has ${finalReopen.records} records, the post dry-run projected ${projectedFinal}`);
      }
      const deletedFinal = recordsBeforeFinal - finalReopen.records;
      deletedTotal += deletedFinal;
      retainedAtOpenMax = Math.max(retainedAtOpenMax, finalReopen.records);
      finalReopen.deleted = deletedFinal;
      const invariantOk = finalReopen.records + deletedTotal === ctx.counters.accepted;
      retentionInvariantOk = retentionInvariantOk && invariantOk;
      if (!invariantOk) {
        throw new Error(
          `final reopen: retention accounting mismatch: retained ${finalReopen.records} + deleted ${deletedTotal} != accepted ${ctx.counters.accepted}`
        );
      }
      event("retention.applied", { cycle: "final", deleted: deletedFinal, deleted_total: deletedTotal, retained: finalReopen.records });
    }
    event("broker.final_reopen", { records: finalReopen.records, truncated_bytes: finalReopen.truncated_bytes });
    const reopenStop = await closeBroker(ctx.broker);
    ctx.broker = null;
    finalReopen.stop_ms = reopenStop.stop_ms;
    writeJson(path.join(evidenceDir, "final-reopen.json"), finalReopen);

    applyCopy = applyOnCopy(ctx);
    writeJson(path.join(evidenceDir, "apply-copy.json"), applyCopy);
    event("maintenance.apply_copy", {
      ok: applyCopy.ok,
      deleted: applyCopy.deleted,
      compacted: applyCopy.compacted,
      records_after: applyCopy.records_after,
      projected: applyCopy.projected_records,
    });
    writeCurrent("finished");
  } catch (err) {
    fatal = err;
    requestAbort(stopReason ?? "error");
    noteError(err);
    event("run.error", { code: err?.code ?? null, message: String(err?.message ?? err).slice(0, 400) });
  } finally {
    if (watchdogTimer !== null) clearTimeout(watchdogTimer);
    try {
      pacer?.stop();
    } catch {
      // ignore
    }
    closeClients();
    try {
      sampler?.stop();
    } catch {
      // ignore
    }
    if (sampleTimer !== null) clearInterval(sampleTimer);
    if (ctx.broker !== null) {
      const stopped = await closeBroker(ctx.broker);
      ctx.broker = null;
      event("broker.stopped", { ...stopped, phase: "cleanup" });
    }
    try {
      fs.rmSync(path.join(runDir, ".stop-request"), { force: true });
    } catch {
      // ignore
    }
    process.removeListener("SIGINT", onSigint);
  }

  // ------------------------------------------------------------ assemble
  const incrementalEnd = journal?.scan() ?? null;
  const fullEnd = journal === null ? null : fullScan(realm.dirs.broker);
  const endScan =
    fullEnd === null
      ? null
      : { ...fullEnd, rescans: incrementalEnd?.rescans ?? 0, rotations: incrementalEnd?.rotations ?? 0 };
  const measuredStartMs = profile.warmup_ms;
  const measuredEndMs = loadEndMono === null || loadStart === null ? null : loadEndMono - loadStart;

  const allLatencies = [];
  const warmupLatencies = [];
  const measuredLatencies = [];
  const lateness = [];
  for (let index = 0; index < ackCount; index += 1) {
    const state = ackState[index];
    if (state === ACK_SKIPPED || state === ACK_ERROR) {
      if (state === ACK_ERROR) lateness.push(ackLateness[index]);
      continue;
    }
    allLatencies.push(ackLatency[index]);
    lateness.push(ackLateness[index]);
    if (ackAt[index] >= measuredStartMs) measuredLatencies.push(ackLatency[index]);
    else warmupLatencies.push(ackLatency[index]);
  }
  const latencySummary = {
    all: summarize(allLatencies),
    warmup: summarize(warmupLatencies),
    measured: summarize(measuredLatencies),
  };

  // Raw acks: f64 latency, u8 state, f64 send offset — exact percentiles are re-derivable.
  const ackHeader = Buffer.from(
    JSON.stringify({
      schema: "mf-soak-acks/1",
      count: ackCount,
      layout: ["f64 latency_ms", "u8 state", "f64 sent_at_ms"],
      state: { 0: "accepted", 1: "duplicate", 2: "rejected", 3: "skipped", 4: "transport-error" },
      note: "index == ticket index; only slots below count were dispatched",
    })
  );
  const headerLength = Buffer.alloc(4);
  headerLength.writeUInt32LE(ackHeader.length, 0);
  const latencyView = ackLatency.subarray(0, ackCount);
  const atView = ackAt.subarray(0, ackCount);
  fs.writeFileSync(
    acksFile,
    Buffer.concat([
      headerLength,
      ackHeader,
      Buffer.from(latencyView.buffer, latencyView.byteOffset, ackCount * 8),
      Buffer.from(ackState.subarray(0, ackCount)),
      Buffer.from(atView.buffer, atView.byteOffset, ackCount * 8),
    ])
  );
  writeJson(path.join(evidenceDir, "acks.json"), { ...latencySummary, dispatch: summarize(lateness), count: ackCount });

  const memorySamples = ctx.samples
    .filter((sample) => sample.os?.alive === true && Number.isFinite(sample.os?.rss_bytes))
    .map((sample) => ({
      load_ms: sample.load_ms ?? 0,
      rss: sample.os.rss_bytes,
      records: sample.journal?.records ?? 0,
      cpu: Number.isFinite(sample.os.cpu_seconds) ? sample.os.cpu_seconds : null,
    }));
  const afterWarmup = memorySamples.filter((sample) => sample.load_ms >= profile.warmup_ms);
  const warmupSample = afterWarmup[0] ?? memorySamples[0] ?? null;
  const endSample = memorySamples[memorySamples.length - 1] ?? null;
  const peakSample = afterWarmup.reduce((best, sample) => (sample.rss > (best?.rss ?? 0) ? sample : best), null);
  let slope = null;
  if (afterWarmup.length >= 3) {
    const xs = afterWarmup.map((sample) => sample.records);
    const ys = afterWarmup.map((sample) => sample.rss);
    const meanX = xs.reduce((a, b) => a + b, 0) / xs.length;
    const meanY = ys.reduce((a, b) => a + b, 0) / ys.length;
    let numerator = 0;
    let denominator = 0;
    for (let index = 0; index < xs.length; index += 1) {
      numerator += (xs[index] - meanX) * (ys[index] - meanY);
      denominator += (xs[index] - meanX) ** 2;
    }
    slope = denominator === 0 ? null : Number((numerator / denominator).toFixed(1));
  }
  const cpuSamples = memorySamples.filter((sample) => sample.cpu !== null);
  const cpuDeltas = [];
  for (let index = 1; index < cpuSamples.length; index += 1) {
    const deltaCpu = cpuSamples[index].cpu - cpuSamples[index - 1].cpu;
    const deltaMs = cpuSamples[index].load_ms - cpuSamples[index - 1].load_ms;
    if (deltaMs > 0 && deltaCpu >= 0) cpuDeltas.push((deltaCpu / (deltaMs / 1000)) * 100);
  }
  const lastSample = ctx.samples[ctx.samples.length - 1];
  const memory = {
    samples: memorySamples.length,
    last_sample_ms:
      lastSample?.load_ms === null || lastSample?.load_ms === undefined || measuredEndMs === null
        ? null
        : Math.max(0, measuredEndMs - lastSample.load_ms),
    warmup_rss_bytes: warmupSample?.rss ?? null,
    end_rss_bytes: endSample?.rss ?? null,
    peak_rss_bytes: peakSample?.rss ?? null,
    growth_pct:
      warmupSample === null || endSample === null || warmupSample.rss === 0
        ? null
        : Number((((endSample.rss - warmupSample.rss) / warmupSample.rss) * 100).toFixed(2)),
    peak_growth_pct:
      warmupSample === null || peakSample === null || warmupSample.rss === 0
        ? null
        : Number((((peakSample.rss - warmupSample.rss) / warmupSample.rss) * 100).toFixed(2)),
    bytes_per_record_slope: slope,
    cpu_seconds: cpuSamples.length === 0 ? null : Number((cpuSamples[cpuSamples.length - 1].cpu - cpuSamples[0].cpu).toFixed(1)),
    cpu_pct_avg: cpuDeltas.length === 0 ? null : Number((cpuDeltas.reduce((a, b) => a + b, 0) / cpuDeltas.length).toFixed(1)),
    cpu_pct_peak: cpuDeltas.length === 0 ? null : Number(Math.max(...cpuDeltas).toFixed(1)),
    sample_cadence_ms: profile.sample_ms,
  };

  const diskSamples = ctx.samples.map((sample) => sample.disk_free_bytes).filter((value) => Number.isFinite(value));
  const disk = {
    initial_free_bytes: preflight.free_bytes,
    min_free_bytes: diskSamples.length === 0 ? null : Math.min(...diskSamples),
    reserve_bytes: profile.disk_reserve_bytes,
    over_cap: maintenancePost?.plan?.over_cap ?? null,
  };

  const observedBpr = endScan?.records ? Number((endScan.bytes / endScan.records).toFixed(2)) : null;
  const journalResult = {
    start: { records: 0, bytes: 0 },
    end: endScan === null ? null : { records: endScan.records, bytes: endScan.bytes, segments: endScan.segments, rescans: endScan.rescans, rotations: endScan.rotations },
    observed: {
      bytes_per_record: observedBpr,
      delta_pct:
        observedBpr === null
          ? null
          : Number((((observedBpr - profile.bytes_per_record_model) / profile.bytes_per_record_model) * 100).toFixed(3)),
      expected_bytes: profile.expected_journal_bytes,
      expected_records: profile.expected_records,
    },
    truncated_bytes: finalReopen?.truncated_bytes ?? restartResult?.journal_at_restart?.truncated_bytes ?? null,
    rotation_error: finalReopen?.rotation_error ?? restartResult?.journal_at_restart?.rotation_error ?? null,
    reopen: finalReopen,
  };

  const pausedMs = pacer?.pauseTotalMs ?? 0;
  const measuredSpan =
    ackCount === 0
      ? 0
      : Math.max(profile.interval_ms, (ackAt[ackCount - 1] ?? 0) - (ackAt[0] ?? 0) + profile.interval_ms) - pausedMs;
  const load = {
    planned: profile.planned_messages,
    sent: ctx.counters.sent,
    skipped: ctx.counters.skipped,
    accepted: ctx.counters.accepted,
    duplicate: ctx.counters.duplicate,
    rejected: ctx.counters.rejected,
    by_code: ctx.rejectedByCode,
    achieved_rate_per_s: measuredSpan > 0 ? Number(((ctx.counters.sent / measuredSpan) * 1000).toFixed(2)) : null,
    dispatch: summarize(lateness),
    errors: {
      total: ctx.errors.length,
      retryable: ctx.errors.filter((error) => RETRYABLE_ERRORS.has(error.code)).length,
      unexpected: ctx.errors.filter((error) => error.unexpected === true),
      classified: ctx.errors.every((error) => typeof error.code === "string" && error.code.length > 0),
      list: ctx.errors.slice(0, 200),
    },
  };

  const restartSchedule = profile.restart_times_ms ?? [];
  const maxOf = (values) => (values.length === 0 ? null : Math.max(...values));
  const restart =
    restartSchedule.length === 0
      ? {
          enabled: false,
          ready: false,
          count: 0,
          note: profile.restart === "midpoint" ? "no restart scheduled" : "disabled by --restart off",
        }
      : restarts.length === 0
        ? { enabled: true, ready: false, count: 0, note: "restart did not run" }
        : {
            enabled: true,
            ready: restarts.every((item) => item.ready === true),
            count: restarts.length,
            scheduled: restartSchedule.length,
            ready_ms: maxOf(restarts.map((item) => item.ready_ms)),
            stop_ms: maxOf(restarts.map((item) => item.stop_ms)),
            start_ms: maxOf(restarts.map((item) => item.start_ms)),
            pause_ms: restarts.reduce((total, item) => total + (item.pause_ms ?? 0), 0),
            records_before: restarts[0].records_before,
            records_after: restarts[restarts.length - 1].records_after,
            deleted_total: deletedTotal,
            dedup: restarts[restarts.length - 1].dedup,
            journal_at_restart: restarts[restarts.length - 1].journal_at_restart,
            list: restarts.map((item) => ({
              cycle: item.cycle,
              reason: item.reason,
              stop_ms: item.stop_ms,
              start_ms: item.start_ms,
              ready_ms: item.ready_ms,
              pause_ms: Math.round(item.pause_ms ?? 0),
              records_before: item.records_before,
              records_after: item.records_after,
              deleted: item.deleted,
              projected: item.projected,
              dedup_state: item.dedup?.state ?? null,
              journal_unchanged: item.dedup?.journal_unchanged ?? null,
            })),
          };

  const retention = {
    enabled: profile.retention.enabled,
    cap_records: profile.retention.cap_records,
    cap_bytes: profile.retention.cap_bytes,
    segment_bytes: profile.retention.segment_bytes,
    every_minutes: profile.retention.every_minutes,
    apply_on_open: profile.retention.apply_on_open,
    cycles: restarts.filter((item) => item.reason === "retention").length,
    deleted_total: deletedTotal,
    segment_records: profile.retention.segment_records,
    effective_cap_records: profile.retention.effective_cap_records,
    retained_at_open_max: retainedAtOpenMax,
    invariant_ok: retentionInvariantOk,
    invariant: "retained records + deleted records == accepted acks",
  };

  if (restarts.length > 0) {
    writeJson(path.join(evidenceDir, "restarts.json"), {
      schema: "mf-soak-restarts/1",
      run_id: runId,
      scheduled: restartSchedule,
      restarts: restarts.map((item) => ({
        cycle: item.cycle,
        reason: item.reason,
        stop_ms: item.stop_ms,
        start_ms: item.start_ms,
        ready_ms: item.ready_ms,
        pause_ms: item.pause_ms,
        records_before: item.records_before,
        records_after: item.records_after,
        deleted: item.deleted,
        projected: item.projected,
        dedup: item.dedup,
      })),
    });
  }

  const result = {
    schema: "mf-soak-report/1",
    tool: TOOL,
    run_id: runId,
    label: options.label ?? null,
    status: "running",
    aborted: stopReason !== null,
    stop_reason: stopReason,
    fatal: fatal === null ? null : { code: fatal.code ?? null, message: String(fatal.message).slice(0, 800) },
    started_at: ctx.startedAt,
    finished_at: nowIso(),
    evidence_dir: evidenceDir,
    run_dir: runDir,
    root,
    realm: REALM,
    environment: {
      host: os.hostname(),
      platform: os.platform(),
      release: os.release(),
      arch: os.arch(),
      cpu: os.cpus()[0]?.model ?? "unknown",
      cpu_count: os.cpus().length,
      total_mem_gb: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
      free_mem_gb: Number((os.freemem() / 1024 ** 3).toFixed(2)),
      node: process.version,
      git: gitFacts(),
    },
    profile: { ...profile, realm: REALM, journal_policy: realm.journal_policy.document },
    deviations_from_gate_profile: deviationsFromGateProfile(profile),
    windows: {
      warmup: {
        from: new Date(ctx.wallStart).toISOString(),
        to: new Date(ctx.wallStart + profile.warmup_ms).toISOString(),
        ms: profile.warmup_ms,
      },
      measured: {
        from: new Date(ctx.wallStart + profile.warmup_ms).toISOString(),
        to: new Date(ctx.wallStart + (measuredEndMs ?? 0)).toISOString(),
        ms: measuredEndMs === null ? null : Math.max(0, measuredEndMs - profile.warmup_ms),
      },
    },
    loopback: {
      endpoints: ctx.endpoints,
      endpoint: ctx.endpoints[0] ?? null,
      endpoint_ok: ctx.endpoints.length > 0 && ctx.endpoints.every((value) => /^tls:\/\/127\.0\.0\.1:\d+$/.test(value ?? "")),
    },
    load,
    latency: latencySummary,
    journal: journalResult,
    restart,
    retention,
    final_reopen: finalReopen,
    maintenance: { pre: maintenancePre, post: maintenancePost, apply_copy: applyCopy },
    memory,
    disk,
    errors: ctx.errors,
    timeline: ctx.timeline,
    samples_count: ctx.samples.length,
    limits: [
      "loopback test realm only (tls://127.0.0.1, random port); synthetic RIK/SAK/CA; quota off; policy enforce",
      "Node transport broker only; Go/Rust brokers are not exercised by this runner",
      "the client is this runner process on the same host as the broker: ack latency includes local scheduling, not a network path",
      "no production broker, live mailbox, DSH state, production service port or production key was read or touched",
      "no spec/ file and no wire/protocol semantic changed; the journal is internal state",
      "no git push",
    ],
  };

  const evaluation = evaluateGates({
    profile: result.profile,
    load,
    latency: latencySummary,
    journal: journalResult,
    restart,
    retention,
    finalReopen,
    maintenance: { pre: maintenancePre, post: maintenancePost, apply_copy: applyCopy },
    memory,
    disk,
    loopback: result.loopback,
  });
  result.gates = evaluation.gates;
  result.failures = evaluation.failures;
  if (stopReason !== null || fatal !== null) {
    result.status = fatal !== null ? "error" : "aborted";
  } else {
    result.status = evaluation.status;
  }

  result.evidence_files = listFiles(evidenceDir)
    .filter((file) => !["report.md", "report.json", "MANIFEST.md"].includes(path.basename(file)))
    .map((file) => {
      const stat = fs.statSync(file);
      return {
        name: path.relative(evidenceDir, file).split(path.sep).join("/"),
        bytes: stat.size,
        sha256: sha256File(file),
      };
    });
  writeJson(path.join(evidenceDir, "report.json"), result);
  writeText(path.join(evidenceDir, "report.md"), renderMarkdown(result));
  result.manifest = writeManifest(evidenceDir, {
    runId,
    generatedAt: result.finished_at,
    notes: ["MANIFEST.md is generated last; it hashes every file written before it, including report.json and report.md."],
  });
  writeCurrent(result.status);

  const summary = {
    ok: result.status === "pass",
    run_id: runId,
    status: result.status,
    evidence_dir: evidenceDir,
    run_dir: runDir,
    gates: {
      total: result.gates.length,
      pass: result.gates.filter((gate) => gate.status === "pass").length,
      fail: result.failures.length,
    },
    failed: result.failures.map((gate) => gate.id),
    accepted: result.load.accepted,
    journal_records: result.journal.end?.records ?? null,
    p95_ms: result.latency.measured?.p95_ms ?? null,
    p99_ms: result.latency.measured?.p99_ms ?? null,
    rss_growth_pct: result.memory.growth_pct,
    restart_ready_ms: result.restart?.ready_ms ?? null,
  };
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  return { exitCode: result.status === "pass" ? 0 : 1, result };
}

// ---------------------------------------------------------------- commands

function readCurrent(root) {
  const file = path.join(root, "current.json");
  if (!fs.existsSync(file)) return null;
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return null;
  }
}

function commandStatus(options) {
  const root = options.root ?? defaultRoot();
  const current = readCurrent(root);
  if (current === null) {
    process.stdout.write(`${JSON.stringify({ ok: true, root, run: null }, null, 2)}\n`);
    return 0;
  }
  const reportFile = path.join(current.evidence_dir ?? "", "report.json");
  let report = null;
  if (fs.existsSync(reportFile)) {
    try {
      report = JSON.parse(fs.readFileSync(reportFile, "utf8"));
    } catch {
      report = null;
    }
  }
  process.stdout.write(
    `${JSON.stringify(
      {
        ok: true,
        root,
        run_id: current.run_id,
        run_dir: current.run_dir,
        evidence_dir: current.evidence_dir,
        status: report?.status ?? current.status ?? "unknown",
        runner_pid: current.runner_pid ?? null,
        broker_pid: current.broker_pid ?? null,
        broker_alive: pidAlive(current.broker_pid ?? 0),
        runner_alive: pidAlive(current.runner_pid ?? 0),
        started_at: current.started_at ?? null,
        finished_at: report?.finished_at ?? null,
        failed_gates: report?.failures?.map((gate) => gate.id) ?? null,
      },
      null,
      2
    )}\n`
  );
  return 0;
}

function commandStop(options) {
  const root = options.root ?? defaultRoot();
  const current = readCurrent(root);
  if (current === null) {
    process.stdout.write(`${JSON.stringify({ ok: true, root, already_stopped: true }, null, 2)}\n`);
    return 0;
  }
  let requested = false;
  if (current.run_dir && fs.existsSync(current.run_dir)) {
    writeText(path.join(current.run_dir, ".stop-request"), `${nowIso()} stop requested by operator\n`);
    requested = true;
  }
  process.stdout.write(
    `${JSON.stringify(
      {
        ok: true,
        root,
        run_id: current.run_id,
        stop_requested: requested,
        runner_pid: current.runner_pid ?? null,
        broker_pid: current.broker_pid ?? null,
        runner_alive: pidAlive(current.runner_pid ?? 0),
        note: requested
          ? "the runner stops at the next sample tick and writes a partial report"
          : "run directory is gone; nothing to stop gracefully",
      },
      null,
      2
    )}\n`
  );
  return 0;
}

async function main() {
  let options;
  try {
    options = parseCli(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`${err.code ?? "E_USAGE"}: ${err.message}\n\n${USAGE}\n`);
    return 2;
  }
  if (options.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (options.command === "status") return commandStatus(options);
  if (options.command === "stop") return commandStop(options);

  try {
    const { exitCode } = await runSoak(options);
    return exitCode;
  } catch (err) {
    if (err instanceof UsageError) process.stderr.write(`${err.code}: ${err.message}\n`);
    else process.stderr.write(`soak failed: ${err?.stack ?? err?.message ?? err}\n`);
    return err instanceof UsageError ? 2 : 1;
  }
}

main().then((code) => {
  process.exitCode = typeof code === "number" ? code : process.exitCode;
});
