// Soak profile: CLI parsing, defaults and the derived numbers the runner needs.
//
// The profile is the M5.1 gate run (docs/ops/metrics-slo-capacity-20261214.md §5.1)
// unless a flag overrides it. Every derived value that ends up in a gate or in the
// journal-size preflight is computed here so the report and the tests share one
// definition. Nothing in this module touches the filesystem except the repo-boundary
// check for --root / --evidence.

import path from "node:path";
import { fileURLToPath } from "node:url";

export const SOAK_TOOL = "mf-soak/1";
export const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

// M5.1 §5.1 gate profile.
export const DEFAULT_WARMUP_MINUTES = 5;
export const DEFAULT_DURATION_MINUTES = 30;
export const DEFAULT_RATE = 100;
export const DEFAULT_CONNECTIONS = 100;
export const DEFAULT_BODY_BYTES = 1024;
export const DEFAULT_SAMPLE_MS = 10_000;
export const DEFAULT_RESTART = "midpoint";

// Measured record wrapper constant (bytes per record minus body).
//
// Two corpora, two constants. M5.1 §4.1 measured 1,521 B on the L3 fixture corpus.
// The soak runs the win-a-test envelope, which is 161 B larger (headers, ext,
// reply_to and a base64 SAK certificate). Three independent soak runs measured
// 2,706.65 / 2,706.73 / 2,707.47 B/record at a 1,024 B body, so the owner
// re-baselined the constant for this corpus to 1,683 + body (2,707 at 1 KiB) on
// 2026-12-14 (decision A+B+C). The L3 constant is kept for the frozen §4.1 table.
export const BYTES_PER_RECORD_CONSTANT_L3_FIXTURE = 1521;
export const BYTES_PER_RECORD_CONSTANT_WIN_A_TEST = 1683;
export const BYTES_PER_RECORD_CONSTANT = BYTES_PER_RECORD_CONSTANT_WIN_A_TEST;
// transport limits (packages/core/impl/node/src/transport/limits.mjs)
export const MAX_BODY_BYTES = 65_536;
export const MAX_ENVELOPE_BYTES = 262_144;
// journal policy bounds (journal-policy.mjs)
export const MIN_SEGMENT_MAX_BYTES = 1024;
export const MAX_SEGMENT_MAX_BYTES = 1024 ** 3;
export const MAX_TOTAL_BYTES = 1024 ** 4;
export const MIN_TOTAL_BYTES = 1024; // journal-policy.mjs lower bound

export const MIB = 1024 * 1024;
export const GIB = 1024 * MIB;
export const MAX_MINUTES = 72 * 60;

// Estimates used only for the preflight warning: the Node journal keeps every
// parsed record (and its serialised line) in memory, so broker RSS is roughly
// linear in retained records. Measured on the pilot run of 2026-12-14 06:33 +08:
// 8,922 records / 166 MiB growth (≈18.6 KiB/record steady state) and a reopened
// journal of 9,000 records reaching 717 MiB (≈55 KiB/record of transient parse
// cost that V8 does not return). The report replaces both with measurements.
export const ESTIMATED_OVERHEAD_BYTES_PER_RECORD = 750;
export const ESTIMATED_REOPEN_OVERHEAD_BYTES_PER_RECORD = 800;

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "UsageError";
    this.code = "E_USAGE";
  }
}

export const USAGE = `M5.2a soak runner (${SOAK_TOOL})

  node scripts/soak/soak.mjs run [options]
  node scripts/soak/soak.mjs status [--root <dir>]
  node scripts/soak/soak.mjs stop   [--root <dir>]

Run options (defaults are the M5.1 gate profile, so the bare command is a 30 min smoke):
  --minutes <n>            measured duration, minutes (default ${DEFAULT_DURATION_MINUTES})
  --hours <n>              measured duration, hours (overrides --minutes)
  --warmup-min <n>         warmup before the measured window (default ${DEFAULT_WARMUP_MINUTES})
  --rate <msgs/s>          fixed client-paced offered rate (default ${DEFAULT_RATE})
  --connections <n>        concurrent mTLS sockets (default ${DEFAULT_CONNECTIONS})
  --body-bytes <n>         body size, 0..65536 (default ${DEFAULT_BODY_BYTES})
  --sample-ms <n>          OS/journal sample cadence (default ${DEFAULT_SAMPLE_MS})
  --restart <midpoint|off> restart-in-place at the measured midpoint (default ${DEFAULT_RESTART})
  --retention-cap-records <n>  bounded retention: keep at most n records (0 = off, default 0).
                              Enables apply_on_open and a restart every --restart-every-min
                              minutes, each preceded by the read-only dry-run
  --restart-every-min <n>      restart (and retention apply) cadence when retention is on
                              (default 60)
  --root <dir>             runtime root (default <user-profile>\\AppData\\Local\\mf-soak)
  --evidence <dir>         evidence dir (default <user-profile>\\obs\\evidence\\<run-id>)
  --label <text>           free-text label recorded in the report
  --dry-run                resolve the profile and print it, then exit

Safety: loopback test realm only (tls://127.0.0.1), synthetic keys, no production
state, no spec/protocol change, no git push.`;

function valueOf(argv, index, name) {
  const next = argv[index + 1];
  if (next === undefined || next.startsWith("--")) throw new UsageError(`${name} requires a value`);
  return next;
}

function integer(raw, name, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  if (!/^\d+$/.test(raw)) throw new UsageError(`${name} must be a non-negative integer`);
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new UsageError(`${name} must be between ${min} and ${max}`);
  }
  return parsed;
}

function decimal(raw, name) {
  if (!/^\d+(?:\.\d+)?$/.test(raw)) throw new UsageError(`${name} must be a positive number`);
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed <= 0) throw new UsageError(`${name} must be a positive number`);
  return parsed;
}

export function isInsideRepo(candidate) {
  const relative = path.relative(REPO_ROOT, path.resolve(candidate));
  if (relative === "") return true;
  return !relative.startsWith("..") && !path.isAbsolute(relative);
}

export function parseCli(argv) {
  const options = {
    command: "run",
    minutes: null,
    hours: null,
    warmupMinutes: DEFAULT_WARMUP_MINUTES,
    rate: DEFAULT_RATE,
    connections: DEFAULT_CONNECTIONS,
    bodyBytes: DEFAULT_BODY_BYTES,
    sampleMs: DEFAULT_SAMPLE_MS,
    restart: DEFAULT_RESTART,
    retentionCapRecords: 0,
    restartEveryMinutes: 60,
    root: null,
    evidence: null,
    label: null,
    dryRun: false,
    help: false,
  };
  if (argv.length === 0) return options;
  let index = 0;
  const first = argv[0];
  if (!first.startsWith("-")) {
    if (!["run", "status", "stop"].includes(first)) throw new UsageError(`unknown command: ${first}`);
    options.command = first;
    index = 1;
  }
  for (; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case "--minutes":
        options.minutes = decimal(valueOf(argv, index, arg), arg);
        index += 1;
        break;
      case "--hours":
        options.hours = decimal(valueOf(argv, index, arg), arg);
        index += 1;
        break;
      case "--warmup-min":
        options.warmupMinutes = decimal(valueOf(argv, index, arg), arg);
        index += 1;
        break;
      case "--rate":
        options.rate = integer(valueOf(argv, index, arg), arg, { min: 1, max: 100_000 });
        index += 1;
        break;
      case "--connections":
        options.connections = integer(valueOf(argv, index, arg), arg, { min: 1, max: 1000 });
        index += 1;
        break;
      case "--body-bytes":
        options.bodyBytes = integer(valueOf(argv, index, arg), arg, { min: 0, max: MAX_BODY_BYTES });
        index += 1;
        break;
      case "--sample-ms":
        options.sampleMs = integer(valueOf(argv, index, arg), arg, { min: 250, max: 600_000 });
        index += 1;
        break;
      case "--retention-cap-records":
        options.retentionCapRecords = integer(valueOf(argv, index, arg), arg, { min: 0, max: 100_000_000 });
        index += 1;
        break;
      case "--restart-every-min":
        options.restartEveryMinutes = decimal(valueOf(argv, index, arg), arg);
        index += 1;
        break;
      case "--restart": {
        const mode = valueOf(argv, index, arg);
        if (!["midpoint", "off"].includes(mode)) throw new UsageError("--restart must be midpoint or off");
        options.restart = mode;
        index += 1;
        break;
      }
      case "--root":
        options.root = path.resolve(valueOf(argv, index, arg));
        index += 1;
        break;
      case "--evidence":
        options.evidence = path.resolve(valueOf(argv, index, arg));
        index += 1;
        break;
      case "--label":
        options.label = valueOf(argv, index, arg);
        index += 1;
        break;
      case "--dry-run":
        options.dryRun = true;
        break;
      case "--help":
      case "-h":
        options.help = true;
        break;
      default:
        throw new UsageError(`unknown argument: ${arg}`);
    }
  }
  if (options.minutes !== null && options.hours !== null) {
    throw new UsageError("--minutes and --hours are mutually exclusive");
  }
  if (options.command !== "run" && argv.some((item) => item.startsWith("--") && item !== "--root")) {
    throw new UsageError(`${options.command} only accepts --root`);
  }
  return options;
}

function roundUpMiB(bytes) {
  return Math.ceil(bytes / MIB) * MIB;
}

export function durationMinutes(options) {
  if (options.hours !== null) return options.hours * 60;
  if (options.minutes !== null) return options.minutes;
  return DEFAULT_DURATION_MINUTES;
}

export function resolveProfile(options) {
  const minutes = durationMinutes(options);
  if (minutes <= 0) throw new UsageError("measured duration must be greater than zero");
  if (minutes > MAX_MINUTES) throw new UsageError(`measured duration must be at most ${MAX_MINUTES} minutes`);
  if (minutes < 0.05) throw new UsageError("measured duration must be at least 0.05 minutes (3 s)");
  if (options.warmupMinutes < 0) throw new UsageError("--warmup-min must not be negative");
  if (options.warmupMinutes > 120) throw new UsageError("--warmup-min must be at most 120");
  if (options.warmupMinutes === 0 && minutes < 1) {
    // a restart at the midpoint needs a measured window long enough to reach it
    if (options.restart === "midpoint" && minutes < 0.1) {
      throw new UsageError("a midpoint restart needs at least 0.1 measured minutes");
    }
  }

  const durationMs = Math.round(minutes * 60_000);
  const warmupMs = Math.round(options.warmupMinutes * 60_000);
  const loadMs = durationMs + warmupMs;
  const planned = Math.floor((options.rate * loadMs) / 1000);
  if (planned < 10) throw new UsageError("profile offers fewer than 10 messages; increase duration or rate");

  const bytesPerRecord = BYTES_PER_RECORD_CONSTANT + options.bodyBytes;
  // +2 covers the restart probe (fresh accepted record) and rounding.
  const expectedRecords = planned + 2;
  const expectedJournalBytes = expectedRecords * bytesPerRecord;

  // Bounded-retention profile (decision B, 2026-12-14): the retained window is capped
  // by records instead of by the run's growth, so a long run cannot grow the journal
  // without bound. `apply_on_open` makes the broker apply the cap at each scheduled
  // restart, and the runner runs the dry-run between stop and start so every apply has
  // a recorded plan and a projection check.
  const retentionCapRecords = options.retentionCapRecords;
  const retentionEnabled = retentionCapRecords > 0;
  // Exact bytes, no MiB floor: the cap is a record count, so a small test cap must
  // still be able to trigger deletion.
  const retentionCapBytes = retentionEnabled
    ? Math.min(MAX_TOTAL_BYTES, Math.max(MIN_TOTAL_BYTES, retentionCapRecords * bytesPerRecord))
    : 0;
  // One tenth of the cap, without MiB rounding: the segment must stay well below the
  // cap or the active file alone can exceed it and retention would never delete.
  const retentionSegmentBytes = retentionEnabled
    ? Math.max(MIN_SEGMENT_MAX_BYTES, Math.min(retentionCapBytes, Math.floor(retentionCapBytes / 10)))
    : 0;
  const retentionEveryMs = retentionEnabled ? Math.round(options.restartEveryMinutes * 60_000) : 0;
  if (retentionEnabled && retentionEveryMs < 3_000) {
    throw new UsageError("--restart-every-min must be at least 0.05 (3 s) when retention is enabled");
  }

  const journalCapBytes = retentionEnabled
    ? retentionCapBytes
    : Math.min(MAX_TOTAL_BYTES, Math.max(8 * MIB, roundUpMiB(2 * expectedJournalBytes)));
  const segmentTarget = retentionEnabled ? retentionSegmentBytes : Math.min(MAX_SEGMENT_MAX_BYTES, Math.max(MIN_SEGMENT_MAX_BYTES, Math.floor(journalCapBytes / 8)));
  const segmentMaxBytes = retentionEnabled
    ? retentionSegmentBytes
    : Math.max(MIN_SEGMENT_MAX_BYTES, Math.min(journalCapBytes, roundUpMiB(segmentTarget)));

  // Disk budget (M5.1 §4.3 shape, made exact for this runner). Without retention the
  // journal grows for the whole run; with retention it is bounded at the cap, plus one
  // cycle of overshoot (rate x period) before the next apply.
  const overshootBytes = retentionEnabled ? Math.ceil((options.rate * retentionEveryMs) / 1000) * bytesPerRecord : 0;
  const applyCopyBytes = retentionEnabled ? journalCapBytes : expectedJournalBytes;
  const reserveFloorBytes = Math.max(GIB, 2 * segmentMaxBytes);
  const diskRequiredBytes =
    journalCapBytes + overshootBytes + 2 * segmentMaxBytes + applyCopyBytes + reserveFloorBytes;

  // Retained records the broker can hold at any point: the cap plus one cycle of
  // overshoot when retention is on, or the whole run otherwise.
  const rssRecords = retentionEnabled
    ? retentionCapRecords + Math.ceil((options.rate * retentionEveryMs) / 1000)
    : expectedRecords;

  const restartTimes = [];
  if (retentionEnabled) {
    for (let at = warmupMs + retentionEveryMs; at <= loadMs; at += retentionEveryMs) restartTimes.push(at);
  } else if (options.restart === "midpoint") {
    restartTimes.push(warmupMs + Math.floor(durationMs / 2));
  }

  return {
    tool: SOAK_TOOL,
    warmup_minutes: options.warmupMinutes,
    duration_minutes: minutes,
    duration_ms: durationMs,
    warmup_ms: warmupMs,
    load_ms: loadMs,
    rate_per_s: options.rate,
    connections: options.connections,
    body_bytes: options.bodyBytes,
    sample_ms: options.sampleMs,
    restart: options.restart,
    restart_times_ms: restartTimes,
    planned_messages: planned,
    expected_records: expectedRecords,
    interval_ms: 1000 / options.rate,
    per_connection_interval_ms: (1000 * options.connections) / options.rate,
    bytes_per_record_model: bytesPerRecord,
    expected_journal_bytes: expectedJournalBytes,
    retention: {
      enabled: retentionEnabled,
      cap_records: retentionCapRecords,
      cap_bytes: retentionCapBytes,
      segment_bytes: retentionSegmentBytes,
      every_ms: retentionEveryMs,
      every_minutes: retentionEnabled ? options.restartEveryMinutes : null,
      overshoot_bytes: overshootBytes,
      segment_records: retentionEnabled ? Math.ceil(retentionSegmentBytes / bytesPerRecord) : 0,
      // the active file is never deleted, so the retained set can exceed the cap by it
      effective_cap_records: retentionEnabled
        ? retentionCapRecords + Math.ceil(retentionSegmentBytes / bytesPerRecord)
        : 0,
      apply_on_open: retentionEnabled,
    },
    journal_cap_bytes: journalCapBytes,
    segment_max_bytes: segmentMaxBytes,
    apply_copy_bytes: applyCopyBytes,
    disk_required_bytes: diskRequiredBytes,
    disk_reserve_bytes: reserveFloorBytes,
    estimated_broker_rss_bytes: rssRecords * ESTIMATED_OVERHEAD_BYTES_PER_RECORD,
    estimated_reopen_rss_bytes: rssRecords * (ESTIMATED_OVERHEAD_BYTES_PER_RECORD + ESTIMATED_REOPEN_OVERHEAD_BYTES_PER_RECORD),
    restart_at_ms: restartTimes.length > 0 ? restartTimes[0] : null,
    label: options.label ?? null,
  };
}

// M5.1 §5.1 gate profile, used to label a run that deviates from it.
export const GATE_PROFILE = Object.freeze({
  rate_per_s: 100,
  connections: 100,
  body_bytes: 1024,
  warmup_minutes: 5,
  duration_minutes: 30,
});

export function deviationsFromGateProfile(profile) {
  const deviations = [];
  for (const [key, expected] of Object.entries(GATE_PROFILE)) {
    const actual = profile[key];
    if (actual !== expected) deviations.push({ parameter: key, gate_profile: expected, actual });
  }
  return deviations;
}

// The journal policy file the broker is started with (M5.1 §5.1: age 1 day, cap
// sized to at least twice the run's growth, apply_on_open=false).
export function journalPolicyFor(profile) {
  return {
    v: 0,
    segment_max_bytes: profile.segment_max_bytes,
    retention: {
      max_age_days: 1,
      max_total_bytes: profile.journal_cap_bytes,
      apply_on_open: profile.retention?.enabled === true,
    },
  };
}

export function estimateRecordBytes(bodyBytes) {
  return BYTES_PER_RECORD_CONSTANT + bodyBytes;
}
