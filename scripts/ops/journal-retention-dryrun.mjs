#!/usr/bin/env node
// Safe, read-only preflight for transport-journal retention.
//
// The broker's maintenance command is dry-run by default, but an operator can
// still make a mistake (wrong directory, a future wrapper that adds the apply
// flag, a policy whose plan is not what was expected). This wrapper:
//
//   1. snapshots every file in the state directory (journal segments by
//      SHA-256, other files by name and size);
//   2. invokes `transport-journal-maintain` WITHOUT any apply flag;
//   3. requires the parsed report to be a dry run with an empty applied list;
//   4. snapshots the directory again and fails if anything changed;
//   5. writes the full plan plus both snapshots as one JSON document.
//
// It never deletes, rewrites or creates a file in the state directory. The
// output belongs outside the state directory; `--out` is refused otherwise.
//
// Usage:
//   node scripts/ops/journal-retention-dryrun.mjs --state-dir <dir>
//        [--state-dir <dir> ...] [--journal-policy <file>]
//        [--impl node|go|rust] [--bin <mf-broker>] [--node-entry <main.mjs>]
//        [--now <RFC3339 UTC>] [--timeout-ms <n>] [--require-enabled]
//        [--out <json-file>]
//
// Exit codes: 0 = every state directory passed; 1 = a safety gate failed;
// 2 = usage, configuration or invocation error (nothing was applied either).

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const TOOL = "journal-retention-dryrun/1";
const ROOT = path.resolve(import.meta.dirname, "..", "..");
const DEFAULT_NODE_ENTRY = path.join(ROOT, "packages", "core", "impl", "node", "src", "main.mjs");
const JOURNAL_FILE = "transport-journal.jsonl";
const JOURNAL_FILE_RE = /^transport-journal(?:\.(\d+))?\.jsonl$/;
const RFC3339_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const MAX_TIMEOUT_MS = 3_600_000;
const DEFAULT_TIMEOUT_MS = 300_000;

const USAGE = `journal retention dry-run preflight (${TOOL})

  node scripts/ops/journal-retention-dryrun.mjs --state-dir <dir> [options]

Required:
  --state-dir <dir>          transport state directory (repeatable)

Options:
  --journal-policy <file>    same strict policy file the broker uses
  --impl <node|go|rust>      implementation that owns the journal (default node)
  --bin <path>               mf-broker binary for go/rust
  --node-entry <path>        alternate Node main.mjs (default: this checkout)
  --now <RFC3339 UTC>        evidence clock passed through to the CLI
  --timeout-ms <n>           per-invocation timeout (1000..3600000)
  --require-enabled          fail when the policy reports no retention limits
  --out <json-file>          also write the result outside every state dir

This tool never applies retention. A state directory must be quiescent: stop
the broker before running it.`;

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "UsageError";
    this.code = "E_USAGE";
  }
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseArgs(argv) {
  const opts = {
    stateDirs: [],
    journalPolicy: null,
    impl: "node",
    bin: null,
    nodeEntry: DEFAULT_NODE_ENTRY,
    now: null,
    timeoutMs: DEFAULT_TIMEOUT_MS,
    requireEnabled: false,
    out: null,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    const value = () => {
      const next = argv[index + 1];
      if (next === undefined || next.startsWith("--")) throw new UsageError(`${arg} requires a value`);
      index += 1;
      return next;
    };
    switch (arg) {
      case "--state-dir":
        opts.stateDirs.push(path.resolve(value()));
        break;
      case "--journal-policy":
        opts.journalPolicy = path.resolve(value());
        break;
      case "--impl": {
        const impl = value();
        if (!["node", "go", "rust"].includes(impl)) {
          throw new UsageError("--impl must be node, go or rust");
        }
        opts.impl = impl;
        break;
      }
      case "--bin":
        opts.bin = path.resolve(value());
        break;
      case "--node-entry":
        opts.nodeEntry = path.resolve(value());
        break;
      case "--now": {
        const now = value();
        if (!RFC3339_UTC_RE.test(now) || Number.isNaN(Date.parse(now))) {
          throw new UsageError("--now must be a UTC RFC3339 timestamp, e.g. 2026-12-14T00:00:00.000Z");
        }
        opts.now = now;
        break;
      }
      case "--timeout-ms": {
        const raw = value();
        if (!/^\d+$/.test(raw)) throw new UsageError("--timeout-ms must be an integer");
        const timeout = Number(raw);
        if (timeout < 1000 || timeout > MAX_TIMEOUT_MS) {
          throw new UsageError(`--timeout-ms must be between 1000 and ${MAX_TIMEOUT_MS}`);
        }
        opts.timeoutMs = timeout;
        break;
      }
      case "--require-enabled":
        opts.requireEnabled = true;
        break;
      case "--out":
        opts.out = path.resolve(value());
        break;
      case "--help":
      case "-h":
        opts.help = true;
        break;
      default:
        throw new UsageError(`unknown argument: ${arg}`);
    }
  }
  if (opts.help) return opts;
  if (opts.stateDirs.length === 0) throw new UsageError("at least one --state-dir is required");
  for (const dir of opts.stateDirs) {
    if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
      throw new UsageError(`state directory does not exist or is not a directory: ${dir}`);
    }
  }
  if (opts.journalPolicy !== null && !fs.existsSync(opts.journalPolicy)) {
    throw new UsageError(`journal policy file does not exist: ${opts.journalPolicy}`);
  }
  if (opts.impl === "node") {
    if (opts.bin !== null) throw new UsageError("--bin is for go/rust; use --node-entry for the Node entry");
    if (!fs.existsSync(opts.nodeEntry)) {
      throw new UsageError(`Node entry does not exist: ${opts.nodeEntry}`);
    }
  } else {
    if (opts.bin === null) throw new UsageError(`--impl ${opts.impl} requires --bin <mf-broker>`);
    if (!fs.existsSync(opts.bin) || !fs.statSync(opts.bin).isFile()) {
      throw new UsageError(`broker binary does not exist: ${opts.bin}`);
    }
  }
  if (opts.out !== null) {
    for (const dir of opts.stateDirs) {
      if (isInside(opts.out, dir)) {
        throw new UsageError("--out must be outside every state directory");
      }
    }
  }
  return opts;
}

function isInside(candidate, dir) {
  const relative = path.relative(path.resolve(dir), path.resolve(candidate));
  if (relative === "") return true;
  if (relative.startsWith("..") || path.isAbsolute(relative)) return false;
  return true;
}

function sha256Bytes(value) {
  return crypto.createHash("sha256").update(value).digest("hex");
}

function sha256File(file) {
  const hash = crypto.createHash("sha256");
  const handle = fs.openSync(file, "r");
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  try {
    for (;;) {
      const read = fs.readSync(handle, buffer, 0, buffer.length, null);
      if (read === 0) break;
      hash.update(buffer.subarray(0, read));
    }
  } finally {
    fs.closeSync(handle);
  }
  return hash.digest("hex");
}

function snapshot(stateDir) {
  const entries = fs
    .readdirSync(stateDir, { withFileTypes: true })
    .filter((entry) => entry.isFile())
    .map((entry) => {
      const file = path.join(stateDir, entry.name);
      const stat = fs.statSync(file);
      const journal = JOURNAL_FILE_RE.test(entry.name);
      return {
        name: entry.name,
        bytes: stat.size,
        mtime_ms: Math.floor(stat.mtimeMs),
        journal,
        sha256: journal ? sha256File(file) : null,
      };
    })
    .sort((left, right) => left.name.localeCompare(right.name));
  const digest = `sha256:${sha256Bytes(JSON.stringify(entries))}`;
  const journalFiles = entries.filter((entry) => entry.journal);
  return {
    state_dir: stateDir,
    digest,
    files: entries,
    journal_files: journalFiles.length,
    journal_bytes: journalFiles.reduce((total, entry) => total + entry.bytes, 0),
  };
}

function incompleteJournalTail(stateDir) {
  const files = fs
    .readdirSync(stateDir, { withFileTypes: true })
    .filter((entry) => entry.isFile() && JOURNAL_FILE_RE.test(entry.name))
    .sort((left, right) => left.name.localeCompare(right.name));
  for (const entry of files) {
    const file = path.join(stateDir, entry.name);
    const stat = fs.statSync(file);
    if (stat.size === 0) continue;
    const handle = fs.openSync(file, "r");
    try {
      const last = Buffer.allocUnsafe(1);
      const read = fs.readSync(handle, last, 0, 1, stat.size - 1);
      if (read === 1 && last[0] !== 0x0a) {
        return { name: entry.name, active: entry.name === JOURNAL_FILE, bytes: stat.size };
      }
    } finally {
      fs.closeSync(handle);
    }
  }
  return null;
}

function incompleteTailError(tail) {
  if (tail.active) {
    return (
      `active journal has an incomplete trailing line (${tail.bytes} bytes). ` +
      "The CLI's open-time recovery would truncate it; this preflight refuses to trigger a write. " +
      "Start the broker once to perform the documented unacknowledged-tail recovery, stop it, then re-run."
    );
  }
  return (
    `sealed journal segment ${tail.name} has an incomplete trailing line. ` +
    "This is fail-closed damage and must not be cleaned; preserve the file and restore from backup or investigate."
  );
}

function diffSnapshots(before, after) {
  const changes = [];
  const beforeByName = new Map(before.files.map((entry) => [entry.name, entry]));
  const afterByName = new Map(after.files.map((entry) => [entry.name, entry]));
  for (const name of [...new Set([...beforeByName.keys(), ...afterByName.keys()])].sort()) {
    const left = beforeByName.get(name);
    const right = afterByName.get(name);
    if (left === undefined) {
      changes.push({ name, change: "created", bytes_after: right.bytes });
      continue;
    }
    if (right === undefined) {
      changes.push({ name, change: "removed", bytes_before: left.bytes });
      continue;
    }
    if (left.bytes !== right.bytes) {
      changes.push({ name, change: "size", bytes_before: left.bytes, bytes_after: right.bytes });
      continue;
    }
    if (left.journal && left.sha256 !== right.sha256) {
      changes.push({ name, change: "content", bytes_before: left.bytes, bytes_after: right.bytes });
      continue;
    }
    if (left.mtime_ms !== right.mtime_ms) {
      changes.push({
        name,
        change: "mtime",
        mtime_before: left.mtime_ms,
        mtime_after: right.mtime_ms,
      });
    }
  }
  return changes;
}

function cliCommand(opts, stateDir) {
  const args = ["transport-journal-maintain", "--state-dir", stateDir];
  if (opts.journalPolicy !== null) args.push("--journal-policy", opts.journalPolicy);
  if (opts.now !== null) args.push("--now", opts.now);
  if (opts.impl === "node") {
    return { command: process.execPath, args: [opts.nodeEntry, ...args], cwd: ROOT };
  }
  return { command: opts.bin, args, cwd: ROOT };
}

function parseCliJson(stdout) {
  const trimmed = stdout.trim();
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

function planStats(report) {
  const deletes = Array.isArray(report.deletes) ? report.deletes : [];
  const compactions = Array.isArray(report.compactions) ? report.compactions : [];
  const sum = (items, field) =>
    items.reduce((total, item) => total + (Number.isFinite(item[field]) ? item[field] : 0), 0);
  return {
    enabled: report.enabled === true,
    cutoff: typeof report.cutoff === "string" ? report.cutoff : null,
    totals: isObject(report.totals) ? report.totals : null,
    deletes: deletes.length,
    delete_bytes: sum(deletes, "bytes"),
    delete_records: sum(deletes, "records"),
    compactions: compactions.length,
    compaction_bytes_before: sum(compactions, "bytes_before"),
    compaction_bytes_after: sum(compactions, "bytes_after"),
    over_cap: report.over_cap === true,
    over_cap_bytes: Number.isFinite(report.over_cap_bytes) ? report.over_cap_bytes : 0,
  };
}

function evaluateReport(report, opts) {
  const errors = [];
  const warnings = [];
  if (!isObject(report)) {
    errors.push("maintenance command did not print a JSON report");
    return { errors, warnings };
  }
  if (report.ok !== true) errors.push("report.ok is not true");
  if (report.dry_run !== true) errors.push("report.dry_run is not true");
  if (!isObject(report.applied)) {
    errors.push("report.applied is missing");
  } else {
    for (const key of ["deleted", "compacted", "errors"]) {
      if (!Array.isArray(report.applied[key]) || report.applied[key].length > 0) {
        errors.push(`report.applied.${key} is missing or not empty`);
      }
    }
    if (report.applied.reloaded === true) errors.push("report.applied.reloaded is true");
  }

  const deletes = Array.isArray(report.deletes) ? report.deletes : [];
  const compactions = Array.isArray(report.compactions) ? report.compactions : [];
  if (deletes.some((entry) => isObject(entry) && entry.name === JOURNAL_FILE)) {
    errors.push("retention plan lists the active journal file for deletion");
  }
  const deleteNames = new Set(deletes.map((entry) => (isObject(entry) ? entry.name : null)));
  for (const entry of compactions) {
    if (isObject(entry) && deleteNames.has(entry.name)) {
      errors.push(`retention plan both deletes and compacts ${entry.name}`);
    }
  }
  for (const entry of deletes) {
    if (!isObject(entry) || typeof entry.name !== "string" || !JOURNAL_FILE_RE.test(entry.name)) {
      errors.push("retention plan has a delete entry that is not a journal segment");
      break;
    }
  }
  for (const entry of compactions) {
    if (!isObject(entry) || typeof entry.name !== "string" || !JOURNAL_FILE_RE.test(entry.name)) {
      errors.push("retention plan has a compaction entry that is not a journal segment");
      break;
    }
  }

  if (report.enabled !== true) {
    if (opts.requireEnabled) {
      errors.push("retention is disabled and --require-enabled was set");
    } else {
      warnings.push("retention is disabled: the journal has no age or size limits");
    }
  }
  if (report.over_cap === true) {
    warnings.push(`journal is over the size cap by ${report.over_cap_bytes} bytes; the active file is never deleted`);
  }
  return { errors, warnings };
}

function runOne(opts, stateDir) {
  const started = Date.now();
  const before = snapshot(stateDir);
  const tail = incompleteJournalTail(stateDir);
  if (tail !== null) {
    const after = snapshot(stateDir);
    const changes = diffSnapshots(before, after);
    return {
      ok: false,
      fatal: false,
      state_dir: stateDir,
      command: null,
      exit_code: null,
      signal: null,
      elapsed_ms: Date.now() - started,
      errors: [incompleteTailError(tail), ...(changes.length > 0 ? ["state directory changed during the tail check"] : [])],
      warnings: [],
      plan: null,
      report: null,
      stdout: "",
      stderr: "",
      snapshot_before: before,
      snapshot_after: after,
      changes,
    };
  }
  const invocation = cliCommand(opts, stateDir);
  const result = spawnSync(invocation.command, invocation.args, {
    cwd: invocation.cwd,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    timeout: opts.timeoutMs,
    windowsHide: true,
  });
  const elapsedMs = Date.now() - started;

  const errors = [];
  const warnings = [];
  if (result.error) {
    const message = result.error.code === "ETIMEDOUT" ? `invocation timed out after ${opts.timeoutMs} ms` : result.error.message;
    errors.push(`cannot run maintenance command: ${message}`);
  }
  if (result.signal) errors.push(`maintenance command terminated by signal ${result.signal}`);
  if (typeof result.status === "number" && result.status !== 0) {
    errors.push(`maintenance command exited ${result.status}`);
  }

  const report = parseCliJson(result.stdout ?? "");
  if (!result.error) {
    const evaluated = evaluateReport(report, opts);
    errors.push(...evaluated.errors);
    warnings.push(...evaluated.warnings);
  }

  const after = snapshot(stateDir);
  const changes = diffSnapshots(before, after);
  if (changes.length > 0) {
    errors.push(`state directory changed during a dry run: ${changes.map((entry) => entry.name).join(", ")}`);
  }

  return {
    ok: errors.length === 0,
    fatal: Boolean(result.error),
    state_dir: stateDir,
    command: { bin: path.basename(invocation.command), args: invocation.args },
    exit_code: result.status,
    signal: result.signal ?? null,
    elapsed_ms: elapsedMs,
    errors,
    warnings,
    plan: isObject(report) ? planStats(report) : null,
    report,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    snapshot_before: before,
    snapshot_after: after,
    changes,
  };
}

function writeJson(file, value) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  fs.renameSync(temporary, file);
}

function emit(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    const payload = {
      ok: false,
      tool: TOOL,
      generated_at: new Date().toISOString(),
      error: { code: err.code ?? "E_USAGE", message: err.message },
    };
    if (err instanceof UsageError && process.argv.includes("--help")) {
      process.stdout.write(`${USAGE}\n`);
      return 0;
    }
    emit(payload);
    return 2;
  }
  if (opts.help) {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }

  const checks = opts.stateDirs.map((stateDir) => {
    try {
      return runOne(opts, stateDir);
    } catch (err) {
      return {
        ok: false,
        fatal: true,
        state_dir: stateDir,
        errors: [`unexpected preflight error: ${err.message}`],
        warnings: [],
      };
    }
  });
  const result = {
    ok: checks.every((check) => check.ok === true),
    tool: TOOL,
    generated_at: new Date().toISOString(),
    now: opts.now,
    impl: opts.impl,
    require_enabled: opts.requireEnabled,
    checks,
    summary: {
      state_dirs: checks.length,
      passed: checks.filter((check) => check.ok === true).length,
      failed: checks.filter((check) => check.ok !== true).length,
      planned_deletes: checks.reduce((total, check) => total + (check.plan?.deletes ?? 0), 0),
      planned_delete_bytes: checks.reduce((total, check) => total + (check.plan?.delete_bytes ?? 0), 0),
      planned_compactions: checks.reduce((total, check) => total + (check.plan?.compactions ?? 0), 0),
    },
  };
  if (opts.out !== null) {
    try {
      writeJson(opts.out, result);
    } catch (err) {
      emit({
        ok: false,
        tool: TOOL,
        generated_at: result.generated_at,
        error: { code: "E_OUTPUT", message: `cannot write --out: ${err.message}` },
      });
      return 2;
    }
  }
  emit(result);
  if (checks.some((check) => check.fatal === true)) return 2;
  return result.ok ? 0 : 1;
}

process.exitCode = main();
