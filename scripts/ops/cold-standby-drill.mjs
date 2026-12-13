#!/usr/bin/env node
// Cold-standby / restore drill for the transport broker (M5.2b).
//
// Scope: one loopback-only synthetic test realm, one stopped source broker, one
// byte-for-byte state copy, one standby broker on a new state directory. The
// drill proves that after the copy the standby serves the same journal prefix,
// returns `duplicate` for an already-accepted envelope, continues the spool,
// keeps the RIK trust/keyring result, and keeps the local quota counters.
// It then mutates throw-away copies to prove the restore/start path fails
// closed on truncation, missing files, an open/permission denial and a
// version/format mismatch.
//
// This tool never reads a mailbox, DSH state, credential file or production
// path. The only network endpoints are `tls://127.0.0.1:<ephemeral>` and the
// only state directories are under `--root` (outside the repository). It has
// no push and no production action.
//
// Exit codes: 0 = every gate passed; 1 = a drill gate failed; 2 = usage or
// configuration error (nothing unsafe was started).
//
// Usage:
//   node scripts/ops/cold-standby-drill.mjs [--root <dir>] [--run-id <id>]
//        [--evidence-dir <dir>] [--messages <n>] [--skip-negatives]
//        [--out <json-file>]
//
// The report is one JSON object on stdout. Runtime state stays under
// `<root>/runs/<run-id>/`; evidence is written outside the repository.

import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import * as L from "../win-a-test/lib.mjs";
import { createKeyring, saveKeyring } from "../../packages/core/impl/node/src/rik/keyring.mjs";
import { loadTrustFile } from "../../packages/core/impl/node/src/transport/trust.mjs";
import { TransportClient } from "../../packages/core/impl/node/src/transport/client.mjs";

const TOOL = "cold-standby-drill/1";
const SCHEMA = "mf-cold-standby-drill/1";
const KIT_SCHEMA = "mf-cold-standby-kit/1";
const READY_PREFIX = "MF_TRANSPORT_READY ";
const ROOT = path.resolve(import.meta.dirname, "..", "..");
const REPO_ROOT = ROOT;
const DEFAULT_MESSAGES = 7;
const MIN_MESSAGES = 2;
const MAX_MESSAGES = 200;
const BROKER_START_TIMEOUT_MS = 20_000;
const BROKER_STOP_TIMEOUT_MS = 10_000;
const RTO_LIMIT_MS = 30 * 60 * 1000;
const REALM = "m52b-standby";
const ROGUE_REALM = "m52b-rogue";
const RIK_KEY_ID = "rik-m52b-standby-1";
const SAK_KEY_ID = "sak-m52b-standby-bridge-1";
const ROGUE_RIK_KEY_ID = "rik-m52b-rogue-1";
const ROGUE_SAK_KEY_ID = "sak-m52b-rogue-1";
const REVOKED_SAK_KEY_ID = "sak-m52b-standby-revoked-1";
const DEVICE_NAME = "m52b-standby:device";
const JOURNAL_FILE = "transport-journal.jsonl";
const JOURNAL_SEGMENT_RE = /^transport-journal\.[0-9]+\.jsonl$/;
const NEGATIVE_TIMEOUT_MS = 30_000;

const USAGE = `cold-standby / restore drill (${TOOL})

  node scripts/ops/cold-standby-drill.mjs [options]

Options:
  --root <dir>             runtime root outside the repository
                           (default: <profile>/AppData/Local/mf-cold-standby-drill)
  --run-id <id>            run id; default timestamp + random suffix
  --evidence-dir <dir>     evidence directory outside the repository
                           (default: <profile>/obs/evidence/m52b-cold-standby-<run-id>)
  --messages <n>           unique accepted envelopes in the source (${MIN_MESSAGES}..${MAX_MESSAGES}, default ${DEFAULT_MESSAGES})
  --skip-negatives         skip the fail-closed mutation cases
  --out <json-file>        also write the report outside the repository
  --help                   print this help

The drill starts only loopback brokers on ephemeral ports, stops the source
before copying, and never starts two brokers on one state directory. A failed
run keeps its test directories for inspection.`;

class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = "UsageError";
    this.code = "E_USAGE";
  }
}

class DrillError extends Error {
  constructor(code, reason, message = null, detail = null) {
    super(message || reason);
    this.name = "DrillError";
    this.code = code;
    this.reason = reason;
    this.detail = detail;
  }
}

function nowIso() {
  return new Date().toISOString();
}

function ms() {
  return Date.now();
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function writeJson(file, value, mode = 0o600) {
  ensureDir(path.dirname(file));
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, { encoding: "utf8", mode });
  return file;
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function sha256Bytes(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function sha256File(file) {
  try {
    return sha256Bytes(fs.readFileSync(file));
  } catch (err) {
    throw new DrillError("E_STATE_UNREADABLE", `read_failed:${err.code ?? "EUNKNOWN"}`, `cannot read ${file}: ${err.message}`, {
      path: file,
      os_code: err.code ?? null,
    });
  }
}

function sha256Text(text) {
  return sha256Bytes(Buffer.from(text, "utf8"));
}

function digestValue(value) {
  return sha256Text(JSON.stringify(value));
}

function inside(parent, child) {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function defaultRoot() {
  const profile = process.env.USERPROFILE || process.env.HOME || os.homedir();
  return process.platform === "win32"
    ? path.join(profile, "AppData", "Local", "mf-cold-standby-drill")
    : path.join(profile, ".local", "share", "mf-cold-standby-drill");
}

function defaultEvidenceRoot(runId) {
  const profile = process.env.USERPROFILE || process.env.HOME || os.homedir();
  return path.join(profile, "obs", "evidence", `m52b-cold-standby-${runId}`);
}

function stamp() {
  const d = new Date();
  const pad = (value) => String(value).padStart(2, "0");
  return (
    `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-` +
    `${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`
  );
}

function parseArgs(argv) {
  const opts = {
    root: null,
    runId: null,
    evidenceDir: null,
    messages: DEFAULT_MESSAGES,
    skipNegatives: false,
    out: null,
    help: false,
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
      case "--root":
        opts.root = path.resolve(value());
        break;
      case "--run-id": {
        const id = value();
        if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id)) {
          throw new UsageError("--run-id must be 1..64 characters of [A-Za-z0-9._-] and start with alphanumeric");
        }
        opts.runId = id;
        break;
      }
      case "--evidence-dir":
        opts.evidenceDir = path.resolve(value());
        break;
      case "--messages": {
        const raw = value();
        if (!/^[0-9]+$/.test(raw)) throw new UsageError("--messages must be an integer");
        const count = Number(raw);
        if (!Number.isSafeInteger(count) || count < MIN_MESSAGES || count > MAX_MESSAGES) {
          throw new UsageError(`--messages must be ${MIN_MESSAGES}..${MAX_MESSAGES}`);
        }
        opts.messages = count;
        break;
      }
      case "--skip-negatives":
        opts.skipNegatives = true;
        break;
      case "--out":
        opts.out = path.resolve(value());
        break;
      case "--help":
      case "-h":
        opts.help = true;
        break;
      default:
        throw new UsageError(`unknown option: ${arg}`);
    }
  }
  return opts;
}

function assertSafeRoot(root) {
  const resolved = path.resolve(root);
  if (path.parse(resolved).root === resolved) throw new UsageError("--root must not be a filesystem root");
  if (inside(REPO_ROOT, resolved) || inside(resolved, REPO_ROOT) || resolved === REPO_ROOT) {
    throw new UsageError("--root must be outside (and not an ancestor of) the repository checkout");
  }
  if (fs.existsSync(resolved) && !fs.statSync(resolved).isDirectory()) {
    throw new UsageError(`--root exists and is not a directory: ${resolved}`);
  }
  return resolved;
}

function assertSafeEvidence(dir) {
  const resolved = path.resolve(dir);
  if (inside(REPO_ROOT, resolved) || resolved === REPO_ROOT) {
    throw new UsageError("--evidence-dir must be outside the repository checkout");
  }
  if (path.parse(resolved).root === resolved) throw new UsageError("--evidence-dir must not be a filesystem root");
  return resolved;
}

function assertSafeOut(file) {
  const resolved = path.resolve(file);
  if (inside(REPO_ROOT, resolved) || resolved === REPO_ROOT) {
    throw new UsageError("--out must be outside the repository checkout");
  }
  return resolved;
}

function gitInfo() {
  try {
    const run = (args) =>
      spawnSync("git", args, { cwd: REPO_ROOT, encoding: "utf8", windowsHide: true, timeout: 10_000 });
    const head = run(["rev-parse", "HEAD"]);
    const branch = run(["branch", "--show-current"]);
    const status = run(["status", "--porcelain"]);
    const master = run(["rev-parse", "master"]);
    const mergeBase = run(["merge-base", "HEAD", "master"]);
    return {
      head: head.status === 0 ? head.stdout.trim() : null,
      branch: branch.status === 0 ? branch.stdout.trim() : null,
      master: master.status === 0 ? master.stdout.trim() : null,
      merge_base: mergeBase.status === 0 ? mergeBase.stdout.trim() : null,
      dirty: status.status === 0 ? status.stdout.trim().split(/\r?\n/).filter(Boolean).length > 0 : null,
    };
  } catch {
    return { head: null, branch: null, master: null, merge_base: null, dirty: null };
  }
}

function lastJsonLine(stdout, label) {
  const line = String(stdout ?? "")
    .trim()
    .split(/\r?\n/)
    .filter(Boolean)
    .pop();
  if (!line) throw new DrillError("E_CLI", "no_json_output", `${label} produced no JSON output`);
  try {
    return JSON.parse(line);
  } catch (err) {
    throw new DrillError("E_CLI", "invalid_json_output", `${label} produced invalid JSON: ${err.message}`, {
      stdout_tail: String(stdout).slice(-2000),
    });
  }
}

function runNode(args, { timeoutMs = 30_000, label = "command" } = {}) {
  const result = spawnSync(process.execPath, args, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    windowsHide: true,
    timeout: timeoutMs,
    maxBuffer: 8 * 1024 * 1024,
  });
  if (result.error) {
    throw new DrillError("E_CLI", `spawn_failed:${result.error.code ?? "EUNKNOWN"}`, `${label} failed to run: ${result.error.message}`);
  }
  return {
    status: result.status,
    signal: result.signal ?? null,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

function runCliJson(args, { timeoutMs = 30_000, label = "CLI" } = {}) {
  const result = runNode(args, { timeoutMs, label });
  if (result.status !== 0) {
    throw new DrillError("E_CLI", "cli_failed", `${label} exited ${result.status}: ${result.stderr.trim() || result.stdout.trim()}`, {
      status: result.status,
      stderr_tail: result.stderr.trim().slice(-4000),
      stdout_tail: result.stdout.trim().slice(-4000),
    });
  }
  return { json: lastJsonLine(result.stdout, label), raw: result };
}

function fileHashOrNull(file) {
  try {
    return sha256File(file);
  } catch {
    return null;
  }
}

function readTextOrNull(file) {
  try {
    return fs.readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Restore-kit manifest: every file under the kit root, byte-for-byte.
// The manifest is the fail-closed gate for restore. It is deliberately not
// signed; the runbook says to store it with (or separately from) the copy.
// ---------------------------------------------------------------------------

function walkFiles(root, { errorCode = "E_STATE_UNREADABLE", prefix = "" } = {}) {
  const files = [];
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch (err) {
    throw new DrillError(errorCode, `read_failed:${err.code ?? "EUNKNOWN"}`, `cannot list ${root}: ${err.message}`, {
      path: root,
      os_code: err.code ?? null,
    });
  }
  entries.sort((left, right) => left.name.localeCompare(right.name));
  for (const entry of entries) {
    const full = path.join(root, entry.name);
    const relative = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
    if (entry.isSymbolicLink()) {
      throw new DrillError(errorCode, "symlink_not_allowed", `symlink is not allowed in restore state: ${relative}`, {
        path: relative,
      });
    }
    if (entry.isDirectory()) {
      files.push(...walkFiles(full, { errorCode, prefix: relative }));
      continue;
    }
    if (!entry.isFile()) {
      throw new DrillError(errorCode, "non_regular_file", `non-regular file is not allowed in restore state: ${relative}`, {
        path: relative,
      });
    }
    let bytes;
    try {
      bytes = fs.readFileSync(full);
    } catch (err) {
      throw new DrillError(errorCode, `read_failed:${err.code ?? "EUNKNOWN"}`, `cannot read ${relative}: ${err.message}`, {
        path: relative,
        os_code: err.code ?? null,
      });
    }
    files.push({ path: relative, bytes: bytes.length, sha256: sha256Bytes(bytes) });
  }
  return files;
}

function manifestFromFiles(files, { createdAt = nowIso(), source = null } = {}) {
  const totalBytes = files.reduce((total, file) => total + file.bytes, 0);
  return {
    schema: KIT_SCHEMA,
    created_at: createdAt,
    source,
    files,
    total_bytes: totalBytes,
    files_sha256: digestValue(files),
  };
}

function buildManifest(root, options = {}) {
  const files = walkFiles(root, { errorCode: options.errorCode ?? "E_STATE_UNREADABLE" });
  return manifestFromFiles(files, options);
}

function treeDigest(root) {
  return digestValue(walkFiles(root));
}

function validateManifest(manifest) {
  if (!isObject(manifest) || manifest.schema !== KIT_SCHEMA) {
    throw new DrillError("E_BACKUP_INTEGRITY", "manifest_format", "restore manifest has an unknown format");
  }
  if (!Array.isArray(manifest.files)) {
    throw new DrillError("E_BACKUP_INTEGRITY", "manifest_shape", "restore manifest files must be an array");
  }
  for (const file of manifest.files) {
    if (!isObject(file) || typeof file.path !== "string" || file.path.length === 0) {
      throw new DrillError("E_BACKUP_INTEGRITY", "manifest_path", "restore manifest has an invalid file entry");
    }
    if (file.path.startsWith("/") || file.path.startsWith("\\") || file.path.split("/").includes("..") || file.path.includes("\\")) {
      throw new DrillError("E_BACKUP_INTEGRITY", "manifest_path_escape", `unsafe manifest path: ${file.path}`, {
        path: file.path,
      });
    }
    if (!Number.isSafeInteger(file.bytes) || file.bytes < 0) {
      throw new DrillError("E_BACKUP_INTEGRITY", "manifest_size", `invalid size for ${file.path}`);
    }
    if (typeof file.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(file.sha256)) {
      throw new DrillError("E_BACKUP_INTEGRITY", "manifest_hash", `invalid sha256 for ${file.path}`);
    }
  }
  const paths = new Set();
  for (const file of manifest.files) {
    if (paths.has(file.path)) {
      throw new DrillError("E_BACKUP_INTEGRITY", "manifest_duplicate", `duplicate manifest path: ${file.path}`, {
        path: file.path,
      });
    }
    paths.add(file.path);
  }
  return manifest;
}

function verifyKit(root, { manifestPath = path.join(root, "manifest.json"), exclude = null } = {}) {
  let rawManifest;
  try {
    rawManifest = fs.readFileSync(manifestPath);
  } catch (err) {
    throw new DrillError("E_BACKUP_INTEGRITY", `manifest_read_failed:${err.code ?? "EUNKNOWN"}`, `cannot read restore manifest: ${err.message}`, {
      path: manifestPath,
      os_code: err.code ?? null,
    });
  }
  let manifest;
  try {
    manifest = JSON.parse(rawManifest.toString("utf8"));
  } catch (err) {
    throw new DrillError("E_BACKUP_INTEGRITY", "manifest_parse", `restore manifest is not valid JSON: ${err.message}`);
  }
  validateManifest(manifest);
  const actual = walkFiles(root, { errorCode: "E_BACKUP_INTEGRITY" });
  const actualFiltered = actual.filter((file) => file.path !== exclude && file.path !== "manifest.json");
  const expected = manifest.files;
  const expectedByPath = new Map(expected.map((file) => [file.path, file]));
  const actualByPath = new Map(actualFiltered.map((file) => [file.path, file]));
  for (const file of expected) {
    const found = actualByPath.get(file.path);
    if (!found) {
      throw new DrillError("E_BACKUP_INTEGRITY", "missing_file", `restore copy is missing ${file.path}`, {
        path: file.path,
        expected_bytes: file.bytes,
      });
    }
    if (found.bytes !== file.bytes) {
      throw new DrillError("E_BACKUP_INTEGRITY", "size_mismatch", `restore copy size mismatch for ${file.path}`, {
        path: file.path,
        expected_bytes: file.bytes,
        actual_bytes: found.bytes,
      });
    }
    if (found.sha256 !== file.sha256) {
      throw new DrillError("E_BACKUP_INTEGRITY", "sha256_mismatch", `restore copy hash mismatch for ${file.path}`, {
        path: file.path,
        expected_sha256: file.sha256,
        actual_sha256: found.sha256,
      });
    }
  }
  for (const file of actualFiltered) {
    if (!expectedByPath.has(file.path)) {
      throw new DrillError("E_BACKUP_INTEGRITY", "extra_file", `restore copy has an unexpected file ${file.path}`, {
        path: file.path,
      });
    }
  }
  return {
    ok: true,
    files: expected.length,
    total_bytes: expected.reduce((total, file) => total + file.bytes, 0),
    files_sha256: manifest.files_sha256,
    manifest_sha256: sha256Bytes(rawManifest),
  };
}

function safeVerifyKit(root, options = {}) {
  try {
    return { ok: true, ...verifyKit(root, options) };
  } catch (err) {
    if (err instanceof DrillError) {
      return { ok: false, code: err.code, reason: err.reason, message: err.message, detail: err.detail };
    }
    return { ok: false, code: "E_BACKUP_INTEGRITY", reason: "unexpected", message: err.message };
  }
}

function copyDirExact(src, dst) {
  if (fs.existsSync(dst)) {
    throw new DrillError("E_DRILL", "destination_exists", `refusing to copy over an existing directory: ${dst}`, {
      src,
      dst,
    });
  }
  ensureDir(path.dirname(dst));
  try {
    fs.cpSync(src, dst, { recursive: true, force: false, errorOnExist: true, preserveTimestamps: true });
  } catch (err) {
    try {
      fs.rmSync(dst, { recursive: true, force: true });
    } catch {
      // ignore
    }
    throw new DrillError("E_DRILL", "copy_failed", `cannot copy ${src} to ${dst}: ${err.message}`, {
      src,
      dst,
      os_code: err.code ?? null,
    });
  }
}

// ---------------------------------------------------------------------------
// Process helpers
// ---------------------------------------------------------------------------

const children = new Set();
const holders = new Set();
let activeEvidence = null;

function trackChild(child) {
  children.add(child);
  child.once("exit", () => children.delete(child));
  return child;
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

function waitForExit(child, timeoutMs) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      resolve(false);
    }, timeoutMs);
    child.once("exit", () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(true);
    });
  });
}

async function stopProcess(child, { timeoutMs = BROKER_STOP_TIMEOUT_MS } = {}) {
  if (!child) return { stopped: true, already: true };
  if (child.exitCode !== null || child.signalCode !== null) {
    return { stopped: true, already: true, exit_code: child.exitCode };
  }
  const pid = child.pid;
  let forced = false;
  try {
    child.kill("SIGTERM");
  } catch {
    // already gone
  }
  let exited = await waitForExit(child, timeoutMs);
  if (!exited && pidAlive(pid)) {
    forced = true;
    try {
      spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, timeout: 10_000 });
    } catch {
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
    }
    exited = await waitForExit(child, 5000);
  }
  return { stopped: !pidAlive(pid), already: false, forced, exit_code: child.exitCode, pid };
}

function endpointParts(endpoint) {
  const match = /^tls:\/\/(127\.0\.0\.1):([0-9]+)$/.exec(endpoint ?? "");
  if (!match) throw new DrillError("E_DRILL", "endpoint_not_loopback", `unexpected broker endpoint: ${endpoint}`, { endpoint });
  return { host: match[1], port: Number(match[2]) };
}

function endpointClosed(endpoint, { timeoutMs = 1000 } = {}) {
  const { host, port } = endpointParts(endpoint);
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;
    const finish = (closed) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(closed);
    };
    socket.setTimeout(timeoutMs, () => finish(true));
    socket.once("connect", () => finish(false));
    socket.once("error", () => finish(true));
  });
}

async function launchBroker({
  label,
  stateDir,
  quotaDir,
  metaDir,
  tls,
  timeoutMs = BROKER_START_TIMEOUT_MS,
  evidence = null,
}) {
  const args = [
    L.NODE_MAIN,
    "transport-serve",
    "--listen",
    "tls://127.0.0.1:0",
    "--trust",
    path.join(metaDir, "trust.json"),
    "--state-dir",
    stateDir,
    "--realm",
    REALM,
    "--tls-cert",
    tls.serverCertFile,
    "--tls-key",
    tls.serverKeyFile,
    "--tls-client-ca",
    tls.caFile,
    "--policy-mode",
    "enforce",
    "--quota-mode",
    "enforce",
    "--quota-state-dir",
    quotaDir,
    "--rik-keyring",
    path.join(metaDir, "rik-keyring.json"),
    "--journal-policy",
    path.join(metaDir, "journal-policy.json"),
  ];
  const startedAt = nowIso();
  const child = trackChild(
    spawn(process.execPath, args, {
      cwd: REPO_ROOT,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    })
  );
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    stdout += chunk;
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });

  const result = await new Promise((resolve) => {
    let settled = false;
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ ...value, stdout, stderr, pid: child.pid, started_at: startedAt, child });
    };
    const timer = setTimeout(() => {
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
      finish({ ok: false, timeout: true, exit_code: null });
    }, timeoutMs);
    child.stdout.on("data", () => {
      const line = stdout.split(/\r?\n/).find((candidate) => candidate.startsWith(READY_PREFIX));
      if (!line) return;
      try {
        const ready = JSON.parse(line.slice(READY_PREFIX.length));
        finish({ ok: true, ready, ready_at: nowIso() });
      } catch (err) {
        finish({ ok: false, ready_parse_error: err.message, exit_code: null });
      }
    });
    child.once("exit", (code, signal) => finish({ ok: false, exit_code: code, signal, exited_at: nowIso() }));
  });

  if (!result.ok && child.exitCode === null) {
    const stopped = await stopProcess(child);
    result.forced_stop = stopped;
  }
  result.finished_at = nowIso();
  result.log = `[stdout]\n${stdout}\n[stderr]\n${stderr}\n`;
  if (evidence) evidence.log(label, result.log);
  return result;
}

function connectOptions(ready, tls) {
  return {
    endpoint: ready.endpoint,
    caFile: tls.caFile,
    serverName: "localhost",
    clientCertFile: tls.clientCertFile,
    clientKeyFile: tls.clientKeyFile,
    capabilities: ["ack", "dedup", "policy/1"],
    timeoutMs: 15_000,
  };
}

async function connectBroker(ready, tls) {
  return TransportClient.connect(connectOptions(ready, tls));
}

async function sendEnvelope(client, envelope) {
  try {
    const frame = await client.sendEnvelope(envelope, { timeoutMs: 15_000 });
    const ack = frame?.payload ?? frame;
    return {
      state: ack?.state ?? null,
      code: ack?.code ?? null,
      ack_for: ack?.ack_for ?? null,
    };
  } catch (err) {
    // A policy/quota denial is an §9 error frame (TransportError with a frame),
    // not a transport outage. Keep it in the same `rejected` shape as an ack so
    // the drill can assert the exact code; a socket/TLS failure stays `error`.
    const rejected = err.frame?.type === "error";
    return {
      state: rejected ? "rejected" : "error",
      code: err.code ?? "E_INTERNAL",
      message: err.message,
    };
  }
}

// ---------------------------------------------------------------------------
// State facts
// ---------------------------------------------------------------------------

function itemDescriptor(item) {
  return {
    msg_id: item.msg_id,
    origin_realm: item.origin_realm,
    received_at: item.received_at,
    envelope_sha256: digestValue(item.envelope),
  };
}

function spoolFacts(stateDir) {
  const result = runCliJson(
    [L.NODE_MAIN, "transport-spool", "--state-dir", stateDir],
    { label: "transport-spool" }
  );
  const doc = result.json;
  const items = Array.isArray(doc.items) ? doc.items.map(itemDescriptor) : [];
  return {
    records: doc.journal.records,
    truncated_bytes: doc.journal.truncated_bytes,
    rotation_error: doc.journal.rotation_error,
    segments: doc.journal.segments.map((segment) => ({
      name: segment.name,
      sequence: segment.sequence,
      active: segment.active,
      bytes: segment.bytes,
      records: segment.records,
    })),
    items,
    items_digest: digestValue(items),
    last_msg_id: items.length > 0 ? items[items.length - 1].msg_id : null,
    first_msg_id: items.length > 0 ? items[0].msg_id : null,
    raw: doc,
  };
}

function quotaFacts(quotaDir) {
  const result = runCliJson(
    [L.QUOTA_CLI, "report", "--state-dir", quotaDir],
    { label: "mf-quota report" }
  );
  const doc = result.json;
  return {
    sha256: sha256File(path.join(quotaDir, "quota.json")),
    counters: doc.counters ?? null,
    buckets: doc.buckets ?? null,
    updated_at: doc.updated_at ?? null,
    raw: doc,
  };
}

function listSealedSegments(stateDir) {
  return fs
    .readdirSync(stateDir)
    .filter((name) => JOURNAL_SEGMENT_RE.test(name))
    .sort();
}

// ---------------------------------------------------------------------------
// Test-realm setup
// ---------------------------------------------------------------------------

function createRealm({ runDir, messages }) {
  const sourceDir = ensureDir(path.join(runDir, "source"));
  const brokerDir = ensureDir(path.join(sourceDir, "broker"));
  const quotaDir = ensureDir(path.join(sourceDir, "quota"));
  const metaDir = ensureDir(path.join(runDir, "meta"));
  const setupDir = ensureDir(path.join(runDir, "setup"));
  const tlsDir = ensureDir(path.join(runDir, "tls"));

  const rik = L.makeRik(REALM, RIK_KEY_ID);
  const rogueRik = L.makeRik(ROGUE_REALM, ROGUE_RIK_KEY_ID);
  const deviceId = L.deviceIdFor(DEVICE_NAME);
  const rogueDeviceId = L.deviceIdFor("m52b-rogue:device");
  const bridge = L.makeSakIdentity({
    rik,
    subject: { kind: "device", id: deviceId },
    keyId: SAK_KEY_ID,
    capabilities: ["send"],
  });
  const rogue = L.makeSakIdentity({
    rik: rogueRik,
    subject: { kind: "device", id: rogueDeviceId },
    keyId: ROGUE_SAK_KEY_ID,
    capabilities: ["send"],
  });
  const revoked = L.makeSakIdentity({
    rik,
    subject: { kind: "device", id: deviceId },
    keyId: REVOKED_SAK_KEY_ID,
    capabilities: ["send"],
  });

  const trustFile = path.join(metaDir, "trust.json");
  L.writeJson(
    trustFile,
    L.makeTrustDocument([
      {
        realm: rik.realm,
        rikKeyId: rik.keyId,
        rikPub: rik.publicKeyB64,
        rikFingerprint: rik.fingerprint,
        revokedKeyIds: [revoked.keyId],
      },
    ])
  );
  const trust = loadTrustFile(trustFile);
  const keyringFile = path.join(metaDir, "rik-keyring.json");
  saveKeyring(keyringFile, createKeyring({ trust, realm: REALM, now: nowIso() }));

  const journalPolicyFile = path.join(metaDir, "journal-policy.json");
  writeJson(journalPolicyFile, {
    v: 0,
    segment_max_bytes: 2048,
    retention: { max_age_days: 0, max_total_bytes: 0, apply_on_open: false },
  });

  const tls = L.createTlsMaterial(tlsDir);
  const quotaLimit = messages + 5;
  const quotaConfigFile = path.join(setupDir, "quota-config-input.json");
  writeJson(quotaConfigFile, {
    quota: "mf-quota-config/1",
    realm: REALM,
    dimensions: Object.fromEntries(
      ["peer", "realm", "role", "topic", "principal"].map((dimension) => [
        dimension,
        {
          algorithm: "fixed_window",
          limit: quotaLimit,
          burst: 0,
          window_ms: 3_600_000,
          mode: "enforce",
        },
      ])
    ),
    overrides: [],
  });

  runCliJson([L.REGISTRY_CLI, "init", "--state-dir", brokerDir, "--realm", REALM], {
    label: "registry init",
  });
  runCliJson(
    [
      L.NODE_MAIN,
      "transport-policy-mode",
      "--state-dir",
      brokerDir,
      "--realm",
      REALM,
      "--mode",
      "enforce",
      "--actor",
      rik.keyId,
      "--trust",
      trustFile,
      "--apply",
    ],
    { label: "transport-policy-mode" }
  );
  runCliJson(
    [L.QUOTA_CLI, "init", "--state-dir", quotaDir, "--realm", REALM, "--config", quotaConfigFile],
    { label: "quota init" }
  );

  const setup = {
    schema: "mf-cold-standby-setup/1",
    at: nowIso(),
    test_only: true,
    production: false,
    loopback: true,
    realm: REALM,
    messages,
    quota_limit: quotaLimit,
    quota_window_ms: 3_600_000,
    rik: { key_id: rik.keyId, fingerprint: rik.fingerprint },
    rogue_rik: { key_id: rogueRik.keyId, fingerprint: rogueRik.fingerprint, realm: rogueRik.realm },
    device: { id: deviceId, key_id: bridge.keyId, kind: "device" },
    rogue_device: { id: rogueDeviceId, key_id: rogue.keyId },
    revoked_sak: { key_id: revoked.keyId },
    tls: {
      ca_fingerprint: tls.caFingerprint,
      server_fingerprint: tls.serverFingerprint,
      client_fingerprint: tls.clientFingerprint,
      client_cert_subject_cn: deviceId,
    },
    hashes: {
      trust_sha256: sha256File(trustFile),
      keyring_sha256: sha256File(keyringFile),
      journal_policy_sha256: sha256File(journalPolicyFile),
      quota_config_input_sha256: sha256File(quotaConfigFile),
    },
    note: "synthetic test keys only; private key material is in memory and run/tls, never in evidence",
    paths: {
      source_broker: brokerDir,
      source_quota: quotaDir,
      meta: metaDir,
      tls: tlsDir,
    },
  };
  return {
    runDir,
    messages,
    realm: REALM,
    rik,
    rogueRik,
    bridge,
    rogue,
    revoked,
    trustFile,
    keyringFile,
    journalPolicyFile,
    quotaConfigFile,
    tls,
    tlsFiles: tls.files,
    dirs: { source: sourceDir, broker: brokerDir, quota: quotaDir, meta: metaDir, setup: setupDir, tls: tlsDir },
    setup,
  };
}

// ---------------------------------------------------------------------------
// Evidence
// ---------------------------------------------------------------------------

function makeEvidence(evidenceDir) {
  ensureDir(evidenceDir);
  const logsDir = ensureDir(path.join(evidenceDir, "logs"));
  const files = [];
  function remember(relative) {
    if (!files.includes(relative)) files.push(relative);
  }
  function writeJsonEvidence(relative, value) {
    const file = path.join(evidenceDir, relative);
    writeJson(file, value, 0o644);
    remember(relative.replaceAll("\\", "/"));
  }
  function writeTextEvidence(relative, text) {
    const file = path.join(evidenceDir, relative);
    ensureDir(path.dirname(file));
    fs.writeFileSync(file, text, { encoding: "utf8", mode: 0o644 });
    remember(relative.replaceAll("\\", "/"));
  }
  function log(label, text) {
    const relative = `logs/${label.replace(/[^A-Za-z0-9._-]/g, "_")}.log`;
    writeTextEvidence(relative, text);
  }
  function finalize() {
    const entries = [];
    function walk(dir, prefix) {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === "MANIFEST.md") continue;
        const full = path.join(dir, entry.name);
        const rel = prefix === "" ? entry.name : `${prefix}/${entry.name}`;
        if (entry.isDirectory()) walk(full, rel);
        else if (entry.isFile()) entries.push({ path: rel, sha256: sha256File(full), bytes: fs.statSync(full).size });
      }
    }
    walk(evidenceDir, "");
    entries.sort((left, right) => left.path.localeCompare(right.path));
    const lines = [
      "# Evidence manifest",
      "",
      `Generated: ${nowIso()}`,
      "",
      "| SHA-256 | Bytes | File |",
      "|---|---:|---|",
      ...entries.map((entry) => `| \`${entry.sha256}\` | ${entry.bytes} | \`${entry.path}\` |`),
      "",
    ];
    fs.writeFileSync(path.join(evidenceDir, "MANIFEST.md"), `${lines.join("\n")}\n`, "utf8");
    return { files: entries.length, manifest: path.join(evidenceDir, "MANIFEST.md") };
  }
  return { dir: evidenceDir, logsDir, writeJson: writeJsonEvidence, writeText: writeTextEvidence, log, finalize, files };
}

// ---------------------------------------------------------------------------
// Negative-case helpers
// ---------------------------------------------------------------------------

async function holdExclusiveFile(file, readyFile) {
  if (process.platform !== "win32") {
    // POSIX fallback: remove every permission bit for the current user. The
    // drill runs as a normal user, so open fails with EACCES.
    if (typeof process.getuid === "function" && process.getuid() === 0) {
      return { skipped: "running_as_root", release: async () => {} };
    }
    const mode = fs.statSync(file).mode;
    fs.chmodSync(file, 0o000);
    return {
      release: async () => {
        fs.chmodSync(file, mode);
      },
    };
  }
  const escaped = file.replaceAll("'", "''");
  const readyEscaped = readyFile.replaceAll("'", "''");
  const script =
    `$ErrorActionPreference='Stop'; ` +
    `$fs=[IO.File]::Open('${escaped}','Open','ReadWrite','None'); ` +
    `[IO.File]::WriteAllText('${readyEscaped}','ready'); ` +
    `Start-Sleep -Seconds 120`;
  const child = trackChild(
    spawn("pwsh", ["-NoProfile", "-NoLogo", "-NonInteractive", "-Command", script], {
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    })
  );
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const started = Date.now();
  while (Date.now() - started < 8000) {
    if (fs.existsSync(readyFile)) {
      const holder = {
        pid: child.pid,
        release: async () => {
          try {
            child.kill("SIGTERM");
          } catch {
            // ignore
          }
          await waitForExit(child, 5000);
          try {
            fs.rmSync(readyFile, { force: true });
          } catch {
            // ignore
          }
        },
      };
      holders.add(holder);
      return holder;
    }
    if (child.exitCode !== null) {
      throw new DrillError("E_DRILL", "lock_holder_exited", `exclusive-lock helper exited: ${stderr.trim()}`);
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  try {
    child.kill("SIGTERM");
  } catch {
    // ignore
  }
  throw new DrillError("E_DRILL", "lock_holder_timeout", `exclusive-lock helper did not become ready: ${stderr.trim()}`);
}

async function releaseHolder(holder) {
  if (!holder) return;
  holders.delete(holder);
  await holder.release();
}

function mutateJournalVersion(file) {
  const text = fs.readFileSync(file, "utf8");
  const lines = text.split(/\r?\n/).filter((line) => line.length > 0);
  if (lines.length === 0) throw new DrillError("E_DRILL", "empty_segment", `journal segment is empty: ${file}`);
  const record = JSON.parse(lines[0]);
  record.v = 1;
  lines[0] = JSON.stringify(record);
  fs.writeFileSync(file, `${lines.join("\n")}\n`, "utf8");
}

function mutateJsonFormat(file, format) {
  const document = JSON.parse(fs.readFileSync(file, "utf8"));
  document.format = format;
  fs.writeFileSync(file, `${JSON.stringify(document, null, 2)}\n`, "utf8");
}

function countRecordsSafe(stateDir) {
  try {
    return { ok: true, records: spoolFacts(stateDir).records };
  } catch (err) {
    return { ok: false, code: err.code ?? "E_INTERNAL", message: err.message };
  }
}

// ---------------------------------------------------------------------------
// Drill phases
// ---------------------------------------------------------------------------

function addCheck(report, id, ok, detail = {}) {
  report.checks.push({ id, ok: Boolean(ok), ...detail });
  return Boolean(ok);
}

function requireCheck(report, id, ok, detail = {}) {
  addCheck(report, id, ok, detail);
  if (!ok) throw new DrillError("E_DRILL", `check_failed:${id}`, `drill check failed: ${id}`, detail);
}

function sendDetails(ack) {
  return { state: ack.state, code: ack.code, ack_for: ack.ack_for ?? null, ...(ack.message ? { message: ack.message } : {}) };
}

async function runSourceScenario(ctx, source, report) {
  const client = await connectBroker(source.ready, ctx.tlsFiles);
  const sends = [];
  const envelopes = [];
  try {
    for (let index = 1; index <= ctx.messages; index += 1) {
      const envelope = L.makeEnvelope(ctx.bridge, {
        body: `cold standby drill message ${String(index).padStart(3, "0")}`,
        seq: index,
        topic: "info",
      });
      const ack = await sendEnvelope(client, envelope);
      sends.push({ case: `accepted-${index}`, envelope_id: envelope.id, ...sendDetails(ack) });
      envelopes.push({ envelope, ack });
    }
    const last = envelopes[envelopes.length - 1];
    const duplicate = await sendEnvelope(client, last.envelope);
    sends.push({ case: "duplicate-last", envelope_id: last.envelope.id, ...sendDetails(duplicate) });
    const replayEnvelope = L.makeEnvelope(ctx.bridge, {
      nonce: last.envelope.nonce,
      body: "replay probe (same nonce, new message id)",
      seq: ctx.messages + 1,
      topic: "info",
    });
    const replay = await sendEnvelope(client, replayEnvelope);
    sends.push({ case: "replay", envelope_id: replayEnvelope.id, ...sendDetails(replay) });
    const rogueEnvelope = L.makeEnvelope(ctx.rogue, {
      body: "rogue realm probe",
      seq: 1,
      topic: "info",
    });
    const rogueAck = await sendEnvelope(client, rogueEnvelope);
    sends.push({ case: "rogue-realm", envelope_id: rogueEnvelope.id, ...sendDetails(rogueAck) });
    const revokedEnvelope = L.makeEnvelope(ctx.revoked, {
      body: "revoked sak probe",
      seq: 1,
      topic: "info",
    });
    const revokedAck = await sendEnvelope(client, revokedEnvelope);
    sends.push({ case: "revoked-sak", envelope_id: revokedEnvelope.id, ...sendDetails(revokedAck) });

    const accepted = sends.filter((send) => send.case.startsWith("accepted-") && send.state === "accepted");
    requireCheck(report, "source.accepted_all", accepted.length === ctx.messages, {
      sent: ctx.messages,
      accepted: accepted.length,
      states: sends.filter((send) => send.case.startsWith("accepted-")).map((send) => send.state),
    });
    requireCheck(report, "source.duplicate", duplicate.state === "duplicate", sendDetails(duplicate));
    requireCheck(report, "source.replay_denied", replay.state === "rejected" && replay.code === "E_REPLAY", sendDetails(replay));
    requireCheck(
      report,
      "source.rik.rogue_denied",
      rogueAck.state === "rejected" && rogueAck.code === "E_REALM_UNKNOWN",
      sendDetails(rogueAck)
    );
    requireCheck(
      report,
      "source.rik.revoked_denied",
      revokedAck.state === "rejected" && revokedAck.code === "E_KEY_REVOKED",
      sendDetails(revokedAck)
    );
    report.source.sends = sends;
    ctx.lastEnvelope = last.envelope;
    report.source.last_envelope_id = last.envelope.id;
    return { lastEnvelope: last.envelope, sends };
  } finally {
    try {
      client.close();
    } catch {
      // ignore
    }
  }
}

async function stopSource(source, report) {
  const started = ms();
  const startedAt = nowIso();
  const stopped = await stopProcess(source.child);
  const closed = await endpointClosed(source.ready.endpoint);
  const finishedAt = nowIso();
  report.source.stop = { ...stopped, started_at: startedAt, finished_at: finishedAt, endpoint_closed: closed, duration_ms: ms() - started };
  requireCheck(report, "source.stopped", stopped.stopped === true, { pid: source.ready.pid, forced: stopped.forced ?? false });
  requireCheck(report, "source.endpoint_closed", closed === true, { endpoint: source.ready.endpoint });
  return report.source.stop;
}

function captureSourceFacts(ctx, report) {
  const sourceFacts = spoolFacts(ctx.dirs.broker);
  const quota = quotaFacts(ctx.dirs.quota);
  const brokerDigest = treeDigest(ctx.dirs.broker);
  const quotaDigest = treeDigest(ctx.dirs.quota);
  const metaDigest = treeDigest(ctx.dirs.meta);
  report.source.facts = {
    journal: {
      records: sourceFacts.records,
      truncated_bytes: sourceFacts.truncated_bytes,
      rotation_error: sourceFacts.rotation_error,
      segments: sourceFacts.segments,
      items_digest: sourceFacts.items_digest,
      last_msg_id: sourceFacts.last_msg_id,
    },
    quota: { sha256: quota.sha256, counters: quota.counters, buckets: quota.buckets },
    digests: { broker: brokerDigest, quota: quotaDigest, meta: metaDigest },
    policy_mode_sha256: fileHashOrNull(path.join(ctx.dirs.broker, "policy-mode.json")),
    registry_sha256: fileHashOrNull(path.join(ctx.dirs.broker, "registry.json")),
    policy_audit: readTextOrNull(path.join(ctx.dirs.broker, "policy-audit.jsonl")),
  };
  requireCheck(report, "source.journal_records", sourceFacts.records === ctx.messages, {
    expected: ctx.messages,
    actual: sourceFacts.records,
  });
  requireCheck(report, "source.journal_clean", sourceFacts.truncated_bytes === 0 && sourceFacts.rotation_error === null, {
    truncated_bytes: sourceFacts.truncated_bytes,
    rotation_error: sourceFacts.rotation_error,
  });
  requireCheck(report, "source.sealed_segments", sourceFacts.segments.some((segment) => segment.active === false), {
    segments: sourceFacts.segments,
  });
  requireCheck(
    report,
    "source.quota_consumed",
    quota.counters?.accepted === ctx.messages + 2,
    { expected_accepted: ctx.messages + 2, counters: quota.counters }
  );
  return { sourceFacts, quota };
}

async function coldCopy(ctx, report) {
  const backup = path.join(ctx.runDir, "backup");
  ensureDir(backup);
  const started = ms();
  const startedAt = nowIso();
  copyDirExact(ctx.dirs.broker, path.join(backup, "broker"));
  copyDirExact(ctx.dirs.quota, path.join(backup, "quota"));
  copyDirExact(ctx.dirs.meta, path.join(backup, "meta"));
  const copiedAt = nowIso();
  const sourceBrokerDigest = treeDigest(ctx.dirs.broker);
  const sourceQuotaDigest = treeDigest(ctx.dirs.quota);
  const sourceMetaDigest = treeDigest(ctx.dirs.meta);
  const backupBrokerDigest = treeDigest(path.join(backup, "broker"));
  const backupQuotaDigest = treeDigest(path.join(backup, "quota"));
  const backupMetaDigest = treeDigest(path.join(backup, "meta"));
  const manifest = buildManifest(backup, { source: ctx.runDir });
  writeJson(path.join(backup, "manifest.json"), manifest, 0o644);
  const verified = safeVerifyKit(backup);
  const finishedAt = nowIso();
  report.copy = {
    backup_dir: backup,
    started_at: startedAt,
    finished_at: finishedAt,
    duration_ms: ms() - started,
    manifest: {
      files: manifest.files.length,
      total_bytes: manifest.total_bytes,
      files_sha256: manifest.files_sha256,
      manifest_sha256: fileHashOrNull(path.join(backup, "manifest.json")),
    },
    verified,
    digests: {
      source_broker: sourceBrokerDigest,
      backup_broker: backupBrokerDigest,
      source_quota: sourceQuotaDigest,
      backup_quota: backupQuotaDigest,
      source_meta: sourceMetaDigest,
      backup_meta: backupMetaDigest,
    },
  };
  requireCheck(report, "copy.exact_broker", sourceBrokerDigest === backupBrokerDigest, {
    source: sourceBrokerDigest,
    backup: backupBrokerDigest,
  });
  requireCheck(report, "copy.exact_quota", sourceQuotaDigest === backupQuotaDigest, {
    source: sourceQuotaDigest,
    backup: backupQuotaDigest,
  });
  requireCheck(report, "copy.exact_meta", sourceMetaDigest === backupMetaDigest, {
    source: sourceMetaDigest,
    backup: backupMetaDigest,
  });
  requireCheck(report, "copy.manifest_verified", verified.ok === true, verified);
  return { backup, manifest, verified };
}

function restoreStandby(ctx, copy, report) {
  const standby = path.join(ctx.runDir, "standby");
  ensureDir(standby);
  const started = ms();
  const startedAt = nowIso();
  copyDirExact(path.join(copy.backup, "broker"), path.join(standby, "broker"));
  copyDirExact(path.join(copy.backup, "quota"), path.join(standby, "quota"));
  copyDirExact(path.join(copy.backup, "meta"), path.join(standby, "meta"));
  const verified = safeVerifyKit(standby, { manifestPath: path.join(copy.backup, "manifest.json") });
  const finishedAt = nowIso();
  report.restore = {
    standby_dir: standby,
    started_at: startedAt,
    finished_at: finishedAt,
    duration_ms: ms() - started,
    verified,
    paths: {
      broker: path.join(standby, "broker"),
      quota: path.join(standby, "quota"),
      meta: path.join(standby, "meta"),
    },
  };
  requireCheck(report, "restore.manifest_verified", verified.ok === true, verified);
  return { standby, verified };
}

async function startStandby(ctx, restore, report) {
  const started = await launchBroker({
    label: "standby",
    stateDir: path.join(restore.standby, "broker"),
    quotaDir: path.join(restore.standby, "quota"),
    metaDir: path.join(restore.standby, "meta"),
    tls: ctx.tlsFiles,
    evidence: ctx.evidence,
  });
  report.standby.ready = {
    ok: started.ok,
    ready: started.ready ?? null,
    exit_code: started.exit_code ?? null,
    timeout: started.timeout ?? false,
    stderr: started.stderr?.trim().slice(-4000) ?? "",
    pid: started.pid ?? null,
  };
  requireCheck(report, "standby.ready", started.ok === true, report.standby.ready);
  return { ...started, state: path.join(restore.standby, "broker"), quota: path.join(restore.standby, "quota"), meta: path.join(restore.standby, "meta") };
}

function verifyStandbyBaseline(ctx, sourceFacts, standby, report) {
  const spool = spoolFacts(standby.state);
  const quota = quotaFacts(standby.quota);
  const source = report.source.facts;
  const ready = standby.ready;
  const policyAudit = readTextOrNull(path.join(standby.state, "policy-audit.jsonl"));
  const sourceAudit = source.policy_audit ?? "";
  report.standby.baseline = {
    journal: {
      records: spool.records,
      truncated_bytes: spool.truncated_bytes,
      rotation_error: spool.rotation_error,
      segments: spool.segments,
      items_digest: spool.items_digest,
      last_msg_id: spool.last_msg_id,
    },
    quota: { sha256: quota.sha256, counters: quota.counters, buckets: quota.buckets },
    ready: {
      policy: ready.policy,
      quota: ready.quota,
      announce: ready.announce,
      trust: ready.trust,
      tls_fingerprint: ready.tls?.cert_fingerprint ?? null,
      journal: ready.journal,
    },
    policy_audit_prefix: sourceAudit !== "" && (policyAudit ?? "").startsWith(sourceAudit),
    policy_mode_sha256: fileHashOrNull(path.join(standby.state, "policy-mode.json")),
    registry_sha256: fileHashOrNull(path.join(standby.state, "registry.json")),
  };
  requireCheck(report, "standby.journal_records", spool.records === ctx.messages, {
    expected: ctx.messages,
    actual: spool.records,
  });
  requireCheck(report, "standby.journal_clean", spool.truncated_bytes === 0 && spool.rotation_error === null, {
    truncated_bytes: spool.truncated_bytes,
    rotation_error: spool.rotation_error,
  });
  requireCheck(
    report,
    "standby.segments_match",
    JSON.stringify(spool.segments) === JSON.stringify(source.journal.segments),
    { source: source.journal.segments, standby: spool.segments }
  );
  requireCheck(report, "standby.spool_prefix_match", spool.items_digest === source.journal.items_digest, {
    source_digest: source.journal.items_digest,
    standby_digest: spool.items_digest,
  });
  requireCheck(report, "standby.quota_state_match", quota.sha256 === source.quota.sha256, {
    source_sha256: source.quota.sha256,
    standby_sha256: quota.sha256,
  });
  requireCheck(
    report,
    "standby.quota_counters_match",
    JSON.stringify(quota.counters) === JSON.stringify(source.quota.counters),
    { source: source.quota.counters, standby: quota.counters }
  );
  requireCheck(
    report,
    "standby.rik_keyring",
    JSON.stringify(ready.announce?.keyring?.active ?? null) === JSON.stringify({ [REALM]: RIK_KEY_ID }),
    { ready_keyring: ready.announce?.keyring ?? null, expected_active: RIK_KEY_ID }
  );
  requireCheck(
    report,
    "standby.trust_pin",
    ready.trust?.realms?.includes(REALM) === true &&
      report.source.ready?.ready?.trust?.realms?.includes(REALM) === true &&
      fileHashOrNull(path.join(standby.meta, "trust.json")) === fileHashOrNull(ctx.trustFile),
    { trust_realms: ready.trust?.realms ?? null, trust_sha256: fileHashOrNull(path.join(standby.meta, "trust.json")) }
  );
  requireCheck(
    report,
    "standby.keyring_hash",
    fileHashOrNull(path.join(standby.meta, "rik-keyring.json")) === fileHashOrNull(ctx.keyringFile),
    { keyring_sha256: fileHashOrNull(path.join(standby.meta, "rik-keyring.json")) }
  );
  requireCheck(
    report,
    "standby.policy_mode",
    ready.policy?.mode === "enforce" &&
      ready.policy?.source === "policy-mode.json" &&
      report.standby.baseline.policy_mode_sha256 === source.policy_mode_sha256,
    { ready_policy: ready.policy, source_sha256: source.policy_mode_sha256, standby_sha256: report.standby.baseline.policy_mode_sha256 }
  );
  requireCheck(
    report,
    "standby.registry_hash",
    report.standby.baseline.registry_sha256 === source.registry_sha256,
    { source_sha256: source.registry_sha256, standby_sha256: report.standby.baseline.registry_sha256 }
  );
  requireCheck(
    report,
    "standby.tls_identity",
    ready.tls?.cert_fingerprint === ctx.tls.serverFingerprint,
    { ready: ready.tls?.cert_fingerprint ?? null, expected: ctx.tls.serverFingerprint }
  );
  requireCheck(report, "standby.policy_audit_prefix", report.standby.baseline.policy_audit_prefix === true, {
    note: "the standby appends its own serve-start audit line; the copied audit is a prefix",
  });
  return { spool, quota };
}

async function runStandbyScenario(ctx, standby, baseline, report) {
  const client = await connectBroker(standby.ready, ctx.tlsFiles);
  const sends = [];
  let new1 = null;
  let new2 = null;
  let retryAck = null;
  let denied = null;
  try {
    new1 = L.makeEnvelope(ctx.bridge, {
      body: "post-restore message 001",
      seq: ctx.messages + 101,
      topic: "info",
    });
    const ack1 = await sendEnvelope(client, new1);
    sends.push({ case: "post-restore-accepted-1", envelope_id: new1.id, ...sendDetails(ack1) });

    const sourceLast = report.source.last_envelope_id;
    // Recreate the exact last source envelope from the journal copy is not
    // needed: the server dedups by (origin realm, message id), so resending the
    // original object from the source phase is the strongest retry.
    const retry = await sendEnvelope(client, ctx.lastEnvelope);
    retryAck = retry;
    sends.push({ case: "post-restore-duplicate", envelope_id: ctx.lastEnvelope.id, ...sendDetails(retry) });

    new2 = L.makeEnvelope(ctx.bridge, {
      body: "post-restore message 002",
      seq: ctx.messages + 102,
      topic: "info",
    });
    const ack2 = await sendEnvelope(client, new2);
    sends.push({ case: "post-restore-accepted-2", envelope_id: new2.id, ...sendDetails(ack2) });

    const over = L.makeEnvelope(ctx.bridge, {
      body: "post-restore rate-limit probe",
      seq: ctx.messages + 103,
      topic: "info",
    });
    const overAck = await sendEnvelope(client, over);
    denied = overAck;
    sends.push({ case: "post-restore-rate-limit", envelope_id: over.id, ...sendDetails(overAck) });

    const rogueEnvelope = L.makeEnvelope(ctx.rogue, { body: "post-restore rogue probe", seq: 2, topic: "info" });
    const rogueAck = await sendEnvelope(client, rogueEnvelope);
    sends.push({ case: "post-restore-rogue", envelope_id: rogueEnvelope.id, ...sendDetails(rogueAck) });

    const revokedEnvelope = L.makeEnvelope(ctx.revoked, { body: "post-restore revoked probe", seq: 2, topic: "info" });
    const revokedAck = await sendEnvelope(client, revokedEnvelope);
    sends.push({ case: "post-restore-revoked", envelope_id: revokedEnvelope.id, ...sendDetails(revokedAck) });

    requireCheck(report, "standby.accepted_after_restore", ack1.state === "accepted" && ack2.state === "accepted", {
      first: sendDetails(ack1),
      second: sendDetails(ack2),
    });
    requireCheck(report, "standby.dedup_retry", retry.state === "duplicate", sendDetails(retry));
    requireCheck(
      report,
      "standby.rate_limit",
      overAck.state === "rejected" && overAck.code === "E_RATE_LIMIT",
      sendDetails(overAck)
    );
    requireCheck(
      report,
      "standby.rik.rogue_denied",
      rogueAck.state === "rejected" && rogueAck.code === "E_REALM_UNKNOWN",
      sendDetails(rogueAck)
    );
    requireCheck(
      report,
      "standby.rik.revoked_denied",
      revokedAck.state === "rejected" && revokedAck.code === "E_KEY_REVOKED",
      sendDetails(revokedAck)
    );
    report.standby.sends = sends;
  } finally {
    try {
      client.close();
    } catch {
      // ignore
    }
  }

  const spool = spoolFacts(standby.state);
  const quota = quotaFacts(standby.quota);
  const prefix = spool.items.slice(0, ctx.messages);
  const newItems = spool.items.slice(ctx.messages);
  report.standby.after = {
    journal: {
      records: spool.records,
      truncated_bytes: spool.truncated_bytes,
      rotation_error: spool.rotation_error,
      segments: spool.segments,
      items_digest: spool.items_digest,
      last_msg_id: spool.last_msg_id,
      new_items: newItems,
    },
    quota: { sha256: quota.sha256, counters: quota.counters, buckets: quota.buckets },
  };
  requireCheck(report, "standby.records_after", spool.records === ctx.messages + 2, {
    expected: ctx.messages + 2,
    actual: spool.records,
  });
  requireCheck(report, "standby.prefix_intact", digestValue(prefix) === report.source.facts.journal.items_digest, {
    prefix_records: prefix.length,
    prefix_digest: digestValue(prefix),
    source_digest: report.source.facts.journal.items_digest,
  });
  requireCheck(
    report,
    "standby.new_items",
    newItems.length === 2 && newItems[0].msg_id === new1.id && newItems[1].msg_id === new2.id,
    { new_items: newItems, expected_ids: [new1.id, new2.id] }
  );
  requireCheck(
    report,
    "standby.no_duplicate_consumption",
    spool.records === baseline.spool.records + 2 && retryAck.state === "duplicate" && denied.state === "rejected",
    { before: baseline.spool.records, after: spool.records, retry_state: retryAck.state, denied_state: denied.state }
  );
  requireCheck(
    report,
    "standby.quota_continued",
    quota.counters?.accepted === ctx.setup.quota_limit && quota.counters?.rejected === 1,
    { expected_accepted: ctx.setup.quota_limit, expected_rejected: 1, counters: quota.counters }
  );
  requireCheck(
    report,
    "standby.quota_rate_limit_counted",
    (quota.counters?.by_code?.E_RATE_LIMIT ?? 0) >= 1,
    { by_code: quota.counters?.by_code ?? null }
  );
  return { spool, quota };
}

async function stopStandby(standby, report) {
  const stopped = await stopProcess(standby.child);
  const closed = await endpointClosed(standby.ready.endpoint);
  report.standby.stop = {
    ...stopped,
    endpoint_closed: closed,
    finished_at: nowIso(),
  };
  requireCheck(report, "standby.stopped", stopped.stopped === true, { pid: standby.ready.pid, forced: stopped.forced ?? false });
  requireCheck(report, "standby.endpoint_closed", closed === true, { endpoint: standby.ready.endpoint });
}

// ---------------------------------------------------------------------------
// Negative cases
// ---------------------------------------------------------------------------

async function runNegatives(ctx, copy, report) {
  const tls = ctx.tlsFiles;
  const evidence = ctx.evidence;
  const baseDir = ensureDir(path.join(ctx.runDir, "negatives"));
  const results = [];

  function baseKit(name) {
    const dir = path.join(baseDir, name);
    copyDirExact(copy.backup, dir);
    return dir;
  }

  // 1. Truncated sealed segment: restore manifest must reject it and the broker
  //    must fail closed at open (an incomplete sealed tail is damage, not an
  //    unacknowledged append).
  {
    const dir = baseKit("truncated-sealed");
    const sealed = listSealedSegments(path.join(dir, "broker"))[0];
    const file = path.join(dir, "broker", sealed);
    const bytes = fs.readFileSync(file);
    fs.truncateSync(file, Math.max(0, bytes.length - 5));
    const verify = safeVerifyKit(dir);
    const start = await launchBroker({
      label: "negative-truncated-sealed",
      stateDir: path.join(dir, "broker"),
      quotaDir: path.join(dir, "quota"),
      metaDir: path.join(dir, "meta"),
      tls,
      timeoutMs: NEGATIVE_TIMEOUT_MS,
      evidence,
    });
    if (start.ok) await stopProcess(start.child);
    const pass = verify.ok === false && start.ok === false;
    results.push({
      id: "truncated_sealed",
      category: "truncated",
      expectation: "restore manifest rejects the shortened segment; broker open fails closed",
      restore_verify: verify,
      broker_start: {
        ok: start.ok,
        exit_code: start.exit_code ?? null,
        timeout: start.timeout ?? false,
        stderr_tail: start.stderr?.trim().slice(-4000) ?? "",
      },
      pass,
    });
  }

  // 2. Missing sealed segment: the manifest catches it. The broker has no
  //    segment index, so a direct broker start is not claimed to detect it; this
  //    is recorded as a known limitation in the runbook.
  {
    const dir = baseKit("missing-sealed");
    const sealed = listSealedSegments(path.join(dir, "broker"))[0];
    fs.rmSync(path.join(dir, "broker", sealed));
    const verify = safeVerifyKit(dir);
    const pass = verify.ok === false;
    results.push({
      id: "missing_sealed",
      category: "missing",
      expectation: "restore manifest rejects the missing segment",
      restore_verify: verify,
      broker_start: {
        ok: null,
        skipped: true,
        reason: "broker has no sealed-segment index; the manifest is the fail-closed gate",
      },
      pass,
    });
  }

  // 3. Permission/open denial: hold one required journal file with an exclusive
  //    OS handle. Both the restore read and the broker open must fail closed.
  //    This is a non-destructive permission probe (no ACL is modified).
  {
    const dir = baseKit("permission");
    const sealed = listSealedSegments(path.join(dir, "broker"))[0];
    const locked = path.join(dir, "broker", sealed);
    const readyFile = path.join(baseDir, "permission-lock-ready");
    let holder = null;
    let verify;
    let start;
    try {
      holder = await holdExclusiveFile(locked, readyFile);
      verify = safeVerifyKit(dir);
      start = await launchBroker({
        label: "negative-permission",
        stateDir: path.join(dir, "broker"),
        quotaDir: path.join(dir, "quota"),
        metaDir: path.join(dir, "meta"),
        tls,
        timeoutMs: NEGATIVE_TIMEOUT_MS,
        evidence,
      });
      if (start.ok) await stopProcess(start.child);
    } finally {
      await releaseHolder(holder);
    }
    const pass = verify.ok === false && start.ok === false;
    results.push({
      id: "permission_open_denied",
      category: "permission",
      expectation: "restore read fails; broker open fails closed while the file is held exclusively",
      lock_mode: process.platform === "win32" ? "exclusive-handle" : "mode-000",
      locked_file: sealed,
      restore_verify: verify,
      broker_start: {
        ok: start.ok,
        exit_code: start.exit_code ?? null,
        timeout: start.timeout ?? false,
        stderr_tail: start.stderr?.trim().slice(-4000) ?? "",
      },
      pass,
    });
  }

  // 4. Journal record version mismatch: a record with v!=0 is unsupported
  //    state, not something to skip.
  {
    const dir = baseKit("version-journal");
    const sealed = listSealedSegments(path.join(dir, "broker"))[0];
    mutateJournalVersion(path.join(dir, "broker", sealed));
    const start = await launchBroker({
      label: "negative-version-journal",
      stateDir: path.join(dir, "broker"),
      quotaDir: path.join(dir, "quota"),
      metaDir: path.join(dir, "meta"),
      tls,
      timeoutMs: NEGATIVE_TIMEOUT_MS,
      evidence,
    });
    if (start.ok) await stopProcess(start.child);
    const pass = start.ok === false;
    results.push({
      id: "version_journal",
      category: "version",
      expectation: "broker refuses a journal record with an unsupported version",
      restore_verify: null,
      broker_start: {
        ok: start.ok,
        exit_code: start.exit_code ?? null,
        timeout: start.timeout ?? false,
        stderr_tail: start.stderr?.trim().slice(-4000) ?? "",
      },
      pass,
    });
  }

  // 5. Policy-state version/format mismatch: serve refuses before listening.
  {
    const dir = baseKit("version-policy");
    mutateJsonFormat(path.join(dir, "broker", "policy-mode.json"), "mf-policy-mode/999");
    const start = await launchBroker({
      label: "negative-version-policy",
      stateDir: path.join(dir, "broker"),
      quotaDir: path.join(dir, "quota"),
      metaDir: path.join(dir, "meta"),
      tls,
      timeoutMs: NEGATIVE_TIMEOUT_MS,
      evidence,
    });
    if (start.ok) await stopProcess(start.child);
    const pass = start.ok === false;
    results.push({
      id: "version_policy",
      category: "version",
      expectation: "serve refuses an unknown policy-mode format before listening",
      restore_verify: null,
      broker_start: {
        ok: start.ok,
        exit_code: start.exit_code ?? null,
        timeout: start.timeout ?? false,
        stdout_tail: start.stdout?.trim().slice(-2000) ?? "",
        stderr_tail: start.stderr?.trim().slice(-4000) ?? "",
      },
      pass,
    });
  }

  // 6/7. Quota-state version mismatch and missing quota store: the broker may
  //      start, but the first admit must fail closed and no record may be
  //      appended.
  for (const variant of [
    {
      id: "version_quota",
      name: "version-quota",
      category: "version",
      mutate: (dir) => mutateJsonFormat(path.join(dir, "quota", "quota.json"), "mf-quota/999"),
      expectation: "quota format mismatch is rejected at admit; nothing is appended",
    },
    {
      id: "missing_quota",
      name: "missing-quota",
      category: "missing",
      mutate: (dir) => fs.rmSync(path.join(dir, "quota", "quota.json")),
      expectation: "missing quota store is rejected at admit; nothing is appended",
    },
  ]) {
    const dir = baseKit(variant.name);
    variant.mutate(dir);
    const before = countRecordsSafe(path.join(dir, "broker"));
    const started = await launchBroker({
      label: `negative-${variant.name}`,
      stateDir: path.join(dir, "broker"),
      quotaDir: path.join(dir, "quota"),
      metaDir: path.join(dir, "meta"),
      tls,
      timeoutMs: NEGATIVE_TIMEOUT_MS,
      evidence,
    });
    let ack = null;
    let connectError = null;
    if (started.ok) {
      let client = null;
      try {
        client = await connectBroker(started.ready, tls);
        const envelope = L.makeEnvelope(ctx.bridge, { body: `${variant.id} probe`, seq: 1, topic: "info" });
        ack = await sendEnvelope(client, envelope);
      } catch (err) {
        connectError = { code: err.code ?? "E_INTERNAL", message: err.message };
      } finally {
        if (client) {
          try {
            client.close();
          } catch {
            // ignore
          }
        }
      }
      await stopProcess(started.child);
    }
    const after = countRecordsSafe(path.join(dir, "broker"));
    const noAppend =
      before.ok === false || after.ok === false ? true : before.records === after.records;
    const rejected = started.ok === false || ack === null || ack.state !== "accepted";
    const pass = rejected && noAppend;
    results.push({
      id: variant.id,
      category: variant.category,
      expectation: variant.expectation,
      restore_verify: null,
      broker_start: {
        ok: started.ok,
        exit_code: started.exit_code ?? null,
        timeout: started.timeout ?? false,
        stderr_tail: started.stderr?.trim().slice(-4000) ?? "",
      },
      ack,
      connect_error: connectError,
      records_before: before,
      records_after: after,
      pass,
    });
  }

  report.negatives = results;
  for (const result of results) {
    addCheck(report, `negative.${result.id}`, result.pass === true, {
      category: result.category,
      expectation: result.expectation,
    });
  }
  requireCheck(report, "negatives.all_pass", results.every((result) => result.pass === true), {
    cases: results.map((result) => ({ id: result.id, pass: result.pass })),
  });
  evidence.writeJson("negatives.json", results);
  return results;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

async function runDrill(opts, report) {
  const started = ms();
  const runId = opts.runId ?? `m52b-${stamp()}-${crypto.randomBytes(3).toString("hex")}`;
  const root = opts.root ?? defaultRoot();
  const runDir = path.join(root, "runs", runId);
  const evidenceDir = opts.evidenceDir ?? defaultEvidenceRoot(runId);
  if (fs.existsSync(runDir)) throw new UsageError(`run directory already exists: ${runDir}`);
  ensureDir(path.dirname(runDir));
  ensureDir(runDir);
  ensureDir(evidenceDir);
  const evidence = makeEvidence(evidenceDir);

  report.tool = TOOL;
  report.schema = SCHEMA;
  report.run_id = runId;
  report.started_at = nowIso();
  report.git = gitInfo();
  report.paths = { root, run_dir: runDir, evidence_dir: evidenceDir, out: opts.out };
  report.scope = {
    test_realm: true,
    loopback_only: true,
    production: false,
    live_mailbox: false,
    push: false,
    ports: "ephemeral loopback only",
    note: "no production, DSH, mailbox, 3080/3081/3090 or remote action",
  };
  report.argv = process.argv.slice(2);
  activeEvidence = evidence;
  report.evidence = {
    dir: evidence.dir,
    logs_dir: evidence.logsDir,
    manifest: path.join(evidence.dir, "MANIFEST.md"),
  };

  const ctx = createRealm({ runDir, messages: opts.messages });
  ctx.evidence = evidence;
  report.setup = ctx.setup;
  evidence.writeJson("setup.json", ctx.setup);
  report.timeline = { setup_ms: ms() - started };

  const sourceStartedAt = ms();
  const source = await launchBroker({
    label: "source",
    stateDir: ctx.dirs.broker,
    quotaDir: ctx.dirs.quota,
    metaDir: ctx.dirs.meta,
    tls: ctx.tlsFiles,
    evidence,
  });
  report.timeline.source_start_ms = ms() - sourceStartedAt;
  report.source = {
    ready: {
      ok: source.ok,
      ready: source.ready ?? null,
      exit_code: source.exit_code ?? null,
      timeout: source.timeout ?? false,
      stderr: source.stderr?.trim().slice(-4000) ?? "",
      pid: source.pid ?? null,
    },
  };
  requireCheck(report, "source.ready", source.ok === true, report.source.ready);
  evidence.writeJson("source-ready.json", source.ready);
  report.source.ready_at = source.ready_at;

  await runSourceScenario(ctx, source, report);
  await stopSource(source, report);

  const sourceFactsCapturedAt = ms();
  const { sourceFacts } = captureSourceFacts(ctx, report);
  report.timeline.source_facts_ms = ms() - sourceFactsCapturedAt;
  evidence.writeJson("source-spool.json", sourceFacts.raw);
  evidence.writeJson("source-quota-report.json", report.source.facts.quota);

  const copy = await coldCopy(ctx, report);
  evidence.writeJson("backup-manifest.json", copy.manifest);

  const restore = restoreStandby(ctx, copy, report);
  const standby = await startStandby(ctx, restore, report);
  evidence.writeJson("standby-ready.json", standby.ready);

  const baselineStartedAt = ms();
  const baseline = verifyStandbyBaseline(ctx, sourceFacts, standby, report);
  report.timeline.standby_baseline_ms = ms() - baselineStartedAt;
  evidence.writeJson("standby-spool-before.json", baseline.spool.raw);
  evidence.writeJson("standby-quota-before.json", report.standby.baseline.quota);

  const afterStartedAt = ms();
  const after = await runStandbyScenario(ctx, standby, baseline, report);
  report.timeline.standby_after_ms = ms() - afterStartedAt;
  evidence.writeJson("standby-spool-after.json", after.spool.raw);
  evidence.writeJson("standby-quota-after.json", report.standby.after.quota);

  const verifiedAt = ms();
  const stopBegin = Date.parse(report.source.stop.started_at);
  const stopComplete = Date.parse(report.source.stop.finished_at);
  const standbyReadyAt = Date.parse(standby.ready_at);
  report.rto = {
    detect_stop_begin: report.source.stop.started_at,
    stop_complete: report.source.stop.finished_at,
    standby_ready: standby.ready_at,
    verified_at: new Date(verifiedAt).toISOString(),
    detect_to_ready_ms: standbyReadyAt - stopBegin,
    detect_to_verified_ms: verifiedAt - stopBegin,
    stop_to_verified_ms: verifiedAt - stopComplete,
    limit_ms: RTO_LIMIT_MS,
  };
  requireCheck(report, "rto.under_30_min", report.rto.detect_to_verified_ms <= RTO_LIMIT_MS, report.rto);

  const sourceRecords = report.source.facts.journal.records;
  const standbyBefore = report.standby.baseline.journal.records;
  const standbyAfter = report.standby.after.journal.records;
  report.rpo = {
    acked_records_source: sourceRecords,
    acked_records_standby_before_new: standbyBefore,
    acked_records_standby_after_new: standbyAfter,
    lost_records: sourceRecords - standbyBefore,
    duplicate_consumption: standbyAfter - standbyBefore - 2,
    note: "copy was taken after the source was stopped; post-restore accepted 2 new records and retried 1 already-accepted record",
  };
  requireCheck(report, "rpo.zero_lost", report.rpo.lost_records === 0, report.rpo);
  requireCheck(report, "rpo.zero_duplicate_consumption", report.rpo.duplicate_consumption === 0, report.rpo);
  report.cursor = {
    definition: "durable spool prefix + dedup/replay position; the broker has no separate consumer-cursor file",
    source: {
      records: sourceRecords,
      last_msg_id: report.source.facts.journal.last_msg_id,
      items_digest: report.source.facts.journal.items_digest,
    },
    standby_before: {
      records: standbyBefore,
      last_msg_id: report.standby.baseline.journal.last_msg_id,
      items_digest: report.standby.baseline.journal.items_digest,
    },
    standby_after: {
      records: standbyAfter,
      last_msg_id: report.standby.after.journal.last_msg_id,
      items_digest: report.standby.after.journal.items_digest,
    },
    prefix_preserved: report.standby.baseline.journal.items_digest === report.source.facts.journal.items_digest,
    advanced_by: standbyAfter - standbyBefore,
    dedup_retry: report.standby.sends.find((send) => send.case === "post-restore-duplicate")?.state ?? null,
    duplicate_consumption: report.rpo.duplicate_consumption,
  };
  requireCheck(report, "cursor.prefix_preserved", report.cursor.prefix_preserved === true, report.cursor);
  requireCheck(report, "cursor.advance_exactly_new", report.cursor.advanced_by === 2, report.cursor);
  requireCheck(
    report,
    "no_writer_overlap",
    pidAlive(source.ready.pid) === false && pidAlive(standby.ready.pid) === true,
    { source_pid_alive: pidAlive(source.ready.pid), standby_pid_alive: pidAlive(standby.ready.pid) }
  );

  await stopStandby(standby, report);

  if (!opts.skipNegatives) {
    const negativesStartedAt = ms();
    await runNegatives(ctx, copy, report);
    report.timeline.negatives_ms = ms() - negativesStartedAt;
  } else {
    report.negatives = [];
    report.timeline.negatives_ms = 0;
  }

  report.timeline.total_ms = ms() - started;
  report.finished_at = nowIso();
  evidence.writeJson("timeline.json", { ...report.timeline, rto: report.rto, rpo: report.rpo });
  evidence.writeJson("source-facts.json", report.source.facts);
  evidence.writeJson("standby-facts.json", { baseline: report.standby.baseline, after: report.standby.after });
}

async function main(argv) {
  let opts;
  try {
    opts = parseArgs(argv);
    if (opts.help) {
      process.stdout.write(`${USAGE}\n`);
      return 0;
    }
    const root = assertSafeRoot(opts.root ?? defaultRoot());
    const runId = opts.runId ?? `m52b-${stamp()}-${crypto.randomBytes(3).toString("hex")}`;
    opts.root = root;
    opts.runId = runId;
    opts.evidenceDir = assertSafeEvidence(opts.evidenceDir ?? defaultEvidenceRoot(runId));
    if (fs.existsSync(opts.evidenceDir) && fs.readdirSync(opts.evidenceDir).length > 0) {
      throw new UsageError(`--evidence-dir must be empty (use a fresh directory per run): ${opts.evidenceDir}`);
    }
    if (opts.out !== null) opts.out = assertSafeOut(opts.out);
  } catch (err) {
    if (err instanceof UsageError) {
      process.stderr.write(`cold-standby-drill: ${err.message}\n\n${USAGE}\n`);
      return 2;
    }
    throw err;
  }

  const report = { checks: [], source: {}, standby: {}, negatives: [] };
  let exitCode = 0;
  try {
    await runDrill(opts, report);
  } catch (err) {
    exitCode = 1;
    report.error = {
      code: err.code ?? "E_INTERNAL",
      reason: err.reason ?? null,
      message: err.message,
      detail: err.detail ?? null,
      stack: err.stack ?? null,
    };
    addCheck(report, "drill.completed", false, { message: err.message });
  } finally {
    for (const child of [...children]) {
      try {
        await stopProcess(child, { timeoutMs: 5000 });
      } catch {
        // best effort
      }
    }
    for (const holder of [...holders]) {
      try {
        await releaseHolder(holder);
      } catch {
        // best effort
      }
    }
    const ok = report.checks.length > 0 && report.checks.every((check) => check.ok === true) && !report.error;
    report.ok = ok;
    report.finished_at = report.finished_at ?? nowIso();
    if (activeEvidence) {
      try {
        activeEvidence.writeJson("drill.json", report);
        const manifest = activeEvidence.finalize();
        report.evidence.files = manifest.files;
        report.evidence.manifest = manifest.manifest;
      } catch (err) {
        report.error = { ...(report.error ?? {}), evidence_error: err.message };
        report.ok = false;
        exitCode = 1;
      }
    }
    if (opts.out) {
      try {
        writeJson(opts.out, report, 0o644);
      } catch (err) {
        report.error = { ...(report.error ?? {}), out_error: err.message };
        report.ok = false;
        exitCode = 1;
      }
    }
    process.stdout.write(`${JSON.stringify(report)}\n`);
    if (!ok) exitCode = 1;
  }
  return exitCode;
}

main(process.argv.slice(2))
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`cold-standby-drill: fatal: ${err.stack ?? err.message}\n`);
    process.exitCode = 2;
  });
