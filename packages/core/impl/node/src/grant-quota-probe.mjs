// M2.4 shared-volume capability probe.
//
// Shared (Shape B/C) grant quota may only start on a volume that passes the
// checks below on the actual state directory. The probe is deliberately
// conservative: a multi-host check without a second host is `NOT_RUN`, never a
// silent pass, and only an overall `PASS` authorizes shared mode.
//
// Result file: <grant-state-dir>/shared/probe.json (mf-grant-quota-probe/1).
// This module has no dependency on the grant-quota modules; the caller maps a
// failed gate to its own E_POLICY/quota_store_unsupported error.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

export const PROBE_FORMAT = "mf-grant-quota-probe/1";
export const PROBE_FILE = "probe.json";
export const PROBE_MULTI_HOST_FILE = "probe.multi-host.json";
export const PROBE_CHILD_FORMAT = "mf-grant-quota-probe-child/1";
export const PROBE_SCOPES = ["same-host", "multi-host"];
export const PROBE_STATUSES = ["PASS", "FAIL", "NOT_RUN"];
export const CHECK_STATUSES = ["PASS", "FAIL", "NOT_RUN", "UNSUPPORTED"];

export const PROBE_CHECK_IDS = [
  "store_dir",
  "exclusive_create",
  "atomic_replace",
  "file_fsync",
  "dir_fsync",
  "multi_process_visibility",
  "exclusive_lock",
  "lock_timeout",
  "stale_takeover",
  "monotonic_clock",
  "wall_clock_consistency",
  "cross_process_clock_offset",
  "cross_host_visibility",
  "cross_host_clock_offset",
  "evidence_persist",
];

// Checks that must pass for a same-host shared store. `dir_fsync` is
// informative only (Windows cannot fsync a directory) and the cross-host
// checks are not runnable without a second host.
export const REQUIRED_SAME_HOST_CHECKS = [
  "store_dir",
  "exclusive_create",
  "atomic_replace",
  "file_fsync",
  "multi_process_visibility",
  "exclusive_lock",
  "lock_timeout",
  "stale_takeover",
  "monotonic_clock",
  "wall_clock_consistency",
  "cross_process_clock_offset",
  "evidence_persist",
];

export const REQUIRED_MULTI_HOST_CHECKS = [
  ...REQUIRED_SAME_HOST_CHECKS,
  "cross_host_visibility",
  "cross_host_clock_offset",
];

const PROBE_TTL_MS = 2_000;
const LOCK_PROBE_TIMEOUT_MS = 500;
const STALE_PROBE_MS = 1_000;
const CHILD_TIMEOUT_MS = 20_000;
const CHILD_PATH = fileURLToPath(new URL("./grant-quota-probe-child.mjs", import.meta.url));

function canonicalTimestamp(ms) {
  return new Date(ms).toISOString();
}

function monoMs() {
  return Number(process.hrtime.bigint() / 1_000_000n);
}

function sleepSync(ms) {
  if (ms > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function probePaths(dir, token) {
  const prefix = path.join(dir, `.probe-${token}`);
  return {
    request: `${prefix}.request.json`,
    parentLock: `${prefix}.parent.lock`,
    staleLock: `${prefix}.stale.lock`,
    parentValue: `${prefix}.parent-value.json`,
    childValue: `${prefix}.child-value.json`,
    childLock: `${prefix}.child.lock`,
    create: `${prefix}.create`,
    replace: `${prefix}.replace.json`,
    replaceTemp: `${prefix}.replace.tmp`,
  };
}

function atomicWrite(file, value) {
  const dir = path.dirname(file);
  const temporary = path.join(dir, `.${path.basename(file)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  let fd = null;
  try {
    fd = fs.openSync(temporary, "wx", 0o600);
    fs.writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(temporary, file);
    return { ok: true };
  } catch (err) {
    return { ok: false, error: err.code ?? err.message };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // best effort
      }
    }
    try {
      fs.unlinkSync(temporary);
    } catch {
      // best effort
    }
  }
}

function check(id, status, detail = null) {
  return { id, status, detail };
}

function safeUnlink(file) {
  try {
    fs.unlinkSync(file);
  } catch {
    // best effort
  }
}

function cleanupProbeFiles(paths) {
  for (const file of Object.values(paths)) safeUnlink(file);
}

function classifyDirFsyncError(err) {
  const code = err && err.code ? err.code : "UNKNOWN";
  return ["EPERM", "EINVAL", "EBADF", "EISDIR", "ENOTSUP", "ENOSYS", "EACCES"].includes(code)
    ? "UNSUPPORTED"
    : "FAIL";
}

function runChildProbe(dir, token, expectedValue, childPath = CHILD_PATH) {
  const paths = probePaths(dir, token);
  const request = {
    format: PROBE_CHILD_FORMAT,
    token,
    expected_value: expectedValue,
    reads: 64,
    stale_ms: STALE_PROBE_MS,
    created_at: new Date().toISOString(),
  };
  const requestWrite = atomicWrite(paths.request, request);
  if (!requestWrite.ok) return { ok: false, error: `request write failed: ${requestWrite.error}` };
  const valueWrite = atomicWrite(paths.parentValue, { token, value: expectedValue });
  if (!valueWrite.ok) return { ok: false, error: `parent value write failed: ${valueWrite.error}` };
  let parentLockFd = null;
  try {
    parentLockFd = fs.openSync(paths.parentLock, "wx", 0o600);
    fs.writeFileSync(parentLockFd, JSON.stringify({ owner: "probe-parent", token }), "utf8");
    fs.closeSync(parentLockFd);
    parentLockFd = null;
    const staleFd = fs.openSync(paths.staleLock, "wx", 0o600);
    fs.writeFileSync(staleFd, JSON.stringify({ owner: "stale", token: "stale" }), "utf8");
    fs.closeSync(staleFd);
    const staleTime = new Date(Date.now() - STALE_PROBE_MS * 5);
    fs.utimesSync(paths.staleLock, staleTime, staleTime);
  } catch (err) {
    if (parentLockFd !== null) {
      try {
        fs.closeSync(parentLockFd);
      } catch {
        // best effort
      }
    }
    return { ok: false, error: `lock setup failed: ${err.code ?? err.message}` };
  }

  const startedWall = Date.now();
  const spawned = spawnSync(process.execPath, [childPath, dir, token], {
    encoding: "utf8",
    timeout: CHILD_TIMEOUT_MS,
    windowsHide: true,
  });
  const line = (spawned.stdout ?? "").trim().split(/\r?\n/).filter(Boolean).pop() ?? "";
  let child = null;
  if (line.length > 0) {
    try {
      child = JSON.parse(line);
    } catch {
      child = null;
    }
  }
  const failure =
    spawned.error !== undefined && spawned.error !== null
      ? `child did not finish: ${spawned.error.code ?? spawned.error.message}`
      : spawned.status !== 0
        ? `child exited ${spawned.status}: ${(spawned.stderr ?? "").trim().slice(0, 200)}`
        : child === null
          ? "child produced no JSON result"
          : child.ok === false
            ? `child failed: ${child.error ?? "unknown"}`
            : null;
  return {
    ok: failure === null,
    error: failure,
    child,
    paths,
    started_wall_ms: startedWall,
  };
}

/**
 * Probe the volume behind `dir`. Returns a structured result; it never throws
 * for a volume failure (the result carries FAIL/NOT_RUN checks instead).
 *
 * @param {string} dir the shared store directory (normally <stateDir>/shared)
 * @param {{scope?: "same-host"|"multi-host", now?: string, childPath?: string}} [options]
 */
export function runVolumeProbe(dir, options = {}) {
  const scope = options.scope === "multi-host" ? "multi-host" : "same-host";
  const childPath = typeof options.childPath === "string" && options.childPath.length > 0
    ? options.childPath
    : CHILD_PATH;
  const startedWall = Date.now();
  const startedMono = monoMs();
  const checks = [];
  const token = crypto.randomUUID();
  const paths = probePaths(dir, token);
  const result = {
    format: PROBE_FORMAT,
    status: "FAIL",
    scope,
    host: os.hostname(),
    platform: `${process.platform}/${process.arch}`,
    impl: "node",
    dir,
    pid: process.pid,
    token,
    started_at: canonicalTimestamp(startedWall),
    finished_at: null,
    elapsed_ms: 0,
    checks,
  };

  let storeReady = false;
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    storeReady = true;
    checks.push(check("store_dir", "PASS", null));
  } catch (err) {
    checks.push(check("store_dir", "FAIL", { error: err.code ?? err.message }));
  }

  if (storeReady) {
    // Exclusive create and file fsync.
    let exclusiveOk = false;
    let fileFsyncOk = false;
    let exclusiveDetail = null;
    let createFd = null;
    try {
      createFd = fs.openSync(paths.create, "wx", 0o600);
      fs.writeFileSync(createFd, "mf-grant-quota-probe\n", "utf8");
      try {
        fs.fsyncSync(createFd);
        fileFsyncOk = true;
      } catch (err) {
        exclusiveDetail = { fsync_error: err.code ?? err.message };
      }
      fs.closeSync(createFd);
      createFd = null;
      try {
        fs.closeSync(fs.openSync(paths.create, "wx", 0o600));
        exclusiveOk = false;
        exclusiveDetail = { error: "second exclusive create succeeded" };
      } catch (err) {
        exclusiveOk = err.code === "EEXIST";
        if (!exclusiveOk) exclusiveDetail = { error: err.code ?? err.message };
      }
    } catch (err) {
      exclusiveDetail = { error: err.code ?? err.message };
    } finally {
      if (createFd !== null) {
        try {
          fs.closeSync(createFd);
        } catch {
          // best effort
        }
      }
      safeUnlink(paths.create);
    }
    checks.push(check("exclusive_create", exclusiveOk ? "PASS" : "FAIL", exclusiveDetail));
    checks.push(check("file_fsync", fileFsyncOk ? "PASS" : "FAIL", fileFsyncOk ? null : { error: "fsync failed" }));

    // Atomic replace: a reader must always see a complete version.
    let replaceOk = true;
    let replaceDetail = null;
    for (let version = 1; version <= 2; version += 1) {
      const payload = { token, version, padding: "x".repeat(4096) };
      let fd = null;
      try {
        fd = fs.openSync(paths.replaceTemp, "wx", 0o600);
        fs.writeFileSync(fd, `${JSON.stringify(payload)}\n`, "utf8");
        fs.fsyncSync(fd);
        fs.closeSync(fd);
        fd = null;
        fs.renameSync(paths.replaceTemp, paths.replace);
        const readBack = JSON.parse(fs.readFileSync(paths.replace, "utf8"));
        if (readBack.token !== token || readBack.version !== version) {
          replaceOk = false;
          replaceDetail = { error: `version ${version} read-back mismatch` };
          break;
        }
      } catch (err) {
        replaceOk = false;
        replaceDetail = { error: err.code ?? err.message, version };
        break;
      } finally {
        if (fd !== null) {
          try {
            fs.closeSync(fd);
          } catch {
            // best effort
          }
        }
        safeUnlink(paths.replaceTemp);
      }
    }
    safeUnlink(paths.replace);
    checks.push(check("atomic_replace", replaceOk ? "PASS" : "FAIL", replaceDetail));

    // Directory fsync is not available on every platform (Windows: EPERM).
    let dirFsync = "UNSUPPORTED";
    let dirFsyncDetail = null;
    try {
      const fd = fs.openSync(dir, "r");
      try {
        fs.fsyncSync(fd);
        dirFsync = "PASS";
      } finally {
        fs.closeSync(fd);
      }
    } catch (err) {
      dirFsync = classifyDirFsyncError(err);
      dirFsyncDetail = { error: err.code ?? err.message };
    }
    checks.push(check("dir_fsync", dirFsync, dirFsyncDetail));

    // Child-process checks: visibility, lock exclusivity, stale takeover,
    // clock offset.
    const childRun = runChildProbe(dir, token, `${token}:value`, childPath);
    if (!childRun.ok) {
      const detail = { error: childRun.error };
      checks.push(check("multi_process_visibility", "FAIL", detail));
      checks.push(check("exclusive_lock", "FAIL", detail));
      checks.push(check("lock_timeout", "FAIL", detail));
      checks.push(check("stale_takeover", "FAIL", detail));
      checks.push(check("cross_process_clock_offset", "FAIL", detail));
    } else {
      const child = childRun.child;
      let childValueSeen = false;
      let childValueDetail = null;
      try {
        const value = JSON.parse(fs.readFileSync(paths.childValue, "utf8"));
        childValueSeen = value.token === token && value.pid === child.pid;
        if (!childValueSeen) childValueDetail = { error: "child value token/pid mismatch" };
      } catch (err) {
        childValueDetail = { error: err.code ?? err.message };
      }
      const visibility = child.visibility ?? {};
      const visible =
        visibility.ok === true &&
        visibility.partial_reads === 0 &&
        visibility.mismatches === 0 &&
        visibility.reads > 0 &&
        childValueSeen;
      checks.push(check("multi_process_visibility", visible ? "PASS" : "FAIL",
        visible ? { reads: visibility.reads } : { ...visibility, child_value_seen: childValueSeen, ...(childValueDetail ?? {}) }));

      let parentLockStillOwned = false;
      try {
        const lock = JSON.parse(fs.readFileSync(paths.parentLock, "utf8"));
        parentLockStillOwned = lock.token === token && lock.owner === "probe-parent";
      } catch {
        parentLockStillOwned = false;
      }
      const exclusiveOkChild = child.exclusive_lock?.ok === true;
      checks.push(check("exclusive_lock", exclusiveOkChild && parentLockStillOwned ? "PASS" : "FAIL", {
        child_exclusive: exclusiveOkChild,
        live_parent_lock_preserved: parentLockStillOwned,
      }));

      const lockTimeout = child.live_lock_blocked ?? {};
      const lockTimeoutOk =
        lockTimeout.ok === true &&
        Number.isFinite(lockTimeout.elapsed_ms) &&
        lockTimeout.elapsed_ms <= LOCK_PROBE_TIMEOUT_MS + PROBE_TTL_MS;
      checks.push(check("lock_timeout", lockTimeoutOk ? "PASS" : "FAIL", {
        blocked: lockTimeout.ok === true,
        elapsed_ms: lockTimeout.elapsed_ms ?? null,
      }));

      let staleOwnerMatches = false;
      try {
        const stale = JSON.parse(fs.readFileSync(paths.staleLock, "utf8"));
        staleOwnerMatches = stale.owner === "probe-child" && stale.token === token;
      } catch {
        staleOwnerMatches = false;
      }
      const staleOk = child.stale_takeover?.ok === true && staleOwnerMatches;
      checks.push(check("stale_takeover", staleOk ? "PASS" : "FAIL", {
        child_takeover: child.stale_takeover?.ok === true,
        stale_lock_owner: staleOwnerMatches,
      }));

      const expectedWall = childRun.started_wall_ms;
      const childWall = Number(child.started_wall_ms);
      const clockOffset = Number.isFinite(childWall) ? Math.abs(childWall - expectedWall) : null;
      checks.push(check("cross_process_clock_offset", clockOffset !== null && clockOffset <= PROBE_TTL_MS * 5
        ? "PASS"
        : "FAIL", { offset_ms: clockOffset, tolerance_ms: PROBE_TTL_MS * 5 }));
    }
  } else {
    for (const id of [
      "exclusive_create",
      "atomic_replace",
      "file_fsync",
      "dir_fsync",
      "multi_process_visibility",
      "exclusive_lock",
      "lock_timeout",
      "stale_takeover",
      "cross_process_clock_offset",
    ]) {
      checks.push(check(id, "NOT_RUN", { error: "store directory is unavailable" }));
    }
  }

  // Monotonic clock: lease deadlines depend on it.
  let monotonicOk = false;
  let monotonicDetail = null;
  try {
    const first = process.hrtime.bigint();
    sleepSync(20);
    const second = process.hrtime.bigint();
    monotonicOk = second > first && second - first >= 10_000_000n;
    monotonicDetail = { delta_ms: Number(second - first) / 1_000_000 };
  } catch (err) {
    monotonicDetail = { error: err.code ?? err.message };
  }
  checks.push(check("monotonic_clock", monotonicOk ? "PASS" : "FAIL", monotonicDetail));

  // Wall clock must move forward consistently with the monotonic clock during
  // the probe; a jump is a clock-consistency failure, not a volume failure.
  const finishedWall = Date.now();
  const wallDelta = finishedWall - startedWall;
  const wallMonoDelta = monoMs() - startedMono;
  const wallSkew = Math.abs(wallDelta - wallMonoDelta);
  checks.push(check("wall_clock_consistency", wallSkew <= PROBE_TTL_MS * 5 ? "PASS" : "FAIL", {
    wall_delta_ms: wallDelta,
    monotonic_delta_ms: wallMonoDelta,
    skew_ms: wallSkew,
    tolerance_ms: PROBE_TTL_MS * 5,
  }));

  // Without a second host these can never pass, so they are always NOT_RUN in
  // this implementation. The overall status therefore cannot authorize a
  // multi-host claim.
  checks.push(check("cross_host_visibility", "NOT_RUN", { reason: "no second host configured" }));
  checks.push(check("cross_host_clock_offset", "NOT_RUN", { reason: "no second host configured" }));

  // Persist evidence before the final status is computed; the write itself is
  // a check. A second write reflects a failed persistence.
  checks.push(check("evidence_persist", "PASS", null));
  result.status = computeStatus(checks, scope);
  result.finished_at = canonicalTimestamp(Date.now());
  result.elapsed_ms = Date.now() - startedWall;
  const evidencePath = path.join(dir, scope === "multi-host" ? PROBE_MULTI_HOST_FILE : PROBE_FILE);
  let persisted = atomicWrite(evidencePath, result);
  if (!persisted.ok) {
    const index = checks.findIndex((entry) => entry.id === "evidence_persist");
    checks[index] = check("evidence_persist", "FAIL", { error: persisted.error });
    result.status = computeStatus(checks, scope);
    result.finished_at = canonicalTimestamp(Date.now());
    result.elapsed_ms = Date.now() - startedWall;
    persisted = atomicWrite(evidencePath, result);
  }
  result.persisted = persisted.ok;
  result.evidence_file = persisted.ok ? evidencePath : null;
  cleanupProbeFiles(paths);
  return result;
}

export function computeStatus(checks, scope = "same-host") {
  const required = scope === "multi-host" ? REQUIRED_MULTI_HOST_CHECKS : REQUIRED_SAME_HOST_CHECKS;
  const byId = new Map(checks.map((entry) => [entry.id, entry]));
  let status = "PASS";
  for (const id of required) {
    const entry = byId.get(id);
    if (entry === undefined) return "FAIL";
    if (entry.status === "FAIL") return "FAIL";
    if (entry.status !== "PASS" && status === "PASS") status = "NOT_RUN";
  }
  return status;
}

export function probeDir(stateDir) {
  return path.join(stateDir, "shared");
}

export function probeFilePath(stateDir, scope = "same-host") {
  const file = scope === "multi-host" ? PROBE_MULTI_HOST_FILE : PROBE_FILE;
  return path.join(probeDir(stateDir), file);
}

export function readProbeEvidence(stateDir, scope = "same-host") {
  const file = probeFilePath(stateDir, scope);
  if (!fs.existsSync(file)) return { present: false, valid: false, error: "probe evidence is missing" };
  let raw;
  try {
    raw = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    return { present: true, valid: false, error: `probe evidence cannot be parsed: ${err.message}` };
  }
  const invalid = validateProbeResult(raw);
  if (invalid !== null) return { present: true, valid: false, error: invalid };
  if (raw.scope !== scope) {
    return { present: true, valid: false, error: `probe evidence scope is ${raw.scope}, expected ${scope}` };
  }
  return { present: true, valid: true, evidence: raw };
}

function validateProbeResult(raw) {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return "probe evidence must be an object";
  if (raw.format !== PROBE_FORMAT) return "probe evidence has an unsupported format";
  if (!PROBE_SCOPES.includes(raw.scope)) return "probe evidence scope is invalid";
  if (!PROBE_STATUSES.includes(raw.status)) return "probe evidence status is invalid";
  if (!Array.isArray(raw.checks) || raw.checks.length < PROBE_CHECK_IDS.length || raw.checks.length > 64) {
    return "probe evidence checks are invalid";
  }
  const seen = new Set();
  for (const entry of raw.checks) {
    if (typeof entry !== "object" || entry === null || typeof entry.id !== "string") {
      return "probe evidence check is invalid";
    }
    if (!PROBE_CHECK_IDS.includes(entry.id)) return `probe evidence check ${entry.id} is unknown`;
    if (seen.has(entry.id)) return `probe evidence check ${entry.id} is duplicated`;
    seen.add(entry.id);
    if (!CHECK_STATUSES.includes(entry.status)) return `probe evidence check ${entry.id} has an invalid status`;
  }
  for (const id of REQUIRED_SAME_HOST_CHECKS) {
    if (!seen.has(id)) return `probe evidence is missing check ${id}`;
  }
  return null;
}

/**
 * Probe result gate used by the shared store. A shared store without a valid
 * PASS evidence file is not usable; there is no silent fallback.
 *
 * @returns {{ok: true, evidence: object}|{ok: false, reason: string}}
 */
export function checkProbeGate(stateDir, scope = "same-host") {
  const loaded = readProbeEvidence(stateDir, scope);
  if (!loaded.present) return { ok: false, reason: "probe_missing", detail: loaded.error };
  if (!loaded.valid) return { ok: false, reason: "probe_invalid", detail: loaded.error };
  const evidence = loaded.evidence;
  if (evidence.status !== "PASS") {
    return { ok: false, reason: "probe_not_pass", detail: `probe status is ${evidence.status}` };
  }
  if (scope === "multi-host" && evidence.scope !== "multi-host") {
    return { ok: false, reason: "probe_scope_mismatch", detail: "multi-host shared mode needs multi-host probe evidence" };
  }
  const required = scope === "multi-host" ? REQUIRED_MULTI_HOST_CHECKS : REQUIRED_SAME_HOST_CHECKS;
  const byId = new Map(evidence.checks.map((entry) => [entry.id, entry]));
  for (const id of required) {
    const entry = byId.get(id);
    if (entry === undefined || entry.status !== "PASS") {
      return { ok: false, reason: "probe_not_pass", detail: `probe check ${id} is ${entry?.status ?? "missing"}` };
    }
  }
  return { ok: true, evidence };
}
