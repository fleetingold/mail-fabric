// Second-host worker for the M2.4 cross-host volume probe.
//
// The parent starts this script on the second host as:
//   node <this file> <peer-dir> <token>
// <peer-dir> must be the same shared directory as seen from the second host.
// The parent has already written a request, its own value, a live lock and a
// stale lock into that directory. This worker runs the capability checks on
// the second host, observes the parent's value, publishes its own value, takes
// over the stale lock and reports its host identity plus wall/monotonic clock
// readings. It prints one JSON line on stdout.
//
// This file intentionally has no dependency on the grant-quota modules so it
// can be deployed standalone on the second host.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PEER_REQUEST_FORMAT = "mf-grant-quota-probe-peer-request/1";
const PEER_RESULT_FORMAT = "mf-grant-quota-probe-peer-result/1";
const WALL_MONOTONIC_TOLERANCE_MS = 10_000;

function sleepSync(ms) {
  if (ms > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function monoMs() {
  return Number(process.hrtime.bigint() / 1_000_000n);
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
  const temporary = `${file}.${process.pid}.${crypto.randomUUID()}.tmp`;
  let fd = null;
  try {
    fd = fs.openSync(temporary, "wx", 0o600);
    fs.writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.renameSync(temporary, file);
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

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function safeUnlink(file) {
  try {
    fs.unlinkSync(file);
  } catch {
    // best effort
  }
}

function classifyDirFsyncError(err) {
  const code = err && err.code ? err.code : "UNKNOWN";
  return ["EPERM", "EINVAL", "EBADF", "EISDIR", "ENOTSUP", "ENOSYS", "EACCES"].includes(code)
    ? "UNSUPPORTED"
    : "FAIL";
}

function capability(ok, detail = null) {
  return { ok, detail };
}

function runCapabilities(dir, paths, request, token) {
  const caps = {
    store_dir: capability(false),
    exclusive_create: capability(false),
    atomic_replace: capability(false),
    file_fsync: capability(false),
    dir_fsync: { status: "UNSUPPORTED", detail: null },
    exclusive_lock: capability(false),
    stale_takeover: capability(false),
  };

  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const stat = fs.statSync(dir);
    if (!stat.isDirectory()) throw Object.assign(new Error("not a directory"), { code: "ENOTDIR" });
    caps.store_dir = capability(true);
  } catch (err) {
    caps.store_dir = capability(false, { error: err.code ?? err.message });
  }

  // Exclusive create + file fsync.
  let createOk = false;
  let fsyncOk = false;
  let createDetail = null;
  let fd = null;
  try {
    fd = fs.openSync(paths.create, "wx", 0o600);
    fs.writeFileSync(fd, "mf-grant-quota-probe-peer\n", "utf8");
    try {
      fs.fsyncSync(fd);
      fsyncOk = true;
    } catch (err) {
      createDetail = { fsync_error: err.code ?? err.message };
    }
    fs.closeSync(fd);
    fd = null;
    try {
      const second = fs.openSync(paths.create, "wx", 0o600);
      fs.closeSync(second);
      createDetail = { error: "second exclusive create succeeded" };
    } catch (err) {
      createOk = err.code === "EEXIST";
      if (!createOk) createDetail = { error: err.code ?? err.message };
    }
  } catch (err) {
    createDetail = { error: err.code ?? err.message };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // best effort
      }
    }
    safeUnlink(paths.create);
  }
  caps.exclusive_create = capability(createOk, createDetail);
  caps.file_fsync = capability(fsyncOk, fsyncOk ? null : { error: "fsync failed" });

  // Atomic replace: two complete versions via temp + fsync + rename.
  let replaceOk = true;
  let replaceDetail = null;
  for (let version = 1; version <= 2; version += 1) {
    const payload = { token, version, padding: "x".repeat(4096) };
    let tempFd = null;
    try {
      tempFd = fs.openSync(paths.replaceTemp, "wx", 0o600);
      fs.writeFileSync(tempFd, `${JSON.stringify(payload)}\n`, "utf8");
      fs.fsyncSync(tempFd);
      fs.closeSync(tempFd);
      tempFd = null;
      fs.renameSync(paths.replaceTemp, paths.replace);
      const readBack = readJson(paths.replace);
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
      if (tempFd !== null) {
        try {
          fs.closeSync(tempFd);
        } catch {
          // best effort
        }
      }
      safeUnlink(paths.replaceTemp);
    }
  }
  safeUnlink(paths.replace);
  caps.atomic_replace = capability(replaceOk, replaceDetail);

  // Directory fsync where supported.
  try {
    const dirFd = fs.openSync(dir, "r");
    try {
      fs.fsyncSync(dirFd);
      caps.dir_fsync = { status: "PASS", detail: null };
    } finally {
      fs.closeSync(dirFd);
    }
  } catch (err) {
    caps.dir_fsync = {
      status: classifyDirFsyncError(err),
      detail: { error: err.code ?? err.message },
    };
  }

  // The parent's live lock must block exclusive create on the second host.
  try {
    const liveFd = fs.openSync(paths.parentLock, "wx", 0o600);
    fs.writeFileSync(liveFd, "peer-took-live-lock", "utf8");
    fs.closeSync(liveFd);
    safeUnlink(paths.parentLock);
    caps.exclusive_lock = capability(false, { error: "live parent lock was not exclusive" });
  } catch (err) {
    caps.exclusive_lock =
      err.code === "EEXIST"
        ? capability(true)
        : capability(false, { error: err.code ?? err.message });
  }

  // A stale lock backdated by the parent must be taken over on the second host.
  try {
    const stat = fs.statSync(paths.staleLock);
    if (Date.now() - stat.mtimeMs <= request.stale_ms) {
      caps.stale_takeover = capability(false, { error: "stale lock is still fresh" });
    } else {
      fs.unlinkSync(paths.staleLock);
      const staleFd = fs.openSync(paths.staleLock, "wx", 0o600);
      fs.writeFileSync(staleFd, JSON.stringify({ owner: "probe-peer", token }), "utf8");
      fs.closeSync(staleFd);
      const verify = readJson(paths.staleLock);
      caps.stale_takeover =
        verify.owner === "probe-peer" && verify.token === token
          ? capability(true)
          : capability(false, { error: "stale takeover token mismatch" });
    }
  } catch (err) {
    caps.stale_takeover = capability(false, { error: err.code ?? err.message });
  }

  return caps;
}

function main() {
  const [dir, token] = process.argv.slice(2);
  if (typeof dir !== "string" || typeof token !== "string" || token.length === 0) {
    throw new Error("usage: probe-peer <dir> <token>");
  }
  const startedWall = Date.now();
  const startedMono = monoMs();
  const paths = probePaths(dir, token);
  const host = os.hostname();
  const result = {
    format: PEER_RESULT_FORMAT,
    ok: true,
    token,
    host,
    platform: `${process.platform}/${process.arch}`,
    impl: "node",
    pid: process.pid,
    started_wall_ms: startedWall,
    started_mono_ms: startedMono,
    finished_wall_ms: null,
    finished_mono_ms: null,
    monotonic: { ok: false, delta_ms: 0 },
    wall_monotonic: {
      ok: false,
      wall_delta_ms: 0,
      monotonic_delta_ms: 0,
      skew_ms: 0,
      tolerance_ms: WALL_MONOTONIC_TOLERANCE_MS,
    },
    capabilities: null,
    visibility: { ok: false, reads: 0, mismatches: 0, partial_reads: 0 },
    child_value: null,
  };

  try {
    const request = readJson(paths.request);
    if (request.format !== PEER_REQUEST_FORMAT || request.token !== token) {
      throw new Error("peer probe request format/token mismatch");
    }
    const reads =
      Number.isSafeInteger(request.reads) && request.reads > 0 && request.reads <= 4096
        ? request.reads
        : 64;
    const staleMs =
      Number.isSafeInteger(request.stale_ms) && request.stale_ms > 0 ? request.stale_ms : 1000;

    result.capabilities = runCapabilities(dir, paths, { stale_ms: staleMs }, token);

    for (let index = 0; index < reads; index += 1) {
      result.visibility.reads += 1;
      try {
        const raw = fs.readFileSync(paths.parentValue, "utf8");
        let parsed;
        try {
          parsed = JSON.parse(raw);
        } catch {
          result.visibility.partial_reads += 1;
          continue;
        }
        if (parsed.token !== token || parsed.value !== request.expected_value) {
          result.visibility.mismatches += 1;
        }
      } catch (err) {
        if (err.code === "ENOENT") {
          result.visibility.partial_reads += 1;
          continue;
        }
        result.visibility.partial_reads += 1;
      }
      if (index % 8 === 7) sleepSync(1);
    }
    result.visibility.ok =
      result.visibility.partial_reads === 0 &&
      result.visibility.mismatches === 0 &&
      result.visibility.reads > 0;

    // Monotonic clock advances (needed for lease deadlines).
    const monoFirst = process.hrtime.bigint();
    sleepSync(20);
    const monoSecond = process.hrtime.bigint();
    const monoDeltaNs = monoSecond - monoFirst;
    result.monotonic = {
      ok: monoDeltaNs >= 10_000_000n,
      delta_ms: Number(monoDeltaNs) / 1_000_000,
    };

    const childValue = {
      token,
      pid: process.pid,
      host,
      wall_ms: Date.now(),
      mono_ms: monoMs(),
    };
    atomicWrite(paths.childValue, childValue);
    result.child_value = childValue;

    const finishedWall = Date.now();
    const finishedMono = monoMs();
    result.finished_wall_ms = finishedWall;
    result.finished_mono_ms = finishedMono;
    const wallDelta = finishedWall - startedWall;
    const monoDelta = finishedMono - startedMono;
    const skew = Math.abs(wallDelta - monoDelta);
    result.wall_monotonic = {
      ok: skew <= WALL_MONOTONIC_TOLERANCE_MS,
      wall_delta_ms: wallDelta,
      monotonic_delta_ms: monoDelta,
      skew_ms: skew,
      tolerance_ms: WALL_MONOTONIC_TOLERANCE_MS,
    };
    process.stdout.write(`${JSON.stringify(result)}\n`);
  } finally {
    safeUnlink(paths.create);
    safeUnlink(paths.replace);
    safeUnlink(paths.replaceTemp);
  }
}

try {
  main();
} catch (err) {
  process.stdout.write(
    `${JSON.stringify({
      format: "mf-grant-quota-probe-peer-result/1",
      ok: false,
      error: err && err.message ? err.message : String(err),
    })}\n`
  );
  process.exitCode = 1;
}
