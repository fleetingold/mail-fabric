// Child process used by the M2.4 shared-volume capability probe.
//
// The parent starts this script with `node <this file> <dir> <token>` after it
// has prepared a request file, a live lock and a stale lock in <dir>. The child
// performs the checks that need a second process: cross-process write
// visibility, exclusive-create lock blocking, stale-lock takeover and its own
// wall/monotonic clock reading. It prints one JSON line on stdout.
//
// This file intentionally has no dependency on the grant-quota modules so it can
// be spawned as a plain script.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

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
  };
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function writeJson(file, value) {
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

function main() {
  const [dir, token] = process.argv.slice(2);
  if (typeof dir !== "string" || typeof token !== "string" || token.length === 0) {
    throw new Error("usage: probe-child <dir> <token>");
  }
  const paths = probePaths(dir, token);
  const request = readJson(paths.request);
  if (request.token !== token) throw new Error("probe request token mismatch");
  const startedWall = Date.now();
  const startedMono = monoMs();
  const result = {
    format: "mf-grant-quota-probe-child/1",
    token,
    pid: process.pid,
    started_wall_ms: startedWall,
    started_mono_ms: startedMono,
    visibility: { ok: false, reads: 0, mismatches: 0, partial_reads: 0 },
    exclusive_lock: { ok: false, detail: null },
    live_lock_blocked: { ok: false, elapsed_ms: 0, detail: null },
    stale_takeover: { ok: false, detail: null },
  };

  // 1. A second process must observe the parent's atomically replaced value,
  //    and must never observe a partially written file.
  const reads = Number.isSafeInteger(request.reads) && request.reads > 0 ? request.reads : 64;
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
      throw err;
    }
    if (index % 8 === 7) sleepSync(1);
  }
  result.visibility.ok =
    result.visibility.partial_reads === 0 && result.visibility.mismatches === 0;

  // 2. Exclusive create: the first create succeeds, the second must fail.
  let childLockHeld = false;
  try {
    const fd = fs.openSync(paths.childLock, "wx", 0o600);
    fs.writeFileSync(fd, token, "utf8");
    fs.closeSync(fd);
    childLockHeld = true;
    try {
      fs.closeSync(fs.openSync(paths.childLock, "wx", 0o600));
      result.exclusive_lock = { ok: false, detail: "second exclusive create succeeded" };
    } catch (err) {
      result.exclusive_lock =
        err.code === "EEXIST"
          ? { ok: true, detail: null }
          : { ok: false, detail: `unexpected error: ${err.code}` };
    }
  } finally {
    if (childLockHeld) {
      try {
        fs.unlinkSync(paths.childLock);
      } catch {
        // best effort
      }
    }
  }

  // 3. A live parent lock must block exclusive create within the timeout window.
  const lockStarted = Date.now();
  try {
    const fd = fs.openSync(paths.parentLock, "wx", 0o600);
    fs.writeFileSync(fd, "child-took-live-lock", "utf8");
    fs.closeSync(fd);
    try {
      fs.unlinkSync(paths.parentLock);
    } catch {
      // best effort
    }
    result.live_lock_blocked = {
      ok: false,
      elapsed_ms: Date.now() - lockStarted,
      detail: "live parent lock was not exclusive",
    };
  } catch (err) {
    result.live_lock_blocked = {
      ok: err.code === "EEXIST",
      elapsed_ms: Date.now() - lockStarted,
      detail: err.code === "EEXIST" ? null : `unexpected error: ${err.code}`,
    };
  }

  // 4. A lock with an old mtime must be taken over after the stale window.
  const staleStarted = Date.now();
  try {
    const stat = fs.statSync(paths.staleLock);
    if (Date.now() - stat.mtimeMs <= request.stale_ms) {
      result.stale_takeover = { ok: false, detail: "stale lock is still fresh" };
    } else {
      fs.unlinkSync(paths.staleLock);
      const fd = fs.openSync(paths.staleLock, "wx", 0o600);
      fs.writeFileSync(fd, JSON.stringify({ owner: "probe-child", token }), "utf8");
      fs.closeSync(fd);
      const verify = readJson(paths.staleLock);
      result.stale_takeover = {
        ok: verify.token === token,
        detail: verify.token === token ? null : "stale takeover token mismatch",
      };
    }
  } catch (err) {
    result.stale_takeover = { ok: false, detail: err.code ?? err.message };
  }
  result.stale_takeover.elapsed_ms = Date.now() - staleStarted;

  // 5. Publish the child's own value so the parent can observe a second
  //    process's atomic write, and record its clock reading.
  const finishedWall = Date.now();
  writeJson(paths.childValue, {
    token,
    pid: process.pid,
    wall_ms: finishedWall,
    mono_ms: monoMs(),
  });
  result.finished_wall_ms = finishedWall;
  result.finished_mono_ms = monoMs();
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

try {
  main();
} catch (err) {
  process.stdout.write(
    `${JSON.stringify({
      format: "mf-grant-quota-probe-child/1",
      ok: false,
      error: err && err.message ? err.message : String(err),
    })}\n`
  );
  process.exitCode = 1;
}
