// Synthetic second-host peer used only by tests. It speaks the same file and
// JSON protocol as grant-quota-probe-peer.mjs, but reports a distinct host so
// tests can exercise the PASS/FAIL paths of the parent without a real second
// machine. It is never used by the production probe.
//
// MF_PROBE_PEER_FAKE=pass (default)
// MF_PROBE_PEER_FAKE=visibility_fail
// MF_PROBE_PEER_FAKE=capability_fail
// MF_PROBE_PEER_FAKE=clock_fail
// MF_PROBE_PEER_FAKE=wall_monotonic_fail
// MF_PROBE_PEER_FAKE=same_host
// MF_PROBE_PEER_FAKE=no_child_value
// MF_PROBE_PEER_FAKE=stale_not_taken
// MF_PROBE_PEER_FAKE=crash

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const mode = process.env.MF_PROBE_PEER_FAKE ?? "pass";
if (mode === "crash") {
  process.stderr.write("fake probe peer crashed\n");
  process.exit(1);
}

const [dir, token] = process.argv.slice(2);
const prefix = path.join(dir, `.probe-${token}`);
const request = JSON.parse(fs.readFileSync(`${prefix}.request.json`, "utf8"));
if (request.token !== token) {
  process.stderr.write("fake probe peer token mismatch\n");
  process.exit(1);
}
const startedWall = Date.now();
const host = mode === "same_host" ? os.hostname() : "fixture-second-host.invalid";
const capabilities = {
  store_dir: { ok: true, detail: null },
  exclusive_create: { ok: true, detail: null },
  atomic_replace: { ok: true, detail: null },
  file_fsync: { ok: true, detail: null },
  dir_fsync: { status: "UNSUPPORTED", detail: { error: "EPERM" } },
  exclusive_lock: { ok: mode !== "capability_fail", detail: null },
  stale_takeover: { ok: true, detail: null },
};

if (mode !== "no_child_value") {
  const temporary = `${prefix}.child-value.json.tmp`;
  let fd = fs.openSync(temporary, "wx", 0o600);
  fs.writeFileSync(
    fd,
    `${JSON.stringify({ token, pid: process.pid, host, wall_ms: Date.now(), mono_ms: 0 })}\n`,
    "utf8"
  );
  fs.fsyncSync(fd);
  fs.closeSync(fd);
  fs.renameSync(temporary, `${prefix}.child-value.json`);
}

if (mode !== "stale_not_taken") {
  // The real worker rewrites the stale lock with owner=probe-peer; the parent
  // checks that owner marker in the shared directory.
  let fd = null;
  try {
    fd = fs.openSync(`${prefix}.stale.lock`, "wx", 0o600);
  } catch {
    fs.writeFileSync(`${prefix}.stale.lock`, `${JSON.stringify({ owner: "probe-peer", token })}\n`, "utf8");
  }
  if (fd !== null) {
    fs.writeFileSync(fd, `${JSON.stringify({ owner: "probe-peer", token })}\n`, "utf8");
    fs.closeSync(fd);
  }
}

const clockShift = mode === "clock_fail" ? 60_000 : 0;
const visibilityFail = mode === "visibility_fail";
const finishedWall = startedWall + 25;
process.stdout.write(
  `${JSON.stringify({
    format: "mf-grant-quota-probe-peer-result/1",
    ok: true,
    token,
    host,
    platform: `${process.platform}/${process.arch}`,
    impl: "fixture",
    pid: process.pid,
    started_wall_ms: startedWall + clockShift,
    started_mono_ms: 0,
    finished_wall_ms: finishedWall + clockShift,
    finished_mono_ms: 25,
    monotonic: { ok: true, delta_ms: 20 },
    wall_monotonic: {
      ok: mode !== "wall_monotonic_fail",
      wall_delta_ms: 25,
      monotonic_delta_ms: 25,
      skew_ms: mode === "wall_monotonic_fail" ? 20_000 : 0,
      tolerance_ms: 10_000,
    },
    capabilities,
    visibility: {
      ok: !visibilityFail,
      reads: 64,
      mismatches: 0,
      partial_reads: visibilityFail ? 1 : 0,
    },
    child_value: { token, pid: process.pid, host },
  })}\n`
);
