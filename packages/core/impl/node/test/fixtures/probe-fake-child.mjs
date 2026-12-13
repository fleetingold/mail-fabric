// A deliberately failing probe child used by tests to prove that a volume
// which lies about cross-process semantics is rejected. It implements only the
// transport (request/child-value/stdout) and reports one wrong observation.
//
// MF_PROBE_FAKE=visibility_fail  report that the parent value was never seen
// MF_PROBE_FAKE=clock_fail       report a wall clock far ahead of the parent
// MF_PROBE_FAKE=lock_fail        report that a live lock did not block
// MF_PROBE_FAKE=crash            exit non-zero without a result

import fs from "node:fs";
import path from "node:path";

const mode = process.env.MF_PROBE_FAKE ?? "visibility_fail";
if (mode === "crash") {
  process.stderr.write("fake probe child crashed\n");
  process.exit(1);
}

const [dir, token] = process.argv.slice(2);
const prefix = path.join(dir, `.probe-${token}`);
const request = JSON.parse(fs.readFileSync(`${prefix}.request.json`, "utf8"));
const temporary = `${prefix}.child-value.json.tmp`;
let fd = fs.openSync(temporary, "wx", 0o600);
fs.writeFileSync(fd, `${JSON.stringify({ token, pid: process.pid, wall_ms: Date.now(), mono_ms: 0 })}\n`, "utf8");
fs.fsyncSync(fd);
fs.closeSync(fd);
fs.renameSync(temporary, `${prefix}.child-value.json`);

const visibilityFail = mode === "visibility_fail";
const lockFail = mode === "lock_fail";
const clockFail = mode === "clock_fail";
process.stdout.write(
  `${JSON.stringify({
    format: "mf-grant-quota-probe-child/1",
    token,
    pid: process.pid,
    started_wall_ms: clockFail ? Date.now() + 60_000 : Date.now(),
    started_mono_ms: 0,
    visibility: { ok: !visibilityFail, reads: 64, mismatches: 0, partial_reads: visibilityFail ? 1 : 0 },
    exclusive_lock: { ok: !lockFail, detail: null },
    live_lock_blocked: { ok: !lockFail, elapsed_ms: 0, detail: null },
    stale_takeover: { ok: true, detail: null },
    finished_wall_ms: Date.now(),
    finished_mono_ms: 0,
  })}\n`
);
