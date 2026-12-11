#!/usr/bin/env node
// First-round control-path benchmark for the frozen mf/1.0.0 skeletons.
//
// This measures ONLY the test-only conformance control channel (spawn -> hello ->
// manifest/boundary.check -> shutdown). The P1 skeletons have no message transport,
// store or dedup, so message-path metrics are reported as not measured, never faked.
//
// Usage:
//   node packages/core/bench/harness.mjs [--impl all|node|go|rust] [--out <json>] [--report <md>]
//
// The harness does not build; build the Go/Rust binaries first. It never touches the
// mailbox, roles, credentials, production or the network.

import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawn, execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { listImpls } from "../conformance/lib/runner.mjs";
import { resolveImplCommand } from "../conformance/lib/control-client.mjs";
import { REPO_ROOT } from "../lib/layout.mjs";

const root = path.resolve(import.meta.dirname, "..");
const repoRoot = REPO_ROOT;
const profilePath = path.join(root, "bench", "control-path.v0.json");
const profile = JSON.parse(fs.readFileSync(profilePath, "utf8"));
const argv = process.argv.slice(2);

function option(name, fallback = null) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
}

const implFilter = option("--impl", "all");
const outPath = option("--out");
const reportPath = option("--report");

function git(args) {
  try {
    return execFileSync("git", args, { cwd: root, encoding: "utf8", timeout: 5000 }).trim();
  } catch {
    return "";
  }
}

function environment() {
  const cpus = os.cpus();
  return {
    captured_at: new Date().toISOString(),
    host: os.hostname(),
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    cpu: cpus[0]?.model ?? "unknown",
    cpu_count: cpus.length,
    total_mem_gb: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
    node: process.version,
    cwd: process.cwd(),
    commit: git(["rev-parse", "HEAD"]),
    describe: git(["describe", "--tags", "--always", "--dirty"]),
    freeze_tag: "mf/1.0.0",
    freeze_commit: git(["rev-parse", "mf/1.0.0^{commit}"]),
  };
}

function resolve(id) {
  const impl = listImpls(root).find((i) => i.id === id);
  if (!impl) throw new Error(`unknown impl: ${id}`);
  const resolved = resolveImplCommand(impl, root);
  if (!resolved.available) throw new Error(`${id}: ${resolved.reason}`);
  return { impl, resolved };
}

function validBoundaryConfig() {
  const doc = JSON.parse(fs.readFileSync(path.join(repoRoot, "spec", "vectors", "boundary.v0.json"), "utf8"));
  const c = doc.cases.find((x) => x.expect?.ok === true);
  if (!c) throw new Error("no valid boundary vector");
  return c.config;
}

function startClient(proc) {
  let buf = "";
  let nextId = 0;
  let stderr = "";
  let exited = false;
  let exitCode = null;
  const pending = new Map();

  proc.stdout.setEncoding("utf8");
  proc.stdout.on("data", (chunk) => {
    buf += chunk;
    for (;;) {
      const i = buf.indexOf("\n");
      if (i < 0) break;
      const line = buf.slice(0, i).replace(/\r$/, "");
      buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      const id = msg && typeof msg === "object" ? msg.id : undefined;
      if (id !== undefined && pending.has(String(id))) {
        const p = pending.get(String(id));
        pending.delete(String(id));
        clearTimeout(p.timer);
        p.resolve(msg);
      }
    }
  });
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  proc.on("exit", (code) => {
    exited = true;
    exitCode = code;
    for (const [, p] of pending) {
      clearTimeout(p.timer);
      p.reject(new Error("process exited before response"));
    }
    pending.clear();
  });

  function request(op, payload, timeoutMs = 5000) {
    const id = `b${++nextId}`;
    const msg = { id, op };
    if (payload !== undefined) msg.payload = payload;
    const line = `${JSON.stringify(msg)}\n`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(String(id));
        reject(new Error(`timeout waiting for ${op} (${timeoutMs}ms)`));
      }, timeoutMs);
      pending.set(String(id), { resolve, reject, timer });
      proc.stdin.write(line, (err) => {
        if (!err) return;
        clearTimeout(timer);
        pending.delete(String(id));
        reject(err);
      });
    });
  }

  return {
    request,
    get stderr() {
      return stderr;
    },
    get exited() {
      return exited;
    },
    get exitCode() {
      return exitCode;
    },
  };
}

async function waitForExit(proc, timeoutMs = 5000) {
  if (proc.exitCode !== null) return proc.exitCode;
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout waiting for process exit")), timeoutMs);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

function workingSetMb(pid) {
  if (process.platform !== "win32" || !pid) return null;
  try {
    const out = execFileSync(
      "powershell.exe",
      ["-NoProfile", "-Command", `(Get-Process -Id ${pid} -ErrorAction Stop).WorkingSet64`],
      { encoding: "utf8", timeout: 5000 }
    ).trim();
    const bytes = Number(out);
    return Number.isFinite(bytes) && bytes > 0 ? Number((bytes / 1024 ** 2).toFixed(1)) : null;
  } catch {
    return null;
  }
}

function summarize(values) {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  const sum = sorted.reduce((a, b) => a + b, 0);
  const at = (q) => sorted[Math.min(n - 1, Math.max(0, Math.ceil(q * n) - 1))];
  return {
    n,
    mean_ms: Number((sum / n).toFixed(3)),
    p50_ms: Number(at(0.5).toFixed(3)),
    p95_ms: Number(at(0.95).toFixed(3)),
    min_ms: Number(sorted[0].toFixed(3)),
    max_ms: Number(sorted[n - 1].toFixed(3)),
  };
}

function median(values) {
  const v = values.filter((x) => Number.isFinite(x)).sort((a, b) => a - b);
  if (!v.length) return null;
  const mid = Math.floor(v.length / 2);
  return Number((v.length % 2 ? v[mid] : (v[mid - 1] + v[mid]) / 2).toFixed(3));
}

async function runSample(impl, resolved, boundaryConfig) {
  const t0 = performance.now();
  const proc = spawn(resolved.command, resolved.args, {
    cwd: resolved.cwd,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, MF_CONFORMANCE: "1", MF_IMPL_ID: impl.id },
  });
  const client = startClient(proc);
  let finished = false;
  try {
    const hello = await client.request("hello");
    const coldStartMs = performance.now() - t0;
    if (!hello.ok) throw new Error(`hello failed: ${JSON.stringify(hello.error)}`);

    const manifest = await client.request("manifest");
    if (!manifest.ok) throw new Error(`manifest failed: ${JSON.stringify(manifest.error)}`);
    const manifestBytes = Buffer.byteLength(JSON.stringify(manifest.result), "utf8");

    for (let i = 0; i < profile.warmup_requests; i++) await client.request("manifest");
    const manifestTimes = [];
    for (let i = 0; i < profile.measured_requests; i++) {
      const t = performance.now();
      await client.request("manifest");
      manifestTimes.push(performance.now() - t);
    }

    for (let i = 0; i < profile.warmup_requests; i++) {
      await client.request("boundary.check", { config: boundaryConfig });
    }
    const boundaryTimes = [];
    for (let i = 0; i < profile.measured_requests; i++) {
      const t = performance.now();
      await client.request("boundary.check", { config: boundaryConfig });
      boundaryTimes.push(performance.now() - t);
    }

    const workingSet = workingSetMb(proc.pid);

    const shutdownStart = performance.now();
    const shutdown = await client.request("shutdown", undefined, 2000);
    if (!shutdown.ok) throw new Error(`shutdown failed: ${JSON.stringify(shutdown.error)}`);
    const exitCode = await waitForExit(proc);
    const shutdownMs = performance.now() - shutdownStart;
    finished = true;

    return {
      cold_start_ms: Number(coldStartMs.toFixed(3)),
      manifest: { ...summarize(manifestTimes), times_ms: manifestTimes.map((x) => Number(x.toFixed(3))) },
      boundary: { ...summarize(boundaryTimes), times_ms: boundaryTimes.map((x) => Number(x.toFixed(3))) },
      shutdown_ms: Number(shutdownMs.toFixed(3)),
      exit_code: exitCode,
      working_set_mb: workingSet,
      manifest_bytes: manifestBytes,
      stderr: client.stderr,
    };
  } finally {
    if (!finished) {
      try {
        proc.kill();
      } catch {
        // ignore
      }
    }
  }
}

async function runImpl(impl, resolved, boundaryConfig) {
  const samples = [];
  for (let i = 0; i < profile.process_samples; i++) {
    samples.push(await runSample(impl, resolved, boundaryConfig));
  }
  const allManifest = samples.flatMap((s) => s.manifest.times_ms);
  const allBoundary = samples.flatMap((s) => s.boundary.times_ms);
  let binaryBytes = null;
  if (impl.id !== "node") {
    try {
      binaryBytes = fs.statSync(resolved.command).size;
    } catch {
      binaryBytes = null;
    }
  }

  return {
    id: impl.id,
    language: impl.language,
    status: impl.status,
    command: path.relative(root, resolved.command).split(path.sep).join("/"),
    samples,
    aggregate: {
      cold_start_median_ms: median(samples.map((s) => s.cold_start_ms)),
      shutdown_median_ms: median(samples.map((s) => s.shutdown_ms)),
      working_set_median_mb: median(samples.map((s) => s.working_set_mb)),
      manifest: summarize(allManifest),
      boundary: summarize(allBoundary),
    },
    manifest_bytes: samples[0]?.manifest_bytes ?? null,
    binary_bytes: binaryBytes,
  };
}

function fmt(n, digits = 3) {
  return n === null || n === undefined ? "n/a" : String(Number(n).toFixed(digits));
}

function reportMarkdown(result) {
  const lines = [];
  lines.push("# Control-path benchmark — round 1 (mf/1.0.0)");
  lines.push("");
  lines.push(`- **Captured**: ${result.environment.captured_at}`);
  lines.push(`- **Release**: \`mf/1.0.0\` (wire \`mf/0\`)`);
  lines.push(`- **Commit**: \`${result.environment.commit}\` (${result.environment.describe})`);
  lines.push(`- **Freeze tag**: \`${result.environment.freeze_tag}\` @ \`${result.environment.freeze_commit}\``);
  lines.push(`- **Profile**: \`packages/core/bench/control-path.v0.json\` — ${profile.process_samples} process samples, ${profile.measured_requests} measured requests after ${profile.warmup_requests} warmups per operation.`);
  lines.push(`- **Environment**: ${result.environment.platform} ${result.environment.release} ${result.environment.arch}; ${result.environment.cpu}; ${result.environment.cpu_count} logical CPUs; ${result.environment.total_mem_gb} GiB RAM; Node ${result.environment.node}.`);
  lines.push("");
  lines.push("## Results");
  lines.push("");
  lines.push("| Impl | Cold start median (ms) | manifest p50 / p95 (ms) | boundary p50 / p95 (ms) | Shutdown median (ms) | Working set median (MB) | Binary bytes |");
  lines.push("|---|---:|---:|---:|---:|---:|---:|");
  for (const impl of result.impls) {
    const a = impl.aggregate;
    lines.push(
      `| ${impl.id} | ${fmt(a.cold_start_median_ms)} | ${fmt(a.manifest.p50_ms)} / ${fmt(a.manifest.p95_ms)} | ${fmt(a.boundary.p50_ms)} / ${fmt(a.boundary.p95_ms)} | ${fmt(a.shutdown_median_ms)} | ${fmt(a.working_set_median_mb, 1)} | ${impl.binary_bytes === null ? "n/a" : impl.binary_bytes} |`
    );
  }
  lines.push("");
  lines.push("Request p50/p95 aggregate all measured requests across all process samples (n = "
    + `${profile.process_samples * profile.measured_requests}). Cold start is spawn to the first \`hello\` response; shutdown is \`shutdown\` response plus process exit.`);
  lines.push("");
  lines.push("## Not measured (and why)");
  lines.push("");
  lines.push(profile.scope);
  lines.push("");
  for (const item of profile.not_measured) lines.push(`- ${item}`);
  lines.push("");
  lines.push(`Reason: ${profile.not_measured_reason}`);
  lines.push("");
  lines.push("## Caveats");
  lines.push("");
  for (const c of profile.caveats) lines.push(`- ${c}`);
  lines.push("");
  lines.push("## Raw data");
  lines.push("");
  lines.push(`Raw JSON is written outside the repository; see the evidence directory for \`bench-round1.json\` and its SHA256 in \`MANIFEST.md\`.`);
  lines.push("");
  return `${lines.join("\n")}\n`;
}

async function main() {
  const requested = implFilter === "all" ? listImpls(root).map((i) => i.id) : [implFilter];
  const boundaryConfig = validBoundaryConfig();
  const impls = [];
  const unavailable = [];
  for (const id of requested) {
    let resolved;
    try {
      resolved = resolve(id);
    } catch (err) {
      unavailable.push({ id, reason: err.message });
      continue;
    }
    process.stderr.write(`bench: ${id} (${profile.process_samples} samples)\n`);
    impls.push(await runImpl(resolved.impl, resolved.resolved, boundaryConfig));
  }

  const result = {
    profile: profile.profile,
    protocol_release: profile.protocol_release,
    environment: environment(),
    config: {
      process_samples: profile.process_samples,
      warmup_requests: profile.warmup_requests,
      measured_requests: profile.measured_requests,
      operations: profile.operations,
      not_measured: profile.not_measured,
    },
    impls,
    unavailable,
  };

  const json = `${JSON.stringify(result, null, 2)}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, json, "utf8");
    process.stderr.write(`bench: wrote ${resolved}\n`);
  } else {
    process.stdout.write(json);
  }
  if (reportPath) {
    const resolved = path.resolve(reportPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, reportMarkdown(result), "utf8");
    process.stderr.write(`bench: wrote ${resolved}\n`);
  }
  if (unavailable.length > 0) {
    for (const u of unavailable) process.stderr.write(`bench: UNAVAILABLE ${u.id}: ${u.reason}\n`);
    process.exitCode = 2;
  }
}

main().catch((err) => {
  console.error(`bench: ${err.stack ?? err.message}`);
  process.exitCode = 3;
});
