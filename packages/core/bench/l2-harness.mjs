#!/usr/bin/env node
// L2 envelope-verification benchmark. Measures Ed25519 verification over the test-only
// control channel at 1KB / 64KB / 1MB-lab sizes, plus a 100-pipelined-request proxy.
// It does NOT measure transport or network connections: those are NOT_IMPLEMENTED.
//
// Usage:
//   node packages/core/bench/l2-harness.mjs [--impl all|node|go|rust] [--out <json>] [--report <md>]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { listImpls } from "../conformance/lib/runner.mjs";
import { resolveImplCommand } from "../conformance/lib/control-client.mjs";
import { canonicalizeBytes } from "../conformance/lib/canonical-json.mjs";

const root = path.resolve(import.meta.dirname, "..");
const profile = JSON.parse(fs.readFileSync(path.join(root, "bench", "l2-path.v0.json"), "utf8"));
const argv = process.argv.slice(2);

function option(name, fallback = null) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
}

const implFilter = option("--impl", "all");
const outPath = option("--out");
const reportPath = option("--report");

const SIGNED_FIELDS = [
  "v", "id", "issued_at", "expires_at", "from", "to", "topic", "body", "body_type",
  "reply_to", "expect", "seq", "nonce", "headers", "ext",
];

function git(args) {
  try {
    return execFileSync("git", args, { cwd: root, encoding: "utf8", timeout: 5000 }).trim();
  } catch {
    return "";
  }
}

function makeKeyPair() {
  const pair = crypto.generateKeyPairSync("ed25519");
  const x = pair.publicKey.export({ format: "jwk" }).x;
  if (Buffer.from(x, "base64url").length !== 32) throw new Error("bad Ed25519 public key");
  return { privateKey: pair.privateKey, publicKey: pair.publicKey, publicKeyB64: x };
}

function envelopeFor(bodyBytes, keyPair) {
  const env = {
    v: 0,
    id: "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
    issued_at: "2026-12-11T04:00:00.000Z",
    expires_at: "2026-12-18T04:00:00.000Z",
    from: {
      realm: "win-a",
      kind: "session",
      id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      key_id: "sak-win-a-l2-bench",
    },
    to: { realm: "wsl-b", kind: "role", id: "ops" },
    topic: "task",
    body: "a".repeat(bodyBytes),
    body_type: "text/plain",
    reply_to: null,
    expect: "ack",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    headers: { classification: "internal" },
    ext: {},
  };
  const signed = {};
  for (const f of SIGNED_FIELDS) signed[f] = env[f];
  const signature = crypto.sign(null, canonicalizeBytes(signed), keyPair.privateKey);
  return {
    ...env,
    sig: { alg: "Ed25519", key_id: "sak-win-a-l2-bench", value: signature.toString("base64url") },
    cert: { sak_cert: "", rik_fingerprint: `SHA256:${"0".repeat(64)}` },
  };
}

function startClient(proc) {
  let buf = "";
  let nextId = 0;
  const pending = new Map();
  let stderr = "";
  let exited = false;
  let exitCode = null;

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
  proc.stderr.on("data", (c) => {
    stderr += c;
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

  function request(op, payload, timeoutMs = 20000) {
    const id = `b${++nextId}`;
    const msg = { id, op };
    if (payload !== undefined) msg.payload = payload;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(String(id));
        reject(new Error(`timeout waiting for ${op}`));
      }, timeoutMs);
      pending.set(String(id), { resolve, reject, timer });
      proc.stdin.write(`${JSON.stringify(msg)}\n`, (err) => {
        if (!err) return;
        clearTimeout(timer);
        pending.delete(String(id));
        reject(err);
      });
    });
  }

  return { request, get stderr() { return stderr; }, get exited() { return exited; }, get exitCode() { return exitCode; } };
}

async function waitExit(proc, timeoutMs = 5000) {
  if (proc.exitCode !== null) return proc.exitCode;
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout waiting for process exit")), timeoutMs);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

async function startImpl(impl, stateDir) {
  const resolved = resolveImplCommand(impl, root);
  if (!resolved.available) throw new Error(`${impl.id}: ${resolved.reason}`);
  const proc = spawn(resolved.command, resolved.args, {
    cwd: resolved.cwd,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, MF_CONFORMANCE: "1", MF_IMPL_ID: impl.id, MF_L2_STATE_DIR: stateDir },
  });
  const client = startClient(proc);
  const hello = await client.request("hello");
  if (!hello.ok) throw new Error(`${impl.id}: hello failed`);
  return { proc, client };
}

async function stopImpl(proc, client) {
  try {
    await client.request("shutdown", undefined, 3000);
    await waitExit(proc);
  } catch {
    try {
      proc.kill();
    } catch {
      // ignore
    }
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

async function runImpl(impl, keyPair) {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), `mf-l2bench-${impl.id}-`));
  const bySize = new Map();
  const concurrent = [];
  const samples = [];
  try {
    for (let sample = 0; sample < profile.process_samples; sample++) {
      let { proc, client } = await startImpl(impl, stateDir);
      try {
        for (const size of profile.sizes_bytes) {
          const envelope = envelopeFor(size, keyPair);
          for (let i = 0; i < profile.warmup_requests; i++) {
            const warm = await client.request("l2.envelope.verify", { envelope, public_key: keyPair.publicKeyB64 });
            if (!warm.ok || warm.result?.valid !== true) throw new Error(`${impl.id}: warmup verify failed at ${size}`);
          }
          const times = [];
          for (let i = 0; i < profile.measured_requests; i++) {
            const t = performance.now();
            const res = await client.request("l2.envelope.verify", { envelope, public_key: keyPair.publicKeyB64 });
            times.push(performance.now() - t);
            if (!res.ok || res.result?.valid !== true) throw new Error(`${impl.id}: verify failed at ${size}`);
          }
          if (!bySize.has(size)) bySize.set(size, []);
          bySize.get(size).push({ sample, times });
        }

        const small = envelopeFor(1024, keyPair);
        const t0 = performance.now();
        const results = await Promise.all(
          Array.from({ length: 100 }, () =>
            client.request("l2.envelope.verify", { envelope: small, public_key: keyPair.publicKeyB64 })
          )
        );
        const wall = performance.now() - t0;
        if (results.some((r) => !r.ok || r.result?.valid !== true)) throw new Error(`${impl.id}: 100-request proxy failed`);
        concurrent.push(wall);
      } finally {
        await stopImpl(proc, client);
      }
      samples.push({ sample });
    }
  } finally {
    try {
      fs.rmSync(stateDir, { recursive: true, force: true });
    } catch {
      // test state only
    }
  }

  const sizes = profile.sizes_bytes.map((size, idx) => {
    const allTimes = (bySize.get(size) ?? []).flatMap((s) => s.times);
    return {
      size_bytes: size,
      label: profile.size_labels[idx],
      lab_only: profile.lab_only.includes(size),
      stats: summarize(allTimes),
      per_sample_ms: bySize.get(size)?.map((s) => Number(median(s.times).toFixed(3))) ?? [],
    };
  });
  return {
    id: impl.id,
    language: impl.language,
    sizes,
    control_requests_100: {
      samples_ms: concurrent.map((x) => Number(x.toFixed(3))),
      median_ms: median(concurrent),
      note: "pipelined control requests over one process; NOT network connections",
    },
  };
}

function fmt(n, d = 3) {
  return n === null || n === undefined ? "n/a" : String(Number(n).toFixed(d));
}

function reportMarkdown(result) {
  const lines = [];
  lines.push("# L2 envelope-verification benchmark — round 1 (mf/1.0.0)");
  lines.push("");
  lines.push(`- **Captured**: ${result.environment.captured_at}`);
  lines.push(`- **Release**: \`mf/1.0.0\` (wire \`mf/0\`)`);
  lines.push(`- **Commit**: \`${result.environment.commit}\` (${result.environment.describe})`);
  lines.push(`- **Freeze tag**: \`${result.environment.freeze_tag}\` @ \`${result.environment.freeze_commit}\``);
  lines.push(`- **Profile**: \`bench/l2-path.v0.json\` — ${profile.process_samples} process samples, ${profile.warmup_requests} warmups + ${profile.measured_requests} measured verifies per size.`);
  lines.push(`- **Environment**: ${result.environment.platform} ${result.environment.release} ${result.environment.arch}; ${result.environment.cpu}; ${result.environment.cpu_count} logical CPUs; ${result.environment.total_mem_gb} GiB RAM; Node ${result.environment.node}.`);
  lines.push("");
  lines.push("## Results — local Ed25519 verification");
  lines.push("");
  lines.push("| Impl | Size | p50 (ms) | p95 (ms) | mean (ms) | ops/s (est.) | Lab-only |");
  lines.push("|---|---|---:|---:|---:|---:|---|");
  for (const impl of result.impls) {
    for (const s of impl.sizes) {
      const ops = s.stats && s.stats.mean_ms > 0 ? Number((1000 / s.stats.mean_ms).toFixed(0)) : null;
      lines.push(`| ${impl.id} | ${s.label} | ${fmt(s.stats?.p50_ms)} | ${fmt(s.stats?.p95_ms)} | ${fmt(s.stats?.mean_ms)} | ${ops ?? "n/a"} | ${s.lab_only ? "yes" : "no"} |`);
    }
  }
  lines.push("");
  lines.push("## Concurrency / transport");
  lines.push("");
  lines.push("| Metric | Status |");
  lines.push("|---|---|");
  lines.push("| 1 / 100 network connections | **NOT_IMPLEMENTED** (no transport) |");
  lines.push("| QUIC / WSS / TLS | **NOT_IMPLEMENTED** |");
  lines.push("| Local IPC / Named Pipe / Unix socket | **NOT_IMPLEMENTED** |");
  lines.push("| 100 pipelined control requests (proxy) | measured below; **not connections** |");
  lines.push("");
  lines.push("| Impl | 100-request wall median (ms) | Samples (ms) |");
  lines.push("|---|---:|---|");
  for (const impl of result.impls) {
    lines.push(`| ${impl.id} | ${fmt(impl.control_requests_100.median_ms)} | ${impl.control_requests_100.samples_ms.join(", ")} |`);
  }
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
  lines.push("Raw JSON is written outside the repository; see the evidence directory for `bench-l2-round1.json` and its SHA256 in `MANIFEST.md`.");
  lines.push("");
  return `${lines.join("\n")}\n`;
}

async function main() {
  const impls = listImpls(root).filter((i) => implFilter === "all" || i.id === implFilter);
  if (impls.length === 0) throw new Error(`no implementation matched --impl ${implFilter}`);
  const keyPair = makeKeyPair();
  const captured = [];
  for (const impl of impls) {
    process.stderr.write(`bench-l2: ${impl.id}\n`);
    captured.push(await runImpl(impl, keyPair));
  }
  const environment = {
    captured_at: new Date().toISOString(),
    host: os.hostname(),
    platform: os.platform(),
    release: os.release(),
    arch: os.arch(),
    cpu: os.cpus()[0]?.model ?? "unknown",
    cpu_count: os.cpus().length,
    total_mem_gb: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
    node: process.version,
    commit: git(["rev-parse", "HEAD"]),
    describe: git(["describe", "--tags", "--always", "--dirty"]),
    freeze_tag: "mf/1.0.0",
    freeze_commit: git(["rev-parse", "mf/1.0.0^{commit}"]),
  };
  const result = {
    profile: profile.profile,
    protocol_release: profile.protocol_release,
    environment,
    config: {
      process_samples: profile.process_samples,
      warmup_requests: profile.warmup_requests,
      measured_requests: profile.measured_requests,
      sizes_bytes: profile.sizes_bytes,
      connections: profile.concurrency.connections,
      transport: profile.concurrency.transport,
      not_measured: profile.not_measured,
    },
    impls: captured,
  };
  const json = `${JSON.stringify(result, null, 2)}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, json, "utf8");
    process.stderr.write(`bench-l2: wrote ${resolved}\n`);
  } else {
    process.stdout.write(json);
  }
  if (reportPath) {
    const resolved = path.resolve(reportPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, reportMarkdown(result), "utf8");
    process.stderr.write(`bench-l2: wrote ${resolved}\n`);
  }
}

main().catch((err) => {
  console.error(`bench-l2: ${err.stack ?? err.message}`);
  process.exitCode = 3;
});
