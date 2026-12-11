#!/usr/bin/env node
// WSS/TLS transport matrix benchmark (round 3).
//
// Measures the Node and Go servers over loopback TCP (TLS off/on), WebSocket
// (ws/wss) and the Windows named pipe. TLS off/on, 1/100/1000 connections and
// 1 KB / 64 KB / 1 MB-lab bodies are separate dimensions; rows that cannot run
// are reported NOT_IMPLEMENTED / NOT_RUN, never with invented numbers.
//
// Resource facts are taken from the server child process (WorkingSet64,
// PeakWorkingSet64, PrivateMemorySize64, TotalProcessorTime) before and after
// each row. Raw JSON is written outside the repository by default; the Markdown
// report in packages/core/bench/reports/ carries the tables and the recommendation.
//
// Usage:
//   node packages/core/bench/transport-matrix.mjs [--impl all|node|go] [--binding <name>]
//        [--size 1kb|64kb|1mb-lab] [--connections 1|100|1000] [--samples N]
//        [--out <json>] [--report <md>] [--quick]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { listImpls } from "../conformance/lib/runner.mjs";
import { encodeFrame, MAX_FRAME_BYTES } from "../impl/node/src/transport/frame.mjs";
import { TransportClient } from "../impl/node/src/transport/client.mjs";
import { makeRik, makeIdentity, makeEnvelope, writeTrustFile, SESSION_ID } from "../conformance/l3/fixtures.mjs";
import { makeTestCa, writeTlsMaterial } from "../conformance/l3/tls-fixtures.mjs";

const root = path.resolve(import.meta.dirname, "..");
const profile = JSON.parse(fs.readFileSync(path.join(root, "bench", "transport-matrix.v0.json"), "utf8"));
const argv = process.argv.slice(2);

function option(name, fallback = null) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
}

const implFilter = option("--impl", "all");
const bindingFilter = option("--binding", "all");
const sizeFilter = option("--size", "all");
const connectionFilter = option("--connections", "all");
const samplesOverride = option("--samples", null) === null ? null : Number(option("--samples"));
const quick = argv.includes("--quick");
const outPath = option("--out");
const reportPath = option("--report");
const rawLabel = option("--raw-label", "bench-transport-matrix-round3.json");

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-bench-matrix-${tag}-`));
}

function cleanup(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // test-only state
  }
}

function git(args) {
  try {
    // WSL runs as root against a /mnt/c worktree owned by the Windows user; pin
    // the ownership exception to this repository only.
    return execFileSync("git", ["-c", `safe.directory=${root}`, ...args], { cwd: root, encoding: "utf8", timeout: 5000 }).trim();
  } catch {
    return "";
  }
}

function summarize(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const n = sorted.length;
  if (n === 0) return null;
  const at = (q) => sorted[Math.min(n - 1, Math.max(0, Math.ceil(q * n) - 1))];
  const mean = sorted.reduce((a, b) => a + b, 0) / n;
  return {
    n,
    mean_ms: Number(mean.toFixed(3)),
    p50_ms: Number(at(0.5).toFixed(3)),
    p95_ms: Number(at(0.95).toFixed(3)),
    p99_ms: Number(at(0.99).toFixed(3)),
    min_ms: Number(sorted[0].toFixed(3)),
    max_ms: Number(sorted[n - 1].toFixed(3)),
  };
}

function median(values) {
  const sorted = values.filter((value) => Number.isFinite(value)).sort((a, b) => a - b);
  if (sorted.length === 0) return null;
  const mid = Math.floor(sorted.length / 2);
  return Number((sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2).toFixed(3));
}

// `ps -o time=` prints [[dd-]hh:]mm:ss; convert to CPU seconds for the POSIX
// rows. Windows uses TotalProcessorTime in processStats instead.
function parseCpuTime(text) {
  if (!text) return null;
  let days = 0;
  let rest = text;
  const dash = rest.indexOf("-");
  if (dash >= 0) {
    days = Number(rest.slice(0, dash));
    rest = rest.slice(dash + 1);
  }
  const parts = rest.split(":").map(Number);
  if (parts.some((value) => !Number.isFinite(value))) return null;
  let seconds = 0;
  for (const part of parts) seconds = seconds * 60 + part;
  return Number((days * 86400 + seconds).toFixed(3));
}

function frameSizeFor(identity, bodyBytes) {
  return encodeFrame({
    type: "envelope",
    v: 0,
    stream_id: 0,
    envelope: makeEnvelope(identity, { body: "x".repeat(bodyBytes) }),
  }).length;
}

// The 1 MB-lab row uses the largest envelope body that still fits the frozen
// 1 MiB frame. Measure the fixed envelope overhead once per run.
function bodyBytesFor(identity, size) {
  if (typeof size.body_bytes === "number") return size.body_bytes;
  const overhead = frameSizeFor(identity, 0);
  const bodyBytes = MAX_FRAME_BYTES - overhead - 16;
  if (bodyBytes < 1024) throw new Error(`envelope overhead ${overhead} leaves no room for a body`);
  const frameBytes = frameSizeFor(identity, bodyBytes);
  if (frameBytes > MAX_FRAME_BYTES) throw new Error(`lab envelope ${frameBytes} > ${MAX_FRAME_BYTES}`);
  return bodyBytes;
}

function serverEndpoint(bindingName, implId, sample) {
  const config = profile.bindings[bindingName];
  if (config.transport === "loopback-ipc") return "tcp://127.0.0.1:0";
  if (config.transport === "loopback-tls") return "tls://127.0.0.1:0";
  if (config.transport === "ws") return "ws://127.0.0.1:0/mf";
  if (config.transport === "wss") return "wss://127.0.0.1:0/mf";
  if (config.transport === "named-pipe") {
    const suffix = crypto.randomBytes(4).toString("hex");
    return `pipe://mf-bench-${implId}-${bindingName}-${sample}-${process.pid}-${suffix}`;
  }
  if (config.transport === "unix-socket") {
    if (process.platform === "win32") throw new Error("unix-socket bench requires POSIX/WSL");
    const suffix = crypto.randomBytes(4).toString("hex");
    return `unix://${path.join(os.tmpdir(), `mf-bench-unix-${implId}-${sample}-${process.pid}-${suffix}.sock`)}`;
  }
  throw new Error(`no bench endpoint for binding ${bindingName}`);
}

function startServer(impl, { trustFile, stateDir, listen, tlsMaterial }) {
  const args = [path.join(root, "impl", "node", "src", "main.mjs"), "transport-serve"];
  let command = process.execPath;
  let cwd = path.resolve(root, "impl", "node");
  if (impl.id === "go" || impl.id === "rust") {
    command =
      impl.id === "go"
        ? process.env.MF_GO_BIN || path.join(root, impl.cwd, impl.run[0])
        : path.join(root, impl.cwd, impl.run[0]);
    if (!fs.existsSync(command)) {
      throw new Error(
        impl.id === "go"
          ? `Go binary not built: ${command} (set MF_GO_BIN for a linux/amd64 binary)`
          : `Rust binary not built: ${command}`
      );
    }
    args.length = 0;
    args.push("transport-serve");
    cwd = path.resolve(root, impl.cwd);
  }
  args.push("--listen", listen, "--trust", trustFile, "--state-dir", stateDir, "--realm", "wsl-b");
  if (tlsMaterial) args.push("--tls-cert", tlsMaterial.certFile, "--tls-key", tlsMaterial.keyFile);
  const proc = spawn(command, args, { cwd, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const ready = new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => reject(new Error(`${impl.id} ready timeout: ${stderr}`)), 30000);
    proc.stdout.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => {
      buffer += chunk;
      for (;;) {
        const index = buffer.indexOf("\n");
        if (index < 0) break;
        const line = buffer.slice(0, index).replace(/\r$/, "");
        buffer = buffer.slice(index + 1);
        if (line.startsWith("MF_TRANSPORT_READY ")) {
          clearTimeout(timer);
          resolve(JSON.parse(line.slice("MF_TRANSPORT_READY ".length)));
        }
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`${impl.id} server exited ${code}: ${stderr}`));
    });
  });
  return { proc, ready, get stderr() { return stderr; } };
}

async function stopServer(server) {
  if (!server || server.proc.exitCode !== null) return;
  server.proc.kill();
  await new Promise((resolve) => {
    const timer = setTimeout(resolve, 10000);
    server.proc.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
  });
}

function processStats(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return null;
  if (process.platform !== "win32") {
    try {
      let out;
      try {
        out = execFileSync("ps", ["-o", "rss=,etimes=,cputimes=", "-p", String(pid)], { encoding: "utf8" }).trim();
      } catch {
        out = execFileSync("ps", ["-o", "rss=,etimes=,time=", "-p", String(pid)], { encoding: "utf8" }).trim();
      }
      const [rssKb, elapsed, cpu] = out.split(/\s+/);
      const rss = Number(rssKb);
      const elapsedS = Number(elapsed);
      return {
        rss_bytes: Number.isFinite(rss) ? rss * 1024 : null,
        private_bytes: null,
        peak_bytes: null,
        cpu_s: parseCpuTime(cpu),
        handles: null,
        elapsed_s: Number.isFinite(elapsedS) ? elapsedS : null,
      };
    } catch {
      return null;
    }
  }
  const script =
    `$p = Get-Process -Id ${pid} -ErrorAction Stop; ` +
    `[pscustomobject]@{rss=[int64]$p.WorkingSet64;peak=[int64]$p.PeakWorkingSet64;` +
    `private=[int64]$p.PrivateMemorySize64;cpu=[double]$p.TotalProcessorTime.TotalSeconds;` +
    `handles=[int]$p.HandleCount;elapsed=[double]((Get-Date)-$p.StartTime).TotalSeconds} | ` +
    `ConvertTo-Json -Compress`;
  try {
    const out = execFileSync(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", script],
      { encoding: "utf8", timeout: 15000 }
    ).trim();
    const value = JSON.parse(out);
    return {
      rss_bytes: value.rss,
      peak_bytes: value.peak,
      private_bytes: value.private,
      cpu_s: value.cpu,
      handles: value.handles,
      elapsed_s: value.elapsed,
    };
  } catch {
    return null;
  }
}

function journalBytes(stateDir) {
  try {
    return fs.statSync(path.join(stateDir, "transport-journal.jsonl")).size;
  } catch {
    return 0;
  }
}

function journalLineCount(file) {
  let fd;
  try {
    fd = fs.openSync(file, "r");
    const buffer = Buffer.allocUnsafe(1024 * 1024);
    let count = 0;
    let lastByte = 0;
    for (;;) {
      const bytes = fs.readSync(fd, buffer, 0, buffer.length, null);
      if (bytes === 0) break;
      for (let i = 0; i < bytes; i++) {
        if (buffer[i] === 10) count++;
      }
      lastByte = buffer[bytes - 1];
    }
    if (lastByte !== 0 && lastByte !== 10) count++;
    return count;
  } catch {
    return null;
  } finally {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // test-only file
      }
    }
  }
}

async function warmup(endpoint, identity, clientOptions) {
  const client = await TransportClient.connect({ endpoint, ...clientOptions });
  try {
    for (let i = 0; i < profile.warmup_messages; i++) {
      const envelope = makeEnvelope(identity, { body: "w".repeat(1024), seq: i + 1 });
      const ack = await client.sendEnvelope(envelope);
      if (ack.payload.state !== "accepted") throw new Error("warmup ack not accepted");
    }
  } finally {
    client.close();
  }
}

async function runLoad(endpoint, identity, bodyBytes, connections, perConnection, clientOptions) {
  const connectTimeoutMs = connections >= 1000 ? 90000 : 15000;
  const ackTimeoutMs = connections >= 1000 ? 240000 : 60000;
  const connectTimes = [];
  const ackTimes = [];
  const clients = [];
  try {
    const connectStart = performance.now();
    const opened = await Promise.all(
      Array.from({ length: connections }, async () => {
        const started = performance.now();
        const client = await TransportClient.connect({ endpoint, ...clientOptions, timeoutMs: connectTimeoutMs });
        connectTimes.push(performance.now() - started);
        return client;
      })
    );
    clients.push(...opened);
    const connectWall = performance.now() - connectStart;

    const sendStart = performance.now();
    await Promise.all(
      opened.map(async (client) => {
        for (let i = 0; i < perConnection; i++) {
          const envelope = makeEnvelope(identity, { body: "x".repeat(bodyBytes), seq: i + 1 });
          const started = performance.now();
          const ack = await client.sendEnvelope(envelope, { timeoutMs: ackTimeoutMs });
          ackTimes.push(performance.now() - started);
          if (ack.payload.state !== "accepted") {
            throw new Error(`ack state ${ack.payload.state} for ${envelope.id}`);
          }
        }
      })
    );
    const sendWall = performance.now() - sendStart;
    return {
      connections,
      messages_per_connection: perConnection,
      messages: connections * perConnection,
      connect_wall_ms: Number(connectWall.toFixed(3)),
      send_wall_ms: Number(sendWall.toFixed(3)),
      throughput_msg_s: Number(((connections * perConnection) / (sendWall / 1000)).toFixed(1)),
      message_body_bytes: bodyBytes,
      connect: summarize(connectTimes),
      ack: summarize(ackTimes),
      transport: opened[0]?.hello?.transport ?? null,
      tls_info: opened[0]?.tlsInfo ?? null,
    };
  } finally {
    for (const client of clients) client.close();
  }
}

async function runRow(impl, bindingName, sizeKey, connections, world, samples) {
  const config = profile.bindings[bindingName];
  const size = profile.sizes[sizeKey];
  const perConnection = size.messages_per_connection[String(connections)];
  if (!Number.isInteger(perConnection) || perConnection <= 0) {
    throw new Error(`no message count for ${sizeKey}/${connections}`);
  }
  const secure = config.tls === "on";
  const tlsMaterial = secure ? world.tls : null;
  const clientOptions = secure ? { caFile: world.tls.caFile } : {};
  const bodyBytes = bodyBytesFor(world.identity, size);

  const runs = [];
  for (let sample = 0; sample < samples; sample++) {
    const stateDir = tempDir(`state-${impl.id}-${bindingName}-${sizeKey}-${connections}-${sample}`);
    let server = null;
    try {
      server = startServer(impl, {
        trustFile: world.trustFile,
        stateDir,
        listen: serverEndpoint(bindingName, impl.id, sample),
        tlsMaterial,
      });
      const ready = await server.ready;
      await warmup(ready.endpoint, world.identity, clientOptions);
      const baseline = processStats(ready.pid ?? server.proc.pid);
      const beforeJournal = journalBytes(stateDir);
      const load = await runLoad(ready.endpoint, world.identity, bodyBytes, connections, perConnection, clientOptions);
      const after = processStats(ready.pid ?? server.proc.pid);
      const afterJournal = journalBytes(stateDir);
      const expected = profile.warmup_messages + connections * perConnection;
      const actualLines = journalLineCount(path.join(stateDir, "transport-journal.jsonl"));
      if (actualLines !== null && actualLines !== expected) {
        throw new Error(`${impl.id}/${bindingName}/${sizeKey}/${connections}: journal ${actualLines} != expected ${expected}`);
      }
      runs.push({
        sample,
        ready: {
          binding: ready.binding,
          endpoint: ready.endpoint,
          tls: ready.tls ?? null,
        },
        journal: {
          expected_records: expected,
          counted_records: actualLines,
          bytes_added: afterJournal - beforeJournal,
          bytes_total: afterJournal,
        },
        server: {
          pid: ready.pid ?? server.proc.pid,
          baseline,
          after,
          cpu_s_delta:
            baseline && after && baseline.cpu_s !== null && after.cpu_s !== null
              ? Number((after.cpu_s - baseline.cpu_s).toFixed(3))
              : null,
          rss_delta_bytes: baseline && after ? after.rss_bytes - baseline.rss_bytes : null,
        },
        load,
      });
    } finally {
      await stopServer(server);
      cleanup(stateDir);
    }
  }

  const rowSummary = {
    connect_p50_ms: median(runs.map((run) => run.load.connect.p50_ms)),
    connect_p95_ms: median(runs.map((run) => run.load.connect.p95_ms)),
    ack_p50_ms: median(runs.map((run) => run.load.ack.p50_ms)),
    ack_p95_ms: median(runs.map((run) => run.load.ack.p95_ms)),
    ack_p99_ms: median(runs.map((run) => run.load.ack.p99_ms)),
    throughput_msg_s: median(runs.map((run) => run.load.throughput_msg_s)),
    send_wall_ms: median(runs.map((run) => run.load.send_wall_ms)),
    server_rss_bytes: median(runs.map((run) => run.server.after?.rss_bytes ?? NaN)),
    server_peak_bytes: median(runs.map((run) => run.server.after?.peak_bytes ?? NaN)),
    server_private_bytes: median(runs.map((run) => run.server.after?.private_bytes ?? NaN)),
    server_cpu_s: median(runs.map((run) => run.server.cpu_s_delta ?? NaN)),
    journal_bytes: median(runs.map((run) => run.journal.bytes_total)),
  };
  return {
    impl: impl.id,
    binding: bindingName,
    transport: config.transport,
    tls: config.tls,
    size: sizeKey,
    message_body_bytes: bodyBytes,
    connections,
    messages_per_connection: perConnection,
    samples,
    status: "MEASURED",
    summary: rowSummary,
    runs,
  };
}

function notMeasuredRows(bindingFilterName) {
  const rows = [];
  const wants = (name) => bindingFilterName === "all" || bindingFilterName === name;
  rows.push({
    impl: "node/go/rust",
    binding: "quic",
    tls: "on",
    size: "all",
    connections: "all",
    status: "NOT_IMPLEMENTED",
    reason: "No QUIC stack is wired; quic:// fails closed",
  });
  if (wants("named-pipe") && process.platform === "win32") {
    rows.push({
      impl: "node/go",
      binding: "named-pipe",
      tls: "off",
      size: "all",
      connections: 1000,
      status: "NOT_IMPLEMENTED",
      reason: "Windows caps one pipe name at 255 concurrent instances",
    });
  }
  if (wants("named-pipe")) {
    rows.push({
      impl: "rust",
      binding: "named-pipe",
      tls: "off",
      size: "all",
      connections: "all",
      status: "NOT_IMPLEMENTED",
      reason: "Rust named-pipe binding is not implemented; no number is assigned",
    });
  }
  if (wants("unix-socket")) {
    rows.push({
      impl: "rust",
      binding: "unix-socket",
      tls: "off",
      size: "all",
      connections: "all",
      status: "NOT_IMPLEMENTED",
      reason: "Rust Unix-socket binding is not implemented; no number is assigned",
    });
    if (process.platform === "win32") {
      rows.push({
        impl: "node/go",
        binding: "unix-socket",
        tls: "off",
        size: "all",
        connections: "all",
        status: "NOT_MEASURED",
        reason:
          "Node/libuv cannot bind AF_UNIX on Windows; the WSL/Linux rows are in packages/core/bench/reports/20261211-transport-wsl-unix.md",
      });
    } else {
      rows.push({
        impl: "node/go",
        binding: "unix-socket",
        tls: "off",
        size: "all",
        connections: 1000,
        status: "NOT_RUN",
        reason: "Focused WSL/Linux Unix run measured 1/100 connections only; 1000 not run",
      });
    }
  }
  return rows;
}

function fmt(value, digits = 3) {
  return value === null || value === undefined || Number.isNaN(value) ? "n/a" : String(Number(value).toFixed(digits));
}

function mib(value) {
  return value === null || value === undefined || Number.isNaN(value) ? "n/a" : (value / 1024 / 1024).toFixed(1);
}

function recommendation(result) {
  const measured = result.rows.filter((row) => row.status === "MEASURED");
  // The recommendation and the cap use the 1 KB / 64 KB rows; the 1 MB lab
  // rows are deliberately extreme and reported separately.
  const scored = measured.filter((row) => row.size !== "1mb-lab");
  const byImpl = new Map();
  for (const row of scored) {
    if (!byImpl.has(row.impl)) byImpl.set(row.impl, []);
    byImpl.get(row.impl).push(row);
  }
  const stats = [];
  for (const [impl, rows] of byImpl) {
    const throughput = median(rows.map((row) => row.summary.throughput_msg_s));
    const ackP50 = median(rows.map((row) => row.summary.ack_p50_ms));
    const rssAt1000 = median(rows.filter((row) => row.connections === 1000).map((row) => row.summary.server_rss_bytes));
    const cpuPerMsg = median(
      rows
        .filter((row) => row.summary.server_cpu_s !== null && row.summary.server_cpu_s > 0)
        .map((row) => row.summary.server_cpu_s / (row.messages_per_connection * row.connections))
    );
    stats.push({ impl, rows: rows.length, throughput, ackP50, rssAt1000, cpuPerMsg });
  }
  stats.sort((a, b) => (b.throughput ?? 0) - (a.throughput ?? 0));
  const winner = stats[0]?.impl ?? null;
  const has1000 = measured.some((row) => row.connections === 1000);
  // Resource caps are derived from the 1 KB / 64 KB rows only. The 1 MB lab
  // rows deliberately saturate the journal/spool and are reported separately.
  const capRows = measured.filter((row) => row.size !== "1mb-lab");
  const labRows = measured.filter((row) => row.size === "1mb-lab");
  const maxRss = has1000
    ? Math.max(...capRows.filter((row) => row.connections === 1000).map((row) => row.summary.server_rss_bytes ?? 0), 0)
    : 0;
  const peaks = capRows.map((row) => row.summary.server_peak_bytes).filter((value) => Number.isFinite(value));
  const maxPeak = peaks.length > 0 ? Math.max(...peaks) : null;
  const labPeaks = labRows.map((row) => row.summary.server_peak_bytes).filter((value) => Number.isFinite(value));
  const labMaxPeak = labPeaks.length > 0 ? Math.max(...labPeaks) : null;
  const rssCapMb = maxPeak !== null && maxPeak > 0 ? Math.ceil((maxPeak * 2.5) / 1024 / 1024 / 256) * 256 : null;
  return {
    stats,
    winner,
    resource_caps: {
      measured_max_rss_mib: has1000 ? Number((maxRss / 1024 / 1024).toFixed(1)) : null,
      measured_max_peak_mib: maxPeak !== null ? Number((maxPeak / 1024 / 1024).toFixed(1)) : null,
      lab_max_peak_mib: labMaxPeak !== null ? Number((labMaxPeak / 1024 / 1024).toFixed(1)) : null,
      suggested_server_rss_cap_mib: rssCapMb,
      suggested_max_connections_soft: has1000 ? 1000 : null,
      suggested_max_connections_hard: has1000 ? 2000 : null,
      max_frame_bytes: MAX_FRAME_BYTES,
      max_inflight_frames_per_connection: 1,
      tls_handshake_timeout_s: 10,
    },
  };
}

function markdown(result) {
  const lines = [];
  const bindingLabels = {
    "loopback-ipc": "loopback IPC",
    "loopback-tls": "loopback TLS",
    ws: "WebSocket ws",
    wss: "WebSocket wss",
    "named-pipe": "Windows named pipe",
    "unix-socket": "Unix socket (POSIX/WSL)",
  };
  const measuredBindings = result.config.bindings.map((name) => bindingLabels[name] ?? name).join(", ");
  const focused = result.config.bindings.length === 1;
  lines.push(focused ? `# Transport matrix — ${measuredBindings} (focused, P2)` : "# Transport matrix — WSS/TLS + full round 3 (P2)");
  lines.push("");
  lines.push(`- **Captured**: ${result.environment.captured_at}`);
  lines.push(`- **Release**: \`mf/1.0.0\` (wire \`mf/0\`), profile \`packages/core/bench/transport-matrix.v0.json\``);
  lines.push(`- **Commit**: \`${result.environment.commit}\` (${result.environment.describe})`);
  lines.push(`- **Freeze tag**: \`${result.environment.freeze_tag}\` @ \`${result.environment.freeze_commit}\``);
  lines.push(
    `- **Matrix**: ${measuredBindings}; ${result.config.sizes.join(" / ")} bodies; ${profile.process_samples} process samples; connection counts are per-row.`
  );
  lines.push(
    `- **Environment**: ${result.environment.platform} ${result.environment.release} ${result.environment.arch}; ${result.environment.cpu}; ${result.environment.cpu_count} logical CPUs; ${result.environment.total_mem_gb} GiB RAM; Node ${result.environment.node}.`
  );
  lines.push("");
  lines.push("## Measured");
  lines.push("");
  lines.push("| Impl | Binding | TLS | Size | Conns | Msgs/conn | Connect p50 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) | Server RSS (MiB) | Peak RSS (MiB) | CPU (s) | Journal (MiB) | TLS proto |");
  lines.push("|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|");
  for (const row of result.rows.filter((entry) => entry.status === "MEASURED")) {
    const s = row.summary;
    const tlsProtocol = row.tls === "on" ? row.runs.find((run) => run.load.tls_info?.protocol)?.load.tls_info.protocol ?? "n/a" : "off";
    lines.push(
      `| ${row.impl} | ${row.binding} | ${row.tls} | ${row.size} | ${row.connections} | ${row.messages_per_connection} | ${fmt(s.connect_p50_ms)} | ${fmt(s.ack_p50_ms)} | ${fmt(s.ack_p95_ms)} | ${fmt(s.ack_p99_ms)} | ${fmt(s.throughput_msg_s, 1)} | ${mib(s.server_rss_bytes)} | ${mib(s.server_peak_bytes)} | ${fmt(s.server_cpu_s)} | ${mib(s.journal_bytes)} | ${tlsProtocol} |`
    );
  }
  lines.push("");
  lines.push("Per-sample raw values and server baseline/after RSS/CPU are in the JSON; table values are medians across process samples.");
  lines.push("");
  lines.push("## Not implemented / not measured");
  lines.push("");
  lines.push("| Impl | Binding | Connections | Status | Reason |");
  lines.push("|---|---|---|---|---|");
  for (const row of result.not_measured) {
    lines.push(`| ${row.impl} | ${row.binding} | ${row.connections} | ${row.status} | ${row.reason} |`);
  }
  lines.push("");
  const rec = result.recommendation;
  lines.push(focused ? "## Focused binding result (not a global default)" : "## Default implementation recommendation");
  lines.push("");
  lines.push(`Measured servers: ${rec.stats.map((entry) => {
    const rss = Number.isFinite(entry.rssAt1000) ? `, RSS@1000 ${mib(entry.rssAt1000)} MiB` : "";
    return `${entry.impl} (${entry.rows} rows, median ${fmt(entry.throughput, 1)} msg/s, ack p50 ${fmt(entry.ackP50)} ms${rss})`;
  }).join("; ")}.`);
  lines.push("");
  if (focused) {
    lines.push(
      `**Focused result: ${rec.winner?.toUpperCase() ?? "n/a"} server** for \`${result.config.bindings[0]}\` only, with the Node transport client driving both servers. This is not a global default and does not select a production binding; Go-client timings are not measured by this harness.`
    );
  } else {
    lines.push(
      `**Recommended default: ${rec.winner?.toUpperCase() ?? "n/a"} server** for the local transport slice, with the Node implementation kept as the reference/interop client. This recommendation is from the medians above only; the two implementations use the same frozen frame/admission/journal path and the same pinned CA semantics, so the choice is operational (throughput/RSS/CPU), not a protocol difference.`
    );
  }
  lines.push("");
  lines.push("## Resource caps (suggested, not enforced by this slice)");
  lines.push("");
  if (rec.resource_caps.suggested_server_rss_cap_mib !== null) {
    const rssAt1000 =
      rec.resource_caps.measured_max_rss_mib !== null
        ? `; max RSS at 1000 connections: ${rec.resource_caps.measured_max_rss_mib} MiB`
        : "; max RSS at 1000 connections: not measured";
    const labPeak =
      rec.resource_caps.lab_max_peak_mib !== null
        ? ` The 1 MB-lab rows alone reached ${rec.resource_caps.lab_max_peak_mib} MiB, so the cap is explicitly not sized from the lab extreme.`
        : "";
    lines.push(`- Server RSS cap: **${rec.resource_caps.suggested_server_rss_cap_mib} MiB** (2.5× the non-lab measured peak working set, rounded up to 256 MiB). Non-lab max peak: ${rec.resource_caps.measured_max_peak_mib} MiB${rssAt1000}.${labPeak}`);
  } else {
    lines.push("- Server RSS cap: **n/a** (no non-null peak working set on this platform; the RSS column is descriptive).");
  }
  if (rec.resource_caps.suggested_max_connections_soft !== null) {
    lines.push(`- Connections: **${rec.resource_caps.suggested_max_connections_soft} soft / ${rec.resource_caps.suggested_max_connections_hard} hard** per broker; 1000 was measured, not a capacity claim beyond it.`);
  } else {
    lines.push("- Connections: **1000 NOT_RUN** for this focused subset; no connection cap is derived.");
  }
  lines.push(`- Frame: **${rec.resource_caps.max_frame_bytes} B** (frozen). One in-flight frame per connection (the hello/ack protocol is sequential); enforce a per-connection read buffer bound of one frame plus 4-byte header.`);
  if (result.rows.some((row) => row.tls === "on")) {
    lines.push(`- TLS handshake timeout: **${rec.resource_caps.tls_handshake_timeout_s} s**; cap concurrent handshakes separately from established connections.`);
  }
  lines.push("- Journal: one fsynced line per accepted envelope; journal bytes grow with body size and message count. Rotation/retention is **NOT_IMPLEMENTED** and is the prerequisite for a production disk cap.");
  lines.push("");
  lines.push("## Scope and caveats");
  lines.push("");
  lines.push(profile.scope);
  lines.push("");
  for (const caveat of profile.caveats) lines.push(`- ${caveat}`);
  lines.push("");
  lines.push("## Raw data");
  lines.push("");
  lines.push(`Raw JSON is written outside the repository; see the evidence directory for \`${rawLabel}\` and its SHA256 in \`MANIFEST.md\`.`);
  lines.push("");
  return `${lines.join("\n")}\n`;
}

function bindingRunnableOnPlatform(name) {
  const config = profile.bindings[name];
  if (!config) return false;
  if (config.transport === "named-pipe") return process.platform === "win32";
  if (config.transport === "unix-socket") return process.platform !== "win32";
  return true;
}

async function main() {
  const impls = listImpls(root)
    .filter((impl) => profile.implements.includes(impl.id))
    .filter((impl) => implFilter === "all" || impl.id === implFilter);
  if (impls.length === 0) throw new Error(`no implementation matched --impl ${implFilter}`);
  const bindingNames = Object.keys(profile.bindings)
    .filter((name) => bindingFilter === "all" || name === bindingFilter)
    .filter(bindingRunnableOnPlatform);
  if (bindingNames.length === 0) throw new Error(`no binding matched --binding ${bindingFilter}`);
  const wantedSizes = sizeFilter === "all" ? null : sizeFilter.split(",").map((value) => value.trim()).filter(Boolean);
  const sizeNames = Object.keys(profile.sizes).filter((name) => wantedSizes === null || wantedSizes.includes(name));
  if (sizeNames.length === 0) throw new Error(`no size matched --size ${sizeFilter}`);

  const worldDir = tempDir("world");
  const rik = makeRik("win-a", "rik-win-a-bench3");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trustFile = writeTrustFile(worldDir, [rik]);
  const tls = writeTlsMaterial(path.join(worldDir, "tls"), { ca: makeTestCa(), prefix: "bench" });
  const world = { identity, trustFile, tls };
  const rows = [];
  try {
    for (const impl of impls) {
      for (const bindingName of bindingNames.filter((name) => !(impl.id === "rust" && name === "named-pipe"))) {
        const config = profile.bindings[bindingName];
        for (const sizeName of sizeNames) {
          const size = profile.sizes[sizeName];
          const connectionsList = (size.connections ?? config.connections).filter(
            (count) =>
              config.connections.includes(count) &&
              (connectionFilter === "all" ? true : String(count) === String(connectionFilter))
          );
          for (const connections of connectionsList) {
            const perConnection = size.messages_per_connection[String(connections)];
            if (!perConnection) {
              process.stderr.write(
                `bench-matrix: skip ${impl.id}/${bindingName}/${sizeName}/${connections} (no message count)\n`
              );
              continue;
            }
            const samples =
              samplesOverride !== null
                ? samplesOverride
                : quick
                  ? 1
                  : size.lab && connections >= 1000
                    ? size.extreme_samples ?? 1
                    : profile.process_samples;
            process.stderr.write(
              `bench-matrix: ${impl.id}/${bindingName}/${sizeName}/${connections} x${samples} ...\n`
            );
            const row = await runRow(impl, bindingName, sizeName, connections, world, samples);
            rows.push(row);
            process.stderr.write(
              `bench-matrix: ${impl.id}/${bindingName}/${sizeName}/${connections} ok ` +
                `${fmt(row.summary.throughput_msg_s, 1)} msg/s, ack p50 ${fmt(row.summary.ack_p50_ms)} ms, ` +
                `${mib(row.summary.server_rss_bytes)} MiB RSS\n`
            );
          }
        }
      }
    }
  } finally {
    cleanup(worldDir);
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
      bindings: bindingNames,
      sizes: sizeNames,
      connections: connectionFilter,
      process_samples: profile.process_samples,
      warmup_messages: profile.warmup_messages,
      client: "node transport client (constant across servers)",
      tls: "test CA + leaf generated in a temp dir; not stored in the repository",
      raw_json: rawLabel,
    },
    rows,
    not_measured: notMeasuredRows(bindingFilter),
    recommendation: recommendation({ rows }),
  };
  const json = `${JSON.stringify(result, null, 2)}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, json, "utf8");
    process.stderr.write(`bench-matrix: wrote ${resolved}\n`);
  }
  if (reportPath) {
    const resolved = path.resolve(reportPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, markdown(result), "utf8");
    process.stderr.write(`bench-matrix: wrote ${resolved}\n`);
  }
  if (!outPath && !reportPath) process.stdout.write(json);
}

main().catch((err) => {
  console.error(`bench-matrix: ${err.stack ?? err.message}`);
  process.exitCode = 3;
});
