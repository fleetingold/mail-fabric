#!/usr/bin/env node
// Transport benchmark round 1 (P2): loopback IPC only.
//
// Measures 1 and 100 concurrent connections against the Node and Go servers:
// connect+hello latency, ack round-trip latency and steady-state throughput at
// a fixed 1 KiB body. TLS is off (the binding has no TLS). QUIC/WSS/TLS-on and
// 1000 connections are reported as NOT_IMPLEMENTED / not measured; no numbers
// are invented for them.
//
// Usage:
//   node bench/transport-harness.mjs [--impl all|node|go] [--out <json>] [--report <md>]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import { performance } from "node:perf_hooks";
import { listImpls } from "../conformance/lib/runner.mjs";
import { canonicalizeBytes } from "../conformance/lib/canonical-json.mjs";
import { TransportClient } from "../impl/node/src/transport/client.mjs";
import { uuidv7 } from "../impl/node/src/transport/uuid.mjs";

const root = path.resolve(import.meta.dirname, "..");
const profile = JSON.parse(fs.readFileSync(path.join(root, "bench", "transport-path.v0.json"), "utf8"));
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

function makeKeyPair() {
  const pair = crypto.generateKeyPairSync("ed25519");
  return {
    privateKey: pair.privateKey,
    publicKeyB64: pair.publicKey.export({ format: "jwk" }).x,
  };
}

function envelopeFor(keyPair, idle, bodyBytes) {
  const env = {
    v: 0,
    id: uuidv7(),
    issued_at: "2026-12-11T04:00:00.000Z",
    expires_at: "2026-12-18T04:00:00.000Z",
    from: {
      realm: "win-a",
      kind: "session",
      id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      key_id: "sak-win-a-bench",
    },
    to: { realm: "wsl-b", kind: "role", id: "ops" },
    topic: "task",
    body: "x".repeat(bodyBytes),
    body_type: "text/plain",
    reply_to: null,
    expect: "ack",
    seq: idle,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    headers: { classification: "internal" },
    ext: {},
  };
  const signed = {};
  for (const field of SIGNED_FIELDS) signed[field] = env[field];
  env.sig = {
    alg: "Ed25519",
    key_id: "sak-win-a-bench",
    value: crypto.sign(null, canonicalizeBytes(signed), keyPair.privateKey).toString("base64url"),
  };
  env.cert = { sak_cert: "", rik_fingerprint: `SHA256:${"0".repeat(64)}` };
  return env;
}

function startServer(impl, publicKeyB64, stateDir) {
  let command;
  let args;
  let cwd;
  if (impl.id === "node") {
    command = process.execPath;
    args = [path.join(root, "impl", "node", "src", "main.mjs"), "transport-serve"];
    cwd = path.resolve(root, "impl", "node");
  } else {
    command = path.join(root, impl.cwd, impl.run[0]);
    if (!fs.existsSync(command)) throw new Error(`Go binary not built: ${command}`);
    args = ["transport-serve"];
    cwd = path.resolve(root, impl.cwd);
  }
  args.push("--listen", "tcp://127.0.0.1:0", "--public-key", publicKeyB64, "--state-dir", stateDir, "--realm", "wsl-b");
  const proc = spawn(command, args, { cwd, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const endpoint = new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => reject(new Error(`${impl.id} ready timeout: ${stderr}`)), 15000);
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
          resolve(JSON.parse(line.slice("MF_TRANSPORT_READY ".length)).endpoint);
        }
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`${impl.id} server exited ${code}: ${stderr}`));
    });
  });
  return { proc, endpoint, get stderr() { return stderr; } };
}

async function stopServer(server) {
  if (!server || server.proc.exitCode !== null) return;
  server.proc.kill();
  await new Promise((resolve) => {
    const timer = setTimeout(resolve, 5000);
    server.proc.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
  });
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

async function warmup(endpoint, keyPair) {
  const client = await TransportClient.connect({ endpoint });
  try {
    for (let i = 0; i < profile.warmup_messages; i++) {
      const env = envelopeFor(keyPair, i + 1, profile.message_body_bytes);
      const ack = await client.sendEnvelope(env);
      if (ack.payload.state !== "accepted") throw new Error("warmup ack not accepted");
    }
  } finally {
    client.close();
  }
}

async function runLoad(endpoint, keyPair, connections, perConnection) {
  const connectTimes = [];
  const ackTimes = [];
  const clients = [];
  try {
    const connectStart = performance.now();
    const opened = await Promise.all(
      Array.from({ length: connections }, async () => {
        const t = performance.now();
        const client = await TransportClient.connect({ endpoint });
        connectTimes.push(performance.now() - t);
        return client;
      })
    );
    clients.push(...opened);
    const connectWall = performance.now() - connectStart;

    const sendStart = performance.now();
    await Promise.all(
      opened.map(async (client) => {
        for (let i = 0; i < perConnection; i++) {
          const seq = i + 1;
          const env = envelopeFor(keyPair, seq, profile.message_body_bytes);
          const t = performance.now();
          const ack = await client.sendEnvelope(env);
          ackTimes.push(performance.now() - t);
          if (ack.payload.state !== "accepted") {
            throw new Error(`ack state ${ack.payload.state} for ${env.id}`);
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
      connect: summarize(connectTimes),
      ack: summarize(ackTimes),
    };
  } finally {
    for (const client of clients) client.close();
  }
}

function journalLines(stateDir) {
  const file = path.join(stateDir, "transport-journal.jsonl");
  if (!fs.existsSync(file)) return 0;
  const text = fs.readFileSync(file, "utf8");
  return text.split("\n").filter(Boolean).length;
}

async function runImpl(impl, keyPair) {
  const results = [];
  const samples = [];
  for (let sample = 0; sample < profile.process_samples; sample++) {
    const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), `mf-bench-${impl.id}-`));
    let server = null;
    try {
      server = startServer(impl, keyPair.publicKeyB64, stateDir);
      const endpoint = await server.endpoint;
      await warmup(endpoint, keyPair);
      const sampleResult = { sample, connections: [] };
      for (const connections of profile.connections) {
        const perConnection = profile.messages_per_connection[String(connections)];
        const measured = await runLoad(endpoint, keyPair, connections, perConnection);
        sampleResult.connections.push(measured);
        results.push(measured);
      }
      const expected = profile.warmup_messages
        + profile.connections.reduce((sum, c) => sum + c * profile.messages_per_connection[String(c)], 0);
      const actual = journalLines(stateDir);
      if (actual !== expected) throw new Error(`${impl.id}: journal ${actual} != expected ${expected}`);
      sampleResult.journal_records = actual;
      samples.push(sampleResult);
      process.stderr.write(`bench-transport: ${impl.id} sample ${sample + 1}/${profile.process_samples} ok\n`);
    } finally {
      await stopServer(server);
      fs.rmSync(stateDir, { recursive: true, force: true });
    }
  }

  const byConnections = profile.connections.map((connections) => {
    const perSample = samples.map((sample) => sample.connections.find((c) => c.connections === connections));
    return {
      connections,
      messages_per_connection: profile.messages_per_connection[String(connections)],
      samples: perSample,
      summary: {
        connect_p50_ms: median(perSample.map((s) => s.connect.p50_ms)),
        connect_p95_ms: median(perSample.map((s) => s.connect.p95_ms)),
        ack_p50_ms: median(perSample.map((s) => s.ack.p50_ms)),
        ack_p95_ms: median(perSample.map((s) => s.ack.p95_ms)),
        ack_p99_ms: median(perSample.map((s) => s.ack.p99_ms)),
        throughput_msg_s: median(perSample.map((s) => s.throughput_msg_s)),
        send_wall_ms: median(perSample.map((s) => s.send_wall_ms)),
      },
    };
  });
  return { id: impl.id, language: impl.language, by_connections: byConnections, journal_records_per_sample: samples.map((s) => s.journal_records) };
}

function git(args) {
  try {
    return execFileSync("git", args, { cwd: root, encoding: "utf8", timeout: 5000 }).trim();
  } catch {
    return "";
  }
}

function fmt(value, digits = 3) {
  return value === null || value === undefined ? "n/a" : String(Number(value).toFixed(digits));
}

function markdown(result) {
  const lines = [];
  lines.push("# Transport loopback-IPC benchmark — round 1 (P2)");
  lines.push("");
  lines.push(`- **Captured**: ${result.environment.captured_at}`);
  lines.push(`- **Release**: \`mf/1.0.0\` (wire \`mf/0\`), profile \`bench/transport-path.v0.json\``);
  lines.push(`- **Commit**: \`${result.environment.commit}\` (${result.environment.describe})`);
  lines.push(`- **Freeze tag**: \`${result.environment.freeze_tag}\` @ \`${result.environment.freeze_commit}\``);
  lines.push(`- **Binding**: ${profile.transport}, TLS **off**; ${profile.process_samples} process samples; ${profile.warmup_messages} warmup messages; body ${profile.message_body_bytes} B.`);
  lines.push(`- **Environment**: ${result.environment.platform} ${result.environment.release} ${result.environment.arch}; ${result.environment.cpu}; ${result.environment.cpu_count} logical CPUs; ${result.environment.total_mem_gb} GiB RAM; Node ${result.environment.node}.`);
  lines.push("");
  lines.push("## Measured — loopback IPC, TLS off");
  lines.push("");
  lines.push("| Impl | Connections | Msgs/conn | Connect p50 (ms) | Connect p95 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) |");
  lines.push("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
  for (const impl of result.impls) {
    for (const row of impl.by_connections) {
      const s = row.summary;
      lines.push(`| ${impl.id} | ${row.connections} | ${row.messages_per_connection} | ${fmt(s.connect_p50_ms)} | ${fmt(s.connect_p95_ms)} | ${fmt(s.ack_p50_ms)} | ${fmt(s.ack_p95_ms)} | ${fmt(s.ack_p99_ms)} | ${fmt(s.throughput_msg_s, 1)} |`);
    }
  }
  lines.push("");
  lines.push("Per-sample raw values are in the JSON; the table is the median of per-sample p50/p95/p99/throughput.");
  lines.push("");
  lines.push("## Not implemented / not measured");
  lines.push("");
  lines.push("| Item | Status |");
  lines.push("|---|---|");
  for (const item of profile.not_implemented) lines.push(`| ${item.split(":")[0]} | ${item.split(":").slice(1).join(":").trim() || item} |`);
  lines.push("");
  lines.push(`Reason: ${profile.not_measured_reason}`);
  lines.push("");
  lines.push("## Scope and caveats");
  lines.push("");
  lines.push(profile.scope);
  lines.push("");
  for (const caveat of profile.caveats) lines.push(`- ${caveat}`);
  lines.push("");
  lines.push("## Raw data");
  lines.push("");
  lines.push("Raw JSON is written outside the repository; see the evidence directory for `bench-transport-round1.json` and its SHA256 in `MANIFEST.md`.");
  lines.push("");
  return `${lines.join("\n")}\n`;
}

async function main() {
  const impls = listImpls(root)
    .filter((impl) => profile.implements.includes(impl.id))
    .filter((impl) => implFilter === "all" || impl.id === implFilter);
  if (impls.length === 0) throw new Error(`no implementation matched --impl ${implFilter}`);
  const keyPair = makeKeyPair();
  const captured = [];
  for (const impl of impls) {
    process.stderr.write(`bench-transport: ${impl.id}\n`);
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
      transport: profile.transport,
      tls: profile.tls,
      connections: profile.connections,
      messages_per_connection: profile.messages_per_connection,
      process_samples: profile.process_samples,
      warmup_messages: profile.warmup_messages,
      message_body_bytes: profile.message_body_bytes,
      client: "node transport client (constant across servers)",
      not_implemented: profile.not_implemented,
    },
    impls: captured,
  };
  const json = `${JSON.stringify(result, null, 2)}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, json, "utf8");
    process.stderr.write(`bench-transport: wrote ${resolved}\n`);
  } else {
    process.stdout.write(json);
  }
  if (reportPath) {
    const resolved = path.resolve(reportPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, markdown(result), "utf8");
    process.stderr.write(`bench-transport: wrote ${resolved}\n`);
  }
}

main().catch((err) => {
  console.error(`bench-transport: ${err.stack ?? err.message}`);
  process.exitCode = 3;
});
