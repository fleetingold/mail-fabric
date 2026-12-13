#!/usr/bin/env node
// Rust QUIC spike acceptance test (Rust-only, no Node/Go QUIC client).
//
// This harness builds on the L3 test fixtures (ephemeral Ed25519 identity,
// trust file, CA/leaf TLS material) and exercises the Rust quic:// binding:
//
//   - one envelope accepted, duplicate idempotency, same-nonce replay rejection;
//   - pinned-CA server verification and the recorded peer leaf fingerprint;
//   - wrong CA and missing CA failures (no plaintext fallback);
//   - a raw UDP plaintext frame gets no reply;
//   - journal survives a restart and still dedups;
//   - Node QUIC remains NOT_IMPLEMENTED and Go QUIC reports IMPLEMENTED.
//     Go<->Rust QUIC interop (including mTLS) is covered by
//     packages/core/impl/go/tests/quic-interop.mjs.
//
// QUIC is an opt-in Cargo feature. Usage:
//   cargo build --release --features quic
//   node packages/core/impl/rust/tests/quic-spike.mjs [--out <json>]
//
// Set MF_BROKER_BIN to test a feature build in a separate target directory
// (for example target/quic-cc/release/mf-broker.exe). The default build reports
// quic NOT_IMPLEMENTED and this harness fails with a clear build instruction.
//
// This is an implementation-slice test, not a conformance harness change.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import dgram from "node:dgram";
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";

import { makeRik, makeIdentity, makeEnvelope, writeTrustFile, SESSION_ID } from "../../../conformance/l3/fixtures.mjs";
import { makeTestCa, writeTlsMaterial } from "../../../conformance/l3/tls-fixtures.mjs";
import { findRepoRoot } from "../../../lib/layout.mjs";

const rustDir = path.resolve(import.meta.dirname, "..");
const repoRoot = findRepoRoot(rustDir);
const coreRoot = path.resolve(rustDir, "..", "..");
const bin = process.env.MF_BROKER_BIN
  ? path.resolve(process.env.MF_BROKER_BIN)
  : path.join(rustDir, "target", "release", process.platform === "win32" ? "mf-broker.exe" : "mf-broker");
const nodeMain = path.join(coreRoot, "impl", "node", "src", "main.mjs");
const goBin = path.join(coreRoot, "impl", "go", "bin", process.platform === "win32" ? "mf-broker.exe" : "mf-broker");
const argv = process.argv.slice(2);
const outPath = (() => {
  const index = argv.indexOf("--out");
  return index >= 0 ? argv[index + 1] : null;
})();

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-quic-spike-${tag}-`));
}

function cleanup(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {}
}

const cases = [];

async function check(name, fn) {
  const started = Date.now();
  try {
    const detail = await fn();
    cases.push({ name, ok: true, detail: detail ?? "", timeMs: Date.now() - started });
    process.stderr.write(`quic-spike: ok ${name}${detail ? ` (${detail})` : ""}\n`);
  } catch (err) {
    cases.push({ name, ok: false, detail: err?.stack ?? String(err), timeMs: Date.now() - started });
    process.stderr.write(`quic-spike: FAIL ${name}: ${err?.message ?? err}\n`);
  }
}

function runRust(args, { env = {}, timeoutMs = 30000 } = {}) {
  return new Promise((resolve) => {
    const proc = spawn(bin, args, {
      cwd: rustDir,
      env: { ...process.env, ...env },
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => (stdout += chunk));
    proc.stderr.on("data", (chunk) => (stderr += chunk));
    const timer = setTimeout(() => {
      proc.kill();
      resolve({ code: null, stdout, stderr, json: null, timeout: true });
    }, timeoutMs);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      const line = stdout.trim().split("\n").filter(Boolean).pop();
      let json = null;
      if (line) {
        try {
          json = JSON.parse(line);
        } catch {}
      }
      resolve({ code, stdout, stderr, json });
    });
  });
}

function startServer({ listen, trustFile, stateDir, tlsMaterial, extraArgs = [] }) {
  const args = [
    "transport-serve",
    "--listen",
    listen,
    "--trust",
    trustFile,
    "--state-dir",
    stateDir,
    "--realm",
    "wsl-b",
    "--tls-cert",
    tlsMaterial.certFile,
    "--tls-key",
    tlsMaterial.keyFile,
    ...extraArgs,
  ];
  const proc = spawn(bin, args, {
    cwd: rustDir,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const exited = new Promise((resolve) => proc.once("exit", (code, signal) => resolve({ code, signal })));
  const ready = new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => reject(new Error(`Rust QUIC server ready timeout: ${stderr}`)), 20000);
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
      reject(new Error(`Rust QUIC server exited ${code} before ready: ${stderr}`));
    });
  });
  return { proc, ready, exited, stderr: () => stderr };
}

async function stopServer(server) {
  if (!server || server.proc.exitCode !== null) return;
  server.proc.kill();
  await Promise.race([server.exited, new Promise((resolve) => setTimeout(resolve, 5000))]);
}

function assertAck(ack, envelopeId, state, code = null) {
  assert.ok(ack && ack.type === "ack", `response is not an ack: ${JSON.stringify(ack)}`);
  assert.equal(ack.payload.ack_for, envelopeId);
  assert.equal(ack.payload.state, state);
  assert.equal(ack.payload.code, code);
  return ack;
}

async function sendRustClient(endpoint, envelope, dir, extraArgs = [], timeoutMs = 30000) {
  const file = path.join(dir, `envelope-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
  fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
  const result = await runRust(
    ["transport-send", "--endpoint", endpoint, "--envelope-file", file, ...extraArgs],
    { timeoutMs }
  );
  if (result.code !== 0 || !result.json?.ok) {
    throw new Error(`Rust QUIC client failed: ${JSON.stringify(result)}`);
  }
  return result.json;
}

function lastJsonLine(text) {
  const line = text.trim().split("\n").filter(Boolean).pop();
  return line ? JSON.parse(line) : null;
}

function nodeStatus() {
  const text = execFileSync(process.execPath, [nodeMain, "transport-status"], {
    cwd: path.join(coreRoot, "impl", "node"),
    encoding: "utf8",
    windowsHide: true,
  });
  return lastJsonLine(text);
}

function goStatus() {
  if (!fs.existsSync(goBin)) return null;
  const text = execFileSync(goBin, ["transport-status"], {
    cwd: path.join(coreRoot, "impl", "go"),
    encoding: "utf8",
    windowsHide: true,
  });
  return lastJsonLine(text);
}

async function rawUdpPlaintext(port, payload, waitMs = 800) {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket("udp4");
    let replied = false;
    const timer = setTimeout(() => {
      socket.close();
      resolve(replied);
    }, waitMs);
    socket.on("message", () => {
      replied = true;
      clearTimeout(timer);
      socket.close();
      resolve(true);
    });
    socket.on("error", (err) => {
      clearTimeout(timer);
      try {
        socket.close();
      } catch {}
      reject(err);
    });
    socket.send(payload, port, "127.0.0.1", (err) => {
      if (err) {
        clearTimeout(timer);
        try {
          socket.close();
        } catch {}
        reject(err);
      }
    });
  });
}

function plaintextHelloFrame() {
  const body = Buffer.from(JSON.stringify({ type: "hello", v: 0 }), "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length, 0);
  return Buffer.concat([header, body]);
}

async function main() {
  if (!fs.existsSync(bin)) {
    throw new Error(`Rust binary not built: ${bin}\nBuild with: cargo build --release --features quic (MinGW gcc/dlltool on PATH on Windows GNU)`);
  }
  const preflight = await runRust(["transport-status"]);
  if (!preflight.json?.features?.includes("quic") || preflight.json?.bindings?.quic?.status !== "IMPLEMENTED") {
    throw new Error(
      `QUIC is not compiled into ${bin}; build with: cargo build --release --features quic ` +
        `(or set MF_BROKER_BIN to a feature-built binary)`
    );
  }
  const worldDir = tempDir("world");
  const rik = makeRik("win-a", "rik-win-a-quic-spike");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trustFile = writeTrustFile(worldDir, [rik]);
  const tls = writeTlsMaterial(path.join(worldDir, "tls"), { ca: makeTestCa(), prefix: "quic" });
  const otherTls = writeTlsMaterial(path.join(worldDir, "other"), { ca: makeTestCa(), prefix: "other" });
  const nonce = "AAAAAAAAAAAAAAAAAAAAAA";
  const first = makeEnvelope(identity, { body: "quic first", nonce });
  const second = makeEnvelope(identity, { body: "quic replay", nonce });

  try {
    await check("status.rust.quic", async () => {
      const result = await runRust(["transport-status"]);
      assert.equal(result.code, 0);
      assert.ok(result.json.features.includes("quic"), "status must report the quic feature");
      assert.equal(result.json.bindings.quic.status, "IMPLEMENTED");
      assert.equal(result.json.bindings.quic.skeleton, false);
      assert.match(result.json.bindings.quic.tls, /TLSv1\.3/);
      assert.equal(result.json.tls.quic_min_version, "TLSv1.3");
      assert.match(result.json.bindings.quic.note, /Node remains NOT_IMPLEMENTED/);
      return "Rust QUIC IMPLEMENTED; TLS 1.3";
    });

    await check("status.node.go.quic", async () => {
      const node = nodeStatus();
      assert.equal(node.bindings.quic.status, "NOT_IMPLEMENTED");
      const go = goStatus();
      if (go) {
        assert.equal(go.bindings.quic.status, "IMPLEMENTED");
        return "Node QUIC NOT_IMPLEMENTED; Go QUIC IMPLEMENTED";
      }
      return "Node QUIC NOT_IMPLEMENTED; Go binary absent (not run)";
    });

    const dir = tempDir("accept");
    const stateDir = path.join(dir, "state");
    const server = startServer({
      listen: "quic://127.0.0.1:0",
      trustFile,
      stateDir,
      tlsMaterial: tls,
    });
    try {
      const ready = await server.ready;
      assert.equal(ready.impl, "rust");
      assert.equal(ready.binding, "quic");
      assert.match(ready.endpoint, /^quic:\/\/127\.0\.0\.1:\d+$/);
      assert.equal(ready.tls.active, true);
      assert.equal(ready.tls.transport, "quic");
      assert.equal(ready.tls.alpn, "mf/0");
      assert.match(ready.tls.cert_fingerprint, /^SHA256:[0-9a-f]{64}$/);
      const port = Number(ready.endpoint.split(":").pop());

      await check("quic.envelope.accepted", async () => {
        const sent = await sendRustClient(ready.endpoint, first, dir, ["--tls-ca", tls.caFile]);
        assertAck(sent.ack, first.id, "accepted");
        assert.equal(sent.binding, "quic");
        assert.equal(sent.tls.transport, "quic");
        assert.equal(sent.tls.alpn, "mf/0");
        assert.equal(sent.tls.peer_fingerprint, tls.fingerprint);
        return `accepted over ${ready.endpoint}; peer ${sent.tls.peer_fingerprint}`;
      });

      await check("quic.envelope.duplicate", async () => {
        const sent = await sendRustClient(ready.endpoint, first, dir, ["--tls-ca", tls.caFile]);
        assertAck(sent.ack, first.id, "duplicate");
        const spool = await runRust(["transport-spool", "--state-dir", stateDir]);
        assert.equal(spool.code, 0);
        assert.equal(spool.json.items.length, 1);
        assert.equal(spool.json.journal.records, 1);
        return "duplicate ack; 1 journal record";
      });

      await check("quic.envelope.replay-rejected", async () => {
        const sent = await sendRustClient(ready.endpoint, second, dir, ["--tls-ca", tls.caFile]);
        assertAck(sent.ack, second.id, "rejected", "E_REPLAY");
        const spool = await runRust(["transport-spool", "--state-dir", stateDir]);
        assert.equal(spool.json.items.length, 1);
        assert.equal(spool.json.journal.records, 1);
        return "same-nonce/different-id ack rejected E_REPLAY; journal unchanged";
      });

      await check("quic.tls.wrong-ca-fails", async () => {
        const file = path.join(dir, "wrong-ca-envelope.json");
        fs.writeFileSync(file, JSON.stringify(first), "utf8");
        const result = await runRust(
          ["transport-send", "--endpoint", ready.endpoint, "--envelope-file", file, "--tls-ca", otherTls.caFile, "--timeout-ms", "3000"],
          { timeoutMs: 15000 }
        );
        assert.notEqual(result.code, 0);
        assert.equal(result.json?.ok, false);
        assert.ok(
          ["E_TLS", "E_UNAVAILABLE"].includes(result.json?.error?.code),
          `unexpected wrong-CA result: ${JSON.stringify(result)}`
        );
        return `wrong CA rejected with ${result.json?.error?.code}`;
      });

      await check("quic.tls.missing-ca-fails", async () => {
        const file = path.join(dir, "no-ca-envelope.json");
        fs.writeFileSync(file, JSON.stringify(first), "utf8");
        const result = await runRust(["transport-send", "--endpoint", ready.endpoint, "--envelope-file", file]);
        assert.notEqual(result.code, 0);
        assert.equal(result.json?.ok, false);
        assert.equal(result.json?.error?.code, "E_TLS_CONFIG");
        assert.match(`${result.stdout}\n${result.stderr}`, /--tls-ca/);
        return "missing --tls-ca fails closed with E_TLS_CONFIG";
      });

      await check("quic.plaintext.udp-gets-no-reply", async () => {
        const replied = await rawUdpPlaintext(port, plaintextHelloFrame());
        assert.equal(replied, false, "QUIC server replied to a plaintext mf frame");
        return "raw UDP mf/hello frame got no reply";
      });

      await check("quic.journal.restart-duplicate", async () => {
        await stopServer(server);
        const restarted = startServer({
          listen: "quic://127.0.0.1:0",
          trustFile,
          stateDir,
          tlsMaterial: tls,
        });
        try {
          const ready2 = await restarted.ready;
          const sent = await sendRustClient(ready2.endpoint, first, dir, ["--tls-ca", tls.caFile]);
          assertAck(sent.ack, first.id, "duplicate");
          const spool = await runRust(["transport-spool", "--state-dir", stateDir]);
          assert.equal(spool.json.items.length, 1);
          assert.equal(spool.json.journal.records, 1);
          return "restart kept 1 record; resent envelope still duplicate";
        } finally {
          await stopServer(restarted);
        }
      });
    } finally {
      await stopServer(server);
      cleanup(dir);
    }
  } finally {
    cleanup(worldDir);
  }

  const failed = cases.filter((entry) => !entry.ok).length;
  const summary = {
    captured_at: new Date().toISOString(),
    host: os.hostname(),
    platform: `${os.platform()} ${os.release()} ${os.arch()}`,
    binding: "quic",
    protocol: "mf/0",
    rust_binary: path.relative(coreRoot, bin),
    rust_binary_sha256: createHash("sha256").update(fs.readFileSync(bin)).digest("hex"),
    commit: execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoRoot, encoding: "utf8" }).trim(),
    cases,
    total: cases.length,
    passed: cases.length - failed,
    failed,
  };
  const text = `${JSON.stringify(summary, null, 2)}\n`;
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(path.resolve(outPath), text, "utf8");
    process.stderr.write(`quic-spike: wrote ${path.resolve(outPath)}\n`);
  } else {
    process.stdout.write(text);
  }
  if (failed > 0) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err?.stack ?? err);
  process.exitCode = 2;
});
