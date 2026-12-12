#!/usr/bin/env node
// Rust transport interop (L3 subset): Node↔Rust and Go↔Rust over loopback IPC,
// raw TLS, ws and wss. Rust-only, opt-in QUIC acceptance lives in
// tests/quic-spike.mjs (requires --features quic); Node/Go QUIC remains
// NOT_IMPLEMENTED. This is an implementation-slice test, not a conformance
// harness change. Test keys/envelopes are ephemeral fixtures from
// packages/core/conformance/l3.
//
// Usage: node packages/core/impl/rust/tests/interop.mjs [--out <json>] [--suite all|core|tls]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { TransportClient } from "../../node/src/transport/client.mjs";
import { FrameDecoder, encodeFrame, MAX_FRAME_BYTES } from "../../node/src/transport/frame.mjs";
import {
  makeRik,
  makeIdentity,
  makeEnvelope,
  makeReceipt,
  writeTrustFile,
  writeJsonFile,
  tamperSignature,
  SESSION_ID,
  RECEIVER_SESSION_ID,
} from "../../../conformance/l3/fixtures.mjs";
import { makeTestCa, writeTlsMaterial } from "../../../conformance/l3/tls-fixtures.mjs";
import { loadSpec } from "../../../conformance/lib/spec.mjs";
import { findRepoRoot, SPEC_DIR } from "../../../lib/layout.mjs";

const rustDir = path.resolve(import.meta.dirname, "..");
const repoRoot = findRepoRoot(rustDir);
const coreRoot = path.resolve(rustDir, "..", "..");
const spec = loadSpec(SPEC_DIR);
const bin = path.join(rustDir, "target", "release", process.platform === "win32" ? "mf-broker.exe" : "mf-broker");
const nodeMain = path.join(coreRoot, "impl", "node", "src", "main.mjs");
const goBin = path.join(coreRoot, "impl", "go", "bin", process.platform === "win32" ? "mf-broker.exe" : "mf-broker");
const argv = process.argv.slice(2);
const outPath = (() => {
  const index = argv.indexOf("--out");
  return index >= 0 ? argv[index + 1] : null;
})();

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-rust-interop-${tag}-`));
}

function cleanup(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {}
}

function pipeEndpoint(tag) {
  const suffix = `${process.pid}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`;
  return `pipe://mf-rust-interop-${tag}-${suffix}`;
}

const cases = [];

async function check(name, fn) {
  const started = Date.now();
  try {
    const detail = await fn();
    cases.push({ name, ok: true, detail: detail ?? "", timeMs: Date.now() - started });
    process.stderr.write(`interop: ok ${name}${detail ? ` (${detail})` : ""}\n`);
  } catch (err) {
    cases.push({ name, ok: false, detail: err?.stack ?? String(err), timeMs: Date.now() - started });
    process.stderr.write(`interop: FAIL ${name}: ${err?.message ?? err}\n`);
  }
}

function startServer({ impl, listen, trustFile, stateDir, tlsMaterial = null, env = {}, extraArgs = [] }) {
  const args = ["transport-serve", "--listen", listen, "--trust", trustFile, "--state-dir", stateDir, "--realm", "wsl-b"];
  let command;
  let cwd;
  if (impl === "rust") {
    command = bin;
    cwd = rustDir;
  } else if (impl === "node") {
    command = process.execPath;
    args.unshift(nodeMain);
    cwd = path.join(coreRoot, "impl", "node");
  } else if (impl === "go") {
    command = goBin;
    cwd = path.join(coreRoot, "impl", "go");
  } else {
    throw new Error(`unknown server impl ${impl}`);
  }
  if (tlsMaterial) args.push("--tls-cert", tlsMaterial.certFile, "--tls-key", tlsMaterial.keyFile);
  args.push(...extraArgs);
  const proc = spawn(command, args, {
    cwd,
    env: { ...process.env, ...env },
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
    const timer = setTimeout(() => reject(new Error(`${impl} ready timeout: ${stderr}`)), 20000);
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
      reject(new Error(`${impl} server exited ${code} before ready: ${stderr}`));
    });
  });
  return { proc, ready, exited, stderr: () => stderr };
}

async function stopServer(server) {
  if (!server || server.proc.exitCode !== null) return;
  server.proc.kill();
  await Promise.race([
    server.exited,
    new Promise((resolve) => setTimeout(resolve, 5000)),
  ]);
}

function assertAck(ack, envelopeId, state, code = null) {
  assert.ok(ack && ack.type === "ack", `response is not an ack: ${JSON.stringify(ack)}`);
  const valid = spec.semantics.validateAck(ack);
  assert.ok(valid.valid, `ack schema: ${valid.code} ${valid.path ?? ""} ${valid.message ?? ""}`);
  assert.equal(ack.payload.ack_for, envelopeId);
  assert.equal(ack.payload.state, state);
  assert.equal(ack.payload.code, code);
  return ack;
}

function assertErrorFrame(frame, code) {
  assert.ok(frame && frame.type === "error", `response is not an error: ${JSON.stringify(frame)}`);
  const valid = spec.semantics.validateError(frame);
  assert.ok(valid.valid, `error schema: ${valid.code} ${valid.path ?? ""} ${valid.message ?? ""}`);
  assert.equal(frame.payload.code, code);
  return frame;
}

// Runs one CLI command for any implementation and returns its last JSON line.
function runImplCli(impl, args, { timeoutMs = 30000 } = {}) {
  let command;
  let fullArgs;
  let cwd;
  if (impl === "rust") {
    command = bin;
    fullArgs = args;
    cwd = rustDir;
  } else if (impl === "node") {
    command = process.execPath;
    fullArgs = [nodeMain, ...args];
    cwd = path.join(coreRoot, "impl", "node");
  } else if (impl === "go") {
    command = goBin;
    fullArgs = args;
    cwd = path.join(coreRoot, "impl", "go");
  } else {
    throw new Error(`unknown CLI impl ${impl}`);
  }
  return new Promise((resolve) => {
    const proc = spawn(command, fullArgs, {
      cwd,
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

function dirSnapshot(dir) {
  const snapshot = {};
  for (const name of fs.readdirSync(dir)) {
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) continue;
    snapshot[name] = fs.readFileSync(full).length;
  }
  return snapshot;
}

function assertSameSpoolOrder(left, right, label) {
  assert.equal(left.length, right.length, `${label}: spool length`);
  const leftIds = left.map((item) => item.msg_id);
  const rightIds = right.map((item) => item.msg_id);
  assert.deepEqual(rightIds, leftIds, `${label}: spool order`);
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

async function runGoClient(endpoint, envelope, dir, extraArgs = []) {
  if (!fs.existsSync(goBin)) throw new Error(`Go binary not found: ${goBin}`);
  const file = path.join(dir, `envelope-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
  fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
  const result = await new Promise((resolve) => {
    const proc = spawn(goBin, ["transport-send", "--endpoint", endpoint, "--envelope-file", file, ...extraArgs], {
      cwd: path.join(coreRoot, "impl", "go"),
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => (stdout += chunk));
    proc.stderr.on("data", (chunk) => (stderr += chunk));
    proc.once("exit", (code) => {
      const line = stdout.trim().split("\n").filter(Boolean).pop();
      let json = null;
      try {
        json = line ? JSON.parse(line) : null;
      } catch {}
      resolve({ code, stdout, stderr, json });
    });
  });
  if (result.code !== 0 || !result.json?.ok) throw new Error(`Go client failed: ${JSON.stringify(result)}`);
  return result.json;
}

async function sendRustClient(endpoint, envelope, dir, extraArgs = []) {
  const file = path.join(dir, `envelope-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
  fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
  const result = await runRust(["transport-send", "--endpoint", endpoint, "--envelope-file", file, ...extraArgs]);
  if (result.code !== 0 || !result.json?.ok) {
    throw new Error(`Rust client failed: ${JSON.stringify(result)}`);
  }
  return result.json;
}

function nodeSend(endpoint, envelope, options = {}) {
  return TransportClient.connect({ endpoint, ...options }).then(async (client) => {
    try {
      return await client.sendEnvelope(envelope);
    } finally {
      client.close();
    }
  });
}

function rawExchange(endpoint, chunks) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(endpoint);
    const socket = net.createConnection({ host: parsed.hostname, port: Number(parsed.port) });
    let settled = false;
    const timer = setTimeout(() => finish(new Error("raw exchange timeout")), 10000);
    const finish = (err, frame) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(frame);
    };
    socket.on("connect", () => {
      for (const chunk of chunks) socket.write(chunk);
    });
    const decoder = new FrameDecoder(
      (frame) => finish(null, frame),
      (err) => finish(new Error(`decode: ${err.code ?? ""} ${err.message}`))
    );
    socket.on("data", (chunk) => decoder.push(chunk));
    socket.on("error", (err) => finish(err));
    socket.on("close", () => {
      if (!settled) finish(new Error("closed without a frame"));
    });
  });
}

async function main() {
  if (!fs.existsSync(bin)) throw new Error(`Rust binary not built: ${bin}`);
  const worldDir = tempDir("world");
  const rik = makeRik("win-a", "rik-win-a-rust-interop");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trustFile = writeTrustFile(worldDir, [rik]);
  const tls = writeTlsMaterial(path.join(worldDir, "tls"), { ca: makeTestCa(), prefix: "interop" });
  const otherCa = writeTlsMaterial(path.join(worldDir, "other"), { ca: makeTestCa(), prefix: "other" });
  const receiverRik = makeRik("wsl-b", "rik-wsl-b-rust-interop");
  const receiver = makeIdentity({ rik: receiverRik, subject: { kind: "session", id: RECEIVER_SESSION_ID } });
  const receiptTrustFile = writeTrustFile(path.join(worldDir, "receipt-trust"), [rik, receiverRik]);
  const world = { identity, trustFile, tls, otherCa, receiver, receiptTrustFile };

  try {
    // Plain loopback IPC: Node and Rust clients against the Rust server.
    await check("rust-server.tcp.node-client", async () => {
      const dir = tempDir("tcp");
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir: path.join(dir, "state") });
      try {
        const ready = await server.ready;
        assert.equal(ready.impl, "rust");
        assert.equal(ready.binding, "loopback-ipc");
        assert.equal(ready.tls.active, false);
        const client = await TransportClient.connect({ endpoint: ready.endpoint });
        try {
          assert.equal(client.hello.impl, "rust");
          const envelope = makeEnvelope(identity, { body: "rust tcp" });
          assertAck(await client.sendEnvelope(envelope), envelope.id, "accepted");
          assertAck(await client.sendEnvelope(envelope), envelope.id, "duplicate");
        } finally {
          client.close();
        }
        const rustEnvelope = makeEnvelope(identity, { body: "rust client" });
        const sent = await sendRustClient(ready.endpoint, rustEnvelope, dir);
        assertAck(sent.ack, rustEnvelope.id, "accepted");
        const spool = await runRust(["transport-spool", "--state-dir", path.join(dir, "state")]);
        assert.equal(spool.code, 0);
        assert.equal(spool.json.items.length, 2);
        assert.equal(spool.json.journal.records, 2);
        return `${ready.endpoint} 2 records`;
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-server.tcp.go-client", async () => {
      const dir = tempDir("go");
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir: path.join(dir, "state") });
      try {
        const ready = await server.ready;
        const envelope = makeEnvelope(identity, { body: "go client to rust" });
        const result = await runGoClient(ready.endpoint, envelope, dir);
        assertAck(result.ack, envelope.id, "accepted");
        const duplicate = await runGoClient(ready.endpoint, envelope, dir);
        assertAck(duplicate.ack, envelope.id, "duplicate");
        return "Go client accepted + duplicate";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-client.tcp.node-server", async () => {
      const dir = tempDir("rust-client-node");
      const server = startServer({ impl: "node", listen: "tcp://127.0.0.1:0", trustFile, stateDir: path.join(dir, "state") });
      try {
        const ready = await server.ready;
        const envelope = makeEnvelope(identity, { body: "rust client to node" });
        const result = await sendRustClient(ready.endpoint, envelope, dir);
        assertAck(result.ack, envelope.id, "accepted");
        return "accepted";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-client.handshake-only", async () => {
      const dir = tempDir("handshake-only");
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir: path.join(dir, "state") });
      try {
        const ready = await server.ready;
        const result = await runRust(["transport-send", "--endpoint", ready.endpoint, "--handshake-only"]);
        assert.equal(result.code, 0);
        assert.equal(result.json.ok, true);
        assert.equal(result.json.hello.impl, "rust");
        assert.equal(result.json.binding, "loopback-ipc");
        return "hello only, no envelope";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-server.tls-flag-upgrade", async () => {
      const dir = tempDir("tls-flag");
      // The server is started with tcp:// plus --tls; the CLI must upgrade it to
      // tls:// and report loopback-tls in the ready line.
      const server = startServer({
        impl: "rust",
        listen: "tcp://127.0.0.1:0",
        trustFile,
        stateDir: path.join(dir, "state"),
        tlsMaterial: tls,
        extraArgs: ["--tls"],
      });
      try {
        const ready = await server.ready;
        assert.equal(ready.binding, "loopback-tls");
        assert.equal(ready.tls.active, true);
        const result = await runRust([
          "transport-send", "--endpoint", ready.endpoint.replace("tls://", "tcp://"),
          "--handshake-only", "--tls", "--tls-ca", tls.caFile,
        ]);
        assert.equal(result.code, 0);
        assert.equal(result.json.binding, "loopback-tls");
        assert.equal(result.json.tls.active, true);
        assert.match(result.json.tls.protocol, /^TLSv1\.[23]$/);
        return "--tls upgraded tcp:// to tls://";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-server.security.rejections", async () => {
      const dir = tempDir("security");
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir: path.join(dir, "state") });
      try {
        const ready = await server.ready;
        const tampered = tamperSignature(makeEnvelope(identity, { body: "tampered" }));
        assertAck(await nodeSend(ready.endpoint, tampered), tampered.id, "rejected", "E_SIGNATURE");
        const nonce = "AAAAAAAAAAAAAAAAAAAAAA";
        const first = makeEnvelope(identity, { body: "replay one", nonce });
        assertAck(await nodeSend(ready.endpoint, first), first.id, "accepted");
        const second = makeEnvelope(identity, { body: "replay two", nonce });
        assertAck(await nodeSend(ready.endpoint, second), second.id, "rejected", "E_REPLAY");
        const floats = makeEnvelope(identity, {
          body: "jcs floats",
          ext: {
            a: 1e-7,
            b: 1e30,
            c: 333333333.33333329,
            d: -0,
            e: 4.5,
            f: 1e-27,
            g: 5e-324,
            h: 1.7976931348623157e308,
          },
        });
        assertAck(await nodeSend(ready.endpoint, floats), floats.id, "accepted");
        return "tamper/replay rejected, JCS floats accepted";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-server.chain-and-policy", async () => {
      const dir = tempDir("chain");
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir: path.join(dir, "state") });
      try {
        const ready = await server.ready;
        const selfSigned = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID }, signCertWithSak: true });
        const selfSignedEnvelope = makeEnvelope(selfSigned);
        assertAck(await nodeSend(ready.endpoint, selfSignedEnvelope), selfSignedEnvelope.id, "rejected", "E_SIGNATURE");

        const expired = makeIdentity({
          rik,
          subject: { kind: "session", id: SESSION_ID },
          validFrom: new Date(Date.now() - 2 * 3600_000),
          validUntil: new Date(Date.now() - 3600_000),
        });
        const expiredEnvelope = makeEnvelope(expired);
        assertAck(await nodeSend(ready.endpoint, expiredEnvelope), expiredEnvelope.id, "rejected", "E_KEY_EXPIRED");

        const receiveOnly = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID }, capabilities: ["receive"] });
        const policyEnvelope = makeEnvelope(receiveOnly);
        assertAck(await nodeSend(ready.endpoint, policyEnvelope), policyEnvelope.id, "rejected", "E_POLICY");

        const otherRik = makeRik("win-b", "rik-win-b-rust-interop");
        const unknown = makeIdentity({ rik: otherRik, subject: { kind: "session", id: SESSION_ID } });
        const unknownEnvelope = makeEnvelope(unknown);
        assertAck(await nodeSend(ready.endpoint, unknownEnvelope), unknownEnvelope.id, "rejected", "E_REALM_UNKNOWN");
        return "self-signed/expired/policy/unknown-realm rejected";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-server.cross-client-dedup", async () => {
      const dir = tempDir("cross-client");
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir: path.join(dir, "state") });
      try {
        const ready = await server.ready;
        const envelope = makeEnvelope(identity, { body: "cross-client dedup" });
        assertAck(await nodeSend(ready.endpoint, envelope), envelope.id, "accepted");
        const goResult = await runGoClient(ready.endpoint, envelope, dir);
        assertAck(goResult.ack, envelope.id, "duplicate");
        const rustResult = await sendRustClient(ready.endpoint, envelope, dir);
        assertAck(rustResult.ack, envelope.id, "duplicate");
        const spool = await runRust(["transport-spool", "--state-dir", path.join(dir, "state")]);
        assert.equal(spool.json.items.length, 1);
        return "Node accepted, Go+Rust duplicate, one record";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    // Windows named pipe: Rust server with Node/Go clients, then Rust client
    // with Node/Go servers. These are real processes on both sides, not a
    // status probe.
    if (process.platform === "win32") {
      await check("named-pipe.node-client.rust-server", async () => {
        const dir = tempDir("pipe-node-rust");
        const endpoint = pipeEndpoint("node-rust");
        const server = startServer({ impl: "rust", listen: endpoint, trustFile, stateDir: path.join(dir, "state") });
        try {
          const ready = await server.ready;
          assert.equal(ready.impl, "rust");
          assert.equal(ready.binding, "named-pipe");
          assert.equal(ready.endpoint, endpoint);
          const client = await TransportClient.connect({ endpoint: ready.endpoint });
          try {
            assert.equal(client.hello.impl, "rust");
            assert.equal(client.hello.transport.binding, "named-pipe");
            const envelope = makeEnvelope(identity, { body: "node client over rust pipe" });
            assertAck(await client.sendEnvelope(envelope), envelope.id, "accepted");
            assertAck(await client.sendEnvelope(envelope), envelope.id, "duplicate");
          } finally {
            client.close();
          }
          return ready.endpoint;
        } finally {
          await stopServer(server);
          cleanup(dir);
        }
      });

      await check("named-pipe.go-client.rust-server", async () => {
        const dir = tempDir("pipe-go-rust");
        const endpoint = pipeEndpoint("go-rust");
        const server = startServer({ impl: "rust", listen: endpoint, trustFile, stateDir: path.join(dir, "state") });
        try {
          const ready = await server.ready;
          const envelope = makeEnvelope(identity, { body: "go client over rust pipe" });
          const result = await runGoClient(ready.endpoint, envelope, dir);
          assertAck(result.ack, envelope.id, "accepted");
          const duplicate = await runGoClient(ready.endpoint, envelope, dir);
          assertAck(duplicate.ack, envelope.id, "duplicate");
          return ready.endpoint;
        } finally {
          await stopServer(server);
          cleanup(dir);
        }
      });

      await check("named-pipe.rust-client.node-server", async () => {
        const dir = tempDir("pipe-rust-node");
        const endpoint = pipeEndpoint("rust-node");
        const server = startServer({ impl: "node", listen: endpoint, trustFile, stateDir: path.join(dir, "state") });
        try {
          const ready = await server.ready;
          assert.equal(ready.binding, "named-pipe");
          const envelope = makeEnvelope(identity, { body: "rust client over node pipe" });
          const result = await sendRustClient(ready.endpoint, envelope, dir);
          assertAck(result.ack, envelope.id, "accepted");
          return ready.endpoint;
        } finally {
          await stopServer(server);
          cleanup(dir);
        }
      });

      await check("named-pipe.rust-client.go-server", async () => {
        const dir = tempDir("pipe-rust-go");
        const endpoint = pipeEndpoint("rust-go");
        const server = startServer({ impl: "go", listen: endpoint, trustFile, stateDir: path.join(dir, "state") });
        try {
          const ready = await server.ready;
          assert.equal(ready.binding, "named-pipe");
          const envelope = makeEnvelope(identity, { body: "rust client over go pipe" });
          const result = await sendRustClient(ready.endpoint, envelope, dir);
          assertAck(result.ack, envelope.id, "accepted");
          return ready.endpoint;
        } finally {
          await stopServer(server);
          cleanup(dir);
        }
      });
    }

    // Sender outbox and receipt state machine parity against a real Rust
    // server. The CLI is the same surface Node/Go expose in L3.
    const outboxDir = tempDir("outbox-parity");
    const outboxServerDir = path.join(outboxDir, "server");
    const outboxClientDir = path.join(outboxDir, "client");
    const outboxEnvelope = makeEnvelope(identity, { body: "rust outbox accepted" });
    const outboxFile = writeJsonFile(outboxClientDir, "envelope.json", outboxEnvelope);
    const outboxServer = startServer({
      impl: "rust",
      listen: "tcp://127.0.0.1:0",
      trustFile,
      stateDir: outboxServerDir,
    });
    try {
      const ready = await outboxServer.ready;
      const deliver = () =>
        runRust([
          "transport-deliver", "--endpoint", ready.endpoint,
          "--envelope-file", outboxFile, "--state-dir", outboxClientDir,
          "--max-attempts", "2", "--backoff-ms", "10",
        ]);

      await check("rust-outbox.deliver.accepted", async () => {
        const result = await deliver();
        assert.equal(result.code, 0, result.stderr);
        assert.equal(result.json.state, "accepted");
        assert.equal(result.json.attempts, 1);
        assert.equal(result.json.receipt_state, "accepted");
        const spool = await runRust(["transport-spool", "--state-dir", outboxServerDir]);
        assert.equal(spool.json.items.length, 1);
        return "accepted, attempts=1, receipt_state=accepted";
      });

      await check("rust-outbox.deliver.idempotent-resume", async () => {
        const result = await deliver();
        assert.equal(result.code, 0, result.stderr);
        assert.equal(result.json.state, "accepted");
        assert.equal(result.json.attempts, 1);
        const spool = await runRust(["transport-spool", "--state-dir", outboxServerDir]);
        assert.equal(spool.json.items.length, 1);
        return "terminal accepted record unchanged, one journal record";
      });

      const rejectedEnvelope = tamperSignature(makeEnvelope(identity, { body: "rust outbox rejected" }));
      const rejectedFile = writeJsonFile(outboxClientDir, "rejected.json", rejectedEnvelope);
      await check("rust-outbox.deliver.rejected", async () => {
        const result = await runRust([
          "transport-deliver", "--endpoint", ready.endpoint,
          "--envelope-file", rejectedFile, "--state-dir", outboxClientDir,
          "--max-attempts", "2", "--backoff-ms", "10",
        ]);
        assert.equal(result.code, 2, result.stderr);
        assert.equal(result.json.state, "rejected");
        assert.equal(result.json.last_ack_code, "E_SIGNATURE");
        const spool = await runRust(["transport-spool", "--state-dir", outboxServerDir]);
        assert.equal(spool.json.items.length, 1);
        return "rejected, E_SIGNATURE, no journal record";
      });

      const deliveredReceipt = makeReceipt({
        identity: receiver,
        original: outboxEnvelope,
        state: "delivered",
      });
      const deliveredReceiptFile = writeJsonFile(outboxClientDir, "receipt-delivered.json", deliveredReceipt);
      await check("rust-receipt.accepted-to-delivered", async () => {
        const result = await runRust([
          "transport-receipt-apply", "--state-dir", outboxClientDir,
          "--trust", receiptTrustFile, "--receipt-file", deliveredReceiptFile,
        ]);
        assert.equal(result.code, 0, result.stderr);
        assert.equal(result.json.state, "delivered");
        assert.equal(result.json.previous, "accepted");
        return "accepted -> delivered";
      });

      await check("rust-receipt.duplicate-noop", async () => {
        const result = await runRust([
          "transport-receipt-apply", "--state-dir", outboxClientDir,
          "--trust", receiptTrustFile, "--receipt-file", deliveredReceiptFile,
        ]);
        assert.equal(result.code, 0, result.stderr);
        assert.equal(result.json.duplicate, true);
        assert.equal(result.json.state, "delivered");
        return "duplicate receipt id is a no-op";
      });

      const consumedReceipt = makeReceipt({
        identity: receiver,
        original: outboxEnvelope,
        state: "consumed",
      });
      const consumedReceiptFile = writeJsonFile(outboxClientDir, "receipt-consumed.json", consumedReceipt);
      await check("rust-receipt.delivered-to-consumed", async () => {
        const result = await runRust([
          "transport-receipt-apply", "--state-dir", outboxClientDir,
          "--trust", receiptTrustFile, "--receipt-file", consumedReceiptFile,
        ]);
        assert.equal(result.code, 0, result.stderr);
        assert.equal(result.json.state, "consumed");
        assert.equal(result.json.terminal, true);
        return "delivered -> consumed";
      });

      await check("rust-receipt.terminal-backwards.rejected", async () => {
        const backwards = makeReceipt({ identity: receiver, original: outboxEnvelope, state: "delivered" });
        const file = writeJsonFile(outboxClientDir, "receipt-backwards.json", backwards);
        const result = await runRust([
          "transport-receipt-apply", "--state-dir", outboxClientDir,
          "--trust", receiptTrustFile, "--receipt-file", file,
        ]);
        assert.equal(result.code, 2);
        const state = await runRust([
          "transport-receipt-state", "--state-dir", outboxClientDir,
          "--msg-id", outboxEnvelope.id,
        ]);
        assert.equal(state.json.state.state, "consumed");
        return "terminal state unchanged";
      });

      await check("rust-receipt.signature-failure.no-update", async () => {
        const tampered = tamperSignature(
          makeReceipt({ identity: receiver, original: outboxEnvelope, state: "delivered" })
        );
        const file = writeJsonFile(outboxClientDir, "receipt-tampered.json", tampered);
        const result = await runRust([
          "transport-receipt-apply", "--state-dir", outboxClientDir,
          "--trust", receiptTrustFile, "--receipt-file", file,
        ]);
        assert.equal(result.code, 2);
        const state = await runRust([
          "transport-receipt-state", "--state-dir", outboxClientDir,
          "--msg-id", outboxEnvelope.id,
        ]);
        assert.equal(state.json.state.state, "consumed");
        return "signature failure did not change state";
      });
    } finally {
      await stopServer(outboxServer);
      cleanup(outboxDir);
    }

    await check("rust-outbox.retry-after-append-crash", async () => {
      const crashDir = tempDir("outbox-crash");
      const crashState = tempDir("outbox-crash-client");
      const crashEnvelope = makeEnvelope(identity, { body: "rust outbox crash after append" });
      const crashFile = writeJsonFile(crashState, "envelope.json", crashEnvelope);
      let crashing = startServer({
        impl: "rust",
        listen: "tcp://127.0.0.1:0",
        trustFile,
        stateDir: crashDir,
        env: { MF_TRANSPORT_CRASH_AFTER_APPEND: "1" },
      });
      let restarted = null;
      try {
        const ready = await crashing.ready;
        const first = await runRust([
          "transport-deliver", "--endpoint", ready.endpoint,
          "--envelope-file", crashFile, "--state-dir", crashState,
          "--max-attempts", "1", "--backoff-ms", "10",
        ]);
        assert.equal(first.json.state, "pending", JSON.stringify(first.json));
        const exited = await Promise.race([
          crashing.exited,
          new Promise((resolve) => setTimeout(() => resolve({ code: null }), 5000)),
        ]);
        assert.equal(exited.code, 99);
        restarted = startServer({
          impl: "rust",
          listen: "tcp://127.0.0.1:0",
          trustFile,
          stateDir: crashDir,
        });
        const readyAgain = await restarted.ready;
        const second = await runRust([
          "transport-deliver", "--endpoint", readyAgain.endpoint,
          "--envelope-file", crashFile, "--state-dir", crashState,
          "--max-attempts", "3", "--backoff-ms", "10",
        ]);
        assert.equal(second.code, 0, second.stderr);
        assert.equal(second.json.state, "duplicate");
        assert.equal(second.json.attempts, 2);
        const spool = await runRust(["transport-spool", "--state-dir", crashDir]);
        assert.equal(spool.json.items.length, 1);
        return "pending -> duplicate after restart, one journal record";
      } finally {
        await stopServer(crashing);
        await stopServer(restarted);
        cleanup(crashDir);
        cleanup(crashState);
      }
    });

    await check("rust-server.restart.dedup-persisted", async () => {
      const dir = tempDir("restart");
      const stateDir = path.join(dir, "state");
      const envelope = makeEnvelope(identity, { body: "restart dedup" });
      let server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir });
      try {
        const ready = await server.ready;
        assertAck(await nodeSend(ready.endpoint, envelope), envelope.id, "accepted");
      } finally {
        await stopServer(server);
      }
      server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir });
      try {
        const ready = await server.ready;
        assert.equal(ready.journal.records, 1);
        assertAck(await nodeSend(ready.endpoint, envelope), envelope.id, "duplicate");
        const spool = await runRust(["transport-spool", "--state-dir", stateDir]);
        assert.equal(spool.json.items.length, 1);
        return "duplicate after restart, one record";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-server.version-and-malformed-frames", async () => {
      const dir = tempDir("frames");
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile, stateDir: path.join(dir, "state") });
      try {
        const ready = await server.ready;
        await assert.rejects(
          TransportClient.connect({ endpoint: ready.endpoint, version: { min: 1, max: 1 } }),
          (err) => err.code === "E_VERSION"
        );
        const nonHello = await rawExchange(ready.endpoint, [
          encodeFrame({ type: "envelope", v: 0, stream_id: 0, envelope: {} }),
        ]);
        assertErrorFrame(nonHello, "E_PROTO");

        const duplicateKey = Buffer.from('{"type":"hello","v":0,"version":{"min":0,"max":0},"x":1,"x":2}', "utf8");
        const header = Buffer.alloc(4);
        header.writeUInt32BE(duplicateKey.length, 0);
        assertErrorFrame(await rawExchange(ready.endpoint, [header, duplicateKey]), "E_PROTO");

        const oversizedHeader = Buffer.alloc(4);
        oversizedHeader.writeUInt32BE(MAX_FRAME_BYTES + 1, 0);
        assertErrorFrame(await rawExchange(ready.endpoint, [oversizedHeader]), "E_TOO_LARGE");
        return "version/strict-JSON/oversize fail closed";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });


    for (const [label, serverImpl] of [["rust-server", "rust"], ["node-server", "node"]]) {
      await check(`tls.${label}`, async () => {
        const dir = tempDir(`tls-${serverImpl}`);
        const server = startServer({
          impl: serverImpl,
          listen: "tls://127.0.0.1:0",
          trustFile,
          stateDir: path.join(dir, "state"),
          tlsMaterial: tls,
        });
        try {
          const ready = await server.ready;
          assert.equal(ready.binding, "loopback-tls");
          assert.equal(ready.tls.active, true);
          assert.match(ready.tls.cert_fingerprint, /^SHA256:[0-9a-f]{64}$/);
          assert.match(ready.tls.cert_issuer_cn, /mf-test-ca/);
          const envelope = makeEnvelope(identity, { body: `tls ${label}` });
          const client = await TransportClient.connect({ endpoint: ready.endpoint, caFile: tls.caFile });
          try {
            assert.equal(client.tlsInfo.active, true);
            assert.equal(client.tlsInfo.authorized, true);
            assert.match(client.tlsInfo.protocol, /^TLSv1\.[23]$/);
            assertAck(await client.sendEnvelope(envelope), envelope.id, "accepted");
          } finally {
            client.close();
          }
          if (serverImpl === "rust") {
            await assert.rejects(
              TransportClient.connect({ endpoint: ready.endpoint, caFile: otherCa.caFile }),
              (err) => err.code === "E_TLS"
            );
            await assert.rejects(
              TransportClient.connect({ endpoint: ready.endpoint, caFile: tls.caFile, serverName: "wrong.example" }),
              (err) => err.code === "E_TLS"
            );
          }
          const rustEnvelope = makeEnvelope(identity, { body: `rust client tls ${label}` });
          const sent = await sendRustClient(ready.endpoint, rustEnvelope, dir, ["--tls-ca", tls.caFile]);
          assertAck(sent.ack, rustEnvelope.id, "accepted");
          const wrongCa = await runRust([
            "transport-send", "--endpoint", ready.endpoint,
            "--envelope-file", path.join(dir, "missing.json"),
            "--tls-ca", otherCa.caFile,
          ]);
          assert.notEqual(wrongCa.code, 0);
          assert.match(`${wrongCa.stdout}\n${wrongCa.stderr}`, /E_TLS/);
          return `${ready.endpoint} ${sent.tls.protocol}`;
        } finally {
          await stopServer(server);
          cleanup(dir);
        }
      });
    }

    // WebSocket (plain and TLS) in both directions.
    for (const scheme of ["ws", "wss"]) {
      await check(`${scheme}.node-client.rust-server`, async () => {
        const dir = tempDir(`${scheme}-node-rust`);
        const secure = scheme === "wss";
        const server = startServer({
          impl: "rust",
          listen: `${scheme}://127.0.0.1:0/mf`,
          trustFile,
          stateDir: path.join(dir, "state"),
          tlsMaterial: secure ? tls : null,
        });
        try {
          const ready = await server.ready;
          assert.equal(ready.binding, scheme);
          const envelope = makeEnvelope(identity, { body: `${scheme} node to rust` });
          const client = await TransportClient.connect({
            endpoint: ready.endpoint,
            ...(secure ? { caFile: tls.caFile } : {}),
          });
          try {
            const ack = await client.sendEnvelope(envelope);
            assertAck(ack, envelope.id, "accepted");
            assertAck(await client.sendEnvelope(envelope), envelope.id, "duplicate");
            assert.equal(client.hello.transport.binding, scheme);
            if (secure) assert.equal(client.hello.transport.tls.active, true);
          } finally {
            client.close();
          }
          return ready.endpoint;
        } finally {
          await stopServer(server);
          cleanup(dir);
        }
      });

      await check(`${scheme}.rust-client.node-server`, async () => {
        const dir = tempDir(`${scheme}-rust-node`);
        const secure = scheme === "wss";
        const server = startServer({
          impl: "node",
          listen: `${scheme}://127.0.0.1:0/mf`,
          trustFile,
          stateDir: path.join(dir, "state"),
          tlsMaterial: secure ? tls : null,
        });
        try {
          const ready = await server.ready;
          const envelope = makeEnvelope(identity, { body: `${scheme} rust to node` });
          const extra = secure ? ["--tls-ca", tls.caFile] : [];
          const result = await sendRustClient(ready.endpoint, envelope, dir, extra);
          assertAck(result.ack, envelope.id, "accepted");
          return ready.endpoint;
        } finally {
          await stopServer(server);
          cleanup(dir);
        }
      });
    }

    // Crash recovery hooks: before append loses nothing; after append duplicates
    // nothing. The retry must reuse the exact same envelope id.
    await check("rust-server.crash-before-append", async () => {
      const dir = tempDir("crash-before");
      const trustCopy = path.join(dir, "trust.json");
      fs.copyFileSync(trustFile, trustCopy);
      const stateDir = path.join(dir, "state");
      const envelope = makeEnvelope(identity, { body: "crash before append" });
      const crashing = startServer({
        impl: "rust",
        listen: "tcp://127.0.0.1:0",
        trustFile: trustCopy,
        stateDir,
        env: { MF_TRANSPORT_CRASH_BEFORE_APPEND: "1" },
      });
      try {
        const ready = await crashing.ready;
        await nodeSend(ready.endpoint, envelope).catch(() => null);
        const exited = await Promise.race([
          crashing.exited,
          new Promise((resolve) => setTimeout(() => resolve({ code: null }), 5000)),
        ]);
        assert.equal(exited.code, 98);
      } finally {
        await stopServer(crashing);
      }
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile: trustCopy, stateDir });
      try {
        const ready = await server.ready;
        assertAck(await nodeSend(ready.endpoint, envelope), envelope.id, "accepted");
        const spool = await runRust(["transport-spool", "--state-dir", stateDir]);
        assert.equal(spool.json.items.length, 1);
        return "retry accepted";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-server.crash-after-append", async () => {
      const dir = tempDir("crash-after");
      const trustCopy = path.join(dir, "trust.json");
      fs.copyFileSync(trustFile, trustCopy);
      const stateDir = path.join(dir, "state");
      const envelope = makeEnvelope(identity, { body: "crash after append" });
      const crashing = startServer({
        impl: "rust",
        listen: "tcp://127.0.0.1:0",
        trustFile: trustCopy,
        stateDir,
        env: { MF_TRANSPORT_CRASH_AFTER_APPEND: "1" },
      });
      try {
        const ready = await crashing.ready;
        await nodeSend(ready.endpoint, envelope).catch(() => null);
        const exited = await Promise.race([
          crashing.exited,
          new Promise((resolve) => setTimeout(() => resolve({ code: null }), 5000)),
        ]);
        assert.equal(exited.code, 99);
      } finally {
        await stopServer(crashing);
      }
      const server = startServer({ impl: "rust", listen: "tcp://127.0.0.1:0", trustFile: trustCopy, stateDir });
      try {
        const ready = await server.ready;
        assertAck(await nodeSend(ready.endpoint, envelope), envelope.id, "duplicate");
        const spool = await runRust(["transport-spool", "--state-dir", stateDir]);
        assert.equal(spool.json.items.length, 1);
        return "retry duplicate, 1 record";
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    });

    await check("rust-journal.retention.cross-read", async () => {
      const dir = tempDir("retention");
      const stateDir = path.join(dir, "state");
      const policyFile = path.join(dir, "journal-policy.json");
      fs.writeFileSync(
        policyFile,
        JSON.stringify({
          v: 0,
          segment_max_bytes: 4096,
          retention: { max_age_days: 1, max_total_bytes: 0, apply_on_open: false },
        }),
        "utf8"
      );
      const server = startServer({
        impl: "rust",
        listen: "tcp://127.0.0.1:0",
        trustFile,
        stateDir,
        extraArgs: ["--journal-policy", policyFile],
      });
      try {
        const ready = await server.ready;
        assert.equal(ready.journal.policy.segment_max_bytes, 4096);
        assert.ok(ready.journal.retention, "ready line must carry the dry-run retention plan");
        assert.equal(ready.journal.retention.enabled, true);
        for (let index = 0; index < 3; index++) {
          const envelope = makeEnvelope(identity, { body: `retention-${index}-${"x".repeat(400)}` });
          assertAck(await nodeSend(ready.endpoint, envelope), envelope.id, "accepted");
        }
      } finally {
        await stopServer(server);
      }

      const rustSpool = await runRust(["transport-spool", "--state-dir", stateDir]);
      assert.equal(rustSpool.code, 0, rustSpool.stderr);
      assert.equal(rustSpool.json.items.length, 3);
      const sealed = rustSpool.json.journal.segments.filter((segment) => !segment.active);
      assert.ok(sealed.length >= 1, `expected a sealed segment: ${JSON.stringify(rustSpool.json.journal.segments)}`);
      for (const segment of sealed) {
        assert.ok(segment.bytes <= 4096, `${segment.name} is ${segment.bytes} bytes`);
      }
      assert.equal(rustSpool.json.journal.segments.filter((segment) => segment.active).length, 1);

      for (const impl of ["node", "go"]) {
        const result = await runImplCli(impl, ["transport-spool", "--state-dir", stateDir]);
        assert.equal(result.code, 0, `${impl} spool: ${result.stdout} ${result.stderr}`);
        assert.equal(result.json.items.length, 3, `${impl} cross-read count`);
        assertSameSpoolOrder(rustSpool.json.items, result.json.items, `${impl} cross-read`);
      }

      const before = dirSnapshot(stateDir);
      const future = new Date(Date.now() + 3 * 24 * 3600 * 1000).toISOString();
      const dry = await runRust([
        "transport-journal-maintain",
        "--state-dir",
        stateDir,
        "--journal-policy",
        policyFile,
        "--now",
        future,
      ]);
      assert.equal(dry.code, 0, `dry-run: ${dry.stdout} ${dry.stderr}`);
      assert.equal(dry.json.dry_run, true);
      assert.equal(dry.json.enabled, true);
      assert.ok(dry.json.deletes.length + dry.json.compactions.length > 0, "dry-run must report a plan");
      assert.deepEqual(dirSnapshot(stateDir), before, "dry-run modified the state directory");

      const applied = await runRust([
        "transport-journal-maintain",
        "--state-dir",
        stateDir,
        "--journal-policy",
        policyFile,
        "--now",
        future,
        "--apply",
      ]);
      assert.equal(applied.code, 0, `apply: ${applied.stdout} ${applied.stderr}`);
      assert.equal(applied.json.ok, true);
      assert.equal(applied.json.applied.reloaded, true);
      assert.ok(applied.json.applied.deleted.length + applied.json.applied.compacted.length > 0);

      const empty = await runRust(["transport-spool", "--state-dir", stateDir]);
      assert.equal(empty.code, 0);
      assert.equal(empty.json.items.length, 0);
      assert.ok(fs.existsSync(path.join(stateDir, "transport-journal.jsonl")), "active file must survive retention");
      for (const impl of ["node", "go"]) {
        const result = await runImplCli(impl, ["transport-spool", "--state-dir", stateDir]);
        assert.equal(result.code, 0);
        assert.equal(result.json.items.length, 0, `${impl} after apply`);
      }
      return "3 records, sealed rotation, Node/Go cross-read, dry-run no-write, apply keeps active";
    });

    await check("rust-server.journal.apply-on-open", async () => {
      const dir = tempDir("apply-on-open");
      const stateDir = path.join(dir, "state");
      fs.mkdirSync(stateDir, { recursive: true });
      const policyFile = path.join(dir, "journal-policy.json");
      const writePolicy = (applyOnOpen) =>
        fs.writeFileSync(
          policyFile,
          JSON.stringify({
            v: 0,
            segment_max_bytes: 64 * 1024 * 1024,
            retention: { max_age_days: 1, max_total_bytes: 0, apply_on_open: applyOnOpen },
          }),
          "utf8"
        );
      const legacyLine = (index, daysAgo) => {
        const id = `0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f${String(index).padStart(2, "0")}`;
        const nonce = `N${String(index).padStart(21, "0")}`;
        return JSON.stringify({
          v: 0,
          type: "accepted",
          key: `win-a:${id}`,
          msg_id: id,
          origin_realm: "win-a",
          received_at: new Date(Date.now() - daysAgo * 24 * 3600 * 1000).toISOString(),
          envelope: { v: 0, id, from: { realm: "win-a", key_id: "sak-1" }, nonce },
        });
      };
      const journalFile = path.join(stateDir, "transport-journal.jsonl");
      fs.writeFileSync(journalFile, `${legacyLine(1, 10)}\n${legacyLine(2, 9)}\n`, "utf8");
      const seeded = fs.readFileSync(journalFile);

      writePolicy(false);
      const reporting = startServer({
        impl: "rust",
        listen: "tcp://127.0.0.1:0",
        trustFile,
        stateDir,
        extraArgs: ["--journal-policy", policyFile],
      });
      try {
        const ready = await reporting.ready;
        assert.equal(ready.journal.records, 2);
        assert.ok(ready.journal.retention, "dry-run plan must be reported");
        assert.equal(ready.journal.retention.compactions.length, 1);
        assert.equal(ready.journal.retention.compactions[0].records_after, 0);
        assert.equal(ready.journal.last_maintenance, null);
      } finally {
        await stopServer(reporting);
      }
      assert.deepEqual(fs.readFileSync(journalFile), seeded, "server modified the journal without apply_on_open");

      writePolicy(true);
      const applying = startServer({
        impl: "rust",
        listen: "tcp://127.0.0.1:0",
        trustFile,
        stateDir,
        extraArgs: ["--journal-policy", policyFile],
      });
      try {
        const ready = await applying.ready;
        assert.equal(ready.journal.records, 0);
        assert.ok(ready.journal.last_maintenance, "applied maintenance must be visible");
        assert.equal(ready.journal.last_maintenance.ok, true);
        assert.equal(ready.journal.last_maintenance.applied.reloaded, true);
        assert.equal(ready.journal.last_maintenance.applied.compacted.length, 1);
        assert.ok(fs.existsSync(journalFile), "active file must survive apply_on_open");
        assert.equal(fs.statSync(journalFile).size, 0);
      } finally {
        await stopServer(applying);
      }
      return "dry-run reported without writes; apply_on_open compacted and reloaded";
    });

    await check("status.rust", async () => {
      const result = await runRust(["transport-status"]);
      assert.equal(result.code, 0);
      assert.equal(result.json.impl, "rust");
      for (const binding of ["loopback-ipc", "loopback-tls", "ws", "wss"]) {
        assert.equal(result.json.bindings[binding].status, "IMPLEMENTED");
      }
      const features = result.json.features ?? [];
      const expectedQuic = features.includes("quic") ? "IMPLEMENTED" : "NOT_IMPLEMENTED";
      assert.equal(result.json.bindings.quic.status, expectedQuic);
      assert.equal(
        result.json.bindings["unix-socket"].status,
        process.platform === "win32" ? "NOT_IMPLEMENTED" : "IMPLEMENTED"
      );
      assert.equal(
        result.json.bindings["named-pipe"].status,
        process.platform === "win32" ? "IMPLEMENTED" : "NOT_IMPLEMENTED"
      );
      assert.equal(result.json.outbox.status, "IMPLEMENTED");
      assert.equal(result.json.receipts.status, "IMPLEMENTED");
      return `loopback+TLS+ws/wss+platform-local binding+outbox/receipts implemented; quic ${expectedQuic}`;
    });
  } finally {
    cleanup(worldDir);
  }

  const failed = cases.filter((entry) => !entry.ok).length;
  const summary = {
    captured_at: new Date().toISOString(),
    host: os.hostname(),
    platform: `${os.platform()} ${os.release()} ${os.arch()}`,
    rust_binary: path.relative(coreRoot, bin),
    rust_binary_sha256: (() => {
      return createHash("sha256").update(fs.readFileSync(bin)).digest("hex");
    })(),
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
    process.stderr.write(`interop: wrote ${path.resolve(outPath)}\n`);
  } else {
    process.stdout.write(text);
  }
  if (failed > 0) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err?.stack ?? err);
  process.exitCode = 2;
});
