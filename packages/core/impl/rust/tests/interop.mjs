#!/usr/bin/env node
// Rust transport interop (L3 subset): Node↔Rust and Go↔Rust over loopback IPC,
// raw TLS, ws and wss. This is an implementation-slice test, not a conformance
// harness change. Test keys/envelopes are ephemeral fixtures from packages/core/conformance/l3.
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
  writeTrustFile,
  writeJsonFile,
  tamperSignature,
  SESSION_ID,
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
  const world = { identity, trustFile, tls, otherCa };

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

    await check("status.rust", async () => {
      const result = await runRust(["transport-status"]);
      assert.equal(result.code, 0);
      assert.equal(result.json.impl, "rust");
      for (const binding of ["loopback-ipc", "loopback-tls", "ws", "wss"]) {
        assert.equal(result.json.bindings[binding].status, "IMPLEMENTED");
      }
      assert.equal(result.json.bindings.quic.status, "NOT_IMPLEMENTED");
      assert.equal(result.json.bindings["unix-socket"].status, "NOT_IMPLEMENTED");
      return "loopback+TLS+ws/wss implemented; quic/unix/pipe not";
    });

    await check("quic.rust.fail-closed", async () => {
      const dir = tempDir("quic");
      const result = await runRust(["transport-serve", "--listen", "quic://example", "--trust", trustFile, "--state-dir", path.join(dir, "state")]);
      assert.notEqual(result.code, 0);
      assert.match(`${result.stdout}\n${result.stderr}`, /NOT_IMPLEMENTED/);
      cleanup(dir);
      return "fail-closed";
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
