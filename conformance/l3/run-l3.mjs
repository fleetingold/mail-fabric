#!/usr/bin/env node
// L3 transport interop harness (P2 profile, docs/transport-v0.md).
//
// It launches the Node and Go implementations as real loopback transport
// servers and drives them from both a Node client and a Go client. The Rust
// skeleton is checked for its explicit NOT_IMPLEMENTED status only.
//
// Cases cover: hello/version handshake, accepted/duplicate/rejected acks, the
// same signed envelope across implementations, durable dedup+spool across a
// server restart, and frame/handshake errors. QUIC/WSS/TLS are reported as
// NOT_IMPLEMENTED by the status probe; no numbers are invented for them.
//
// Usage:
//   node conformance/l3/run-l3.mjs [--json <file>] [--junit <file>] [--evidence <dir>]

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { listImpls } from "../lib/runner.mjs";
import { canonicalizeBytes } from "../lib/canonical-json.mjs";
import { loadSpec } from "../lib/spec.mjs";
import { junitXml } from "../lib/junit.mjs";
import { encodeFrame, FrameDecoder, MAX_FRAME_BYTES } from "../../impl/node/src/transport/frame.mjs";
import { TransportClient } from "../../impl/node/src/transport/client.mjs";
import { parseEndpoint } from "../../impl/node/src/transport/endpoints.mjs";
import { uuidv7 } from "../../impl/node/src/transport/uuid.mjs";

const root = path.resolve(import.meta.dirname, "..", "..");
const argv = process.argv.slice(2);

function option(name, fallback = null) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
}

const jsonPath = option("--json");
const junitPath = option("--junit");
const evidenceDir = option("--evidence");
const spec = loadSpec(path.join(root, "spec"));

const SIGNED_FIELDS = [
  "v", "id", "issued_at", "expires_at", "from", "to", "topic", "body", "body_type",
  "reply_to", "expect", "seq", "nonce", "headers", "ext",
];

function makeKeyPair() {
  const pair = crypto.generateKeyPairSync("ed25519");
  const publicKeyB64 = pair.publicKey.export({ format: "jwk" }).x;
  if (Buffer.from(publicKeyB64, "base64url").length !== 32) throw new Error("bad Ed25519 key");
  return { privateKey: pair.privateKey, publicKeyB64 };
}

function envelopeFor(keyPair, body = "L3 interop envelope") {
  const env = {
    v: 0,
    id: uuidv7(),
    issued_at: "2026-12-11T04:00:00.000Z",
    expires_at: "2026-12-18T04:00:00.000Z",
    from: {
      realm: "win-a",
      kind: "session",
      id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      key_id: "sak-win-a-l3-test",
    },
    to: { realm: "wsl-b", kind: "role", id: "ops" },
    topic: "task",
    body,
    body_type: "text/plain",
    reply_to: null,
    expect: "ack",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    headers: { classification: "internal" },
    ext: {},
  };
  const signed = {};
  for (const field of SIGNED_FIELDS) signed[field] = env[field];
  env.sig = {
    alg: "Ed25519",
    key_id: "sak-win-a-l3-test",
    value: crypto.sign(null, canonicalizeBytes(signed), keyPair.privateKey).toString("base64url"),
  };
  env.cert = { sak_cert: "", rik_fingerprint: `SHA256:${"0".repeat(64)}` };
  return env;
}

function tamperSignature(envelope) {
  const copy = structuredClone(envelope);
  const bytes = Buffer.from(copy.sig.value, "base64url");
  bytes[0] ^= 0x01;
  copy.sig.value = bytes.toString("base64url");
  return copy;
}

function assertAck(ack, envelopeId, expectedState, expectedCode = null) {
  if (!ack || ack.type !== "ack") throw new Error("response is not an ack frame");
  const valid = spec.semantics.validateAck(ack);
  if (!valid.valid) throw new Error(`ack invalid: ${valid.code} ${valid.path ?? ""} ${valid.message ?? ""}`);
  if (ack.payload.ack_for !== envelopeId) throw new Error(`ack_for ${ack.payload.ack_for} != ${envelopeId}`);
  if (ack.payload.state !== expectedState) throw new Error(`state ${ack.payload.state} != ${expectedState}`);
  if (ack.payload.code !== expectedCode) throw new Error(`code ${ack.payload.code} != ${expectedCode}`);
  return ack;
}

function assertError(frame, expectedCode) {
  if (!frame || frame.type !== "error") throw new Error("response is not an error frame");
  const valid = spec.semantics.validateError(frame);
  if (!valid.valid) throw new Error(`error frame invalid: ${valid.code} ${valid.message ?? ""}`);
  if (frame.payload.code !== expectedCode) throw new Error(`code ${frame.payload.code} != ${expectedCode}`);
  return frame;
}

function startServer(impl, publicKeyB64, stateDir, listen = "tcp://127.0.0.1:0") {
  let command;
  let args;
  if (impl.id === "node") {
    command = process.execPath;
    args = [path.join(root, "impl", "node", "src", "main.mjs"), "transport-serve"];
  } else if (impl.id === "go") {
    command = path.join(root, impl.cwd, impl.run[0]);
    if (!fs.existsSync(command)) throw new Error(`Go binary not built: ${command}`);
    args = ["transport-serve"];
  } else {
    throw new Error(`no transport server for ${impl.id}`);
  }
  args.push(
    "--listen", listen,
    "--public-key", publicKeyB64,
    "--state-dir", stateDir,
    "--realm", "wsl-b"
  );
  const proc = spawn(command, args, {
    cwd: path.resolve(root, impl.cwd),
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const endpoint = new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => reject(new Error(`${impl.id} server ready timeout; stderr=${stderr}`)), 15000);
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
      reject(new Error(`${impl.id} server exited ${code} before ready; stderr=${stderr}`));
    });
  });
  return { proc, endpoint: endpoint.then((value) => value), get stderr() { return stderr; } };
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

function tempStateDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-l3-${tag}-`));
}

function cleanup(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // test-only state
  }
}

async function nodeSend(endpoint, envelope) {
  const client = await TransportClient.connect({ endpoint });
  try {
    return await client.sendEnvelope(envelope);
  } finally {
    client.close();
  }
}

function goBinary(goImpl) {
  return path.join(root, goImpl.cwd, goImpl.run[0]);
}

async function goSend(goImpl, endpoint, envelope, tmpDir) {
  const file = path.join(tmpDir, `envelope-${uuidv7()}.json`);
  fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
  const command = goBinary(goImpl);
  if (!fs.existsSync(command)) throw new Error("Go binary not built");
  return await new Promise((resolve, reject) => {
    const proc = spawn(command, ["transport-send", "--endpoint", endpoint, "--envelope-file", file], {
      cwd: path.resolve(root, goImpl.cwd),
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error("Go client timeout"));
    }, 30000);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      const line = stdout.trim().split("\n").filter(Boolean).pop();
      let result;
      try {
        result = JSON.parse(line);
      } catch {
        reject(new Error(`Go client output is not JSON (exit ${code}): ${stdout} ${stderr}`));
        return;
      }
      if (!result.ok) {
        reject(new Error(`Go client failed: ${JSON.stringify(result.error)} ${stderr}`));
        return;
      }
      resolve(result);
    });
  });
}

function readSpool(impl, stateDir) {
  let command;
  let args;
  let cwd;
  if (impl.id === "node") {
    command = process.execPath;
    args = [path.join(root, "impl", "node", "src", "main.mjs"), "transport-spool"];
    cwd = path.resolve(root, "impl", "node");
  } else {
    command = goBinary(impl);
    args = ["transport-spool"];
    cwd = path.resolve(root, impl.cwd);
  }
  args.push("--state-dir", stateDir);
  return new Promise((resolve, reject) => {
    const proc = spawn(command, args, { cwd, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    proc.once("exit", (code) => {
      if (code !== 0) {
        reject(new Error(`${impl.id} transport-spool exit ${code}: ${stderr}`));
        return;
      }
      try {
        resolve(JSON.parse(stdout).items);
      } catch {
        reject(new Error(`${impl.id} transport-spool output is not JSON: ${stdout}`));
      }
    });
  });
}

function statusCommand(impl) {
  if (impl.id === "node") {
    return { command: process.execPath, args: [path.join(root, "impl", "node", "src", "main.mjs"), "transport-status"], cwd: path.resolve(root, "impl", "node") };
  }
  const command = path.join(root, impl.cwd, impl.run[0]);
  if (!fs.existsSync(command)) throw new Error(`${impl.id} binary not built: ${command}`);
  return { command, args: ["transport-status"], cwd: path.resolve(root, impl.cwd) };
}

function runStatus(impl) {
  const { command, args, cwd } = statusCommand(impl);
  return new Promise((resolve, reject) => {
    const proc = spawn(command, args, { cwd, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    proc.once("exit", (code) => {
      if (code !== 0) {
        reject(new Error(`${impl.id} transport-status exit ${code}: ${stderr}`));
        return;
      }
      try {
        resolve(JSON.parse(stdout));
      } catch {
        reject(new Error(`${impl.id} transport-status output is not JSON`));
      }
    });
  });
}

function rawExchange(endpoint, chunks) {
  const parsed = parseEndpoint(endpoint);
  return new Promise((resolve, reject) => {
    const socket =
      parsed.kind === "tcp"
        ? net.createConnection({ host: parsed.host, port: parsed.port })
        : net.createConnection(parsed.path);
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
      (err) => finish(err)
    );
    socket.on("data", (chunk) => decoder.push(chunk));
    socket.on("error", (err) => finish(err));
    socket.on("close", () => {
      if (!settled) finish(new Error("raw exchange closed without a frame"));
    });
  });
}

function oversizedHeader() {
  const header = Buffer.alloc(4);
  header.writeUInt32BE(MAX_FRAME_BYTES + 1, 0);
  return header;
}

async function runStatusCases(cases, impls) {
  for (const impl of impls) {
    await check(cases, `status.${impl.id}`, async () => {
      const status = await runStatus(impl);
      const bindings = status.bindings ?? {};
      if (status.protocol !== "mf/0") throw new Error("protocol mismatch");
      const isRust = impl.id === "rust";
      const expects = {
        "loopback-ipc": isRust ? "NOT_IMPLEMENTED" : "IMPLEMENTED",
        "unix-socket": isRust || (impl.id === "node" && process.platform === "win32")
          ? "NOT_IMPLEMENTED"
          : "IMPLEMENTED",
        "named-pipe": isRust || process.platform !== "win32" ? "NOT_IMPLEMENTED" : "IMPLEMENTED",
        quic: "NOT_IMPLEMENTED",
        wss: "NOT_IMPLEMENTED",
        tls: "NOT_IMPLEMENTED",
      };
      for (const [name, expected] of Object.entries(expects)) {
        if (bindings[name]?.status !== expected) {
          throw new Error(`${name} ${bindings[name]?.status} != ${expected}`);
        }
      }
      if (!isRust) {
        for (const name of ["quic", "wss", "tls"]) {
          if (bindings[name]?.skeleton !== true) throw new Error(`${name} must be marked skeleton`);
        }
      }
      return `${impl.id}: loopback-ipc=${expects["loopback-ipc"]}; unix=${expects["unix-socket"]}; pipe=${expects["named-pipe"]}; quic/wss/tls=NOT_IMPLEMENTED`;
    });
  }
}

async function check(cases, name, fn) {
  const started = Date.now();
  try {
    const detail = await fn();
    cases.push({ name, ok: true, detail: detail ?? "", timeMs: Date.now() - started });
  } catch (err) {
    cases.push({ name, ok: false, detail: err.message, timeMs: Date.now() - started });
  }
}

async function runServerGroup(cases, impl, peerImpl, keyPair, tag) {
  const stateDir = tempStateDir(tag);
  let server = null;
  try {
    server = startServer(impl, keyPair.publicKeyB64, stateDir);
    const endpoint = await server.endpoint;

    await check(cases, `${impl.id}-server.node-client.handshake`, async () => {
      const client = await TransportClient.connect({ endpoint });
      try {
        if (client.hello.impl !== impl.id) throw new Error(`hello impl ${client.hello.impl}`);
        if (client.hello.version?.min !== 0 || client.hello.version?.max !== 0) throw new Error("version intersection mismatch");
      } finally {
        client.close();
      }
    });

    const accepted = envelopeFor(keyPair, `accepted via ${impl.id} server`);
    await check(cases, `${impl.id}-server.node-client.accepted`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "accepted", null);
    });
    await check(cases, `${impl.id}-server.node-client.duplicate`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "duplicate", null);
    });

    if (peerImpl) {
      const goEnvelope = envelopeFor(keyPair, `accepted via ${impl.id} server / Go client`);
      const tmpDir = tempStateDir(`${tag}-goenv`);
      try {
        await check(cases, `${impl.id}-server.go-client.accepted`, async () => {
          const result = await goSend(peerImpl, endpoint, goEnvelope, tmpDir);
          assertAck(result.ack, goEnvelope.id, "accepted", null);
        });
        await check(cases, `${impl.id}-server.go-client.duplicate`, async () => {
          const result = await goSend(peerImpl, endpoint, goEnvelope, tmpDir);
          assertAck(result.ack, goEnvelope.id, "duplicate", null);
        });
      } finally {
        cleanup(tmpDir);
      }
    }

    const tampered = tamperSignature(envelopeFor(keyPair, "tampered"));
    await check(cases, `${impl.id}-server.tampered-signature.rejected`, async () => {
      assertAck(await nodeSend(endpoint, tampered), tampered.id, "rejected", "E_SIGNATURE");
    });

    const spoolBeforeRestart = await readSpool(impl, stateDir);
    const expectedSpool = peerImpl ? 2 : 1;
    if (spoolBeforeRestart.length !== expectedSpool) {
      throw new Error(`expected ${expectedSpool} spooled envelopes, got ${spoolBeforeRestart.length}`);
    }
    if (!spoolBeforeRestart.some((item) => item.msg_id === accepted.id)) throw new Error("accepted envelope missing from spool");
    cases.push({ name: `${impl.id}-server.spool.count`, ok: true, detail: `${spoolBeforeRestart.length} records`, timeMs: 0 });

    await stopServer(server);
    server = null;
    server = startServer(impl, keyPair.publicKeyB64, stateDir);
    const restartedEndpoint = await server.endpoint;
    await check(cases, `${impl.id}-server.restart.dedup-persisted`, async () => {
      assertAck(await nodeSend(restartedEndpoint, accepted), accepted.id, "duplicate", null);
      const spoolAfter = await readSpool(impl, stateDir);
      if (spoolAfter.length !== spoolBeforeRestart.length) {
        throw new Error(`spool grew after duplicate: ${spoolBeforeRestart.length} -> ${spoolAfter.length}`);
      }
    });
  } finally {
    await stopServer(server);
    cleanup(stateDir);
  }
}

async function runNegativeCases(cases, impl, keyPair) {
  const stateDir = tempStateDir(`mf-negative-${impl.id}`);
  let server = null;
  try {
    server = startServer(impl, keyPair.publicKeyB64, stateDir);
    const endpoint = await server.endpoint;

    await check(cases, `${impl.id}-server.version-mismatch`, async () => {
      const hello = encodeFrame({ type: "hello", v: 0, version: { min: 1, max: 1 }, impl: "raw", capabilities: [] });
      assertError(await rawExchange(endpoint, [hello]), "E_VERSION");
    });
    await check(cases, `${impl.id}-server.oversize-frame`, async () => {
      assertError(await rawExchange(endpoint, [oversizedHeader()]), "E_TOO_LARGE");
    });
    await check(cases, `${impl.id}-server.malformed-json`, async () => {
      const header = Buffer.alloc(4);
      header.writeUInt32BE(3, 0);
      assertError(await rawExchange(endpoint, [header, Buffer.from("not")]), "E_PROTO");
    });
  } finally {
    await stopServer(server);
    cleanup(stateDir);
  }
}

async function runCrossImpl(cases, nodeImpl, goImpl, keyPair) {
  const dirs = [tempStateDir("mf-cross-node"), tempStateDir("mf-cross-go"), tempStateDir("mf-cross-env")];
  const servers = [];
  try {
    servers.push(startServer(nodeImpl, keyPair.publicKeyB64, dirs[0]));
    servers.push(startServer(goImpl, keyPair.publicKeyB64, dirs[1]));
    const endpoints = await Promise.all(servers.map((server) => server.endpoint));
    const envelope = envelopeFor(keyPair, "same signed envelope for both implementations");
    await check(cases, "cross-impl.same-envelope", async () => {
      const nodeAck = await nodeSend(endpoints[0], envelope);
      const goAck = await goSend(goImpl, endpoints[1], envelope, dirs[2]);
      assertAck(nodeAck, envelope.id, "accepted", null);
      assertAck(goAck.ack, envelope.id, "accepted", null);
      return `id=${envelope.id} accepted by node and go`;
    });
  } finally {
    for (const server of servers) await stopServer(server);
    for (const dir of dirs) cleanup(dir);
  }
}

function uniquePipeName(tag) {
  return `mf-l3-${tag}-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
}

function uniqueUnixPath(tag) {
  return path.join(os.tmpdir(), `mf-l3-${tag}-${process.pid}-${crypto.randomBytes(4).toString("hex")}.sock`);
}

async function runNamedPipeGroup(cases, impl, peerImpl, keyPair, tag) {
  if (process.platform !== "win32") return;
  const stateDir = tempStateDir(`pipe-${tag}`);
  const endpoint = `pipe://${uniquePipeName(tag)}`;
  let server = null;
  try {
    server = startServer(impl, keyPair.publicKeyB64, stateDir, endpoint);
    const actual = await server.endpoint;
    if (actual !== endpoint) throw new Error(`named pipe endpoint ${actual} != ${endpoint}`);

    await check(cases, `${impl.id}-server.pipe.node-client.handshake`, async () => {
      const client = await TransportClient.connect({ endpoint });
      try {
        if (client.hello.impl !== impl.id) throw new Error(`hello impl ${client.hello.impl}`);
      } finally {
        client.close();
      }
    });

    const accepted = envelopeFor(keyPair, `accepted over named pipe via ${impl.id} server`);
    await check(cases, `${impl.id}-server.pipe.node-client.accepted`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "accepted", null);
    });
    await check(cases, `${impl.id}-server.pipe.node-client.duplicate`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "duplicate", null);
    });

    const goEnvelope = envelopeFor(keyPair, `accepted over named pipe via ${impl.id} server / Go client`);
    const tmpDir = tempStateDir(`${tag}-pipe-goenv`);
    try {
      await check(cases, `${impl.id}-server.pipe.go-client.accepted`, async () => {
        assertAck((await goSend(peerImpl, endpoint, goEnvelope, tmpDir)).ack, goEnvelope.id, "accepted", null);
      });
      await check(cases, `${impl.id}-server.pipe.go-client.duplicate`, async () => {
        assertAck((await goSend(peerImpl, endpoint, goEnvelope, tmpDir)).ack, goEnvelope.id, "duplicate", null);
      });
    } finally {
      cleanup(tmpDir);
    }

    const spooled = await readSpool(impl, stateDir);
    await check(cases, `${impl.id}-server.pipe.spool.count`, async () => {
      if (spooled.length !== 2) throw new Error(`expected 2 spooled envelopes, got ${spooled.length}`);
      return `${spooled.length} records`;
    });

    await check(cases, `${impl.id}-server.pipe.version-mismatch`, async () => {
      const hello = encodeFrame({ type: "hello", v: 0, version: { min: 1, max: 1 }, impl: "raw", capabilities: [] });
      assertError(await rawExchange(endpoint, [hello]), "E_VERSION");
    });

    await stopServer(server);
    server = null;
    server = startServer(impl, keyPair.publicKeyB64, stateDir, endpoint);
    const restartedEndpoint = await server.endpoint;
    await check(cases, `${impl.id}-server.pipe.restart.dedup-persisted`, async () => {
      assertAck(await nodeSend(restartedEndpoint, accepted), accepted.id, "duplicate", null);
      const after = await readSpool(impl, stateDir);
      if (after.length !== spooled.length) {
        throw new Error(`spool grew after duplicate: ${spooled.length} -> ${after.length}`);
      }
    });
  } finally {
    await stopServer(server);
    cleanup(stateDir);
  }
}

async function runUnixSocketGroup(cases, nodeImpl, goImpl, keyPair, tag) {
  const stateDir = tempStateDir(`unix-${tag}`);
  const socketPath = uniqueUnixPath(tag);
  let server = null;
  let goServerEndpoint = null;
  try {
    server = startServer(goImpl, keyPair.publicKeyB64, stateDir, `unix://${socketPath}`);
    goServerEndpoint = await server.endpoint;
    const accepted = envelopeFor(keyPair, "accepted over unix socket via go server");
    const tmpDir = tempStateDir(`${tag}-unix-goenv`);
    try {
      await check(cases, "unix.go-server.go-client.accepted", async () => {
        assertAck((await goSend(goImpl, goServerEndpoint, accepted, tmpDir)).ack, accepted.id, "accepted", null);
      });
      await check(cases, "unix.go-server.go-client.duplicate", async () => {
        assertAck((await goSend(goImpl, goServerEndpoint, accepted, tmpDir)).ack, accepted.id, "duplicate", null);
      });
    } finally {
      cleanup(tmpDir);
    }

    if (process.platform !== "win32") {
      const overNode = envelopeFor(keyPair, "accepted over unix socket via go server / node client");
      await check(cases, "unix.go-server.node-client.accepted", async () => {
        assertAck(await nodeSend(goServerEndpoint, overNode), overNode.id, "accepted", null);
      });
      await stopServer(server);
      server = null;
      const nodeSocket = uniqueUnixPath(`${tag}-node`);
      server = startServer(nodeImpl, keyPair.publicKeyB64, stateDir, `unix://${nodeSocket}`);
      const nodeEndpoint = await server.endpoint;
      await check(cases, "unix.node-server.node-client.accepted", async () => {
        assertAck(await nodeSend(nodeEndpoint, overNode), overNode.id, "accepted", null);
      });
      await check(cases, "unix.node-server.go-client.accepted", async () => {
        const env = envelopeFor(keyPair, "accepted over unix socket via node server / go client");
        const dir = tempStateDir(`${tag}-unix-node-goenv`);
        try {
          assertAck((await goSend(goImpl, nodeEndpoint, env, dir)).ack, env.id, "accepted", null);
        } finally {
          cleanup(dir);
        }
      });
    }
  } finally {
    await stopServer(server);
    cleanup(stateDir);
    try {
      fs.rmSync(socketPath, { force: true });
    } catch {
      // best-effort cleanup of the test socket path
    }
  }
}

function cliCommand(impl) {
  if (impl.id === "node") {
    return {
      command: process.execPath,
      prefix: [path.join(root, "impl", "node", "src", "main.mjs")],
      cwd: path.resolve(root, "impl", "node"),
    };
  }
  return { command: goBinary(impl), prefix: [], cwd: path.resolve(root, impl.cwd) };
}

function runCommandExpectFailure(command, args, cwd) {
  return new Promise((resolve, reject) => {
    const proc = spawn(command, args, { cwd, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    let err = "";
    proc.stdout.setEncoding("utf8");
    proc.stderr.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => {
      out += chunk;
    });
    proc.stderr.on("data", (chunk) => {
      err += chunk;
    });
    const timer = setTimeout(() => {
      proc.kill();
      reject(new Error(`command timeout: ${command} ${args.join(" ")}`));
    }, 15000);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, out, err });
    });
  });
}

function assertFailClosed(result, what) {
  const text = `${result.out}\n${result.err}`;
  if (result.code === 0) throw new Error(`${what} must fail closed, but exited 0`);
  if (!/NOT_IMPLEMENTED/i.test(text)) {
    throw new Error(`${what} failure did not mention NOT_IMPLEMENTED: ${text.trim()}`);
  }
}

async function runSkeletonCases(cases, impls, keyPair) {
  for (const impl of impls) {
    const { command, prefix, cwd } = cliCommand(impl);
    const stateDir = tempStateDir(`skeleton-${impl.id}`);
    try {
      for (const scheme of ["quic", "wss"]) {
        await check(cases, `skeleton.${impl.id}.${scheme}-serve`, async () => {
          const result = await runCommandExpectFailure(
            command,
            [...prefix, "transport-serve", "--listen", `${scheme}://127.0.0.1:1`, "--public-key", keyPair.publicKeyB64, "--state-dir", stateDir],
            cwd
          );
          assertFailClosed(result, `${scheme} serve`);
          return `exit=${result.code}`;
        });
      }
      await check(cases, `skeleton.${impl.id}.tls-serve`, async () => {
        const result = await runCommandExpectFailure(
          command,
          [...prefix, "transport-serve", "--tls", "--listen", "tcp://127.0.0.1:0", "--public-key", keyPair.publicKeyB64, "--state-dir", stateDir],
          cwd
        );
        assertFailClosed(result, "TLS serve");
        return `exit=${result.code}`;
      });
      await check(cases, `skeleton.${impl.id}.wss-send`, async () => {
        const result = await runCommandExpectFailure(
          command,
          [...prefix, "transport-send", "--endpoint", "wss://127.0.0.1:1", "--handshake-only"],
          cwd
        );
        assertFailClosed(result, "WSS send");
        return `exit=${result.code}`;
      });
    } finally {
      cleanup(stateDir);
    }
  }
}

function writeFile(file, text) {
  const resolved = path.resolve(file);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, text, "utf8");
}

async function main() {
  const impls = listImpls(root);
  const byId = new Map(impls.map((impl) => [impl.id, impl]));
  const nodeImpl = byId.get("node");
  const goImpl = byId.get("go");
  const rustImpl = byId.get("rust");
  if (!nodeImpl || !goImpl) throw new Error("L3 requires the node and go implementations");
  const goCommand = path.join(root, goImpl.cwd, goImpl.run[0]);
  if (!fs.existsSync(goCommand)) throw new Error(`Go binary not built: ${goCommand} (run: ${goImpl.build})`);

  const keyPair = makeKeyPair();
  const cases = [];
  const startedAt = new Date().toISOString();

  await runStatusCases(cases, [nodeImpl, goImpl, ...(rustImpl ? [rustImpl] : [])]);
  await runServerGroup(cases, nodeImpl, goImpl, keyPair, "node");
  await runNegativeCases(cases, nodeImpl, keyPair);
  await runServerGroup(cases, goImpl, goImpl, keyPair, "go");
  await runNegativeCases(cases, goImpl, keyPair);
  await runCrossImpl(cases, nodeImpl, goImpl, keyPair);
  await runNamedPipeGroup(cases, nodeImpl, goImpl, keyPair, "node");
  await runNamedPipeGroup(cases, goImpl, goImpl, keyPair, "go");
  await runUnixSocketGroup(cases, nodeImpl, goImpl, keyPair, "host");
  await runSkeletonCases(cases, [nodeImpl, goImpl], keyPair);

  const summary = {
    total: cases.length,
    passed: cases.filter((c) => c.ok).length,
    failed: cases.filter((c) => !c.ok).length,
  };
  const report = {
    ok: summary.failed === 0,
    spec: { name: "mf/1.0.0", protocol: "mf/0", profile: "docs/transport-v0.md" },
    impls: impls.map((impl) => ({ id: impl.id, language: impl.language, status: impl.status })),
    cases,
    summary,
    startedAt,
    finishedAt: new Date().toISOString(),
    notClaimed: [
      "QUIC/WSS/TLS: NOT_IMPLEMENTED skeletons; only fail-closed exit codes are tested",
      "certificate/SAK chain, timestamp window and peer policy: not in this slice",
      "Rust transport: status-only skeleton",
      "Unix socket on Linux/WSL: not run on this host (WSL unavailable to SYSTEM); Go AF_UNIX measured on Windows",
      "Named pipe 1000-connection interop: Windows caps one pipe name at 255 instances",
    ],
  };
  const json = `${JSON.stringify(report, null, 2)}\n`;
  if (jsonPath) writeFile(jsonPath, json);
  else process.stdout.write(json);
  if (junitPath) {
    writeFile(junitPath, junitXml({
      suiteName: "mf-l3",
      cases: cases.map((c) => ({ classname: "l3", name: c.name, status: c.ok ? "pass" : "fail", message: c.ok ? "" : c.detail, timeMs: c.timeMs })),
      timestamp: startedAt,
    }));
  }
  if (evidenceDir) {
    const dir = path.resolve(evidenceDir);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "run.json"), json, "utf8");
    fs.writeFileSync(path.join(dir, "junit.xml"), junitXml({
      suiteName: "mf-l3",
      cases: cases.map((c) => ({ classname: "l3", name: c.name, status: c.ok ? "pass" : "fail", message: c.ok ? "" : c.detail, timeMs: c.timeMs })),
      timestamp: startedAt,
    }), "utf8");
    fs.writeFileSync(
      path.join(dir, "transcript.log"),
      `${cases.map((c) => `${c.ok ? "PASS" : "FAIL"} ${c.name}${c.ok ? "" : ` :: ${c.detail}`}`).join("\n")}\n`,
      "utf8"
    );
  }
  console.log(`L3: ${summary.passed}/${summary.total} passed, ${summary.failed} failed`);
  for (const c of cases.filter((x) => !x.ok)) console.log(`  FAIL ${c.name}: ${c.detail}`);
  console.log(report.ok ? "RESULT: PASS" : "RESULT: FAIL");
  process.exitCode = report.ok ? 0 : 2;
}

main().catch((err) => {
  console.error(`l3: ${err.stack ?? err.message}`);
  process.exitCode = 3;
});
