#!/usr/bin/env node
// L3 security/state-machine harness (P2 profile, docs/transport-v0.md).
//
// It launches the Node and Go implementations as real loopback transport
// servers and drives them with real clients. Cases cover:
//   - certificate/SAK chain: pinned RIK, self-signed, expired, key swap,
//     revocation and unknown realm;
//   - timestamp window and durable replay cache;
//   - strict duplicate-key JSON, depth and non-finite numbers;
//   - sender ack state machine: accepted/duplicate/rejected, retry/timeout and
//     idempotent resume, including crash-after-fsync and crash-before-append;
//   - end-to-end receipt state machine: accepted -> delivered -> consumed and
//     terminal/duplicate/illegal transitions;
//   - JCS float boundaries through a real cross-implementation signature check.
//
// Usage:
//   node packages/core/conformance/l3/run-l3.mjs [--json <file>] [--junit <file>] [--evidence <dir>]

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { listImpls } from "../lib/runner.mjs";
import { loadSpec } from "../lib/spec.mjs";
import { junitXml } from "../lib/junit.mjs";
import { SPEC_DIR } from "../../lib/layout.mjs";
import { encodeFrame, FrameDecoder, MAX_FRAME_BYTES } from "../../impl/node/src/transport/frame.mjs";
import { MAX_BODY_BYTES, MAX_ENVELOPE_BYTES } from "../../impl/node/src/transport/limits.mjs";
import { TransportClient } from "../../impl/node/src/transport/client.mjs";
import { uuidv7 } from "../../impl/node/src/transport/uuid.mjs";
import {
  makeRik,
  makeIdentity,
  makeEnvelope,
  makeReceipt,
  trustDocument,
  writeTrustFile,
  writeJsonFile,
  SESSION_ID,
  RECEIVER_SESSION_ID,
  tamperSignature,
  tamperCertBody,
  tamperEnvelopeBody,
} from "./fixtures.mjs";
import { issueClientCert, issueServerCert, makeTestCa, writeClientMaterial, writeTlsMaterial } from "./tls-fixtures.mjs";

const root = path.resolve(import.meta.dirname, "..", "..");
const argv = process.argv.slice(2);

function option(name, fallback = null) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
}

const jsonPath = option("--json");
const junitPath = option("--junit");
const evidenceDir = option("--evidence");
const spec = loadSpec(SPEC_DIR);

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-l3-${tag}-`));
}

function cleanup(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // test-only state
  }
}

function commandFor(impl, args) {
  if (impl.id === "node") {
    return {
      command: process.execPath,
      args: [path.join(root, "impl", "node", "src", "main.mjs"), ...args],
      cwd: path.resolve(root, "impl", "node"),
    };
  }
  if (impl.id === "go") {
    const command = path.join(root, impl.cwd, impl.run[0]);
    if (!fs.existsSync(command)) throw new Error(`Go binary not built: ${command}`);
    return { command, args, cwd: path.resolve(root, impl.cwd) };
  }
  if (impl.id === "rust") {
    const command = path.join(root, impl.cwd, impl.run[0]);
    if (!fs.existsSync(command)) throw new Error(`Rust binary not built: ${command}`);
    return { command, args, cwd: path.resolve(root, impl.cwd) };
  }
  throw new Error(`no CLI for ${impl.id}`);
}

function runCli(impl, args, { env = {}, timeoutMs = 30000 } = {}) {
  const { command, args: fullArgs, cwd } = commandFor(impl, args);
  return new Promise((resolve, reject) => {
    const proc = spawn(command, fullArgs, {
      cwd,
      env: { ...process.env, ...env },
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
      reject(new Error(`${impl.id} CLI timeout: ${args.join(" ")}`));
    }, timeoutMs);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      const line = stdout.trim().split("\n").filter(Boolean).pop();
      let json = null;
      if (line) {
        try {
          json = JSON.parse(line);
        } catch {
          json = null;
        }
      }
      resolve({ code, json, stdout, stderr });
    });
  });
}

async function readSpool(impl, stateDir) {
  const result = await runCli(impl, ["transport-spool", "--state-dir", stateDir]);
  if (result.code !== 0 || !result.json?.items) {
    throw new Error(`${impl.id} transport-spool failed: ${result.stdout} ${result.stderr}`);
  }
  return result.json.items;
}

function startServer(impl, { trustFile, stateDir, env = {}, listen = "tcp://127.0.0.1:0", extraArgs = [] } = {}) {
  const { command, args, cwd } = commandFor(impl, [
    "transport-serve",
    "--listen",
    listen,
    "--trust",
    trustFile,
    "--state-dir",
    stateDir,
    "--realm",
    "wsl-b",
    ...extraArgs,
  ]);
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
          resolve(JSON.parse(line.slice("MF_TRANSPORT_READY ".length)));
        }
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`${impl.id} server exited ${code} before ready; stderr=${stderr}`));
    });
  });
  return {
    proc,
    ready,
    exited,
    get stderr() {
      return stderr;
    },
    async endpoint() {
      return (await ready).endpoint;
    },
  };
}

async function stopServer(server) {
  if (!server || server.proc.exitCode !== null) return;
  server.proc.kill();
  await Promise.race([
    server.exited,
    new Promise((resolve) => {
      setTimeout(resolve, 5000);
    }),
  ]);
}

async function nodeSend(endpoint, envelope, options = {}) {
  const client = await TransportClient.connect({ endpoint, ...options });
  try {
    return await client.sendEnvelope(envelope);
  } finally {
    client.close();
  }
}

async function goSend(goImpl, endpoint, envelope, tmpDir, extraArgs = []) {
  const file = path.join(tmpDir, `envelope-${uuidv7()}.json`);
  fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
  const result = await runCli(goImpl, ["transport-send", "--endpoint", endpoint, "--envelope-file", file, ...extraArgs]);
  if (result.code !== 0 || !result.json?.ok) {
    throw new Error(`Go client failed: ${result.stdout} ${result.stderr}`);
  }
  return result.json;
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

function rawExchange(endpoint, chunks) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port: Number(new URL(endpoint).port) });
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

function rawFrameOf(text) {
  const body = Buffer.from(text, "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length, 0);
  return Buffer.concat([header, body]);
}

function oversizedHeader() {
  const header = Buffer.alloc(4);
  header.writeUInt32BE(MAX_FRAME_BYTES + 1, 0);
  return header;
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

function fromFor(identity) {
  return {
    realm: identity.realm,
    kind: identity.subject.kind,
    id: identity.subject.id,
    key_id: identity.keyId,
  };
}

function spoolContains(items, envelopeId) {
  return items.some((item) => item.msg_id === envelopeId);
}

function outboxRecord(result) {
  if (!result.json || typeof result.json !== "object") {
    throw new Error(`CLI did not return JSON (exit ${result.code}): ${result.stdout} ${result.stderr}`);
  }
  return result.json;
}

async function runStatusCases(cases, impls) {
  for (const impl of impls) {
    await check(cases, `status.${impl.id}`, async () => {
      const result = await runCli(impl, ["transport-status"]);
      if (result.code !== 0) throw new Error(`status exit ${result.code}: ${result.stderr}`);
      const status = result.json;
      const bindings = status.bindings ?? {};
      if (status.protocol !== "mf/0") throw new Error("protocol mismatch");
      if (impl.id === "rust") {
        for (const name of ["loopback-ipc", "loopback-tls", "ws", "wss"]) {
          if (bindings[name]?.status !== "IMPLEMENTED") {
            throw new Error(`${name} must be IMPLEMENTED for rust`);
          }
          if (bindings[name]?.skeleton !== false) {
            throw new Error(`${name} must not be marked skeleton for rust`);
          }
        }
        const expectedPipe = process.platform === "win32" ? "IMPLEMENTED" : "NOT_IMPLEMENTED";
        const expectedUnix = process.platform === "win32" ? "NOT_IMPLEMENTED" : "IMPLEMENTED";
        if (bindings["named-pipe"]?.status !== expectedPipe) {
          throw new Error(`rust named-pipe ${bindings["named-pipe"]?.status} != ${expectedPipe}`);
        }
        if (bindings["unix-socket"]?.status !== expectedUnix) {
          throw new Error(`rust unix-socket ${bindings["unix-socket"]?.status} != ${expectedUnix}`);
        }
        const features = Array.isArray(status.features) ? status.features : [];
        const expectedQuic = features.includes("quic") ? "IMPLEMENTED" : "NOT_IMPLEMENTED";
        if (bindings.quic?.status !== expectedQuic) {
          throw new Error(`rust quic ${bindings.quic?.status} != ${expectedQuic} (features: ${features.join(",")})`);
        }
        if (expectedQuic === "IMPLEMENTED" && bindings.quic?.skeleton !== false) {
          throw new Error("rust quic must not be marked skeleton when compiled");
        }
        if (expectedQuic === "NOT_IMPLEMENTED" && bindings.quic?.skeleton !== true) {
          throw new Error("rust quic must be marked skeleton when not compiled");
        }
        if (status.tls?.status !== "IMPLEMENTED") {
          throw new Error(`rust tls status ${status.tls?.status} != IMPLEMENTED`);
        }
        if (status.outbox?.status !== "IMPLEMENTED" || status.receipts?.status !== "IMPLEMENTED") {
          throw new Error("rust outbox/receipts must be IMPLEMENTED");
        }
        return `rust: loopback + TLS + ws/wss + quic ${expectedQuic} + ${process.platform === "win32" ? "named-pipe" : "unix-socket"} + outbox/receipts implemented`;
      }
      const win32 = process.platform === "win32";
      if (bindings["loopback-ipc"]?.status !== "IMPLEMENTED") {
        throw new Error("loopback-ipc must be IMPLEMENTED");
      }
      for (const name of ["loopback-tls", "ws", "wss"]) {
        if (bindings[name]?.status !== "IMPLEMENTED") {
          throw new Error(`${name} must be IMPLEMENTED`);
        }
        if (bindings[name]?.skeleton !== false) {
          throw new Error(`${name} must not be marked skeleton`);
        }
      }
      if (status.tls?.status !== "IMPLEMENTED") {
        throw new Error(`tls status ${status.tls?.status} != IMPLEMENTED`);
      }
      if (impl.id === "node") {
        const expectedPipe = win32 ? "IMPLEMENTED" : "NOT_IMPLEMENTED";
        const expectedUnix = win32 ? "NOT_IMPLEMENTED" : "IMPLEMENTED";
        if (bindings["named-pipe"]?.status !== expectedPipe) {
          throw new Error(`node named-pipe ${bindings["named-pipe"]?.status} != ${expectedPipe}`);
        }
        if (bindings["unix-socket"]?.status !== expectedUnix) {
          throw new Error(`node unix-socket ${bindings["unix-socket"]?.status} != ${expectedUnix}`);
        }
        if (bindings.quic?.status !== "NOT_IMPLEMENTED" || bindings.quic?.skeleton !== true) {
          throw new Error("node quic must remain NOT_IMPLEMENTED skeleton");
        }
        return `${impl.id}: loopback + TLS + ws/wss + platform-local binding; quic NOT_IMPLEMENTED skeleton`;
      }
      if (bindings["unix-socket"]?.status !== "IMPLEMENTED") {
        throw new Error("go unix-socket must be IMPLEMENTED");
      }
      const expectedPipe = win32 ? "IMPLEMENTED" : "NOT_IMPLEMENTED";
      if (bindings["named-pipe"]?.status !== expectedPipe) {
        throw new Error(`go named-pipe ${bindings["named-pipe"]?.status} != ${expectedPipe}`);
      }
      if (bindings.quic?.status !== "IMPLEMENTED" || bindings.quic?.skeleton !== false) {
        throw new Error("go quic must be IMPLEMENTED and not a skeleton");
      }
      return `${impl.id}: loopback + TLS + ws/wss + QUIC + platform-local binding`;
    });
  }
}

async function runCoreServer(cases, impl, world, allImpls) {
  const stateDir = tempDir(`core-${impl.id}`);
  let server = null;
  try {
    server = startServer(impl, { trustFile: world.trustFile, stateDir });
    await server.ready;
    const endpoint = await server.endpoint();

    await check(cases, `${impl.id}-server.node-client.handshake`, async () => {
      const client = await TransportClient.connect({ endpoint });
      try {
        if (client.hello.impl !== impl.id) throw new Error(`hello impl ${client.hello.impl}`);
        if (client.hello.version?.min !== 0 || client.hello.version?.max !== 0) throw new Error("version mismatch");
      } finally {
        client.close();
      }
    });

    const accepted = makeEnvelope(world.sender, { body: `accepted via ${impl.id}` });
    await check(cases, `${impl.id}-server.node-client.accepted`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "accepted", null);
    });
    await check(cases, `${impl.id}-server.node-client.duplicate`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "duplicate", null);
    });

    const goEnvelope = makeEnvelope(world.sender, { body: `go client via ${impl.id}` });
    const goImpl = allImpls.find((entry) => entry.id === "go");
    const tmpDir = tempDir(`go-client-${impl.id}`);
    try {
      await check(cases, `${impl.id}-server.go-client.accepted`, async () => {
        const result = await goSend(goImpl, endpoint, goEnvelope, tmpDir);
        assertAck(result.ack, goEnvelope.id, "accepted", null);
      });
      await check(cases, `${impl.id}-server.go-client.duplicate`, async () => {
        const result = await goSend(goImpl, endpoint, goEnvelope, tmpDir);
        assertAck(result.ack, goEnvelope.id, "duplicate", null);
      });
    } finally {
      cleanup(tmpDir);
    }

    const spool = await readSpool(impl, stateDir);
    if (spool.length !== 2) throw new Error(`spool count ${spool.length}, want 2`);
    if (!spoolContains(spool, accepted.id) || !spoolContains(spool, goEnvelope.id)) {
      throw new Error("spool is missing an accepted envelope");
    }
    cases.push({ name: `${impl.id}-server.spool.count`, ok: true, detail: "2 records", timeMs: 0 });

    await stopServer(server);
    server = startServer(impl, { trustFile: world.trustFile, stateDir });
    await server.ready;
    const restartedEndpoint = await server.endpoint();
    await check(cases, `${impl.id}-server.restart.dedup-persisted`, async () => {
      assertAck(await nodeSend(restartedEndpoint, accepted), accepted.id, "duplicate", null);
      const after = await readSpool(impl, stateDir);
      if (after.length !== 2) throw new Error(`spool grew after duplicate: ${after.length}`);
    });
  } finally {
    await stopServer(server);
    cleanup(stateDir);
  }
}

async function runSecurityCases(cases, impl, world) {
  const stateDir = tempDir(`security-${impl.id}`);
  let server = null;
  try {
    server = startServer(impl, { trustFile: world.trustFile, stateDir });
    await server.ready;
    const endpoint = await server.endpoint();

    const valid = makeEnvelope(world.sender, { body: "valid chain" });
    await check(cases, `${impl.id}-security.valid-chain.accepted`, async () => {
      assertAck(await nodeSend(endpoint, valid), valid.id, "accepted", null);
    });

    const selfSigned = makeIdentity({
      rik: world.rikA,
      subject: { kind: "session", id: SESSION_ID },
      signCertWithSak: true,
    });
    await check(cases, `${impl.id}-security.self-signed.rejected`, async () => {
      const env = makeEnvelope(selfSigned);
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.sak-equals-rik.rejected`, async () => {
      const equalKeys = makeIdentity({
        rik: world.rikA,
        subject: { kind: "session", id: SESSION_ID },
        sak: {
          privateKey: world.rikA.privateKey,
          publicKey: world.rikA.publicKey,
          publicKeyB64: world.rikA.publicKeyB64,
        },
      });
      const env = makeEnvelope(equalKeys);
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-server.tampered-signature.rejected`, async () => {
      const env = tamperSignature(makeEnvelope(world.sender, { body: `tampered signature via ${impl.id}` }));
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.envelope-body-tampered.rejected`, async () => {
      const env = tamperEnvelopeBody(
        makeEnvelope(world.sender, { body: `body before tamper via ${impl.id}` }),
        (copy) => {
          copy.body = "body changed after signing";
        }
      );
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    const expired = makeIdentity({
      rik: world.rikA,
      subject: { kind: "session", id: SESSION_ID },
      validFrom: new Date(Date.now() - 2 * 3600_000),
      validUntil: new Date(Date.now() - 3600_000),
    });
    await check(cases, `${impl.id}-security.expired-cert.rejected`, async () => {
      const env = makeEnvelope(expired);
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_KEY_EXPIRED");
    });

    const notYetValid = makeIdentity({
      rik: world.rikA,
      subject: { kind: "session", id: SESSION_ID },
      validFrom: new Date(Date.now() + 3600_000),
      validUntil: new Date(Date.now() + 2 * 3600_000),
    });
    await check(cases, `${impl.id}-security.not-yet-valid-cert.rejected`, async () => {
      const env = makeEnvelope(notYetValid);
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_KEY_EXPIRED");
    });

    await check(cases, `${impl.id}-security.cert-body-tampered.rejected`, async () => {
      const tampered = tamperCertBody(world.sender, (cert) => {
        cert.capabilities = ["receive"];
      });
      const env = makeEnvelope(tampered);
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.cert-realm-mismatch.rejected`, async () => {
      const mismatched = makeIdentity({
        rik: world.rikA,
        subject: { kind: "session", id: SESSION_ID },
        certOverrides: { realm: "win-other" },
      });
      const env = makeEnvelope(mismatched);
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.subject-mismatch.rejected`, async () => {
      const env = makeEnvelope(world.sender, {
        from: { ...fromFor(world.sender), id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99" },
      });
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.sig-key-id-mismatch.rejected`, async () => {
      const env = makeEnvelope(world.sender, { from: { ...fromFor(world.sender), key_id: "sak-other" } });
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.key-swap.rejected`, async () => {
      const other = makeIdentity({ rik: makeRik("win-a"), subject: { kind: "session", id: SESSION_ID } });
      const env = makeEnvelope(world.sender, { signer: other });
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.cert-wrong-issuer.rejected`, async () => {
      // The certificate claims the pinned RIK key id but is signed by a
      // different, unpinned RIK: the chain must fail on the signature, not on
      // the key-id comparison.
      const unpinnedRik = makeRik("win-a", "rik-unpinned");
      const wrongIssuer = makeIdentity({
        rik: unpinnedRik,
        subject: { kind: "session", id: SESSION_ID },
        certOverrides: { rik_key_id: world.rikA.keyId },
      });
      const env = makeEnvelope(wrongIssuer, {
        certOverrides: { rik_fingerprint: world.rikA.fingerprint },
      });
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.rik-fingerprint-mismatch.rejected`, async () => {
      const env = makeEnvelope(world.sender, { certOverrides: { rik_fingerprint: `SHA256:${"0".repeat(64)}` } });
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_SIGNATURE");
    });

    await check(cases, `${impl.id}-security.issued-at-skew.rejected`, async () => {
      const env = makeEnvelope(world.sender, {
        issued_at: new Date(Date.now() - 10 * 60 * 1000).toISOString(),
      });
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_CLOCK");
    });

    await check(cases, `${impl.id}-security.envelope-expired.rejected`, async () => {
      const env = makeEnvelope(world.sender, {
        issued_at: new Date(Date.now() - 2000).toISOString(),
        expires_at: new Date(Date.now() - 1000).toISOString(),
      });
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_TTL_EXPIRED");
    });

    await check(cases, `${impl.id}-security.ttl-too-long.rejected`, async () => {
      const env = makeEnvelope(world.sender, {
        expires_at: new Date(Date.now() + 31 * 24 * 3600_000).toISOString(),
      });
      assertAck(await nodeSend(endpoint, env), env.id, "rejected", "E_PROTO");
    });

    const replayBase = makeEnvelope(world.sender, { body: "replay base" });
    await check(cases, `${impl.id}-security.replay-cache.rejected`, async () => {
      assertAck(await nodeSend(endpoint, replayBase), replayBase.id, "accepted", null);
      const replayed = makeEnvelope(world.sender, { nonce: replayBase.nonce, body: "different id same nonce" });
      assertAck(await nodeSend(endpoint, replayed), replayed.id, "rejected", "E_REPLAY");
    });

    await check(cases, `${impl.id}-security.strict-duplicate-key.rejected`, async () => {
      const frame = await rawExchange(endpoint, [
        rawFrameOf('{"type":"hello","v":0,"version":{"min":0,"max":0},"version":{"min":0,"max":0}}'),
      ]);
      assertError(frame, "E_PROTO");
    });

    await check(cases, `${impl.id}-security.strict-nested-duplicate.rejected`, async () => {
      const frame = await rawExchange(endpoint, [
        rawFrameOf('{"type":"hello","v":0,"version":{"min":0,"max":0},"extra":{"a":1,"a":2}}'),
      ]);
      assertError(frame, "E_PROTO");
    });

    await check(cases, `${impl.id}-security.strict-depth.rejected`, async () => {
      let nested = "0";
      for (let i = 0; i < 33; i++) nested = `{"a":${nested}}`;
      const frame = await rawExchange(endpoint, [
        rawFrameOf(`{"type":"hello","v":0,"version":{"min":0,"max":0},"extra":${nested}}`),
      ]);
      assertError(frame, "E_PROTO");
    });

    await check(cases, `${impl.id}-security.strict-nonfinite.rejected`, async () => {
      const frame = await rawExchange(endpoint, [
        rawFrameOf('{"type":"hello","v":0,"version":{"min":0,"max":0},"extra":1e400}'),
      ]);
      assertError(frame, "E_PROTO");
    });

    await check(cases, `${impl.id}-server.oversize-frame`, async () => {
      assertError(await rawExchange(endpoint, [oversizedHeader()]), "E_TOO_LARGE");
    });

    await check(cases, `${impl.id}-server.malformed-json`, async () => {
      const header = Buffer.alloc(4);
      header.writeUInt32BE(3, 0);
      assertError(await rawExchange(endpoint, [header, Buffer.from("not")]), "E_PROTO");
    });

    await check(cases, `${impl.id}-server.version-mismatch`, async () => {
      const hello = encodeFrame({ type: "hello", v: 0, version: { min: 1, max: 1 }, impl: "raw", capabilities: [] });
      assertError(await rawExchange(endpoint, [hello]), "E_VERSION");
    });

    const spool = await readSpool(impl, stateDir);
    if (spool.length !== 2 || !spoolContains(spool, valid.id) || !spoolContains(spool, replayBase.id)) {
      throw new Error(`security spool count ${spool.length}, want the 2 accepted envelopes`);
    }
  } finally {
    await stopServer(server);
    cleanup(stateDir);
  }

  async function checkRevokedTrust(tag, mutateRealm) {
    const revokedDir = tempDir(`revoked-${tag}-${impl.id}`);
    const revokedDocument = trustDocument([world.rikA, world.rikB]);
    mutateRealm(revokedDocument.realms["win-a"]);
    const revokedTrust = path.join(revokedDir, "trust.json");
    fs.writeFileSync(revokedTrust, `${JSON.stringify(revokedDocument, null, 2)}\n`);
    let revokedServer = null;
    try {
      revokedServer = startServer(impl, { trustFile: revokedTrust, stateDir: path.join(revokedDir, "state") });
      await revokedServer.ready;
      await check(cases, `${impl.id}-security.${tag}.rejected`, async () => {
        const env = makeEnvelope(world.sender);
        assertAck(await nodeSend(await revokedServer.endpoint(), env), env.id, "rejected", "E_KEY_REVOKED");
      });
    } finally {
      await stopServer(revokedServer);
      cleanup(revokedDir);
    }
  }

  await checkRevokedTrust("revoked-key", (realm) => {
    realm.revoked_key_ids = [world.sender.keyId];
  });
  await checkRevokedTrust("revoked-rik", (realm) => {
    realm.revoked_key_ids = [world.rikA.keyId];
  });
  await checkRevokedTrust("revoked-sak-pub", (realm) => {
    realm.revoked_sak_pubs = [world.sender.sak.publicKeyB64];
  });

  const durableReplayDir = tempDir(`durable-replay-${impl.id}`);
  let durableServer = null;
  try {
    const durableBase = makeEnvelope(world.sender, { body: "durable replay base" });
    durableServer = startServer(impl, { trustFile: world.trustFile, stateDir: durableReplayDir });
    await durableServer.ready;
    await check(cases, `${impl.id}-security.replay-durable.accepted`, async () => {
      assertAck(await nodeSend(await durableServer.endpoint(), durableBase), durableBase.id, "accepted", null);
    });
    await stopServer(durableServer);
    durableServer = startServer(impl, { trustFile: world.trustFile, stateDir: durableReplayDir });
    await durableServer.ready;
    await check(cases, `${impl.id}-security.replay-durable.rejected`, async () => {
      const replayed = makeEnvelope(world.sender, {
        nonce: durableBase.nonce,
        body: "durable replay copy",
      });
      assertAck(await nodeSend(await durableServer.endpoint(), replayed), replayed.id, "rejected", "E_REPLAY");
      assertAck(await nodeSend(await durableServer.endpoint(), durableBase), durableBase.id, "duplicate", null);
    });
  } finally {
    await stopServer(durableServer);
    cleanup(durableReplayDir);
  }

  const unknownDir = tempDir(`unknown-${impl.id}`);
  const unknownTrust = writeTrustFile(unknownDir, [world.rikB]);
  let unknownServer = null;
  try {
    unknownServer = startServer(impl, { trustFile: unknownTrust, stateDir: path.join(unknownDir, "state") });
    await unknownServer.ready;
    await check(cases, `${impl.id}-security.unknown-realm.rejected`, async () => {
      const env = makeEnvelope(world.sender);
      assertAck(await nodeSend(await unknownServer.endpoint(), env), env.id, "rejected", "E_REALM_UNKNOWN");
    });
  } finally {
    await stopServer(unknownServer);
    cleanup(unknownDir);
  }
}

async function assertConnectionDrops(fn) {
  try {
    await fn();
  } catch {
    return;
  }
  throw new Error("expected the connection to drop");
}

async function runCrashCases(cases, impl, world) {
  const stateDir = tempDir(`crash-${impl.id}`);
  let server = null;
  try {
    const crashEnvelope = makeEnvelope(world.sender, { body: "crash after append" });
    server = startServer(impl, {
      trustFile: world.trustFile,
      stateDir,
      env: { MF_TRANSPORT_CRASH_AFTER_APPEND: "1" },
    });
    await server.ready;
    const endpoint = await server.endpoint();
    await check(cases, `${impl.id}-crash.after-append.exit99`, async () => {
      await assertConnectionDrops(() => nodeSend(endpoint, crashEnvelope));
      const exit = await server.exited;
      if (exit.code !== 99) throw new Error(`server exit ${exit.code}, want 99`);
      const spool = await readSpool(impl, stateDir);
      if (spool.length !== 1 || !spoolContains(spool, crashEnvelope.id)) {
        throw new Error(`journal after crash: ${spool.length} records`);
      }
    });
    server = null;
    server = startServer(impl, { trustFile: world.trustFile, stateDir });
    await server.ready;
    await check(cases, `${impl.id}-crash.after-append.replay-duplicate`, async () => {
      assertAck(await nodeSend(await server.endpoint(), crashEnvelope), crashEnvelope.id, "duplicate", null);
      const spool = await readSpool(impl, stateDir);
      if (spool.length !== 1) throw new Error(`spool grew after replay: ${spool.length}`);
    });
    await stopServer(server);
    server = null;

    const beforeEnvelope = makeEnvelope(world.sender, { body: "crash before append" });
    const beforeDir = tempDir(`crash-before-${impl.id}`);
    try {
      server = startServer(impl, {
        trustFile: world.trustFile,
        stateDir: beforeDir,
        env: { MF_TRANSPORT_CRASH_BEFORE_APPEND: "1" },
      });
      await server.ready;
      const beforeEndpoint = await server.endpoint();
      await check(cases, `${impl.id}-crash.before-append.exit98`, async () => {
        await assertConnectionDrops(() => nodeSend(beforeEndpoint, beforeEnvelope));
        const exit = await server.exited;
        if (exit.code !== 98) throw new Error(`server exit ${exit.code}, want 98`);
        const spool = await readSpool(impl, beforeDir);
        if (spool.length !== 0) throw new Error(`journal after pre-append crash: ${spool.length} records`);
      });
      server = null;
      server = startServer(impl, { trustFile: world.trustFile, stateDir: beforeDir });
      await server.ready;
      await check(cases, `${impl.id}-crash.before-append.retry-accepted`, async () => {
        assertAck(await nodeSend(await server.endpoint(), beforeEnvelope), beforeEnvelope.id, "accepted", null);
        const spool = await readSpool(impl, beforeDir);
        if (spool.length !== 1) throw new Error(`spool after retry: ${spool.length}`);
      });
      await stopServer(server);
      server = null;
    } finally {
      await stopServer(server);
      server = null;
      cleanup(beforeDir);
    }

    const partialDir = tempDir(`crash-tail-${impl.id}`);
    try {
      server = startServer(impl, { trustFile: world.trustFile, stateDir: partialDir });
      await server.ready;
      const partialEnvelope = makeEnvelope(world.sender, { body: "partial tail" });
      assertAck(await nodeSend(await server.endpoint(), partialEnvelope), partialEnvelope.id, "accepted", null);
      await stopServer(server);
      server = null;
      const journalFile = path.join(partialDir, "transport-journal.jsonl");
      fs.appendFileSync(journalFile, '{"partial":');
      server = startServer(impl, { trustFile: world.trustFile, stateDir: partialDir });
      const ready = await server.ready;
      await check(cases, `${impl.id}-crash.partial-tail.recovered`, async () => {
        const recovered = ready.journal?.truncated_bytes ?? 0;
        if (recovered <= 0) throw new Error(`no tail recovery reported: ${JSON.stringify(ready)}`);
        assertAck(await nodeSend(ready.endpoint, partialEnvelope), partialEnvelope.id, "duplicate", null);
        const spool = await readSpool(impl, partialDir);
        if (spool.length !== 1) throw new Error(`spool after tail recovery: ${spool.length}`);
      });
    } finally {
      await stopServer(server);
      cleanup(partialDir);
    }
  } finally {
    await stopServer(server);
    cleanup(stateDir);
  }
}

async function runOutboxCases(cases, impl, world) {
  const serverDir = tempDir(`outbox-server-${impl.id}`);
  const clientDir = tempDir(`outbox-client-${impl.id}`);
  let server = null;
  try {
    server = startServer(impl, { trustFile: world.trustFile, stateDir: serverDir });
    await server.ready;
    const endpoint = await server.endpoint();

    const envelope = makeEnvelope(world.sender, { body: `outbox accepted ${impl.id}` });
    const envelopeFile = writeJsonFile(clientDir, "envelope.json", envelope);
    await check(cases, `${impl.id}-outbox.deliver.accepted`, async () => {
      const result = await runCli(impl, [
        "transport-deliver", "--endpoint", endpoint, "--envelope-file", envelopeFile,
        "--state-dir", clientDir, "--max-attempts", "2", "--backoff-ms", "10",
      ]);
      const json = outboxRecord(result);
      if (result.code !== 0 || json.state !== "accepted" || json.attempts !== 1) {
        throw new Error(`deliver: ${result.code} ${JSON.stringify(json)}`);
      }
      const spool = await readSpool(impl, serverDir);
      if (spool.length !== 1) throw new Error(`spool ${spool.length}, want 1`);
    });
    await check(cases, `${impl.id}-outbox.deliver.idempotent-resume`, async () => {
      const result = await runCli(impl, [
        "transport-deliver", "--endpoint", endpoint, "--envelope-file", envelopeFile,
        "--state-dir", clientDir, "--max-attempts", "2", "--backoff-ms", "10",
      ]);
      const json = outboxRecord(result);
      if (json.state !== "accepted" || json.attempts !== 1) {
        throw new Error(`resume changed the terminal record: ${JSON.stringify(json)}`);
      }
      const spool = await readSpool(impl, serverDir);
      if (spool.length !== 1) throw new Error(`spool ${spool.length}, want 1`);
    });

    const rejectedEnvelope = tamperSignature(makeEnvelope(world.sender, { body: `outbox rejected ${impl.id}` }));
    const rejectedFile = writeJsonFile(clientDir, "rejected.json", rejectedEnvelope);
    await check(cases, `${impl.id}-outbox.deliver.rejected`, async () => {
      const result = await runCli(impl, [
        "transport-deliver", "--endpoint", endpoint, "--envelope-file", rejectedFile,
        "--state-dir", clientDir, "--max-attempts", "2", "--backoff-ms", "10",
      ]);
      const json = outboxRecord(result);
      if (result.code !== 2 || json.state !== "rejected" || json.last_ack_code !== "E_SIGNATURE") {
        throw new Error(`rejected deliver: ${result.code} ${JSON.stringify(json)}`);
      }
      const spool = await readSpool(impl, serverDir);
      if (spool.length !== 1) throw new Error(`rejected envelope was journaled: ${spool.length}`);
    });

    await stopServer(server);
    server = null;

    const crashDir = tempDir(`outbox-crash-${impl.id}`);
    const crashState = tempDir(`outbox-crash-client-${impl.id}`);
    try {
      const crashEnvelope = makeEnvelope(world.sender, { body: `outbox crash ${impl.id}` });
      const crashFile = writeJsonFile(crashState, "envelope.json", crashEnvelope);
      server = startServer(impl, {
        trustFile: world.trustFile,
        stateDir: crashDir,
        env: { MF_TRANSPORT_CRASH_AFTER_APPEND: "1" },
      });
      await server.ready;
      const crashEndpoint = await server.endpoint();
      await check(cases, `${impl.id}-outbox.retry-after-append-crash`, async () => {
        const first = await runCli(impl, [
          "transport-deliver", "--endpoint", crashEndpoint, "--envelope-file", crashFile,
          "--state-dir", crashState, "--max-attempts", "1", "--backoff-ms", "10",
        ]);
        const firstJson = outboxRecord(first);
        if (firstJson.state !== "pending") {
          throw new Error(`first attempt state ${firstJson.state}, want pending`);
        }
        await server.exited;
        server = null;
        server = startServer(impl, { trustFile: world.trustFile, stateDir: crashDir });
        await server.ready;
        const second = await runCli(impl, [
          "transport-deliver", "--endpoint", await server.endpoint(), "--envelope-file", crashFile,
          "--state-dir", crashState, "--max-attempts", "3", "--backoff-ms", "10",
        ]);
        const secondJson = outboxRecord(second);
        if (second.code !== 0 || secondJson.state !== "duplicate" || secondJson.attempts !== 2) {
          throw new Error(`resume after append crash: ${second.code} ${JSON.stringify(secondJson)}`);
        }
        const spool = await readSpool(impl, crashDir);
        if (spool.length !== 1) throw new Error(`spool after append crash: ${spool.length}`);
      });
      await stopServer(server);
      server = null;
    } finally {
      await stopServer(server);
      server = null;
      cleanup(crashDir);
      cleanup(crashState);
    }
  } finally {
    await stopServer(server);
    cleanup(serverDir);
    cleanup(clientDir);
  }
}

async function runReceiptCases(cases, impl, world) {
  const serverDir = tempDir(`receipt-server-${impl.id}`);
  const clientDir = tempDir(`receipt-client-${impl.id}`);
  let server = null;
  try {
    server = startServer(impl, { trustFile: world.trustFile, stateDir: serverDir });
    await server.ready;
    const endpoint = await server.endpoint();

    async function deliverEnvelope(tag) {
      const envelope = makeEnvelope(world.sender, { body: `receipt ${tag} ${impl.id}` });
      const file = writeJsonFile(clientDir, `envelope-${uuidv7()}.json`, envelope);
      const result = await runCli(impl, [
        "transport-deliver", "--endpoint", endpoint, "--envelope-file", file,
        "--state-dir", clientDir, "--max-attempts", "2", "--backoff-ms", "10",
      ]);
      const json = outboxRecord(result);
      if (result.code !== 0 || json.state !== "accepted") {
        throw new Error(`deliver for receipt failed: ${result.code} ${JSON.stringify(json)}`);
      }
      return envelope;
    }

    const envelope = await deliverEnvelope("monotonic");
    const delivered = makeReceipt({ identity: world.receiver, original: envelope, state: "delivered" });
    const deliveredFile = writeJsonFile(clientDir, `receipt-delivered-${uuidv7()}.json`, delivered);
    await check(cases, `${impl.id}-receipt.accepted-to-delivered`, async () => {
      const result = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", deliveredFile,
      ]);
      const json = outboxRecord(result);
      if (result.code !== 0 || json.state !== "delivered" || json.previous !== "accepted") {
        throw new Error(`delivered receipt: ${result.code} ${JSON.stringify(json)}`);
      }
    });
    await check(cases, `${impl.id}-receipt.duplicate-noop`, async () => {
      const result = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", deliveredFile,
      ]);
      const json = outboxRecord(result);
      if (result.code !== 0 || json.duplicate !== true || json.state !== "delivered") {
        throw new Error(`duplicate receipt: ${result.code} ${JSON.stringify(json)}`);
      }
    });
    const consumed = makeReceipt({ identity: world.receiver, original: envelope, state: "consumed" });
    const consumedFile = writeJsonFile(clientDir, `receipt-consumed-${uuidv7()}.json`, consumed);
    await check(cases, `${impl.id}-receipt.delivered-to-consumed`, async () => {
      const result = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", consumedFile,
      ]);
      const json = outboxRecord(result);
      if (result.code !== 0 || json.state !== "consumed" || json.terminal !== true) {
        throw new Error(`consumed receipt: ${result.code} ${JSON.stringify(json)}`);
      }
    });
    await check(cases, `${impl.id}-receipt.terminal-backwards.rejected`, async () => {
      const backwards = makeReceipt({ identity: world.receiver, original: envelope, state: "delivered" });
      const file = writeJsonFile(clientDir, `receipt-backwards-${uuidv7()}.json`, backwards);
      const result = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", file,
      ]);
      if (result.code !== 2) throw new Error(`backwards receipt exit ${result.code}`);
      const state = await runCli(impl, ["transport-receipt-state", "--state-dir", clientDir, "--msg-id", envelope.id]);
      if (state.code !== 0 || state.json?.state?.state !== "consumed") {
        throw new Error(`state changed after backwards receipt: ${JSON.stringify(state.json)}`);
      }
    });
    await check(cases, `${impl.id}-receipt.signature-failure.no-update`, async () => {
      const tampered = tamperSignature(makeReceipt({ identity: world.receiver, original: envelope, state: "delivered" }));
      const file = writeJsonFile(clientDir, `receipt-tampered-${uuidv7()}.json`, tampered);
      const result = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", file,
      ]);
      if (result.code !== 2) throw new Error(`tampered receipt exit ${result.code}`);
      const state = await runCli(impl, ["transport-receipt-state", "--state-dir", clientDir, "--msg-id", envelope.id]);
      if (state.json?.state?.state !== "consumed") throw new Error("tampered receipt changed state");
    });

    const envelopeB = await deliverEnvelope("failed");
    const failed = makeReceipt({
      identity: world.receiver,
      original: envelopeB,
      state: "failed",
      code: "E_DELIVERY_FAILED",
    });
    const failedFile = writeJsonFile(clientDir, `receipt-failed-${uuidv7()}.json`, failed);
    await check(cases, `${impl.id}-receipt.terminal-failed`, async () => {
      const result = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", failedFile,
      ]);
      const json = outboxRecord(result);
      if (result.code !== 0 || json.state !== "failed" || json.terminal !== true) {
        throw new Error(`failed receipt: ${result.code} ${JSON.stringify(json)}`);
      }
      const consumedAfter = makeReceipt({ identity: world.receiver, original: envelopeB, state: "consumed" });
      const file = writeJsonFile(clientDir, `receipt-after-failed-${uuidv7()}.json`, consumedAfter);
      const after = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", file,
      ]);
      if (after.code !== 2) throw new Error("failed state accepted a later transition");
    });

    const envelopeC = await deliverEnvelope("expired");
    const expired = makeReceipt({
      identity: world.receiver,
      original: envelopeC,
      state: "expired",
      code: "E_TTL_EXPIRED",
    });
    const expiredFile = writeJsonFile(clientDir, `receipt-expired-${uuidv7()}.json`, expired);
    await check(cases, `${impl.id}-receipt.expired`, async () => {
      const result = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", expiredFile,
      ]);
      const json = outboxRecord(result);
      if (result.code !== 0 || json.state !== "expired") {
        throw new Error(`expired receipt: ${result.code} ${JSON.stringify(json)}`);
      }
    });

    const envelopeD = await deliverEnvelope("reply-to");
    const wrongReply = makeReceipt({
      identity: world.receiver,
      original: envelopeD,
      state: "delivered",
      overrides: { reply_to: uuidv7() },
    });
    const wrongFile = writeJsonFile(clientDir, `receipt-wrong-reply-${uuidv7()}.json`, wrongReply);
    await check(cases, `${impl.id}-receipt.reply-to-mismatch.rejected`, async () => {
      const result = await runCli(impl, [
        "transport-receipt-apply", "--state-dir", clientDir, "--trust", world.trustFile,
        "--receipt-file", wrongFile,
      ]);
      if (result.code !== 2) throw new Error(`wrong reply_to exit ${result.code}`);
    });
  } finally {
    await stopServer(server);
    cleanup(serverDir);
    cleanup(clientDir);
  }
}

async function runJcsFloatCase(cases, impl, world) {
  const stateDir = tempDir(`jcs-${impl.id}`);
  let server = null;
  try {
    server = startServer(impl, { trustFile: world.trustFile, stateDir });
    await server.ready;
    const endpoint = await server.endpoint();
    await check(cases, `${impl.id}-jcs.float-boundaries.accepted`, async () => {
      const envelope = makeEnvelope(world.sender, {
        body: "JCS float edge cases",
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
      assertAck(await nodeSend(endpoint, envelope), envelope.id, "accepted", null);
    });
  } finally {
    await stopServer(server);
    cleanup(stateDir);
  }
}

function uniquePipeName(tag) {
  return `mf-l3-${tag}-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
}

function assertFailClosed(result) {
  const text = `${result.stdout}\n${result.stderr}\n${JSON.stringify(result.json ?? {})}`;
  if (result.code === 0) throw new Error(`expected fail-closed, got exit 0: ${text}`);
  if (!/NOT_IMPLEMENTED/i.test(text)) throw new Error(`expected NOT_IMPLEMENTED, got: ${text}`);
}

// Go now implements quic://; a non-loopback host must still be refused by the
// endpoint grammar (the old NOT_IMPLEMENTED assertion would hide a regression).
function assertQuicLoopbackRefused(result) {
  const text = `${result.stdout}\n${result.stderr}\n${JSON.stringify(result.json ?? {})}`;
  if (result.code === 0) throw new Error(`expected loopback refusal, got exit 0: ${text}`);
  if (!/127\.0\.0\.1|loopback/i.test(text)) throw new Error(`expected loopback refusal, got: ${text}`);
}

async function runNamedPipeGroup(cases, impl, world, goImpl) {
  if (process.platform !== "win32") return;
  const name = uniquePipeName(impl.id);
  const endpoint = `pipe://${name}`;
  const stateDir = tempDir(`pipe-${impl.id}`);
  let server = null;
  try {
    server = startServer(impl, { trustFile: world.trustFile, stateDir, listen: endpoint });
    await server.ready;

    await check(cases, `${impl.id}-server.pipe.node-client.handshake`, async () => {
      const client = await TransportClient.connect({ endpoint });
      try {
        if (client.hello.impl !== impl.id) throw new Error(`hello impl ${client.hello.impl}`);
      } finally {
        client.close();
      }
    });

    const accepted = makeEnvelope(world.sender, { body: `pipe accepted ${impl.id}` });
    await check(cases, `${impl.id}-server.pipe.node-client.accepted`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "accepted", null);
    });
    await check(cases, `${impl.id}-server.pipe.node-client.duplicate`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "duplicate", null);
    });

    const goEnvelope = makeEnvelope(world.sender, { body: `pipe go client ${impl.id}` });
    const envDir = tempDir(`pipe-env-${impl.id}`);
    try {
      await check(cases, `${impl.id}-server.pipe.go-client.accepted`, async () => {
        const result = await goSend(goImpl, endpoint, goEnvelope, envDir);
        assertAck(result.ack, goEnvelope.id, "accepted", null);
      });
      await check(cases, `${impl.id}-server.pipe.go-client.duplicate`, async () => {
        const result = await goSend(goImpl, endpoint, goEnvelope, envDir);
        assertAck(result.ack, goEnvelope.id, "duplicate", null);
      });
    } finally {
      cleanup(envDir);
    }

    const spool = await readSpool(impl, stateDir);
    if (spool.length !== 2 || !spoolContains(spool, accepted.id) || !spoolContains(spool, goEnvelope.id)) {
      throw new Error(`pipe spool count ${spool.length}, want 2`);
    }
    cases.push({ name: `${impl.id}-server.pipe.spool.count`, ok: true, detail: "2 records", timeMs: 0 });

    await check(cases, `${impl.id}-server.pipe.version-mismatch`, async () => {
      try {
        await TransportClient.connect({ endpoint, version: { min: 1, max: 1 } });
        throw new Error("version mismatch handshake unexpectedly succeeded");
      } catch (err) {
        if (err.code !== "E_VERSION") throw new Error(`expected E_VERSION, got ${err.code}: ${err.message}`);
      }
    });

    await stopServer(server);
    server = startServer(impl, { trustFile: world.trustFile, stateDir, listen: endpoint });
    await server.ready;
    await check(cases, `${impl.id}-server.pipe.restart.dedup-persisted`, async () => {
      assertAck(await nodeSend(endpoint, accepted), accepted.id, "duplicate", null);
      const after = await readSpool(impl, stateDir);
      if (after.length !== 2) throw new Error(`pipe spool grew after duplicate: ${after.length}`);
    });
  } finally {
    await stopServer(server);
    cleanup(stateDir);
  }
}

async function runUnixGroup(cases, goImpl, world) {
  const dir = tempDir("unix");
  const socketPath = path.join(dir, "l3.sock");
  const endpoint = `unix://${socketPath.replace(/\\/g, "/")}`;
  const stateDir = path.join(dir, "state");
  let server = null;
  try {
    server = startServer(goImpl, { trustFile: world.trustFile, stateDir, listen: endpoint });
    await server.ready;
    const accepted = makeEnvelope(world.sender, { body: "unix accepted" });
    const envDir = tempDir("unix-env");
    try {
      await check(cases, "unix.go-server.go-client.accepted", async () => {
        const result = await goSend(goImpl, endpoint, accepted, envDir);
        assertAck(result.ack, accepted.id, "accepted", null);
      });
      await check(cases, "unix.go-server.go-client.duplicate", async () => {
        const result = await goSend(goImpl, endpoint, accepted, envDir);
        assertAck(result.ack, accepted.id, "duplicate", null);
      });
    } finally {
      cleanup(envDir);
    }
  } finally {
    await stopServer(server);
    cleanup(dir);
  }
}

function assertTlsRejected(result, label) {
  const text = `${result.stdout}\n${result.stderr}\n${JSON.stringify(result.json ?? {})}`;
  if (result.code === 0) throw new Error(`${label}: expected failure, got exit 0: ${text}`);
  if (!/E_TLS|UNABLE_TO_VERIFY|CERT_HAS_EXPIRED|ALTNAME|handshake failed|certificate/i.test(text)) {
    throw new Error(`${label}: expected a TLS trust failure, got: ${text}`);
  }
}

function maxDefaultEnvelope(identity) {
  // Default profile (protocol-v0.md §5.7): body <= 64 KiB and envelope <= 256 KiB.
  // The 1 MiB frame codec bound is larger than the admission limits, so a frame-
  // sized envelope is rejected before admission and is not a valid accept case.
  const body = "x".repeat(MAX_BODY_BYTES);
  const envelope = makeEnvelope(identity, { body });
  const envelopeBytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");
  const frameBytes = encodeFrame({ type: "envelope", v: 0, stream_id: 0, envelope }).length;
  if (envelopeBytes > MAX_ENVELOPE_BYTES) {
    throw new Error(`large envelope is ${envelopeBytes} bytes, over the ${MAX_ENVELOPE_BYTES} envelope limit`);
  }
  if (frameBytes > MAX_FRAME_BYTES) {
    throw new Error(`large envelope is ${frameBytes} bytes, over the ${MAX_FRAME_BYTES} frame limit`);
  }
  return { envelope, frameBytes, envelopeBytes, bodyBytes: Buffer.byteLength(body, "utf8") };
}

async function runQuicFailClosed(cases, impls, world) {
  const envelopeDir = tempDir("quic-env");
  const envelopeFile = writeJsonFile(envelopeDir, "envelope.json", makeEnvelope(world.sender));
  try {
    for (const impl of impls) {
      // Node has no QUIC stack and must fail closed with NOT_IMPLEMENTED. Go
      // implements QUIC now, so its negative case is the loopback-only endpoint
      // grammar: a public/wildcard host is refused instead of silently bound.
      const assertRefused = impl.id === "node" ? assertFailClosed : assertQuicLoopbackRefused;
      await check(cases, `quic.${impl.id}.serve`, async () => {
        const stateDir = tempDir(`quic-${impl.id}-serve`);
        try {
          const result = await runCli(impl, [
            "transport-serve", "--listen", "quic://example", "--trust", world.trustFile,
            "--state-dir", stateDir,
          ]);
          assertRefused(result);
        } finally {
          cleanup(stateDir);
        }
      });
      await check(cases, `quic.${impl.id}.send`, async () => {
        const result = await runCli(impl, [
          "transport-send", "--endpoint", "quic://example", "--envelope-file", envelopeFile,
        ]);
        assertRefused(result);
      });
    }
  } finally {
    cleanup(envelopeDir);
  }
}

async function runTlsWssCases(cases, impls, world, goImpl) {
  const tls = world.tls;
  const envDir = tempDir("tls-env");
  const schemes = [
    { scheme: "tls", listen: "tls://127.0.0.1:0", binding: "loopback-tls", secure: true },
    { scheme: "wss", listen: "wss://127.0.0.1:0/mf", binding: "wss", secure: true },
    { scheme: "ws", listen: "ws://127.0.0.1:0/mf", binding: "ws", secure: false },
  ];
  try {
    for (const impl of impls) {
      for (const { scheme, listen, binding, secure } of schemes) {
        const stateDir = tempDir(`${scheme}-${impl.id}`);
        const extraArgs = secure ? ["--tls-cert", tls.certFile, "--tls-key", tls.keyFile] : [];
        const server = startServer(impl, { trustFile: world.trustFile, stateDir, listen, extraArgs });
        try {
          const ready = await server.ready;
          const endpoint = ready.endpoint;
          const clientArgs = secure ? { caFile: tls.caFile } : {};

          await check(cases, `${scheme}.${impl.id}.ready`, async () => {
            if (ready.binding !== binding) throw new Error(`binding ${ready.binding} != ${binding}`);
            if (secure) {
              if (ready.tls?.active !== true) throw new Error("ready line has no active TLS facts");
              if (!/^SHA256:[0-9a-f]{64}$/.test(ready.tls.cert_fingerprint ?? "")) {
                throw new Error(`bad certificate fingerprint: ${ready.tls.cert_fingerprint}`);
              }
              if (ready.tls.cert_issuer_cn !== world.tls.ca.commonName) {
                throw new Error(`issuer ${ready.tls.cert_issuer_cn} != ${world.tls.ca.commonName}`);
              }
            } else if (ready.tls?.active !== false) {
              throw new Error("plaintext ready line claims TLS");
            }
            return `${ready.binding}${secure ? " " + ready.tls.cert_fingerprint.slice(0, 15) : " tls-off"}`;
          });

          await check(cases, `${scheme}.${impl.id}.node-client.accepted`, async () => {
            const envelope = makeEnvelope(world.sender, { body: `${scheme} node ${impl.id}` });
            const client = await TransportClient.connect({ endpoint, ...clientArgs });
            try {
              if (client.binding !== binding) throw new Error(`client binding ${client.binding}`);
              if (secure) {
                if (client.tlsInfo.active !== true || client.tlsInfo.authorized !== true) {
                  throw new Error(`client TLS info: ${JSON.stringify(client.tlsInfo)}`);
                }
                if (!/^TLSv1\.[23]$/.test(client.tlsInfo.protocol ?? "")) {
                  throw new Error(`unexpected TLS protocol ${client.tlsInfo.protocol}`);
                }
              }
              const ack = await client.sendEnvelope(envelope);
              assertAck(ack, envelope.id, "accepted", null);
              const duplicate = await client.sendEnvelope(envelope);
              assertAck(duplicate, envelope.id, "duplicate", null);
              const transport = client.hello.transport;
              if (transport?.binding !== binding) throw new Error(`hello.transport ${JSON.stringify(transport)}`);
              if (secure && transport?.tls?.active !== true) throw new Error("hello has no active TLS facts");
              return secure ? transport.tls.protocol : "tls-off";
            } finally {
              client.close();
            }
          });

          await check(cases, `${scheme}.${impl.id}.go-client.accepted`, async () => {
            const envelope = makeEnvelope(world.sender, { body: `${scheme} go ${impl.id}` });
            const extra = secure ? ["--tls-ca", tls.caFile] : [];
            const result = await goSend(goImpl, endpoint, envelope, envDir, extra);
            assertAck(result.ack, envelope.id, "accepted", null);
            if (secure && result.tls?.active !== true) throw new Error("Go client did not report TLS");
          });

          if (secure) {
            await check(cases, `${scheme}.${impl.id}.node-client.wrong-ca`, async () => {
              await assert.rejects(
                TransportClient.connect({ endpoint, caFile: world.tls.otherCaFile }),
                (err) => err.code === "E_TLS"
              );
            });
            await check(cases, `${scheme}.${impl.id}.node-client.hostname-mismatch`, async () => {
              await assert.rejects(
                TransportClient.connect({ endpoint, caFile: tls.caFile, serverName: "wrong.example" }),
                (err) => err.code === "E_TLS"
              );
            });
            await check(cases, `${scheme}.${impl.id}.node-client.missing-ca`, async () => {
              await assert.rejects(
                TransportClient.connect({ endpoint }),
                (err) => err.code === "E_TLS_CONFIG"
              );
            });
            await check(cases, `${scheme}.${impl.id}.go-client.wrong-ca`, async () => {
              const envelope = makeEnvelope(world.sender, { body: "wrong ca" });
              const file = path.join(envDir, `wrong-ca-${uuidv7()}.json`);
              fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
              const result = await runCli(goImpl, [
                "transport-send", "--endpoint", endpoint, "--envelope-file", file,
                "--tls-ca", world.tls.otherCaFile,
              ]);
              assertTlsRejected(result, `${scheme}.${impl.id}.go-client.wrong-ca`);
            });
            await check(cases, `${scheme}.${impl.id}.go-client.hostname-mismatch`, async () => {
              const envelope = makeEnvelope(world.sender, { body: "wrong host" });
              const file = path.join(envDir, `wrong-host-${uuidv7()}.json`);
              fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
              const result = await runCli(goImpl, [
                "transport-send", "--endpoint", endpoint, "--envelope-file", file,
                "--tls-ca", tls.caFile, "--tls-server-name", "wrong.example",
              ]);
              assertTlsRejected(result, `${scheme}.${impl.id}.go-client.hostname-mismatch`);
            });
          }
        } finally {
          await stopServer(server);
          cleanup(stateDir);
        }
      }

      // Largest default-profile envelope body over WSS (body <= 64 KiB, envelope <= 256 KiB).
      const largeStateDir = tempDir(`wss-large-${impl.id}`);
      const largeServer = startServer(impl, {
        trustFile: world.trustFile,
        stateDir: largeStateDir,
        listen: "wss://127.0.0.1:0/mf",
        extraArgs: ["--tls-cert", tls.certFile, "--tls-key", tls.keyFile],
      });
      try {
        const ready = await largeServer.ready;
        await check(cases, `wss.${impl.id}.max-default-envelope`, async () => {
          const { envelope, frameBytes, envelopeBytes, bodyBytes } = maxDefaultEnvelope(world.sender);
          const ack = await nodeSend(ready.endpoint, envelope, { caFile: tls.caFile });
          assertAck(ack, envelope.id, "accepted", null);
          return `${frameBytes} B frame / ${envelopeBytes} B envelope / ${bodyBytes} B body`;
        });
      } finally {
        await stopServer(largeServer);
        cleanup(largeStateDir);
      }

      // Expired server certificate: both clients must reject it.
      const expiredStateDir = tempDir(`wss-expired-${impl.id}`);
      const expiredServer = startServer(impl, {
        trustFile: world.trustFile,
        stateDir: expiredStateDir,
        listen: "wss://127.0.0.1:0/mf",
        extraArgs: [
          "--tls-cert", world.tls.expired.certFile,
          "--tls-key", world.tls.expired.keyFile,
        ],
      });
      try {
        const ready = await expiredServer.ready;
        await check(cases, `wss.${impl.id}.node-client.expired-cert`, async () => {
          await assert.rejects(
            TransportClient.connect({ endpoint: ready.endpoint, caFile: world.tls.expired.caFile }),
            (err) => err.code === "E_TLS"
          );
        });
        await check(cases, `wss.${impl.id}.go-client.expired-cert`, async () => {
          const envelope = makeEnvelope(world.sender, { body: "expired" });
          const file = path.join(envDir, `expired-${uuidv7()}.json`);
          fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
          const result = await runCli(goImpl, [
            "transport-send", "--endpoint", ready.endpoint, "--envelope-file", file,
            "--tls-ca", world.tls.expired.caFile,
          ]);
          assertTlsRejected(result, `wss.${impl.id}.go-client.expired-cert`);
        });
      } finally {
        await stopServer(expiredServer);
        cleanup(expiredStateDir);
      }

      if (process.platform === "win32") {
        await check(cases, `tls.${impl.id}.pipe-not-defined`, async () => {
          const stateDir = tempDir(`tls-pipe-${impl.id}`);
          try {
            const result = await runCli(impl, [
              "transport-serve", "--listen", `pipe://${uniquePipeName(`tls-${impl.id}`)}`,
              "--trust", world.trustFile, "--state-dir", stateDir, "--tls",
              "--tls-cert", tls.certFile, "--tls-key", tls.keyFile,
            ]);
            const text = `${result.stdout}\n${result.stderr}`;
            if (result.code === 0) throw new Error(`expected failure, got exit 0: ${text}`);
            if (!/TLS is not defined over pipe|E_UNSUPPORTED/i.test(text)) {
              throw new Error(`unexpected pipe+TLS failure: ${text}`);
            }
          } finally {
            cleanup(stateDir);
          }
        });
      }
    }
  } finally {
    cleanup(envDir);
  }
}

async function runMTLSCases(cases, impls, world, goImpl) {
  const tls = world.tls;
  const mtls = tls.mtls;
  const envDir = tempDir("mtls-env");
  const schemes = [
    { scheme: "tls", listen: "tls://127.0.0.1:0" },
    { scheme: "wss", listen: "wss://127.0.0.1:0/mf" },
  ];
  try {
    for (const impl of impls) {
      for (const { scheme, listen } of schemes) {
        const stateDir = tempDir(`mtls-${scheme}-${impl.id}`);
        const server = startServer(impl, {
          trustFile: world.trustFile,
          stateDir,
          listen,
          extraArgs: [
            "--tls-cert", tls.certFile,
            "--tls-key", tls.keyFile,
            "--tls-client-ca", mtls.caFile,
          ],
        });
        try {
          const ready = await server.ready;
          const endpoint = ready.endpoint;

          await check(cases, `mtls.${impl.id}.${scheme}.ready`, async () => {
            if (ready.tls?.active !== true) throw new Error("mTLS ready line has no TLS facts");
            if (ready.tls.client_cert_required !== true) {
              throw new Error(`client_cert_required ${ready.tls.client_cert_required} != true`);
            }
            if (ready.tls.client_ca_count !== 1) {
              throw new Error(`client_ca_count ${ready.tls.client_ca_count} != 1`);
            }
            return `${ready.binding} mTLS on`;
          });

          await check(cases, `mtls.${impl.id}.${scheme}.node-client.accepted`, async () => {
            const envelope = makeEnvelope(world.sender, { body: `mTLS node ${impl.id} ${scheme}` });
            const client = await TransportClient.connect({
              endpoint,
              caFile: tls.caFile,
              clientCertFile: mtls.valid.certFile,
              clientKeyFile: mtls.valid.keyFile,
            });
            try {
              assertAck(await client.sendEnvelope(envelope), envelope.id, "accepted", null);
              const serverTLS = client.hello.transport?.tls;
              if (serverTLS?.authorized !== true) throw new Error("server did not authorize the client certificate");
              if (serverTLS?.peer_subject_cn !== mtls.validCn) {
                throw new Error(`server peer CN ${serverTLS?.peer_subject_cn} != ${mtls.validCn}`);
              }
              if (client.tlsInfo.client_cert_subject_cn !== mtls.validCn) {
                throw new Error(`client cert CN ${client.tlsInfo.client_cert_subject_cn} != ${mtls.validCn}`);
              }
              return `${mtls.validCn} authorized`;
            } finally {
              client.close();
            }
          });

          await check(cases, `mtls.${impl.id}.${scheme}.go-client.accepted`, async () => {
            const envelope = makeEnvelope(world.sender, { body: `mTLS go ${impl.id} ${scheme}` });
            const result = await goSend(goImpl, endpoint, envelope, envDir, [
              "--tls-ca", tls.caFile,
              "--tls-client-cert", mtls.valid.certFile,
              "--tls-client-key", mtls.valid.keyFile,
            ]);
            assertAck(result.ack, envelope.id, "accepted", null);
            const serverTLS = result.hello?.transport?.tls;
            if (serverTLS?.authorized !== true) throw new Error("Go client: server did not authorize the client certificate");
            if (serverTLS?.peer_subject_cn !== mtls.validCn) {
              throw new Error(`Go client: server peer CN ${serverTLS?.peer_subject_cn} != ${mtls.validCn}`);
            }
            if (result.tls?.client_cert_subject_cn !== mtls.validCn) {
              throw new Error(`Go client: local cert CN ${result.tls?.client_cert_subject_cn} != ${mtls.validCn}`);
            }
          });

          const negatives = [
            { name: "no-cert", cert: null, key: null },
            { name: "unknown-ca", cert: mtls.unknown.certFile, key: mtls.unknown.keyFile },
            { name: "expired", cert: mtls.expired.certFile, key: mtls.expired.keyFile },
            { name: "self-signed", cert: mtls.selfSigned.certFile, key: mtls.selfSigned.keyFile },
          ];
          for (const negative of negatives) {
            await check(cases, `mtls.${impl.id}.${scheme}.node-client.${negative.name}`, async () => {
              await assert.rejects(
                TransportClient.connect({
                  endpoint,
                  caFile: tls.caFile,
                  clientCertFile: negative.cert,
                  clientKeyFile: negative.key,
                }),
                (err) => err.code === "E_TLS"
              );
            });
            await check(cases, `mtls.${impl.id}.${scheme}.go-client.${negative.name}`, async () => {
              const args = [
                "transport-send", "--endpoint", endpoint, "--handshake-only",
                "--tls-ca", tls.caFile,
              ];
              if (negative.cert) args.push("--tls-client-cert", negative.cert, "--tls-client-key", negative.key);
              const result = await runCli(goImpl, args);
              assertTlsRejected(result, `mtls.${impl.id}.${scheme}.go-client.${negative.name}`);
            });
          }
        } finally {
          await stopServer(server);
          cleanup(stateDir);
        }
      }
    }
  } finally {
    cleanup(envDir);
  }
}

async function runCrossImpl(cases, world, nodeImpl, goImpl) {
  const nodeDir = tempDir("cross-node");
  const goDir = tempDir("cross-go");
  const envDir = tempDir("cross-env");
  const nodeServer = startServer(nodeImpl, { trustFile: world.trustFile, stateDir: nodeDir });
  const goServer = startServer(goImpl, { trustFile: world.trustFile, stateDir: goDir });
  try {
    await Promise.all([nodeServer.ready, goServer.ready]);
    await check(cases, "cross-impl.same-envelope", async () => {
      const envelope = makeEnvelope(world.sender, { body: "same envelope for node and go" });
      assertAck(await nodeSend(await nodeServer.endpoint(), envelope), envelope.id, "accepted", null);
      const result = await goSend(goImpl, await goServer.endpoint(), envelope, envDir);
      assertAck(result.ack, envelope.id, "accepted", null);
    });
  } finally {
    await stopServer(nodeServer);
    await stopServer(goServer);
    cleanup(nodeDir);
    cleanup(goDir);
    cleanup(envDir);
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

  const worldDir = tempDir("world");
  const world = {
    rikA: makeRik("win-a", "rik-win-a-l3"),
    rikB: makeRik("wsl-b", "rik-wsl-b-l3"),
  };
  world.sender = makeIdentity({
    rik: world.rikA,
    subject: { kind: "session", id: SESSION_ID },
    validFrom: new Date(Date.now() - 3600_000),
    validUntil: new Date(Date.now() + 30 * 24 * 3600_000),
  });
  world.receiver = makeIdentity({
    rik: world.rikB,
    subject: { kind: "session", id: RECEIVER_SESSION_ID },
    validFrom: new Date(Date.now() - 3600_000),
    validUntil: new Date(Date.now() + 30 * 24 * 3600_000),
  });
  world.trustFile = writeTrustFile(worldDir, [world.rikA, world.rikB]);
  const expiredCa = makeTestCa({ commonName: "expired-ca" });
  const tlsRoot = path.join(worldDir, "tls");
  world.tls = writeTlsMaterial(tlsRoot, { ca: makeTestCa(), prefix: "good" });
  world.tls.otherCaFile = writeTlsMaterial(tlsRoot, {
    ca: makeTestCa({ commonName: "other-ca" }),
    prefix: "other",
  }).caFile;
  world.tls.expired = writeTlsMaterial(tlsRoot, {
    ca: expiredCa,
    server: issueServerCert(expiredCa, {
      notBefore: new Date(Date.now() - 96 * 3600_000),
      notAfter: new Date(Date.now() - 48 * 3600_000),
    }),
    prefix: "expired",
  });

  // mTLS first slice: a dedicated client CA and four client identities. The
  // "unknown CA" identity is signed by a different key carrying the trusted
  // CA's distinguished name, so a client that filters on the server's
  // acceptable-CA list still offers it and the server must verify and reject it.
  const clientCa = makeTestCa({ commonName: "mf-l3-client-ca" });
  const forgedClientCa = makeTestCa({ commonName: "mf-l3-client-ca" });
  const clientCaFile = path.join(tlsRoot, "client-ca.pem");
  fs.writeFileSync(clientCaFile, clientCa.certPem, "utf8");
  const clientsDir = path.join(tlsRoot, "clients");
  const validClientCn = "mf-l3-valid-client";
  world.tls.mtls = {
    caFile: clientCaFile,
    validCn: validClientCn,
    valid: writeClientMaterial(clientsDir, {
      ca: clientCa,
      client: issueClientCert(clientCa, { commonName: validClientCn }),
      prefix: "valid",
    }),
    unknown: writeClientMaterial(clientsDir, {
      ca: forgedClientCa,
      client: issueClientCert(forgedClientCa, { commonName: "mf-l3-unknown-ca-client" }),
      prefix: "unknown",
    }),
    expired: writeClientMaterial(clientsDir, {
      ca: clientCa,
      client: issueClientCert(clientCa, {
        commonName: "mf-l3-expired-client",
        notBefore: new Date(Date.now() - 96 * 3600_000),
        notAfter: new Date(Date.now() - 48 * 3600_000),
      }),
      prefix: "expired",
    }),
    selfSigned: writeClientMaterial(clientsDir, { ca: null, prefix: "self-signed" }),
  };

  const cases = [];
  const startedAt = new Date().toISOString();
  try {
    await runStatusCases(cases, [nodeImpl, goImpl, ...(rustImpl ? [rustImpl] : [])]);
    for (const impl of [nodeImpl, goImpl]) {
      await runCoreServer(cases, impl, world, impls);
      await runSecurityCases(cases, impl, world);
      await runCrashCases(cases, impl, world);
      await runOutboxCases(cases, impl, world);
      await runReceiptCases(cases, impl, world);
      await runJcsFloatCase(cases, impl, world);
      await runNamedPipeGroup(cases, impl, world, goImpl);
    }
    await runUnixGroup(cases, goImpl, world);
    await runQuicFailClosed(cases, [nodeImpl, goImpl], world);
    await runTlsWssCases(cases, [nodeImpl, goImpl], world, goImpl);
    await runMTLSCases(cases, [nodeImpl, goImpl], world, goImpl);
    await runCrossImpl(cases, world, nodeImpl, goImpl);
    const ids = new Set(cases.map((c) => c.name));
    if (ids.size !== cases.length) {
      const duplicates = cases.map((c) => c.name).filter((name, index, all) => all.indexOf(name) !== index);
      throw new Error(`duplicate L3 case IDs: ${[...new Set(duplicates)].join(", ")}`);
    }
  } finally {
    cleanup(worldDir);
  }

  const summary = {
    total: cases.length,
    passed: cases.filter((c) => c.ok).length,
    failed: cases.filter((c) => !c.ok).length,
  };
  if (summary.total !== 228) {
    console.warn(`L3 union count is ${summary.total}, expected 228 unique IDs`);
  }
  const report = {
    ok: summary.failed === 0,
    spec: { name: "mf/1.0.0", protocol: "mf/0", profile: "docs/transport-v0.md" },
    impls: impls.map((impl) => ({ id: impl.id, language: impl.language, status: impl.status })),
    cases,
    summary,
    startedAt,
    finishedAt: new Date().toISOString(),
    notClaimed: [
      "QUIC: Node remains NOT_IMPLEMENTED skeleton; Go implements quic:// (quic-go) and Rust implements it behind --features quic. Go↔Rust interop is the separate packages/core/impl/go/tests/quic-interop.mjs slice; these Node/Go L3 groups do not claim Node QUIC",
      "Node↔Go Unix-socket interop: Node AF_UNIX is NOT_IMPLEMENTED on win32; Go↔Go only",
      "Rust transport: loopback IPC/TLS/ws/wss plus the platform-local binding and sender outbox/receipts are implemented; its Node↔Rust and Go↔Rust interop is the separate packages/core/impl/rust/tests/interop.mjs slice, not these Node/Go L3 groups. Unix-socket runtime on this Windows host is NOT_RUN (WSL is unavailable to the SYSTEM process)",
      "TLS client-certificate/mTLS authentication: Node and Go implement the first slice (valid/no-cert/unknown-CA/expired/self-signed); Rust is NOT_IMPLEMENTED (server certificate only). L3 asserts admission/rejection; per-case server-side verification reasons are covered by the Go TestMTLS unit test",
      "peer/topic/principal/role policy: not in this slice",
      "rotation/retention/compaction: implemented (Node/Go/Rust) in the dedicated journal-retention slice, but not covered by these L3 groups; Rust rotation and the Node/Go cross-read live in packages/core/impl/rust/tests/interop.mjs",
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
