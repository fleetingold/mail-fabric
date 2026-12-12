#!/usr/bin/env node
// End-to-end mTLS and named-pipe check for the Rust implementation.
//
// It starts the real `mf-broker` binary and drives it with the Node transport
// client (which already implements mTLS on master), so the Rust CLI flag
// names, the ready line, the TLS handshake and the server hello facts are all
// exercised together:
//
//   valid / no-cert / unknown-ca / expired / self-signed
//
// On Windows it also starts a `pipe://` listener and performs one real
// envelope round-trip, proving the explicit DACL does not break loopback.
// Live DACL inspection itself lives in `cargo test` (pipe_acl_windows).
//
// Usage:
//   node packages/core/impl/rust/tests/mtls-e2e.mjs [--bin <mf-broker>] [--out <json>]

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";

import { TransportClient } from "../../node/src/transport/client.mjs";
import {
  makeRik,
  makeIdentity,
  makeEnvelope,
  writeTrustFile,
  SESSION_ID,
} from "../../../conformance/l3/fixtures.mjs";
import {
  makeTestCa,
  writeTlsMaterial,
  issueClientCert,
  writeClientMaterial,
} from "../../../conformance/l3/tls-fixtures.mjs";
import { findRepoRoot } from "../../../lib/layout.mjs";

const rustDir = path.resolve(import.meta.dirname, "..");
const repoRoot = findRepoRoot(rustDir);
const argv = process.argv.slice(2);
const argValue = (name, fallback = null) => {
  const index = argv.indexOf(name);
  return index >= 0 ? argv[index + 1] : fallback;
};
const outPath = argValue("--out");
const bin = path.resolve(
  argValue("--bin", path.join(rustDir, "target", "release", process.platform === "win32" ? "mf-broker.exe" : "mf-broker"))
);

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-rust-mtls-e2e-${tag}-`));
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
    process.stderr.write(`mtls-e2e: ok ${name}${detail ? ` (${detail})` : ""}\n`);
  } catch (err) {
    cases.push({ name, ok: false, detail: err?.stack ?? String(err), timeMs: Date.now() - started });
    process.stderr.write(`mtls-e2e: FAIL ${name}: ${err?.message ?? err}\n`);
  }
}

const notRun = [];

function skipCheck(name, reason) {
  notRun.push({ name, status: "NOT_RUN", reason });
  process.stderr.write(`mtls-e2e: NOT_RUN ${name} (${reason})\n`);
}

function startServer({ listen, trustFile, stateDir, extraArgs = [] }) {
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
  const ready = new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => reject(new Error(`ready timeout: ${stderr}`)), 20000);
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
    proc.once("exit", (code, signal) =>
      reject(new Error(`server exited before ready (${code ?? signal}): ${stderr}`))
    );
  });
  return { proc, ready, stderr: () => stderr };
}

async function stopServer(server) {
  if (!server || server.proc.exitCode !== null) return;
  const exited = new Promise((resolve) => server.proc.once("exit", resolve));
  server.proc.kill();
  await exited;
}

function runCli(args) {
  return new Promise((resolve) => {
    const proc = spawn(bin, args, {
      cwd: rustDir,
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
    proc.once("close", (code) => resolve({ code, stdout, stderr }));
  });
}

function parseSingleJson(result) {
  const line = result.stdout
    .split(/\r?\n/)
    .map((entry) => entry.trim())
    .filter(Boolean)
    .at(-1);
  return line ? JSON.parse(line) : null;
}

function assertAccepted(ack, envelope, label) {
  assert.equal(ack?.type, "ack", `${label}: response is not an ack: ${JSON.stringify(ack)}`);
  assert.equal(ack.payload?.ack_for, envelope.id, `${label}: ack_for mismatch`);
  assert.equal(ack.payload?.state, "accepted", `${label}: ack state ${ack.payload?.state}`);
}

function assertRejected(error, label) {
  assert.ok(error, `${label}: expected a TLS rejection, the client connected`);
  assert.equal(error.code, "E_TLS", `${label}: error code ${error.code}: ${error.message}`);
}

async function expectClientRejected(endpoint, caFile, material, label) {
  let client;
  try {
    client = await TransportClient.connect({
      endpoint,
      caFile,
      clientCertFile: material?.certFile,
      clientKeyFile: material?.keyFile,
    });
  } catch (err) {
    assertRejected(err, label);
    return err.code;
  }
  try {
    await client.sendEnvelope(makeEnvelope(identityState));
    throw new Error(`${label}: connected client was able to send an envelope`);
  } finally {
    client.close();
  }
}

let identityState = null;

async function main() {
  if (!fs.existsSync(bin)) {
    throw new Error(`Rust binary not built: ${bin} (cargo build [--release])`);
  }
  const dir = tempDir("world");
  const rik = makeRik("win-a", "rik-win-a-rust-mtls-e2e");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  identityState = identity;
  const trustFile = writeTrustFile(path.join(dir, "trust"), [rik]);
  const ca = makeTestCa({ commonName: "mf-e2e-ca" });
  const tls = writeTlsMaterial(path.join(dir, "tls"), { ca, prefix: "mtls" });
  const valid = writeClientMaterial(path.join(dir, "valid"), {
    ca,
    client: issueClientCert(ca, { commonName: "mf-e2e-client" }),
    prefix: "client",
  });
  const unknown = writeClientMaterial(path.join(dir, "unknown"), {
    ca: makeTestCa({ commonName: "mf-e2e-unknown-ca" }),
    prefix: "unknown",
  });
  const expired = writeClientMaterial(path.join(dir, "expired"), {
    ca,
    client: issueClientCert(ca, {
      commonName: "mf-e2e-expired",
      notBefore: new Date("2020-01-01T00:00:00Z"),
      notAfter: new Date("2021-01-01T00:00:00Z"),
    }),
    prefix: "expired",
  });
  const selfSigned = writeClientMaterial(path.join(dir, "self"), { ca: null, prefix: "self" });

  const server = startServer({
    listen: "tls://127.0.0.1:0",
    trustFile,
    stateDir: path.join(dir, "state"),
    extraArgs: [
      "--tls-cert",
      tls.certFile,
      "--tls-key",
      tls.keyFile,
      "--tls-client-ca",
      tls.caFile,
    ],
  });

  try {
    const ready = await server.ready;
    assert.equal(ready.binding, "loopback-tls");
    assert.equal(ready.tls.client_cert_required, true);
    assert.equal(ready.tls.client_ca_count, 1);
    const endpoint = ready.endpoint;

    await check("mtls.rust.ready", async () => {
      assert.equal(ready.tls.active, true);
      return `client_cert_required=${ready.tls.client_cert_required} client_ca_count=${ready.tls.client_ca_count}`;
    });

    await check("mtls.rust.node-client.valid", async () => {
      const client = await TransportClient.connect({
        endpoint,
        caFile: tls.caFile,
        clientCertFile: valid.certFile,
        clientKeyFile: valid.keyFile,
      });
      try {
        const envelope = makeEnvelope(identity, { body: "rust mtls valid" });
        assertAccepted(await client.sendEnvelope(envelope), envelope, "valid");
        const serverTLS = client.hello?.transport?.tls;
        assert.equal(serverTLS?.authorized, true, "server did not authorize the client certificate");
        assert.equal(serverTLS?.peer_cert_present, true);
        assert.equal(serverTLS?.peer_subject_cn, "mf-e2e-client");
        assert.equal(client.tlsInfo?.client_cert_subject_cn, "mf-e2e-client");
        return `peer=${serverTLS.peer_subject_cn} ${client.tlsInfo.protocol}`;
      } finally {
        client.close();
      }
    });

    await check("mtls.rust.rust-cli.valid", async () => {
      const result = await runCli([
        "transport-send",
        "--endpoint",
        endpoint,
        "--handshake-only",
        "--tls-ca",
        tls.caFile,
        "--tls-client-cert",
        valid.certFile,
        "--tls-client-key",
        valid.keyFile,
      ]);
      assert.equal(result.code, 0, `rust client exit ${result.code}: ${result.stderr}`);
      const json = parseSingleJson(result);
      assert.equal(json?.tls?.authorized, true);
      assert.equal(json?.tls?.client_cert_subject_cn, "mf-e2e-client");
      return `rust client ${json.tls.protocol}`;
    });

    await check("mtls.rust.rust-cli.envelope", async () => {
      const envelope = makeEnvelope(identity, { body: "rust mtls envelope" });
      const envelopeFile = path.join(dir, "envelope.json");
      fs.writeFileSync(envelopeFile, JSON.stringify(envelope), "utf8");
      const result = await runCli([
        "transport-send",
        "--endpoint",
        endpoint,
        "--envelope-file",
        envelopeFile,
        "--tls-ca",
        tls.caFile,
        "--tls-client-cert",
        valid.certFile,
        "--tls-client-key",
        valid.keyFile,
      ]);
      assert.equal(result.code, 0, `rust client exit ${result.code}: ${result.stderr}`);
      const json = parseSingleJson(result);
      assert.equal(json?.ack?.payload?.state, "accepted");
      assert.equal(json?.ack?.payload?.ack_for, envelope.id);
      return "accepted";
    });

    await check("mtls.rust.node-client.no-cert", async () => {
      const code = await expectClientRejected(endpoint, tls.caFile, null, "no-cert");
      return `rejected ${code}`;
    });

    await check("mtls.rust.node-client.unknown-ca", async () => {
      const code = await expectClientRejected(endpoint, tls.caFile, unknown, "unknown-ca");
      return `rejected ${code}`;
    });

    await check("mtls.rust.node-client.expired", async () => {
      const code = await expectClientRejected(endpoint, tls.caFile, expired, "expired");
      return `rejected ${code}`;
    });

    await check("mtls.rust.node-client.self-signed", async () => {
      const code = await expectClientRejected(endpoint, tls.caFile, selfSigned, "self-signed");
      return `rejected ${code}`;
    });

    await check("mtls.rust.rust-cli.no-cert", async () => {
      const result = await runCli([
        "transport-send",
        "--endpoint",
        endpoint,
        "--handshake-only",
        "--tls-ca",
        tls.caFile,
      ]);
      assert.notEqual(result.code, 0, "rust client without a certificate succeeded");
      const text = `${result.stdout}\n${result.stderr}`;
      assert.match(text, /E_TLS/);
      return "rejected E_TLS";
    });

    const wssServer = startServer({
      listen: "wss://127.0.0.1:0/mf",
      trustFile,
      stateDir: path.join(dir, "wss-state"),
      extraArgs: [
        "--tls-cert",
        tls.certFile,
        "--tls-key",
        tls.keyFile,
        "--tls-client-ca",
        tls.caFile,
      ],
    });
    try {
      const wssReady = await wssServer.ready;
      await check("mtls.rust.wss.node-client.valid", async () => {
        const client = await TransportClient.connect({
          endpoint: wssReady.endpoint,
          caFile: tls.caFile,
          clientCertFile: valid.certFile,
          clientKeyFile: valid.keyFile,
        });
        try {
          const envelope = makeEnvelope(identity, { body: "rust wss mtls valid" });
          assertAccepted(await client.sendEnvelope(envelope), envelope, "wss-valid");
          assert.equal(client.hello?.transport?.tls?.peer_subject_cn, "mf-e2e-client");
          return `${wssReady.endpoint} accepted`;
        } finally {
          client.close();
        }
      });
      await check("mtls.rust.wss.node-client.no-cert", async () => {
        const code = await expectClientRejected(wssReady.endpoint, tls.caFile, null, "wss-no-cert");
        return `rejected ${code}`;
      });
    } finally {
      await stopServer(wssServer);
    }

    if (process.platform === "win32") {
      const pipeName = `mf-rust-mtls-e2e-${process.pid}-${Date.now().toString(36)}`;
      const pipeServer = startServer({
        listen: `pipe://${pipeName}`,
        trustFile,
        stateDir: path.join(dir, "pipe-state"),
      });
      try {
        const pipeReady = await pipeServer.ready;
        await check("acl.rust.pipe.loopback", async () => {
          const client = await TransportClient.connect({ endpoint: pipeReady.endpoint });
          try {
            const envelope = makeEnvelope(identity, { body: "rust pipe acl loopback" });
            assertAccepted(await client.sendEnvelope(envelope), envelope, "pipe");
            return `${pipeReady.endpoint} accepted`;
          } finally {
            client.close();
          }
        });
      } finally {
        await stopServer(pipeServer);
      }
    } else {
      skipCheck(
        "acl.rust.pipe.loopback",
        "named pipe is Windows-only; live DACL is verified by cargo test on Windows"
      );
    }
  } finally {
    await stopServer(server);
    cleanup(dir);
  }

  const failed = cases.filter((entry) => !entry.ok).length;
  const summary = {
    captured_at: new Date().toISOString(),
    host: os.hostname(),
    identity: execFileSync("whoami", [], { encoding: "utf8" }).trim(),
    platform: `${os.platform()} ${os.release()} ${os.arch()}`,
    rust_binary: path.relative(repoRoot, bin),
    rust_binary_sha256: createHash("sha256").update(fs.readFileSync(bin)).digest("hex"),
    commit: execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoRoot, encoding: "utf8" }).trim(),
    cases,
    not_run: notRun,
    total: cases.length,
    passed: cases.length - failed,
    failed,
  };
  const text = `${JSON.stringify(summary, null, 2)}\n`;
  if (outPath) {
    fs.mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
    fs.writeFileSync(path.resolve(outPath), text, "utf8");
    process.stderr.write(`mtls-e2e: wrote ${path.resolve(outPath)}\n`);
  } else {
    process.stdout.write(text);
  }
  if (failed > 0) process.exitCode = 1;
}

main().catch((err) => {
  console.error(err?.stack ?? err);
  process.exitCode = 2;
});
