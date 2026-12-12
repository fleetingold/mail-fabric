#!/usr/bin/env node
// Go QUIC <-> Rust QUIC interop acceptance harness (first slice).
//
// It exercises the real CLI binaries, not a mocked transport:
//   - Go client -> Rust `quic` feature server: accepted, duplicate, replay;
//   - Rust client -> Go server: accepted, duplicate, replay;
//   - pinned-CA failure (wrong CA) and the Go/Node status matrix.
//
// The Rust binary must be a `cargo build --release --features quic` build. When
// it is missing this harness records NOT_RUN instead of inferring interop.
// Usage:
//   go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker
//   node tests/quic-interop.mjs [--rust-bin <path>] [--go-bin <path>] [--out <json>]
//
// Evidence is written only when --out is given.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";

import { makeRik, makeIdentity, makeEnvelope, writeTrustFile, SESSION_ID } from "../../../conformance/l3/fixtures.mjs";
import { makeTestCa, writeTlsMaterial } from "../../../conformance/l3/tls-fixtures.mjs";

const goDir = path.resolve(import.meta.dirname, "..");
const repoRoot = path.resolve(goDir, "..", "..", "..", "..");
const coreRoot = path.resolve(goDir, "..", "..");
const nodeDir = path.join(coreRoot, "impl", "node");
const nodeMain = path.join(nodeDir, "src", "main.mjs");
const rustDir = path.join(coreRoot, "impl", "rust");

const argv = process.argv.slice(2);
function argValue(flag, fallback = "") {
  const index = argv.indexOf(flag);
  return index >= 0 ? argv[index + 1] : fallback;
}
const outPath = argValue("--out", "");
const goBin = path.resolve(
  argValue("--go-bin", process.env.MF_GO_BROKER_BIN || path.join(goDir, "bin", process.platform === "win32" ? "mf-broker.exe" : "mf-broker"))
);
const rustBin = path.resolve(
  argValue(
    "--rust-bin",
    process.env.MF_RUST_QUIC_BIN ||
      path.join(rustDir, "target", "quic-cc", "release", process.platform === "win32" ? "mf-broker.exe" : "mf-broker")
  )
);

const cases = [];
let rustReady = false;

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-go-quic-${tag}-`));
}

function cleanup(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {}
}

function sha256File(file) {
  try {
    return `sha256:${createHash("sha256").update(fs.readFileSync(file)).digest("hex")}`;
  } catch {
    return null;
  }
}

function lastJsonLine(text) {
  const line = text.trim().split("\n").filter(Boolean).pop();
  if (!line) return null;
  try {
    return JSON.parse(line);
  } catch {
    return null;
  }
}

function run(bin, args, { cwd, timeoutMs = 30000, env = {} } = {}) {
  return new Promise((resolve) => {
    const proc = spawn(bin, args, {
      cwd,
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
      resolve({ code, stdout, stderr, json: lastJsonLine(stdout), timeout: false });
    });
  });
}

async function check(name, fn) {
  const started = Date.now();
  try {
    const detail = await fn();
    cases.push({ name, ok: true, detail: detail ?? "", timeMs: Date.now() - started });
    process.stderr.write(`go-quic-interop: ok ${name}${detail ? ` (${detail})` : ""}\n`);
  } catch (err) {
    cases.push({ name, ok: false, detail: err?.stack ?? String(err), timeMs: Date.now() - started });
    process.stderr.write(`go-quic-interop: FAIL ${name}: ${err?.message ?? err}\n`);
  }
}

function startServer({ bin, cwd, listen, trustFile, stateDir, tls, extraArgs = [] }) {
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
    tls.certFile,
    "--tls-key",
    tls.keyFile,
    ...extraArgs,
  ];
  const proc = spawn(bin, args, { cwd, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
  let stderr = "";
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => (stderr += chunk));
  const exited = new Promise((resolve) => proc.once("exit", (code, signal) => resolve({ code, signal })));
  const ready = new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(() => reject(new Error(`server ready timeout: ${stderr}`)), 20000);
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
      reject(new Error(`server exited ${code} before ready: ${stderr}`));
    });
  });
  return { proc, ready, exited, stderr: () => stderr };
}

async function stopServer(server) {
  if (!server || server.proc.exitCode !== null) return;
  server.proc.kill();
  await Promise.race([server.exited, new Promise((resolve) => setTimeout(resolve, 5000))]);
}

function envelopeFile(dir, envelope, tag) {
  const file = path.join(dir, `envelope-${tag}-${Date.now()}-${Math.random().toString(36).slice(2)}.json`);
  fs.writeFileSync(file, JSON.stringify(envelope), "utf8");
  return file;
}

async function sendGo(endpoint, envelope, dir, tls, tag) {
  const file = envelopeFile(dir, envelope, tag);
  const result = await run(goBin, ["transport-send", "--endpoint", endpoint, "--envelope-file", file, "--tls-ca", tls.caFile], {
    cwd: goDir,
    timeoutMs: 30000,
  });
  if (result.code !== 0 || !result.json?.ok) {
    throw new Error(`Go QUIC client failed: ${JSON.stringify(result)}`);
  }
  return result.json;
}

async function sendRust(endpoint, envelope, dir, tls, tag) {
  const file = envelopeFile(dir, envelope, tag);
  const result = await run(
    rustBin,
    ["transport-send", "--endpoint", endpoint, "--envelope-file", file, "--tls-ca", tls.caFile],
    { cwd: rustDir, timeoutMs: 30000 }
  );
  if (result.code !== 0 || !result.json?.ok) {
    throw new Error(`Rust QUIC client failed: ${JSON.stringify(result)}`);
  }
  return result.json;
}

async function spool(bin, cwd, stateDir) {
  const result = await run(bin, ["transport-spool", "--state-dir", stateDir], { cwd, timeoutMs: 30000 });
  if (result.code !== 0 || !result.json) throw new Error(`transport-spool failed: ${JSON.stringify(result)}`);
  return result.json;
}

function assertAck(ack, id, state, code = null) {
  assert.ok(ack && ack.type === "ack", `response is not an ack: ${JSON.stringify(ack)}`);
  assert.equal(ack.payload.ack_for, id);
  assert.equal(ack.payload.state, state);
  assert.equal(ack.payload.code, code);
}

function statusOf(bin, cwd) {
  return run(bin, ["transport-status"], { cwd, timeoutMs: 30000 });
}

async function main() {
  if (!fs.existsSync(goBin)) {
    throw new Error(`Go broker not found at ${goBin}; build it with: cd packages/core/impl/go && go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker`);
  }
  if (!fs.existsSync(rustBin)) {
    const evidence = {
      schema: "mf.go-quic-interop/1",
      captured_at: new Date().toISOString(),
      status: "NOT_RUN",
      reason: `Rust QUIC feature binary not found at ${rustBin}`,
      cases,
      limits: ["Rust interop was not run; no interop claim is made."],
    };
    if (outPath) fs.writeFileSync(outPath, JSON.stringify(evidence, null, 2));
    process.stderr.write(`go-quic-interop: NOT_RUN (${evidence.reason})\n`);
    return 0;
  }

  const rustStatus = await statusOf(rustBin, rustDir);
  rustReady = rustStatus.code === 0 && rustStatus.json?.bindings?.quic?.status === "IMPLEMENTED";
  if (!rustReady) {
    const evidence = {
      schema: "mf.go-quic-interop/1",
      captured_at: new Date().toISOString(),
      status: "NOT_RUN",
      reason: `Rust binary at ${rustBin} does not report quic IMPLEMENTED; rebuild with --features quic`,
      rust_status: rustStatus.json,
      cases,
      limits: ["Rust interop was not run; no interop claim is made."],
    };
    if (outPath) fs.writeFileSync(outPath, JSON.stringify(evidence, null, 2));
    process.stderr.write(`go-quic-interop: NOT_RUN (${evidence.reason})\n`);
    return 0;
  }

  const worldDir = tempDir("world");
  const rik = makeRik("win-a", "rik-win-a-go-quic");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trustFile = writeTrustFile(worldDir, [rik]);
  const tls = writeTlsMaterial(path.join(worldDir, "tls"), { ca: makeTestCa(), prefix: "quic" });
  const otherTls = writeTlsMaterial(path.join(worldDir, "other"), { ca: makeTestCa(), prefix: "other" });
  const nonce = "AAAAAAAAAAAAAAAAAAAAAA";
  const first = makeEnvelope(identity, { body: "go quic first", nonce });
  const second = makeEnvelope(identity, { body: "go quic replay", nonce });

  try {
    await check("status.go.quic", async () => {
      const result = await statusOf(goBin, goDir);
      assert.equal(result.code, 0);
      const quic = result.json?.bindings?.quic;
      assert.ok(quic, "Go status has no quic binding");
      assert.equal(quic.status, "IMPLEMENTED");
      assert.equal(quic.skeleton, false);
      assert.equal(result.json.tls.quic_min_version, "TLSv1.3");
      assert.equal(result.json.tls.quic_alpn, "mf/0");
      return `status=${quic.status} skeleton=${quic.skeleton} tls=${quic.tls}`;
    });

    await check("status.node.quic", async () => {
      const result = await run(process.execPath, [nodeMain, "transport-status"], { cwd: nodeDir, timeoutMs: 30000 });
      assert.equal(result.code, 0);
      const quic = result.json?.bindings?.quic;
      assert.ok(quic, "Node status has no quic binding");
      assert.equal(quic.status, "NOT_IMPLEMENTED");
      assert.equal(quic.skeleton, true);
      return "Node still reports quic NOT_IMPLEMENTED (no impersonation)";
    });

    // Go client -> Rust QUIC feature server.
    const goClientDir = tempDir("go-client");
    const goClientState = path.join(goClientDir, "state");
    const rustServer = startServer({
      bin: rustBin,
      cwd: rustDir,
      listen: "quic://127.0.0.1:0",
      trustFile,
      stateDir: goClientState,
      tls,
    });
    try {
      const ready = await rustServer.ready;
      assert.ok(String(ready.endpoint).startsWith("quic://127.0.0.1:"), `bad Rust endpoint: ${ready.endpoint}`);

      await check("go-client->rust-server.accepted", async () => {
        const sent = await sendGo(ready.endpoint, first, goClientDir, tls, "first");
        assertAck(sent.ack, first.id, "accepted");
        assert.equal(sent.binding, "quic");
        assert.equal(sent.tls.transport, "quic");
        assert.equal(sent.tls.alpn, "mf/0");
        assert.equal(sent.tls.peer_fingerprint, tls.fingerprint);
        return `accepted; alpn=${sent.tls.alpn}; peer=${sent.tls.peer_fingerprint}`;
      });

      await check("go-client->rust-server.duplicate", async () => {
        const sent = await sendGo(ready.endpoint, first, goClientDir, tls, "dup");
        assertAck(sent.ack, first.id, "duplicate");
        return "duplicate ack";
      });

      await check("go-client->rust-server.replay", async () => {
        const sent = await sendGo(ready.endpoint, second, goClientDir, tls, "replay");
        assertAck(sent.ack, second.id, "rejected", "E_REPLAY");
        return "same-nonce/different-id rejected E_REPLAY";
      });

      await check("go-client->rust-server.wrong-ca", async () => {
        const file = envelopeFile(goClientDir, first, "wrong-ca");
        const result = await run(
          goBin,
          ["transport-send", "--endpoint", ready.endpoint, "--envelope-file", file, "--tls-ca", otherTls.caFile],
          { cwd: goDir, timeoutMs: 30000 }
        );
        assert.notEqual(result.code, 0, "wrong CA unexpectedly succeeded");
        assert.equal(result.json?.error?.code, "E_TLS", `wrong-CA error: ${JSON.stringify(result)}`);
        return "wrong pinned CA failed closed with E_TLS";
      });
    } finally {
      await stopServer(rustServer);
    }
    await check("go-client->rust-server.journal", async () => {
      const spooled = await spool(rustBin, rustDir, goClientState);
      assert.equal(spooled.items.length, 1);
      assert.equal(spooled.journal.records, 1);
      return "Rust journal kept 1 record after accepted+duplicate+replay";
    });

    // Rust client -> Go server.
    const rustClientDir = tempDir("rust-client");
    const rustClientState = path.join(rustClientDir, "state");
    const goServer = startServer({
      bin: goBin,
      cwd: goDir,
      listen: "quic://127.0.0.1:0",
      trustFile,
      stateDir: rustClientState,
      tls,
    });
    try {
      const ready = await goServer.ready;
      assert.ok(String(ready.endpoint).startsWith("quic://127.0.0.1:"), `bad Go endpoint: ${ready.endpoint}`);
      assert.equal(ready.tls.transport, "quic");
      assert.equal(ready.tls.min_version, "TLSv1.3");
      assert.equal(ready.tls.alpn, "mf/0");

      await check("rust-client->go-server.accepted", async () => {
        const sent = await sendRust(ready.endpoint, first, rustClientDir, tls, "first");
        assertAck(sent.ack, first.id, "accepted");
        assert.equal(sent.binding, "quic");
        assert.equal(sent.tls.transport, "quic");
        assert.equal(sent.tls.alpn, "mf/0");
        assert.equal(sent.tls.peer_fingerprint, tls.fingerprint);
        return `accepted; alpn=${sent.tls.alpn}; peer=${sent.tls.peer_fingerprint}`;
      });

      await check("rust-client->go-server.duplicate", async () => {
        const sent = await sendRust(ready.endpoint, first, rustClientDir, tls, "dup");
        assertAck(sent.ack, first.id, "duplicate");
        return "duplicate ack";
      });

      await check("rust-client->go-server.replay", async () => {
        const sent = await sendRust(ready.endpoint, second, rustClientDir, tls, "replay");
        assertAck(sent.ack, second.id, "rejected", "E_REPLAY");
        return "same-nonce/different-id rejected E_REPLAY";
      });
    } finally {
      await stopServer(goServer);
    }
    await check("rust-client->go-server.journal", async () => {
      const spooled = await spool(goBin, goDir, rustClientState);
      assert.equal(spooled.items.length, 1);
      assert.equal(spooled.journal.records, 1);
      return "Go journal kept 1 record after accepted+duplicate+replay";
    });
  } finally {
    cleanup(worldDir);
  }

  const failed = cases.filter((item) => !item.ok);
  const evidence = {
    schema: "mf.go-quic-interop/1",
    captured_at: new Date().toISOString(),
    status: failed.length === 0 ? "PASS" : "FAIL",
    go: { binary: goBin, sha256: sha256File(goBin), commit: process.env.MF_GO_COMMIT || null },
    rust: { binary: rustBin, sha256: sha256File(rustBin), status: rustStatus.json },
    node: { quic: "NOT_IMPLEMENTED" },
    cases,
    limits: [
      "one client-opened bidirectional stream per connection; one envelope request/response",
      "no 0-RTT, connection migration, datagrams or stream multiplexing",
      "no mTLS/client-certificate QUIC interop",
      "no outbox delivery over QUIC (send + server journal only)",
    ],
  };
  if (outPath) {
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(evidence, null, 2));
  }
  const summary = `${cases.filter((item) => item.ok).length}/${cases.length} passed`;
  process.stderr.write(`go-quic-interop: ${evidence.status} (${summary})\n`);
  return failed.length === 0 ? 0 : 1;
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    process.stderr.write(`go-quic-interop: FAIL ${err?.stack ?? err}\n`);
    process.exit(1);
  });
