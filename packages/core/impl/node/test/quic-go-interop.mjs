#!/usr/bin/env node
// Node <-> Go (quic-go) one-envelope interop harness (opt-in, experimental).
//
// Usage:
//   node packages/core/impl/node/test/quic-go-interop.mjs --features quic [--json <out>]
//
// Builds the Go peer in test/quic-go-interop once, then runs both directions:
//   A. Go quic-go server  <- Node @matrixai/quic client  (1 mf/0 envelope)
//   B. Node @matrixai/quic server <- Go quic-go client   (1 mf/0 envelope)
//
// Each direction sends the frozen `valid-minimal` envelope and verifies that
// the peer echoed the same id/body plus an `interop` top-level marker. No
// signature/admission/trust path is involved. Without the feature gate nothing
// from @matrixai/quic is imported and the script exits 2.

import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  featureRequested,
  loadQuicRuntime,
  quicFeatureFacts,
  startQuicEnvelopeServer,
  sendQuicEnvelope,
  QUIC_ALPN,
  QUIC_PACKAGE_VERSION,
  QuicFeatureError,
} from "../src/transport/quic-feature.mjs";
import { makeTestCa, issueServerCert } from "../../../conformance/l3/tls-fixtures.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../../../..");
const goDir = path.join(here, "quic-go-interop");
const argv = process.argv.slice(2);
const outIndex = argv.indexOf("--json");
const outFile = outIndex >= 0 ? argv[outIndex + 1] : null;

function log(message) {
  process.stdout.write(`${new Date().toISOString()} ${message}\n`);
}

function readVectorEnvelope() {
  const file = path.join(repoRoot, "spec", "vectors", "envelope.v0.json");
  const vectors = JSON.parse(fs.readFileSync(file, "utf8"));
  const entry = vectors.cases.find((item) => item.name === "valid-minimal");
  if (!entry) throw new Error("frozen envelope vector valid-minimal not found");
  return entry.value;
}

function runToFiles(command, args, { cwd, stdoutFile, stderrFile }) {
  const stdout = fs.openSync(stdoutFile, "w");
  const stderr = fs.openSync(stderrFile, "w");
  const child = spawn(command, args, {
    cwd,
    windowsHide: true,
    stdio: ["ignore", stdout, stderr],
  });
  fs.closeSync(stdout);
  fs.closeSync(stderr);
  return child;
}

function waitExit(child, timeoutMs = 60000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill();
      reject(new Error(`process did not exit within ${timeoutMs} ms`));
    }, timeoutMs);
    child.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal });
    });
  });
}

async function waitForLine(file, pattern, timeoutMs = 20000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    let text = "";
    try {
      text = fs.readFileSync(file, "utf8");
    } catch {
      // file not created yet
    }
    const match = text.match(pattern);
    if (match) return match;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  throw new Error(`timed out waiting for ${pattern} in ${file}`);
}

function assertEcho(direction, response, sent) {
  const failures = [];
  if (response?.id !== sent.id) failures.push(`${direction}: response id ${response?.id} != ${sent.id}`);
  if (response?.body !== sent.body) failures.push(`${direction}: response body differs`);
  if (response?.v !== sent.v) failures.push(`${direction}: response v differs`);
  return failures;
}

async function buildGoPeer(tempDir) {
  const binary = path.join(tempDir, process.platform === "win32" ? "mf-quic-interop.exe" : "mf-quic-interop");
  const buildOut = path.join(tempDir, "go-build.out.log");
  const buildErr = path.join(tempDir, "go-build.err.log");
  const child = runToFiles("go", ["build", "-o", binary, "."], {
    cwd: goDir,
    stdoutFile: buildOut,
    stderrFile: buildErr,
  });
  const result = await waitExit(child, 180000);
  if (result.code !== 0) {
    throw new Error(`go build failed (exit ${result.code}): ${fs.readFileSync(buildErr, "utf8").slice(-2000)}`);
  }
  return { binary, buildOut, buildErr };
}

async function goVersion() {
  const out = path.join(os.tmpdir(), `mf-go-version-${process.pid}.log`);
  const err = `${out}.err`;
  const child = runToFiles("go", ["version"], { cwd: goDir, stdoutFile: out, stderrFile: err });
  const result = await waitExit(child, 20000);
  const text = fs.readFileSync(out, "utf8").trim();
  if (result.code !== 0) throw new Error(`go version failed: ${fs.readFileSync(err, "utf8")}`);
  return text;
}

async function directionGoServer({ runtime, envelope, certFile, keyFile, tempDir }) {
  const serverLog = path.join(tempDir, "go-server.out.log");
  const serverErr = path.join(tempDir, "go-server.err.log");
  const server = runToFiles(goBinary, ["server", certFile, keyFile], {
    cwd: goDir,
    stdoutFile: serverLog,
    stderrFile: serverErr,
  });
  try {
    const match = await waitForLine(serverLog, /LISTEN (\d+)/);
    const port = Number(match[1]);
    log(`go server listening 127.0.0.1:${port}`);
    const response = await sendQuicEnvelope({ port, envelope, runtime });
    const failures = assertEcho("go-server", response, envelope);
    if (response?.interop?.peer !== "go-quic-go") failures.push("go-server: interop marker missing");
    if (response?.interop?.alpn !== QUIC_ALPN) failures.push(`go-server: ALPN ${response?.interop?.alpn} != ${QUIC_ALPN}`);
    await waitForLine(serverLog, new RegExp(`SERVED ${envelope.id}`), 10000).catch(() => {});
    return {
      direction: "node-client -> go-quic-go-server",
      port,
      failures,
      server_log: serverLog,
      server_err: serverErr,
      response_interop: response?.interop ?? null,
    };
  } finally {
    server.kill();
    await waitExit(server, 10000).catch(() => {});
  }
}

async function directionGoClient({ runtime, envelope, envelopeFile, tempDir }) {
  const server = await startQuicEnvelopeServer({
    certPem: fs.readFileSync(path.join(tempDir, "tls-server.pem"), "utf8"),
    keyPem: fs.readFileSync(path.join(tempDir, "tls-server.key.pem"), "utf8"),
    runtime,
    onEnvelope: (received) => ({ ...received, interop: { peer: "node-matrixai", alpn: QUIC_ALPN } }),
  });
  const clientLog = path.join(tempDir, "go-client.out.log");
  const clientErr = path.join(tempDir, "go-client.err.log");
  const client = runToFiles(goBinary, ["client", `127.0.0.1:${server.port}`, envelopeFile], {
    cwd: goDir,
    stdoutFile: clientLog,
    stderrFile: clientErr,
  });
  try {
    log(`node server listening quic://127.0.0.1:${server.port}`);
    const result = await waitExit(client, 30000);
    const stdout = fs.readFileSync(clientLog, "utf8");
    const stderr = fs.readFileSync(clientErr, "utf8");
    const failures = [];
    if (result.code !== 0) failures.push(`go-client exited ${result.code}: ${stderr.slice(-1000)}`);
    if (!stdout.includes("PASS go-quic-go client")) failures.push("go-client did not print PASS");
    if (!stdout.includes(envelope.id)) failures.push("go-client did not report the envelope id");
    const handled = server.handled.length;
    if (handled !== 1) failures.push(`node server handled ${handled} envelopes, expected 1`);
    return {
      direction: "go-quic-go-client -> node-server",
      port: server.port,
      failures,
      handled,
      client_stdout: stdout.trim(),
      client_stderr: stderr.trim(),
    };
  } finally {
    client.kill();
    await server.close();
  }
}

async function main() {
  if (!featureRequested({ argv })) {
    process.stderr.write(
      "QUIC interop is opt-in and experimental. Re-run with `--features quic` or set " +
        "MAIL_FABRIC_FEATURE_QUIC=1. The default path never imports @matrixai/quic.\n"
    );
    return 2;
  }
  const startedAt = new Date().toISOString();
  const runtime = await loadQuicRuntime({ argv });
  const facts = quicFeatureFacts({ argv });
  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-node-quic-go-"));
  const go = await goVersion();
  log(go);

  const ca = makeTestCa({ commonName: "mf-quic-go-interop-ca" });
  const leaf = issueServerCert(ca, { san: ["IP:127.0.0.1", "DNS:localhost"] });
  const certFile = path.join(tempDir, "tls-server.pem");
  const keyFile = path.join(tempDir, "tls-server.key.pem");
  fs.writeFileSync(certFile, leaf.certPem, "utf8");
  fs.writeFileSync(keyFile, leaf.keyPem, "utf8");

  const envelope = readVectorEnvelope();
  const envelopeFile = path.join(tempDir, "envelope.json");
  fs.writeFileSync(envelopeFile, `${JSON.stringify(envelope, null, 2)}\n`, "utf8");

  const built = await buildGoPeer(tempDir);
  goBinary = built.binary;
  log(`go peer built ${built.binary}`);

  const results = [];
  results.push(
    await directionGoServer({
      runtime,
      envelope,
      certFile,
      keyFile,
      tempDir,
    })
  );
  results.push(await directionGoClient({ runtime, envelope, envelopeFile, tempDir }));

  const failures = results.flatMap((result) => result.failures);
  const evidence = {
    ok: failures.length === 0,
    case: "node-go-quic-interop-one-envelope",
    started_at: startedAt,
    finished_at: new Date().toISOString(),
    base_commit: process.env.MF_BASE_COMMIT ?? null,
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    go,
    quic_go: readQuicGoVersion(),
    feature: facts,
    quic: {
      package: "@matrixai/quic",
      version: QUIC_PACKAGE_VERSION,
      alpn: QUIC_ALPN,
      envelope_source: "spec/vectors/envelope.v0.json#valid-minimal",
      envelope_id: envelope.id,
    },
    directions: results,
    failures,
    temp_dir: tempDir,
  };
  if (outFile) {
    fs.mkdirSync(path.dirname(path.resolve(outFile)), { recursive: true });
    fs.writeFileSync(path.resolve(outFile), `${JSON.stringify(evidence, null, 2)}\n`, "utf8");
  }
  process.stdout.write(`${JSON.stringify(evidence)}\n`);
  if (failures.length > 0) {
    process.stderr.write(`FAIL ${failures.join("; ")}\n`);
    return 1;
  }
  log("PASS node<->go quic one-envelope interop (both directions)");
  return 0;
}

let goBinary = null;

function readQuicGoVersion() {
  try {
    const sum = fs.readFileSync(path.join(goDir, "go.mod"), "utf8");
    const match = sum.match(/quic-go\/quic-go (v[\w.-]+)/);
    return match ? match[1] : null;
  } catch {
    return null;
  }
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    if (err instanceof QuicFeatureError) {
      process.stderr.write(`${err.message}\n`);
      process.exitCode = err.exitCode;
      return;
    }
    process.stderr.write(`${err?.stack ?? err}\n`);
    process.exitCode = 1;
  });
