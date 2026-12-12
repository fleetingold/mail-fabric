#!/usr/bin/env node
// Node <-> Node QUIC envelope E2E (opt-in, experimental).
//
// Usage:
//   node packages/core/impl/node/test/quic-e2e.mjs --features quic [--json <out>]
//   $env:MAIL_FABRIC_FEATURE_QUIC = "1"; node packages/core/impl/node/test/quic-e2e.mjs
//
// One mf/0 frame carrying the frozen `valid-minimal` envelope vector is sent
// from a QUIC client to a QUIC server in the same process over 127.0.0.1; the
// server frames back the same envelope plus an `interop` marker (an unknown
// top-level field the frozen envelope parser ignores). No admission, journal,
// trust or policy path is involved; this proves the optional binding and the
// mf/0 frame codec only.
//
// Without the feature gate nothing from @matrixai/quic is imported and the
// script exits 2. If the gate is on but the optional dependency is missing or
// unloadable, it exits 3 (fail-closed).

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
  QuicFeatureError,
} from "../src/transport/quic-feature.mjs";
import { makeTestCa, issueServerCert } from "../../../conformance/l3/tls-fixtures.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(here, "../../../../..");
const argv = process.argv.slice(2);
const outIndex = argv.indexOf("--json");
const outFile = outIndex >= 0 ? argv[outIndex + 1] : null;

function envelopeVector() {
  const file = path.join(repoRoot, "spec", "vectors", "envelope.v0.json");
  const vectors = JSON.parse(fs.readFileSync(file, "utf8"));
  const entry = vectors.cases.find((item) => item.name === "valid-minimal");
  if (!entry) throw new Error("frozen envelope vector valid-minimal not found");
  return { value: entry.value, file };
}

function log(message) {
  process.stdout.write(`${new Date().toISOString()} ${message}\n`);
}

async function main() {
  const facts = quicFeatureFacts({ argv });
  if (!featureRequested({ argv })) {
    process.stderr.write(
      "QUIC E2E is opt-in and experimental. Re-run with `--features quic` or set " +
        "MAIL_FABRIC_FEATURE_QUIC=1. The default path never imports @matrixai/quic.\n"
    );
    return 2;
  }

  const startedAt = new Date().toISOString();
  const runtime = await loadQuicRuntime({ argv });
  log(`feature enabled (${facts.env} / --features quic); runtime loaded`);

  const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-node-quic-e2e-"));
  const ca = makeTestCa({ commonName: "mf-quic-e2e-ca" });
  const leaf = issueServerCert(ca, { san: ["IP:127.0.0.1", "DNS:localhost"] });
  const certPem = leaf.certPem;
  const keyPem = leaf.keyPem;

  const { value: envelope, file: vectorFile } = envelopeVector();
  const requests = [];
  const server = await startQuicEnvelopeServer({
    certPem,
    keyPem,
    runtime,
    onEnvelope: (received) => {
      requests.push(received);
      return { ...received, interop: { peer: "node-matrixai", alpn: QUIC_ALPN } };
    },
  });
  log(`server listening ${server.endpoint}`);

  const started = process.hrtime.bigint();
  let response;
  try {
    response = await sendQuicEnvelope({ port: server.port, envelope, runtime });
  } finally {
    await server.close();
  }
  const elapsedMs = Number(process.hrtime.bigint() - started) / 1e6;

  const failures = [];
  if (requests.length !== 1) failures.push(`server handled ${requests.length} envelopes, expected 1`);
  else if (JSON.stringify(requests[0]) !== JSON.stringify(envelope)) failures.push("received envelope differs from sent envelope");
  if (response?.id !== envelope.id) failures.push(`response id ${response?.id} != ${envelope.id}`);
  if (response?.body !== envelope.body) failures.push("response body differs");
  if (response?.interop?.peer !== "node-matrixai") failures.push("response interop marker missing");
  if (response?.cert?.rik_fingerprint !== envelope.cert.rik_fingerprint) failures.push("response cert field differs");

  const evidence = {
    ok: failures.length === 0,
    case: "node-node-quic-one-envelope",
    started_at: startedAt,
    finished_at: new Date().toISOString(),
    duration_ms: Number(elapsedMs.toFixed(3)),
    base_commit: process.env.MF_BASE_COMMIT ?? null,
    node: process.version,
    platform: `${process.platform}-${process.arch}`,
    feature: facts,
    quic: {
      package: "@matrixai/quic",
      version: "2.0.9",
      platform_package: "@matrixai/quic-win32-x64",
      platform_version: "2.0.9",
      alpn: QUIC_ALPN,
      server_endpoint: server.endpoint,
      tls: "self-signed test leaf generated in memory; verifyPeer=false (loopback-only)",
    },
    envelope: {
      source: path.relative(repoRoot, vectorFile).replace(/\\/g, "/"),
      case: "valid-minimal",
      id: envelope.id,
      bytes: Buffer.byteLength(JSON.stringify(envelope), "utf8"),
    },
    requests_handled: requests.length,
    response_id: response?.id ?? null,
    response_interop: response?.interop ?? null,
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
  log("PASS node<->node quic one-envelope e2e");
  return 0;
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
