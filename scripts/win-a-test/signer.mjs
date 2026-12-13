#!/usr/bin/env node
// Test-only signer service for the win-a-test realm.
//
// It holds a synthetic bridge SAK (and an untrusted rogue SAK used only by the
// negative tests), signs `mf/0` envelopes and sends them to the loopback broker
// over mTLS. It listens on 127.0.0.1:<random port> and exposes only a small
// test API: /health, /probe, /sign, /send. It never reads a mailbox, DSH state,
// a production key store or a credential file.
//
// The config file is created outside the repository by win-a-test.mjs and is
// mode 0600. Private keys are loaded into memory only; this process never logs
// them.

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { TransportClient, TransportError } from "../../packages/core/impl/node/src/transport/client.mjs";
import { loadIdentityForSigner, makeEnvelope, nowIso, readJson } from "./lib.mjs";

const MAX_BODY = 1024 * 1024;
const READY_PREFIX = "MF_SIGNER_READY ";

function option(args, name) {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : null;
}

function fail(message) {
  process.stderr.write(`win-a-test signer: ${message}\n`);
  process.exit(2);
}

const configFile = option(process.argv.slice(2), "--config");
if (!configFile) fail("--config <file> is required");

let config;
try {
  config = readJson(configFile);
} catch (err) {
  fail(`cannot read config: ${err.message}`);
}
if (!config.endpoint || !config.tls?.ca_file || !config.tls?.client_cert_file || !config.tls?.client_key_file) {
  fail("config must carry endpoint and tls.ca_file/client_cert_file/client_key_file");
}
if (!config.identities || !config.identities.bridge) fail("config.identities.bridge is required");

const identities = {};
for (const [name, raw] of Object.entries(config.identities)) {
  identities[name] = loadIdentityForSigner(raw);
}

const clientCertPem = fs.readFileSync(config.tls.client_cert_file, "utf8");
const clientCert = new crypto.X509Certificate(clientCertPem);
const certFingerprint = `SHA256:${crypto.createHash("sha256").update(clientCert.raw).digest("hex")}`;
const bridge = identities.bridge;
let last = null;

function logEvent(kind, detail = {}) {
  process.stdout.write(`${JSON.stringify({ at: nowIso(), kind, ...detail })}\n`);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY) {
        reject(new Error("request body is too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw.length === 0 ? {} : JSON.parse(raw));
      } catch (err) {
        reject(new Error(`request body is not JSON: ${err.message}`));
      }
    });
    req.on("error", reject);
  });
}

function writeJson(res, status, value) {
  const body = `${JSON.stringify(value)}\n`;
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(body),
    "cache-control": "no-store",
  });
  res.end(body);
}

function connectOptions(body) {
  const endpoint = body.endpoint ?? config.endpoint;
  const withClientCert = body.clientCert !== false;
  if (typeof endpoint !== "string" || !/^(tls|tcp):\/\/(127\.0\.0\.1|\[::1\]):\d+$/.test(endpoint)) {
    throw new Error("endpoint must be a loopback tls:// or tcp:// URL");
  }
  const capabilities = Array.isArray(body.capabilities)
    ? body.capabilities.filter((item) => typeof item === "string")
    : ["ack", "dedup", "policy/1"];
  return {
    endpoint,
    caFile: config.tls.ca_file,
    serverName: config.tls.server_name ?? null,
    ...(withClientCert
      ? { clientCertFile: config.tls.client_cert_file, clientKeyFile: config.tls.client_key_file }
      : {}),
    capabilities,
    timeoutMs: body.timeoutMs ?? 10000,
  };
}

function summarizeHello(client) {
  return {
    type: client.hello?.type ?? null,
    v: client.hello?.v ?? null,
    impl: client.hello?.impl ?? null,
    realm: client.hello?.realm ?? null,
    capabilities: client.hello?.capabilities ?? [],
    version: client.hello?.version ?? null,
    transport: client.hello?.transport ?? null,
  };
}

function summarizeTls(client) {
  const tls = client.tlsInfo ?? {};
  return {
    active: tls.active === true,
    protocol: tls.protocol ?? null,
    cipher: tls.cipher ?? null,
    authorized: tls.authorized === true,
    client_cert_subject_cn: tls.client_cert_subject_cn ?? null,
    client_cert_issuer_cn: tls.client_cert_issuer_cn ?? null,
    client_cert_fingerprint: tls.client_cert_fingerprint ?? null,
    peer_subject_cn: tls.peer_subject_cn ?? null,
    peer_fingerprint: tls.peer_fingerprint ?? null,
  };
}

function transportFailure(err) {
  if (err instanceof TransportError) {
    const frame = err.frame ?? {};
    const retryAfter =
      frame.retry_after_ms ?? frame.payload?.retry_after_ms ?? frame.payload?.error?.retry_after_ms ?? null;
    return { code: err.code, message: err.message, retry_after_ms: retryAfter };
  }
  return { code: "E_INTERNAL", message: err.message, retry_after_ms: null };
}

async function sendEnvelope(envelope, body) {
  let client = null;
  try {
    client = await TransportClient.connect(connectOptions(body));
    const frame = await client.sendEnvelope(envelope, { timeoutMs: body.timeoutMs ?? 15000 });
    const ack = frame?.payload ?? frame;
    const result = {
      ok: true,
      endpoint: body.endpoint ?? config.endpoint,
      hello: summarizeHello(client),
      tls: summarizeTls(client),
      ack: {
        state: ack?.state ?? null,
        code: ack?.code ?? null,
        id: ack?.id ?? null,
        realm: ack?.realm ?? null,
        broker: ack?.broker ?? null,
      },
    };
    last = { at: nowIso(), kind: "send", ok: true, state: result.ack.state, code: result.ack.code };
    return result;
  } catch (err) {
    const error = transportFailure(err);
    last = { at: nowIso(), kind: "send", ok: false, code: error.code };
    return { ok: false, endpoint: body.endpoint ?? config.endpoint, error };
  } finally {
    client?.close();
  }
}

function envelopeSummary(envelope) {
  if (!envelope || typeof envelope !== "object") return null;
  return {
    id: envelope.id,
    nonce: envelope.nonce,
    from: envelope.from,
    to: envelope.to,
    topic: envelope.topic,
    issued_at: envelope.issued_at,
    expires_at: envelope.expires_at,
    sig_key_id: envelope.sig?.key_id ?? null,
    has_cert: typeof envelope.cert?.sak_cert === "string",
  };
}

function identityFromBody(body) {
  const name = body.identity ?? "bridge";
  const identity = identities[name];
  if (!identity) throw new Error(`unknown identity ${JSON.stringify(name)}`);
  return identity;
}

function buildEnvelope(body) {
  if (body.envelope !== undefined) {
    if (!body.envelope || typeof body.envelope !== "object" || Array.isArray(body.envelope)) {
      throw new Error("body.envelope must be an object");
    }
    return { envelope: body.envelope, identity: null, prepared: true };
  }
  const identity = identityFromBody(body);
  const envelope = makeEnvelope(identity, {
    id: body.id,
    nonce: body.nonce,
    to: body.to,
    topic: body.topic,
    body: body.body,
    body_type: body.body_type,
    reply_to: body.reply_to,
    expect: body.expect,
    seq: body.seq,
    headers: body.headers,
    ext: body.ext,
    policy: body.policy,
    now: body.nowMs ?? Date.now(),
  });
  return { envelope, identity, prepared: false };
}

async function handle(req, res) {
  const url = new URL(req.url, "http://127.0.0.1");
  if (req.method === "GET" && url.pathname === "/health") {
    writeJson(res, 200, {
      ok: true,
      at: nowIso(),
      pid: process.pid,
      realm: config.realm,
      endpoint: config.endpoint,
      device_id: config.device_id,
      key_id: bridge.keyId,
      cert_fingerprint: certFingerprint,
      identities: Object.fromEntries(
        Object.entries(identities).map(([name, identity]) => [
          name,
          { realm: identity.realm, key_id: identity.keyId, subject: identity.subject, rik_fingerprint: identity.rikFingerprint },
        ])
      ),
      last,
    });
    return;
  }
  if (req.method !== "POST") {
    writeJson(res, 405, { ok: false, error: { code: "E_PROTO", message: "method not allowed" } });
    return;
  }
  const body = await readBody(req);
  if (url.pathname === "/probe") {
    let client = null;
    try {
      client = await TransportClient.connect(connectOptions(body));
      writeJson(res, 200, {
        ok: true,
        endpoint: body.endpoint ?? config.endpoint,
        binding: client.binding,
        hello: summarizeHello(client),
        tls: summarizeTls(client),
      });
    } catch (err) {
      writeJson(res, 200, { ok: false, endpoint: body.endpoint ?? config.endpoint, error: transportFailure(err) });
    } finally {
      client?.close();
    }
    return;
  }
  if (url.pathname === "/sign") {
    const { envelope, identity } = buildEnvelope({ ...body, envelope: undefined });
    const summary = envelopeSummary(envelope);
    logEvent("sign", { id: summary.id, key_id: summary.sig_key_id, identity: identity?.keyId ?? null });
    writeJson(res, 200, { ok: true, identity_key_id: identity.keyId, envelope });
    return;
  }
  if (url.pathname === "/send") {
    const { envelope } = buildEnvelope(body);
    const summary = envelopeSummary(envelope);
    logEvent("send.request", { id: summary.id, key_id: summary.sig_key_id, to: summary.to, endpoint: body.endpoint ?? config.endpoint });
    const result = await sendEnvelope(envelope, body);
    logEvent("send.result", { id: summary.id, ok: result.ok, ack: result.ack, error: result.error });
    writeJson(res, 200, { ...result, envelope: summary });
    return;
  }
  writeJson(res, 404, { ok: false, error: { code: "E_PROTO", message: "unknown path" } });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    logEvent("request.failed", { path: req.url, message: err.message });
    if (!res.headersSent) writeJson(res, 400, { ok: false, error: { code: "E_PROTO", message: err.message } });
    else res.destroy();
  });
});

server.on("error", (err) => fail(`http server error: ${err.message}`));
server.listen(0, "127.0.0.1", () => {
  const address = server.address();
  const url = `http://127.0.0.1:${address.port}`;
  process.stdout.write(
    `${READY_PREFIX}${JSON.stringify({
      impl: "win-a-test-signer",
      url,
      host: "127.0.0.1",
      port: address.port,
      pid: process.pid,
      realm: config.realm,
      device_id: config.device_id,
      key_id: bridge.keyId,
      cert_fingerprint: certFingerprint,
      identities: Object.keys(identities),
    })}\n`
  );
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 2000).unref();
}
process.once("SIGINT", shutdown);
process.once("SIGTERM", shutdown);
