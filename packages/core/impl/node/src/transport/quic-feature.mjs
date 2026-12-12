// Optional Node QUIC feature module (experimental, 2026-12-13).
//
// This module is NOT part of the default transport pipeline. `parseEndpoint`
// and `createServer` keep refusing `quic://` with E_UNSUPPORTED; a caller must
// opt in explicitly and use this module's server/client helpers.
//
// Gate: `MAIL_FABRIC_FEATURE_QUIC=1` or `--features quic` (also
// `--features=quic` and comma-separated feature lists). Without the gate the
// optional native dependency is never imported. With the gate, a missing or
// unloadable `@matrixai/quic` fails closed with exit code 3; nothing falls back
// to TCP/TLS or to a silently disabled feature.
//
// The QUIC stack is @matrixai/quic 2.0.9 (quiche via napi-rs) with the
// platform package @matrixai/quic-win32-x64 2.0.9 pinned in the root
// optionalDependencies. Only Windows x64 has been exercised. No HTTP/3, no
// 0-RTT, no migration and no production claim.

import { createHmac, randomBytes, randomFillSync, timingSafeEqual } from "node:crypto";
import { encodeFrame, FrameDecoder } from "./frame.mjs";
import { TransportNotImplementedError } from "./bindings.mjs";

export const QUIC_FEATURE_ENV = "MAIL_FABRIC_FEATURE_QUIC";
export const QUIC_FEATURE_NAME = "quic";
export const QUIC_PACKAGE = "@matrixai/quic";
export const QUIC_PACKAGE_VERSION = "2.0.9";
export const QUIC_PLATFORM_PACKAGE = "@matrixai/quic-win32-x64";
export const QUIC_ALPN = "mf/0";

export class QuicFeatureError extends TransportNotImplementedError {
  constructor(message, { code = "E_UNSUPPORTED", exitCode = 3, cause = null } = {}) {
    super("quic", message);
    this.name = "QuicFeatureError";
    this.code = code;
    this.exitCode = exitCode;
    if (cause !== null) this.cause = cause;
  }
}

function featureListFromArgs(argv) {
  const list = [];
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (arg === "--features") {
      if (index + 1 < argv.length) list.push(argv[index + 1]);
    } else if (arg.startsWith("--features=")) {
      list.push(arg.slice("--features=".length));
    }
  }
  return list.flatMap((value) => value.split(",")).map((value) => value.trim());
}

// True only for an explicit feature request. The environment value must be the
// exact string "1"; any other value (including "true") keeps the feature off.
export function featureRequested({ argv = process.argv.slice(2), env = process.env } = {}) {
  if (env[QUIC_FEATURE_ENV] === "1") return true;
  return featureListFromArgs(argv).includes(QUIC_FEATURE_NAME);
}

export function quicFeatureFacts({ argv = process.argv.slice(2), env = process.env } = {}) {
  return {
    feature: QUIC_FEATURE_NAME,
    enabled: featureRequested({ argv, env }),
    env: QUIC_FEATURE_ENV,
    package: QUIC_PACKAGE,
    version: QUIC_PACKAGE_VERSION,
    platform_package: process.platform === "win32" && process.arch === "x64" ? QUIC_PLATFORM_PACKAGE : null,
    platform: `${process.platform}-${process.arch}`,
    exercised_platform: "win32-x64",
    alpn: QUIC_ALPN,
    production: false,
  };
}

// Dynamic import behind the feature gate. The default path never reaches this
// function with a true gate, so `@matrixai/quic` (and its native binary) is not
// loaded by `npm test`, `transport-status` or any default transport command.
export async function loadQuicRuntime(options = {}) {
  if (!featureRequested(options)) {
    throw new QuicFeatureError(
      `QUIC is an opt-in experimental feature; set ${QUIC_FEATURE_ENV}=1 or pass ` +
        `\`--features quic\`. The default transport path does not import ${QUIC_PACKAGE}.`
    );
  }
  let module;
  try {
    module = await import(QUIC_PACKAGE);
  } catch (err) {
    throw new QuicFeatureError(
      `QUIC feature enabled but ${QUIC_PACKAGE}@${QUIC_PACKAGE_VERSION} could not be loaded ` +
        `(fail-closed): ${err?.message ?? err}`,
      { cause: err }
    );
  }
  for (const name of ["QUICServer", "QUICClient", "events"]) {
    if (module[name] === undefined) {
      throw new QuicFeatureError(
        `QUIC feature enabled but ${QUIC_PACKAGE}@${QUIC_PACKAGE_VERSION} is missing export ${name} (fail-closed)`
      );
    }
  }
  return {
    QUICServer: module.QUICServer,
    QUICClient: module.QUICClient,
    events: module.events,
    facts: quicFeatureFacts(options),
  };
}

// @matrixai/quic requires a crypto provider object at TLS setup. The test peer
// uses a throwaway HMAC key on the server side and OS randomness on the client
// side; this is a loopback test harness, not an identity provider.
function serverCrypto() {
  const key = randomBytes(32);
  const keyBytes = key.buffer.slice(key.byteOffset, key.byteOffset + key.byteLength);
  return {
    key: keyBytes,
    ops: {
      sign: async (cryptoKey, data) => {
        const hmac = createHmac("sha256", Buffer.from(cryptoKey));
        hmac.update(Buffer.from(data));
        return hmac.digest().buffer;
      },
      verify: async (cryptoKey, data, signature) => {
        const hmac = createHmac("sha256", Buffer.from(cryptoKey));
        hmac.update(Buffer.from(data));
        const expected = hmac.digest();
        const actual = Buffer.from(signature);
        return expected.length === actual.length && timingSafeEqual(expected, actual);
      },
    },
  };
}

function clientCrypto() {
  return {
    ops: {
      randomBytes: async (data) => {
        randomFillSync(new Uint8Array(data));
      },
    },
  };
}

async function readAll(readable) {
  const chunks = [];
  for await (const chunk of readable) chunks.push(Buffer.from(chunk));
  return Buffer.concat(chunks);
}

function decodeOneFrame(buffer) {
  let value = null;
  let failure = null;
  const decoder = new FrameDecoder(
    (frame) => {
      if (value === null) value = frame;
    },
    (err) => {
      failure = err;
    }
  );
  decoder.push(buffer);
  if (failure !== null) throw failure;
  if (value === null) throw new Error("QUIC stream ended without a complete mf/0 frame");
  return value;
}

// Start a loopback QUIC server that serves one mf/0 frame per bidirectional
// stream. `onEnvelope(value)` returns the response object to frame back, or
// throws; a thrown error closes the stream without a response.
export async function startQuicEnvelopeServer({
  certPem,
  keyPem,
  host = "127.0.0.1",
  onEnvelope,
  maxIdleTimeout = 5000,
  runtime = null,
} = {}) {
  if (host !== "127.0.0.1") throw new Error("QUIC test server must bind 127.0.0.1");
  if (typeof certPem !== "string" || typeof keyPem !== "string") {
    throw new Error("QUIC server requires certPem and keyPem");
  }
  if (typeof onEnvelope !== "function") throw new Error("QUIC server requires onEnvelope(value)");
  const { QUICServer, events } = runtime ?? (await loadQuicRuntime());

  const server = new QUICServer({
    crypto: serverCrypto(),
    config: {
      key: keyPem,
      cert: certPem,
      verifyPeer: false,
      maxIdleTimeout,
      applicationProtos: [QUIC_ALPN],
    },
  });

  const handled = [];
  server.addEventListener(events.EventQUICServerConnection.name, (connectionEvent) => {
    const connection = connectionEvent.detail;
    connection.addEventListener(events.EventQUICConnectionStream.name, (streamEvent) => {
      const stream = streamEvent.detail;
      void (async () => {
        try {
          const request = decodeOneFrame(await readAll(stream.readable));
          handled.push(request);
          const response = await onEnvelope(request);
          const writer = stream.writable.getWriter();
          await writer.write(encodeFrame(response));
          await writer.close();
        } catch {
          // Fail closed: no response frame on an invalid request.
        }
      })();
    });
  });

  await server.start({ host });
  return {
    port: server.port,
    endpoint: `quic://${host}:${server.port}`,
    handled,
    close: async () => {
      await server.stop({ force: true }).catch(() => {});
    },
  };
}

// Connect to a loopback QUIC endpoint, send exactly one mf/0 frame and return
// the decoded response frame. The client verifies nothing (verifyPeer:false) —
// this harness is loopback-only and must not be used as a trust policy.
export async function sendQuicEnvelope({
  port,
  envelope,
  host = "127.0.0.1",
  maxIdleTimeout = 5000,
  runtime = null,
} = {}) {
  if (!Number.isInteger(port) || port <= 0 || port > 65535) throw new Error("QUIC client requires a nonzero port");
  const { QUICClient } = runtime ?? (await loadQuicRuntime());
  const client = await QUICClient.createQUICClient({
    host,
    port,
    localHost: host,
    crypto: clientCrypto(),
    config: {
      verifyPeer: false,
      maxIdleTimeout,
      applicationProtos: [QUIC_ALPN],
    },
  });
  try {
    const stream = client.connection.newStream("bidi");
    const writer = stream.writable.getWriter();
    await writer.write(encodeFrame(envelope));
    await writer.close();
    return decodeOneFrame(await readAll(stream.readable));
  } finally {
    await client.destroy({ force: true }).catch(() => {});
  }
}
