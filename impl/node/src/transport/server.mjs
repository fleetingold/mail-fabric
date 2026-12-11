// Minimal local transport server (P2 transport profile, docs/transport-v0.md).
// The frame codec, hello/version handshake, certificate/SAK chain admission,
// timestamp/replay checks, ack frames and the one-fsync dedup+spool journal are
// shared by every binding:
//   loopback-ipc (tcp://127.0.0.1:<port>), named-pipe (pipe://<name>, Windows)
//   and unix-socket (unix://<path>, POSIX).
//
// Scope limits, stated so they are not mistaken for conformance:
//   - no TLS/QUIC/WSS, no client authentication beyond the envelope signature;
//   - no peer/topic/principal policy or role checks;
//   - no revocation distribution beyond the caller-supplied trust file.
//
// Test-only crash injection: MF_TRANSPORT_CRASH_BEFORE_APPEND=1 exits 98 just
// before the journal append; MF_TRANSPORT_CRASH_AFTER_APPEND=1 exits 99 after
// the fsynced append and before the ack. They exist to prove crash recovery and
// are never enabled by production/default code.

import net from "node:net";
import fs from "node:fs";
import crypto from "node:crypto";
import { FrameDecoder, encodeFrame } from "./frame.mjs";
import { ackFrame, errorFrame, timestamp } from "./errors.mjs";
import { Journal } from "./journal.mjs";
import { admitEnvelope, isRealm } from "./envelope.mjs";
import { BROKER_ID } from "./status.mjs";
import { parseEndpoint } from "./endpoints.mjs";
import { BINDINGS, TransportNotImplementedError } from "./bindings.mjs";
import { TrustStore, loadTrustFile } from "./trust.mjs";

const HANDSHAKE_VERSION = { min: 0, max: 0 };

function connectionId(socket) {
  const peer = `${socket.remoteAddress ?? "local"}:${socket.remotePort ?? 0}`;
  return `sha256:${crypto
    .createHash("sha256")
    .update(`${peer}:${crypto.randomBytes(8).toString("hex")}`)
    .digest("hex")}`;
}

function helloFrame(impl, capabilities, realm) {
  return {
    type: "hello",
    v: 0,
    version: HANDSHAKE_VERSION,
    impl,
    capabilities,
    realm,
  };
}

function intersects(version) {
  if (!version || typeof version !== "object") return null;
  const { min, max } = version;
  if (!Number.isInteger(min) || !Number.isInteger(max) || min > max) return null;
  const low = Math.max(min, HANDSHAKE_VERSION.min);
  const high = Math.min(max, HANDSHAKE_VERSION.max);
  if (low > high) return null;
  return { min: low, max: high };
}

function prepareUnixSocketPath(socketPath) {
  try {
    const stats = fs.lstatSync(socketPath);
    if (!stats.isSocket()) {
      throw new Error(`unix socket path exists and is not a socket: ${socketPath}`);
    }
    fs.unlinkSync(socketPath);
  } catch (err) {
    if (err.code !== "ENOENT") throw err;
  }
}

function crashAfterAppendEnabled() {
  return process.env.MF_TRANSPORT_CRASH_AFTER_APPEND === "1";
}

function crashBeforeAppendEnabled() {
  return process.env.MF_TRANSPORT_CRASH_BEFORE_APPEND === "1";
}

export async function startServer({
  listen = null,
  binding = null,
  trust = null,
  trustFile = null,
  stateDir,
  realm = "local",
  broker = BROKER_ID,
  capabilities = ["ack", "dedup", "spool", "cert-chain", "replay-cache"],
  tls = false,
  now = () => new Date(),
} = {}) {
  if (tls) {
    throw new TransportNotImplementedError("tls", "transport-serve --tls is not implemented in this slice");
  }
  if (binding !== null) {
    const entry = BINDINGS[binding];
    if (!entry) throw new TransportNotImplementedError(String(binding), "unknown binding");
    if (entry.status !== "IMPLEMENTED") throw new TransportNotImplementedError(binding, entry.note);
  }
  if (!trust) {
    if (!trustFile) throw new Error("--trust <file> is required (certificate/SAK chain trust store)");
    trust = loadTrustFile(trustFile);
  }
  if (!(trust instanceof TrustStore)) throw new Error("trust must be a TrustStore");
  if (typeof stateDir !== "string" || stateDir.length === 0) throw new Error("--state-dir is required");
  if (!isRealm(realm)) throw new Error("--realm must match ^[a-z][a-z0-9-]{2,31}$");

  const journal = Journal.open(stateDir, {
    replayTtlMs: trust.defaults.replay_ttl_seconds * 1000,
    replayCapacity: trust.defaults.replay_capacity,
    now: now(),
  });

  let endpoint = listen;
  if (endpoint === null) {
    if (binding !== null && binding !== "loopback-ipc") {
      throw new Error(`--listen is required for binding ${binding}`);
    }
    endpoint = "tcp://127.0.0.1:0";
  }
  const parsed = parseEndpoint(endpoint);
  if (binding !== null && parsed.binding !== binding) {
    throw new Error(`endpoint ${endpoint} is ${parsed.binding}, not ${binding}`);
  }
  if (parsed.kind === "unix") prepareUnixSocketPath(parsed.path);

  const sockets = new Set();
  const server = net.createServer({ allowHalfOpen: false }, (socket) => {
    sockets.add(socket);
    if (parsed.kind === "tcp") socket.setNoDelay(true);
    const cid = connectionId(socket);
    let stage = "hello";
    let closed = false;

    const send = (frame) => {
      if (closed || socket.destroyed) return;
      try {
        socket.write(encodeFrame(frame));
      } catch {
        close();
      }
    };
    const close = () => {
      if (closed) return;
      closed = true;
      sockets.delete(socket);
      socket.end();
    };

    const onFrame = (frame) => {
      try {
        if (stage === "hello") {
          if (frame.type !== "hello") {
            send(errorFrame("E_PROTO", "first frame must be hello", { connectionId: cid }));
            close();
            return;
          }
          if (frame.v !== 0) {
            send(errorFrame("E_VERSION", "unsupported transport major version", { connectionId: cid }));
            close();
            return;
          }
          const negotiated = intersects(frame.version);
          if (!negotiated) {
            send(errorFrame("E_VERSION", "no protocol version intersection", { connectionId: cid }));
            close();
            return;
          }
          stage = "ready";
          send(helloFrame("node", capabilities, realm));
          return;
        }

        if (frame.type === "hello") {
          send(errorFrame("E_PROTO", "hello was already negotiated", { connectionId: cid }));
          close();
          return;
        }
        if (frame.type !== "envelope") {
          send(errorFrame("E_UNSUPPORTED", `unsupported frame type: ${String(frame.type)}`, { connectionId: cid }));
          close();
          return;
        }

        const at = now();
        const admitted = admitEnvelope(frame.envelope, trust, { now: at });
        if (!admitted.ok && admitted.kind === "frame") {
          send(errorFrame(admitted.code, admitted.message, { connectionId: cid }));
          close();
          return;
        }
        if (!admitted.ok) {
          send(ackFrame(frame.envelope.id, "rejected", admitted.code, { realm, broker, streamId: frame.stream_id, now: at }));
          return;
        }

        if (crashBeforeAppendEnabled()) {
          // Simulated crash after admission, before the journal append.
          process.exit(98);
        }

        let appended;
        try {
          const options = trust.optionsFor(admitted.originRealm);
          appended = journal.accept({
            originRealm: admitted.originRealm,
            msgId: admitted.msgId,
            keyId: admitted.keyId,
            nonce: admitted.nonce,
            envelope: frame.envelope,
            receivedAt: timestamp(at),
            now: at,
            replayTtlMs: options.replay_ttl_seconds * 1000,
            replayCapacity: options.replay_capacity,
          });
        } catch (err) {
          send(errorFrame("E_INTERNAL", `journal append failed: ${err.message}`, { connectionId: cid }));
          close();
          return;
        }
        if (appended.replay) {
          send(ackFrame(admitted.msgId, "rejected", "E_REPLAY", { realm, broker, streamId: frame.stream_id, now: at }));
          return;
        }
        if (crashAfterAppendEnabled() && !appended.duplicate) {
          // Simulated crash after the fsynced append, before the ack.
          process.exit(99);
        }
        send(
          ackFrame(admitted.msgId, appended.duplicate ? "duplicate" : "accepted", null, {
            realm,
            broker,
            streamId: frame.stream_id,
            now: at,
          })
        );
      } catch (err) {
        send(errorFrame("E_INTERNAL", `transport handler failed: ${err.message}`, { connectionId: cid }));
        close();
      }
    };

    const decoder = new FrameDecoder(onFrame, (err) => {
      send(errorFrame(err.code ?? "E_PROTO", err.message, { connectionId: cid }));
      close();
    });

    socket.on("data", (chunk) => decoder.push(chunk));
    socket.on("error", () => {
      closed = true;
      sockets.delete(socket);
    });
    socket.on("close", () => {
      closed = true;
      sockets.delete(socket);
    });
  });

  await new Promise((resolve, reject) => {
    server.once("error", reject);
    if (parsed.kind === "tcp") {
      server.listen({ host: parsed.host, port: parsed.port, backlog: 4096 }, resolve);
    } else {
      server.listen(parsed.path, resolve);
    }
  });
  const actual = server.address();
  const actualEndpoint = parsed.kind === "tcp" ? `tcp://127.0.0.1:${actual.port}` : parsed.endpoint;

  return {
    endpoint: actualEndpoint,
    binding: parsed.binding,
    journal,
    trust,
    server,
    async close() {
      for (const socket of sockets) socket.destroy();
      sockets.clear();
      await new Promise((resolve) => server.close(() => resolve()));
      if (parsed.kind === "unix") {
        try {
          fs.rmSync(parsed.path, { force: true });
        } catch {
          // Best-effort cleanup of our own socket path; never fail a close on it.
        }
      }
    },
  };
}
