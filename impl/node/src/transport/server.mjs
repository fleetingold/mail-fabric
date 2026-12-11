// Minimal local transport server (P2 transport profile, docs/transport-v0.md).
// The frame codec, hello/version handshake, envelope admission, ack frames and
// the one-fsync dedup+spool journal are shared by every binding:
//   loopback-ipc (tcp://127.0.0.1:<port>), named-pipe (pipe://<name>, Windows)
//   and unix-socket (unix://<path>, POSIX).
//
// Scope limits, stated so they are not mistaken for conformance:
//   - no TLS/QUIC/WSS, no client authentication beyond the envelope signature;
//   - no timestamp window, certificate/SAK chain or policy validation;
//   - no strict duplicate-JSON-key rejection (same known gap as the L2 slice).

import net from "node:net";
import fs from "node:fs";
import crypto from "node:crypto";
import { FrameDecoder, encodeFrame } from "./frame.mjs";
import { ackFrame, errorFrame, timestamp } from "./errors.mjs";
import { Journal } from "./journal.mjs";
import { admitEnvelope, isValidRealm } from "./envelope.mjs";
import { BROKER_ID } from "./status.mjs";
import { parseEndpoint } from "./endpoints.mjs";
import { BINDINGS, TransportNotImplementedError } from "./bindings.mjs";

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

export async function startServer({
  listen = null,
  binding = null,
  publicKeyB64,
  stateDir,
  realm = "local",
  broker = BROKER_ID,
  capabilities = ["ack", "dedup", "spool"],
  tls = false,
} = {}) {
  if (tls) {
    throw new TransportNotImplementedError("tls", "transport-serve --tls is not implemented in this slice");
  }
  if (binding !== null) {
    const entry = BINDINGS[binding];
    if (!entry) throw new TransportNotImplementedError(String(binding), "unknown binding");
    if (entry.status !== "IMPLEMENTED") throw new TransportNotImplementedError(binding, entry.note);
  }
  if (typeof publicKeyB64 !== "string" || publicKeyB64.length === 0) {
    throw new Error("--public-key is required (base64url Ed25519 public key)");
  }
  const keyBytes = Buffer.from(publicKeyB64, "base64url");
  if (keyBytes.length !== 32) throw new Error("--public-key must decode to 32 bytes");
  if (!isValidRealm(realm)) throw new Error("--realm must match ^[a-z][a-z0-9-]{2,31}$");
  const journal = Journal.open(stateDir);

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

        const admitted = admitEnvelope(frame.envelope, publicKeyB64);
        if (!admitted.ok && admitted.kind === "frame") {
          send(errorFrame(admitted.code, admitted.message, { connectionId: cid }));
          close();
          return;
        }
        if (!admitted.ok) {
          send(ackFrame(frame.envelope.id, "rejected", admitted.code, { realm, broker, streamId: frame.stream_id }));
          return;
        }

        let appended;
        try {
          appended = journal.accept(admitted.originRealm, admitted.msgId, frame.envelope, timestamp());
        } catch (err) {
          send(errorFrame("E_INTERNAL", `journal append failed: ${err.message}`, { connectionId: cid }));
          close();
          return;
        }
        send(
          ackFrame(admitted.msgId, appended.duplicate ? "duplicate" : "accepted", null, {
            realm,
            broker,
            streamId: frame.stream_id,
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
  const actualEndpoint =
    parsed.kind === "tcp" ? `tcp://127.0.0.1:${actual.port}` : parsed.endpoint;

  return {
    endpoint: actualEndpoint,
    binding: parsed.binding,
    journal,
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
