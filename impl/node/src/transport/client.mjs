// Minimal local transport client for the P2/WSS profile. One connection carries
// one hello handshake and then sequential request/ack exchanges, over loopback
// TCP (TLS off/on), WebSocket (ws/wss), a Windows named pipe or a POSIX AF_UNIX
// socket.
//
// TLS trust is pinned: the caller supplies `caFile` (`--tls-ca`); the system
// trust store is never consulted. The server certificate identity is verified
// against the endpoint host (127.0.0.1) or `serverName` (`--tls-server-name`).
// There is no client certificate/mTLS.

import net from "node:net";
import tls from "node:tls";
import { FrameDecoder, encodeFrame } from "./frame.mjs";
import { parseEndpoint } from "./endpoints.mjs";
import { clientTlsOptions, tlsInfoOf } from "./tls.mjs";
import { connectWebSocket } from "./websocket.mjs";

export class TransportError extends Error {
  constructor(code, message, frame = null) {
    super(message);
    this.name = "TransportError";
    this.code = code;
    this.frame = frame;
  }
}

function tlsFailure(err) {
  return new TransportError("E_TLS", `TLS handshake failed: ${err.code ? `${err.code}: ` : ""}${err.message}`);
}

function waitForEvent(socket, event, timeoutMs, label) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => finish(new TransportError("E_INTERNAL", `${label} timeout`)), timeoutMs);
    const cleanup = () => {
      clearTimeout(timer);
      socket.removeListener(event, onEvent);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
    };
    const finish = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (err) reject(err);
      else resolve();
    };
    const onEvent = () => finish(null);
    const onError = (err) => finish(event === "secureConnect" ? tlsFailure(err) : new TransportError("E_INTERNAL", err.message));
    const onClose = () => finish(new TransportError("E_INTERNAL", `${label} closed before ready`));
    socket.once(event, onEvent);
    socket.once("error", onError);
    socket.once("close", onClose);
  });
}

async function openStream(parsed, { timeoutMs, caFile, serverName }) {
  if (parsed.kind === "tcp" || parsed.kind === "pipe" || parsed.kind === "unix") {
    const socket =
      parsed.kind === "tcp"
        ? net.createConnection({ host: parsed.host, port: parsed.port })
        : net.createConnection(parsed.path);
    socket.once("error", () => {});
    await waitForEvent(socket, "connect", timeoutMs, "connect");
    if (parsed.kind === "tcp") socket.setNoDelay(true);
    return { stream: socket, tlsInfo: { active: false } };
  }

  if (parsed.kind === "tls" || parsed.kind === "wss") {
    const { options } = clientTlsOptions({ caFile, serverName, host: parsed.host });
    const socket = tls.connect({ host: parsed.host, port: parsed.port, ...options });
    socket.once("error", () => {});
    await waitForEvent(socket, "secureConnect", timeoutMs, "TLS handshake");
    const tlsInfo = { ...tlsInfoOf(socket), servername: socket.servername || serverName || null };
    if (parsed.kind === "tls") {
      if (typeof socket.setNoDelay === "function") socket.setNoDelay(true);
      return { stream: socket, tlsInfo };
    }
    const stream = await connectWebSocket(socket, {
      host: `${parsed.host}:${parsed.port}`,
      path: parsed.path,
      timeoutMs,
    });
    return { stream, tlsInfo };
  }

  if (parsed.kind === "ws") {
    const socket = net.createConnection({ host: parsed.host, port: parsed.port });
    socket.once("error", () => {});
    await waitForEvent(socket, "connect", timeoutMs, "connect");
    socket.setNoDelay(true);
    const stream = await connectWebSocket(socket, {
      host: `${parsed.host}:${parsed.port}`,
      path: parsed.path,
      timeoutMs,
    });
    return { stream, tlsInfo: { active: false } };
  }

  throw new TransportError("E_UNSUPPORTED", `unsupported endpoint kind ${parsed.kind}`);
}

export class TransportClient {
  constructor(socket, { binding = null, endpoint = null, tlsInfo = { active: false } } = {}) {
    this.socket = socket;
    this.hello = null;
    this.pending = [];
    this.closed = false;
    this.binding = binding;
    this.endpoint = endpoint;
    this.tlsInfo = tlsInfo;
    this.decoder = new FrameDecoder(
      (frame) => this.#onFrame(frame),
      (err) => this.#failAll(new TransportError(err.code ?? "E_PROTO", err.message))
    );
    socket.on("data", (chunk) => this.decoder.push(chunk));
    socket.on("error", (err) => this.#failAll(new TransportError("E_INTERNAL", err.message)));
    socket.on("close", () => {
      this.closed = true;
      this.#failAll(new TransportError("E_INTERNAL", "connection closed"));
    });
  }

  static async connect({
    endpoint,
    version = { min: 0, max: 0 },
    timeoutMs = 10000,
    caFile = null,
    serverName = null,
  } = {}) {
    const parsed = parseEndpoint(endpoint, { role: "connect" });
    let opened;
    try {
      opened = await openStream(parsed, { timeoutMs, caFile, serverName });
    } catch (err) {
      if (err instanceof TransportError) throw err;
      throw new TransportError(err.code ?? "E_INTERNAL", err.message);
    }
    const client = new TransportClient(opened.stream, {
      binding: parsed.binding,
      endpoint: parsed.endpoint,
      tlsInfo: opened.tlsInfo,
    });
    try {
      await client.#handshake(version, timeoutMs);
    } catch (err) {
      client.close();
      throw err;
    }
    return client;
  }

  async #handshake(version, timeoutMs) {
    this.socket.write(
      encodeFrame({
        type: "hello",
        v: 0,
        version,
        impl: "node-client",
        capabilities: ["ack", "dedup"],
        transport: { binding: this.binding, tls: this.tlsInfo },
      })
    );
    const frame = await this.#next(timeoutMs);
    if (frame.type === "error") {
      throw new TransportError(frame.payload?.code ?? "E_PROTO", frame.payload?.message ?? "handshake rejected", frame);
    }
    if (frame.type !== "hello" || frame.v !== 0) {
      throw new TransportError("E_PROTO", "server did not answer hello", frame);
    }
    this.hello = frame;
  }

  #onFrame(frame) {
    const waiter = this.pending.shift();
    if (!waiter) return;
    clearTimeout(waiter.timer);
    waiter.resolve(frame);
  }

  #next(timeoutMs = 10000) {
    if (this.closed) return Promise.reject(new TransportError("E_INTERNAL", "connection closed"));
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const index = this.pending.indexOf(entry);
        if (index >= 0) this.pending.splice(index, 1);
        reject(new TransportError("E_INTERNAL", "response timeout"));
      }, timeoutMs);
      const entry = { resolve, reject, timer };
      this.pending.push(entry);
    });
  }

  #failAll(err) {
    const pending = this.pending;
    this.pending = [];
    for (const waiter of pending) {
      clearTimeout(waiter.timer);
      waiter.reject(err);
    }
  }

  async sendEnvelope(envelope, { timeoutMs = 30000, streamId = 0 } = {}) {
    this.socket.write(encodeFrame({ type: "envelope", v: 0, stream_id: streamId, envelope }));
    const frame = await this.#next(timeoutMs);
    if (frame.type === "error") {
      throw new TransportError(frame.payload?.code ?? "E_PROTO", frame.payload?.message ?? "transport error", frame);
    }
    if (frame.type !== "ack") throw new TransportError("E_PROTO", "expected ack frame", frame);
    return frame;
  }

  close() {
    this.closed = true;
    this.socket.end();
  }
}
