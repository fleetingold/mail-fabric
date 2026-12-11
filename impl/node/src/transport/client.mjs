// Minimal loopback transport client for the P2 profile. One connection carries
// one hello handshake and then sequential request/ack exchanges.

import net from "node:net";
import { FrameDecoder, encodeFrame } from "./frame.mjs";

export class TransportError extends Error {
  constructor(code, message, frame = null) {
    super(message);
    this.name = "TransportError";
    this.code = code;
    this.frame = frame;
  }
}

function parseEndpoint(endpoint) {
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    throw new TransportError("E_PROTO", `invalid endpoint: ${endpoint}`);
  }
  if (url.protocol !== "tcp:") throw new TransportError("E_PROTO", "only tcp:// endpoints are implemented");
  const port = Number(url.port);
  if (!Number.isInteger(port) || port <= 0 || port > 65535) {
    throw new TransportError("E_PROTO", "endpoint must carry a port");
  }
  return { host: url.hostname, port };
}

export class TransportClient {
  constructor(socket) {
    this.socket = socket;
    this.hello = null;
    this.pending = [];
    this.closed = false;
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

  static async connect({ endpoint, version = { min: 0, max: 0 }, timeoutMs = 10000 } = {}) {
    const { host, port } = parseEndpoint(endpoint);
    const socket = net.createConnection({ host, port });
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new TransportError("E_INTERNAL", "connect timeout")), timeoutMs);
      socket.once("connect", () => {
        clearTimeout(timer);
        resolve();
      });
      socket.once("error", (err) => {
        clearTimeout(timer);
        reject(new TransportError("E_INTERNAL", `connect failed: ${err.message}`));
      });
    });
    socket.setNoDelay(true);
    const client = new TransportClient(socket);
    await client.#handshake(version, timeoutMs);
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
