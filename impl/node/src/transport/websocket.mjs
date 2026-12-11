// Minimal RFC 6455 WebSocket transport used by the WSS/TLS slice.
//
// One WebSocket binary message carries one or more bytes of the mf/0 frame
// stream. The mf frame codec is unchanged: a 4-byte big-endian length followed
// by JSON. Text frames are rejected (opcode 0x3 close), control frames are
// handled, and client-to-server frames must be masked.
//
// This is deliberately a small server/client pair for a same-host, test/P2
// transport, not a general-purpose WebSocket implementation. No extensions
// (permessage-deflate) are negotiated.

import crypto from "node:crypto";
import { Duplex } from "node:stream";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES = 16 * 1024;
const MAX_WS_PAYLOAD = 1024 * 1024 + 4;
const WS_OPCODE = { continuation: 0x0, text: 0x1, binary: 0x2, close: 0x8, ping: 0x9, pong: 0xa };

export class WebSocketError extends Error {
  constructor(message, code = "E_WS") {
    super(message);
    this.name = "WebSocketError";
    this.code = code;
  }
}

export function acceptKeyOf(key) {
  return crypto.createHash("sha1").update(`${key}${GUID}`, "ascii").digest("base64");
}

function frameOf(opcode, payload, { masked, fin = true }) {
  const body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  if (body.length > MAX_WS_PAYLOAD) throw new WebSocketError("websocket payload too large", "E_TOO_LARGE");
  const first = (fin ? 0x80 : 0x00) | (opcode & 0x0f);
  let header;
  if (body.length < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = first;
    header[1] = (masked ? 0x80 : 0x00) | body.length;
  } else if (body.length <= 0xffff) {
    header = Buffer.allocUnsafe(4);
    header[0] = first;
    header[1] = (masked ? 0x80 : 0x00) | 126;
    header.writeUInt16BE(body.length, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = first;
    header[1] = (masked ? 0x80 : 0x00) | 127;
    header.writeUInt32BE(Math.floor(body.length / 2 ** 32), 2);
    header.writeUInt32BE(body.length >>> 0, 6);
  }
  if (!masked) return Buffer.concat([header, body]);
  const mask = crypto.randomBytes(4);
  const maskedBody = Buffer.allocUnsafe(body.length);
  for (let i = 0; i < body.length; i++) maskedBody[i] = body[i] ^ mask[i & 3];
  return Buffer.concat([header, mask, maskedBody]);
}

function headerValue(headers, name) {
  const value = headers[name];
  return Array.isArray(value) ? value.join(", ") : value ?? "";
}

// Reads an HTTP/1.1 message head and preserves any bytes after it. No body is
// expected on a WebSocket upgrade request or on the 101 response.
function readHttpHead(socket, timeoutMs) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    let settled = false;
    const timer = setTimeout(() => finish(new WebSocketError("websocket HTTP head timeout")), timeoutMs);
    const cleanup = () => {
      clearTimeout(timer);
      socket.removeListener("data", onData);
      socket.removeListener("error", onError);
      socket.removeListener("close", onClose);
    };
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (err) reject(err);
      else resolve(value);
    };
    const onData = (chunk) => {
      if (process.env.MF_TRANSPORT_DEBUG === "1") {
        process.stderr.write(`ws: http head chunk ${chunk.length} bytes\n`);
      }
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_HTTP_HEADER_BYTES) {
        finish(new WebSocketError("websocket HTTP head exceeds limit", "E_TOO_LARGE"));
        return;
      }
      const end = buffer.indexOf("\r\n\r\n");
      if (end < 0) return;
      finish(null, { head: buffer.subarray(0, end).toString("latin1"), leftover: buffer.subarray(end + 4) });
    };
    const onError = (err) => finish(new WebSocketError(`websocket socket error: ${err.message}`));
    const onClose = () => finish(new WebSocketError("websocket socket closed during handshake"));    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("close", onClose);
  });
}

function parseHead(text) {
  const lines = text.split("\r\n");
  const start = lines.shift() ?? "";
  const headers = Object.create(null);
  for (const line of lines) {
    const index = line.indexOf(":");
    if (index <= 0) throw new WebSocketError("malformed HTTP header");
    const name = line.slice(0, index).trim().toLowerCase();
    const value = line.slice(index + 1).trim();
    headers[name] = headers[name] === undefined ? value : `${headers[name]}, ${value}`;
  }
  return { start, headers };
}

function hasToken(value, token) {
  return value
    .split(",")
    .map((part) => part.trim().toLowerCase())
    .includes(token.toLowerCase());
}

function writeHttpError(socket, status, message) {
  const body = `${message}\n`;
  socket.write(
    `HTTP/1.1 ${status} ${message}\r\n` +
      "Connection: close\r\n" +
      "Content-Type: text/plain\r\n" +
      `Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`
  );
  socket.end();
}

function validateKey(key) {
  if (typeof key !== "string" || key.length === 0) return false;
  try {
    return Buffer.from(key, "base64").length === 16;
  } catch {
    return false;
  }
}

export class WebSocketStream extends Duplex {
  constructor(socket, { expectMask, maskOutgoing = !expectMask, leftover = null, path = null } = {}) {
    super({ allowHalfOpen: false });
    this.socket = socket;
    this.expectMask = expectMask;
    this.maskOutgoing = maskOutgoing;
    this.path = path;
    this.chunk = Buffer.alloc(0);
    this.fragment = null;
    this.closeSent = false;
    this.closeReceived = false;
    this.failed = false;

    this.onData = (chunk) => this.#pushBytes(chunk);
    this.onError = (err) => this.destroy(new WebSocketError(`websocket socket error: ${err.message}`));
    this.onClose = () => {
      if (process.env.MF_TRANSPORT_DEBUG === "1") {
        process.stderr.write(`ws: underlying close (destroyed=${this.destroyed})\n`);
      }
      if (!this.destroyed) this.destroy(new WebSocketError("websocket connection closed"));
    };
    socket.on("data", this.onData);
    socket.on("error", this.onError);
    socket.on("close", this.onClose);
    if (leftover && leftover.length > 0) this.#pushBytes(leftover);
  }

  _read() {
    if (!this.socket.destroyed) this.socket.resume();
  }

  _write(chunk, encoding, callback) {
    if (this.destroyed) {
      callback(new WebSocketError("websocket is closed"));
      return;
    }
    const payload = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding);
    try {
      this.socket.write(frameOf(WS_OPCODE.binary, payload, { masked: this.maskOutgoing }), callback);
    } catch (err) {
      callback(err);
    }
  }

  _final(callback) {
    this.#sendClose(1000, "");
    try {
      this.socket.end();
    } catch {
      // already closed
    }
    callback();
  }

  _destroy(err, callback) {
    if (process.env.MF_TRANSPORT_DEBUG === "1") {
      process.stderr.write(`ws: _destroy err=${err?.message ?? "none"}\n${new Error("stack").stack}\n`);
    }
    this.socket.removeListener("data", this.onData);
    this.socket.removeListener("error", this.onError);
    this.socket.removeListener("close", this.onClose);
    if (!this.socket.destroyed) this.socket.destroy();
    callback(err);
  }

  #sendClose(code, reason) {
    if (this.closeSent || this.failed) return;
    this.closeSent = true;
    const body = Buffer.allocUnsafe(2 + Buffer.byteLength(reason));
    body.writeUInt16BE(code, 0);
    body.write(reason, 2, "utf8");
    try {
      this.socket.write(frameOf(WS_OPCODE.close, body, { masked: this.maskOutgoing }));
    } catch {
      // best effort
    }
  }

  #fail(code, message) {
    if (this.failed) return;
    this.failed = true;
    this.#sendClose(code, message.slice(0, 120));
    this.destroy(new WebSocketError(message, "E_WS"));
  }

  #pushBytes(chunk) {
    if (this.failed || this.destroyed) return;
    this.chunk = this.chunk.length === 0 ? chunk : Buffer.concat([this.chunk, chunk]);
    for (;;) {
      if (this.chunk.length < 2) return;
      const first = this.chunk[0];
      const second = this.chunk[1];
      const fin = (first & 0x80) !== 0;
      const rsv = first & 0x70;
      const opcode = first & 0x0f;
      const masked = (second & 0x80) !== 0;
      let length = second & 0x7f;
      let offset = 2;
      if (rsv !== 0) return this.#fail(1002, "reserved bits set");
      if (opcode >= 0x8 && (!fin || length > 125)) return this.#fail(1002, "invalid control frame");
      if (length === 126) {
        if (this.chunk.length < 4) return;
        length = this.chunk.readUInt16BE(2);
        offset = 4;
      } else if (length === 127) {
        if (this.chunk.length < 10) return;
        const high = this.chunk.readUInt32BE(2);
        const low = this.chunk.readUInt32BE(6);
        if (high !== 0) return this.#fail(1009, "websocket payload exceeds limit");
        length = low;
        offset = 10;
      }
      if (length > MAX_WS_PAYLOAD) return this.#fail(1009, "websocket payload exceeds limit");
      if (this.expectMask && !masked) return this.#fail(1002, "client frame is not masked");
      if (!this.expectMask && masked) return this.#fail(1002, "server frame is masked");
      const need = offset + (masked ? 4 : 0) + length;
      if (this.chunk.length < need) return;
      let payload = this.chunk.subarray(offset + (masked ? 4 : 0), need);
      if (masked) {
        const mask = this.chunk.subarray(offset, offset + 4);
        const copy = Buffer.allocUnsafe(length);
        for (let i = 0; i < length; i++) copy[i] = payload[i] ^ mask[i & 3];
        payload = copy;
      }
      this.chunk = this.chunk.subarray(need);
      this.#handleFrame(fin, opcode, payload);
      if (this.destroyed) return;
    }
  }

  #handleFrame(fin, opcode, payload) {
    switch (opcode) {
      case WS_OPCODE.close: {
        this.closeReceived = true;
        if (!this.closeSent) this.#sendClose(1000, "");
        this.push(null);
        this.destroy();
        return;
      }
      case WS_OPCODE.ping: {
        try {
          this.socket.write(frameOf(WS_OPCODE.pong, payload, { masked: this.maskOutgoing }));
        } catch {
          // best effort
        }
        return;
      }
      case WS_OPCODE.pong:
        return;
      case WS_OPCODE.text:
        return this.#fail(1003, "text frames are not accepted; mf frames are binary");
      case WS_OPCODE.binary:
      case WS_OPCODE.continuation: {
        if (opcode === WS_OPCODE.binary) {
          if (this.fragment !== null) return this.#fail(1002, "new message before fragmented message ended");
          this.fragment = payload;
        } else {
          if (this.fragment === null) return this.#fail(1002, "unexpected continuation frame");
          this.fragment = Buffer.concat([this.fragment, payload]);
          if (this.fragment.length > MAX_WS_PAYLOAD) return this.#fail(1009, "fragmented message exceeds limit");
        }
        if (!fin) return;
        const message = this.fragment;
        this.fragment = null;
        if (!this.push(message)) this.socket.pause();
        return;
      }
      default:
        return this.#fail(1002, `unsupported opcode ${opcode}`);
    }
  }
}

// Server side: validate the HTTP upgrade and return a Duplex carrying the mf
// frame stream. Failures have already written an HTTP error response.
export async function acceptWebSocket(socket, { path = "/mf", timeoutMs = 10000 } = {}) {
  const { head, leftover } = await readHttpHead(socket, timeoutMs);
  const { start, headers } = parseHead(head);
  const parts = start.split(" ");
  if (parts.length !== 3 || parts[0] !== "GET" || parts[2] !== "HTTP/1.1") {
    writeHttpError(socket, 400, "Bad Request");
    throw new WebSocketError("websocket upgrade must be GET HTTP/1.1");
  }
  let requestPath;
  try {
    requestPath = new URL(parts[1], "http://127.0.0.1").pathname;
  } catch {
    writeHttpError(socket, 400, "Bad Request");
    throw new WebSocketError("malformed websocket request target");
  }
  if (requestPath !== path) {
    writeHttpError(socket, 404, "Not Found");
    throw new WebSocketError(`websocket path ${requestPath} is not ${path}`);
  }
  if (!hasToken(headerValue(headers, "upgrade"), "websocket") || !hasToken(headerValue(headers, "connection"), "upgrade")) {
    writeHttpError(socket, 400, "Bad Request");
    throw new WebSocketError("missing websocket upgrade headers");
  }
  if (headerValue(headers, "sec-websocket-version") !== "13") {
    socket.write("HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nConnection: close\r\n\r\n");
    socket.end();
    throw new WebSocketError("unsupported websocket version");
  }
  const key = headerValue(headers, "sec-websocket-key");
  if (!validateKey(key)) {
    writeHttpError(socket, 400, "Bad Request");
    throw new WebSocketError("invalid sec-websocket-key");
  }
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${acceptKeyOf(key)}\r\n\r\n`
  );
  return new WebSocketStream(socket, { expectMask: true, leftover, path });
}

// Client side: send the HTTP upgrade, validate the 101 response and return a
// Duplex. The socket is already connected (and TLS-wrapped when wss://).
export async function connectWebSocket(socket, { host, path = "/mf", timeoutMs = 10000 } = {}) {
  const key = crypto.randomBytes(16).toString("base64");
  socket.write(
    `GET ${path} HTTP/1.1\r\n` +
      `Host: ${host}\r\n` +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Key: ${key}\r\n` +
      "Sec-WebSocket-Version: 13\r\n\r\n"
  );
  const { head, leftover } = await readHttpHead(socket, timeoutMs);
  const { start, headers } = parseHead(head);
  const parts = start.split(" ");
  if (parts.length < 2 || !/^HTTP\/1\.1$/.test(parts[0]) || parts[1] !== "101") {
    throw new WebSocketError(`websocket upgrade rejected: ${start}`);
  }
  if (!hasToken(headerValue(headers, "upgrade"), "websocket") || !hasToken(headerValue(headers, "connection"), "upgrade")) {
    throw new WebSocketError("101 response is missing websocket upgrade headers");
  }
  if (headerValue(headers, "sec-websocket-accept") !== acceptKeyOf(key)) {
    throw new WebSocketError("101 response has a wrong Sec-WebSocket-Accept");
  }
  return new WebSocketStream(socket, { expectMask: false, leftover, path });
}

export { MAX_WS_PAYLOAD };

