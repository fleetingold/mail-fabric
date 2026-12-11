// Transport endpoint grammar for the P2/WSS profile (docs/transport-v0.md).
//
// Supported schemes:
//   tcp://127.0.0.1:<port>       loopback IPC, TLS off (Node + Go)
//   tls://127.0.0.1:<port>       raw TLS over loopback TCP (Node + Go)
//   ws://127.0.0.1:<port>/mf     WebSocket, TLS off (Node + Go)
//   wss://127.0.0.1:<port>/mf    WebSocket over TLS (Node + Go)
//   pipe://<name>                Windows named pipe, TLS off (Node + Go, Windows only)
//   unix://<path>                POSIX AF_UNIX socket, TLS off (Node on POSIX; Go on all
//                                Go-supported platforms, including Windows 10 1803+)
//
// QUIC is a skeleton binding: the scheme exists only to fail closed with an
// explicit NOT_IMPLEMENTED error. Nothing here changes the frozen `mf/1.0.0`
// wire; only the local transport endpoint changes.

import path from "node:path";
import { TransportNotImplementedError } from "./bindings.mjs";

export const PLATFORM = process.platform;
export const DEFAULT_WS_PATH = "/mf";

export function parseEndpoint(endpoint, { role = "listen" } = {}) {
  if (typeof endpoint !== "string" || endpoint.length === 0) {
    throw new Error("transport endpoint is required");
  }
  if (endpoint.startsWith("tcp://")) return parseTcp(endpoint, role, "tcp");
  if (endpoint.startsWith("tls://")) return parseTcp(endpoint, role, "tls");
  if (endpoint.startsWith("ws://")) return parseWebSocket(endpoint, role, "ws");
  if (endpoint.startsWith("wss://")) return parseWebSocket(endpoint, role, "wss");
  if (endpoint.startsWith("pipe://")) return parsePipe(endpoint);
  if (endpoint.startsWith("unix://")) return parseUnix(endpoint);
  if (endpoint.startsWith("quic://")) {
    throw new TransportNotImplementedError("quic", "no QUIC stack is wired in this slice");
  }
  throw new Error(
    `unsupported endpoint scheme in ${endpoint}; expected tcp://, tls://, ws://, wss://, pipe:// or unix://`
  );
}

function parseTcp(endpoint, role, kind) {
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error(`invalid endpoint: ${endpoint}`);
  }
  if (url.hostname !== "127.0.0.1") {
    throw new Error("TCP binding must be 127.0.0.1 (refusing wildcard/public bind)");
  }
  if (url.port === "") throw new Error("TCP endpoint must carry a port");
  if (url.username || url.password || url.search || url.hash || (url.pathname && url.pathname !== "/")) {
    throw new Error(`invalid ${kind} endpoint; expected ${kind}://127.0.0.1:<port>`);
  }
  const port = Number(url.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("invalid TCP port");
  if (role === "connect" && port === 0) throw new Error("connect endpoint must use a nonzero port");
  return {
    binding: kind === "tls" ? "loopback-tls" : "loopback-ipc",
    kind,
    secure: kind === "tls",
    host: "127.0.0.1",
    port,
    endpoint: `${kind}://127.0.0.1:${port}`,
  };
}

function parseWebSocket(endpoint, role, kind) {
  let url;
  try {
    url = new URL(endpoint);
  } catch {
    throw new Error(`invalid endpoint: ${endpoint}`);
  }
  if (url.hostname !== "127.0.0.1") {
    throw new Error("WebSocket binding must be 127.0.0.1 (refusing wildcard/public bind)");
  }
  if (url.port === "") throw new Error("WebSocket endpoint must carry a port");
  if (url.username || url.password || url.search || url.hash) {
    throw new Error(`invalid ${kind} endpoint; expected ${kind}://127.0.0.1:<port>/mf`);
  }
  const requestPath = url.pathname || DEFAULT_WS_PATH;
  if (requestPath !== DEFAULT_WS_PATH) {
    throw new Error(`${kind} endpoint path must be ${DEFAULT_WS_PATH}, got ${requestPath}`);
  }
  const port = Number(url.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("invalid TCP port");
  if (role === "connect" && port === 0) throw new Error("connect endpoint must use a nonzero port");
  return {
    binding: kind,
    kind,
    secure: kind === "wss",
    host: "127.0.0.1",
    port,
    path: requestPath,
    endpoint: `${kind}://127.0.0.1:${port}${requestPath}`,
  };
}

function parsePipe(endpoint) {
  let name = endpoint.slice("pipe://".length);
  if (!name) throw new Error("pipe endpoint requires a name, e.g. pipe://mf-broker");
  name = name.replace(/\\/g, "/");
  for (const prefix of ["//./pipe/", "/./pipe/", "./pipe/"]) {
    if (name.toLowerCase().startsWith(prefix)) {
      name = name.slice(prefix.length);
      break;
    }
  }
  if (!/^[A-Za-z0-9._-]{1,200}$/.test(name)) {
    throw new Error("named pipe name must match [A-Za-z0-9._-]{1,200}");
  }
  if (PLATFORM !== "win32") {
    throw new TransportNotImplementedError("named-pipe", `Windows-only binding; this runtime is ${PLATFORM}`);
  }
  return {
    binding: "named-pipe",
    kind: "pipe",
    secure: false,
    name,
    path: `\\\\.\\pipe\\${name}`,
    endpoint: `pipe://${name}`,
  };
}

function parseUnix(endpoint) {
  let socketPath = endpoint.slice("unix://".length);
  if (!socketPath) throw new Error("unix endpoint requires a path, e.g. unix:///tmp/mf.sock");
  if (PLATFORM === "win32") {
    throw new TransportNotImplementedError(
      "unix-socket",
      "Node/libuv cannot bind AF_UNIX on Windows; WSL is unavailable to this process"
    );
  }
  try {
    socketPath = decodeURIComponent(socketPath);
  } catch {
    throw new Error("unix socket path is not valid percent-encoding");
  }
  if (socketPath.includes("\0")) throw new Error("unix socket path contains a NUL byte");
  if (!path.isAbsolute(socketPath)) throw new Error("unix socket path must be absolute");
  return {
    binding: "unix-socket",
    kind: "unix",
    secure: false,
    path: socketPath,
    endpoint: `unix://${socketPath}`,
  };
}

// The actual listener endpoint after an ephemeral port is assigned. TLS/WS
// schemes keep their scheme and path; plain TCP/pipe/unix are unchanged.
export function canonicalEndpoint(parsed, actualPort) {
  if (parsed.kind === "tcp" || parsed.kind === "tls") return `${parsed.kind}://127.0.0.1:${actualPort}`;
  if (parsed.kind === "ws" || parsed.kind === "wss") return `${parsed.kind}://127.0.0.1:${actualPort}${parsed.path}`;
  return parsed.endpoint;
}
