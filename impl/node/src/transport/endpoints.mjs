// Transport endpoint grammar for the P2 profile (docs/transport-v0.md).
//
// Supported schemes:
//   tcp://127.0.0.1:<port>   loopback IPC (Node + Go)
//   pipe://<name>            Windows named pipe (Node + Go, Windows only)
//   unix://<path>            POSIX AF_UNIX socket (Node on POSIX; Go on all
//                            Go-supported platforms, including Windows 10 1803+)
//
// QUIC, WSS and TLS are skeleton bindings: their schemes exist only to fail
// closed with an explicit NOT_IMPLEMENTED error. Nothing here changes the frozen
// `mf/1.0.0` wire; only the local transport endpoint changes.

import path from "node:path";
import { TransportNotImplementedError } from "./bindings.mjs";

export const PLATFORM = process.platform;

export function parseEndpoint(endpoint, { role = "listen" } = {}) {
  if (typeof endpoint !== "string" || endpoint.length === 0) {
    throw new Error("transport endpoint is required");
  }
  if (endpoint.startsWith("tcp://")) return parseTcp(endpoint, role);
  if (endpoint.startsWith("pipe://")) return parsePipe(endpoint);
  if (endpoint.startsWith("unix://")) return parseUnix(endpoint);
  if (endpoint.startsWith("quic://")) {
    throw new TransportNotImplementedError("quic", "no QUIC stack is wired in this slice");
  }
  if (endpoint.startsWith("wss://")) {
    throw new TransportNotImplementedError("wss", "no WebSocket/TLS stack is wired in this slice");
  }
  if (endpoint.startsWith("tls://")) {
    throw new TransportNotImplementedError("tls", "no TLS stack is wired in this slice");
  }
  throw new Error(`unsupported endpoint scheme in ${endpoint}; expected tcp://, pipe:// or unix://`);
}

function parseTcp(endpoint, role) {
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
  if (url.username || url.password || url.search || url.hash) {
    throw new Error("invalid TCP endpoint; expected tcp://127.0.0.1:<port>");
  }
  const port = Number(url.port);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("invalid TCP port");
  if (role === "connect" && port === 0) throw new Error("connect endpoint must use a nonzero port");
  return {
    binding: "loopback-ipc",
    kind: "tcp",
    host: "127.0.0.1",
    port,
    endpoint: `tcp://127.0.0.1:${port}`,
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
    path: socketPath,
    endpoint: `unix://${socketPath}`,
  };
}
