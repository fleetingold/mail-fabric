// Transport abstraction registry (P2/WSS profile, docs/transport-v0.md). The
// matrix is platform-aware so a status probe cannot claim a binding the runtime
// cannot actually open. WSS/TLS are implemented with Node's built-in tls stack;
// QUIC remains an explicit skeleton that fails closed with NOT_IMPLEMENTED.

const WINDOWS = process.platform === "win32";

const TLS_NOTE =
  "TLS over loopback TCP using Node's built-in tls stack; the client pins a CA file " +
  "and verifies the server certificate. Opt-in mTLS via --tls-client-ca; without it no " +
  "client certificate is requested.";

export const BINDINGS = {
  "loopback-ipc": {
    status: "IMPLEMENTED",
    endpoint: "tcp://127.0.0.1:<port>",
    tls: "off",
    skeleton: false,
    note: "same-host loopback binding used by L3 interop and the transport bench",
  },
  "loopback-tls": {
    status: "IMPLEMENTED",
    endpoint: "tls://127.0.0.1:<port>",
    tls: "on",
    skeleton: false,
    note: TLS_NOTE,
  },
  "unix-socket": WINDOWS
    ? {
        status: "NOT_IMPLEMENTED",
        endpoint: null,
        tls: "off",
        skeleton: false,
        note:
          "POSIX local API binding; Node/libuv cannot bind AF_UNIX on Windows and WSL is " +
          "unavailable to this process. The POSIX code path exists but is not exercised on this host.",
      }
    : {
        status: "IMPLEMENTED",
        endpoint: "unix://<path>",
        tls: "off",
        skeleton: false,
        note: "POSIX AF_UNIX local socket; TLS over a Unix socket is not defined",
      },
  "named-pipe": WINDOWS
    ? {
        status: "IMPLEMENTED",
        endpoint: "pipe://<name>",
        tls: "off",
        skeleton: false,
        note:
          "Windows named pipe; L3 interop and the 1/100-connection bench run on this host. " +
          "An explicit protected DACL (current user + LOCAL SYSTEM) is applied after listen " +
          "and verified on the live pipe; PIPE_REJECT_REMOTE_CLIENTS. " +
          "Windows caps one pipe name at 255 concurrent instances, so 1000 is not run. " +
          "TLS is not layered over a named pipe.",
      }
    : {
        status: "NOT_IMPLEMENTED",
        endpoint: null,
        tls: "off",
        skeleton: false,
        note: `Windows-only binding; this runtime is ${process.platform}`,
      },
  ws: {
    status: "IMPLEMENTED",
    endpoint: "ws://127.0.0.1:<port>/mf",
    tls: "off",
    skeleton: false,
    note: "RFC 6455 WebSocket over loopback TCP; binary messages carry the mf/0 frame stream.",
  },
  wss: {
    status: "IMPLEMENTED",
    endpoint: "wss://127.0.0.1:<port>/mf",
    tls: "on",
    skeleton: false,
    note: "RFC 6455 WebSocket over TLS; same CA pin and hostname verification as loopback-tls.",
  },
  quic: {
    status: "NOT_IMPLEMENTED",
    endpoint: null,
    tls: "on",
    skeleton: true,
    note: "skeleton only; no QUIC stack is wired",
  },
};

export class TransportNotImplementedError extends Error {
  constructor(binding, detail = "") {
    super(`${binding} is NOT_IMPLEMENTED${detail ? `: ${detail}` : ""}`);
    this.name = "TransportNotImplementedError";
    this.code = "E_UNSUPPORTED";
    this.binding = binding;
    this.status = "NOT_IMPLEMENTED";
  }
}

export class TransportConfigError extends Error {
  constructor(message, code = "E_UNSUPPORTED") {
    super(message);
    this.name = "TransportConfigError";
    this.code = code;
  }
}

export function bindingInfo(name) {
  return BINDINGS[name] ?? null;
}

// Transport abstraction factory. Only IMPLEMENTED bindings resolve; every other
// binding fails closed so a caller can never silently believe QUIC ran.
export async function createServer(binding, options = {}) {
  const entry = BINDINGS[binding];
  if (!entry) throw new TransportNotImplementedError(String(binding), "unknown binding");
  if (entry.status !== "IMPLEMENTED") throw new TransportNotImplementedError(binding, entry.note);
  const { startServer } = await import("./server.mjs");
  return startServer({ ...options, binding });
}
