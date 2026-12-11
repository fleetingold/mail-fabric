// Transport abstraction registry (P2 profile, docs/transport-v0.md). The matrix
// is platform-aware so a status probe cannot claim a binding the runtime cannot
// actually open. QUIC/WSS/TLS remain explicit skeletons: they fail closed with
// NOT_IMPLEMENTED and are marked `skeleton: true`.

const WINDOWS = process.platform === "win32";

export const BINDINGS = {
  "loopback-ipc": {
    status: "IMPLEMENTED",
    endpoint: "tcp://127.0.0.1:<port>",
    skeleton: false,
    note: "same-host loopback binding used by L3 interop and the transport bench",
  },
  "unix-socket": WINDOWS
    ? {
        status: "NOT_IMPLEMENTED",
        endpoint: null,
        skeleton: false,
        note:
          "POSIX local API binding; Node/libuv cannot bind AF_UNIX on Windows and WSL is " +
          "unavailable to this process. The POSIX code path exists but is not exercised on this host.",
      }
    : {
        status: "IMPLEMENTED",
        endpoint: "unix://<path>",
        skeleton: false,
        note: "POSIX AF_UNIX local socket; exercised by L3 when the host is not Windows",
      },
  "named-pipe": WINDOWS
    ? {
        status: "IMPLEMENTED",
        endpoint: "pipe://<name>",
        skeleton: false,
        note:
          "Windows named pipe; L3 interop and the 1/100-connection bench run on this host. " +
          "Windows caps one pipe name at 255 concurrent instances, so 1000 is not run.",
      }
    : {
        status: "NOT_IMPLEMENTED",
        endpoint: null,
        skeleton: false,
        note: `Windows-only binding; this runtime is ${process.platform}`,
      },
  quic: {
    status: "NOT_IMPLEMENTED",
    endpoint: null,
    skeleton: true,
    note: "skeleton only; no QUIC stack is wired",
  },
  wss: {
    status: "NOT_IMPLEMENTED",
    endpoint: null,
    skeleton: true,
    note: "skeleton only; no WebSocket/TLS stack is wired",
  },
  tls: {
    status: "NOT_IMPLEMENTED",
    endpoint: null,
    skeleton: true,
    note: "no TLS stack is wired in this slice; --tls fails closed",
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

export function bindingInfo(name) {
  return BINDINGS[name] ?? null;
}

// Transport abstraction factory. Only IMPLEMENTED bindings resolve; every other
// binding fails closed so a caller can never silently believe QUIC/WSS/TLS ran.
export async function createServer(binding, options = {}) {
  const entry = BINDINGS[binding];
  if (!entry) throw new TransportNotImplementedError(String(binding), "unknown binding");
  if (entry.status !== "IMPLEMENTED") throw new TransportNotImplementedError(binding, entry.note);
  const { startServer } = await import("./server.mjs");
  return startServer({ ...options, binding });
}
