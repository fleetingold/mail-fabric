// Transport abstraction registry (P2 profile). Loopback IPC is the only
// implemented binding; QUIC/WSS (and Unix socket / named pipe) are explicit
// skeletons that fail closed with NOT_IMPLEMENTED. Keeping the registry here
// means the status matrix and the factory cannot drift apart.

export const BINDINGS = {
  "loopback-ipc": {
    status: "IMPLEMENTED",
    endpoint: "tcp://127.0.0.1:<port>",
    note: "same-host loopback binding used by L3 interop and the transport bench",
  },
  "unix-socket": {
    status: "NOT_IMPLEMENTED",
    endpoint: null,
    note: "POSIX local API binding; this host is Windows",
  },
  "named-pipe": {
    status: "NOT_IMPLEMENTED",
    endpoint: null,
    note: "Windows local API binding; not implemented in this slice",
  },
  quic: { status: "NOT_IMPLEMENTED", endpoint: null, note: "skeleton only" },
  wss: { status: "NOT_IMPLEMENTED", endpoint: null, note: "skeleton only" },
  tls: { status: "NOT_IMPLEMENTED", endpoint: null, note: "no TLS stack is wired in this slice" },
};

export class TransportNotImplementedError extends Error {
  constructor(binding) {
    super(`${binding} is NOT_IMPLEMENTED in the P2 transport slice`);
    this.name = "TransportNotImplementedError";
    this.code = "E_UNSUPPORTED";
    this.binding = binding;
    this.status = "NOT_IMPLEMENTED";
  }
}

export function bindingInfo(name) {
  return BINDINGS[name] ?? null;
}

// Factory for the transport abstraction. Only loopback-ipc resolves; all other
// bindings fail closed so a caller can never silently believe QUIC/WSS ran.
export async function createServer(binding, options) {
  if (binding === "loopback-ipc") {
    const { startServer } = await import("./server.mjs");
    return startServer(options);
  }
  throw new TransportNotImplementedError(binding);
}
