// Transport binding status. The matrix is platform-aware: a binding that the
// runtime cannot open on this host is NOT_IMPLEMENTED, and QUIC/WSS/TLS are
// skeleton entries that always report NOT_IMPLEMENTED.

import { BINDINGS } from "./bindings.mjs";

export const IMPL_ID = "node";
export const BROKER_ID = "mf-node";

export function transportStatus() {
  return {
    protocol: "mf/0",
    impl: IMPL_ID,
    platform: process.platform,
    bindings: structuredClone(BINDINGS),
    note:
      "P2 transport slice: loopback IPC, Windows named pipe and POSIX unix socket; " +
      "QUIC/WSS/TLS are NOT_IMPLEMENTED skeletons; control channel remains test-only",
  };
}

function implemented(name) {
  return BINDINGS[name].status === "IMPLEMENTED" ? "IMPLEMENTED" : "NOT_IMPLEMENTED";
}

// Shape consumed by the pre-existing L2 status probe. The legacy fields keep
// their names; their values now follow the platform matrix.
export function l2TransportInfo() {
  return {
    local_ipc: "IMPLEMENTED",
    quic: "NOT_IMPLEMENTED",
    wss: "NOT_IMPLEMENTED",
    binding: "loopback-ipc",
    unix_socket: implemented("unix-socket"),
    named_pipe: implemented("named-pipe"),
    tls: "NOT_IMPLEMENTED",
    note: "P2 transport slice: loopback IPC plus platform-local socket/named pipe; QUIC/WSS/TLS NOT_IMPLEMENTED",
  };
}
