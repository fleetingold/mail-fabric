// Transport binding status. Only the loopback TCP binding is real in this slice;
// QUIC, WSS, TLS, Unix sockets and Windows named pipes are reported explicitly
// as NOT_IMPLEMENTED so no bench or conformance number can imply them.

import { BINDINGS } from "./bindings.mjs";

export const IMPL_ID = "node";
export const BROKER_ID = "mf-node";

export function transportStatus() {
  return {
    protocol: "mf/0",
    impl: IMPL_ID,
    bindings: structuredClone(BINDINGS),
    note: "P2 transport slice: loopback IPC only; control channel remains test-only",
  };
}

// Shape consumed by the pre-existing L2 status probe. Node now implements the
// loopback binding, so local_ipc is IMPLEMENTED; quic/wss stay explicit.
export function l2TransportInfo() {
  return {
    local_ipc: "IMPLEMENTED",
    quic: "NOT_IMPLEMENTED",
    wss: "NOT_IMPLEMENTED",
    binding: "loopback-ipc",
    unix_socket: "NOT_IMPLEMENTED",
    named_pipe: "NOT_IMPLEMENTED",
    tls: "NOT_IMPLEMENTED",
    note: "P2 transport slice: loopback IPC only; control channel remains test-only",
  };
}
