// Transport binding status. The matrix is platform-aware: a binding that the
// runtime cannot open on this host is NOT_IMPLEMENTED, QUIC is a skeleton, and
// WSS/TLS report IMPLEMENTED only because the Node tls/WebSocket code paths in
// this slice are real (certificate verification is exercised by L3).

import { BINDINGS } from "./bindings.mjs";

export const IMPL_ID = "node";
export const BROKER_ID = "mf-node";

export function transportStatus() {
  return {
    protocol: "mf/0",
    impl: IMPL_ID,
    platform: process.platform,
    tls: tlsStatus(),
    bindings: structuredClone(BINDINGS),
    note:
      "P2 transport slice: loopback IPC, raw TLS, WebSocket (ws/wss), Windows named pipe " +
      "and POSIX unix socket; QUIC is a NOT_IMPLEMENTED skeleton; control channel remains test-only",
  };
}

export function tlsStatus() {
  return {
    status: "IMPLEMENTED",
    provider: "node:tls",
    min_version: "TLSv1.2",
    client_auth: "none (server certificate only)",
    client_trust: "pinned CA file (--tls-ca); system trust store is not used",
    server_auth: "certificate + private key files (--tls-cert/--tls-key)",
    hostname_check: "IP SAN 127.0.0.1 or explicit --tls-server-name",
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
    wss: implemented("wss"),
    binding: "loopback-ipc",
    unix_socket: implemented("unix-socket"),
    named_pipe: implemented("named-pipe"),
    ws: implemented("ws"),
    tls: implemented("loopback-tls"),
    note:
      "P2/WSS transport slice: loopback IPC, raw TLS, WebSocket (ws/wss), platform-local " +
      "socket/named pipe; QUIC NOT_IMPLEMENTED",
  };
}
