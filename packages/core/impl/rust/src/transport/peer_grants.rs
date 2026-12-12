// Inbound cross-realm grants: RIK-signed records confirmed by this realm.
//
// WIP scaffold for branch feat/rust-cross-realm-rik. The strict store parser,
// Ed25519 verifier against the pinned peer RIK, sticky revoke handling and the
// transport-gate wiring land in this module; it mirrors
// node/src/transport/peer-grants.mjs and go/internal/transport/peer_grants.go.

/// Confirmed peer-grant store format and file name.
pub const PEER_GRANTS_FORMAT: &str = "mf-peer-grants/1";
pub const PEER_GRANTS_FILE: &str = "peer-grants.json";
