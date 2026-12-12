# Rust cross-realm RIK grant verification (2026-12-13)

Status: **WIP on branch `feat/rust-cross-realm-rik`**, worktree
`..\mail-fabric-rust-rik`, base master `183845c`. Not pushed. No `spec/`,
DSH, mailbox or production state is touched.

Scope: mirror the Node/Go peer-grant slice for the Rust transport. Inbound
cross-realm authorization verifies the receiver-confirmed RIK-signed grant in
`<state-dir>/peer-grants.json` (JCS + Ed25519 against the pinned peer RIK,
realm/role/principal/target/epoch/topic/window binding, independent sticky
revoke). Missing/corrupt/foreign stores and unpinned issuers fail closed with
`E_REALM_DENIED`; epoch rollback fails with `E_FENCE_STALE`.

Implementation anchors (to be filled by the completion commit):

- `packages/core/impl/rust/src/transport/peer_grants.rs`
- `packages/core/impl/rust/src/transport/policy_gate.rs` (inbound gate wiring)
- `packages/core/impl/rust/src/transport/server.rs` (pinned trust injection)
- `packages/core/impl/rust/tests/cross-realm-rik.rs` (shared fixture replay)

Not done: RIK announcement / grant-import transport, online revocation
propagation, quota accounting.
