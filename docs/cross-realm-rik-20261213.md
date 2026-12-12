# Cross-realm RIK-signed grant verification (2026-12-13)

Status: WIP. Branch `feat/cross-realm-rik`, worktree
`..\mail-fabric-rik`, base master `f89acbb`. Not pushed.

Scope: inbound cross-realm authorization verifies a peer-issued,
RIK-signed grant record (realm / role / principal / grant / epoch /
expiry / Ed25519 signature) against the pinned peer RIK instead of the
previous blanket `E_REALM_DENIED` (+ `grant_rik_verification_not_implemented`).
Frozen `spec/` is untouched; policy/grant changes are additive.

## Design (filled in as the slice lands)

- Confirmed peer-grant store: `<stateDir>/peer-grants.json`.
- Signature covers the JCS body of the grant record, `sig` outside.
- Revokes are separate RIK-signed records; revocation is sticky.
- Fail-closed: missing/corrupt store, unknown grant, unpinned realm,
  bad signature, stale epoch, expired window, wrong realm/role/principal
  all deny with `E_REALM_DENIED` (epoch mismatch: `E_FENCE_STALE`).

## Tests

Node: `packages/core/impl/node/test/cross-realm-rik.test.mjs`.
Go: `packages/core/impl/go/internal/transport/peer_grants_test.go` plus
gate/evaluator tests.

## Not done

- No wire announcement/import path yet: the store is populated by the
  receiver out of band (management CLI/import is a later slice).
- No quota (`max_msgs_per_min`) accounting.
- Rust stays `NOT_IMPLEMENTED`.
