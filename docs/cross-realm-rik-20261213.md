# Cross-realm RIK-signed grant verification (2026-12-13)

Status: **implemented locally, not pushed**. Base master `f89acbb`, branch
`feat/cross-realm-rik`, worktree `..\mail-fabric-rik`. WIP scaffold `bac8cc4`.
The frozen `spec/` tree is untouched (`verify:freeze`: 20 artifacts match
`spec/freeze-mf-1.0.0.json`, manifest SHA256 `2ee04aec…`).

Scope: inbound cross-realm authorization no longer blanket-denies with
`E_REALM_DENIED / grant_rik_verification_not_implemented`. A peer-issued grant
record is verified — realm, role, principal, grant/target, epoch, expiry/topic
and the Ed25519 RIK signature — against the RIK pinned for the sending realm.
Any failure is fail-closed.

## Wire / store shape (additive)

The wire still carries only the proof reference (`envelope.policy.grant_id`).
The confirmed record lives in `<state-dir>/peer-grants.json`:

```json
{
  "format": "mf-peer-grants/1",
  "realm": "win-b",
  "updated_at": "2026-12-13T04:00:00.000Z",
  "grants": {
    "grant-…": {
      "type": "role-grant", "v": 0,
      "grant_id": "grant-…",
      "from_realm": "win-a", "to_realm": "win-b",
      "from_role": "main",   "to_role": "main",
      "topics": ["task", "info"],
      "role_epoch": 7, "registry_epoch": 12,
      "from_principal": null,
      "valid_from": "…", "valid_until": "…", "issued_at": "…",
      "sig": { "alg": "Ed25519", "key_id": "rik-win-a-1", "value": "…" }
    }
  },
  "revokes": {
    "grant-…": { "type": "role-grant-revoke", "v": 0, "grant_id": "grant-…",
                 "from_realm": "win-a", "to_realm": "win-b",
                 "from_role": "main", "to_role": "main",
                 "revoked_at": "…",
                 "sig": { "alg": "Ed25519", "key_id": "rik-win-a-1", "value": "…" } }
  }
}
```

- `sig` is outside the signed body; the body is JCS-canonicalized and verified
  with the peer RIK pinned in the existing trust store. `sig.key_id` must equal
  the pinned `rik_key_id`.
- `from_principal` is `null` (any principal in the granted role) or binds the
  grant to the authenticated sender id.
- Revokes are separate signed records and are **sticky**: once a valid revoke is
  present, replaying the old signed grant stays denied. A revoke record that
  fails validation denies too (`grant_revoke_invalid`), never ignored.
- The store and record shapes are parsed with strict JSON (duplicate keys,
  unknown keys, non-canonical timestamps and out-of-range epochs rejected) in
  both implementations.

## Verification order (both implementations)

1. `policy.grant_id` present and well formed → otherwise the evaluator keeps
   its historical cross-realm default-deny (`sender_realm_not_local`).
2. Store loadable and `store.realm == local realm`; otherwise
   `grant_store_invalid` / `grant_unknown`.
3. Revoke present → valid signature + realm/role binding → `grant_revoked`.
4. `grant.from_realm == envelope.from.realm`; `grant.to_realm == local realm`
   and `envelope.to.realm == local realm`.
5. Issuer realm pinned; signature key id pinned; Ed25519 over JCS body.
6. `policy.role == grant.from_role`; optional `from_principal` equals
   `envelope.from.id`; `to.kind == role` and `to.id == grant.to_role`.
7. `policy.role_epoch == grant.role_epoch` and
   `policy.registry_epoch >= grant.registry_epoch` → `E_FENCE_STALE` otherwise.
8. Topic is in `grant.topics`; an explicit `policy.topic_scope` must be a
   subset of the grant topics and contain the envelope topic.
9. `valid_from <= now <= valid_until`.

## Implementation anchors

- Node: `packages/core/impl/node/src/transport/peer-grants.mjs`
  (`parsePeerGrantStore`, `verifyInboundGrant`, `createInboundGrantVerifier`),
  wired by `policy-gate.mjs` and `server.mjs`; evaluator cross-realm branch in
  `src/policy.mjs`.
- Go: `packages/core/impl/go/internal/transport/peer_grants.go`
  (`parsePeerGrantStore`, `verifyInboundGrant`, `newInboundGrantVerifier`),
  wired by `internal/transport/server.go`; evaluator branch and
  `GateOptions.InboundGrant` in `internal/policy/{gate,policy}.go`.
- `policy.info` now reports `grant_rik_signature: IMPLEMENTED` and
  `grant: INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND`.
- Rust: `packages/core/impl/rust/src/transport/peer_grants.rs`
  (`parse_peer_grant_store`, `verify_inbound_grant`, `confirm_peer_grant` /
  `revoke_peer_grant`), wired by `transport/policy_gate.rs` and
  `transport/server.rs`; `policy.info` reports
  `grant_rik_signature: IMPLEMENTED` and
  `grant: INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND`. The store writer is strict-JSON
  and atomic (temp + fsync + rename); the confirmed record is still populated
  out of band, with no wire import path.

## Tests

Node (`node --test packages/core/impl/node/test/cross-realm-rik.test.mjs`):
27/27 pass — 19 shared-fixture replay cases plus gate wiring
(valid / unknown / forged / revoked-replay / missing store) and the real accept
path (confirmed accepted; forged and revoked rejected before the journal).

Go: `go test ./...` and `go vet ./...` pass. New coverage:
`TestCrossRealmRIKFixtureParity` (same 19 cases),
`TestServerAcceptsConfirmedCrossRealmRIKGrant`,
`TestServerRejectsForgedAndRevokedCrossRealmRIKGrant`; policy evaluator/gate
tests updated for the inbound branch.

Rust: `cargo test` passes (109 lib + 7 cross-realm integration + 11 other
integration tests); `cargo build --release --locked` passes with 0 errors. New
coverage: `tests/cross-realm-rik.rs` replays the same 19 cases, plus missing
store, strict duplicate/unknown-key/non-canonical timestamp rejection, atomic
save round-trip, out-of-band confirm + sticky revoke, forged confirmation and
gate wiring (valid/forged/revoked/corrupt/missing/unpinned).

Cases covered by all three implementations: valid, principal-bound valid,
unknown grant, expired window, not-yet-valid window, forged RIK signature,
tampered body, cross-realm role forgery, target-role mismatch, principal
mismatch, role-epoch rollback, registry-epoch rollback, topic denied,
topic-scope escape, revoked, revoked-replay, forged revoke, corrupt store,
unpinned issuer.

Node↔Go↔Rust parity: all three suites replay
`packages/core/impl/fixtures/cross-realm-rik/cases.json` (fixed synthetic
Ed25519 test seeds; committed signed bytes) and must produce identical
allowed/code/reason. Regenerate with
`node packages/core/impl/fixtures/cross-realm-rik/generate.mjs`.

Full gates run on this branch:

| Gate | Result |
| --- | --- |
| `npm test` | 183 tests, 182 pass, 1 skip (unix socket on Windows), 0 fail |
| `npm run conformance:node` | 161 passed, 0 failed, 9 skipped, RESULT: PASS |
| `go test ./...` / `go vet ./...` | all packages ok / clean |
| `npm run verify:freeze` | PASS, 20 artifacts, manifest SHA256 `2ee04aec…` |
| `npm run lint:spec` | 135/135 PASS |

## Limitations

- The confirmed store is populated **out of band**; the RIK-signed announce /
  grant-import transport and management CLI are not in this slice. Tests write
  the store directly (real accept path uses ephemeral in-process keys).
- `max_msgs_per_min` quota is signed-carried but not counted.
- Cross-realm grants authorize **role** targets only (`to.kind=role`); a
  non-role target is denied `grant_target_mismatch`.
- `role_epoch` equality is strict: a role epoch change requires re-issuing /
  re-confirming the grant (fail-closed by design).
- Revocation is local to the confirmed store (no online revocation propagation);
  a store that never receives the signed revoke keeps the grant valid.
- Rust has no end-to-end accept-path test with a signed mf/0 envelope in this
  slice; the gate seam and server wiring are covered, while Node/Go exercise the
  real accept path.
- No `spec/`, `packages/core/conformance/` or production state was changed; no
  push.

## Not done

- Wire announcement of `grant`/`revoke` records and an import CLI
  (`peer-grants` management ops, audit trail for confirmations). The Rust
  out-of-band confirmation API is local-only; no wire import exists.
- Quota accounting, per-grant rate limits and envelope-level replay cache keyed
  to grants (transport nonce replay is unchanged and independent).
- Lease/topic double-check at delivery time for inbound cross-realm traffic.

## Verify / rollback

- Verify: `git -C ..\mail-fabric-rik log --oneline -2`; run the four gates in
  the table above; both fixture replays must stay green together.
- Rollback: revert this branch's commits or delete the worktree; the slice adds
  no migration, no production store and no wire-format change, so no runtime
  state needs rollback. The peer-grant store is per-state-dir test/authority
  data, never a production path in this worktree.
