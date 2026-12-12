# Rust cross-realm RIK grant verification (2026-12-13)

Status: **implemented locally, not pushed**. Base master `183845c`, branch
`feat/rust-cross-realm-rik`, worktree `..\mail-fabric-rust-rik`. WIP scaffold
`241dabc`; the completion commit is the branch head. The frozen `spec/` tree is
untouched (the branch's diff under `spec/` is empty), and no DSH, mailbox or
production state was read or changed.

Scope: inbound cross-realm authorization no longer blanket-denies with
`grant_rik_verification_not_implemented`. A receiver-confirmed, RIK-signed grant
record in `<state-dir>/peer-grants.json` is verified — JCS body + Ed25519 against
the pinned sending-realm RIK, realm/role/principal/target/epoch/topic/window
binding, and an independent sticky revoke. Everything is fail-closed:
`E_REALM_DENIED` for realm/role/principal/target/signature/topic/window/store
failures, `E_FENCE_STALE` for role/registry epoch rollback.

## Store and confirmation

The wire still carries only the proof reference (`envelope.policy.grant_id`).
The confirmed record shape is the same `mf-peer-grants/1` document used by
Node/Go (`docs/cross-realm-rik-20261213.md`): strict top-level and record keys,
canonical UTC timestamps, bounded safe-integer epochs, non-empty unique topic
list, `sig` outside the signed body.

Rust additions:

- `parse_peer_grant_store(bytes, realm)` — strict JSON (duplicate keys, BOM,
  invalid UTF-8, nesting) plus exact-key, timestamp, epoch, grant/revoke shape
  and key/`grant_id` consistency checks. Any mismatch returns `None`; a corrupt
  or foreign-realm store never authorizes.
- `load_peer_grant_store(state_dir, realm)` — distinguishes `"missing"` from
  `"invalid"`; both fail closed.
- `confirm_peer_grant` / `revoke_peer_grant` — out-of-band confirmation: validate
  the record, check `to_realm`, verify the RIK signature against the pinned
  realm, then add it to the store. No wire announcement/import path.
- `save_peer_grant_store` — strict JSON, temp file + `fsync` + atomic rename +
  directory `fsync`; the existing store is replaced only on success. A failed
  write removes the temp file and leaves the old store in place.
- `verify_inbound_grant` — the pure verifier; revokes are checked before the
  grant signature and are sticky (a valid revoke wins even when the old signed
  grant is replayed; an invalid revoke denies as `grant_revoke_invalid`).

## Verification order

1. `policy.grant_id` present as a non-empty string; otherwise `None` lets the
   evaluator keep its historical cross-realm default-deny (`sender_realm_not_local`).
2. Store loaded and `store.realm == local realm`; missing/invalid is
   `grant_unknown` / `grant_store_invalid`.
3. Revoke for the grant: binding + Ed25519; valid → `grant_revoked`, invalid →
   `grant_revoke_invalid`.
4. Grant issuer equals `envelope.from.realm`; grant target and envelope target
   equal the local realm; otherwise `grant_issuer_mismatch` /
   `grant_target_mismatch`.
5. Issuer realm pinned in the trust store; `sig.key_id` equals the pinned RIK
   key id; Ed25519 over the JCS grant body; otherwise `grant_issuer_unpinned` /
   `grant_signature_invalid`.
6. `policy.role == grant.from_role`; optional `from_principal` equals
   `envelope.from.id`; target is `kind=role` with `id == grant.to_role`.
7. `policy.role_epoch == grant.role_epoch`; `policy.registry_epoch >=
   grant.registry_epoch`; otherwise `E_FENCE_STALE`.
8. Envelope topic is in the grant topics; an explicit `policy.topic_scope` must
   be a subset of the grant topics and contain the envelope topic.
9. `valid_from <= now <= valid_until`; otherwise `grant_not_yet_valid` /
   `grant_expired`.

## Gate / transport wiring

- `transport/policy_gate.rs` holds the pinned `TrustStore` (new `GateOptions.trust`)
  and, for inbound cross-realm traffic, loads the confirmed store, calls the
  verifier and passes the `{allowed, code, reason}` decision to the evaluator.
  Without a pinned trust store the path denies `grant_rik_verifier_missing`; it
  never falls back to allow.
- `transport/server.rs` passes the already-loaded trust store into the gate, so
  the real accept path (after certificate/SAK admission, before journal append)
  uses the same verifier.
- The evaluator's cross-realm branch is unchanged in shape: it consumes the
  verified decision and never trusts `grant_id` alone.
- `l2.policy.info` now reports `grant_rik_signature: IMPLEMENTED` and
  `grant: INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND`.

Anchors:

- `packages/core/impl/rust/src/transport/peer_grants.rs`
- `packages/core/impl/rust/src/transport/policy_gate.rs`
- `packages/core/impl/rust/src/transport/server.rs`
- `packages/core/impl/rust/tests/cross-realm-rik.rs`
- `packages/core/impl/rust/tests/policy_control.rs`
- `packages/core/impl/rust/src/policy.rs`

## Tests (run 2026-12-13 in the worktree)

| Gate | Result |
| --- | --- |
| `cargo test` | 127 tests pass: 109 lib + 7 cross-realm + 1 policy control + 10 registry CLI, 0 fail |
| `cargo build --release --locked` | 0 errors (42.51 s) |
| Node shared-fixture suite `node --test packages/core/impl/node/test/cross-realm-rik.test.mjs` | 27/27 pass (unchanged) |

Cross-realm integration (`tests/cross-realm-rik.rs`, 7 tests):

- 19/19 shared `cases.json` cases match the Node/Go expectations:
  valid, principal-bound valid, unknown, expired, not-yet-valid, forged RIK,
  tampered body, role forgery, target-role mismatch, principal mismatch,
  role-epoch rollback, registry-epoch rollback, topic denied, topic-scope
  escape, revoked, revoked-replay, forged revoke, corrupt store, unpinned issuer.
- Missing store fails closed as `grant_unknown`.
- Strict parser rejects duplicate keys, unknown top-level/record keys, foreign
  realm and non-canonical `updated_at`.
- Atomic save round-trips through the strict parser and leaves no temp file.
- Out-of-band confirmation accepts the fixture grant, then a confirmed revoke
  makes the same replay `grant_revoked` (sticky).
- A forged grant confirmation is refused with `E_REALM_DENIED` and writes no
  store file.
- The transport gate accepts the valid case and denies forged, revoked, corrupt,
  missing and unpinned cases with `E_REALM_DENIED`.

Unit coverage in `policy_gate::tests` also checks that a gate without a pinned
trust store denies inbound cross-realm with `grant_rik_verifier_missing`.

No negative test relies on a skipped assertion: each denied case asserts the
exact `code` and `reason`; the parity test asserts `allowed`/`code`/`reason`
for every one of the 19 cases.

## Node↔Rust parity

Both suites replay the committed
`packages/core/impl/fixtures/cross-realm-rik/cases.json` and the same signed
store/trust fixtures. No fixture was regenerated or modified in this branch.

## Limitations

- The confirmed store is populated **out of band**. Rust exposes library
  confirmation/revoke functions and the atomic writer, but no management CLI and
  no wire announcement/import; Node/Go have the same out-of-band-only behavior.
- Revocation is local to the confirmed store; there is no online revocation
  propagation.
- `role_epoch` equality is strict: a role epoch change requires re-issuing and
  re-confirming the grant.
- Cross-realm grants authorize role targets only (`to.kind=role`).
- `max_msgs_per_min` quota is signed-carried but not counted.
- Rust does not have an end-to-end accept-path test with a signed mf/0 envelope;
  the gate seam and server wiring are covered, while Node/Go exercise the real
  accept path.
- The store location follows the gate's state directory (which is
  `--policy-state-dir` when set, otherwise `--state-dir`), matching Node/Go.

## Not done

- Wire announcement of `grant` / `revoke` records and an import/management CLI
  with an audit trail for confirmations.
- Online revocation propagation and per-grant replay/rate-limit accounting.
- Rust registry/lease CLI integration with the RIK verifier.
- Delivery-time lease/topic recheck for inbound cross-realm traffic.

## Verify / rollback

```powershell
cd C:\Users\USER\source\repos\mail-fabric-rust-rik\packages\core\impl\rust
cargo test
cargo build --release --locked
node ..\node\test\cross-realm-rik.test.mjs   # from packages/core/impl/rust
```

Run from the repository root instead:
`node --test packages/core/impl/node/test/cross-realm-rik.test.mjs`.

Rollback: revert the branch's commits or delete the worktree. The slice adds no
migration, no wire-format change and no production state; the peer-grant store
is per-state-dir test/authority data. Do not push from this slice.
