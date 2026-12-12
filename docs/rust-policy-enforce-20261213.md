# Rust policy/1 enforce wiring (2026-12-13)

Status: **IMPLEMENTED locally, not pushed.** Base `b8412d4` (`master`), worktree
`..\mail-fabric-rust-policy-enforce`, branch `feat/rust-policy-enforce`. This
slice aligns the Rust transport with the merged Node/Go enforce wiring:
`off` / `observe` / `enforce`, a realm-authority-gated persisted mode, a
registry-backed gate on serve/send/outbox, the Node deny-code set and hard R1-R4
downgrade gates.

Scope is local-realm policy enforcement. Inbound cross-realm RIK-signed grant
verification was added by the follow-up branch `feat/rust-cross-realm-rik`
(`docs/rust-cross-realm-rik-20261213.md`); this slice alone stayed fail-closed
for that path.

## Enforce surface

| Seam | Location | Order |
| --- | --- | --- |
| Accept (serve) | `packages/core/impl/rust/src/transport/server.rs` `handle_envelope` | after certificate/SAK admission, **before** journal append; a denied envelope is never persisted |
| One-shot send | `src/transport/client.rs` `send` (driven by `transport-send`) | after hello (so the target's declared capabilities are known), before `send_envelope` |
| Outbox delivery | `src/transport/outbox.rs` `deliver` | after connect/hello, before `send_envelope`; terminal `rejected` with `last_ack_code` |
| Listener declaration | `server.rs` `hello_capabilities` | advertises `policy/1` only when the mode is not `off` |
| Sender declaration | `client.rs` `ConnectOptions.capabilities` | a policy-enabled sender declares `policy/1`; R2 can then distinguish "understood" from "ignored" |
| Mode resolution | `src/transport/mod.rs` `resolve_policy_mode` | persisted `policy-mode.json` wins; a conflicting `--policy-mode` is a start-time error |
| Mode switch (O10) | `transport-policy-mode` + `src/policy_state.rs` `set_mode` | actor must equal the RIK key id pinned for the local realm in `--trust`; preview unless `--apply`; every accepted switch audited in `policy-audit.jsonl` |
| Policy audit | `src/policy_state.rs` `record_decision` | every non-allow decision (would-deny/deny) is appended with code/reason/direction/realm/from/to/topic |

The transport signed-field set now includes the additive `policy` field
(`src/transport/json.rs` and `src/l2.rs`), matching Node/Go. Envelopes without
`policy` canonicalize unchanged, so frozen mf/0 vectors still verify.

## Same-realm checks and fail-closed rules

`src/transport/policy_gate.rs` reads the realm registry once per decision and
builds the evaluator view from `registry::policy_view`:

- registry missing / unreadable / corrupt → view `available:false` → hard
  `E_UNAVAILABLE` (`registry_unavailable`, `retryable:true`) for role-addressed
  traffic in **both** observe and enforce;
- role record: holder must equal `envelope.from.id`; unknown role and wrong
  holder share one code/reason/check shape (`E_ROLE_FORBIDDEN` /
  `role_not_bound`);
- `role_epoch` and `registry_epoch` must match (`E_FENCE_STALE`);
- a bound `lease_id` must match and a bound `lease_expires_at` must be in the
  future (`E_LEASE_EXPIRED`);
- topic must be a valid built-in or `x-<vendor>-<name>`, inside the role scope
  and the declared `topic_scope` intersection (`E_ROLE_FORBIDDEN` /
  `topic_scope_denied`, never echoing the topic);
- revoked roles are denied last (`E_POLICY` / `role_revoked`);
- R1 (version/format), R2 (peer did not declare `policy/1`), R3 (pinned
  `policy/1` missing) and R4 (send to a v0-only role/cross-realm target) are hard
  denials in every mode, including observe;
- `ext.policy` and `headers.role_epoch` are audited as `ignored-authz-input` and
  never authorize.

Cross-realm: outbound grants are resolved from the local grant store through
`registry::check_grant`. Inbound grants are now resolved by the gate through the
confirmed peer-grant store and verified against the sending realm's pinned RIK
(`transport/peer_grants.rs`, follow-up `feat/rust-cross-realm-rik`); without a
verifier or usable grant the delivery stays denied (`E_REALM_DENIED`) and never
falls back to allow.

Deny codes are the Node set: `E_UNSUPPORTED`, `E_POLICY`, `E_ROLE_FORBIDDEN`,
`E_REALM_DENIED`, `E_FENCE_STALE`, `E_LEASE_EXPIRED`, `E_UNAVAILABLE` (plus
`E_PROTO` for malformed control input).

## Tests

| Area | Coverage |
| --- | --- |
| Evaluator off/observe/enforce | `policy::tests` (forged role, expired lease/revoked, topic enumeration, registry unavailable, R1-R4, 32 shared vectors) |
| Mode state (O10) | `policy_state::tests` (authority refusal, preview/apply, revision, audit from/to, corrupt mode file, allow not logged) |
| Gate seams | `transport::policy_gate::tests` (observe records/enforce blocks, off inert, missing+corrupt registry, lease/epoch/revoke, topic enumeration, R3, R4, inbound verifier-missing fail-closed, outbound local grant) |
| Cross-realm RIK | `tests/cross-realm-rik.rs` (shared 19-case Node/Go fixture parity, strict store, atomic write, confirm/revoke, gate wiring) |
| Control edge | `tests/policy_control.rs` (info, enforce decision, forged role deny, malformed input) |
| Real transport | `tests/policy-enforce.mjs` (10 cases: hello capability by mode, observe vs enforce accept + no journal, bound holder accepted, R2, registry required, send R4/allow, deliver rejected-before-wire, mode switch authority+audit, audited-mode precedence/conflict) |
| Node parity | 32/32 shared vectors, `tests/policy-parity.mjs` |

Evidence commands (run 2026-12-13 in the worktree):

```powershell
cd packages/core/impl/rust
cargo test --locked                 # 109 lib + 1 control + 10 registry CLI, ok
cargo build --release --locked      # 0 errors
node tests/policy-parity.mjs        # 32/32 Node vectors, mismatches: 0
node tests/policy-enforce.mjs       # 10 cases passed
```

The transport test uses ephemeral L3 key fixtures and a temp registry; no
DSH/mailbox/production state is read.

## Verification and rollback

Verification: the commands above, plus `node --test
packages/core/impl/node/test/policy.test.mjs
packages/core/impl/node/test/policy-enforce.test.mjs` to confirm the shared Node
reference is unchanged.

Rollback: revert the branch commits and rebuild. The mode file, audit trail and
registry are local files under the state directory; deleting them restores the
v0 baseline. No spec, wire version, production stack, DSH session or mailbox
state is modified. Do not push from this slice.

## Not done

- Inbound cross-realm RIK-signed grant verification is implemented on the
  follow-up `feat/rust-cross-realm-rik` branch; this slice's `cargo test` count
  (109 lib + 11 integration) predates that branch's 7 cross-realm tests. The
  Rust registry/grant/lease CLI still has no RIK verifier.
- Lease acquisition/TTL bookkeeping: the gate enforces the bindings the registry
  view exposes, it does not renew leases.
- R3 pinned capabilities are available to `Gate` (unit tests) but no
  `transport-serve` CLI flag exposes a pinned set yet; Node also keeps this
  programmatic.
- `policy-state` audit does not yet enforce the 10k cap on append (same as
  Node/Go).
