# Rust policy/1 observe slice — 2026-12-13

Status: **IMPLEMENTED (observe-only).** Rust strictly parses a declared top-level
`policy` object, applies R1–R4, and answers the test-only `l2.policy.info` /
`l2.policy.evaluate` control ops in `off`/`observe` mode. `enforce`, the
transport/registry/grant/lease stores and any data-plane wiring are
**NOT_IMPLEMENTED** in this slice. `spec/` is untouched and `mf/1.0.0` (wire
`mf/0`) still verifies against its freeze manifest. No push, no production path,
no DSH/mailbox/role/credential access.

Anchors:

- Base: `29cf70e` (`master`), worktree `..\mail-fabric-rust-policy`, branch
  `feat/rust-policy-v1-observe`.
- Implementation: `192610c`.
- Shared Node reference vectors:
  `packages/core/conformance/policy-parity/vectors.json`.
- Sibling Node/Go observe layer:
  [`policy-v1-observe-20261213.md`](./policy-v1-observe-20261213.md).

## Scope

Implemented in `packages/core/impl/rust/src/policy.rs`:

- Strict v1 parse of the declared top-level `policy` object: `v = 1`, exactly one
  `role`, `lease_id`, `role_epoch`, `registry_epoch`, optional `topic_scope`
  (≤ 64 exact built-in or `x-<vendor>-<name>` names, unique, no wildcards),
  optional `grant_id` (`null` or `grant-<uuid>`). Unknown keys are rejected.
- R1–R4 are hard `deny` in every implemented mode (`off` and `observe`), as are
  malformed v1 policies, unknown `policy.v`, registry-unavailable and
  registry-epoch-missing.
- Observe semantics: role/principal, epoch/fence, lease, topic, realm and
  registry-availability failures are recorded as `would-deny` with
  `allowed: true`; `off` runs only R1–R4 and is otherwise inert.
- `ext.policy` and `headers.role_epoch` are audited as `ignored-authz-input` and
  never authorize.
- Test-only control ops `l2.policy.info` and `l2.policy.evaluate`; the control
  `hello` advertises the wire capability `policy/1`. The manifest capability bit
  is `policy-v1` because the frozen manifest schema's capability pattern
  (`^[a-z][a-z0-9-]*$`) forbids `/`.

Not implemented in this slice:

- `enforce`: `context.mode = "enforce"` is rejected with `E_UNSUPPORTED` instead
  of being silently accepted.
- Transport/data-plane wiring: no policy check in accept/send/outbox, and the
  Rust transport `hello` is unchanged.
- Registry, lease acquisition/renewal/revocation and grant evaluation; the
  evaluator only enforces the caller-supplied view.
- Grants: every cross-realm delivery is `would-deny`, and a caller-supplied
  `context.grant` is ignored (`grant_id` presence never authorizes).
- Pinned peer-record storage (R3): the fixture is injected through `context`.
- RIK-signed grants and the registry/grant/lease CLI remain Node/Go-only.

## Policy object (v1)

```json
"policy": {
  "v": 1,
  "role": "main",
  "lease_id": "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "role_epoch": 7,
  "registry_epoch": 12,
  "topic_scope": ["task", "info"],
  "grant_id": null
}
```

| Field | Rule | Failure |
|---|---|---|
| `v` | required, safe integer `1` only | `E_UNSUPPORTED` (`policy_version_missing` / `policy_version_unsupported`) |
| `role` | required, `^[a-z][a-z0-9-]{1,31}$` | `E_POLICY` / `invalid_policy_role` |
| `lease_id` | required, `lease-<uuid>` lowercase hex shape | `E_POLICY` / `invalid_lease_id` |
| `role_epoch` | required, safe integer ≥ 1 | `E_POLICY` / `invalid_role_epoch` |
| `registry_epoch` | required, safe integer ≥ 1 | `E_POLICY` / `invalid_registry_epoch` |
| `topic_scope` | optional array, ≤ 64, unique, exact built-in/`x-` names, no wildcards | `E_POLICY` / `invalid_topic_scope` |
| `grant_id` | optional `null` or `grant-<uuid>` | `E_POLICY` / `invalid_grant_id` |
| unknown keys | rejected (strict v1) | `E_POLICY` / `unknown_policy_field` |

## Decision contract

`l2.policy.evaluate` takes `{envelope, context}` and returns a structured
decision, matching the Node/Go shape:

```json
{
  "policy": 1,
  "mode": "observe",
  "decision": "allow | would-deny | deny",
  "allowed": true,
  "code": null,
  "retryable": false,
  "detail": null,
  "checks": { "policy_present": true, "version": "v1", "capability": "ok",
              "role": "ok", "epoch": "ok", "lease": "ok", "topic": "ok",
              "realm": "same_realm", "registry": "available" },
  "audit": []
}
```

- `would-deny`: authorization failure in observe mode; `allowed` stays `true`.
- `deny`: R1–R4, unknown version, malformed v1 policy, registry unavailable or
  registry epoch missing; `allowed` is `false`.
- `E_UNAVAILABLE` is `retryable: true`; other policy codes are not.
- `detail.reason` is a stable token; role/topic denials never echo the value.
- Denials are `ok: true` control results; malformed control payloads are
  `E_PROTO`; `mode: "enforce"` is `E_UNSUPPORTED`.

### Rejection gates

| Gate | Rule | Code / reason |
|---|---|---|
| R1 declaration | policy present but `v` missing/unsupported | `E_UNSUPPORTED` / `policy_version_*` |
| R2 capability | policy present but peer did not declare `policy/1` | `E_UNSUPPORTED` / `peer_capability_missing` |
| R3 pinned | bound peer requires `policy/1`, peer does not declare it | `E_POLICY` / `peer_pinned_capability_missing` |
| R4 send | send role-addressed or cross-realm envelope to a peer without `policy/1` | `E_UNSUPPORTED` / `send_target_capability_missing` |

### Authorization order (observe)

1. `from.realm` must be `local_realm`; otherwise `E_REALM_DENIED`.
2. Cross-realm: `E_REALM_DENIED` (`sender_realm_not_local` / `grant_unchecked` /
   `grant_missing`); grants are deferred.
3. Registry unavailable/missing epoch: hard `E_UNAVAILABLE`.
4. Role absent or `holder != from.id`: `E_ROLE_FORBIDDEN` / `role_not_bound`.
5. `role_epoch` or `registry_epoch` mismatch: `E_FENCE_STALE`.
6. Lease id/expiry mismatch when exposed by the view: `E_LEASE_EXPIRED`.
7. `topic` must be in `registry.roles[role].topics ∩ policy.topic_scope`:
   `E_ROLE_FORBIDDEN` / `topic_scope_denied`.
8. `revoked` at delivery recheck: `E_POLICY` / `role_revoked`.

## Tests

| Required area | Rust coverage |
|---|---|
| Valid allow | `valid_same_realm_observes_allow`, `valid_optional_fields_are_accepted` |
| Malformed v1 | `malformed_policy_is_hard_e_policy` (null, role/lease/epoch, unknown key, wildcard, duplicate/oversized scope, grant id) |
| Unknown version | `version_gate_is_hard_in_off_and_observe` (missing, `2`, string `"1"`) |
| R1–R4 | `version_gate_is_hard_in_off_and_observe`, `capability_gates_r2_r3_r4_are_hard` |
| Observe downgrade | `forged_role_is_would_deny_in_observe`, `epoch_and_lease_mismatches_are_would_deny`, `topic_scope_and_registry_views` |
| Cross realm / grants deferred | `cross_realm_is_would_deny_and_grants_are_deferred` |
| Control surface | `tests/policy_control.rs` (`info`, `hello`, `manifest`, structured deny, enforce rejection, `E_PROTO`) |
| Node fixture parity | `node_generated_off_observe_vectors_parity` (11 vectors), `tests/policy-parity.mjs` (live Node↔Rust) |

Evidence commands (run 2026-12-13, worktree root):

```powershell
cd packages/core/impl/rust
cargo test --locked                  # 73 unit + 1 control test, ok
cargo build --release --locked       # 0 errors
node tests/policy-parity.mjs         # 11 off/observe cases, mismatches: 0
cd ../..
node packages/core/bin/mf-conformance.mjs run --impl rust   # 161 pass, 0 fail, 9 skipped
npm run verify:freeze                # PASS, 20 artifacts match
git diff master -- spec              # empty
```

The parity runner compares the live Node evaluator, the Rust control result and
the committed expected fields; it does not read DSH/mailbox/production state.

## Verification and rollback

Verification: the commands above, plus `node --test
packages/core/impl/node/test/policy.test.mjs
packages/core/impl/node/test/policy-enforce.test.mjs` (47/47 pass) to confirm the
shared Node reference is unchanged.

Rollback: revert `192610c` and the follow-up docs commit, then rebuild. No data,
registry, lease, key, spec or transport state is changed by this slice. Because
the policy field is only signed when present, v0-only envelopes continue to
verify during rollback. Do not push from this slice.

## Limits

- The evaluator trusts the caller-supplied registry/peer view; a production
  registry, signed peer records, lease TTL and revocation announcements are later
  slices. In observe mode a forged role is recorded, not blocked.
- The SAK certificate chain and the `from == cert.subject` binding are upstream
  checks; this test slice assumes an authenticated envelope.
- Rust has no registry store, grant/lease CLI or RIK-signed grant verification;
  Node/Go own those slices.
- `context.grant` is deliberately ignored, so cross-realm observe parity with
  Node/Go is limited to the no-grant case.
