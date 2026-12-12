# policy/1 observe layer — 2026-12-13

Status: **Node `IMPLEMENTED`, Go `IMPLEMENTED`, Rust observe `IMPLEMENTED` (strict
parse/R1-R4; `enforce`, transport, registry and grants `NOT_IMPLEMENTED`).**
This is an additive test/P2 slice for the design in
[`policy-design-20261213.md`](./policy-design-20261213.md); `spec/` is untouched and
`mf/1.0.0` (wire `mf/0`) still verifies against its freeze manifest. No push, no
production path, no DSH/mailbox/role/credential access.

Anchors:

- Base: `47d06ed` (`master`), worktree `..\mail-fabric-policy-v1`, branch
  `feat/policy-v1-observe`.
- WIP scaffold: `7c59628`.
- Implementation: `f2eeed6`.
- Rust observe slice: `192610c`, worktree `..\mail-fabric-rust-policy`, branch
  `feat/rust-policy-v1-observe`, base `29cf70e`; see
  [`rust-policy-v1-observe-20261213.md`](./rust-policy-v1-observe-20261213.md).

## Scope

Implemented:

- A declared top-level `policy` object with `policy.v = 1`, single `role`,
  `lease_id`, `role_epoch`, `registry_epoch`, optional `topic_scope`, optional
  `grant_id`.
- A pure evaluator that applies R1–R4 downgrade gates, principal/role binding,
  epoch/fence binding, lease binding when the caller's view exposes it, topic
  default-deny with no wildcards, cross-realm denial, and fail-closed registry
  unavailability.
- `policy` is inside the signed set **only when present**; an envelope without it
  canonicalizes exactly as before (frozen v0 vectors unchanged).
- Observe semantics: authorization failures are recorded as `would-deny` and do
  not block; R1–R4, unknown `policy.v`, and registry-unavailable are hard `deny`
  in every implemented mode.
- Test-only control ops `l2.policy.info` and `l2.policy.evaluate`, wired in Node
  (`src/policy.mjs`), Go (`internal/policy`) and Rust
  (`impl/rust/src/policy.rs`, observe/off only).
- Node/Go/Rust control `hello` advertises the wire capability `policy/1`. The
  manifest capability bit is `policy-v1` because the frozen manifest schema's
  capability pattern (`^[a-z][a-z0-9-]*$`) forbids `/`; the two names denote the
  same slice.

Not implemented here (deferred by O9 and the observe slice):

- Grant evaluation and RIK-signed grants; every cross-realm role delivery stays
  `E_REALM_DENIED`, including a syntactically valid `grant_id`.
- Lease acquisition, renewal, revocation announcements and a registry store; the
  evaluator only enforces a lease/role view injected by the caller.
- Pinned peer-record storage (R3): the fixture is injected through `context`.
- `enforce` mode: `context.mode = "enforce"` is rejected with `E_UNSUPPORTED`
  instead of being silently accepted.
- Transport/data-plane wiring and frozen L2/L3 conformance scenarios.
- Rust `enforce`: the Rust slice implements strict parsing and off/observe only;
  `context.mode = "enforce"` is rejected with `E_UNSUPPORTED`. Its transport,
  registry, grant and lease stores are not wired, so every cross-realm delivery
  is `would-deny` and a caller-supplied `context.grant` is ignored.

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

Rules enforced by both Node and Go:

| Field | Rule | Failure |
|---|---|---|
| `v` | required, integer `1` only | `E_UNSUPPORTED` (R1) |
| `role` | required, `role-name` grammar, exactly one string | `E_POLICY` |
| `lease_id` | required, `lease-<uuid>` shape | `E_POLICY` |
| `role_epoch` | required, integer ≥ 1 | `E_POLICY` |
| `registry_epoch` | required, integer ≥ 1 | `E_POLICY` |
| `topic_scope` | optional array of exact built-in/`x-` names, ≤ 64, unique, **no wildcards** | `E_POLICY` |
| `grant_id` | optional `null` or `grant-<uuid>` | `E_POLICY` |
| unknown keys | rejected (strict v1) | `E_POLICY` |

`ext.policy` and `headers.role_epoch` are never authorization inputs: they are
recorded as `ignored-authz-input` audit entries and otherwise ignored.

## Decision contract

`l2.policy.evaluate` payload:

```json
{
  "envelope": { "...": "v0-shaped envelope, optional top-level policy" },
  "context": {
    "mode": "observe",
    "direction": "receive",
    "local_realm": "win-a",
    "now": "2026-12-13T04:00:00.000Z",
    "peer": { "capabilities": ["policy/1"], "required_capabilities": [] },
    "registry": {
      "available": true,
      "registry_epoch": 12,
      "roles": {
        "main": {
          "holder": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
          "role_epoch": 7,
          "lease_id": "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
          "lease_expires_at": "2026-12-13T04:01:00.000Z",
          "topics": ["task", "info"],
          "revoked": false
        }
      }
    }
  }
}
```

Result (denials are `ok:true` results, not control errors):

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
- `deny`: hard failure (R1–R4, unknown version, malformed v1 policy, registry
  unavailable) in every implemented mode; `allowed` is `false`.
- `E_UNAVAILABLE` is `retryable: true`; all other policy codes are not.
- `detail.reason` is a stable, sanitized token. Role and topic denials never
  echo the role/topic value, and unknown-role/wrong-holder and unknown-topic/
  out-of-scope pairs return byte-identical results.

### Rejection gates

| Gate | Rule | Code |
|---|---|---|
| R1 declaration | policy present but `v` missing/unsupported | `E_UNSUPPORTED` |
| R2 capability | policy present but peer has not declared `policy/1` | `E_UNSUPPORTED` |
| R3 pinned | bound peer requires `policy/1`, peer does not declare it | `E_POLICY` |
| R4 send | send role-addressed or cross-realm envelope to a peer without `policy/1` | `E_UNSUPPORTED` |

### Authorization order (observe)

1. `from.realm` must be `local_realm`; otherwise `E_REALM_DENIED`.
2. Cross-realm (`from.realm != to.realm`): `E_REALM_DENIED` (`grant_missing` or
   `grant_not_implemented`); grants are deferred.
3. Registry unavailable/missing epoch: hard `E_UNAVAILABLE`.
4. Role record absent or `holder != from.id`: `E_ROLE_FORBIDDEN` / `role_not_bound`.
5. `role_epoch` or `registry_epoch` mismatch: `E_FENCE_STALE`.
6. Lease id/expiry mismatch when exposed by the view: `E_LEASE_EXPIRED`.
7. `topic` must be in `registry.roles[role].topics ∩ policy.topic_scope` (the
   registry list when `topic_scope` is omitted): `E_ROLE_FORBIDDEN` /
   `topic_scope_denied`.
8. `revoked` at delivery recheck: `E_POLICY` / `role_revoked`.

No new wire error codes are introduced; the mapping reuses `spec/errors.v0.json`
codes (`E_UNSUPPORTED`, `E_POLICY`, `E_ROLE_FORBIDDEN`, `E_FENCE_STALE`,
`E_LEASE_EXPIRED`, `E_REALM_DENIED`, `E_UNAVAILABLE`).

## Tests

| Required area | Node/Go case(s) | Expected |
|---|---|---|
| Missing policy | role-addressed v0 envelope | observe `would-deny E_ROLE_FORBIDDEN` |
| Unknown version | `policy.v = 2`, missing `v`, string `"1"` | hard `E_UNSUPPORTED` |
| Malformed v1 | null policy, bad role/lease/epoch, unknown key, wildcard scope | hard `E_POLICY` |
| Downgrade R2 | policy envelope, peer caps `[]` | hard `E_UNSUPPORTED` |
| Downgrade R3 | pinned `policy/1`, peer caps `[]` | hard `E_POLICY` |
| Downgrade R4 | send role-addressed to v0-only peer | hard `E_UNSUPPORTED` |
| Forged role | holder mismatch vs unknown role | identical `would-deny E_ROLE_FORBIDDEN` |
| Epoch/fence | role/registry epoch mismatch | `E_FENCE_STALE` |
| Lease | mismatched id, expired `lease_expires_at` | `E_LEASE_EXPIRED` |
| Cross realm | no grant, deferred grant | `E_REALM_DENIED`, no delivery |
| Topic enumeration | unauthorized built-in vs unknown `x-` topic | byte-identical results, no topic echoed |
| Topic default deny | scope narrowing, wildcard scope | `E_ROLE_FORBIDDEN` / hard `E_POLICY` |
| Registry unavailable | `available: false` | hard `E_UNAVAILABLE`, retryable |
| Non-authz inputs | `headers.role_epoch`, `ext.policy` only | no authorization, audit record |
| Signed set | policy signed; tampered `role_epoch` | valid / `E_SIGNATURE` |
| Enforce deferred | `mode: "enforce"` | control `E_UNSUPPORTED` |

Evidence commands (run 2026-12-13, worktree root):

```powershell
node --test packages/core/impl/node/test/policy.test.mjs   # 19/19 pass
cd packages/core/impl/go; go test ./internal/policy        # 15 tests, ok
cd packages/core/impl/go; go test ./...                    # all packages ok
npm test                                                   # 108 pass, 1 environment skip (Unix socket on Windows)
node packages/core/bin/mf-conformance.mjs run --impl node  # 161 pass, 0 fail, 9 skipped
node packages/core/bin/mf-conformance.mjs run --impl go    # 161 pass, 0 fail, 9 skipped
node packages/core/conformance/l2/run-l2.mjs --impl node   # L2 11/11
node packages/core/conformance/l2/run-l2.mjs --impl go     # L2 11/11
npm run verify:freeze                                      # PASS, 20 artifacts match
git diff master -- spec                                    # empty
```

Node/Go parity: 25 JSON-lines requests (`l2.policy.info`, 23 evaluate cases,
`shutdown`) were sent to `node src/main.mjs conformance` and
`go/bin/mf-broker.exe conformance`; a semantic JSON comparison reported
`25 node / 25 go; mismatches: 0`. Evidence (outside the repo):
`~/.dsh/obs-local/evidence/policy-v1-20261213/`.

No test reads DSH session state, the mailbox, role files, credentials or a
production directory. Registry/peer/lease values are literal fixtures passed in
the request payload.

Rust observe parity: the 11 `off`/`observe` vectors in the shared Node-generated
`conformance/policy-parity/vectors.json` were evaluated live by Node and by
`target/release/mf-broker.exe conformance` (`l2.policy.evaluate`); a semantic
comparison reported `11 compared, 0 mismatches`, and Rust also matched the
committed expected fields. `cargo test --locked` reported 73 unit tests plus 1
control-channel test, all pass; see
[`rust-policy-v1-observe-20261213.md`](./rust-policy-v1-observe-20261213.md).

## Verification and rollback

Verification:

```powershell
npm run verify:freeze          # frozen spec manifest still matches
npm run lint:spec
git diff master -- spec        # must be empty
node --test packages/core/impl/node/test/policy.test.mjs
cd packages/core/impl/go; go test ./...
```

Rollback: stop advertising `policy/1` in the control `hello` and remove this
branch/commit range; no data, registry, spec or transport state is changed.
Because the policy field is only signed when present, v0-only envelopes continue
to verify during rollback. Pin/backup the branch before rebasing; do not push
from this slice.

## Limits

- The evaluator trusts the caller-supplied registry/peer view; a production
  registry, signed peer records, lease TTL and revocation announcements are later
  slices. In observe mode a forged role is recorded, not blocked; only R1–R4 and
  registry-unavailable stop delivery.
- The SAK certificate chain and the `from == cert.subject` binding are upstream
  checks (`spec/protocol-v0.md` §5.3 steps 3–4); this test slice assumes an
  authenticated envelope and does not re-validate the certificate chain.
- `grant_id` presence never authorizes in this slice.
- Rust implements the strict-parse observe slice
  (`impl/rust/src/policy.rs`); `enforce`, transport wiring, registry and grants
  remain deferred.
