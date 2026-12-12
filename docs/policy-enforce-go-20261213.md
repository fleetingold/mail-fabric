# Go policy/1 enforce wiring (2026-12-13)

Status: implemented locally, **not pushed**. Base `a6d6102` (master, Node
serve/send enforcement already merged); branch `feat/go-policy-enforce` in the
`mail-fabric-go-policy` worktree. This slice aligns the Go transport with the Node
policy-state/policy-gate behaviour: `off` / `observe` / `enforce`, registry-backed
same-realm authorization, hard R1-R4 downgrade gates and the same deny codes.

Scope only: local realm policy enforcement. Cross-realm RIK-signed grant
verification is explicitly deferred (see “Not done”).

## Enforce surface

| Seam | Location | Order |
| --- | --- | --- |
| Accept (serve) | `packages/core/impl/go/internal/transport/server.go` `handleEnvelope` | after signature/trust admission, **before** journal append; a denied envelope is never persisted |
| One-shot send | `packages/core/impl/go/cmd/mf-broker/main.go` `send` | after hello (so the target's declared capabilities are known), before `SendEnvelope`; a denied envelope is never written to the wire |
| Outbox delivery | `packages/core/impl/go/internal/transport/outbox.go` `Deliver` | after connect/hello, before `SendEnvelope`; transition to terminal `rejected` with `last_ack_code` |
| Listener declaration | `server.go` `Capabilities()` | advertises `policy/1` only when the mode is not `off` |
| Sender declaration | `client.go` `ClientOptions.Capabilities` | policy-enabled sender declares `policy/1`, so a receiver's R2 gate can tell “understood” from “silently ignored” |
| Mode resolution | `policy-state` equivalent in `internal/policy/state.go` + `cmd/mf-broker/main.go` `resolvePolicyMode` | persisted `policy-mode.json` wins; a conflicting `--policy-mode` flag is a start-time error |
| Mode switch (O10) | `cmd/mf-broker transport-policy-mode` + `internal/policy/state.go` `SetMode` | actor must equal the RIK key id pinned for the local realm; preview unless `--apply`; every accepted switch audited in `policy-audit.jsonl` |

The transport signature set now includes the additive `policy` field
(`internal/transport/trust.go` `canonicalSignedSet`), matching the Node verifier
and the Go L2 verifier: authorization material cannot be rewritten after signing.
Envelopes without `policy` canonicalize unchanged, so frozen mf/0 vectors still
verify.

## Same-realm checks and fail-closed rules

`internal/policy/gate.go` reads the realm registry once per decision (mirroring
`node/src/transport/policy-gate.mjs`):

- registry missing / unreadable / corrupt → view `available:false` → hard
  `E_UNAVAILABLE` (`registry_unavailable`, `retryable:true`) for role-addressed
  traffic, in **both** observe and enforce;
- role record: holder must equal `envelope.from.id`; unknown role and wrong holder
  share one code/reason/check shape (`E_ROLE_FORBIDDEN` / `role_not_bound`);
- `role_epoch` and `registry_epoch` must match (`E_FENCE_STALE`);
- a bound `lease_id` must match and a bound `lease_expires_at` must be in the
  future (`E_LEASE_EXPIRED`);
- topic must be a valid built-in or `x-<vendor>-<name>`, inside the role scope
  and the declared `topic_scope` intersection (`E_ROLE_FORBIDDEN` /
  `topic_scope_denied`, never echoing the topic);
- revoked roles are denied last (`E_POLICY` / `role_revoked`);
- R1 (version/format), R2 (peer did not declare `policy/1`), R3 (pinned
  `policy/1` missing) and R4 (send to v0-only role/cross-realm target) are hard
  denials in every mode, including observe.

Cross-realm: outbound grants are resolved from the local grant store
(`registry.CheckGrant`); inbound cross-realm remains fail-closed
`E_REALM_DENIED` / `grant_rik_verification_not_implemented` until RIK-signed
grant verification exists.

Deny codes are the Node set: `E_UNSUPPORTED`, `E_POLICY`, `E_ROLE_FORBIDDEN`,
`E_REALM_DENIED`, `E_FENCE_STALE`, `E_LEASE_EXPIRED`, `E_UNAVAILABLE` (plus
`E_PROTO` for malformed control input, thrown rather than returned as a
decision).

## Tests

Node reference suite: `packages/core/impl/node/test/policy-enforce.test.mjs`,
23 policy-enforce tests (all pass) plus one shared-vector parity test.

Go: `go test ./...` is green. The policy/transport packages contain 32 + 38
top-level tests (plus 32 parity subtests); the 23 Node cases map as follows.

| # | Node test | Go test |
| --- | --- | --- |
| 1 | mode switch refused without the realm authority key | `TestModeSwitchRequiresRealmAuthority` |
| 2 | authorized switch persists and is audited | `TestAuthorizedSwitchPersistsAndAudits` |
| 3 | corrupt mode file is an error | `TestCorruptModeFileIsAnError` |
| 4 | policy info advertises three modes / RIK status | `TestInfo` |
| 5 | observe records forged role, enforce blocks, audit | `TestGateObserveRecordsForgedRoleEnforceBlocks` |
| 6 | `off` is inert (no audit) | `TestGateOffIsInert` |
| 7 | missing registry fails closed in both modes | `TestGateRegistryUnavailableFailsClosed` |
| 8 | expired lease / revoked role | `TestGateEnforceDeniesExpiredLease`, `TestGateEnforceDeniesRevokedRole` |
| 9 | stale epochs | `TestEpochAndLeaseFailures` |
| 10 | topic enumeration indistinguishable | `TestGateTopicEnumerationResistance` |
| 11 | inbound cross-realm explicit RIK gap | `TestGateInboundCrossRealmIsExplicitRIKGap` |
| 12 | outbound cross-realm local grant | `TestGateOutboundCrossRealmUsesLocalGrant` |
| 13 | R4 refuses v0-only target | `TestGateR4RefusesDowngradeInObserve` |
| 14 | deliver applies R4 after hello, no wire send | `TestDeliverPolicyR4StopsBeforeTheWire` |
| 15 | server accept: enforce rejects what observe accepts (incl. no journal) | `TestServerPolicyObserveAcceptsEnforceRejectsForgedRole` |
| 16 | server accept: plain session traffic passes enforce | `TestServerPolicyEnforceAcceptsSessionTraffic` |
| 17 | registry required for role traffic | `TestServerPolicyRegistryRequiredForRoleTraffic` |
| 18 | hello advertises `policy/1` only when enabled | `TestServerPolicyHelloAdvertisesCapability` |
| 19 | bound policy envelope / forged role only blocked in enforce | `TestServerPolicyObserveAcceptsEnforceRejectsForgedRole` |
| 20 | R2 rejects undeclared peer | `TestServerPolicyR2RejectsUndeclaredPeer` |
| 21 | R3 pinned capability rejects undeclared peer | `TestServerPolicyR3PinnedCapabilityRejectsUndeclaredPeer` |
| 22 | `transport-send` gate after hello, denied not on wire | `TestTransportSendCLIPolicyGate` |
| 23 | gate decisions match a direct evaluator call | `TestGateDecisionMatchesDirectEvaluator` |

Extra Go coverage beyond the Node list: `TestTransportPolicyModeCLIUsesPinnedRIK`
(process-level O10 switch driven by `--trust`) and the corrupt-registry arm of
`TestGateRegistryUnavailableFailsClosed`.

### Node ↔ Go parity

Shared vectors: `packages/core/conformance/policy-parity/vectors.json`
(format `mf-policy-parity/1`, 32 cases covering every deny code and the
observe/enforce split). The reference is the Node evaluator; regenerate with:

```powershell
node packages/core/conformance/policy-parity/generate.mjs
```

- Node replays the file in `policy-enforce.test.mjs`
  (“Node evaluator matches the shared Node<->Go parity vectors”);
- Go replays the same file in
  `go/internal/policy/parity_test.go` (`TestNodeGoPolicyParityVectors`).

Both compare decision, allowed, code, retryable, reason, every `checks` value and
the audit record kinds. Current result: 32/32 vectors identical.

## Verification

```powershell
# Go build must be 0 error
cd packages/core/impl/go
go build ./...
go test ./...
go vet ./...

# Node reference suite (23 enforce tests + parity)
cd ..\..\..\..
node --test packages/core/impl/node/test/policy-enforce.test.mjs
```

## Not done

- Inbound cross-realm grant verification against an RIK-signed record from the
  issuing realm. The reason string says so explicitly; it is not a fake grant
  check. Outbound grants are local-store authority records only.
- Lease acquisition / TTL bookkeeping is still a caller-provided registry view;
  this slice enforces the bindings the view exposes.
- No push, no production stack, no DSH/mailbox/production state is read by any
  test; fixtures are literal or `t.TempDir()`.
