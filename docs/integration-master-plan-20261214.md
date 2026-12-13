# Integrated plan — DSH integration + Mail-Fabric max set

Date: 2026-12-14.
Status: execution plan, no production, no remote sync per change.

## Sources

- `docs/integration-boundary-20261213.md`
- `docs/integration-decisions-20261213.md`
- `docs/max-hardening-roadmap-20261213.md`
- `docs/scenario-dsh-opencode-canary-20261214.md`
- `docs/rik-wire-design-20261213.md`
- `docs/quota-distributed-design-20261213.md`

## Completed baseline

```text
Mail-Fabric public beta v0.1.0-beta.1
master with M1 issuer/import + M2 Rust quota + win-a-test
dsh-custom-plugins: observer hook + bridge + Q defaults + synthetic canary
```

## DSH integration stages

### D0 — boundary and decisions

```text
A Mail-Fabric parallel fabric, not replacing dsh-session-mail transport
B bridge in dsh-custom-plugins
C session/role/wake source of truth stays in dsh-session-mail
Q1–Q6 accepted defaults
```

### D1 — offline/synthetic

```text
bridge plan only
observer hook default off
win-a-test broker/signer
synthetic canary accepted/duplicate/replay
```

Done.

### D2 — live canary on dsh-docker 3090

Target role: `opencode-crossplat` (PoC scenario), not harness.

Prerequisites:

```text
backup image tag dsh-web:0.2.2-rc.5.bak-20261214
prepare-context includes session-mail with observer + bridge
build context.tgz
profile cordis.patch.yml:
  session-mail observer=true, observerBodyRoles=['opencode-crossplat']
  bridge enabled=true, canaryRole=opencode-crossplat,
  stateDir=$DSH_HOME/canary-bridge, dryRun=true
container maildir=$DSH_HOME/maildir (canary only)
rebuild 3090 only; 3080/3081 untouched
```

Acceptance:

```text
bridge installed and pending on observer
no E_CONFIG_*
one append role=opencode-crossplat produces plan.sendable=true
content.body matches input; source has no body
mock transport send count=0
stateDir not created in dry-run
rollback = previous image tag + profile
```

D2 is owned by dsh-desktop/ops; this plan only defines acceptance.

### D3 — controlled send

```text
enable dryRun=false for canary role
send to win-a-test
accepted/duplicate/replay evidence
session-mail remains primary; bridge is mirror only
```

### D4 — OpenCode return anchor

```text
OpenCode executes in pinned session; receipt = git commit sha + changed files
no inbound mailbox
```

## Max-set waves

```text
W0 done: beta release, base retention/mTLS/ACL/policy/QUIC, M1/M2 first slices
W1 now (parallel):
  M1.2 RIK wire observe/import (versioned, no relay)
  M2.2 grant quota + shared-shard design/implementation
  M3.1 QUIC mTLS + cross-impl/bench
  M4.1 release/security harden (SBOM/signing/audit)
  M5.1 observability/HA design
W2:
  M1.3 online revoke/rotation/KMS
  M2.3 distributed/degraded policy + Rust
  M3.2 QUIC migration/datagram/bench
  M4.2 independent audit/attestation
  M5.2 HA/retention/DR
W3:
  M3.3 stable QUIC matrix
  M4.3 public beta follow-up
  M5.3 operations runbooks
```

Parallelism rule:

```text
max 4 active code worktrees
one interface/release change per wave
docs do not open PR individually
remote sync only at milestone
```

## Current next actions

```text
1. dsh-desktop/ops executes 3090 D2 rebuild + profile
2. M1.2 and M2.2 start implementation worktrees
3. M3.1 QUIC mTLS/bench worktree
4. M4.1 release/security worktree
5. M5.1 observability/HA design worktree
```

## Non-goals

```text
no 3080/3081 restart
no production mailbox
no npm publish
no per-change remote sync
```
