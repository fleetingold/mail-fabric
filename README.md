# Mail Fabric v2 — P1 skeleton

**Status: P1 skeleton, not frozen, not production.** The P0 design was delivered in
`mingyee_framework@cfa1868eb`; owner review of D1–D18 is still pending. This repository
implements only the **language-neutral skeleton**: an `mf/0-draft.1` working spec, JSON
schemas/vectors, a conformance harness, and Rust/Go/Node build skeletons. It does **not**
implement or decide D1 (realm granularity), D4 (key custody), D5 (E2E), D6 (cross-realm
wake), D8 (role federation) or D10 (WSL peering). It does not freeze Protocol v0.

## What is here

| Path | Purpose |
|---|---|
| `spec/protocol-v0.md` | `mf/0-draft.1` working spec: addresses, canonical JSON, envelope, ack, receipt, dedup/replay, errors. |
| `spec/schemas/` | JSON Schemas for envelope, receipt, ack, error, manifest, SAK cert, boundary config. |
| `spec/vectors/` | Synthetic conformance vectors: canonical JSON, addresses, envelopes, acks, errors, SAK certs, dedup, boundary. |
| `spec/conformance-v0.md` | Tiers, result states, pass criteria, evidence. |
| `spec/control-v0.md` | Test-only JSON-lines control channel for the harness. |
| `conformance/` | Language-neutral harness (Node, zero deps): L0 static lint + L1 control. |
| `impl/node/` | Runnable skeleton: manifest/control/boundary guard. |
| `impl/go/` | Go source/build skeleton (Go toolchain not installed in P1). |
| `impl/rust/` | Rust source/build skeleton (Rust toolchain not installed in P1). |
| `bench/` | Benchmark matrix skeleton only; no numbers, no fake results. |
| `docs/` | P0 baseline, realm boundary, worktree plan, P1 status. |

## Quick start

Prerequisites: Node.js >= 20 (P1 was verified with Node 24.14.0); git.

```powershell
npm run lint:spec
npm test
npm run conformance:node
npm run conformance:all    # Go/Rust report UNAVAILABLE until built
```

The Node skeleton can also be invoked directly:

```powershell
node impl/node/src/main.mjs manifest
node impl/node/src/main.mjs conformance        # test-only control channel
node impl/node/src/main.mjs boundary-check --config <file>
```

## P1 verification result

At the P1 skeleton commit (see `docs/p1-status.md` for the evidence run):

- L0 static: 135/135 checks pass.
- L1 control (Node): all executed checks pass; 9 behavior/bench scenarios are explicitly
  `PENDING`.
- Go/Rust: source and build skeletons are present but **UNAVAILABLE** on this machine
  because only Node is installed. They are reported as unavailable, never as PASS.
- No network listener, no store, no keys, no mailbox/role/credential access, no push.

## Boundaries

- No production deployment, no Windows service/systemd unit; the implementation and guard
  do not access the real mailbox, `.credentials.yaml` or key stores.
- The boundary guard is a **pure configuration check** (W1–W7/P1/P2). Live WSL `statfs`/
  ACL/socket validation is P3; this DSH process runs as `nt authority\system`, where WSL
  is unavailable (`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`).
- Mailbox content is untrusted input; nothing here executes message bodies.

## P0 provenance

- `mingyee_framework@cfa1868eb` — `docs(mail-fabric): add v2 P0 design, ADRs, threat model,
  protocol and migration plan`.
- File hashes and the P0 status are in `docs/p0-baseline.md`.
- P1 working draft is intentionally `mf/0-draft.1`; no compliance claim before freeze.

## Next (after owner D1–D18 review)

1. Owner/P0 review and protocol freeze; re-run L0 vectors on the frozen spec.
2. Provision Go/Rust toolchains (or a CI runner) and make all three L1 green.
3. Split the three implementation lines into independent worktrees (see
   `docs/worktrees.md`) after the freeze.
4. Implement L2 behavior (signature chain, ack/receipt state machine, dedup persistence)
   and the bench harness; keep external agents to isolated P2 shards only.

No remote is configured; nothing is pushed.
