# Worktrees and ownership (freeze `mf/1.0.0` → P2)

> **M3 layout note (2026-12-12)**: `impl/`, `conformance/` and `bench/` now live
> under `packages/core/`. Commands in this historical plan that still cite the
> pre-M3 literal paths are kept as the plan of record; use the root
> `npm run …` scripts or `packages/core/bin/mf-conformance.mjs` instead. The
> frozen `spec/` remains at the repository root.

## Freeze base

- **Tag**: `mf/1.0.0` (annotated; release identity, wire protocol `mf/0`).
- **Release manifest**: `spec/freeze-mf-1.0.0.json`; verify with `npm run verify:freeze`.
- The main worktree (`C:\Users\USER\source\repos\mail-fabric`) owns `spec/`,
  `packages/core/conformance/`, release docs and integration. Implementation
  worktrees MUST NOT edit `spec/`, `packages/core/conformance/` or the freeze
  manifest. A protocol change requires a new owner decision and a new release,
  not a worktree patch.

## P2 three worktrees

> **Execution note (2026-12-11)**: the actual P2 implementation slice ran in
> `..\mail-fabric-transport` on branch `feat/transport-l3` (L2 slice + local transports);
> the table below is the original split plan, retained as the plan of record. The main
> worktree still owns `spec/`, `conformance/` and integration.

Create them only when P2 starts; all three branch from the freeze tag, not from a moving
`main`.

| Worktree | Path | Branch | Scope | Priority |
|---|---|---|---|---|
| `mail-fabric-node` | `..\mail-fabric-node` | `impl/node` | **Local IPC/transport skeleton** plus remaining L2: cert/SAK chain, ack/receipt, crash recovery; reference behavior for the other two | **first** |
| `mail-fabric-go` | `..\mail-fabric-go` | `impl/go` | Keep L1 + scoped L2 green; buildable skeleton C0–C3; transport after the Node reference design | after Node behavior |
| `mail-fabric-rust` | `..\mail-fabric-rust` | `impl/rust` | Keep L1 + scoped L2 green; buildable skeleton C0–C3; transport after the Node reference design | after Node behavior |

Commands (from the main worktree; do not run twice):

```powershell
git worktree add ..\mail-fabric-node -b impl/node mf/1.0.0
git worktree add ..\mail-fabric-go   -b impl/go   mf/1.0.0
git worktree add ..\mail-fabric-rust -b impl/rust mf/1.0.0
git worktree list
```

Each worktree edits only `impl/<id>/**` (plus its own tests/fixtures). Cross-worktree edits
to the same seam are forbidden; the spec is the seam.

## Same conformance in every worktree

The worktrees start from the same tag, so the spec and harness are byte-identical. This is
enforced, not assumed:

```powershell
npm run verify:freeze                              # spec tree == mf/1.0.0 manifest
git diff --exit-code mf/1.0.0 -- spec              # no local spec edits (M3: spec stayed at root)
npm run lint:spec                                  # L0 must stay 135/135
node packages/core/bin/mf-conformance.mjs run --impl node   # or go / rust
```

- `verify:freeze` also rejects **unrecorded** files under `spec/`, so a new vector or schema
  cannot slip into a worktree without a release change.
- The harness copies are identical by tag; the normative vectors are the same files. A
  worktree that cannot pass `verify:freeze` must not claim conformance.
- Go/Rust binaries are built on this host; a fresh worktree must rebuild and pass L1. A
  missing binary is `UNAVAILABLE`, never converted to PASS, even with `--allow-unavailable`.

## Node-first behavior, Go/Rust skeleton

P2 order is deliberate:

1. **Node**: add the local IPC/transport skeleton and the remaining L2 (cert/SAK chain,
   ack/receipt transitions, crash recovery) first because it is the runnable reference.
   The shared Ed25519/dedup/spool slice is already green in all three. This is
   implementation priority, not protocol ownership.
2. **Go**: keep the skeleton buildable and L1 + scoped L2 green with the installed Go
   1.27.5; add transport after the Node reference design.
3. **Rust**: keep it buildable and L1 + scoped L2 green with the installed Rust 1.99.1 and
   `serde`; add transport after the Node reference design.

D3-A still applies: the Node harness is a P1 bootstrap. Before a broader "conformance
green" claim, P2 must deliver the independent Go or Python black-box CLI. That is a gate,
not a waiver; the Node implementation must not define the protocol.

## Merge gate

- `npm run verify:freeze` passes and the spec pin is unchanged.
- L0 135/135 in the worktree.
- L1 per implementation: Node/Go/Rust **161 pass / 0 fail / 9 pending** each after a real
  build; strict all **213 pass / 0 fail / 9 pending**.
- L2 scoped slice: **33/33** Node/Go/Rust.
- L3 local transport: **162/162** (loopback + TLS + ws/wss + named pipe Node↔Go, Go↔Go
  unix socket on Windows, cert/SAK/replay, ack/receipt, crash recovery, QUIC fail-closed).
  Round 3 TLS/WSS record: `docs/wss-tls-round3-20261211.md`; QUIC remains NOT_IMPLEMENTED.
  Rust now implements loopback IPC/TLS/ws/wss; its interop is the separate
  `impl/rust/tests/interop.mjs` slice and its matrix is
  `bench/reports/20261211-rust-transport.md`. The L3 status case checks the Rust matrix but
  the Node/Go L3 groups do not drive Rust; Rust named pipe/Unix/QUIC and the Rust sender
  outbox/receipts remain NOT_IMPLEMENTED. See also
  `bench/reports/20261211-transport-round3.md`.
- Node/Go/Rust L1 green (currently 161/0/9/0 each); Node L2 green (P2).
- No spec edits from an implementation branch; no merge that changes the freeze manifest.
- No push. The main coordinator controls the milestone push after owner GO.

## External agents (CodeBuddy / OpenCode / MiniMax)

External agents only take **isolated P2 shards** after the freeze and an explicit owner GO:

- allowed: additional conformance scenarios/fixtures, bench harness, documentation;
- forbidden: the full Broker, protocol/spec edits, mailbox/role/credential access,
  production deployment, push.

Each shard gets its own worktree/branch, a task card with the exact files and a receipt
address. No external agent gets a shared mailbox/role or the Windows `.credentials.yaml`.

## Hard boundaries

- No mailbox/role, `.credentials.yaml`, DPAPI, key store or production access.
- No production/system service installation in P1/P2.
- No push from this repository; the main coordinator controls the milestone push.
