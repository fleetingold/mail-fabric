# Worktrees and ownership (freeze `mf/1.0.0` → P2)

## Freeze base

- **Tag**: `mf/1.0.0` (annotated; release identity, wire protocol `mf/0`).
- **Release manifest**: `spec/freeze-mf-1.0.0.json`; verify with `npm run verify:freeze`.
- The main worktree (`C:\Users\USER\source\repos\mail-fabric`) owns `spec/`,
  `conformance/`, release docs and integration. Implementation worktrees MUST NOT edit
  `spec/`, `conformance/` or the freeze manifest. A protocol change requires a new owner
  decision and a new release, not a worktree patch.

## P2 three worktrees

Create them only when P2 starts; all three branch from the freeze tag, not from a moving
`main`.

| Worktree | Path | Branch | Scope | Priority |
|---|---|---|---|---|
| `mail-fabric-node` | `..\mail-fabric-node` | `impl/node` | **Full behavior**: envelope signature/cert validation, ack/receipt state machine, dedup persistence, boundary guard; reference behavior for the other two | **first** |
| `mail-fabric-go` | `..\mail-fabric-go` | `impl/go` | Buildable skeleton C0–C3; `go test`/build/L1 only when Go 1.22+ exists | after Node behavior |
| `mail-fabric-rust` | `..\mail-fabric-rust` | `impl/rust` | Buildable skeleton C0–C3; `cargo test`/build/L1 only when Rust 1.75+ and crates exist | after Node behavior |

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
git diff --exit-code mf/1.0.0 -- spec conformance  # no local spec/harness edits
npm run lint:spec                                  # L0 must stay 135/135
node conformance/bin/mf-conformance.mjs run --impl node   # or go / rust
```

- `verify:freeze` also rejects **unrecorded** files under `spec/`, so a new vector or schema
  cannot slip into a worktree without a release change.
- The harness copies are identical by tag; the normative vectors are the same files. A
  worktree that cannot pass `verify:freeze` must not claim conformance.
- Go/Rust runs remain `UNAVAILABLE` until the toolchain is installed and the binary built;
  `UNAVAILABLE` is never converted to PASS, even with `--allow-unavailable`.

## Node-first behavior, Go/Rust skeleton

P2 order is deliberate:

1. **Node**: complete the L2 behavior first (signature chain, ack/receipt transitions, dedup
   write-before-delivery, crash recovery) because it is the runnable reference and the only
   implementation whose toolchain exists on this host. This is implementation priority, not
   protocol ownership.
2. **Go**: make the skeleton buildable and pass L1 when Go 1.22+ is available. No behavior
   claim before a real build/test run.
3. **Rust**: same with Rust 1.75+ and `serde`/`serde_json`; do not claim a build until
   `cargo build --release` actually ran.

D3-A still applies: the Node harness is a P1 bootstrap. Before a broader "conformance
green" claim, P2 must deliver the independent Go or Python black-box CLI. That is a gate,
not a waiver; the Node implementation must not define the protocol.

## Merge gate

- `npm run verify:freeze` passes and the spec pin is unchanged.
- L0 135/135 in the worktree.
- L1 per implementation: Node 161 pass / 0 fail / 9 pending; Go/Rust only after a real
  build, never via `UNAVAILABLE`.
- Node L2 green (P2); Go/Rust L1 green when toolchains exist.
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
