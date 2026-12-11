# Worktrees and ownership (P1/P2)

## P1 (current)

One independent repository: `C:\Users\USER\source\repos\mail-fabric`. It is not the
`mingyee_framework` main tree and has no remote. This provides isolation without a
cross-repo worktree. P1 did not split the three skeletons into separate worktrees
because spec/vectors and the harness are shared and the skeletons are tiny; splitting
now would duplicate the spec before it is frozen.

## P2 (after owner D1–D18 review and protocol freeze)

Create three linked worktrees from this repository, one per implementation line:

| Worktree | Branch | Owner | Scope |
|---|---|---|---|
| `mail-fabric-rust` | `impl/rust` | DSH internal implementation session | Rust Broker core (C0–C3), no protocol edits |
| `mail-fabric-go` | `impl/go` | DSH internal implementation session | Go Broker core (C0–C3), no protocol edits |
| `mail-fabric-node` | `impl/node` | DSH internal implementation session | Node Broker/reference core, no protocol edits |

- The main worktree (`mail-fabric`) owns `spec/` and `conformance/`; implementation
  worktrees MUST NOT edit the spec or vectors. A spec change goes through the main
  worktree and a new vector.
- Each implementation worktree runs `npm run lint:spec` and
  `mf-conformance run --impl <id>` before handoff.
- Merge gate: L0 static + L1 control green for all three, then L2 interop (P2).

## External agents (CodeBuddy / OpenCode / MiniMax)

Per the P1 direction, external agents only take **isolated P2 shards** after the
protocol is frozen and owner gives GO:

- allowed: additional conformance scenarios, bench harness, documentation, fixtures;
- forbidden: the full Broker, protocol/spec edits, mailbox/role/credential access,
  production deployment, push.

Each shard gets its own worktree/branch, a task card with the exact files and a receipt
address. No external agent gets a shared mailbox/role or the Windows `.credentials.yaml`.

## Hard boundaries

- No push from this repository; the main coordinator controls the milestone push.
- No production/system service installation in P1.
- No cross-worktree edits to the same seam; the spec is the seam.
