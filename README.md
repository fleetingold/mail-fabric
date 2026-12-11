# Mail Fabric v2 — frozen Protocol v0 (`mf/1.0.0`)

**Status: Protocol v0 is frozen as `mf/1.0.0` (wire `mf/0`, `v=0`). The implementation is
still a P1/P2 skeleton; not production, not a full P1 exit.** Owner D1–D18 all A
(`mingyee_framework@c807ec59a`, input freeze
`docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`). The freeze record is
`docs/freeze-mf-1.0.0.md`; Go 1.27.5 and Rust 1.99.1 build, and all three pass the same L1
suite plus a scoped L2 slice (Ed25519 verify, durable dedup/spool) in
`docs/l2-conformance-20261211.md`. Transport/local IPC, L3 interop, the local realm, the
Windows client and the full benchmark matrix remain pending.

## What is here

| Path | Purpose |
|---|---|
| `spec/protocol-v0.md` | Frozen `mf/1.0.0` protocol (wire `mf/0`): addresses, canonical JSON, envelope, ack, receipt, dedup/replay, errors, boundary contract. |
| `spec/freeze-mf-1.0.0.json` | Release manifest: SHA256 of every spec artifact; verify with `npm run verify:freeze`. |
| `spec/CHANGELOG-v0.md` | `mf/0-draft.1` → `mf/1.0.0` release history; wire unchanged. |
| `spec/schemas/` | 7 frozen JSON Schemas: envelope, receipt, ack, error, manifest, SAK cert, boundary config. |
| `spec/vectors/` | 8 frozen synthetic vector sets; regeneration is deterministic. |
| `spec/conformance-v0.md` | Tiers, result states, pass criteria, evidence, D3-A harness gate. |
| `spec/control-v0.md` | Test-only JSON-lines control channel; not the production local API. |
| `conformance/` | Language-neutral bootstrap harness (Node, zero deps): L0 static + L1 control. |
| `impl/node/` | Runnable skeleton: manifest/control/boundary guard; Node L1 green. |
| `impl/go/` | Go skeleton; **builds** with Go 1.27.5 and passes L1. |
| `impl/rust/` | Rust skeleton; **builds** with Rust 1.99.1 and passes L1 (`Cargo.lock` committed). |
| `bench/` | Control-path and L2 local-verify rounds measured; transport/message matrix pending. |
| `conformance/l2/` | P2 shared L2 slice: Ed25519 verify, dedup, spool, transport status; 33/33 cases. |
| `migrate/` | Synthetic v1→v2 importer skeleton (unsigned staging; no mailbox access). |
| `docs/` | Freeze record, P1 status, realm boundary, P2 worktree plan, P0 baseline. |

## Quick start

Prerequisites: Node.js >= 20 (verified with Node 24.14.0); git.

```powershell
npm run verify:freeze       # spec tree == mf/1.0.0 manifest
npm run lint:spec           # L0 static, must stay 135/135
npm test                    # 16 unit tests
npm run conformance:node    # Node L1: 161 pass / 0 fail / 9 pending
npm run conformance:all     # strict all three: 213 pass / 0 fail / 9 pending
npm run conformance:l2      # shared L2: 33/33 pass
npm run migrate:dry         # synthetic v1 importer, no mailbox access
npm run bench:control       # control-path round 1 (no message-path claims)
npm run bench:l2            # local Ed25519 verify; transport/connections NOT_IMPLEMENTED
```

The Node skeleton can also be invoked directly:

```powershell
node impl/node/src/main.mjs manifest
node impl/node/src/main.mjs conformance        # test-only control channel
node impl/node/src/main.mjs boundary-check --config <file>
```

## Verification after the freeze

At the post-freeze toolchain run (see `docs/toolchain-conformance-20261211.md` and the
external evidence):

- L0 static: **135/135** checks pass.
- Unit tests: **16/16** pass.
- Node L1: **161 pass, 0 fail, 9 skipped, 0 unavailable**.
- Go L1: **161 pass, 0 fail, 9 skipped, 0 unavailable** (Go 1.27.5 build).
- Rust L1: **161 pass, 0 fail, 9 skipped, 0 unavailable** (Rust 1.99.1 build).
- Strict all: **213 pass, 0 fail, 9 skipped, 0 unavailable**; no `--allow-unavailable`.
- L2 shared slice: **33/33 pass** across Node/Go/Rust (Ed25519 verify, durable dedup/spool,
  transport status); L2 local verify bench at 1 KB / 64 KB / 1 MB-lab.
- L2 transport/local IPC and 1/100 network connections: **NOT_IMPLEMENTED**, not faked.
- Migration importer: **19/19 unit tests pass** including 3 synthetic importer tests.
- Toolchains: Node 24.14.0 / Go 1.27.5 / Rust 1.99.1 / Cargo 1.99.1.
- No network listener, no store, no keys, no mailbox/role/credential access, no push.

## Boundaries

- No production deployment, no Windows service/systemd unit; the implementation and guard
  do not access the real mailbox, `.credentials.yaml` or key stores.
- The boundary guard is a **pure configuration check** (W1–W7/P1/P2). Live WSL `statfs`/
  ACL/socket validation is P3; this DSH process runs as `nt authority\system`, where WSL
  is unavailable (`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`).
- Mailbox content is untrusted input; nothing here executes message bodies.
- The protocol freeze is not a Broker compliance certificate: L2/L3 and the independent
  D3-A harness are still required.

## Next (P2)

1. Create the three worktrees from `mf/1.0.0` (`docs/worktrees.md`): Node first for full L2
   behavior; Go/Rust keep their buildable skeletons and L1 green.
2. Keep `spec/` + `conformance/` pinned and read-only in every implementation worktree;
   `npm run verify:freeze` gates each run.
3. Port the harness to an independent Go/Python CLI (D3-A); the current Node harness is a
   bootstrap and must not define the protocol.
4. L2 remaining: cert/SAK chain, ack/receipt state machine, crash recovery, and the
   transport/local IPC skeleton (**blocker for L3**; needs a new P2 session/worktree).
5. Then L3 interop, the full message/transport bench matrix, local realm and Windows client
   (P1 exit). Control-path and L2-local benches are not capacity results.

No remote is configured; nothing is pushed.
