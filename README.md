# Mail Fabric v2 — frozen Protocol v0 (`mf/1.0.0`)

**Status: Protocol v0 is frozen as `mf/1.0.0` (wire `mf/0`, `v=0`). The implementation is
still the P1 skeleton; not production, not a full P1 exit.** Owner D1–D18 all A
(`mingyee_framework@c807ec59a`, input freeze
`docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`). The freeze record is
`docs/freeze-mf-1.0.0.md`; L2 behavior, L3 interop, the local realm, the benchmark report and
the Windows client remain P2/P1-exit work.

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
| `impl/go/` | Go source/build skeleton; **UNAVAILABLE** until Go 1.22+ exists. |
| `impl/rust/` | Rust source/build skeleton; **UNAVAILABLE** until Rust 1.75+/crates exist. |
| `bench/` | Benchmark matrix skeleton only; **no numbers**. |
| `docs/` | Freeze record, P1 status, realm boundary, P2 worktree plan, P0 baseline. |

## Quick start

Prerequisites: Node.js >= 20 (verified with Node 24.14.0); git.

```powershell
npm run verify:freeze       # spec tree == mf/1.0.0 manifest
npm run lint:spec           # L0 static, must stay 135/135
npm test                    # 16 unit tests
npm run conformance:node    # Node L1: 161 pass / 0 fail / 9 pending
npm run conformance:all     # Go/Rust report UNAVAILABLE until built
```

The Node skeleton can also be invoked directly:

```powershell
node impl/node/src/main.mjs manifest
node impl/node/src/main.mjs conformance        # test-only control channel
node impl/node/src/main.mjs boundary-check --config <file>
```

## Verification at the freeze

At the `mf/1.0.0` freeze commit (see `docs/p1-status.md` and the external evidence):

- L0 static: **135/135** checks pass.
- Unit tests: **16/16** pass.
- Node L1: **161 pass, 0 fail, 9 skipped, 0 unavailable**; the 9 are explicit L2/bench
  `PENDING`, not green claims.
- `run --impl all --allow-unavailable`: **161 pass, 0 fail, 11 skipped, 2 unavailable**;
  Go/Rust are never reported as PASS.
- Toolchains: Node 24.14.0 / npm 11.9.0; Go and Rust/cargo absent. Sources were not
  compiled on this host.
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
   behavior, Go/Rust buildable skeletons.
2. Keep `spec/` + `conformance/` pinned and read-only in every implementation worktree;
   `npm run verify:freeze` gates each run.
3. Port the harness to an independent Go/Python CLI (D3-A) and make all three L1/L2 runs
   real; no `UNAVAILABLE` as green.
4. Then L3 interop, bench report v0, local realm and Windows client (P1 exit).

No remote is configured; nothing is pushed.
