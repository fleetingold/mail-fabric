# P1 status — after Protocol v0 freeze

- **Status**: **Protocol v0 frozen as `mf/1.0.0`** (wire `mf/0`, `v=0`); the implementation
  remains the **P1 skeleton**. P1 exit is **not** met: L2/L3, local realm, benchmark report
  and Windows client are still pending.
- **Freeze tag**: `mf/1.0.0`; **freeze record**: `docs/freeze-mf-1.0.0.md`; **release
  manifest**: `spec/freeze-mf-1.0.0.json`.
- **Code history**: `384e1e6` (P1 code), `a47c97b` (evidence capture), `f953425` (P1 status
  run); the freeze commit is the commit tagged `mf/1.0.0`.
- **P0 baseline**: `mingyee_framework@cfa1868eb`; **P0 decision freeze**:
  `mingyee_framework@c807ec59a` (D1–D18 all A, ADR Accepted).
- **Repository**: `C:\Users\USER\source\repos\mail-fabric` (independent repo, no remote).
- **Evidence**: `C:\Users\USER\.dsh\obs-local\evidence\mail-fabric-p1-20261211\`
  — old P1 run in the root (its hashes remain in the root `MANIFEST.md`), freeze run in
  `freeze-mf-1.0.0\`.

## One-line

Frozen `mf/1.0.0` spec + manifest; L0 135/135, unit 16/16, Node L1 161/0/9, Go/Rust
UNAVAILABLE; Node L2 is P2. This is a spec freeze, not a full P1 exit or production claim.

## Delivered

| Area | Artifact | State |
|---|---|---|
| Frozen protocol | `spec/protocol-v0.md` (`mf/1.0.0`, wire `mf/0`) | envelope/ack/receipt/dedup/replay/errors/address/canonical JSON/boundary contract; frozen |
| Release binding | `spec/freeze-mf-1.0.0.json` | SHA256 of every spec artifact; `npm run verify:freeze` |
| Decision record | `docs/freeze-mf-1.0.0.md` | D1–D18 all A + D-01..D-10 clarifications + P2 split |
| Changelog | `spec/CHANGELOG-v0.md` | draft.1 → 1.0.0; wire unchanged |
| Schemas | `spec/schemas/*.schema.json` (7) | frozen; L0 loads/validates |
| Vectors | `spec/vectors/*.v0.json` (8) | frozen; regeneration is deterministic |
| Error table | `spec/errors.v0.json` | 32 codes; status `mf/1.0.0` |
| Harness | `conformance/` (Node, zero deps) | L0 + L1 bootstrap; L2+ `PENDING`; D3-A port is a P2 gate |
| Node impl | `impl/node/` | runnable skeleton; L1 green |
| Go impl | `impl/go/` | source/build skeleton; **not built** (Go toolchain absent) |
| Rust impl | `impl/rust/` | source/build skeleton; **not built** (Rust/crates absent) |
| Boundary | `docs/realm-boundary-v0.md` | frozen config guard; live WSL check is P3 |
| Bench | `bench/` | planned matrix only; **no numbers** |
| Worktrees | `docs/worktrees.md` | P2 three-worktree plan; Node behavior first |

## Verification at freeze (2026-12-11)

| Command | Result |
|---|---|
| `node conformance/bin/mf-conformance.mjs lint` | **135/135 pass, 0 fail** |
| `node --test ...` (5 files) | **16/16 pass, 0 fail** |
| `mf-conformance run --impl node` | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| `mf-conformance run --impl all --allow-unavailable` | **161 pass, 0 fail, 11 skipped, 2 unavailable** |
| `node scripts/gen-p1-vectors.mjs` + `git diff --exit-code -- spec/vectors` | no diff |
| `npm run verify:freeze` | manifest matches the spec tree |

The 9 skips are the explicit L2/bench `PENDING` scenarios; they are not green claims. The 2
unavailable are Go/Rust binaries that were never built; `--allow-unavailable` keeps the
report non-green for them but does not convert them to PASS.

Toolchains: Node 24.14.0 / npm 11.9.0; Go absent; Rust/cargo absent.

## Not done / limits (not hidden as PASS)

| Item | State | Why |
|---|---|---|
| Full P1 exit | **not done** | requires L2/L3, local realm, bench report, Windows client |
| Node L2 behavior | **pending (P2)** | signature chain, ack/receipt state machine, dedup persistence, crash recovery |
| Go/Rust build | **UNAVAILABLE** | toolchains absent; sources not compiled |
| Independent D3-A harness | **pending (P2)** | current Node harness is a bootstrap; D3-A requires Go/Python |
| WSL live isolation | **blocked** | DSH runs as SYSTEM; WSL unsupported there; P3 |
| Transport (QUIC/WSS) | **pending** | P2/P3; not normative in this freeze |
| Role/federation/mobile | **pending** | P3/P5; D8/D10/D11/D12 decisions recorded |
| Bench numbers | **none** | matrix only; no measurements |
| Production / push | **none** | no service, no remote, no push |

## P2 division

- **Node first**: full L2 behavior in `..\mail-fabric-node` (`impl/node`).
- **Go/Rust**: buildable skeletons in `..\mail-fabric-go` / `..\mail-fabric-rust`; L1 only
  after a real toolchain/build.
- All worktrees pin `mf/1.0.0`, run `npm run verify:freeze`, and do not edit
  `spec/`/`conformance/`. See `docs/worktrees.md`.

## Verification and rollback

- Re-run: `npm run verify:freeze && npm run check`; re-capture:
  `pwsh -NoProfile -File scripts/freeze-evidence.ps1`.
- Rollback: delete the local tag and revert the freeze commit; the external evidence tree is
  preserved. No push or production change is involved.
