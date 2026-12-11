# P1 status — frozen Protocol v0, three implementations buildable

- **Status**: **Protocol v0 frozen as `mf/1.0.0`** (wire `mf/0`, `v=0`). The implementation
  remains the **P1 skeleton**; L2/L3, local realm, Windows client and the full bench matrix
  are still pending. P1 exit is **not** met.
- **Freeze tag**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`; **freeze
  record**: `docs/freeze-mf-1.0.0.md`; **release manifest**:
  `spec/freeze-mf-1.0.0.json` (sha256 `2ee04aec…`, unchanged after the tag).
- **Post-freeze toolchain run**: `6baab9e` — Go 1.27.5 and Rust 1.99.1 build and pass the
  same L1 suite; see `docs/toolchain-conformance-20261211.md`.
- **Code history**: `384e1e6` (P1 code), `a47c97b` (evidence capture), `f953425` (P1 status),
  `43a76af` (freeze), `6baab9e` (toolchain conformance + control-path bench).
- **P0 baseline**: `mingyee_framework@cfa1868eb`; **P0 decision freeze**:
  `mingyee_framework@c807ec59a` (D1–D18 all A, ADR Accepted).
- **Repository**: `C:\Users\USER\source\repos\mail-fabric` (independent repo, no remote).
- **Evidence**: `C:\Users\USER\.dsh\obs-local\evidence\mail-fabric-p1-20261211\`
  — pre-freeze P1 run in the root, freeze-time run in `freeze-mf-1.0.0\`, toolchain run in
  `freeze-mf-1.0.0-toolchains\`.

## One-line

Frozen `mf/1.0.0` + release manifest; L0 135/135, unit 16/16, Node/Go/Rust each L1
161/0/9/0, strict all 213/0/9/0; control-path bench round 1 only. This is a spec freeze +
P1 skeleton verification, not a full P1 exit or production claim.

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
| Go impl | `impl/go/` | **built** with Go 1.27.5; `go test ./...` + L1 green |
| Rust impl | `impl/rust/` | **built** with Rust 1.99.1; `cargo test` + L1 green; `Cargo.lock` committed |
| Boundary | `docs/realm-boundary-v0.md` | frozen config guard; live WSL check is P3 |
| Bench | `bench/` | control-path round 1 measured; message/transport matrix pending |
| Worktrees | `docs/worktrees.md` | P2 three-worktree plan; Node behavior first |

## Verification

### Freeze time (toolchains absent)

| Command | Result |
|---|---|
| `node conformance/bin/mf-conformance.mjs lint` | **135/135 pass, 0 fail** |
| `node --test ...` (5 files) | **16/16 pass, 0 fail** |
| `mf-conformance run --impl node` | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| `mf-conformance run --impl all --allow-unavailable` | **161 pass, 0 fail, 11 skipped, 2 unavailable** |

The freeze-time 2 unavailable were Go/Rust binaries not yet built. That evidence bundle is
preserved; it is not the current state.

### Post-freeze toolchain run (2026-12-11)

| Command | Result |
|---|---|
| `go test ./...` / `go build` | **pass / exit 0** |
| `cargo test` / `cargo build --release` | **3 passed / exit 0** |
| `mf-conformance run --impl node` | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| `mf-conformance run --impl go` | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| `mf-conformance run --impl rust` | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| `mf-conformance run --impl all` (strict) | **213 pass, 0 fail, 9 skipped, 0 unavailable** |
| `node scripts/gen-p1-vectors.mjs` + diff | no diff |
| `npm run verify:freeze` | manifest matches the spec tree |

The 9 skips are the explicit L2/L3/bench `PENDING` scenarios; they are not green claims.
No `--allow-unavailable` is used in the current run.

## Bench round 1 (control path only)

`bench/control-path.v0.json` + `bench/harness.mjs`; report
`bench/reports/20261211-round1.md`; raw JSON in the external evidence. It measures cold
start, manifest/boundary control RTT, shutdown, working set and binary size for Node/Go/Rust
(5 process samples, 100 measured requests each). Message throughput, connections, QUIC/WSS,
ack/receipt, dedup persistence, kill -9 recovery, queue depth and CPU/GC are **not measured**
because the skeletons do not implement them. No default implementation is selected.

## Not done / limits (not hidden as PASS)

| Item | State | Why |
|---|---|---|
| Full P1 exit | **not done** | requires L2/L3, local realm, full bench report, Windows client |
| Node L2 behavior | **pending (P2)** | signature chain, ack/receipt state machine, dedup persistence, crash recovery |
| Go/Rust L2 behavior | **pending (P2)** | same; only L1 is green now |
| Independent D3-A harness | **pending (P2)** | current Node harness is a bootstrap; D3-A requires Go/Python |
| WSL live isolation | **blocked** | DSH runs as SYSTEM; WSL unsupported there; P3 |
| Transport (QUIC/WSS) | **pending** | P2/P3; not normative in this freeze |
| Role/federation/mobile | **pending** | P3/P5; D8/D10/D11/D12 decisions recorded |
| Full bench matrix | **pending** | only control-path round 1; no message-path numbers |
| Production / push | **none** | no service, no remote, no push |

## P2 division

- **Node first**: full L2 behavior in `..\mail-fabric-node` (`impl/node`).
- **Go/Rust**: keep buildable skeletons and L1 green in `..\mail-fabric-go` /
  `..\mail-fabric-rust`; add behavior after Node's reference behavior.
- All worktrees pin `mf/1.0.0`, run `npm run verify:freeze`, and do not edit
  `spec/`/`conformance/`. See `docs/worktrees.md`.

## Verification and rollback

- Re-run: `npm run verify:freeze && npm run check`; full evidence:
  `pwsh -NoProfile -File scripts/freeze-evidence.ps1 -EvidenceDir <new-dir>`.
- Rollback: delete the local tag and revert the freeze commit; the external evidence tree is
  preserved. No push or production change is involved.
