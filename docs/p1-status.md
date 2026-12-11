# P1 status — frozen Protocol v0, three implementations buildable, scoped L2 green

> **P2 transport update (2026-12-11, round 3 at commit `84d75de`)**: loopback IPC, raw TLS,
> WebSocket (ws/wss), Windows named pipe and Go Unix socket (AF_UNIX) are implemented over
> the frozen `mf/0` path; L3 is **162/162** and the round 3 matrix covers TLS off/on,
> loopback/ws/wss/pipe at 1/100/1000 connections and 1 KB/64 KB/1 MB-lab. See
> `docs/wss-tls-round3-20261211.md` and `bench/reports/20261211-transport-round3.md`. A
> round 4 Rust slice (2026-12-11, `feat/rust-transport`) adds loopback IPC, raw TLS,
> ws/wss, strict JSON/JCS, replay journal and crash hooks with Node↔Rust/Go↔Rust interop
> (`docs/rust-transport-20261211.md`). QUIC and the Rust named pipe/Unix socket/sender
> outbox/receipts remain explicit NOT_IMPLEMENTED; Node↔Go Unix interop on Linux/WSL
> was run on 2026-12-11 (67/67, `docs/wsl-unix-interop-20261211.md`); 1000 named-pipe
> connections are NOT_IMPLEMENTED (255-instance Windows cap). The P1/P2 statements below
> predate those slices and are retained as the historical record.

- **Status**: **Protocol v0 frozen as `mf/1.0.0`** (wire `mf/0`, `v=0`). The implementation
  remains a **P1/P2 skeleton**: a scoped L2 slice is green, but transport/local IPC, L3,
  the local realm, Windows client and the full bench matrix are still pending. P1 exit is
  **not** met.
- **Freeze tag**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`; **freeze
  record**: `docs/freeze-mf-1.0.0.md`; **release manifest**:
  `spec/freeze-mf-1.0.0.json` (sha256 `2ee04aec…`, unchanged after the tag).
- **Post-freeze toolchain run**: `6baab9e` — Go 1.27.5 and Rust 1.99.1 build and pass the
  same L1 suite; see `docs/toolchain-conformance-20261211.md`.
- **L2 slice**: `f7ffa8b` — shared Ed25519/dedup/spool, 33/33 cases; see
  `docs/l2-conformance-20261211.md`.
- **Code history**: `384e1e6` (P1 code), `a47c97b` (evidence capture), `f953425` (P1 status),
  `43a76af` (freeze), `6baab9e` (toolchain conformance + control-path bench), `f7ffa8b`
  (L2/migration/bench L2).
- **P0 baseline**: `mingyee_framework@cfa1868eb`; **P0 decision freeze**:
  `mingyee_framework@c807ec59a` (D1–D18 all A, ADR Accepted).
- **Repository**: `C:\Users\USER\source\repos\mail-fabric` (independent repo, no remote).
- **Evidence**: `C:\Users\USER\.dsh\obs-local\evidence\mail-fabric-p1-20261211\`
  — pre-freeze P1 run in the root, freeze-time run in `freeze-mf-1.0.0\`, toolchain run in
  `freeze-mf-1.0.0-toolchains\`, L2 run in `l2-behavior-20261211-final\`.

## One-line

Frozen `mf/1.0.0` + release manifest; L0 135/135, unit 19/19, Node/Go/Rust each L1
161/0/9/0, strict all 213/0/9/0, L2 33/33. Control-path and L2-local benches only;
transport/local IPC is NOT_IMPLEMENTED. This is a spec freeze + scoped implementation
verification, not a full P1 exit or production claim.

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
| L2 slice | `conformance/l2/`, `impl/*/src/l2*` | Ed25519 verify/dedup/spool/transport status; **33/33**; cert chain and transport not done |
| Migration | `migrate/`, `docs/migration-import-20261211.md` | synthetic v1→v2 staging skeleton; no mailbox access |
| Bench | `bench/` | control-path + L2-local rounds; transport/message matrix pending |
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
| `node conformance/l2/run-l2.mjs --impl all` | **33/33 pass, 0 fail** |
| `npm test` (incl. migration importer) | **19/19 pass, 0 fail** |
| `node scripts/gen-p1-vectors.mjs` + diff | no diff |
| `npm run verify:freeze` | manifest matches the spec tree |

The 9 skips are the explicit L2/L3/bench `PENDING` scenarios; they are not green claims.
No `--allow-unavailable` is used in the current run.

## Bench rounds (local only)

- **Control path** (`bench/control-path.v0.json`): cold start/RTT/shutdown/working set/
  binary size, report `bench/reports/20261211-round1.md`.
- **L2 local verify** (`bench/l2-path.v0.json`): Ed25519 verification at 1 KB/64 KB/1 MB-lab,
  plus a 100-pipelined-control-request proxy; report `bench/reports/20261211-l2-round1.md`.
- **NOT_IMPLEMENTED**: QUIC, Rust named pipe/Unix socket, Rust sender outbox/receipts, 1000
  named-pipe connections, 1000 Unix connections. The round 3 matrix and the WSL/Linux Unix
  follow-up (1/100; 1 KB/64 KB) carry the Node/Go transport numbers, and the Rust round 7
  matrix (`bench/reports/20261211-rust-transport.md`) carries the Rust rows; no QUIC or
  unimplemented-binding number is invented. Go remains the recommended local transport
  server from the round 3 medians. This is not a Broker capacity result
  (D2/D18-A review still applies).

## Not done / limits (not hidden as PASS)

| Item | State | Why |
|---|---|---|
| Full P1 exit | **not done** | requires transport/L3, local realm, full bench report, Windows client |
| L2 Ed25519/dedup/spool | **scoped slice green** | 33/33; no cert/SAK chain, no ack/receipt |
| Local IPC/transport (loopback, TLS, ws/wss, pipe, unix socket) | **scoped slice green** | L3 162/162; Rust loopback/TLS/ws/wss interop `impl/rust/tests/interop.mjs`; Node↔Go Unix on WSL/Linux PASS (67/67, 2026-12-11, `docs/wsl-unix-interop-20261211.md`); QUIC and Rust pipe/unix/outbox NOT_IMPLEMENTED; production binding/ACL not decided |
| L2 ack/receipt state machine, crash recovery | **pending** | Larger L2 backlog beyond verify/dedup/spool |
| Independent D3-A harness | **pending (P2)** | current Node harness is a bootstrap; D3-A requires Go/Python |
| WSL live isolation | **blocked** | DSH runs as SYSTEM; WSL transport was reached via a USER task, but live statfs/ACL boundary validation is P3 |
| Role/federation/mobile | **pending** | P3/P5; D8/D10/D11/D12 decisions recorded |
| Full bench matrix | **pending** | only control-path + L2-local; no connection/transport/message-path numbers |
| Production / push | **none** | no service, no remote, no push |

## P2 division

- **Node first**: local IPC/transport skeleton and the remaining L2 (cert/SAK chain,
  ack/receipt, crash recovery) in `..\mail-fabric-node` (`impl/node`). The scoped
  Ed25519/dedup/spool slice is already green in all three.
- **Go/Rust**: keep L1 and the scoped L2 slice green in `..\mail-fabric-go` /
  `..\mail-fabric-rust`; Rust transport parity (and Go behavior) follow the Node reference
  design. The Rust round 4 slice is `docs/rust-transport-20261211.md`.
- All worktrees pin `mf/1.0.0`, run `npm run verify:freeze`, and do not edit
  `spec/`/`conformance/`. See `docs/worktrees.md`.

## Verification and rollback

- Re-run: `npm run verify:freeze && npm run check`; full evidence:
  `pwsh -NoProfile -File scripts/freeze-evidence.ps1 -EvidenceDir <new-dir>`.
- Rollback: delete the local tag and revert the freeze commit; the external evidence tree is
  preserved. No push or production change is involved.
