# Mail Fabric v2 — frozen Protocol v0 (`mf/1.0.0`)

> **Historical snapshot.** This is the pre-M4 engineering status log (the former
> root `README.md`, archived verbatim on 2026-12-12 at `d8df389`). The public
> entry point is now `README.md`; this file is kept as evidence and is not
> updated. Status and verification records below remain the source of the
> numbers cited in the current README.

**Status: Protocol v0 is frozen as `mf/1.0.0` (wire `mf/0`, `v=0`). The implementation is
still a P1/P2 skeleton; not production, not a full P1 exit.** Owner D1–D18 all A
(`mingyee_framework@c807ec59a`, input freeze
`docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`). The freeze record is
`docs/freeze-mf-1.0.0.md`; Go 1.27.5 and Rust 1.99.1 build, and all three pass the same L1
suite plus the scoped L2 slice (Ed25519 verify, durable dedup/spool) in
`docs/l2-conformance-20261211.md`.

**M1 (2026-12-11): core dogfood PASS 35/35** — run `20261211T145946Z-cb04` at
`1a0fc9e`, isolated state root, no DSH/mailbox/credential access — and the read-only core
boundary guard is automated. `npm run boundary:check` scans `impl/` and `conformance/` for
forbidden DSH imports, `package.json` dependencies and `.session-mailbox` / `owner.json`
references; violations exit non-zero. Record: `docs/m1-dogfood-boundary-20261211.md`. No
rename, monorepo move or push was performed.

**M2 (2026-12-11): read-only v1 adapter split** — the synthetic importer now lives under
`adapters/dsh-v1/` (pure mapping + explicit-`--input` CLI); core and impl still contain no v1
paths, and the guard also rejects core imports that reach `adapters/` and live v1 artifact
references inside the adapter. `migrate/v1-import.mjs` remains a deprecated shim with
byte-identical output. Record: `docs/m2-adapter-boundary-20261211.md`. No rename, M3 layout
move, production access or push was performed.

**M3 (2026-12-12): first monorepo-layout slice** — the core tree (`impl/`, `conformance/`,
`bench/`) now lives under `packages/core/`, with a workspace root
(`workspaces: ["packages/*"]`), a stable `@mail-fabric/core` entry (`index.mjs`, `bin/`,
`lib/layout.mjs` path resolver) and the root `package.json` kept as the single command
surface. `adapters/` stays independent, `migrate/` remains the deprecated shim, and the
frozen `spec/` release stays at the repository root because the `mf/1.0.0` manifest records
`spec/...` paths and its SHA256 (`2ee04aec…`). Protocol, vectors, conformance behavior and
all test counts are unchanged. Record: `docs/m3-monorepo-layout-20261212.md`. No rename, no
merge into `dsh-custom-plugins`, no production/mailbox access and no push.

P2 now adds three minimal local transports over the same frozen frame/hello/envelope/ack
path: **loopback IPC**, **Windows named pipe**, and **Go Unix socket (AF_UNIX)**, plus the
one-fsync dedup+spool journal. The L3 close-out adds **certificate/SAK chain validation**
(pinned RIK, self-signed/expired/revoked/key-substitution rejection), the **timestamp and
durable replay window**, the **ack outbox and receipt state machines**, **crash recovery**
before/after fsync, and **strict duplicate-key JSON + JCS float boundaries** for Node/Go.
The round 3 slice adds **raw TLS (`tls://`)** and **WebSocket (`ws://`, `wss://`)** for
Node and Go with one pinned-CA/hostname verification model (TLS 1.2 floor, no mTLS), and
extends L3 to **162/162** (TLS/WSS interop both directions, wrong CA, hostname mismatch,
expired certificate, missing CA, pipe+TLS refusal, 1 MiB frame over WSS). A follow-up
WSL/Linux run on 2026-12-11 proves **Node↔Go Unix-socket interop in both directions** on
WSL Ubuntu 24.04 (67/67 checks; `docs/wsl-unix-interop-20261211.md`), and the transport
matrix now includes **WSL/Linux Unix-socket bench rows** at 1/100 connections and 1 KB/64 KB
bodies (1000 NOT_RUN; `packages/core/bench/reports/20261211-transport-wsl-unix.md`). The round 4 slice
implements **loopback IPC, raw TLS and WebSocket ws/wss in Rust** with the same frozen
frame/hello/envelope/trust/replay/journal path, and records Node↔Rust and Go↔Rust interop
plus a 1/100/1000 × 1 KB/64 KB Rust matrix. QUIC, the Rust named pipe/Unix socket and the
Rust sender outbox/receipt state machine remain explicit **NOT_IMPLEMENTED**; peer/topic/role
policy, online revocation and the local realm/Windows client remain later slices. The
transport profile is `docs/transport-v0.md`; the round 3 record is
`docs/wss-tls-round3-20261211.md`, the Rust record is `docs/rust-transport-20261211.md`, and
the matrices are `packages/core/bench/reports/20261211-transport-round3.md` (Node/Go),
`packages/core/bench/reports/20261211-transport-wsl-unix.md` (WSL Unix socket) and
`packages/core/bench/reports/20261211-rust-transport.md` (Rust).

## What is here

| Path | Purpose |
|---|---|
| `spec/protocol-v0.md` | Frozen `mf/1.0.0` protocol (wire `mf/0`): addresses, canonical JSON, envelope, ack, receipt, dedup/replay, errors, boundary contract. |
| `spec/freeze-mf-1.0.0.json` | Release manifest: SHA256 of every spec artifact; verify with `npm run verify:freeze`. |
| `spec/schemas/` | 7 frozen JSON Schemas: envelope, receipt, ack, error, manifest, SAK cert, boundary config. |
| `spec/vectors/` | 8 frozen synthetic vector sets; regeneration is deterministic. |
| `packages/core/` | Core workspace package (`@mail-fabric/core`): stable entry, M3 path resolver, conformance harness, Node/Go/Rust implementations and benches. |
| `packages/core/conformance/` | Language-neutral bootstrap harness (Node, zero deps): L0 static + L1 control. |
| `packages/core/bin/mf-boundary-check.mjs` | Read-only boundary guard: forbidden DSH imports/dependencies, core→adapter imports, and v1/live-artifact references in core and `adapters/dsh-v1/`; exact-path exemptions; exit 1 on violation. |
| `packages/core/conformance/l2/` | P2 shared L2 slice: Ed25519 verify, dedup, spool, transport status; 33/33 cases. |
| `packages/core/conformance/l3/` | P2 transport interop + security/state-machine matrix: 162 cases (loopback, TLS, ws/wss, named pipe, Go Unix socket, cert/SAK/replay, ack/receipt, crash recovery, fail-closed QUIC). |
| `packages/core/impl/node/` | Node reference: control/boundary/L2 plus the transport server/client (TCP, TLS, ws/wss, named pipe, POSIX Unix), cert/SAK chain, outbox/receipt state machines and crash recovery. |
| `packages/core/impl/go/` | Go skeleton: builds with Go 1.27.5, passes L1/L2 and implements loopback, raw TLS, ws/wss, named pipe and Unix socket with the same cert/SAK/outbox/receipt slice. |
| `packages/core/impl/rust/` | Rust: builds with Rust 1.99.1, passes L1/L2; loopback IPC, raw TLS (rustls + RustCrypto provider), ws/wss, strict JSON/JCS, durable replay journal and crash hooks. QUIC/named pipe/Unix socket and sender outbox/receipts NOT_IMPLEMENTED. |
| `packages/core/bench/` | Control/L2 benches plus the round 3 transport matrix (Node/Go), the WSL/Linux Unix-socket follow-up (1/100 connections, 1 KB/64 KB; 1000 NOT_RUN) and the round 7 Rust matrix (loopback IPC/TLS/ws/wss, 1/100/1000 connections, 1 KB/64 KB, server RSS/CPU). |
| `adapters/dsh-v1/` | Read-only synthetic v1→v2 staging adapter: pure mapping, explicit-`--input` CLI, synthetic fixture and adapter boundary tests; no live mailbox/role/credential access. |
| `migrate/` | Deprecated compatibility path: `migrate/v1-import.mjs` delegates to `adapters/dsh-v1/`, fixture kept byte-identical (synthetic only; no mailbox access). |
| `docs/transport-v0.md` | P2 transport binding profile + state matrix + cert/SAK/replay/outbox/receipt/crash + TLS/WebSocket semantics (not a frozen-spec change). |
| `docs/l3-close-20261211.md` | L3 close-out results (historical 120/120); round 3 extends the suite to 162/162. |
| `docs/wss-tls-round3-20261211.md` | Round 3 WSS/TLS implementation, trust semantics, 162-case evidence and matrix pointer. |
| `docs/rust-transport-20261211.md` | Round 4 Rust transport: interop, bench, toolchain/provider caveats, limits and evidence. |
| `docs/wsl-unix-interop-20261211.md` | Follow-up WSL/Linux Node↔Go AF_UNIX interop: 67/67 checks, both directions, accepted + duplicate, evidence and limits. |
| `docs/wsl-unix-bench-20261211.md` | WSL/Linux Unix-socket bench: 1/100 connections, 1 KB/64 KB, 2 samples, journal counts, 1000 NOT_RUN and evidence. |
| `docs/m1-dogfood-boundary-20261211.md` | M1 record: core dogfood PASS 35/35 (`20261211T145946Z-cb04`) and boundary-guard scope/results. |
| `docs/m2-adapter-boundary-20261211.md` | M2 record: read-only `adapters/dsh-v1/` split, guard extension, compatibility and regression results. |
| `docs/` | Freeze record, P1/P2 status, realm boundary, worktree plan, P0 baseline. |

## Quick start

Prerequisites: Node.js >= 20 (verified with Node 24.14.0), Go 1.22+ and Rust/cargo for the
other two implementations; git.

```powershell
npm run verify:freeze       # spec tree == mf/1.0.0 manifest
npm run lint:spec           # L0 static, must stay 135/135
npm run boundary:check      # core/adapter boundary; exit 1 on violation
npm run adapter:test        # read-only dsh-v1 adapter boundary tests
npm test                    # Node + boundary-guard + adapter unit tests
npm run conformance:node    # Node L1: 161 pass / 0 fail / 9 pending
npm run conformance:all     # strict all three: 213 pass / 0 fail / 9 pending
npm run conformance:l2      # shared L2: 33/33 pass
npm run conformance:l3      # transport/TLS/ws/wss + security/state machines: 162/162 pass
npm run adapter:migrate:dry # canonical synthetic v1 importer, no mailbox access
npm run migrate:dry         # deprecated shim, same synthetic output
npm run bench:control       # control-path round 1 (no message-path claims)
npm run bench:l2            # local Ed25519 verify; transport/connections NOT_IMPLEMENTED
npm run bench:transport     # round 2 historical bench (TLS off)
npm run bench:matrix        # round 3 WSS/TLS full matrix (TLS off/on, 1/100/1000, 1KB/64KB/1MB-lab)
```

The Node skeleton can also be invoked directly:

```powershell
node packages/core/impl/node/src/main.mjs manifest
node packages/core/impl/node/src/main.mjs conformance            # test-only control channel
node packages/core/impl/node/src/main.mjs boundary-check --config <file>
node packages/core/impl/node/src/main.mjs transport-status
node packages/core/impl/node/src/main.mjs transport-serve --listen tcp://127.0.0.1:0 --trust <file> --state-dir <dir>
node packages/core/impl/node/src/main.mjs transport-serve --listen wss://127.0.0.1:0/mf --trust <file> --state-dir <dir> --tls-cert <pem> --tls-key <pem>
node packages/core/impl/node/src/main.mjs transport-send --endpoint wss://127.0.0.1:<port>/mf --envelope-file <file> --tls-ca <ca.pem>
```

## Verification after the freeze

At the post-freeze toolchain run (see `docs/toolchain-conformance-20261211.md` and the
external evidence):

- L0 static: **135/135** checks pass.
- M1 core dogfood: **PASS 35/35** (run `20261211T145946Z-cb04` at `1a0fc9e`; isolated
  `~/.mail-fabric-dogfood`; 202-file isolation audit, 0 pattern hits; no DSH, mailbox or
  credential access).
- M1 boundary guard: **PASS** — 96 text files + 1 `package.json`, 0 violations, 5
  exact-path exemptions (30 suppressions), 15/15 counterexample tests; `exit 1` on the
  negative fixtures.
- M2 boundary guard: **PASS** — 99 text files (3 adapter) + 1 `package.json`, 0
  violations, 6/6 exact-path exemptions (44 suppressions), 21/21 guard tests and 11/11
  adapter tests; the guard now also fails on core→adapter imports and live v1 artifact
  references inside `adapters/dsh-v1/`.
- M3 boundary guard (after the layout move): **PASS** — 104 text files (3 adapter) +
  2 manifests (root and `packages/core`), 0 violations, 6/6 exact-path exemptions
  (44 suppressions); the extra files are the new core entry `index.mjs`, `package.json`,
  `lib/` and `bin/`. L0 static stays **135/135**; the freeze manifest is byte-identical
  (`2ee04aec…`).
- Node L1: **161 pass, 0 fail, 9 skipped, 0 unavailable**.
- Go L1: **161 pass, 0 fail, 9 skipped, 0 unavailable** (Go 1.27.5 build).
- Rust L1: **161 pass, 0 fail, 9 skipped, 0 unavailable** (Rust 1.99.1 build).
- Strict all: **213 pass, 0 fail, 9 skipped, 0 unavailable**; no `--allow-unavailable`.
- L2 shared slice: **33/33 pass** across Node/Go/Rust (Ed25519 verify, durable dedup/spool,
  transport status).
- L3 transport interop and security: **162/162 pass** — 26 shared baseline cases, cert/SAK/
  time/replay, ack outbox, receipt, crash-recovery and strict-JSON/JCS cases, named pipe and
  Go Unix socket, plus the round 3 TLS/WSS/ws group (46 cases: TLS/WSS acceptance both
  directions, wrong CA, hostname mismatch, missing CA, expired certificate, pipe+TLS
  refusal, 1 MiB frame over WSS) and 4 QUIC fail-closed cases. The L3 status case now checks
  the Rust matrix (`loopback-ipc`/`loopback-tls`/`ws`/`wss` IMPLEMENTED); Rust interop itself
  is the separate `packages/core/impl/rust/tests/interop.mjs` slice. A snapshot at the earlier L3 close-out
  is 120/120 in `docs/l3-close-20261211.md`; the round 3 record is
  `docs/wss-tls-round3-20261211.md`.
- WSL/Linux Unix-socket interop (follow-up): **67/67 checks** on WSL Ubuntu 24.04 —
  Node↔Go both directions, accepted + duplicate, one journal record per direction;
  `docs/wsl-unix-interop-20261211.md`.
- WSL/Linux Unix-socket bench (follow-up): **8 measured rows** at 1/100 connections ×
  1 KB/64 KB, Node/Go servers, 2 samples; journal counts verified (`220/1020/120/520` per
  sample); **1000 NOT_RUN**; `packages/core/bench/reports/20261211-transport-wsl-unix.md` and
  `docs/wsl-unix-bench-20261211.md`.
- Transport matrix round 3 (WSS/TLS): loopback IPC (TLS off/on), `ws`/`wss`, and the Windows
  named pipe; 1/100/1000 connections; 1 KB/64 KB and a 1 MB-lab body; server RSS/peak/CPU/
  journal sampled. Node and Go measured; QUIC is explicit `NOT_IMPLEMENTED`. **Go remains
  the recommended local transport server** from the round 3 medians; see
  `packages/core/bench/reports/20261211-transport-round3.md` for tables, caveats and suggested resource
  caps. The round 2 bench is kept as historical evidence.
- Transport matrix round 4 (Rust): loopback IPC, raw TLS, `ws` and `wss`; 1/100/1000
  connections; 1 KB/64 KB bodies (2 process samples for IPC/TLS, 1 for ws/wss) plus a
  loopback-IPC-only 1 MB-lab row. Peak working set stayed at or below 213 MiB for the
  1 KB/64 KB rows and reached about 1.0 GiB for the 1 MB × 1000 lab row; Node client, Rust
  server. See `packages/core/bench/reports/20261211-rust-transport.md`.
- Migration importer (M2): **66 unit tests in `npm test` — 65 pass, 0 fail, 1 skipped**
  (the pre-existing Windows Unix-socket skip), including the 3 preserved legacy synthetic
  importer tests and 11 adapter-boundary tests; legacy and adapter outputs are byte-identical.
- M3 layout (2026-12-12): after moving `impl/`, `conformance/` and `bench/` under
  `packages/core/`, the after-run matched the baseline exactly — L0 **135/135**; boundary
  **PASS** (104 files, 2 manifests, 6/6 exemptions, 44 suppressions); `npm test`
  **66 (65 pass, 1 skipped)**; Node L1 **161/0/9**; strict all **213/0/9**; L2 **33/33**;
  L3 **162/162**; `go test ./...` + build **PASS**; `cargo test` **44/44** + release build
  **PASS**; `npm run check` **PASS**. The freeze manifest is byte-identical
  (`2ee04aec1ebf9e6a37281b2d113548773af279a54546708f1bbbb7a7b4a851f0`); no spec or vector
  file changed.
- Toolchains: Node 24.14.0 / Go 1.27.5 / Rust 1.99.1 / Cargo 1.99.1.
- No production deployment, no push, no mailbox/role/credential access.

## Boundaries

- No production deployment, no Windows service/systemd unit; the implementation and guard
  do not access the real mailbox, `.credentials.yaml` or key stores.
- TCP binds **loopback only** (`127.0.0.1`); wildcard/public binds are refused. The Windows
  named pipe sets `PIPE_REJECT_REMOTE_CLIENTS` but keeps the process default DACL (explicit
  ACL hardening is later work); Unix sockets are local filesystem sockets.
- TLS is server-authenticated only (pinned CA, hostname/IP check, TLS 1.2 floor); there is
  no client certificate/mTLS. Envelope signatures are the client identity proof. Rust TLS
  uses rustls with the pure-Rust RustCrypto provider (test/P2-grade, not a FIPS/audited
  production claim) because the frozen GNU host has no C compiler. QUIC is
  **NOT_IMPLEMENTED** and `quic://` fails closed; TLS over a named pipe/Unix socket is
  refused rather than emulated. Rust named pipe and Unix socket are also NOT_IMPLEMENTED.
- The DSH process is SYSTEM and WSL refuses SYSTEM (`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`).
  The 2026-12-11 WSL run reached the already-running Ubuntu distro through a temporary
  USER-interactive scheduled task (unregistered after the run) and did not restart WSL or
  any service. The boundary guard remains a **pure configuration check** (W1–W7/P1/P2);
  live WSL `statfs`/ACL/socket validation is P3.
- The core/adapter boundary guard is a **read-only static source/metadata scan**; it does
  not execute core, does not prove runtime isolation, and does not scan `docs/`, `spec/`,
  `packages/core/bench/`, `migrate/` or `scripts/`. It scans `packages/core/impl/`,
  `packages/core/conformance/`, the core package entry (`packages/core/index.mjs`,
  `package.json`, `lib/`, `bin/`), `adapters/dsh-v1/` and the root `package.json`,
  including one-way core→adapter imports. "Core runs without
  DSH installed" remains a separate runtime check. Its exact-path v1/live-name exemptions
  are the three realm validators, the guard itself, its negative tests and the
  adapter-owned live-artifact deny-list test; every suppression is reported on each run.
- The read-only adapter guarantee is structural, not a sandbox: `adapter.mjs` has no
  filesystem/process/network access, the CLI opens only the explicit `--input` and `--out`
  paths, and the guard rejects live DSH artifact names in adapter sources. An operator can
  still pass any file as synthetic input; input data is untrusted and never executed.
- TLS test material (CA/leaf) is generated into a temporary directory at test/bench time and
  is never committed; no production key store, DPAPI or `.credentials.yaml` is read.
- Mailbox content is untrusted input; nothing here executes message bodies.
- M3 moved only the core tooling/implementation trees. `spec/` remains the root-level frozen
  release because the `mf/1.0.0` manifest binds `spec/...` paths and its SHA256 is the
  release identity; relocating it needs a new owner-approved release/manifest, not a layout
  patch. `packages/core` is a private workspace package; no package was published.
- The protocol freeze is not a Broker compliance certificate: full L2/L3 and the
  independent D3-A harness are still required.

## Next (P2/P3)

1. QUIC remains the only unimplemented transport binding (no QUIC stack). The Rust named
   pipe/Unix socket bindings, Rust sender outbox/receipt state machine and peer/topic/role
   policy/online revocation distribution remain later slices.
2. Port the harness to an independent Go/Python CLI (D3-A); the current Node harness is a
   P2 interop driver and must not define the protocol.
3. Decide the production local API binding (named pipe vs Unix socket) and harden its ACL;
   the TLS channel profile is implemented but not a production deployment.
4. Local realm and Windows client (P1 exit); no remote is configured and nothing is pushed.
5. M3 is a first slice, not the full target layout: `spec/` relocation (requires a new
   frozen-release manifest), the `packages/protocol` / `packages/cli` split, `go.work` /
   Cargo workspace files, per-package independent versioning and CI matrix expansion remain
   open. The stable interface today is the root `npm run …` scripts plus
   `packages/core/index.mjs`; old literal `impl/…` / `conformance/…` paths are not kept as
   compatibility shims.

No remote is configured; nothing is pushed.
