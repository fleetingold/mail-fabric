# Mail Fabric v2 — frozen Protocol v0 (`mf/1.0.0`)

**Status: Protocol v0 is frozen as `mf/1.0.0` (wire `mf/0`, `v=0`). The implementation is
still a P1/P2 skeleton; not production, not a full P1 exit.** Owner D1–D18 all A
(`mingyee_framework@c807ec59a`, input freeze
`docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`). The freeze record is
`docs/freeze-mf-1.0.0.md`; Go 1.27.5 and Rust 1.99.1 build, and all three pass the same L1
suite plus the scoped L2 slice (Ed25519 verify, durable dedup/spool) in
`docs/l2-conformance-20261211.md`.

P2 now adds three minimal local transports over the same frozen frame/hello/envelope/ack
path: **loopback IPC**, **Windows named pipe**, and **Go Unix socket (AF_UNIX)**, plus the
one-fsync dedup+spool journal. The L3 close-out adds **certificate/SAK chain validation**
(pinned RIK, self-signed/expired/revoked/key-substitution rejection), the **timestamp and
durable replay window**, the **ack outbox and receipt state machines**, **crash recovery**
before/after fsync, and **strict duplicate-key JSON + JCS float boundaries** for Node/Go.
L3 is **120/120** on this host (Node↔Go loopback and named pipe, both directions; Windows
Unix is Go↔Go; 26 shared baseline + 26 transport pipe/unix/skeleton + 68 security/state
cases), and the bench measured **loopback 1/100/1000 connections** and **named pipe
1/100**. A follow-up WSL/Linux run on 2026-12-11 proves **Node↔Go Unix-socket interop in
both directions** on WSL Ubuntu 24.04 (67/67 checks; `docs/wsl-unix-interop-20261211.md`).
QUIC, WSS, TLS-on and the Rust transport remain explicit **NOT_IMPLEMENTED**; peer/topic/
role policy, online revocation and the local realm/Windows client remain later slices. The
transport profile is `docs/transport-v0.md`; results are in `docs/l3-close-20261211.md`.

## What is here

| Path | Purpose |
|---|---|
| `spec/protocol-v0.md` | Frozen `mf/1.0.0` protocol (wire `mf/0`): addresses, canonical JSON, envelope, ack, receipt, dedup/replay, errors, boundary contract. |
| `spec/freeze-mf-1.0.0.json` | Release manifest: SHA256 of every spec artifact; verify with `npm run verify:freeze`. |
| `spec/schemas/` | 7 frozen JSON Schemas: envelope, receipt, ack, error, manifest, SAK cert, boundary config. |
| `spec/vectors/` | 8 frozen synthetic vector sets; regeneration is deterministic. |
| `conformance/` | Language-neutral bootstrap harness (Node, zero deps): L0 static + L1 control. |
| `conformance/l2/` | P2 shared L2 slice: Ed25519 verify, dedup, spool, transport status; 33/33 cases. |
| `conformance/l3/` | P2 local-transport interop + security/state-machine matrix: 120 cases (loopback, named pipe, Go Unix socket, cert/SAK/replay, ack/receipt, crash recovery, fail-closed QUIC/WSS/TLS). |
| `impl/node/` | Node reference: control/boundary/L2 plus the local transport server/client, cert/SAK chain, outbox/receipt state machines and crash recovery. |
| `impl/go/` | Go skeleton: builds with Go 1.27.5, passes L1/L2 and implements loopback, named pipe and Unix socket with the same cert/SAK/outbox/receipt slice. |
| `impl/rust/` | Rust skeleton: builds with Rust 1.99.1, passes L1/L2; transport is status-only. |
| `bench/` | Control/L2 benches plus the transport round 2 bench (loopback 1/100/1000, named pipe 1/100). |
| `migrate/` | Synthetic v1→v2 importer skeleton (unsigned staging; no mailbox access). |
| `docs/transport-v0.md` | P2 transport binding profile + state matrix + cert/SAK/replay/outbox/receipt/crash semantics (not a frozen-spec change). |
| `docs/l3-close-20261211.md` | L3 close-out results, counts, security cases, crash recovery, limits. |
| `docs/wsl-unix-interop-20261211.md` | Follow-up WSL/Linux Node↔Go AF_UNIX interop: 67/67 checks, both directions, accepted + duplicate, evidence and limits. |
| `docs/` | Freeze record, P1/P2 status, realm boundary, worktree plan, P0 baseline. |

## Quick start

Prerequisites: Node.js >= 20 (verified with Node 24.14.0), Go 1.22+ and Rust/cargo for the
other two implementations; git.

```powershell
npm run verify:freeze       # spec tree == mf/1.0.0 manifest
npm run lint:spec           # L0 static, must stay 135/135
npm test                    # Node unit tests (incl. transport frame/journal/server)
npm run conformance:node    # Node L1: 161 pass / 0 fail / 9 pending
npm run conformance:all     # strict all three: 213 pass / 0 fail / 9 pending
npm run conformance:l2      # shared L2: 33/33 pass
npm run conformance:l3      # local transport + security/state machines: 120/120 pass
npm run migrate:dry         # synthetic v1 importer, no mailbox access
npm run bench:control       # control-path round 1 (no message-path claims)
npm run bench:l2            # local Ed25519 verify; transport/connections NOT_IMPLEMENTED
npm run bench:transport     # loopback 1/100/1000 + named pipe 1/100, TLS off
```

The Node skeleton can also be invoked directly:

```powershell
node impl/node/src/main.mjs manifest
node impl/node/src/main.mjs conformance            # test-only control channel
node impl/node/src/main.mjs boundary-check --config <file>
node impl/node/src/main.mjs transport-status
node impl/node/src/main.mjs transport-serve --listen tcp://127.0.0.1:0 --trust <file> --state-dir <dir>
```

## Verification after the freeze

At the post-freeze toolchain run (see `docs/toolchain-conformance-20261211.md` and the
external evidence):

- L0 static: **135/135** checks pass.
- Node L1: **161 pass, 0 fail, 9 skipped, 0 unavailable**.
- Go L1: **161 pass, 0 fail, 9 skipped, 0 unavailable** (Go 1.27.5 build).
- Rust L1: **161 pass, 0 fail, 9 skipped, 0 unavailable** (Rust 1.99.1 build).
- Strict all: **213 pass, 0 fail, 9 skipped, 0 unavailable**; no `--allow-unavailable`.
- L2 shared slice: **33/33 pass** across Node/Go/Rust (Ed25519 verify, durable dedup/spool,
  transport status).
- L3 transport interop and security: **120/120 pass** — 26 shared baseline cases, 26
  transport pipe/unix/skeleton cases, and 68 cert/SAK, time/replay, ack outbox, receipt,
  crash-recovery and strict-JSON/JCS cases. Counts and evidence:
  `docs/l3-close-20261211.md`.
- WSL/Linux Unix-socket interop (follow-up): **67/67 checks** on WSL Ubuntu 24.04 —
  Node↔Go both directions, accepted + duplicate, one journal record per direction;
  `docs/wsl-unix-interop-20261211.md`.
- Transport bench round 2: loopback IPC 1/100/1000 connections and Windows named pipe 1/100
  connections, TLS off. QUIC/WSS/TLS-on, the Unix-socket bench and 1000 named-pipe
  connections are explicitly NOT_IMPLEMENTED/not measured. The bench numbers predate the
  cert/chain/state-machine slice; see `bench/reports/20261211-transport-round2.md`.
- Migration importer: **19/19 unit tests pass** including 3 synthetic importer tests.
- Toolchains: Node 24.14.0 / Go 1.27.5 / Rust 1.99.1 / Cargo 1.99.1.
- No production deployment, no push, no mailbox/role/credential access.

## Boundaries

- No production deployment, no Windows service/systemd unit; the implementation and guard
  do not access the real mailbox, `.credentials.yaml` or key stores.
- TCP binds **loopback only** (`127.0.0.1`); wildcard/public binds are refused. The Windows
  named pipe sets `PIPE_REJECT_REMOTE_CLIENTS` but keeps the process default DACL (explicit
  ACL hardening is later work); Unix sockets are local filesystem sockets.
- It has no TLS/QUIC/WSS and no client certificate authentication; envelope signatures are
  the only identity proof in this slice. `--tls` and `quic://`/`wss://` fail closed.
- The DSH process is SYSTEM and WSL refuses SYSTEM (`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`).
  The 2026-12-11 WSL run reached the already-running Ubuntu distro through a temporary
  USER-interactive scheduled task (unregistered after the run) and did not restart WSL or
  any service. The boundary guard remains a **pure configuration check** (W1–W7/P1/P2);
  live WSL `statfs`/ACL/socket validation is P3.
- Mailbox content is untrusted input; nothing here executes message bodies.
- The protocol freeze is not a Broker compliance certificate: full L2/L3 and the
  independent D3-A harness are still required.

## Next (P2/P3)

1. QUIC and WSS bindings plus a TLS-on profile (currently status-only skeletons), then a
   native-Linux rerun of the Unix-socket interop (the WSL run is recorded in
   `docs/wsl-unix-interop-20261211.md`) and the 1000-connection named-pipe alternative
   (Windows' 255-instance cap is a platform limit, not a code gap).
2. Remaining L2/L3: peer/topic/role policy, online revocation distribution, live WSL/ACL
   validation, and Rust transport/JCS float parity. The cert/SAK chain, timestamp/replay
   window, ack/receipt state machines, crash recovery and strict duplicate-key JSON are now
   implemented for Node/Go.
3. Port the harness to an independent Go/Python CLI (D3-A); the current Node harness is a
   P2 interop driver and must not define the protocol.
4. Decide the production local API binding (named pipe vs Unix socket) and harden its ACL;
   keep TLS off until the WSS/TLS slice.
5. Local realm and Windows client (P1 exit); no remote is configured and nothing is pushed.

No remote is configured; nothing is pushed.
