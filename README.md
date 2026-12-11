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
one-fsync dedup+spool journal. L3 interop is **52/52** (Node↔Go loopback and named pipe,
both directions; Unix is Go↔Go on this host), and the bench measured **loopback
1/100/1000 connections** and **named pipe 1/100**. QUIC, WSS, TLS-on and the Rust transport
remain explicit **NOT_IMPLEMENTED**; Node↔Go Unix interop on Linux/WSL is **NOT_RUN** (WSL
is unavailable to this SYSTEM-account process), and cert/SAK chain, ack/receipt state
machines, crash recovery, the local realm and the Windows client are still pending. The
transport profile is `docs/transport-v0.md`; results are in
`docs/transport-l3-round2-20261211.md`.

## What is here

| Path | Purpose |
|---|---|
| `spec/protocol-v0.md` | Frozen `mf/1.0.0` protocol (wire `mf/0`): addresses, canonical JSON, envelope, ack, receipt, dedup/replay, errors, boundary contract. |
| `spec/freeze-mf-1.0.0.json` | Release manifest: SHA256 of every spec artifact; verify with `npm run verify:freeze`. |
| `spec/schemas/` | 7 frozen JSON Schemas: envelope, receipt, ack, error, manifest, SAK cert, boundary config. |
| `spec/vectors/` | 8 frozen synthetic vector sets; regeneration is deterministic. |
| `conformance/` | Language-neutral bootstrap harness (Node, zero deps): L0 static + L1 control. |
| `conformance/l2/` | P2 shared L2 slice: Ed25519 verify, dedup, spool, transport status; 33/33 cases. |
| `conformance/l3/` | P2 local-transport interop: 52 cases (loopback, named pipe, Go Unix socket, fail-closed QUIC/WSS/TLS). |
| `impl/node/` | Node reference: control/boundary/L2 plus the local transport server/client and CLI. |
| `impl/go/` | Go skeleton: builds with Go 1.27.5, passes L1/L2 and implements loopback, named pipe and Unix socket. |
| `impl/rust/` | Rust skeleton: builds with Rust 1.99.1, passes L1/L2; transport is status-only. |
| `bench/` | Control/L2 benches plus the transport round 2 bench (loopback 1/100/1000, named pipe 1/100). |
| `migrate/` | Synthetic v1→v2 importer skeleton (unsigned staging; no mailbox access). |
| `docs/transport-v0.md` | P2 transport binding profile + state matrix (not a frozen-spec change). |
| `docs/transport-l3-round2-20261211.md` | L3/transport round-2 results, counts, bench numbers, blockers. |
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
npm run conformance:l3      # local transport interop: 52/52 pass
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
node impl/node/src/main.mjs transport-serve --listen tcp://127.0.0.1:0 --public-key <b64url> --state-dir <dir>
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
- L3 transport interop: **52/52 pass** — loopback and named pipe Node↔Go in both directions,
  Go↔Go Unix socket on Windows, restart persistence, handshake/frame errors, cross-impl same
  envelope, and fail-closed QUIC/WSS/TLS skeletons. Counts and evidence:
  `docs/transport-l3-round2-20261211.md`.
- Transport bench round 2: loopback IPC 1/100/1000 connections and Windows named pipe 1/100
  connections, TLS off. QUIC/WSS/TLS-on, the Unix-socket bench and 1000 named-pipe
  connections are explicitly NOT_IMPLEMENTED/not measured. See
  `bench/reports/20261211-transport-round2.md`.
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
- WSL is unavailable to this SYSTEM-account process (`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`), so
  Node↔Go Unix-socket interop on Linux/WSL has not been run; the Unix case on this host is
  Go↔Go over Windows AF_UNIX. The boundary guard remains a **pure configuration check**
  (W1–W7/P1/P2); live WSL `statfs`/ACL/socket validation is P3.
- Mailbox content is untrusted input; nothing here executes message bodies.
- The protocol freeze is not a Broker compliance certificate: full L2/L3 and the
  independent D3-A harness are still required.

## Next (P2/P3)

1. QUIC and WSS bindings plus a TLS-on profile (currently status-only skeletons), then a
   Linux/WSL run of the Unix-socket interop and the 1000-connection named-pipe alternative
   (Windows' 255-instance cap is a platform limit, not a code gap).
2. Remaining L2: cert/SAK chain, ack/receipt state machine, timestamp/replay window, crash
   recovery, duplicate-JSON-key strictness at the transport parser.
3. Port the harness to an independent Go/Python CLI (D3-A); the current Node harness is a
   P2 interop driver and must not define the protocol.
4. Decide the production local API binding (named pipe vs Unix socket) and harden its ACL;
   keep TLS off until the WSS/TLS slice.
5. Local realm and Windows client (P1 exit); no remote is configured and nothing is pushed.

No remote is configured; nothing is pushed.
