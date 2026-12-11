# Transport / L3 result — round 2 (2026-12-11, P2)

- **Status**: the L3 transport slice now implements **loopback IPC + Windows named pipe +
  Unix socket (Go AF_UNIX)** over the same frozen `mf/0` frame/hello/envelope/ack path.
  **QUIC/WSS/TLS are explicit NOT_IMPLEMENTED skeletons** (fail-closed schemes and
  `--tls`); they have no numbers. L3 interop is **52/52 pass, 0 fail**; the transport bench
  measured **loopback 1/100/1000 connections** and **named pipe 1/100**.
- **Branch/worktree**: `feat/transport-l3` in
  `C:\Users\USER\source\repos\mail-fabric-transport` (independent worktree; main tree
  untouched).
- **Code commit**: `6b8bf81` (`feat(transport): add unix socket, named pipe and L3 state
  matrix`), parent `195efcf` (round-1 loopback L3). Frozen spec untouched:
  `verify:freeze` = 20/20 artifacts, manifest `2ee04aec…`.
- **Profile**: `docs/transport-v0.md`; harness: `conformance/l3/run-l3.mjs`; bench:
  `bench/transport-harness.mjs`, profile `bench/transport-path.v0.json`.
- **Evidence**:
  `%USERPROFILE%\.dsh\obs-local\evidence\mail-fabric-p1-20261211\transport-l3-round2-20261211\`
  (`MANIFEST.md` with SHA256s, L3 JSON+JUnit, unit/build/test logs, raw bench JSON).
- **Boundaries**: no Windows mailbox/role/`.credentials.yaml`/DPAPI/key-store access; no
  production deployment; no push. WSL is unavailable to this SYSTEM-account process.

## What was implemented

| Area | Node | Go | Rust |
|---|---|---|---|
| Frame codec, hello, envelope admission, ack, one-fsync journal | implemented (shared) | implemented (shared) | — |
| Loopback IPC `tcp://127.0.0.1:<port>` | IMPLEMENTED | IMPLEMENTED | NOT_IMPLEMENTED |
| Windows named pipe `pipe://<name>` | IMPLEMENTED | IMPLEMENTED | NOT_IMPLEMENTED |
| Unix socket `unix://<path>` | POSIX code path only; NOT_IMPLEMENTED on Windows, **not run** | IMPLEMENTED (AF_UNIX, Go↔Go measured on Windows 10) | NOT_IMPLEMENTED |
| QUIC / WSS / TLS | NOT_IMPLEMENTED skeleton (fail closed) | NOT_IMPLEMENTED skeleton (fail closed) | NOT_IMPLEMENTED |
| `transport-serve/send/status/spool` CLI | implemented | implemented | status only |

All bindings reuse the round-1 entry points: the frozen 4-byte length frame, the
`hello`/version handshake, envelope admission and the `accepted`/`duplicate`/`rejected`
ack + error frames. Only the byte stream (TCP / named pipe / AF_UNIX) changes; `spec/` and
the `mf/1.0.0` wire are untouched.

## State matrix (current host, win32)

| Binding | Node listen/connect | Go listen/connect | L3 interop | Bench |
|---|---|---|---|---|
| loopback-ipc | IMPLEMENTED | IMPLEMENTED | Node↔Go both directions | 1/100/1000 connections |
| named-pipe | IMPLEMENTED | IMPLEMENTED | Node↔Go both directions | 1/100; 1000 **NOT_IMPLEMENTED** (255-instance cap) |
| unix-socket | NOT_IMPLEMENTED (libuv cannot AF_UNIX on Windows) | IMPLEMENTED (AF_UNIX) | Go↔Go; **Node↔Go on Linux/WSL NOT_RUN** | NOT_MEASURED |
| quic | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |
| wss | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |
| tls | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |

Skeleton semantics are exercised, not just declared: `transport-serve --listen
quic://…`/`wss://…` and `--tls` exit non-zero with `NOT_IMPLEMENTED`, and
`transport-send --endpoint wss://…` fails closed (8 cases). A status probe marks the three
rows `skeleton: true`; the transport factory refuses them.

## L3 interop result — 52/52 pass, 0 fail

Real processes and real sockets, run at code commit `6b8bf81`:

| Group | Cases |
|---|---|
| Status (`status.node`, `status.go`, `status.rust`) | platform-aware matrix; QUIC/WSS/TLS `NOT_IMPLEMENTED`; skeleton flags |
| Loopback (round 1 re-run) | 23 cases: hello, accepted/duplicate/rejected, Node/Go clients, spool, restart dedup, `E_VERSION`/`E_TOO_LARGE`/`E_PROTO`, cross-impl same envelope |
| Named pipe (16) | for both Node and Go servers: Node-client handshake/accepted/duplicate, Go-client accepted/duplicate, spool count, `E_VERSION` over the pipe, restart → duplicate + spool unchanged |
| Unix socket (2) | Go server × Go client accepted/duplicate over AF_UNIX |
| Skeletons (8) | Node/Go `quic://` and `wss://` serve, `--tls` serve, `wss://` send → non-zero + `NOT_IMPLEMENTED` |

Ack and error frames are validated against the frozen schemas/semantics
(`spec/schemas`, `conformance/lib/semantics.mjs`), not against printed strings. Evidence:
`30-l3.json` / `30-l3-junit.xml`; command `node conformance/l3/run-l3.mjs`.

Not claimed: Node↔Go Unix-socket interop (Linux/WSL unavailable here), 1000 named-pipe
connections (Windows 255-instance limit), and any QUIC/WSS/TLS behavior beyond fail-closed.

## Transport bench round 2 — local bindings, TLS off

- Captured **2026-12-11T07:47:07.957Z** at code commit `6b8bf81`; 3 process samples,
  50 warmups, 1 KiB body; Node client held constant against both servers.
- Profile `bench/transport-path.v0.json`; report
  `bench/reports/20261211-transport-round2.md`; raw JSON in the evidence directory.

| Impl | Binding | Conns | Msgs/conn | Connect p50/p95 (ms) | Ack p50/p95/p99 (ms) | Throughput (msg/s) |
|---|---|---:|---:|---:|---:|---:|
| Go | loopback-ipc | 1 | 200 | 0.972 / 0.972 | 2.066 / 2.640 / 2.990 | 447.4 |
| Go | loopback-ipc | 100 | 10 | 21.315 / 21.585 | 142.714 / 176.173 / 180.442 | 680.3 |
| Go | loopback-ipc | 1000 | 1 | 293.027 / 299.083 | 568.218 / 1067.111 / 1121.164 | 755.9 |
| Go | named-pipe | 1 | 200 | 0.595 / 0.595 | 1.671 / 2.264 / 2.554 | 537.0 |
| Go | named-pipe | 100 | 10 | 40.863 / 71.376 | 134.596 / 155.694 / 169.399 | 706.5 |
| Node | loopback-ipc | 1 | 200 | 2.406 / 2.406 | 1.879 / 2.522 / 2.728 | 456.9 |
| Node | loopback-ipc | 100 | 10 | 23.698 / 24.426 | 173.483 / 201.133 / 202.885 | 564.4 |
| Node | loopback-ipc | 1000 | 1 | 214.054 / 217.087 | 786.025 / 1394.728 / 1445.936 | 627.3 |
| Node | named-pipe | 1 | 200 | 0.634 / 0.634 | 1.559 / 2.159 / 2.402 | 578.7 |
| Node | named-pipe | 100 | 10 | 99.428 / 110.553 | 140.129 / 160.800 / 165.618 | 697.6 |

The 100/1000-connection ack latency includes one fsynced journal append per message
serialized behind a single journal lock; it is a durability cost, not a network RTT.
Throughput is steady-state after all connections are open. These are same-host numbers, not
Broker capacity, and they select no default implementation.

**NOT_IMPLEMENTED / not measured, no numbers assigned**: QUIC, WSS, TLS-on, the Unix-socket
bench on this host, 1000 named-pipe connections, Rust transport, certificate/SAK chain and
the full message matrix.

## Verification (same evidence bundle)

| Check | Result |
|---|---|
| `verify:freeze` | 20/20 spec artifacts, manifest `2ee04aec…` |
| L0 static | **135/135** |
| L1 Node/Go/Rust | **213 pass / 0 fail / 9 skipped / 0 unavailable** (strict all) |
| L2 shared slice | **33/33** |
| L3 interop | **52/52** |
| Node unit tests (incl. 9 transport tests) | **28 tests: 27 pass, 1 skipped** |
| Go `gofmt -l` / `go vet` / `go test ./...` | clean / clean / all packages pass (incl. named-pipe + unix-socket tests) |
| Rust `cargo test` | **21/21** |
| Go/Rust release builds | exit 0 |

## Blockers / remaining work

| Item | State | Next |
|---|---|---|
| Cert/SAK chain, key custody | not implemented | ADR-004 slice; needs keystore/DPAPI/POSIX 0600, out of this task |
| Timestamp/replay window, ack/receipt state machine, crash recovery | not implemented | remaining L2 |
| Strict duplicate-JSON-key rejection in transport parser | known gap | strict parser or a shared decoder |
| QUIC / WSS / TLS | NOT_IMPLEMENTED skeletons | separate transport slice; no numbers exist |
| Unix-socket interop on Linux/WSL | NOT_RUN | needs a WSL-capable user/host; this process is SYSTEM, WSL unavailable |
| Node Unix socket on Windows | NOT_IMPLEMENTED | libuv limitation; use the Go binding or a POSIX host |
| 1000 named-pipe connections | NOT_IMPLEMENTED | Windows 255-instance cap; use loopback IPC for 1000 |
| Go named-pipe deadlines | no-op | overlapped I/O with cancellation |
| Single local API binding for production (Pipe/socket ACL, one binding) | not decided | needs owner/ADR decision |
| Independent D3-A harness | not done | Go/Python black-box CLI |

## Re-run

```powershell
$env:PATH = 'C:\Program Files\Go\bin;' + $env:PATH
cd impl/go; go test ./...; go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker; cd ../..
cd impl/rust; cargo test; cargo build --release; cd ../..
node conformance/l3/run-l3.mjs
node bench/transport-harness.mjs --impl all
```
