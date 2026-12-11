# Transport / L3 result — 2026-12-11 (P2)

> **Round 2 (commit `6b8bf81`) supersedes binding coverage**: Windows named pipe, Go Unix
> socket (AF_UNIX) and loopback 1/100/1000 are now implemented/measured; QUIC/WSS/TLS remain
> NOT_IMPLEMENTED. See `docs/transport-l3-round2-20261211.md`. The 26/26 interop result and
> round-1 bench below remain the historical record for commit `b916551` (loopback only).

- **Status (round 1, commit `b916551`)**: P2 **loopback IPC transport + Node↔Go L3 interop
  are implemented and green** for the scoped cases. QUIC/WSS/TLS, Unix socket/named pipe,
  Rust transport, cert/SAK chain, ack/receipt state machines and crash recovery were
  **NOT_IMPLEMENTED** in that slice; round 2 adds named pipe + Go Unix socket and keeps
  QUIC/WSS/TLS as skeletons.
- **Branch/worktree**: `feat/transport-l3` in
  `C:\Users\USER\source\repos\mail-fabric-transport` (independent worktree; main tree untouched).
- **Code commit**: `b916551` (`feat(transport): add loopback IPC and Node-Go L3 interop`),
  parent `3bcfb75` (P2 L2 base). Frozen spec untouched:
  `verify:freeze` = 20/20 artifacts, manifest `2ee04aec…`.
- **Profile**: `docs/transport-v0.md`; harness: `conformance/l3/run-l3.mjs`; bench:
  `bench/transport-harness.mjs`.
- **Evidence**:
  `%USERPROFILE%\.dsh\obs-local\evidence\mail-fabric-p1-20261211\transport-l3-20261211\`
  (`MANIFEST.md` with SHA256s, L1/L2/L3 JSON+JUnit, unit/build/test logs, raw bench JSON).
- **Boundaries**: no Windows mailbox/role/`.credentials.yaml`/DPAPI/key-store access; no
  production deployment; no push.

## What was implemented

| Area | Node | Go | Rust |
|---|---|---|---|
| Frame codec (4-byte BE length, 1 MiB, JSON object) | implemented | implemented | — |
| hello/version handshake | implemented | implemented | — |
| Envelope admission (Ed25519 over JCS signed fields) | implemented | implemented | — |
| Ack accepted/duplicate/rejected + error frames | implemented | implemented | — |
| One-fsync journal: dedup key + spooled envelope | implemented | implemented | — |
| `transport-serve/send/status/spool` CLI | implemented | implemented | status only |
| Loopback IPC binding | **IMPLEMENTED** | **IMPLEMENTED** | NOT_IMPLEMENTED |
| QUIC / WSS / TLS / Unix socket / named pipe | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |

The loopback binding is `tcp://127.0.0.1:<port>` only; wildcard/public binds are refused.
Node and Go share the same wire behavior: `hello` → envelope frame → frozen-shape ack. The
journal line carries `key=origin_realm:msg_id` and the envelope, so dedup and spool cannot
diverge; duplicate replay does not append a second record.

Explicit gaps in this slice (not claimed): timestamp/expiry window, certificate/SAK chain,
revocation, policy/peer checks, body-size policy beyond the frame bound, strict
duplicate-JSON-key rejection, TLS/client authentication, retention/rotation.

## L3 interop result — **26/26 pass, 0 fail**

Both directions, real processes, real sockets:

| Group | Cases |
|---|---|
|---|---|
| Status | `status.node`, `status.go` = loopback IMPLEMENTED + quic/wss/tls/unix/named-pipe NOT_IMPLEMENTED; `status.rust` = all NOT_IMPLEMENTED |
| Node server | hello negotiation, Node-client accepted/duplicate, Go-client accepted/duplicate, tampered → `E_SIGNATURE` rejected ack, spool count, restart → duplicate + spool unchanged |
| Node negative | version mismatch → `E_VERSION`, oversize → `E_TOO_LARGE`, malformed JSON → `E_PROTO` |
| Go server | same 8 cases with Node and Go clients |
| Go negative | same 3 negative frames |
| Cross-impl | one signed envelope accepted by a fresh Node server and a fresh Go server |

Every ack/error frame is validated against the frozen schemas and semantics
(`spec/schemas`, `conformance/lib/semantics.mjs`), not against a string the server printed.
The run command is `node conformance/l3/run-l3.mjs`; evidence `30-l3.json`/`30-l3-junit.xml`.

## Transport bench round 1 — loopback IPC, TLS off

- Captured **2026-12-11T07:27:23Z** at code commit `b916551`; 3 process samples, 50 warmups,
  1 KiB body, Node client held constant against both servers.
- Profile `bench/transport-path.v0.json`; report
  `bench/reports/20261211-transport-round1.md`; raw JSON in the evidence directory.

| Impl | Conns | Msgs/conn | Connect p50/p95 (ms) | Ack p50/p95/p99 (ms) | Throughput (msg/s) |
|---|---:|---:|---:|---:|---:|
| Go | 1 | 200 | 1.112 / 1.112 | 1.671 / 2.539 / 2.910 | 515.2 |
| Go | 100 | 10 | 23.058 / 23.224 | 130.546 / 147.338 / 149.167 | 753.2 |
| Node | 1 | 200 | 3.234 / 3.234 | 2.149 / 2.664 / 4.495 | 423.0 |
| Node | 100 | 10 | 20.184 / 20.592 | 181.034 / 276.381 / 328.039 | 529.2 |

The 100-connection ack latency includes one fsynced journal append per message serialized
behind a single journal lock; this is a durability cost, not a network RTT. Throughput is
steady-state after all connections are open. These are same-host loopback numbers, not
Broker capacity, and select no default implementation.

**NOT_IMPLEMENTED / not measured, no numbers assigned**: QUIC, WSS, TLS-on, Unix socket,
Windows named pipe, Rust transport, 1000 connections (deferred), certificate/SAK chain and
the full message matrix.

## Verification (same evidence bundle)

| Check | Result |
|---|---|
| `verify:freeze` | 20/20 spec artifacts, manifest `2ee04aec…` |
| L0 static | **135/135** |
| L1 Node/Go/Rust | **213 pass / 0 fail / 9 skipped / 0 unavailable** (strict all) |
| L2 shared slice | **33/33** |
| L3 interop | **26/26** |
| Node unit tests (incl. 5 transport tests) | **24/24** |
| Go `go test ./...` | all packages pass (incl. `internal/transport`) |
| Rust `cargo test` | **21/21** |
| Go/Rust release builds | exit 0 |

## Blockers / remaining work

| Item | State | Next |
|---|---|---|
| Cert/SAK chain, key custody | not implemented | ADR-004 slice; needs keystore/DPAPI/POSIX 0600, out of this task |
| Timestamp/replay window, ack/receipt state machine, crash recovery | not implemented | remaining L2 |
| Strict duplicate-JSON-key rejection in transport parser | known gap | strict parser or a shared decoder |
| Unix socket / Windows named pipe | NOT_IMPLEMENTED | production local API binding |
| QUIC / WSS / TLS | NOT_IMPLEMENTED (status only) | separate transport slice; no numbers exist |
| 1000-connection run | not measured | after the 1/100 baseline is reviewed |
| Rust transport | NOT_IMPLEMENTED | Node/Go carry L3; Rust stays skeleton |
| Independent D3-A harness | not done | Go/Python black-box CLI |

## Re-run

```powershell
$env:PATH = 'C:\Program Files\Go\bin;' + $env:PATH
cd impl/go; go test ./...; go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker; cd ../..
cd impl/rust; cargo test; cargo build --release; cd ../..
node conformance/l3/run-l3.mjs
node bench/transport-harness.mjs --impl all
```
