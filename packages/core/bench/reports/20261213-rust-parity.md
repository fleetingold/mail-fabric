# Transport matrix — Windows named pipe (focused, P2)

- **Captured**: 2026-12-12T18:21:47.472Z
- **Release**: `mf/1.0.0` (wire `mf/0`), profile `packages/core/bench/transport-matrix.v0.json`
- **Commit**: `e48a44fe05cc58bd0b27c07d1aecf383435a710a` (v0.1.0-alpha.1-3-ge48a44f-dirty)
- **Freeze tag**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`
- **Matrix**: Windows named pipe; 1kb / 64kb bodies; 2 process samples; connection counts are per-row.
- **Environment**: win32 10.0.19044 x64; Intel(R) Core(TM) Ultra 7 255H; 16 logical CPUs; 31.5 GiB RAM; Node v24.14.0.

## Measured

| Impl | Binding | TLS | Size | Conns | Msgs/conn | Connect p50 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) | Server RSS (MiB) | Peak RSS (MiB) | CPU (s) | Journal (MiB) | TLS proto |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| rust | named-pipe | off | 1kb | 1 | 200 | 0.867 | 1.740 | 2.764 | 17.436 | 392.6 | 6.0 | 6.0 | 0.164 | 0.6 | off |
| rust | named-pipe | off | 1kb | 100 | 10 | 13.556 | 178.851 | 217.240 | 228.871 | 534.5 | 13.1 | 13.1 | 0.961 | 2.6 | off |
| rust | named-pipe | off | 64kb | 1 | 100 | 0.868 | 3.227 | 12.815 | 18.150 | 203.8 | 12.6 | 12.6 | 0.188 | 6.5 | off |
| rust | named-pipe | off | 64kb | 100 | 5 | 20.428 | 235.214 | 352.623 | 362.871 | 363.5 | 43.8 | 49.2 | 1.024 | 32.1 | off |

Per-sample raw values and server baseline/after RSS/CPU are in the JSON; table values are medians across process samples.

## Not implemented / not measured

| Impl | Binding | Connections | Status | Reason |
|---|---|---|---|---|
| node/go/rust | quic | all | NOT_IMPLEMENTED | No QUIC stack is wired; quic:// fails closed |
| node/go/rust | named-pipe | 1000 | NOT_IMPLEMENTED | Windows caps one pipe name at 255 concurrent instances |

## Focused binding result (not a global default)

Measured servers: rust (4 rows, median 378.0 msg/s, ack p50 91.039 ms).

**Focused result: RUST server** for `named-pipe` only, with the Node transport client driving both servers. This is not a global default and does not select a production binding; Go-client timings are not measured by this harness.

## Resource caps (suggested, not enforced by this slice)

- Server RSS cap: **256 MiB** (2.5× the non-lab measured peak working set, rounded up to 256 MiB). Non-lab max peak: 49.2 MiB; max RSS at 1000 connections: not measured.
- Connections: **1000 NOT_RUN** for this focused subset; no connection cap is derived.
- Frame: **1048576 B** (frozen). One in-flight frame per connection (the hello/ack protocol is sequential); enforce a per-connection read buffer bound of one frame plus 4-byte header.
- Journal: one fsynced line per accepted envelope; journal bytes grow with body size and message count. Rotation/retention is **NOT_IMPLEMENTED** and is the prerequisite for a production disk cap.

## Scope and caveats

Same-host local transport with the mf/0 frame, hello handshake, Ed25519 envelope admission, ack and one-fsync dedup+spool journal. The Node client drives the Node, Go and Rust servers so the server transport is compared; WSS/TLS use a test CA generated outside the repo and verified by all three implementations. Rust TLS uses rustls with the pure-Rust RustCrypto provider. The Windows named pipe runs on win32; the Unix socket rows run on WSL/Linux. Rust named pipe and Unix socket bindings exist; the Rust Unix socket is Linux-target type-checked but NOT_RUN on this Windows host because WSL is unavailable to the SYSTEM process. 1 MB rows use the largest envelope body that fits the frozen 1 MiB frame (lab, one process sample at 1000 connections).

- Single host (Windows or WSL/Linux, same machine), test-only Ed25519/ECDSA material, no production traffic.
- Ack RTT is client-observed send -> ack; it includes one fsynced journal append on the server.
- Server RSS/CPU are taken from the child process: Windows uses WorkingSet64/TotalProcessorTime; POSIX uses ps rss/time. Peak/private/handles are Windows-only and are n/a on POSIX.
- The client is held constant (Node) so servers are compared; cross-client acceptance is proven in L3, not timed here.
- Unix-socket rows are WSL/Linux only; Windows AF_UNIX is Go↔Go in L3 and is not bench-comparable. 1000 Unix connections were not run.
- 1 MB rows are lab runs: the body is sized to the frozen 1 MiB frame, not exactly 1,048,576 bytes.
- This is not a Broker capacity result and does not change the frozen protocol.

## Raw data

Raw JSON is written outside the repository; see the evidence directory for `bench-transport-matrix-round3.json` and its SHA256 in `MANIFEST.md`.

