# Transport matrix — Unix socket (POSIX/WSL) (focused, P2)

- **Captured**: 2026-12-11T08:51:06.554Z
- **Release**: `mf/1.0.0` (wire `mf/0`), profile `bench/transport-matrix.v0.json`
- **Commit**: `19614392a800117e34116a918a35455d4a85e594` (mf/1.0.0-17-g1961439)
- **Freeze tag**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`
- **Matrix**: Unix socket (POSIX/WSL); 1kb / 64kb bodies; 2 process samples; connection counts are per-row.
- **Environment**: linux 6.18.33.2-microsoft-standard-WSL2 x64; Intel(R) Core(TM) Ultra 7 255H; 4 logical CPUs; 5.79 GiB RAM; Node v24.21.0.

## Measured

| Impl | Binding | TLS | Size | Conns | Msgs/conn | Connect p50 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) | Server RSS (MiB) | Peak RSS (MiB) | CPU (s) | Journal (MiB) | TLS proto |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| go | unix-socket | off | 1kb | 1 | 200 | 2.625 | 2.703 | 6.228 | 10.998 | 287.3 | 12.0 | n/a | 0.000 | 0.6 | off |
| go | unix-socket | off | 1kb | 100 | 10 | 9.213 | 249.786 | 371.235 | 392.356 | 368.6 | 16.2 | n/a | 0.000 | 2.6 | off |
| go | unix-socket | off | 64kb | 1 | 100 | 1.236 | 4.774 | 9.317 | 13.588 | 165.8 | 24.3 | n/a | 0.000 | 6.5 | off |
| go | unix-socket | off | 64kb | 100 | 5 | 6.925 | 254.700 | 324.459 | 342.742 | 363.4 | 79.3 | n/a | 0.500 | 32.1 | off |
| node | unix-socket | off | 1kb | 1 | 200 | 2.296 | 2.901 | 6.120 | 15.404 | 268.6 | 70.1 | n/a | 0.000 | 0.6 | off |
| node | unix-socket | off | 1kb | 100 | 10 | 20.735 | 272.771 | 415.312 | 442.498 | 334.4 | 87.9 | n/a | 1.000 | 2.6 | off |
| node | unix-socket | off | 64kb | 1 | 100 | 1.632 | 4.229 | 6.518 | 10.808 | 185.5 | 104.4 | n/a | 0.000 | 6.5 | off |
| node | unix-socket | off | 64kb | 100 | 5 | 19.006 | 448.636 | 635.198 | 772.312 | 210.6 | 265.2 | n/a | 1.000 | 32.1 | off |

Per-sample raw values and server baseline/after RSS/CPU are in the JSON; table values are medians across process samples.

## Not implemented / not measured

| Impl | Binding | Connections | Status | Reason |
|---|---|---|---|---|
| rust | all | all | NOT_IMPLEMENTED | Rust transport is a status-only skeleton (WSS/TLS are Node/Go only) |
| node/go | quic | all | NOT_IMPLEMENTED | No QUIC stack is wired; quic:// fails closed |
| node/go | unix-socket | 1000 | NOT_RUN | Focused WSL/Linux Unix run measured 1/100 connections only; 1000 not run |

## Focused binding result (not a global default)

Measured servers: go (4 rows, median 325.4 msg/s, ack p50 127.280 ms); node (4 rows, median 239.6 msg/s, ack p50 138.500 ms).

**Focused result: GO server** for `unix-socket` only, with the Node transport client driving both servers. This is not a global default and does not select a production binding; Go-client timings are not measured by this harness.

## Resource caps (suggested, not enforced by this slice)

- Server RSS cap: **n/a** (no non-null peak working set on this platform; the RSS column is descriptive).
- Connections: **1000 NOT_RUN** for this focused subset; no connection cap is derived.
- Frame: **1048576 B** (frozen). One in-flight frame per connection (the hello/ack protocol is sequential); enforce a per-connection read buffer bound of one frame plus 4-byte header.
- Journal: one fsynced line per accepted envelope; journal bytes grow with body size and message count. Rotation/retention is **NOT_IMPLEMENTED** and is the prerequisite for a production disk cap.

## Scope and caveats

Same-host local transport with the mf/0 frame, hello handshake, Ed25519 envelope admission, ack and one-fsync dedup+spool journal. The Node client drives both servers so the server transport is compared; WSS/TLS use a test CA generated outside the repo and verified by both implementations. The Windows named pipe runs on win32; the Unix socket rows run on WSL/Linux. 1 MB rows use the largest envelope body that fits the frozen 1 MiB frame (lab, one process sample at 1000 connections).

- Single host (Windows or WSL/Linux, same machine), test-only Ed25519/ECDSA material, no production traffic.
- Ack RTT is client-observed send -> ack; it includes one fsynced journal append on the server.
- Server RSS/CPU are taken from the child process: Windows uses WorkingSet64/TotalProcessorTime; POSIX uses ps rss/time. Peak/private/handles are Windows-only and are n/a on POSIX.
- The client is held constant (Node) so servers are compared; cross-client acceptance is proven in L3, not timed here.
- Unix-socket rows are WSL/Linux only; Windows AF_UNIX is Go↔Go in L3 and is not bench-comparable. 1000 Unix connections were not run.
- 1 MB rows are lab runs: the body is sized to the frozen 1 MiB frame, not exactly 1,048,576 bytes.
- This is not a Broker capacity result and does not change the frozen protocol.

## Raw data

Raw JSON is written outside the repository; see the evidence directory for `bench-transport-matrix-wsl-unix.json` and its SHA256 in `MANIFEST.md`.

