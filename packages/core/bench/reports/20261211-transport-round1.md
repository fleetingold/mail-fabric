# Transport loopback-IPC benchmark — round 1 (P2)

> **Round 2 supersedes binding coverage** (`bench/reports/20261211-transport-round2.md`, code
> commit `6b8bf81`): loopback 1/100/1000 plus Windows named pipe 1/100 are measured there;
> the round-1 1/100 loopback numbers below remain the historical record for `b916551`.

- **Captured**: 2026-12-11T07:27:23.431Z
- **Release**: `mf/1.0.0` (wire `mf/0`), profile `bench/transport-path.v0.json`
- **Commit**: `b9165513d0dcdde6c9607eb7ce59850e437aa917` (mf/1.0.0-6-gb916551)
- **Freeze tag**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`
- **Binding**: loopback-ipc, TLS **off**; 3 process samples; 50 warmup messages; body 1024 B.
- **Environment**: win32 10.0.19044 x64; Intel(R) Core(TM) Ultra 7 255H; 16 logical CPUs; 31.5 GiB RAM; Node v24.14.0.

## Measured — loopback IPC, TLS off

| Impl | Connections | Msgs/conn | Connect p50 (ms) | Connect p95 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go | 1 | 200 | 1.112 | 1.112 | 1.671 | 2.539 | 2.910 | 515.2 |
| go | 100 | 10 | 23.058 | 23.224 | 130.546 | 147.338 | 149.167 | 753.2 |
| node | 1 | 200 | 3.234 | 3.234 | 2.149 | 2.664 | 4.495 | 423.0 |
| node | 100 | 10 | 20.184 | 20.592 | 181.034 | 276.381 | 328.039 | 529.2 |

Per-sample raw values are in the JSON; the table is the median of per-sample p50/p95/p99/throughput.

## Not implemented / not measured

| Item | Status |
|---|---|
| QUIC | NOT_IMPLEMENTED (status only) |
| WSS | NOT_IMPLEMENTED (status only) |
| TLS on | NOT_IMPLEMENTED (no TLS stack wired) |
| Unix socket / Windows named pipe | NOT_IMPLEMENTED |
| Rust transport | NOT_IMPLEMENTED (status-only skeleton) |
| 1000 connections | not measured in round 1 (deferred) |

Reason: Only the loopback IPC binding exists in this slice; inventing QUIC/WSS/TLS/1000-connection numbers would be fabrication.

## Scope and caveats

Same-host loopback TCP (127.0.0.1) with the mf/0 frame, hello handshake, Ed25519 envelope admission, ack and one-fsync dedup+spool journal. Node client drives both servers; the client is held constant so the server transport is compared.

- Single host (Windows, same machine), test-only Ed25519 key, no production traffic.
- Ack RTT is client-observed send -> ack; it includes one fsynced journal append on the server.
- The server signs nothing; envelope signature verification is on the receive path.
- This is not a Broker capacity result and selects no default implementation.

## Raw data

Raw JSON is written outside the repository; see the evidence directory for `bench-transport-round1.json` and its SHA256 in `MANIFEST.md`.

