# Transport local-binding benchmark — round 2 (P2)

- **Captured**: 2026-12-11T07:47:07.957Z
- **Release**: `mf/1.0.0` (wire `mf/0`), profile `bench/transport-path.v0.json`
- **Commit**: `6b8bf81aea5b8dbdcd47d4b724d337e2809761bb` (mf/1.0.0-8-g6b8bf81)
- **Freeze tag**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`
- **Bindings**: loopback IPC (TLS off) 1/100/1000; Windows named pipe (TLS off) 1/100; 3 process samples; 50 warmup messages; body 1024 B.
- **Environment**: win32 10.0.19044 x64; Intel(R) Core(TM) Ultra 7 255H; 16 logical CPUs; 31.5 GiB RAM; Node v24.14.0.

## Measured

| Impl | Binding | Connections | Msgs/conn | Connect p50 (ms) | Connect p95 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| go | loopback-ipc | 1 | 200 | 0.972 | 0.972 | 2.066 | 2.640 | 2.990 | 447.4 |
| go | loopback-ipc | 100 | 10 | 21.315 | 21.585 | 142.714 | 176.173 | 180.442 | 680.3 |
| go | loopback-ipc | 1000 | 1 | 293.027 | 299.083 | 568.218 | 1067.111 | 1121.164 | 755.9 |
| go | named-pipe | 1 | 200 | 0.595 | 0.595 | 1.671 | 2.264 | 2.554 | 537.0 |
| go | named-pipe | 100 | 10 | 40.863 | 71.376 | 134.596 | 155.694 | 169.399 | 706.5 |
| node | loopback-ipc | 1 | 200 | 2.406 | 2.406 | 1.879 | 2.522 | 2.728 | 456.9 |
| node | loopback-ipc | 100 | 10 | 23.698 | 24.426 | 173.483 | 201.133 | 202.885 | 564.4 |
| node | loopback-ipc | 1000 | 1 | 214.054 | 217.087 | 786.025 | 1394.728 | 1445.936 | 627.3 |
| node | named-pipe | 1 | 200 | 0.634 | 0.634 | 1.559 | 2.159 | 2.402 | 578.7 |
| node | named-pipe | 100 | 10 | 99.428 | 110.553 | 140.129 | 160.800 | 165.618 | 697.6 |

Per-sample raw values are in the JSON; the table is the median of per-sample p50/p95/p99/throughput.

## Not implemented / not measured

| Item | Status |
|---|---|
| QUIC | NOT_IMPLEMENTED (status only) |
| WSS | NOT_IMPLEMENTED (status only) |
| TLS on | NOT_IMPLEMENTED (no TLS stack wired) |
| Unix socket bench | NOT_MEASURED on this host (Node/libuv cannot drive AF_UNIX on Windows; WSL unavailable) |
| Rust transport | NOT_IMPLEMENTED (status-only skeleton) |
| 1000 named-pipe connections | NOT_IMPLEMENTED (255-instance Windows cap) |

Reason: Only measured bindings and connection counts are listed; QUIC/WSS/TLS, the unix-socket bench and 1000 named-pipe connections have no numbers.

## Scope and caveats

Same-host local transport with the mf/0 frame, hello handshake, Ed25519 envelope admission, ack and one-fsync dedup+spool journal. The Node client drives both servers; the client is held constant so the server transport is compared. loopback-ipc runs 1/100/1000 connections; the Windows named pipe runs 1/100 because one pipe name is capped at 255 instances.

- Single host (Windows, same machine), test-only Ed25519 key, no production traffic.
- Ack RTT is client-observed send -> ack; it includes one fsynced journal append on the server.
- The server signs nothing; envelope signature verification is on the receive path.
- This is not a Broker capacity result and selects no default implementation.
- Named-pipe deadlines are not enforced by the Go binding in this slice; the bench does not rely on them.

## Raw data

Raw JSON is written outside the repository; see the evidence directory for `bench-transport-round2.json` and its SHA256 in `MANIFEST.md`.

