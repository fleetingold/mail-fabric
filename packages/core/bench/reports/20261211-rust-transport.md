# Rust transport matrix — 1/100/1000 connections, 1 KB / 64 KB (2026-12-11)

- **Captured**: 2026-12-11T09:14:53.119Z
- **Branch**: `feat/rust-transport`, implementation commit `eb3078c` (rebased onto `62bcae3`), baseline `62bcae3` (`mf/1.0.0`, wire `mf/0`)
- **Profile**: `bench/transport-matrix.v0.json` with Rust added to `implements`; the Node transport client drives the Rust server so the server binding is compared.
- **Environment**: win32 10.0.19044 x64; Intel(R) Core(TM) Ultra 7 255H; 16 logical CPUs; 31.5 GiB RAM; Node v24.14.0.
- **Rebase note**: the full rows were captured before the docs-only rebase onto `62bcae3`; the Rust implementation source is identical. A post-rebase smoke re-ran all four bindings at 1 connection × 1 KB (499.0 / 555.3 / 552.5 / 542.8 msg/s for IPC/TLS/ws/wss) and loopback-ipc 64 KB × 1000 (748.9 msg/s, 112.3 MiB RSS).

## Measured

| Binding | TLS | Size | Conns | Msgs/conn | Connect p50 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) | Server RSS (MiB) | Peak RSS (MiB) | CPU (s) | Journal (MiB) | Samples |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| loopback-ipc | off | 1kb | 1 | 200 | 1.789 | 1.710 | 2.370 | 2.675 | 525.8 | 6.1 | 6.1 | 0.188 | 0.6 | 2 |
| loopback-ipc | off | 1kb | 100 | 10 | 22.912 | 105.493 | 124.718 | 128.060 | 914.7 | 13.2 | 13.2 | 1.172 | 2.6 | 2 |
| loopback-ipc | off | 1kb | 1000 | 1 | 270.723 | 713.438 | 1219.562 | 1268.913 | 717.5 | 48.8 | 48.8 | 1.429 | 2.6 | 2 |
| loopback-ipc | off | 64kb | 1 | 100 | 1.133 | 3.164 | 3.944 | 4.484 | 255.1 | 12.7 | 12.7 | 0.258 | 6.5 | 2 |
| loopback-ipc | off | 64kb | 100 | 5 | 18.270 | 117.363 | 144.359 | 166.118 | 744.5 | 43.8 | 49.1 | 1.094 | 32.1 | 2 |
| loopback-ipc | off | 64kb | 1000 | 1 | 194.970 | 452.187 | 859.611 | 891.701 | 778.7 | 112.6 | 133.1 | 2.125 | 64.1 | 2 |
| loopback-ipc | off | 1mb-lab | 1 | 5 | 0.939 | 18.110 | 19.044 | 19.044 | 39.1 | 10.7 | 14.9 | 0.063 | 5.1 | 2 |
| loopback-ipc | off | 1mb-lab | 100 | 1 | 18.193 | 616.730 | 1156.171 | 1204.748 | 80.5 | 110.7 | 115.2 | 1.711 | 100.1 | 2 |
| loopback-ipc | off | 1mb-lab | 1000 | 1 | 185.952 | 6337.945 | 11783.618 | 12265.498 | 80.7 | 1048.8 | 1052.8 | 17.211 | 1000.2 | 2 |
| loopback-tls | on | 1kb | 1 | 200 | 5.264 | 1.855 | 2.612 | 2.883 | 472.2 | 7.5 | 7.5 | 0.203 | 0.6 | 2 |
| loopback-tls | on | 1kb | 100 | 10 | 178.021 | 106.965 | 184.730 | 230.644 | 873.7 | 11.4 | 16.3 | 1.141 | 2.6 | 2 |
| loopback-tls | on | 1kb | 1000 | 1 | 1560.496 | 495.774 | 915.118 | 972.695 | 849.0 | 15.3 | 65.6 | 2.204 | 2.6 | 2 |
| loopback-tls | on | 64kb | 1 | 100 | 4.357 | 2.704 | 3.618 | 3.905 | 297.3 | 14.1 | 14.2 | 0.157 | 6.5 | 2 |
| loopback-tls | on | 64kb | 100 | 5 | 142.579 | 104.809 | 119.113 | 125.697 | 794.3 | 41.7 | 54.9 | 0.898 | 32.1 | 2 |
| loopback-tls | on | 64kb | 1000 | 1 | 1431.031 | 581.318 | 1002.030 | 1031.902 | 725.2 | 77.7 | 164.7 | 3.188 | 64.1 | 2 |
| ws | off | 1kb | 1 | 200 | 2.999 | 1.649 | 2.558 | 2.961 | 518.9 | 6.2 | 6.2 | 0.219 | 0.6 | 1 |
| ws | off | 1kb | 100 | 10 | 31.665 | 104.228 | 138.154 | 140.594 | 891.3 | 10.4 | 13.6 | 1.188 | 2.6 | 1 |
| ws | off | 1kb | 1000 | 1 | 305.914 | 483.492 | 880.159 | 909.887 | 928.0 | 16.6 | 51.3 | 1.609 | 2.6 | 1 |
| ws | off | 64kb | 1 | 100 | 2.441 | 3.352 | 4.098 | 4.845 | 240.1 | 12.7 | 12.7 | 0.281 | 6.5 | 1 |
| ws | off | 64kb | 100 | 5 | 34.349 | 121.156 | 138.881 | 140.083 | 712.6 | 40.9 | 53.8 | 1.109 | 32.1 | 1 |
| ws | off | 64kb | 1000 | 1 | 305.837 | 563.265 | 1030.113 | 1068.458 | 742.2 | 77.3 | 191.4 | 2.719 | 64.1 | 1 |
| wss | on | 1kb | 1 | 200 | 6.088 | 2.060 | 2.664 | 2.791 | 439.6 | 7.6 | 7.6 | 0.188 | 0.6 | 1 |
| wss | on | 1kb | 100 | 10 | 183.124 | 109.616 | 128.393 | 164.567 | 852.8 | 11.1 | 16.5 | 0.969 | 2.6 | 1 |
| wss | on | 1kb | 1000 | 1 | 1601.154 | 489.320 | 895.488 | 932.558 | 878.5 | 18.0 | 69.0 | 2.516 | 2.6 | 1 |
| wss | on | 64kb | 1 | 100 | 6.311 | 3.545 | 4.251 | 4.894 | 229.2 | 14.2 | 14.2 | 0.219 | 6.5 | 1 |
| wss | on | 64kb | 100 | 5 | 185.388 | 147.672 | 204.119 | 206.283 | 547.8 | 41.9 | 61.9 | 1.203 | 32.1 | 1 |
| wss | on | 64kb | 1000 | 1 | 1634.642 | 645.135 | 1229.900 | 1282.376 | 686.1 | 78.0 | 213.1 | 3.422 | 64.1 | 1 |

Loopback IPC rows use 2 process samples; TLS rows use 2 process samples for 1 KB and 64 KB; ws/wss rows use 1 process sample. The 1 MB-lab row is only present in the loopback-ipc evidence file and is reported separately below.

## 1 MB lab row (loopback IPC only)

| Binding | Conns | Ack p50 (ms) | Throughput (msg/s) | Server RSS (MiB) | Peak (MiB) | Samples |
|---|---:|---:|---:|---:|---:|---:|
| loopback-ipc | 1 | 18.110 | 39.1 | 10.7 | 14.9 | 2 |
| loopback-ipc | 100 | 616.730 | 80.5 | 110.7 | 115.2 | 2 |
| loopback-ipc | 1000 | 6337.945 | 80.7 | 1048.8 | 1052.8 | 2 |

The 1 MB lab row is the largest envelope body that fits the frozen 1 MiB frame; it is not a production sizing result. At 1000 concurrent connections it reached about 1.0 GiB peak working set because each connection can hold a near-1 MiB frame buffer; the 1 KB / 64 KB rows peak at 164.7 MiB (loopback TLS, 1000 connections) and at most 213.1 MiB for wss; the 1 MB lab row is the outlier.

## Not measured / not implemented

| Item | Status | Reason |
|---|---|---|
| Rust QUIC | NOT_IMPLEMENTED | No QUIC stack is wired; `quic://` fails closed. |
| Rust Windows named pipe | NOT_IMPLEMENTED | No named-pipe binding in the Rust slice. |
| Rust Unix socket | NOT_IMPLEMENTED | No AF_UNIX binding in the Rust slice. |
| Rust 1 MB × 1000 TLS/ws/wss | NOT_MEASURED | Only the loopback IPC lab row was run; not extrapolated. |
| TLS client certificate / mTLS | NOT_IMPLEMENTED | Server certificate only; the envelope SAK chain is the client identity proof. |

## Caveats

- Same host (Windows 10), test-only Ed25519/ECDSA material generated outside the repository, no production traffic.
- Ack RTT is client-observed send -> ack and includes one fsynced journal append on the Rust server.
- Server RSS/CPU are the child process WorkingSet64/TotalProcessorTime before and after the row.
- The Rust server uses rustls 0.23 with the pure-Rust RustCrypto provider (the host has no C compiler for ring); TLS throughput is therefore not a claim about a ring/aws-lc-rs build.
- `ws`/`wss` rows use one process sample; treat them as smoke-level numbers, not the 2-sample IPC/TLS medians.

## Evidence

Raw JSON files (outside the repository): `bench-rust-loopback-ipc.json`, `bench-rust-loopback-tls-1kb.json`, `bench-rust-loopback-tls-64kb.json`, `bench-rust-ws-1kb.json`, `bench-rust-ws-64kb.json`, `bench-rust-wss-1kb.json`, `bench-rust-wss-64kb.json` under `C:\Users\USER\.dsh\obs-local\evidence\mf-rust-transport-20261211\`.
