# Transport matrix — WSS/TLS + full round 3 (P2)

- **Captured**: 2026-12-11T08:39:59.981Z
- **Release**: `mf/1.0.0` (wire `mf/0`), profile `bench/transport-matrix.v0.json`
- **Commit**: `84d75de3629a76419417f3aa2b7b6559e3ae6cad` (`feat(transport): add WSS/TLS bindings and round 3 matrix`)
- **Freeze tag**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`
- **Matrix**: loopback IPC (TLS off/on), WebSocket (ws/wss), Windows named pipe; 1/100/1000 connections; 1 KB / 64 KB / 1 MB-lab bodies; 2 process samples (1 MB × 1000 connections: 1 lab sample). Follow-up: WSL/Linux Unix socket at 1/100 connections and 1 KB/64 KB, 2 samples, 1000 NOT_RUN.
- **Environment**: win32 10.0.19044 x64; Intel(R) Core(TM) Ultra 7 255H; 16 logical CPUs; 31.5 GiB RAM; Node v24.14.0.

## Measured

| Impl | Binding | TLS | Size | Conns | Msgs/conn | Connect p50 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) | Server RSS (MiB) | Peak RSS (MiB) | CPU (s) | Journal (MiB) | TLS proto |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| go | loopback-ipc | off | 1kb | 1 | 200 | 1.824 | 2.316 | 3.117 | 3.638 | 387.8 | 14.5 | 14.8 | 0.321 | 0.6 | off |
| go | loopback-ipc | off | 1kb | 100 | 10 | 23.630 | 135.608 | 166.190 | 168.690 | 719.0 | 21.1 | 21.3 | 1.586 | 2.6 | off |
| go | loopback-ipc | off | 1kb | 1000 | 1 | 227.714 | 567.847 | 990.284 | 1026.827 | 808.0 | 41.1 | 41.2 | 1.789 | 2.6 | off |
| go | loopback-ipc | off | 64kb | 1 | 100 | 1.133 | 3.843 | 5.341 | 7.260 | 211.2 | 26.8 | 26.8 | 0.297 | 6.5 | off |
| go | loopback-ipc | off | 64kb | 100 | 5 | 18.873 | 150.054 | 183.177 | 187.694 | 571.9 | 82.8 | 82.8 | 1.617 | 32.1 | off |
| go | loopback-ipc | off | 64kb | 1000 | 1 | 221.757 | 671.490 | 1038.643 | 1077.324 | 572.3 | 168.6 | 168.6 | 4.055 | 64.1 | off |
| go | loopback-ipc | off | 1mb-lab | 1 | 5 | 1.145 | 28.928 | 48.273 | 48.273 | 24.7 | 26.4 | 26.8 | 0.094 | 5.1 | off |
| go | loopback-ipc | off | 1mb-lab | 100 | 1 | 17.104 | 648.347 | 1224.086 | 1277.914 | 75.1 | 210.9 | 210.9 | 2.383 | 100.1 | off |
| go | loopback-ipc | off | 1mb-lab | 1000 | 1 | 219.022 | 7355.031 | 13264.937 | 13773.068 | 70.2 | 1608.0 | 1859.4 | 24.781 | 1000.2 | off |
| go | loopback-tls | on | 1kb | 1 | 200 | 7.106 | 2.329 | 3.310 | 3.867 | 392.0 | 15.4 | 15.7 | 0.352 | 0.6 | TLSv1.3 |
| go | loopback-tls | on | 1kb | 100 | 10 | 277.349 | 160.995 | 224.068 | 254.138 | 595.3 | 24.9 | 24.9 | 1.945 | 2.6 | TLSv1.3 |
| go | loopback-tls | on | 1kb | 1000 | 1 | 1893.758 | 602.214 | 1115.916 | 1166.142 | 712.5 | 61.1 | 61.3 | 2.852 | 2.6 | TLSv1.3 |
| go | loopback-tls | on | 64kb | 1 | 100 | 5.377 | 4.092 | 5.319 | 5.874 | 203.1 | 27.6 | 27.6 | 0.367 | 6.5 | TLSv1.3 |
| go | loopback-tls | on | 64kb | 100 | 5 | 208.690 | 138.240 | 161.749 | 163.397 | 597.4 | 92.6 | 92.6 | 1.929 | 32.1 | TLSv1.3 |
| go | loopback-tls | on | 64kb | 1000 | 1 | 2026.155 | 613.262 | 1093.840 | 1140.314 | 620.9 | 254.7 | 255.0 | 4.367 | 64.1 | TLSv1.3 |
| go | loopback-tls | on | 1mb-lab | 1 | 5 | 4.196 | 26.377 | 32.638 | 32.638 | 27.8 | 28.5 | 28.7 | 0.141 | 5.1 | TLSv1.3 |
| go | loopback-tls | on | 1mb-lab | 100 | 1 | 144.214 | 676.054 | 1303.302 | 1367.426 | 68.1 | 219.1 | 219.1 | 2.383 | 100.1 | TLSv1.3 |
| go | loopback-tls | on | 1mb-lab | 1000 | 1 | 1697.942 | 13808.553 | 20105.042 | 20665.797 | 48.0 | 1809.9 | 1809.9 | 25.375 | 1000.2 | TLSv1.3 |
| go | ws | off | 1kb | 1 | 200 | 2.259 | 2.173 | 3.098 | 3.610 | 405.1 | 14.4 | 14.8 | 0.250 | 0.6 | off |
| go | ws | off | 1kb | 100 | 10 | 39.471 | 136.341 | 152.091 | 155.250 | 717.3 | 23.0 | 23.0 | 1.696 | 2.6 | off |
| go | ws | off | 1kb | 1000 | 1 | 350.081 | 590.974 | 1089.344 | 1138.876 | 733.2 | 51.6 | 51.8 | 2.015 | 2.6 | off |
| go | ws | off | 64kb | 1 | 100 | 1.487 | 3.942 | 5.282 | 5.716 | 210.8 | 26.9 | 26.9 | 0.399 | 6.5 | off |
| go | ws | off | 64kb | 100 | 5 | 29.139 | 145.573 | 159.345 | 160.882 | 620.8 | 96.0 | 96.0 | 1.563 | 32.1 | off |
| go | ws | off | 64kb | 1000 | 1 | 367.232 | 795.668 | 1340.406 | 1382.377 | 525.4 | 309.1 | 309.4 | 4.296 | 64.1 | off |
| go | ws | off | 1mb-lab | 1 | 5 | 1.937 | 29.672 | 37.205 | 37.205 | 25.3 | 28.5 | 28.6 | 0.125 | 5.1 | off |
| go | ws | off | 1mb-lab | 100 | 1 | 29.964 | 849.680 | 1613.530 | 1690.687 | 55.8 | 385.1 | 385.1 | 2.680 | 100.1 | off |
| go | ws | off | 1mb-lab | 1000 | 1 | 513.329 | 9728.993 | 17660.231 | 18379.801 | 53.8 | 2682.4 | 2913.7 | 36.516 | 1000.2 | off |
| go | wss | on | 1kb | 1 | 200 | 8.800 | 2.688 | 3.760 | 4.207 | 327.9 | 15.2 | 15.8 | 0.289 | 0.6 | TLSv1.3 |
| go | wss | on | 1kb | 100 | 10 | 304.742 | 149.577 | 237.447 | 243.436 | 621.3 | 26.5 | 26.5 | 1.704 | 2.6 | TLSv1.3 |
| go | wss | on | 1kb | 1000 | 1 | 2618.494 | 741.615 | 1291.535 | 1343.479 | 606.9 | 72.7 | 72.9 | 3.101 | 2.6 | TLSv1.3 |
| go | wss | on | 64kb | 1 | 100 | 6.063 | 4.913 | 6.462 | 8.009 | 168.8 | 28.1 | 28.1 | 0.376 | 6.5 | TLSv1.3 |
| go | wss | on | 64kb | 100 | 5 | 194.936 | 146.438 | 194.234 | 199.822 | 548.7 | 107.3 | 107.3 | 1.804 | 32.1 | TLSv1.3 |
| go | wss | on | 64kb | 1000 | 1 | 1801.861 | 790.826 | 1445.462 | 1504.812 | 492.4 | 370.3 | 370.6 | 5.054 | 64.1 | TLSv1.3 |
| go | wss | on | 1mb-lab | 1 | 5 | 6.383 | 29.246 | 36.764 | 36.764 | 24.8 | 29.6 | 30.3 | 0.140 | 5.1 | TLSv1.3 |
| go | wss | on | 1mb-lab | 100 | 1 | 195.722 | 837.661 | 1603.843 | 1677.347 | 57.8 | 386.8 | 386.8 | 2.703 | 100.1 | TLSv1.3 |
| go | wss | on | 1mb-lab | 1000 | 1 | 2002.600 | 15541.849 | 23324.676 | 23960.107 | 41.0 | 2918.2 | 2918.3 | 35.641 | 1000.2 | TLSv1.3 |
| go | named-pipe | off | 1kb | 1 | 200 | 0.883 | 2.208 | 3.273 | 4.175 | 377.9 | 14.0 | 14.6 | 0.227 | 0.6 | off |
| go | named-pipe | off | 1kb | 100 | 10 | 42.370 | 150.782 | 173.582 | 176.760 | 643.9 | 23.2 | 23.5 | 1.515 | 2.6 | off |
| go | named-pipe | off | 64kb | 1 | 100 | 0.887 | 4.322 | 19.669 | 23.622 | 159.3 | 26.2 | 26.2 | 0.320 | 6.5 | off |
| go | named-pipe | off | 64kb | 100 | 5 | 65.993 | 152.454 | 183.309 | 186.438 | 582.6 | 84.7 | 84.7 | 1.554 | 32.1 | off |
| go | named-pipe | off | 1mb-lab | 1 | 5 | 0.774 | 25.456 | 28.776 | 28.776 | 28.5 | 26.4 | 26.6 | 0.117 | 5.1 | off |
| go | named-pipe | off | 1mb-lab | 100 | 1 | 60.264 | 640.170 | 1347.023 | 1397.385 | 69.8 | 207.5 | 207.5 | 2.172 | 100.1 | off |
| node | loopback-ipc | off | 1kb | 1 | 200 | 2.696 | 2.515 | 3.095 | 3.345 | 367.4 | 54.2 | 54.2 | 0.344 | 0.6 | off |
| node | loopback-ipc | off | 1kb | 100 | 10 | 21.748 | 228.938 | 287.787 | 294.087 | 419.7 | 70.2 | 70.2 | 1.602 | 2.6 | off |
| node | loopback-ipc | off | 1kb | 1000 | 1 | 218.392 | 1080.242 | 2033.342 | 2127.904 | 436.2 | 75.2 | 75.2 | 1.789 | 2.6 | off |
| node | loopback-ipc | off | 64kb | 1 | 100 | 2.850 | 4.377 | 5.786 | 6.351 | 193.9 | 89.3 | 89.9 | 0.360 | 6.5 | off |
| node | loopback-ipc | off | 64kb | 100 | 5 | 20.816 | 388.822 | 469.947 | 499.084 | 239.9 | 229.0 | 252.1 | 1.836 | 32.1 | off |
| node | loopback-ipc | off | 64kb | 1000 | 1 | 216.933 | 1437.901 | 2588.795 | 2668.695 | 276.4 | 344.2 | 344.2 | 3.398 | 64.1 | off |
| node | loopback-ipc | off | 1mb-lab | 1 | 5 | 2.606 | 60.967 | 98.689 | 98.689 | 13.9 | 226.2 | 234.8 | 0.367 | 5.1 | off |
| node | loopback-ipc | off | 1mb-lab | 100 | 1 | 18.529 | 2000.765 | 3736.569 | 3887.787 | 18.9 | 436.0 | 462.6 | 5.211 | 100.1 | off |
| node | loopback-ipc | off | 1mb-lab | 1000 | 1 | 225.669 | 18419.815 | 35223.322 | 36793.855 | 19.6 | 2232.2 | 2233.2 | 48.859 | 1000.2 | off |
| node | loopback-tls | on | 1kb | 1 | 200 | 5.016 | 2.737 | 3.212 | 9.415 | 324.3 | 56.1 | 56.1 | 0.328 | 0.6 | TLSv1.3 |
| node | loopback-tls | on | 1kb | 100 | 10 | 163.992 | 223.010 | 315.497 | 357.212 | 435.6 | 73.8 | 78.5 | 1.804 | 2.6 | TLSv1.3 |
| node | loopback-tls | on | 1kb | 1000 | 1 | 1685.428 | 1122.378 | 2003.224 | 2086.506 | 442.2 | 97.8 | 146.6 | 2.828 | 2.6 | TLSv1.3 |
| node | loopback-tls | on | 64kb | 1 | 100 | 5.428 | 4.568 | 5.991 | 8.588 | 179.9 | 91.4 | 92.0 | 0.336 | 6.5 | TLSv1.3 |
| node | loopback-tls | on | 64kb | 100 | 5 | 176.935 | 420.483 | 460.216 | 463.208 | 233.6 | 244.7 | 258.9 | 2.023 | 32.1 | TLSv1.3 |
| node | loopback-tls | on | 64kb | 1000 | 1 | 2298.381 | 1857.938 | 3377.113 | 3507.330 | 206.8 | 346.5 | 464.9 | 5.829 | 64.1 | TLSv1.3 |
| node | loopback-tls | on | 1mb-lab | 1 | 5 | 5.370 | 96.405 | 133.658 | 133.658 | 10.2 | 238.8 | 257.4 | 0.469 | 5.1 | TLSv1.3 |
| node | loopback-tls | on | 1mb-lab | 100 | 1 | 248.329 | 2968.806 | 5543.646 | 5779.758 | 13.3 | 412.5 | 471.2 | 7.985 | 100.1 | TLSv1.3 |
| node | loopback-tls | on | 1mb-lab | 1000 | 1 | 2502.904 | 24915.891 | 45995.918 | 46866.411 | 15.2 | 1942.4 | 2106.9 | 67.844 | 1000.2 | TLSv1.3 |
| node | ws | off | 1kb | 1 | 200 | 2.342 | 2.749 | 3.548 | 5.197 | 333.9 | 55.2 | 55.2 | 0.336 | 0.6 | off |
| node | ws | off | 1kb | 100 | 10 | 42.559 | 229.577 | 272.404 | 275.031 | 425.6 | 73.0 | 73.6 | 1.727 | 2.6 | off |
| node | ws | off | 1kb | 1000 | 1 | 341.611 | 965.928 | 1849.274 | 1926.190 | 476.8 | 102.8 | 104.7 | 1.961 | 2.6 | off |
| node | ws | off | 64kb | 1 | 100 | 1.960 | 4.454 | 6.008 | 11.529 | 156.8 | 91.2 | 92.0 | 0.414 | 6.5 | off |
| node | ws | off | 64kb | 100 | 5 | 40.299 | 423.071 | 482.805 | 487.696 | 229.9 | 257.3 | 259.3 | 2.008 | 32.1 | off |
| node | ws | off | 64kb | 1000 | 1 | 377.812 | 1710.258 | 2922.827 | 3034.985 | 232.2 | 418.2 | 418.2 | 4.313 | 64.1 | off |
| node | ws | off | 1mb-lab | 1 | 5 | 2.433 | 67.150 | 123.951 | 123.951 | 11.3 | 245.6 | 255.1 | 0.438 | 5.1 | off |
| node | ws | off | 1mb-lab | 100 | 1 | 32.517 | 2131.591 | 3915.602 | 4060.439 | 17.7 | 559.9 | 572.8 | 5.742 | 100.1 | off |
| node | ws | off | 1mb-lab | 1000 | 1 | 350.931 | 18104.974 | 31995.093 | 33152.163 | 20.2 | 3275.4 | 3292.9 | 49.047 | 1000.2 | off |
| node | wss | on | 1kb | 1 | 200 | 9.146 | 2.542 | 3.261 | 3.619 | 358.7 | 56.8 | 56.8 | 0.391 | 0.6 | TLSv1.3 |
| node | wss | on | 1kb | 100 | 10 | 221.892 | 203.898 | 264.567 | 277.074 | 474.9 | 77.0 | 81.3 | 1.633 | 2.6 | TLSv1.3 |
| node | wss | on | 1kb | 1000 | 1 | 1913.341 | 991.708 | 1907.787 | 1991.271 | 459.4 | 114.0 | 160.9 | 3.344 | 2.6 | TLSv1.3 |
| node | wss | on | 64kb | 1 | 100 | 5.733 | 5.309 | 7.039 | 7.966 | 158.9 | 93.9 | 94.5 | 0.438 | 6.5 | TLSv1.3 |
| node | wss | on | 64kb | 100 | 5 | 176.630 | 422.291 | 473.731 | 476.856 | 224.7 | 260.7 | 274.1 | 2.242 | 32.1 | TLSv1.3 |
| node | wss | on | 64kb | 1000 | 1 | 2063.111 | 1807.020 | 3380.233 | 3502.345 | 210.4 | 414.4 | 530.8 | 6.227 | 64.1 | TLSv1.3 |
| node | wss | on | 1mb-lab | 1 | 5 | 6.275 | 68.478 | 124.314 | 124.314 | 10.8 | 187.2 | 227.5 | 0.414 | 5.1 | TLSv1.3 |
| node | wss | on | 1mb-lab | 100 | 1 | 172.060 | 2779.006 | 5259.665 | 5462.053 | 14.0 | 539.5 | 590.7 | 7.360 | 100.1 | TLSv1.3 |
| node | wss | on | 1mb-lab | 1000 | 1 | 1701.312 | 23125.745 | 40443.943 | 41897.650 | 17.0 | 3165.5 | 3312.6 | 62.125 | 1000.2 | TLSv1.3 |
| node | named-pipe | off | 1kb | 1 | 200 | 1.088 | 2.146 | 3.014 | 4.667 | 379.6 | 53.7 | 53.7 | 0.320 | 0.6 | off |
| node | named-pipe | off | 1kb | 100 | 10 | 100.043 | 215.263 | 246.173 | 248.829 | 451.5 | 71.0 | 73.0 | 1.703 | 2.6 | off |
| node | named-pipe | off | 64kb | 1 | 100 | 1.033 | 4.175 | 5.998 | 6.787 | 196.7 | 88.6 | 89.0 | 0.336 | 6.5 | off |
| node | named-pipe | off | 64kb | 100 | 5 | 132.151 | 368.721 | 405.144 | 409.048 | 264.6 | 243.5 | 244.4 | 1.664 | 32.1 | off |
| node | named-pipe | off | 1mb-lab | 1 | 5 | 0.881 | 64.999 | 97.561 | 97.561 | 13.0 | 224.5 | 233.0 | 0.352 | 5.1 | off |
| node | named-pipe | off | 1mb-lab | 100 | 1 | 111.565 | 1760.914 | 3299.241 | 3411.768 | 20.8 | 424.9 | 444.5 | 4.758 | 100.1 | off |

Per-sample raw values and server baseline/after RSS/CPU are in the JSON; table values are medians across process samples. The 1 MB-lab rows are lab-only (a single sample at 1000 connections) and are excluded from the default recommendation and the RSS cap.

## WSL/Linux Unix socket follow-up (2026-12-11)

Focused matrix run on WSL2 Ubuntu 24.04 (Node v24.21.0; Go 1.27.5 linux/amd64), Node client
held constant, 2 process samples. 8/8 rows measured; every sample's journal count matched
(`220/1020/120/520`). **1000 connections are NOT_RUN.** Harness commit `1961439`; full
generated report `bench/reports/20261211-transport-wsl-unix.md`; summary and evidence in
`docs/wsl-unix-bench-20261211.md`.

| Impl | Binding | TLS | Size | Conns | Msgs/conn | Connect p50 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) | Server RSS (MiB) | Journal (MiB) |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| go | unix-socket | off | 1kb | 1 | 200 | 2.625 | 2.703 | 6.228 | 10.998 | 287.3 | 12.0 | 0.6 |
| go | unix-socket | off | 1kb | 100 | 10 | 9.213 | 249.786 | 371.235 | 392.356 | 368.6 | 16.2 | 2.6 |
| go | unix-socket | off | 64kb | 1 | 100 | 1.236 | 4.774 | 9.317 | 13.588 | 165.8 | 24.3 | 6.5 |
| go | unix-socket | off | 64kb | 100 | 5 | 6.925 | 254.700 | 324.459 | 342.742 | 363.4 | 79.3 | 32.1 |
| node | unix-socket | off | 1kb | 1 | 200 | 2.296 | 2.901 | 6.120 | 15.404 | 268.6 | 70.1 | 0.6 |
| node | unix-socket | off | 1kb | 100 | 10 | 20.735 | 272.771 | 415.312 | 442.498 | 334.4 | 87.9 | 2.6 |
| node | unix-socket | off | 64kb | 1 | 100 | 1.632 | 4.229 | 6.518 | 10.808 | 185.5 | 104.4 | 6.5 |
| node | unix-socket | off | 64kb | 100 | 5 | 19.006 | 448.636 | 635.198 | 772.312 | 210.6 | 265.2 | 32.1 |

Focused medians across the four non-lab rows: **Go 325.4 msg/s / ack p50 127.280 ms**;
**Node 239.6 msg/s / ack p50 138.500 ms**. This is a focused Unix-socket subset, not a
global default; the Node client is held constant and Go-client timing is NOT_RUN. POSIX CPU
time has 1 s resolution and peak/private memory is n/a; see the generated report for limits.

## Three-implementation coverage

| Impl | loopback / TLS | ws / wss | named pipe | Unix socket | QUIC | Measured rows | Resource row |
|---|---|---|---|---|---|---|---|
| Node | measured (TLS off/on) | measured (TLS off/on) | measured (win32) | measured on WSL/Linux (1/100, 1 KB/64 KB; 1000 NOT_RUN); NOT_MEASURED on win32 | NOT_IMPLEMENTED | 42 + 8 follow-up | present |
| Go | measured (TLS off/on) | measured (TLS off/on) | measured (win32) | measured on WSL/Linux (1/100, 1 KB/64 KB; 1000 NOT_RUN); NOT_MEASURED on win32 | NOT_IMPLEMENTED | 42 + 8 follow-up | present |
| Rust | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | 0 | NOT_IMPLEMENTED |

Rust is a status-only skeleton in this repo: it has no transport listener/client, so no
Rust throughput/RSS number exists and none is inferred. Node/Go use the same frozen frame,
admission and journal path; the measured difference is implementation/resource behavior.

## Not implemented / not measured

| Impl | Binding | Connections | Status | Reason |
|---|---|---|---|---|
| rust | all | all | NOT_IMPLEMENTED | Rust transport is a status-only skeleton (WSS/TLS are Node/Go only) |
| node/go | quic | all | NOT_IMPLEMENTED | No QUIC stack is wired; quic:// fails closed |
| node/go | named-pipe | 1000 | NOT_IMPLEMENTED | Windows caps one pipe name at 255 concurrent instances |
| node/go | unix-socket | 1000 | NOT_RUN | Focused WSL/Linux run measured 1/100 connections only; Windows AF_UNIX is Go↔Go and not bench-comparable |

## Default implementation recommendation

Measured servers (1 KB / 64 KB rows only; the 1 MB-lab rows are excluded from this choice): go (28 rows, median 572.1 msg/s, ack p50 146.0 ms, RSS@1000 120.7 MiB, 3.04 ms CPU/msg); node (28 rows, median 300.3 msg/s, ack p50 229.3 ms, RSS@1000 229.1 MiB, 3.34 ms CPU/msg).

**Recommended default: GO server** for the local transport slice, with the Node implementation kept as the reference/interop client. This recommendation is from the non-lab medians above only; the two implementations use the same frozen frame/admission/journal path and the same pinned CA semantics, so the choice is operational (throughput/RSS/CPU), not a protocol difference.

## Resource caps (suggested, not enforced by this slice)

- Server RSS cap: **1536 MiB** (2.5× the non-lab measured peak working set, rounded up to 256 MiB). Non-lab max peak: 530.8 MiB; max RSS at 1000 connections: 418.2 MiB. The 1 MB-lab rows alone reached 3312.6 MiB, so the cap is explicitly not sized from the lab extreme.
- Connections: **1000 soft / 2000 hard** per broker; 1000 was measured, not a capacity claim beyond it.
- Frame: **1048576 B** (frozen). One in-flight frame per connection (the hello/ack protocol is sequential); enforce a per-connection read buffer bound of one frame plus 4-byte header.
- TLS handshake timeout: **10 s**; cap concurrent handshakes separately from established connections.
- Journal: one fsynced line per accepted envelope; 1 MB-lab rows show the growth. Rotation/retention is **NOT_IMPLEMENTED** and is the prerequisite for a production disk cap.

## Scope and caveats

Same-host local transport with the mf/0 frame, hello handshake, Ed25519 envelope admission, ack and one-fsync dedup+spool journal. The Node client drives both servers so the server transport is compared; WSS/TLS use a test CA generated outside the repo and verified by both implementations. 1 MB rows use the largest envelope body that fits the frozen 1 MiB frame (lab, one process sample at 1000 connections).

- Single host (Windows, same machine), test-only Ed25519/ECDSA material, no production traffic.
- Ack RTT is client-observed send -> ack; it includes one fsynced journal append on the server.
- Server RSS is the child process WorkingSet64; CPU is TotalProcessorTime delta over the row.
- The client is held constant (Node) so servers are compared; cross-client acceptance is proven in L3, not timed here.
- 1 MB rows are lab runs: the body is sized to the frozen 1 MiB frame, not exactly 1,048,576 bytes.
- This is not a Broker capacity result and does not change the frozen protocol.

## Raw data

Raw JSON is written outside the repository; see the evidence directory for `bench-transport-matrix-round3.json` and its SHA256 in `MANIFEST.md`.

