# Benchmark harness

**No full Broker benchmark exists yet.** Control-path and L2-local rounds are measured, and
P2 has a **local-transport** series: the round 2 historical bench (loopback 1/100/1000 and
named pipe 1/100, TLS off), the **round 3 WSS/TLS matrix** (loopback TLS off/on, `ws`,
`wss`, named pipe; 1/100/1000 connections; 1 KB/64 KB/1 MB-lab; server RSS/peak/CPU), and
the **WSL/Linux Unix-socket follow-up** (1/100 connections; 1 KB/64 KB; 1000 NOT_RUN).
QUIC, 1000 named-pipe connections, 1000 Unix connections and the Rust transport remain
unimplemented or unmeasured; those rows are explicit `NOT_IMPLEMENTED`/`NOT_RUN`/
`NOT_MEASURED`, not fabricated numbers.

## Round 1 (2026-12-11) — control path

- Profile: `bench/control-path.v0.json` — 5 process samples, 10 warmups + 100 measured
  requests per operation, same machine.
- Harness: `bench/harness.mjs` (Node, zero deps); it never touches mailbox/roles/credentials.
- Report: `bench/reports/20261211-round1.md`.
- Raw data + `MANIFEST.md`: external evidence
  `%USERPROFILE%\.dsh\obs-local\evidence\mail-fabric-p1-20261211\freeze-mf-1.0.0-toolchains\40-bench\`.
- Result shape: cold start, manifest/boundary control RTT p50/p95, shutdown, working set,
  binary size per implementation.
- **Not measured**: 1 KB/64 KB/1 MB message latency/throughput, connections, QUIC/WSS,
  ack/receipt state machine, dedup/kill-9 recovery, queue depth/age, CPU/GC, interop.
- **No default implementation is selected.** D2/D18 require the full matrix and owner
  review; control-path numbers must not be used to pick a winner.

## Round 2 (2026-12-11) — L2 local envelope verification

- Profile: `bench/l2-path.v0.json`; harness: `bench/l2-harness.mjs`.
- Report: `bench/reports/20261211-l2-round1.md`.
- Sizes: 1 KB / 64 KB / 1 MB-lab (under the 1 MiB control bound; 1 MB is lab-only per D17-A).
- Measures local Ed25519 verification p50/p95 and a 100-pipelined-control-request proxy.
- **NOT_IMPLEMENTED**: 1/100 network connections, QUIC, WSS, TLS, local IPC. No transport
  numbers are invented.
- No default implementation is selected; these are local verification latencies, not
  Broker throughput.

## Round 3 (2026-12-11) — loopback IPC transport, 1/100 connections

- Profile: `bench/transport-path.v0.json`; harness: `bench/transport-harness.mjs`.
- Report: `bench/reports/20261211-transport-round1.md`; raw JSON outside the repo.
- Binding: loopback TCP (`127.0.0.1`), TLS **off**; 3 process samples, 50 warmups, 1 KiB
  body; 1 connection × 200 messages and 100 connections × 10 messages.
- Measures connect+hello p50/p95, ack RTT p50/p95/p99, steady-state throughput, and checks
  the journal record count per sample.
- **NOT_IMPLEMENTED / not measured**: QUIC, WSS, TLS-on, Unix socket, named pipe, Rust
  transport, and 1000 connections. No numbers are assigned to those rows.
- Node client drives both the Node and Go servers (client held constant); this is not a
  Broker capacity result and selects no default implementation.

## Round 4 (2026-12-11) — local transports, 1/100/1000 + named pipe 1/100

- Profile: `bench/transport-path.v0.json`; harness: `bench/transport-harness.mjs`.
- Report: `bench/reports/20261211-transport-round2.md`; raw JSON outside the repo.
- Bindings: loopback TCP (`127.0.0.1`) at **1/100/1000** connections; Windows named pipe at
  **1/100**; TLS **off**; 3 process samples, 50 warmups, 1 KiB body (1/200, 100/10,
  1000/1 messages per connection).
- Measures connect+hello p50/p95, ack RTT p50/p95/p99, steady-state throughput, and checks
  the journal record count per sample.
- **NOT_IMPLEMENTED / not measured**: QUIC, WSS, TLS-on, the Unix-socket bench on this host
  (superseded by the Round 6 WSL/Linux run), Rust transport, and **1000 named-pipe
  connections** (Windows caps one pipe name at 255 concurrent instances). No numbers are
  assigned to those rows.
- Node client drives both the Node and Go servers (client held constant); this is not a
  Broker capacity result and selects no default implementation.

## Round 5 (2026-12-11) — WSS/TLS full matrix (round 3 transport)

- Profile: `bench/transport-matrix.v0.json`; harness: `bench/transport-matrix.mjs`.
- Report: `bench/reports/20261211-transport-round3.md`; raw JSON outside the repo.
- Bindings: loopback IPC TLS **off/on** (`tcp`/`tls`), WebSocket **TLS off/on** (`ws`/`wss`),
  Windows named pipe; 1/100/1000 connections; 1 KB / 64 KB / **1 MB-lab** bodies; 2 process
  samples (1 MB × 1000 connections: one lab sample).
- TLS uses a test CA + leaf generated in a temp dir; the Node client pins the CA. Node and
  Go servers implement the same trust rules (TLS 1.2 floor, hostname/IP check, no mTLS).
- Measures connect+hello p50/p95, ack RTT p50/p95/p99, throughput, server RSS/peak/private/
  CPU and journal bytes per row; checks journal record count per sample (streaming count,
  no file-size cutoff).
- Node is the constant client; Go-client acceptance over TLS/WSS is proven in L3, not timed.
- **Default recommendation: Go server** (non-lab medians: 572.1 vs 300.3 msg/s, ack p50
  146.0 vs 229.3 ms, RSS@1000 120.7 vs 229.1 MiB). Suggested cap: **1536 MiB** server RSS,
  **1000 soft / 2000 hard** connections, frozen 1 MiB frame, 10 s TLS handshake timeout.
- **NOT_IMPLEMENTED / not measured**: QUIC, Rust transport, 1000 named-pipe connections,
  mTLS; Unix socket is measured separately in Round 6 (1000 NOT_RUN).

## Round 6 (2026-12-11) — WSL/Linux Unix socket, 1/100 × 1 KB/64 KB

- Profile: `bench/transport-matrix.v0.json`; harness: `bench/transport-matrix.mjs`;
  report: `bench/reports/20261211-transport-wsl-unix.md`; raw JSON outside the repo.
- Binding: Unix socket under `/tmp` in WSL2 Ubuntu 24.04 (POSIX AF_UNIX), TLS off;
  **1/100** connections; **1 KB / 64 KB** bodies; 2 process samples; Node client held
  constant against both the Linux Node and Go servers.
- 8 measured rows; every sample's journal count matched (`220`, `1020`, `120`, `520`);
  **1000 connections NOT_RUN** (no number is invented).
- Focused medians: Go 325.4 msg/s / ack p50 127.280 ms; Node 239.6 msg/s / ack p50
  138.500 ms. This is a focused Unix subset, not a global default decision. Go-client
  timing is NOT_RUN; cross-client acceptance is in `docs/wsl-unix-interop-20261211.md`.
- Limits: WSL 4 vCPU/5.79 GiB, one machine, 2 samples; POSIX CPU time has 1 s resolution
  and peak/private memory is n/a; Windows AF_UNIX is Go↔Go only and is not bench-comparable.
  See `docs/wsl-unix-bench-20261211.md`.

## Planned full matrix (from ADR-002 §6)

- Message sizes: 1 KB / 64 KB / 1 MB (1 MB is lab-only; production default 64 KiB).
- Connections: 1 / 100 / 1000.
- Workloads: unicast, role fanout (1→10/100), ack, dedup, offline replay, 1 MB lab.
- Transports: local IPC, QUIC, WSS; TLS on/off only as a lab-only CPU control.
- Metrics: throughput, p50/p95/p99, CPU, RSS, startup, binary/image size, fsync/durability,
  kill -9 recovery, queue depth/age, GC/tail latency.
- Environment: same hardware/cgroup/kernel, Linux native + WSL + Windows, fixed versions,
  same TLS/signature parameters; environment fingerprint with the raw data.
- Method: ≥2 warmups, ≥5 measured runs, report median/p95/p99 and variance; fixed seed;
  reproducible scripts.
- Conclusion: per-environment recommendation, no overall winner; report reviewed by owner
  before freezing a default implementation or resource limits (D2/D18-A).

## How to run

```powershell
# Build the Go/Rust skeletons first (Node runs from PATH).
$env:PATH = 'C:\Program Files\Go\bin;C:\ProgramData\chocolatey\bin;' + $env:PATH
cd impl/go; go test ./...; go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker; cd ../..
cd impl/rust; cargo test; cargo build --release; cd ../..

# Round-1 control path; --out writes raw JSON (use an evidence dir outside the repo).
npm run bench:control
npm run bench:l2
npm run bench:transport
npm run bench:matrix
node bench/harness.mjs --impl all --out <evidence>/bench-round1.json --report <evidence>/bench-round1.md
node bench/l2-harness.mjs --impl all --out <evidence>/bench-l2-round1.json --report <evidence>/bench-l2-round1.md
node bench/transport-harness.mjs --impl all --out <evidence>/bench-transport-round2.json --report <evidence>/bench-transport-round2.md
node bench/transport-matrix.mjs --impl all --out <evidence>/bench-transport-matrix-round3.json --report <evidence>/bench-transport-round3.md

# WSL/Linux Unix socket (from the USER session; see docs/wsl-unix-bench-20261211.md for
# the GIT_DIR/GIT_WORK_TREE note when running from a Windows-path worktree):
MF_GO_BIN=<linux>/mf-broker node bench/transport-matrix.mjs \
  --impl all --binding unix-socket --size 1kb,64kb \
  --out <evidence>/bench-transport-matrix-wsl-unix.json \
  --report bench/reports/20261211-transport-wsl-unix.md \
  --raw-label bench-transport-matrix-wsl-unix.json
```

`transport-harness.mjs` also accepts `--binding all|loopback-ipc|named-pipe`;
`transport-matrix.mjs` accepts `--impl`, `--binding`, `--size` (comma-separated),
`--connections`, `--samples`, `--raw-label` and `--quick` for scoped reruns. On non-Windows
hosts the named-pipe binding is skipped (NOT_IMPLEMENTED, no numbers); on Windows the
Unix-socket binding is skipped (Node/libuv cannot AF_UNIX) and is measured on WSL/Linux
instead.

## P2 deliverables (local transport matrix done; WSS/TLS round 3)

- A message-path harness with adapters for the three `mf-impl` binaries; no protocol changes
  for measurement. (Loopback, named pipe, WSS/TLS and WSL/Linux Unix Node/Go measured;
  1000 Unix NOT_RUN; QUIC pending.)
- Raw JSONL/CSV + environment fingerprint + run manifest, stored outside the repository.
- Markdown report with quantiles/variance and per-environment recommendations.
- Resource-limit proposal (RSS/queue/connections/CPU) after data review.

## Gate

- No `bench/` number may be cited as a P1 result or as a default-implementation decision.
- Do not disable signature/TLS for a production profile just to get a better number.
- Benchmark evidence lives outside the repo; docs cite paths/hashes only.
