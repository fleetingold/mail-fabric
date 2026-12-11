# Benchmark harness

**No full Broker benchmark exists yet.** Control-path and L2-local rounds are measured, and
P2 now has a **local-transport** round: loopback IPC at 1/100/1000 connections and a Windows
named pipe at 1/100 connections (TLS off). QUIC, WSS, TLS-on, the Unix-socket bench and 1000
named-pipe connections remain unimplemented or unmeasured; those rows are explicit
`NOT_IMPLEMENTED`/`NOT_MEASURED`, not fabricated numbers.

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
- **NOT_IMPLEMENTED / not measured**: QUIC, WSS, TLS-on, the Unix-socket bench on this host,
  Rust transport, and **1000 named-pipe connections** (Windows caps one pipe name at 255
  concurrent instances). No numbers are assigned to those rows.
- Node client drives both the Node and Go servers (client held constant); this is not a
  Broker capacity result and selects no default implementation.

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
node bench/harness.mjs --impl all --out <evidence>/bench-round1.json --report <evidence>/bench-round1.md
node bench/l2-harness.mjs --impl all --out <evidence>/bench-l2-round1.json --report <evidence>/bench-l2-round1.md
node bench/transport-harness.mjs --impl all --out <evidence>/bench-transport-round2.json --report <evidence>/bench-transport-round2.md
```

`transport-harness.mjs` also accepts `--binding all|loopback-ipc|named-pipe`; on non-Windows
hosts the named-pipe binding is skipped (NOT_IMPLEMENTED, no numbers).

## P2 deliverables (local transport round 2 done; full matrix not started)

- A message-path harness with adapters for the three `mf-impl` binaries; no protocol changes
  for measurement. (Loopback + named pipe Node/Go done; Unix Go↔Go done; QUIC/WSS pending.)
- Raw JSONL/CSV + environment fingerprint + run manifest, stored outside the repository.
- Markdown report with quantiles/variance and per-environment recommendations.
- Resource-limit proposal (RSS/queue/connections/CPU) after data review.

## Gate

- No `bench/` number may be cited as a P1 result or as a default-implementation decision.
- Do not disable signature/TLS for a production profile just to get a better number.
- Benchmark evidence lives outside the repo; docs cite paths/hashes only.
