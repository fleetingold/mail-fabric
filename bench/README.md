# Benchmark harness — P1 matrix skeleton only

**No benchmark numbers exist yet.** This directory only records the planned matrix from
ADR-002 §6. The protocol is frozen (`mf/1.0.0`), D2/D18-A are decided, and 1 MB stays
lab-only; numbers are still gated on all three implementations being buildable on the same
hardware. Producing numbers before that would be a fake result. A report is required before
owner review can freeze a default implementation or resource limits (D2/D18-A).

## Planned matrix (from ADR-002 §6)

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
  before freezing a default implementation or resource limits (D2/D18).

## P2 deliverables (not started)

- `bench/harness.mjs` (or an independent runner) with adapters for the three `mf-impl`
  binaries; no protocol changes for measurement.
- Raw JSONL/CSV + environment fingerprint + run manifest, stored outside the repository.
- Markdown report with quantiles/variance and per-environment recommendations.
- Resource-limit proposal (RSS/queue/connections/CPU) after data review.

## Gate

- No `bench/` numbers may be cited as P1 results.
- Do not disable signature/TLS for a production profile just to get a better number.
- Benchmark evidence lives outside the repo; docs cite paths/hashes only.
