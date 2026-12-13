# QUIC single-stream bench matrix (M3.2, 2026-12-14)

**Status: MEASURED on Windows, loopback, mTLS.** The matrix covers Go/Go,
Go→Rust, Rust→Go and Rust/Rust, bodies 1 KB and 64 KB, and 1 and 100
connections. Every one of the 64 row-samples (16 rows × 4 process samples)
completed with its journal count exact; **1000 connections are NOT_RUN** and no
1000-connection number or cap is derived. Node is not in the matrix (Node QUIC
stays removed), the wire protocol is unchanged, and nothing was pushed or
deployed.

- **Base**: master `0c904df` (contains the M3.1 mTLS slice `f3c51b7`).
- **Worktree/branch**: `<worktree: mail-fabric-m32-quic-bench>`,
  `feat/m32-quic-bench-20261214`; the implementation commit is the branch HEAD
  after this document. `spec/` and the transport protocol are untouched.
- **Harness**: `packages/core/impl/go/cmd/mf-quic-bench/` (matrix driver, Go
  bench client, bench-only fixtures and RSS sampler) and
  `packages/core/impl/rust/src/bin/mf-quic-bench.rs` (Rust bench client). The
  servers are the existing `mf-broker transport-serve` binaries; no new server
  path, frame, or journal behavior was added.
- **Raw result**: `$HOME/obs/evidence/m32-quic-bench-20261214/run-20261214-final/matrix.json`
  (SHA256 `A9F98C90359AB74DE83140673B07CBC055C47CAFFB58F6A118337BAABC87D774`).
- **Run log**: same directory, `matrix-run.log` (SHA256
  `8159E1D7A61E1AF6161F487B957A8A1C117350A755D813793696670C2107760D`).

## 1. Environment

| Item | Value |
|---|---|
| Host | Windows 10 Enterprise LTSC 10.0.19044, x64; Lenovo 83NC |
| CPU / RAM | Intel Core Ultra 7 255H, 16 cores / 16 logical CPUs; 32 GiB |
| Go | `go1.27.5 windows/amd64`; server and bench client built with `CGO_ENABLED=0` |
| Rust | `rustc 1.99.1`; `cargo 1.99.1`; Windows GNU target with MinGW `ring` toolchain |
| QUIC stacks | Go `quic-go v0.59.1`; Rust `quinn 0.11.12` (`--features quic`) |
| Protocol | `mf/0`, TLS 1.3 only, ALPN `mf/0`; mTLS = pinned client CA + client certificate |
| Client/server | One process per side; Go/Rust bench clients; existing `mf-broker` servers |
| State root | `C:\Windows\SystemTemp\mf-quic-bench-state` (transient journals, local NTFS) |
| Evidence root | `$HOME/obs/evidence/m32-quic-bench-20261214/` (outside the repository) |

Only this Windows host and loopback were exercised. No Linux, WSL, or
multi-host runtime is claimed.

## 2. Matrix and method

Rows: `{go→go, go→rust, rust→go, rust→rust} × {1 KB, 64 KB} × {1, 100 conns}`.
Each row is a fresh server process, a fresh journal state directory, and a fresh
set of pre-signed envelopes; 4 process samples per row. The pair order rotates
by sample so no pair always occupies the same position in the run.

| Body | Messages per connection (1 conn / 100 conns) | Warmup | Body bytes |
|---|---:|---:|---:|
| 1 KB | 200 / 10 | 20 (one extra connection, before measurement) | 1024 |
| 64 KB | 100 / 5 | 20 | 65536 |

Transport semantics per row:

- one QUIC connection per bench client, one client-opened bidirectional stream;
- sequential request → ack on each connection; the client measures send→ack per
  message;
- every envelope goes through the real Ed25519 admission, replay/dedup cache and
  one fsynced journal append before the ack; envelopes are signed before the
  timed loop, so signing is not in the measured interval;
- mTLS is on in both directions: the server passes `--tls-client-ca`, each
  client passes `--tls-client-cert`/`--tls-client-key`; the client pins the
  server CA with `--tls-ca`; no system trust store is used;
- `connect p50` is the QUIC handshake time only (the handshake gate is
  released before the timed load); throughput is measured after all requested
  connections are established, so connection setup is not folded into msg/s;
- `ack p50/p95/p99` use the same nearest-rank definition as the existing
  transport harness (`sorted[ceil(q*n)-1]`), computed over all messages of the
  row; row values are medians of the 4 process samples;
- RSS is sampled every 25 ms from the child PID with
  `GetProcessMemoryInfo` (working set); the table reports server RSS after the
  load, server peak, and client peak. Baseline server RSS is in the raw JSON;
- the journal is checked after every row: expected `20 + conns × msgs`,
  counted from `transport-journal*.jsonl`; any mismatch fails the row.

**Handshake gate.** 100 simultaneous handshakes were previously observed to
trip the Go server's accept path: two smoke attempts got
`CONNECTION_REFUSED (remote)` at connection 40 and 79. The Go QUIC listener's
`Accept` (`packages/core/impl/go/internal/transport/quic.go:136`) waits for the
client's `AcceptStream` before accepting the next connection, while quic-go
v0.59.1 queues at most 32 completed handshakes. The matrix therefore allows at
most 16 concurrent handshakes (`--connect-concurrency 16`); all 100 connections
are live before the timed load. This is a Go-server follow-up (accept
connections concurrently), not a protocol change, and 100 simultaneous
handshakes are **not** claimed as a supported row.

**Clock skew.** Envelope `issued_at` must be within the default 300 s clock-skew
window (`packages/core/impl/go/internal/transport/trust.go:18`,
`packages/core/impl/rust/src/transport/trust.rs:17`). A first 4-sample attempt
with one pre-generated pool was rejected at sample 4 (`E_CLOCK`; the client
surfaced the ack as `rejected`). The final harness regenerates the envelope pool
for every process sample, so every envelope is used within seconds of signing.

## 3. Results (medians of 4 process samples)

| Client→server | Size | Conns | Msgs/conn | Connect p50 (ms) | Ack p50 (ms) | Ack p95 (ms) | Ack p99 (ms) | Throughput (msg/s) | Body (MB/s) | Server RSS after (MiB) | Server RSS peak (MiB) | Client RSS peak (MiB) | Journal (records / MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| go→go | 1 KB | 1 | 200 | 5.78 | 2.25 | 16.02 | 18.59 | 243.1 | 0.25 | 19.0 | 19.0 | 17.2 | 220 / 0.56 |
| go→rust | 1 KB | 1 | 200 | 5.53 | 2.73 | 61.49 | 75.52 | 126.5 | 0.13 | 10.6 | 10.6 | 17.1 | 220 / 0.56 |
| rust→go | 1 KB | 1 | 200 | 5.51 | 2.91 | 15.75 | 20.05 | 207.8 | 0.21 | 19.1 | 19.1 | 9.5 | 220 / 0.56 |
| rust→rust | 1 KB | 1 | 200 | 6.05 | 2.59 | 18.11 | 30.79 | 213.6 | 0.22 | 10.7 | 10.7 | 9.5 | 220 / 0.56 |
| go→go | 1 KB | 100 | 10 | 10.08 | 196.13 | 363.24 | 518.23 | 435.6 | 0.45 | 43.6 | 43.6 | 44.1 | 1020 / 2.60 |
| go→rust | 1 KB | 100 | 10 | 47.50 | 190.23 | 445.90 | 521.67 | 454.2 | 0.47 | 23.2 | 26.1 | 41.8 | 1020 / 2.60 |
| rust→go | 1 KB | 100 | 10 | 11.84 | 186.91 | 342.19 | 350.19 | 470.1 | 0.48 | 42.5 | 42.5 | 53.4 | 1020 / 2.60 |
| rust→rust | 1 KB | 100 | 10 | 44.38 | 185.91 | 262.74 | 333.12 | 448.6 | 0.46 | 26.8 | 26.8 | 52.2 | 1020 / 2.60 |
| go→go | 64 KB | 1 | 100 | 5.34 | 5.82 | 15.50 | 22.43 | 136.5 | 8.95 | 47.3 | 47.3 | 31.5 | 120 / 7.69 |
| go→rust | 64 KB | 1 | 100 | 5.56 | 4.70 | 18.76 | 38.16 | 149.4 | 9.79 | 26.7 | 26.7 | 31.6 | 120 / 7.69 |
| rust→go | 64 KB | 1 | 100 | 5.67 | 4.98 | 14.96 | 20.07 | 159.8 | 10.48 | 47.4 | 47.4 | 24.2 | 120 / 7.69 |
| rust→rust | 64 KB | 1 | 100 | 5.08 | 3.84 | 14.02 | 19.47 | 194.0 | 12.71 | 26.7 | 26.7 | 23.9 | 120 / 7.69 |
| go→go | 64 KB | 100 | 5 | 8.00 | 272.96 | 578.68 | 606.98 | 290.8 | 19.06 | 158.3 | 158.3 | 124.2 | 520 / 33.32 |
| go→rust | 64 KB | 100 | 5 | 48.07 | 257.63 | 374.84 | 467.11 | 339.4 | 22.24 | 94.8 | 94.8 | 125.7 | 520 / 33.32 |
| rust→go | 64 KB | 100 | 5 | 12.20 | 281.53 | 359.95 | 365.25 | 309.6 | 20.29 | 155.6 | 155.6 | 134.9 | 520 / 33.32 |
| rust→rust | 64 KB | 100 | 5 | 46.13 | 249.61 | 442.27 | 532.55 | 291.5 | 19.10 | 96.6 | 96.6 | 134.6 | 520 / 33.32 |

Journal integrity: every sample of every row counted exactly `220`, `1020`,
`120` or `520` records, matching `warmup + connections × messages_per_connection`
(64/64 row-samples). All acks used for the measurements were `accepted`; no
duplicate, replay or rejected ack is included.

What the table supports:

- **1 KB, 1 connection**: 126.5–243.1 msg/s, ack p50 2.25–2.91 ms; the absolute
  difference between pairs is within the run-to-run variance below.
- **1 KB, 100 connections**: 435.6–470.1 msg/s, ack p50 185.9–196.1 ms, server
  RSS 23.2–43.6 MiB, journal 2.60 MiB.
- **64 KB, 1 connection**: 136.5–194.0 msg/s, 8.95–12.71 MB/s body throughput,
  ack p50 3.84–5.82 ms; server RSS 26.7–47.4 MiB.
- **64 KB, 100 connections**: 290.8–339.4 msg/s, 19.06–22.24 MB/s, ack p50
  249.6–281.5 ms; server RSS 94.8–158.3 MiB, journal 33.32 MiB.
- The 100-connection ack p50 is queueing, not per-message protocol cost: 100
  clients share one journal lock and one fsync per accepted envelope. It is
  expected to be one to two orders of magnitude above the 1-connection p50.
- Rust server RSS is lower than Go server RSS on the 1 KB rows (10.6–26.8 MiB
  vs 19.0–43.6 MiB after load); on 64 KB/100 it is about 95–97 MiB vs
  155–158 MiB. At 100 connections the Rust client peaks at 52.2–53.4 MiB on
  1 KB (Go 41.8–44.1) and 134.6–134.9 MiB on 64 KB (Go 124.2–125.7); the Rust
  client creates one QUIC runtime per connection. These are runtime/resource
  observations, not a protocol or correctness difference.

## 4. Sample variance

The host is a shared Windows workstation; the journal fsync tail, not QUIC
crypto, dominates the spread. Sample 3 of the final run hit a host I/O stall and
is the low end of most 100-connection ranges; samples 1, 2 and 4 were
consistently faster. The table below is the observed per-sample range, not a
confidence interval.

| Client→server | Size | Conns | Throughput range (msg/s) | Ack p50 range (ms) |
|---|---:|---:|---:|---:|
| go→go | 1 KB | 1 | 189.5–279.1 | 2.11–3.00 |
| go→rust | 1 KB | 1 | 61.3–265.7 | 2.30–3.00 |
| rust→go | 1 KB | 1 | 32.4–303.5 | 2.23–3.25 |
| rust→rust | 1 KB | 1 | 100.3–269.6 | 2.32–3.42 |
| go→go | 1 KB | 100 | 160.9–480.7 | 190.90–523.43 |
| go→rust | 1 KB | 100 | 148.1–506.7 | 184.45–639.56 |
| rust→go | 1 KB | 100 | 108.6–506.8 | 186.15–818.38 |
| rust→rust | 1 KB | 100 | 146.7–462.7 | 168.46–585.15 |
| go→go | 64 KB | 1 | 31.4–162.2 | 5.09–6.00 |
| go→rust | 64 KB | 1 | 62.7–198.9 | 4.03–5.48 |
| rust→go | 64 KB | 1 | 68.4–179.6 | 4.41–5.24 |
| rust→rust | 64 KB | 1 | 73.3–207.7 | 3.78–4.42 |
| go→go | 64 KB | 100 | 81.9–365.9 | 254.00–1171.40 |
| go→rust | 64 KB | 100 | 78.5–357.6 | 250.55–1021.78 |
| rust→go | 64 KB | 100 | 73.1–325.1 | 258.23–1165.72 |
| rust→rust | 64 KB | 100 | 34.4–300.7 | 217.54–2381.94 |

Consequences:

- Use the medians for a within-run comparison and the ranges as the honest
  uncertainty; do not treat any single sample as a capacity number.
- A second, earlier 2-sample run in the same worktree
  (`$HOME/obs/evidence/m32-quic-bench-20261214/run-20261214/`) measured a
  different mix (for example go→go/1 KB/1 at 251.2 and 88.4 msg/s); it is kept
  as raw evidence but does not back the tables.
- The final run's own sample 2 and 4 show all four 100-connection 1 KB rows at
  444–507 msg/s, while sample 3 shows 109–161 msg/s. The difference is the
  host's fsync window, not a change in the protocol path.

## 5. Limits and non-claims

- **1000 connections: NOT_RUN** (Windows connection-cap / M3.2 Windows scope).
  The matrix measures 1 and 100 only; no 1000-connection throughput, RSS or cap
  is derived, and no Linux or multi-host extrapolation is made.
- One client-opened stream per connection, sequential sends; no multiplexing,
  0-RTT, connection migration, QUIC datagrams, outbox delivery or multiple
  streams. The single-stream result is not a capacity result.
- mTLS is channel authentication. It does not replace the envelope
  certificate/SAK identity proof, and the matrix does not measure a
  no-mTLS baseline.
- All numbers are loopback on one Windows host. The client and server share the
  same CPU, page cache and NVMe device, so RSS and throughput are not
  independent process costs.
- The 100-connection handshake gate is part of the method, not a protocol
  promise: 100 simultaneous handshakes to the Go server are not claimed.
- The Go `TestMTLS` test is **intermittently failing at this base**: 3/20
  failures in a dedicated one-test stress loop (`mtls_test.go:231`: the TLS
  `no-cert` handshake sometimes reports `EOF` instead of a certificate
  rejection); a subsequent 10-run loop passed. The transport code is identical
  to base `0c904df` (`git diff` over the Go/Rust transport trees is empty), so
  this is a pre-existing M3.1 test/error-classification flake, not caused or
  fixed by this bench slice. It is flagged for an M3.1 follow-up; it does not
  affect the QUIC matrix rows, which run against the real CLI binaries.
- Node is not part of the matrix. Node QUIC remains removed; the harness is
  Go/Rust only.
- No production service, port, database, mailbox, DSH session or credential was
  touched. No push and no live deployment.

## 6. Verification

Run on 2026-12-14 after the matrix:

| Check | Result |
|---|---|
| Matrix rows | 16 rows × 4 samples = **64/64 `ok`**; 0 failed |
| Journal counts | exact in every sample: 220, 1020, 120, 520 |
| `go test ./...` | PASS on rerun; `TestMTLS` is intermittently flaky at base (3/20 one-test runs failed; transport tree unchanged) |
| `go vet ./...` | exit 0 |
| `cargo test --locked --features quic` | 119 lib + 46 integration tests passed, 0 failed |
| `cargo test --locked` (default) | 116 lib + 46 integration tests passed, 0 failed |

Binary anchors used by the run (recorded in `matrix.json`):

- Go server `packages/core/impl/go/bin/mf-broker.exe`,
  `sha256:21c4ac7a91c7f8cc5ee1c48caf2b69e210d1c9d338610fcef8b6626aa90bfeb0`
- Go bench client `packages/core/impl/go/bin/mf-quic-bench.exe`,
  `sha256:61198ce89959b21911c0a818452e2fc978b3cd981a86f1ce459cc7cecdb3783b`
- Rust server `packages/core/impl/rust/target/quic-cc/release/mf-broker.exe`,
  `sha256:665a6dd80cbf06787c179ae7395873784a22e928a4cc92e1fd06eec0880e32f7`
- Rust bench client
  `packages/core/impl/rust/target/quic-cc/release/mf-quic-bench.exe`,
  `sha256:7224826d20694cf0b9ece052751d41661121fc36a392f1cd32258d31f46fa8b9`

## 7. Reproduce

```powershell
# Go server and bench client, from packages/core/impl/go
$env:CGO_ENABLED = "0"
go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker
go build -trimpath -o bin/mf-quic-bench.exe ./cmd/mf-quic-bench
go vet ./...

# Rust server and bench client (Windows GNU; MinGW on PATH for ring)
cd ..\rust
$env:PATH = "$HOME/obs/toolchains/mingw-16.2.0/mingw64/bin;$env:PATH"
cargo build --release --locked --features quic --target-dir target/quic-cc `
  --bin mf-broker --bin mf-quic-bench

# Matrix, back in packages/core/impl/go
cd ..\go
.\bin\mf-quic-bench.exe matrix `
  --go-server .\bin\mf-broker.exe `
  --go-client .\bin\mf-quic-bench.exe `
  --rust-server ..\rust\target\quic-cc\release\mf-broker.exe `
  --rust-client ..\rust\target\quic-cc\release\mf-quic-bench.exe `
  --evidence <evidence-root> --out <evidence-root>\matrix.json --samples 4
```

- The driver generates the trust file, server/client mTLS material and the
  signed envelope pools into `<evidence-root>/world` and `<evidence-root>/pools`;
  all keys are ephemeral and outside the repository.
- Journal state goes to `%TEMP%\mf-quic-bench-state` by default and is removed
  after a successful run; `--state-root` selects another local directory.
- `--filter go-go/1kb/1 --samples 1` is a one-row smoke; a filtered row still
  requires the four binary paths because the driver validates them up front.
- `--samples 4` takes roughly 5–6 minutes on this host; the per-sample envelope
  pools are regenerated to stay inside the 300 s clock-skew window.
- Success condition: exit 0, 64 `ok` rows, exact journal counts, and no
  `FAIL` lines.

## 8. Rollback

The branch is local only. Remove the worktree and branch to restore the base
tree; no pushed history, service, database, port or mailbox data is involved.

```powershell
git worktree remove C:\Users\USER\source\repos\mail-fabric-m32-quic-bench
git branch -D feat/m32-quic-bench-20261214
```

## 9. Evidence

Outside the repository, under
`$HOME/obs/evidence/m32-quic-bench-20261214/run-20261214-final/`:

- `matrix.json` — 64 row-samples, summary medians, environment, binary hashes
  (SHA256 `A9F98C90359AB74DE83140673B07CBC055C47CAFFB58F6A118337BAABC87D774`);
- `matrix-run.log` — driver stdout for the run (SHA256
  `8159E1D7A61E1AF6161F487B957A8A1C117350A755D813793696670C2107760D`);
- `matrix.md` — generated table (SHA256
  `D4D225F7C20A1567DE29DD0EC90BB362FAE9FCBAFC1220909F8DD66324A61F97`);
- `client/` — 64 per-row client JSON files with raw connect/ack latencies;
- `logs/` — 64 server logs and 64 client logs;
- `pools/` — the four per-sample envelope pools;
- `world/` — ephemeral test trust and TLS material.

The same evidence root also contains earlier smoke, 2-sample and failed
clock-skew runs (`smoke*`, `run-20261214`, `run-20261214-4s`); only
`run-20261214-final` backs the tables in this document. Earlier smoke
directories are not all retained; none of their numbers are used here.
