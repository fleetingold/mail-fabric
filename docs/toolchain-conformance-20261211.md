# Post-freeze toolchain conformance and bench round 1

- **Date**: 2026-12-11 (Asia/Shanghai), after the `mf/1.0.0` freeze.
- **Freeze tag**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`.
- **Toolchain run HEAD**: `6baab9e0204386d961776ee569b54109f83ee543`
  (`test(conformance): build Go/Rust and add control-path bench`).
- **Release manifest**: unchanged SHA256
  `2ee04aec1ebf9e6a37281b2d113548773af279a54546708f1bbbb7a7b4a851f0`; `npm run verify:freeze`
  still passes, so no spec drift after the freeze.
- **Evidence**:
  `C:\Users\USER\.dsh\obs-local\evidence\mail-fabric-p1-20261211\freeze-mf-1.0.0-toolchains\`
  (`MANIFEST.md`, build/test logs, per-impl conformance run JSON/JUnit/transcripts, bench
  JSON/report, negative tamper check, git/tag facts).
- **Boundary**: no mailbox/role/credential access, no production, no service, no push.

## Toolchains

| Tool | Version / path | Status |
|---|---|---|
| Node | v24.14.0 / npm 11.9.0 | available |
| Go | go1.27.5 windows/amd64, `C:\Program Files\Go\bin\go.exe` | available |
| Rust | rustc 1.99.1 (2026-10-13), `C:\ProgramData\chocolatey\bin\rustc.exe` | available |
| Cargo | cargo 1.99.1 (2026-08-27), `C:\ProgramData\chocolatey\bin\cargo.exe` | available |

The current process PATH may not contain the Go/Chocolatey directories; the evidence script
prepends them for its own run. No UNAVAILABLE claim is made for Go/Rust in this run.

## Build and test

| Check | Result |
|---|---|
| `go test ./...` (`impl/go`) | **pass** (boundary + manifest packages) |
| `go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker` | **exit 0** |
| `cargo test` (`impl/rust`) | **3 passed, 0 failed** |
| `cargo build --release` | **exit 0**; `Cargo.lock` committed |

Binaries are build outputs and stay git-ignored (`impl/go/bin/`, `impl/rust/target/`).

## Same frozen conformance suite

Commands (from the repo root, with the toolchains on PATH):

```powershell
node conformance/bin/mf-conformance.mjs run --impl node
node conformance/bin/mf-conformance.mjs run --impl go
node conformance/bin/mf-conformance.mjs run --impl rust
node conformance/bin/mf-conformance.mjs run --impl all
```

| Run | Result |
|---|---|
| Node L1 | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| Go L1 | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| Rust L1 | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| All (strict, no `--allow-unavailable`) | **213 pass, 0 fail, 9 skipped, 0 unavailable** |

The 9 skips are the explicit L2/L3/bench `PENDING` scenarios; they are not green claims.
This run does not prove L2 behavior, interop, message transport, store or dedup.

## Bench round 1 — control path only

Profile: `bench/control-path.v0.json`; harness: `bench/harness.mjs`; report:
`bench/reports/20261211-round1.md`. 5 process samples, 10 warmups + 100 measured requests per
operation, same machine. It measures only the test-only control channel.

| Impl | Cold start median (ms) | manifest p50/p95 (ms) | boundary p50/p95 (ms) | Shutdown median (ms) | Working set median (MB) | Binary bytes |
|---|---:|---:|---:|---:|---:|---:|
| Go | 201.129 | 0.123 / 0.265 | 0.164 / 0.279 | 2.168 | 6.8 | 4,556,288 |
| Node | 82.816 | 0.167 / 0.292 | 0.220 / 0.358 | 29.622 | 43.9 | n/a (runtime) |
| Rust | 30.512 | 0.114 / 0.180 | 0.140 / 0.222 | 1.744 | 4.0 | 1,637,063 |

These are **control-path** numbers, not Broker throughput. Message sizes, connections,
QUIC/WSS, ack/receipt, dedup persistence, kill -9 recovery, queue depth and CPU/GC are
explicitly **not measured** because the P1 skeletons do not implement them. No default
implementation is selected; D2/D18-A require the full matrix and owner review.

## Not claimed

- Full L2 (only the scoped Ed25519/dedup/spool slice is green; see
  `docs/l2-conformance-20261211.md`), L3 interop, local realm, Windows client, message
  transport/store.
- Bench numbers beyond the control path; no capacity or default-implementation conclusion.
- Production readiness or any push.

## Re-run

```powershell
pwsh -NoProfile -File scripts/freeze-evidence.ps1 `
  -EvidenceDir "$env:USERPROFILE\.dsh\obs-local\evidence\mail-fabric-p1-20261211\freeze-mf-1.0.0-toolchains-r2"
```

The evidence script refuses to overwrite an existing `MANIFEST.md`; choose a new directory
for a re-run. The old pre-freeze and freeze-time evidence directories are preserved.

## Follow-up (same day)

The P2 L2 slice at `f7ffa8b` adds Ed25519 verify, durable dedup/spool and an L2-local bench:
**33/33** shared cases, L1 still 213/0/9/0, unit tests 19/19. Transport/local IPC remains
`NOT_IMPLEMENTED`. See `docs/l2-conformance-20261211.md` and
`bench/reports/20261211-l2-round1.md`.
