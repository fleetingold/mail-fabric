# Implementations (frozen `mf/1.0.0`, P1 skeletons)

| Impl | Status | Run | Build | Toolchain (current) |
|---|---|---|---|---|
| Node | runnable skeleton | `node src/main.mjs conformance` | none | Node 24.14.0 (available) |
| Go | built skeleton | `bin/mf-broker.exe conformance` | `go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker` | Go 1.27.5 (available) |
| Rust | built skeleton | `target/release/mf-broker.exe conformance` | `cargo build --release` | Rust 1.99.1 + serde (available) |

All three implement the same test-only control channel (`spec/control-v0.md`) and the same
pure boundary guard (`docs/realm-boundary-v0.md`). The P2 L2 slice adds shared
`l2.envelope.verify`, `l2.dedup.check`, `l2.spool.append/list` and `l2.transport.info`
(Ed25519 over JCS, durable state under `MF_L2_STATE_DIR`); all three pass **33/33** cases.
There is still **no** transport, local IPC, store, key generation, cert/SAK chain or
role/federation behavior. The frozen protocol release is `mf/1.0.0` (wire `mf/0`).

## Common rules

- No network listener, no sockets, no outbound connections.
- No mailbox, `owner.json`, `roleOwners`, `.credentials.yaml` or key-store access.
- No message-body execution.
- `manifest` / `conformance` / `boundary-check` only; unknown operations return
  `E_UNSUPPORTED`.
- Control channel is test-only and must never be exposed in production.

## Build notes

- Windows paths use `.exe`; on Linux/macOS adjust the output name and the `run` path in
  `mf-impl.json`.
- Rust uses `serde`/`serde_json`; the release build was run with Rust 1.99.1 and a committed
  `Cargo.lock`. A first build still needs crates.io access (or a vendored registry).
- Go and Rust were built and tested on 2026-12-11 with Go 1.27.5 / Rust 1.99.1; each passes
  the frozen L1 suite. The binaries are build outputs and stay git-ignored.
- At the `mf/1.0.0` freeze itself the toolchains were absent; that historical evidence is
  preserved. Do not cite the freeze-time UNAVAILABLE result as the current state.
- P2: keep the Go/Rust skeletons buildable and L1-green in their own worktrees
  (`docs/worktrees.md`); the Node worktree implements full L2 behavior first.

## Running

```powershell
# Node (runs)
node impl/node/src/main.mjs manifest
node impl/node/src/main.mjs conformance
node impl/node/src/main.mjs boundary-check --config <config.json>

# Go (after installing Go)
cd impl/go
go test ./...
go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker
bin/mf-broker.exe manifest

# Rust (after installing Rust)
cd impl/rust
cargo test
cargo build --release
target/release/mf-broker.exe manifest
```

Then from the repository root:

```powershell
node conformance/bin/mf-conformance.mjs run --impl all --allow-unavailable
```
