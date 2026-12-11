# Implementations (frozen `mf/1.0.0`, P1 skeletons)

| Impl | Status | Run | Build | Toolchain at freeze |
|---|---|---|---|---|
| Node | runnable skeleton | `node src/main.mjs conformance` | none | Node 24.14.0 (available) |
| Go | source/build skeleton | `bin/mf-broker.exe conformance` | `go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker` | Go 1.22+ (**UNAVAILABLE**) |
| Rust | source/build skeleton | `target/release/mf-broker.exe conformance` | `cargo build --release` | Rust 1.75+ + serde (**UNAVAILABLE**) |

All three implement the same test-only control channel (`spec/control-v0.md`) and the same
pure boundary guard (`docs/realm-boundary-v0.md`). None implements network transport,
storage, key generation, dedup persistence or role/federation behavior. The frozen protocol
release is `mf/1.0.0` (wire `mf/0`); implementation stays P1 skeleton until P2.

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
- Rust uses `serde`/`serde_json`; a first build needs network access to fetch the crates
  (or a vendored registry). Do not claim a Rust build until it has actually been run.
- The Go/Rust sources were written but not compiled at the `mf/1.0.0` freeze because their
  toolchains are absent; `mf-conformance` reports them as `UNAVAILABLE`, never as PASS.
- P2: build and run the Go/Rust skeletons in their own worktrees (`docs/worktrees.md`); the
  Node worktree implements full L2 behavior first.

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
