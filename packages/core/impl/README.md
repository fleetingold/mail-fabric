# Implementations (frozen `mf/1.0.0`, P2 transport slice)

> **M3 path note (2026-12-12):** this tree now lives under `packages/core/`.
> Bare `impl/`, `conformance/` and `bench/` paths below are relative to
> `packages/core/` unless a command says otherwise.

| Impl | Status | Run | Build | Toolchain (current) |
|---|---|---|---|---|
| Node | runnable skeleton + local transports (TCP/TLS/ws/wss/pipe/unix); policy/1 observe layer; registry/grant/lease CLI | `node src/main.mjs conformance` | none | Node 24.14.0 (available) |
| Go | built skeleton + local transports (TCP/TLS/ws/wss/pipe/unix); policy/1 observe layer; registry/grant/lease CLI | `bin/mf-broker.exe conformance` | `go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker` and `go build -trimpath -o bin/mf-registry.exe ./cmd/mf-registry` | Go 1.27.5 (available) |
| Rust | built skeleton + local transports (TCP/TLS/ws/wss); policy/1 observe slice (strict v1 parse, R1-R4; `enforce`/transport NOT_IMPLEMENTED); registry/grant/lease CLI | `target/release/mf-broker.exe conformance`; `target/release/mf-registry.exe <op>` | `cargo build --release` | Rust 1.99.1 + serde/rustls (available) |

All three implement the same test-only control channel (`spec/control-v0.md`), the pure
boundary guard (`docs/realm-boundary-v0.md`), and the P2 L2 slice
(`l2.envelope.verify`, `l2.dedup.check`, `l2.spool.append/list`, `l2.transport.info`);
all three pass **33/33** L2 cases. All three implement the additive
**policy/1 observe layer** (`l2.policy.info`, `l2.policy.evaluate`; see
[`docs/policy-v1-observe-20261213.md`](../../../docs/policy-v1-observe-20261213.md)):
Rust (`impl/rust/src/policy.rs`) strictly parses `policy.v=1`, applies R1-R4 and answers
off/observe; Node and Go additionally implement `enforce`. Rust rejects `enforce` with
`E_UNSUPPORTED` and does not wire policy into the transport. Node, Go and Rust
implement the local **grant/lease/registry** store and management CLI
(`registry.json`, leases/epochs/fence, grants, tombstones, `--dry-run`); it is not wired
into the transport or the policy evaluator yet (no enforce, no wire grant authorization).
Node/Go and Rust share the same schema and CLI semantics; Rust is checked against a
fixed Node-generated fixture (27 commands, stdout and snapshot bytes identical).
See [`docs/registry-grant-lease-20261213.md`](../../../docs/registry-grant-lease-20261213.md)
and [`docs/rust-registry-grant-lease-20261213.md`](../../../docs/rust-registry-grant-lease-20261213.md).
Node and Go implement **loopback IPC, raw TLS, WebSocket
(ws/wss), the Windows named pipe and (Go) the Unix socket**; Rust implements **loopback IPC,
raw TLS, WebSocket ws/wss** (`docs/transport-v0.md`). Node/Go pass **162/162** L3 cases and
Rust has its own Node↔Rust/Go↔Rust interop suite (`impl/rust/tests/interop.mjs`). Rust named
pipe, Unix socket and QUIC are `NOT_IMPLEMENTED`, and the Rust sender outbox/receipt state
machine is not implemented. The production local API does not exist yet (fail-closed
skeleton). The frozen protocol release is `mf/1.0.0` (wire `mf/0`).

## Common rules

- TCP binds loopback only (`tcp://127.0.0.1:<port>`); wildcard/public binds are refused.
  The Windows named pipe uses `PIPE_REJECT_REMOTE_CLIENTS` and, in Node/Go, a protected DACL
  for the current user and LOCAL SYSTEM (Rust keeps the default DACL); Unix sockets are
  local filesystem sockets with a stale-socket check.
- TLS is server-authenticated only: server `--tls-cert/--tls-key`, client `--tls-ca` pinned
  root, hostname/IP verification, TLS 1.2 floor; no client certificate/mTLS. Rust has an
  opt-in QUIC spike (`quic://`, TLS 1.3, ALPN `mf/0`) compiled only with `--features quic`;
  the default build reports it `NOT_IMPLEMENTED` and needs no C toolchain. Node/Go QUIC
  remains `NOT_IMPLEMENTED` and fails closed. TLS over a pipe/Unix socket is refused. See
  [`docs/quic-spike-20261213.md`](../../../docs/quic-spike-20261213.md).
- No mailbox, `owner.json`, `roleOwners`, `.credentials.yaml`, DPAPI or key-store access.
  Test CA/leaf keys are generated into a temp dir, never committed.
- No message-body execution.
- `manifest` / `conformance` / transport CLI commands; unknown control operations return
  `E_UNSUPPORTED`.
- The control channel is test-only and must never be exposed in production.

## Build notes

- Windows paths use `.exe`; on Linux/macOS adjust the output name and the `run` path in
  `mf-impl.json`.
- Rust uses `serde`/`serde_json`/`ed25519-dalek`/`rustls`; the release build was run with
  Rust 1.99.1 and a committed `Cargo.lock`. A first build still needs crates.io access (or a
  vendored registry). TLS uses the pure-Rust RustCrypto provider because the GNU host has no
  C compiler; `impl/rust/.cargo/config.toml` selects getrandom's `windows_legacy` backend so
  the build needs no `dlltool`/assembler.
- Go and Rust were built and tested on 2026-12-11 with Go 1.27.5 / Rust 1.99.1; each passes
  the frozen L1 suite and the L2 slice. The binaries are build outputs and stay git-ignored.
- At the `mf/1.0.0` freeze itself the toolchains were absent; that historical evidence is
  preserved. Do not cite the freeze-time UNAVAILABLE result as the current state.
- P2 keeps all three skeletons buildable and L1/L2-green; Node is the reference behavior.

## Running

```powershell
# Node (runs)
node impl/node/src/main.mjs manifest
node impl/node/src/main.mjs conformance
node impl/node/src/main.mjs boundary-check --config <config.json>
node impl/node/src/main.mjs transport-status
node impl/node/src/main.mjs transport-serve --listen tcp://127.0.0.1:0 `
  --trust <trust.json> --state-dir <dir> --realm wsl-b
# Windows: --listen pipe://<name>   POSIX: --listen unix:///tmp/mf.sock
# TLS: --listen tls://127.0.0.1:0 --tls-cert <pem> --tls-key <pem>
# WSS: --listen wss://127.0.0.1:0/mf --tls-cert <pem> --tls-key <pem>
node impl/node/src/main.mjs transport-send --endpoint wss://127.0.0.1:<port>/mf `
  --envelope-file <file> --tls-ca <ca.pem>
node impl/node/src/main.mjs transport-deliver --endpoint <endpoint> `
  --envelope-file <file> --state-dir <dir> [--tls-ca <ca.pem>]
node impl/node/src/main.mjs transport-outbox --state-dir <dir>
node impl/node/src/main.mjs transport-receipt-apply --state-dir <dir> `
  --trust <trust.json> --receipt-file <file>

# Registry management CLI (Node/Go/Rust, test-only local state)
node impl/node/src/registry-cli.mjs init --state-dir <dir> --realm win-a
node impl/node/src/registry-cli.mjs lease-claim --state-dir <dir> --role main `
  --holder session-<uuid> --expected-epoch 0 --topics task,info [--dry-run]
node impl/node/src/registry-cli.mjs grant-create --state-dir <dir> --from-realm win-a `
  --to-realm wsl-b --from-role main --to-role ops --topics task `
  --valid-from <ts> --valid-until <ts> [--dry-run]
node impl/node/src/registry-cli.mjs grant-check --state-dir <dir> --grant-id <id> `
  --to-realm wsl-b --to-role ops --topic task
node impl/node/src/registry-cli.mjs report --state-dir <dir>
node impl/node/src/registry-cli.mjs maintain --state-dir <dir> [--apply]
# Rust: same ops/flags with target/release/mf-registry.exe

# Go
$env:PATH = 'C:\Program Files\Go\bin;' + $env:PATH
cd impl/go
go test ./...
go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker
bin/mf-broker.exe transport-status

# Rust
cd impl/rust
cargo test
cargo build --release
target/release/mf-broker.exe transport-status
target/release/mf-registry.exe init --state-dir <dir> --realm win-a
target/release/mf-broker.exe transport-serve --listen tls://127.0.0.1:0 `
  --trust <trust.json> --state-dir <dir> --tls-cert <pem> --tls-key <pem>
node impl/rust/tests/interop.mjs   # from packages/core
node impl/rust/tests/registry-parity.mjs   # from packages/core: Node<->Rust 27 steps
```

Then from `packages/core`:

```powershell
node conformance/bin/mf-conformance.mjs run --impl all --allow-unavailable
node conformance/l2/run-l2.mjs --impl all
node conformance/l3/run-l3.mjs
node bench/transport-harness.mjs --impl all
node bench/transport-matrix.mjs --impl all
```