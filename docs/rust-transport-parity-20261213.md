# Rust transport parity (round 5, 2026-12-13)

**Status**: implemented locally in worktree `mail-fabric-rust-parity`, branch
`feat/rust-transport-parity`, based on master `21a8bea`; implementation commit
`e48a44f`, follow-up POSIX state-dir mode fix `1aaacb9`. Not pushed.
Protocol untouched: `spec/` is unchanged, wire `mf/0`, release `mf/1.0.0`.

This slice closes the three Rust gaps recorded in §14 of `docs/transport-v0.md`:

1. Windows named-pipe binding (`pipe://<name>`);
2. POSIX Unix-socket binding (`unix://<absolute-path>`);
3. sender outbox and receipt state machine, including the Node/Go CLI surface.

QUIC and mTLS are deliberately out of this slice. A separate Rust-only, opt-in QUIC spike
(`--features quic`) landed later on `feat/quic-spike-20261213`
(`docs/quic-spike-20261213.md`); it does not change any result in this round-5 record, and the
default build still has no QUIC.

## 1. Binding implementation

| Binding | Platform | Implementation | Reuses |
|---|---|---|---|
| `pipe://<name>` | Windows | direct `kernel32` FFI: `CreateNamedPipeW`, `ConnectNamedPipe`, `CreateFileW`, `ReadFile`, `WriteFile`, `CloseHandle` | frame codec, hello, certificate/SAK admission, replay cache, one-fsync journal |
| `unix://<path>` | POSIX | `std::os::unix::net::{UnixListener, UnixStream}` | same as above |
| `tcp`/`tls`/`ws`/`wss` | all | unchanged round-4 code | same |

Code map: `packages/core/impl/rust/src/transport/`

- `pipe.rs` — byte-mode named pipe, `PIPE_REJECT_REMOTE_CLIENTS`, default process
  DACL, 64 KiB in/out buffers, 255 max instances, one pending instance in the accept
  loop, dial retry on `ERROR_PIPE_BUSY`/`ERROR_FILE_NOT_FOUND`.
- `unix.rs` — AF_UNIX listener/dialer; removes a stale path only when it is a socket,
  refuses a non-socket path, removes its own socket path on drop.
- `stream.rs` — `RawConn` dispatch; TLS/WebSocket remain TCP-only, pipe/unix carry the
  mf/0 frame stream directly. `Conn` binding/TLS facts are unchanged.
- `server.rs` — platform-aware `Listener` enum; ready line reports the actual
  `pipe://<name>` or `unix://<path>` endpoint.
- `protocol.rs` — endpoint grammar for `pipe://` and `unix://`; both fail closed on the
  other platform. `--tls` still refuses pipe/unix (`E_UNSUPPORTED`).
- `mod.rs` — platform-aware `transport-status`/`l2.transport.info` matrix. Named pipe is
  `IMPLEMENTED` on Windows only; Unix socket is `IMPLEMENTED` on POSIX only; QUIC remains
  a `NOT_IMPLEMENTED` skeleton.

Named-pipe scope limits are the same as Node/Go and are not hidden: synchronous
`ReadFile`/`WriteFile` cannot be cancelled by a deadline, so deadline methods are no-ops;
TLS is not layered over the pipe; the Windows 255-instance cap remains the reason 1000
connections is `NOT_IMPLEMENTED` in the bench.

## 2. Sender outbox and receipt state machine

`outbox.rs` and `receipt.rs` mirror the Node/Go documents and legal transition tables:

- `<state-dir>/outbox/<envelope-id>.json`; `<state-dir>/receipts/<msg-id>.json`;
- tmp-file + fsync + atomic rename, directory fsync on POSIX;
- envelope digest is `sha256:` over RFC 8785 JCS of the stored envelope;
- transitions: `pending → sending → accepted | duplicate | rejected`, plus
  `pending` on retryable transport errors and `timeout`/`expired` on deadlines;
- receipts: `accepted → delivered → consumed`, terminal failures, duplicate receipt ids
  are no-ops, backwards transitions and signature failures leave state untouched;
- `failed`/`rejected`/`expired`/`revoked` require a frozen `receipt_code`; `consumed`
  does not (the round-4 doc wording was corrected in `transport-v0.md`).

CLI parity: `transport-deliver`, `transport-outbox`, `transport-receipt-apply` and
`transport-receipt-state` now return the same JSON shapes and exit codes as Node/Go.
`E_IO` (client-side connection closed/read failure) is retryable, matching Node's
`E_INTERNAL` mapping and Go's raw-io classification; without that a lost ack after the
server's fsync would be recorded as a terminal rejection.

## 3. Interop evidence (Windows host)

Harness: `packages/core/impl/rust/tests/interop.mjs`.
Command (from repo root):

```powershell
node packages/core/impl/rust/tests/interop.mjs --out <evidence>/interop-windows.json
```

Result on 2026-12-13: **33/33 cases passed, 0 failed**. This is the round-4 suite
(20 cases) plus 13 round-5 cases:

| Case | Result |
|---|---|
| Node client → Rust server over named pipe | PASS (accepted + duplicate) |
| Go client → Rust server over named pipe | PASS (accepted + duplicate) |
| Rust client → Node server over named pipe | PASS (accepted) |
| Rust client → Go server over named pipe | PASS (accepted) |
| Rust outbox deliver accepted / idempotent resume | PASS (one journal record) |
| Rust outbox deliver rejected (`E_SIGNATURE`) | PASS (no journal record) |
| Rust outbox retry after `MF_TRANSPORT_CRASH_AFTER_APPEND=1` | PASS (pending → duplicate, one record) |
| Rust receipt accepted → delivered → consumed | PASS |
| Rust receipt duplicate no-op | PASS |
| Rust receipt terminal-backwards rejected, state unchanged | PASS |
| Rust receipt tampered signature rejected, state unchanged | PASS |
| `transport-status` platform matrix + outbox/receipts | PASS |
| Round-4 TCP/TLS/ws/wss, security, JCS, crash hooks | PASS (re-run) |

The interop JSON includes the Rust binary SHA256, git commit and per-case timing.
Raw evidence (outside the repo): `obs/evidence/mf-rust-parity-20261213/`.

## 4. Unix socket: compile vs runtime

WSL is unavailable to this process: `wsl.exe -l -v` returns
`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED` because the DSH session runs as SYSTEM. No user
session, service, distro or network share was restarted or connected to.

Compile evidence: the tree was type-checked against `x86_64-unknown-linux-gnu` with a
temporary rustup toolchain in `obs/toolchains/`:

```powershell
cargo check --release --target x86_64-unknown-linux-gnu --locked
# exit 0, Finished `release` profile
```

Runtime status: **NOT_RUN**. No Unix interop, throughput or RSS number is claimed. The
status matrix and bench harness report the Rust Unix row as `NOT_RUN` on Windows rather
than fabricating a value.

## 5. Bench status (Windows named pipe)

Focused run with the existing Node transport client driving the Rust server:

```powershell
node packages/core/bench/transport-matrix.mjs --impl rust --binding named-pipe `
  --size 1kb,64kb --connections all --out <evidence>/bench-rust-named-pipe.json `
  --report packages/core/bench/reports/20261213-rust-parity.md
```

Measured (2 process samples; medians):

| Size | Conns | Throughput (msg/s) | Ack p50 (ms) | Server RSS (MiB) | Peak RSS (MiB) |
|---|---:|---:|---:|---:|---:|
| 1 KB | 1 | 426.2 | 1.635 | 6.0 | 6.0 |
| 1 KB | 100 | 609.1 | 162.376 | 13.2 | 13.2 |
| 64 KB | 1 | 246.1 | 2.976 | 12.6 | 12.6 |
| 64 KB | 100 | 406.6 | 241.420 | 43.9 | 49.7 |

1000 named-pipe connections: `NOT_IMPLEMENTED` (Windows 255-instance cap).
Rust Unix socket: `NOT_RUN` (SYSTEM/WSL). QUIC: `NOT_IMPLEMENTED`.
The high 100-connection p50 is a real result of one thread per connection and sequential
request/ack; it is not extrapolated to a production sizing claim.

## 6. Build/test commands and results

| Command | Result |
|---|---|
| `cargo build --release` (`CARGO_INCREMENTAL=0`) | exit 0, 0 warnings |
| `cargo test --release` | 44 passed, 0 failed |
| `cargo check --release --target x86_64-unknown-linux-gnu --locked` | exit 0 |
| `go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker` | exit 0 |
| `go test ./...` | all packages ok |
| `node packages/core/impl/rust/tests/interop.mjs` | 33/33 passed |
| `node packages/core/conformance/l3/run-l3.mjs` | 184/184 passed; updated Rust status row |
| focused Rust named-pipe bench | 4 rows measured, 2 samples each |

Raw logs and JSON live outside the repo under
`obs/evidence/mf-rust-parity-20261213/`:
`cargo-build.log`, `cargo-test.log`, `cargo-check-linux.log`, `go-build.log`,
`go-test.log`, `interop-windows.json`/`.log`, `bench-rust-named-pipe.json`/`.log`,
`l3.json`, `l3-junit.xml`, `l3-evidence/`, `status-windows.json`.

## 7. Not done / limits

- QUIC: was `NOT_IMPLEMENTED` in this round-5 slice; a later Rust-only, opt-in spike
  (`--features quic`) is recorded in `docs/quic-spike-20261213.md` (Node/Go still
  `NOT_IMPLEMENTED`, default build still no QUIC).
- mTLS/client certificates: not implemented; TLS is server-authenticated only.
- Rust Unix-socket runtime interop and bench: `NOT_RUN` (SYSTEM/WSL); Linux-target
  type-check only.
- Named-pipe ACL hardening, client impersonation and overlapped I/O: not implemented;
  deadlines remain no-ops.
- Peer/topic/principal/role authorization, journal retention/rotation/compaction: not in
  this slice.
- No mailbox, role registry, credential/DPAPI/key-store access; no production
  deployment; no push.

## 8. Verification and rollback

Verification: re-run the commands in §6 on any Windows host with Go and Node; the
interop harness is self-contained and uses ephemeral test RIK/SAK and X.509 material.
Rollback: revert the branch/commits; `spec/` and Node/Go are untouched, so a revert
returns the tree to the round-4 Rust behavior (`pipe://`/`unix://` fail closed and the
four state-machine commands return `E_UNSUPPORTED`).
