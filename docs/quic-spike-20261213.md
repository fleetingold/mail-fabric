# Rust QUIC spike (2026-12-13)

**Status**: implemented locally in worktree `mail-fabric-quic-spike`, branch
`feat/quic-spike-20261213`, based on master `37ad3d8`; implementation commit
`f266714` (not pushed). This is a Rust-only spike: Node and Go remain
`NOT_IMPLEMENTED` for QUIC and no cross-implementation QUIC interop is claimed.
`spec/` is untouched; the wire protocol remains `mf/0` and the release remains
`mf/1.0.0`.

## 1. Scope

The spike adds a `quic://127.0.0.1:<port>` binding built on quinn 0.11 and
rustls 0.23. One client-opened bidirectional QUIC stream carries the unchanged
length-prefixed `mf/0` frame stream, so the existing frame codec, hello
negotiation, certificate/SAK admission, replay cache and one-fsync journal are
reused as-is.

Implemented:

- `transport-serve --listen quic://127.0.0.1:0 --tls-cert ... --tls-key ...`
  (and a fixed loopback port);
- `transport-send --endpoint quic://... --tls-ca ...` through the existing
  `Client`/hello path;
- TLS 1.3 only, ALPN `mf/0`, client-side pinned-CA server verification;
- recorded peer leaf fingerprint in the transport facts;
- `transport-status` / `l2.transport.info` report Rust QUIC
  `IMPLEMENTED`, while Node/Go remain `NOT_IMPLEMENTED`.

Not in this slice:

- Node/Go QUIC implementations or any Rust↔Node/Rust↔Go QUIC interop;
- 0-RTT, connection migration, QUIC datagrams, multiple concurrent streams per
  connection, or stream multiplexing;
- mTLS/client certificates over QUIC;
- throughput/RSS/connection-count benchmarks, Linux runtime execution, or L3
  QUIC conformance rows for Rust;
- an outbox/delivery test over QUIC (the sender `transport-send` path and the
  server journal are exercised; `transport-deliver` is not).

## 2. Binding and dependencies

| Item | Value |
|---|---|
| Endpoint | `quic://127.0.0.1:<port>` (loopback only, same grammar/refusal as tcp/tls) |
| QUIC stack | quinn 0.11.12, quinn-proto 0.11.19 |
| TLS | rustls 0.23.48, TLS 1.3 only, ALPN `mf/0` |
| QUIC crypto provider | rustls `ring` provider (ring 0.17.14) |
| Runtime | tokio 1.54.2 (multi-thread, 2 workers) |
| Stream mapping | one bidirectional stream per QUIC connection; bytes are mf/0 frames |
| Server auth | certificate + private key files (`--tls-cert`/`--tls-key`) |
| Client auth | none; client pins one CA file (`--tls-ca`) and verifies the server name |
| Plaintext | refused: server requires cert/key, client requires `--tls-ca`; there is no opt-out |

The TCP TLS path still uses the pure-Rust `rustls-rustcrypto` provider; the QUIC
binding selects the ring provider only for its TLS 1.3 QUIC cipher-suite hooks.
This means the Windows GNU build now needs a C toolchain for `ring` (see §4).

Code map (`packages/core/impl/rust/src/transport/`):

- `quic.rs` — quinn endpoint/client, sync `Read`/`Write` adapter over one
  bidirectional stream, connection facts, single-connection accept loop:
  `connection_facts` (`quic.rs:55`), `QuicListener` (`quic.rs:188`),
  `connect` (`quic.rs:247`).
- `tls.rs` — QUIC TLS 1.3 server/client configs and ALPN:
  `load_quic_server_material` (`tls.rs:257`),
  `load_quic_client_material` (`tls.rs:298`),
  `QUIC_ALPN` (`tls.rs:30`).
- `protocol.rs` — `quic://` grammar, canonical endpoint, TLS-upgrade no-op:
  `parse_endpoint` (`protocol.rs:216`), `parse_tcp` (`protocol.rs:262`).
- `stream.rs` — `RawConn::Quic` and the QUIC branch in `connect_conn`
  (`stream.rs:317`, `stream.rs:420`).
- `server.rs` — QUIC listener binding and server material wiring
  (`server.rs:94`, `server.rs:184`).
- `mod.rs` — status matrix and `l2.transport.info`.

## 3. Acceptance

Harness: `packages/core/impl/rust/tests/quic-spike.mjs`.

Build/run (Windows GNU used here; the MinGW directory is outside the repository):

```powershell
$env:PATH = "C:\Users\USER\obs\toolchains\mingw-16.2.0\mingw64\bin;$env:PATH"
cd packages/core/impl/rust
cargo build --release
node tests/quic-spike.mjs --out <evidence>\quic-spike.json
```

Result on 2026-12-13 04:12 +08:00 (captured_at
`2026-12-12T20:12:14.117Z`): **9/9 cases passed, 0 failed**.

| Case | Result |
|---|---|
| Rust `transport-status` | `quic` `IMPLEMENTED`, `skeleton=false`, TLS 1.3 |
| Node/Go status | both still `NOT_IMPLEMENTED` |
| Rust client → Rust server | `ack.state=accepted`, binding `quic`, ALPN `mf/0` |
| Duplicate envelope | `ack.state=duplicate`; journal still 1 record |
| Same nonce, different id | `ack.state=rejected`, `code=E_REPLAY`; journal unchanged |
| Wrong CA | client fails closed with `E_TLS` |
| Missing `--tls-ca` | fails closed with `E_TLS_CONFIG` |
| Raw UDP plaintext mf/hello frame | no reply |
| Server restart with same state dir | journal 1 record; resend still `duplicate` |

Other checks in the same tree:

```powershell
cargo test                       # 44/44 passed
node packages/core/conformance/l2/run-l2.mjs --impl rust   # 11/11, PASS
```

Raw evidence (outside the repository):
`C:\Users\USER\obs\evidence\mf-quic-spike-20261213\` — `quic-spike.json`,
`quic-spike-console.log`, `l2-rust.json`, `l2-rust-console.log`.

The acceptance test creates ephemeral keys, trust files and CA/leaf certificates
with the existing L3 fixtures; no production key store, mailbox, role registry or
credential file is read.

## 4. Build environment and dependency resolution

`crates.io` was reachable and the quinn/rustls/tokio/ring dependencies resolved
and built. The Windows GNU host did not have `gcc`/`dlltool`, so `ring` and
`windows-sys` (tokio raw-dylib) could not build initially. A portable MinGW
toolchain was unpacked outside the repository at
`C:\Users\USER\obs\toolchains\mingw-16.2.0` and put on `PATH` for the build; no
system/global install or PATH change was made. `winnt`/`dlltool` are now only a
build-time requirement of this branch, not a protocol change.

This is the main merge decision: if the C-toolchain requirement is not
acceptable, the QUIC module should be placed behind an optional Cargo feature
before merge. It was not feature-gated in this spike so the default binary
actually carries and reports QUIC.

## 5. Protocol compatibility

- `spec/` is unchanged; `spec/freeze-mf-1.0.0.json` still matches.
- Frame shape/limits, hello `v`/`version.min/max`, envelope/ack/error shapes and
  the authority chain are unchanged.
- The QUIC binding adds no envelope fields; the existing hello `transport`
  object carries the binding/TLS facts.
- ALPN `mf/0` is a transport-binding parameter; it does not change the `mf/0`
  wire version or the `mf/1.0.0` release.
- Node/Go `quic://` still fails closed with `NOT_IMPLEMENTED`; no cross-language
  QUIC behavior is assumed.

## 6. Limits and known gaps

- One bidirectional stream per connection; no multiplexing. The accept loop
  handles one handshake/stream at a time and spawns the existing per-connection
  thread only after the stream is opened.
- Handshake and stream-open waits are 10 s; idle timeout is 30 s; read deadlines
  are applied through `tokio::time::timeout`, write deadlines are no-ops.
- No 0-RTT, migration, datagram, key-update, MPTCP/multipath or path-validation
  tuning beyond quinn defaults.
- The client authenticates the server by CA pin and hostname; the leaf
  fingerprint is recorded but is not a separate leaf-only pin.
- Only Windows 10 x64 runtime was exercised. Linux/CI runtime behavior for this
  branch is not claimed; the L2 `--impl rust` run is Windows.
- No throughput, RSS, 1/100/1000-connection or cross-implementation numbers are
  produced, and no QUIC bench number is assigned.
- `transport-deliver`/outbox/receipt over QUIC are not tested in this slice.

## 7. Rollback

`git revert f266714` (or reset the branch to `37ad3d8`) removes the spike,
including the quinn/tokio/ring dependencies and the status/test updates. There
are no `spec/` changes to restore and no Node/Go code changes. The default
RustCrypto TCP/TLS path is unaffected; after revert the normal build no longer
needs the MinGW C toolchain.
