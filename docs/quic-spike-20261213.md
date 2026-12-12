# Rust QUIC spike (2026-12-13)

**Status**: implemented locally in worktree `mail-fabric-quic-spike`, branch
`feat/quic-spike-20261213`, based on master `37ad3d8`. Implementation commits:
`f266714` (Rust QUIC spike), `96f7458` (Cargo feature gate), `89a1483`
(default fail-closed fix), plus a docs commit. Not pushed. QUIC is **opt-in** behind the `quic` Cargo feature: the default build
does not compile quinn/ring and needs no C toolchain, and reports the binding
`NOT_IMPLEMENTED`; `cargo build --features quic` enables it. This is a Rust-only
spike: Node and Go remain `NOT_IMPLEMENTED` for QUIC and no cross-implementation
QUIC interop is claimed. `spec/` is untouched; the wire protocol remains `mf/0`
and the release remains `mf/1.0.0`.

> **Update 2026-12-13 (Go slice)**: the Go implementation now has its own
> `quic://` binding over quic-go, and Go↔Rust QUIC interop is measured in both
> directions (accepted + duplicate + replay, 11/11). The Rust-only and
> "Node and Go remain NOT_IMPLEMENTED" statements below describe this earlier
> spike, not the current tree; see `docs/go-quic-20261213.md`.

## 1. Scope

The `quic` feature adds a `quic://127.0.0.1:<port>` binding built on quinn 0.11
and rustls 0.23. One client-opened bidirectional QUIC stream carries the
unchanged length-prefixed `mf/0` frame stream, so the existing frame codec,
hello negotiation, certificate/SAK admission, replay cache and one-fsync journal
are reused as-is.

Implemented (with `--features quic`):

- `transport-serve --listen quic://127.0.0.1:0 --tls-cert ... --tls-key ...`
  (and a fixed loopback port);
- `transport-send --endpoint quic://... --tls-ca ...` through the existing
  `Client`/hello path;
- TLS 1.3 only, ALPN `mf/0`, client-side pinned-CA server verification;
- recorded peer leaf fingerprint in the transport facts;
- `transport-status` / `l2.transport.info` report the compiled feature list and
  quic `IMPLEMENTED`. Without the feature they report `NOT_IMPLEMENTED` and
  `skeleton=true`; Node/Go remain `NOT_IMPLEMENTED` in both cases.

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
| Cargo feature | `quic` (default off); enables `dep:quinn`, `dep:tokio` and `rustls/ring` |
| Endpoint | `quic://127.0.0.1:<port>` (loopback only, same grammar/refusal as tcp/tls) |
| QUIC stack | quinn 0.11.12, quinn-proto 0.11.19 |
| TLS | rustls 0.23.48, TLS 1.3 only, ALPN `mf/0` |
| QUIC crypto provider | rustls `ring` provider (ring 0.17.14), feature-only |
| Runtime | tokio 1.54.2 (multi-thread, 2 workers), feature-only |
| Stream mapping | one bidirectional stream per QUIC connection; bytes are mf/0 frames |
| Server auth | certificate + private key files (`--tls-cert`/`--tls-key`) |
| Client auth | none; client pins one CA file (`--tls-ca`) and verifies the server name |
| Plaintext | refused: server requires cert/key, client requires `--tls-ca`; there is no opt-out |

The TCP TLS path still uses the pure-Rust `rustls-rustcrypto` provider in every
build. The `quic` feature selects the ring provider only for its TLS 1.3 QUIC
cipher-suite hooks; this is why only the feature build needs a C toolchain (see
§4).

Code map (`packages/core/impl/rust/src/transport/`):

- `quic.rs` (feature-only) — quinn endpoint/client, sync `Read`/`Write` adapter
  over one bidirectional stream, connection facts, single-connection accept
  loop: `connection_facts` (`quic.rs:55`), `QuicListener` (`quic.rs:188`),
  `connect` (`quic.rs:247`).
- `tls.rs` — QUIC TLS 1.3 configs are `#[cfg(feature = "quic")]`:
  `load_quic_server_material` (`tls.rs:266`),
  `load_quic_client_material` (`tls.rs:309`), `QUIC_ALPN`.
- `protocol.rs` — `quic://` grammar is feature-gated; without the feature
  `parse_endpoint` returns `E_UNSUPPORTED ... NOT_IMPLEMENTED ... --features quic`.
- `stream.rs` — `RawConn::Quic` and the QUIC branch in `connect_conn` are
  feature-gated.
- `server.rs` — QUIC listener binding and server material wiring are
  feature-gated; the default build has no QUIC listener variant.
- `mod.rs` — `compiled_features()` drives the status matrix and
  `l2.transport.info`.

## 3. Acceptance

Harness: `packages/core/impl/rust/tests/quic-spike.mjs`.

Default build/test (no C toolchain; verified with MinGW removed from `PATH` and a
clean `target/no-cc`):

```powershell
cd packages/core/impl/rust
cargo build --release
cargo test
```

QUIC feature build/test (Windows GNU: MinGW `gcc`/`dlltool` on `PATH`):

```powershell
$env:PATH = "$HOME/obs/toolchains/mingw-16.2.0/mingw64/bin;$env:PATH"
cd packages/core/impl/rust
cargo build --release --features quic
cargo test --features quic
node tests/quic-spike.mjs --out <evidence>\quic-spike-feature.json
```

The harness refuses to run with a default binary and prints the exact build
command. To test a feature build in a separate target directory, set
`MF_BROKER_BIN=<...>/target/quic-cc/release/mf-broker.exe`.

Result on 2026-12-13 04:23 +08:00 (captured_at
`2026-12-12T20:23:33.074Z`): **9/9 cases passed, 0 failed** on the
feature build (binary `sha256:38b2bfa5…`, commit `89a1483`).

| Case | Result |
|---|---|
| Rust `transport-status` | `features=["quic"]`, quic `IMPLEMENTED`, `skeleton=false`, TLS 1.3 |
| Node/Go status | both still `NOT_IMPLEMENTED` |
| Rust client → Rust server | `ack.state=accepted`, binding `quic`, ALPN `mf/0` |
| Duplicate envelope | `ack.state=duplicate`; journal still 1 record |
| Same nonce, different id | `ack.state=rejected`, `code=E_REPLAY`; journal unchanged |
| Wrong CA | client fails closed with `E_TLS` |
| Missing `--tls-ca` | fails closed with `E_TLS_CONFIG` |
| Raw UDP plaintext mf/hello frame | no reply |
| Server restart with same state dir | journal 1 record; resend still `duplicate` |

Other checks:

```powershell
cargo test --features quic                                  # 44/44 passed
cargo test                                                  # 44/44 passed, no C toolchain
node packages/core/conformance/l2/run-l2.mjs --impl rust   # 11/11, PASS (default build)
npm test                                                    # 89 pass / 1 skip / 0 fail
```

Raw evidence (outside the repository):
`$HOME/obs/evidence/mf-quic-spike-20261213/` —
`quic-spike-feature.json`/`-console.log`, `default-no-cc-build.log`,
`feature-build.log`, `l2-rust-default.json`, `npm-test.log`.

The acceptance test creates ephemeral keys, trust files and CA/leaf certificates
with the existing L3 fixtures; no production key store, mailbox, role registry or
credential file is read.

## 4. Build environment and dependency resolution

`crates.io` was reachable and the quinn/rustls/tokio/ring dependencies resolved
and built. The Windows GNU host did not have `gcc`/`dlltool`, so the feature
build needed a portable MinGW toolchain unpacked outside the repository at
`$HOME/obs/toolchains/mingw-16.2.0` and put on `PATH`; no system/global
install or PATH change was made.

The feature gate was verified in both directions:

- `cargo build --release` in a clean `target/no-cc` with MinGW removed from
  `PATH`: **exit 0** (no ring/compiled C dependency);
- `cargo test` on that default build: **44/44**;
- `cargo build --release --features quic` with MinGW: **exit 0**;
- `cargo test --features quic`: **44/44**;
- the feature binary serves QUIC; the default binary reports
  `features=[]` and quic `NOT_IMPLEMENTED`.

The `quic` feature is the only path that adds the C-toolchain requirement on
Windows GNU. Default `cargo build/test`, `npm test`, and the default
`transport-status` do not need MinGW.

## 5. Protocol compatibility

- `spec/` is unchanged; `spec/freeze-mf-1.0.0.json` still matches
  (`verify:freeze` PASS, 20 artifacts).
- Frame shape/limits, hello `v`/`version.min/max`, envelope/ack/error shapes and
  the authority chain are unchanged.
- The QUIC binding adds no envelope fields; the existing hello `transport`
  object carries the binding/TLS facts.
- ALPN `mf/0` is a transport-binding parameter; it does not change the `mf/0`
  wire version or the `mf/1.0.0` release.
- Node/Go `quic://` still fails closed with `NOT_IMPLEMENTED`; no cross-language
  QUIC behavior is assumed. The default Rust build also fails closed; only the
  explicit `quic` feature resolves the scheme.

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
- Only Windows 10 x64 runtime was exercised. Linux/CI runtime behavior for the
  feature is not claimed; the L2 `--impl rust` run is Windows and uses the
  default build.
- No throughput, RSS, 1/100/1000-connection or cross-implementation numbers are
  produced, and no QUIC bench number is assigned.
- `transport-deliver`/outbox/receipt over QUIC are not tested in this slice.
- The status API is additive (`features` field; quic endpoint null when the
  feature is absent); no existing binding or frame API was removed.

## 7. Rollback

`git revert 96f7458` removes the feature gate and restores the mandatory QUIC
dependency set; `git revert f266714` (and the docs commit) removes the spike
entirely. There are no `spec/` changes to restore and no Node/Go code changes.
After reverting the spike, the default RustCrypto TCP/TLS path is unaffected and
the build no longer needs the MinGW C toolchain.
