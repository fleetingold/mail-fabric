# Rust transport slice (round 4, 2026-12-11)

**Status**: implemented in branch `feat/rust-transport`, baseline `main@62bcae3` (rebased 2026-12-11; original slice base was `725f6bb`)
(`mf/1.0.0`, wire `mf/0`). Implementation commit: `eb3078c` (docs `81f479d`, interop test `c3f03ab`)
(`feat(transport): implement Rust loopback, TLS and WebSocket bindings`). Local only; not
pushed.

This is a P2 implementation slice, not a protocol change: `spec/` is untouched
(`npm run verify:freeze` passes) and the frozen frame/hello/envelope/ack/trust/replay
semantics are reused. The Rust binary was built from this tree with Rust 1.99.1
(`cargo build --release`; SHA256 `b4ff1878db8689ba7c3b596264c85aee291a865ddbb19b3b794e7ba8fa1a730a`).

## What is implemented

| Area | State |
|---|---|
| `tcp://` loopback IPC | IMPLEMENTED |
| `tls://` raw TLS (rustls) | IMPLEMENTED |
| `ws://` WebSocket | IMPLEMENTED |
| `wss://` WebSocket over TLS | IMPLEMENTED |
| Frame codec (4-byte length, ≤ 1 MiB, strict JSON) | IMPLEMENTED |
| Hello/version handshake | IMPLEMENTED |
| Envelope Ed25519 + SAK certificate chain (pinned RIK, revocation, subject/time/policy checks) | IMPLEMENTED |
| Strict JSON and RFC 8785 JCS (incl. ECMAScript float layout) | IMPLEMENTED |
| Durable dedup + replay + spool journal (`transport-journal.jsonl`, one fsync before ack) | IMPLEMENTED |
| Startup incomplete-tail truncation + recovery report | IMPLEMENTED |
| Crash hooks `MF_TRANSPORT_CRASH_BEFORE_APPEND=1`/`AFTER_APPEND=1` | IMPLEMENTED |
| `transport-status`, `transport-serve`, `transport-send`, `transport-spool` | IMPLEMENTED |
| QUIC, Windows named pipe, Unix socket | NOT_IMPLEMENTED (fail closed) |
| Sender outbox / receipt state machine (`transport-deliver`/`outbox`/`receipt-*`) | NOT_IMPLEMENTED |
| TLS client certificate / mTLS | NOT_IMPLEMENTED (server certificate only) |

Code map: `impl/rust/src/transport/` (`json.rs`, `protocol.rs`, `trust.rs`, `journal.rs`,
`tls.rs`, `ws.rs`, `stream.rs`, `server.rs`, `client.rs`, `mod.rs`).

## Toolchain / crypto provider caveat

The frozen Rust host is `x86_64-pc-windows-gnu` with a linker-only GCC in the Rust sysroot
and no assembler/C compiler, so `ring`/`aws-lc-rs` cannot be built. TLS therefore uses
**rustls 0.23 with the pure-Rust RustCrypto provider** (`rustls-rustcrypto 0.1.0-pre.0`).
That provider is explicitly test/P2-grade upstream; this slice makes no FIPS/audited
production crypto claim. `impl/rust/.cargo/config.toml` sets
`--cfg getrandom_backend="windows_legacy"` so getrandom uses the bundled `advapi32` import
library and the build needs no `dlltool`/assembler.

TLS trust semantics are the shared profile: pinned `--tls-ca` replaces the system roots,
server certificate hostname/IP check (`127.0.0.1` or `--tls-server-name`), TLS 1.2 floor,
no mTLS. Wrong CA, hostname mismatch and missing CA fail closed.

## Interop (Node↔Rust and Go↔Rust)

Harness: `impl/rust/tests/interop.mjs` (real servers/clients, ephemeral test RIK/SAK and
X.509 material generated outside the repo). Final run: **20/20 cases passed**, raw JSON at
`C:\Users\USER\.dsh\obs-local\evidence\mf-rust-transport-20261211\interop-head2.json`.

Covered both directions where applicable:

- Rust server ← Node client and ← Go client over loopback IPC, TLS, `ws` and `wss`;
  accepted + duplicate; `hello.transport.binding`/TLS facts checked;
- Rust client → Node server over loopback IPC, TLS, `ws` and `wss`;
- Rust client → Rust server (handshake, accepted, duplicate, `--handshake-only`);
- CLI `--tls` alias upgrades `tcp://`→`tls://` on both server and client;
- TLS: pinned CA accepted; wrong CA, hostname mismatch and missing CA rejected
  (`E_TLS`/`E_TLS_CONFIG`); ready line cert fingerprint/issuer checked;
- Security: tampered signature, self-signed SAK, expired certificate, missing `send`
  capability, unknown realm, nonce replay (`E_SIGNATURE`/`E_KEY_EXPIRED`/`E_POLICY`/
  `E_REALM_UNKNOWN`/`E_REPLAY`); ack/error frames validated against the frozen schemas;
- JCS float-boundary envelope (`-0`, `1e30`, `1e-7`, `5e-324`, `1.7976931348623157e308`, …)
  accepted by the Rust verifier;
- Cross-client dedup: Node accepted, Go and Rust clients got `duplicate`, exactly one
  journal record; dedup persisted across a server restart;
- Version mismatch (`E_VERSION`), non-hello first frame, duplicate JSON keys and oversized
  frame headers fail closed with the expected error frames;
- Crash before append → exit 98, retry accepted, one record; crash after fsync → exit 99,
  retry duplicate, one record;
- `quic://` serve fails closed with `NOT_IMPLEMENTED`.

Cross-implementation conformance after the slice: Rust L1 **161 pass / 0 fail / 9 skipped**,
L2 **33/33**, L3 **162/162** (the L3 Rust status case now checks the implemented matrix;
Rust interop is the separate slice above).

## Bench

Report: `bench/reports/20261211-rust-transport.md`. Instrument: existing
`bench/transport-matrix.mjs` with `rust` added to `profile.implements`; the Node transport
client drives the Rust server so the server binding is compared. Sizes 1 KB/64 KB,
connections 1/100/1000; 2 process samples for IPC/TLS, 1 for ws/wss. Node client is held
constant.

At 1000 connections (median of samples):

| Binding | Size | Throughput (msg/s) | Ack p50 (ms) | Peak RSS (MiB) |
|---|---|---:|---:|---:|
| loopback-ipc | 1 KB | 717.5 | 713.4 | 48.8 |
| loopback-ipc | 64 KB | 778.7 | 452.2 | 133.1 |
| loopback-tls | 1 KB | 849.0 | 495.8 | 65.6 |
| loopback-tls | 64 KB | 725.2 | 581.3 | 164.7 |
| ws | 1 KB | 928.0 | 483.5 | 51.3 |
| ws | 64 KB | 742.2 | 563.3 | 191.4 |
| wss | 1 KB | 878.5 | 489.3 | 69.0 |
| wss | 64 KB | 686.1 | 645.1 | 213.1 |

The 1 MB-lab loopback-IPC row is in the report as a separate extreme: 1000 connections
reached about 1.0 GiB peak working set (one thread per connection; not a production sizing
result). TLS throughput is not comparable to the Node/Go `ring`/`crypto/tls` rows because
the Rust provider is different.

## Not done / limits

- Rust Windows named pipe and Unix socket are not implemented; QUIC is a fail-closed
  skeleton everywhere.
- Rust sender outbox, `transport-deliver` retry state machine and the receipt state machine
  are not implemented (server-side journal/replay/crash hooks are).
- No mTLS; no peer/topic/principal/role authorization; revocation remains a static trust
  file list.
- No retention/rotation/compaction of the journal.
- The 1 MB lab row is loopback IPC only; TLS/ws/wss at 1 MB were not measured and are not
  extrapolated.
- Test-only crypto/provider; no production deployment and no push.

## Verify / roll back

```powershell
cd impl/rust
cargo test
cargo build --release
cd ..\..
node impl/rust/tests/interop.mjs
node conformance/bin/mf-conformance.mjs run --impl rust
node conformance/l2/run-l2.mjs --impl all
node conformance/l3/run-l3.mjs
```

Rollback is the branch/worktree itself: the rebased commits (`eb3078c`, `81f479d`,
`c3f03ab` and the final docs commit) are local and unpushed; deleting the worktree/branch
restores `main@62bcae3` unchanged.
