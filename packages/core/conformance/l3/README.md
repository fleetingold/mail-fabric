# L3 transport interop and security (P2 profile)

> **M3 path note (2026-12-12):** this tree now lives under `packages/core/`.
> Bare `impl/`, `conformance/` and `bench/` paths below are relative to
> `packages/core/` unless a command says otherwise.

This is a P2 extension, not part of the frozen `mf/1.0.0` wire spec. The profile is
`docs/transport-v0.md`; the harness is `conformance/l3/run-l3.mjs`; results are in
`docs/l3-close-20261211.md`.

## What it runs

- Real transport servers: Node (`impl/node/src/main.mjs transport-serve`) and Go
  (`impl/go/bin/mf-broker.exe transport-serve`), over loopback TCP (TLS off), raw TLS,
  WebSocket (`ws`/`wss`) and (on Windows) a named pipe.
- A Node client and a Go client (`transport-send`) against both server implementations,
  including TLS/WSS with a test CA/leaf generated outside the repository.
- Go server + Go client over a Unix domain socket (AF_UNIX; Go supports this on Windows 10
  1803+ as well as POSIX). Node's Unix-socket path is POSIX-only and is not run on this host;
  the separate WSL run is `docs/wsl-unix-interop-20261211.md`.
- `transport-deliver` / `transport-outbox` / `transport-receipt-apply` state-machine cases
  against both server implementations.
- The Rust status row checks the implemented core bindings (`loopback-ipc`, `loopback-tls`,
  `ws`, `wss`) and the explicit `NOT_IMPLEMENTED` named pipe/Unix socket/QUIC rows. Rust
  interop is the separate `impl/rust/tests/interop.mjs` slice (Node↔Rust and Go↔Rust over
  IPC/TLS/ws/wss, security, replay, JCS, crash hooks); these Node/Go L3 groups do not drive
  the Rust transport.
- QUIC is checked for fail-closed `NOT_IMPLEMENTED` behavior; no QUIC transport runs. The
  old WSS/TLS skeleton cases are replaced by real TLS/WSS/ws cases.

Every envelope is signed by an ephemeral SAK whose certificate is signed by an ephemeral
realm RIK (`conformance/l3/fixtures.mjs`); each server is started with `--trust <file>`.
`--public-key` is intentionally rejected by the CLI, so every case exercises the
certificate/SAK chain, not a pinned raw key. TLS material comes from
`conformance/l3/tls-fixtures.mjs` (CA + leaf in a temp dir; no private key in the repo).

## Cases (162 unique IDs on this host)

| Group | Cases | Expectation |
|---|---|---|
| Shared baseline (round 1/2) | 26 | status, handshake, accepted/duplicate/tampered, Node/Go clients, spool, restart dedup, negative frames, cross-impl envelope |
| Cert/SAK chain and time/replay | 32 | valid chain; self-signed, expired cert, subject/key-id mismatch, key swap, RIK fingerprint mismatch, revocation, unknown realm, clock skew, envelope expiry, nonce replay, strict duplicate-key/nested/depth/non-finite frame rejection |
| Crash recovery | 10 | crash-before-append (no loss), crash-after-fsync (duplicate, no second record), partial-tail truncation with recovery report |
| Ack outbox state machine | 8 | accepted, idempotent resume, rejected, retry after append crash (`duplicate`, attempts=2) |
| Receipt state machine | 16 | accepted→delivered→consumed, duplicate no-op, terminal/backwards rejection, signature failure no-update, failed/expired, reply_to mismatch |
| JCS float boundaries | 2 | one signed envelope with RFC 8785 number edge cases accepted by Node and Go |
| Named pipe | 16 | Node/Go clients, accepted/duplicate, spool count, `E_VERSION`, restart dedup (win32 only) |
| Unix socket | 2 | Go↔Go accepted/duplicate over AF_UNIX |
| QUIC fail-closed | 4 | `quic://` serve/send → non-zero + `NOT_IMPLEMENTED` |
| TLS/WSS/ws | 46 | ready lines + Node/Go acceptance over `tls`, `wss`, `ws`; wrong CA, hostname mismatch, missing CA; expired certificate; max default-profile envelope (body ≤64 KiB, envelope ≤256 KiB) over WSS (the 1 MiB frame bound is not an accept profile); pipe+TLS refusal |

Ack and error frames are validated with the frozen schemas/semantics
(`spec.schemas`/`conformance/lib/semantics.mjs`), not by string comparison. The harness
asserts that all case IDs are unique before writing the report; on Windows the union is
exactly **162**.

## Explicit non-claims

- **Node/Go QUIC remain NOT_IMPLEMENTED**; the 4 `quic.*` cases in this harness only prove
  those two implementations fail closed. Rust QUIC is opt-in via `--features quic`; the
  default L3 status case expects `NOT_IMPLEMENTED`, while the feature build is covered by
  `impl/rust/tests/quic-spike.mjs`, not by these 162 Node/Go cases.
- **Rust named pipe and Unix socket** are covered by the separate Rust interop slice, not by
  these 162 Node/Go cases.
- Node↔Go Unix-socket interop on Linux/WSL was run separately on 2026-12-11
  (**67/67** checks, both directions; `docs/wsl-unix-interop-20261211.md`). This harness's
  Unix case on Windows is still Go↔Go.
- 1000 named-pipe connections are **NOT_IMPLEMENTED** (Windows caps one pipe name at 255
  instances); the 1000-connection case is loopback/TLS/ws/wss only.
- TLS is server-authenticated only (no client certificate/mTLS); peer/topic/principal/role
  policy and online revocation distribution are not in this slice.
- The harness is a P2 interop driver, not the independent D3-A black-box CLI required before
  a broader "conformance green" claim.

## Usage

```powershell
$env:PATH = 'C:\Program Files\Go\bin;' + $env:PATH
cd impl/go; go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker; cd ../..
cd impl/rust; cargo build --release; cd ../..
node conformance/l3/run-l3.mjs --json <evidence>/l3.json --junit <evidence>/l3-junit.xml
```

The run needs the Node and Go implementations available; a missing Go binary is a hard
error (not converted to PASS). Rust absence only removes the status case and is reported.
