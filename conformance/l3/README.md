# L3 transport interop and security (P2 profile)

This is a P2 extension, not part of the frozen `mf/1.0.0` wire spec. The profile is
`docs/transport-v0.md`; the harness is `conformance/l3/run-l3.mjs`; results are in
`docs/l3-close-20261211.md`.

## What it runs

- Real transport servers: Node (`impl/node/src/main.mjs transport-serve`) and Go
  (`impl/go/bin/mf-broker.exe transport-serve`), over loopback TCP and (on Windows) a named
  pipe.
- A Node client and a Go client (`transport-send`) against both server implementations.
- Go server + Go client over a Unix domain socket (AF_UNIX; Go supports this on Windows 10
  1803+ as well as POSIX). Node's Unix-socket path is POSIX-only and is not run on this host.
- `transport-deliver` / `transport-outbox` / `transport-receipt-apply` state-machine cases
  against both server implementations.
- The Rust skeleton is checked for its explicit `NOT_IMPLEMENTED` status only; it does not
  participate in interop.
- QUIC/WSS/TLS are checked for fail-closed `NOT_IMPLEMENTED` behavior; no transport runs.

Every envelope is signed by an ephemeral SAK whose certificate is signed by an ephemeral
realm RIK (`conformance/l3/fixtures.mjs`); each server is started with `--trust <file>`.
`--public-key` is intentionally rejected by the CLI, so every case exercises the
certificate/SAK chain, not a pinned raw key.

## Cases (120 unique IDs on this host)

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
| Skeletons | 8 | `quic://`/`wss://` serve, `--tls` serve, `wss://` send → non-zero + `NOT_IMPLEMENTED` |

Ack and error frames are validated with the frozen schemas/semantics
(`spec.schemas`/`conformance/lib/semantics.mjs`), not by string comparison. The harness
asserts that all case IDs are unique before writing the report; on Windows the union is
exactly 120 (94 l3-close cases + 26 transport pipe/unix/skeleton cases, sharing the 26-case
baseline).

## Explicit non-claims

- QUIC, WSS and TLS are **NOT_IMPLEMENTED**; the harness only proves they fail closed.
- Node↔Go Unix-socket interop on Linux/WSL was run separately on 2026-12-11
  (**67/67** checks, both directions; `docs/wsl-unix-interop-20261211.md`). This harness's
  Unix case on Windows is still Go↔Go.
- 1000 named-pipe connections are **NOT_IMPLEMENTED** (Windows caps one pipe name at 255
  instances); the 1000-connection case is loopback IPC only.
- Peer/topic/principal/role policy and online revocation distribution are not in this slice.
- Rust transport is a status-only skeleton; the JCS float case is not claimed for it.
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
