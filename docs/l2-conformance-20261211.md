# L2 behavior slice and bench — 2026-12-11

- **Status**: P2 local L2 slice **complete for the scoped cases**; transport/local IPC is
  **NOT_IMPLEMENTED** and is the blocker for L3.
- **Frozen base**: `mf/1.0.0` @ `43a76af9d0d52196a5a52e8918adf8ce0d83932e`; release manifest
  unchanged (`2ee04aec…`). This is a P2 extension, not a change to the frozen wire spec.
- **Code commit**: `f7ffa8b` (`feat(l2): add shared Ed25519, dedup and spool slice`).
- **Evidence**: `%USERPROFILE%\.dsh\obs-local\evidence\mail-fabric-p1-20261211\l2-behavior-20261211-final\`
  (`MANIFEST.md`, L2 run JUnit/JSON/transcript, L1 regression, build/test logs, L2 bench,
  migration dry run).
- **Boundary**: no Windows mailbox/role, `.credentials.yaml`, DPAPI or key-store access; no
  production, no network listener, no push.

## Scope

The same control operations are implemented by Node, Go and Rust (`conformance/l2/README.md`):

| Operation | Behavior |
|---|---|
| `l2.envelope.verify` | Ed25519 over RFC 8785 JCS of the exact signed field set; cert/SAK chain **not** validated in this slice |
| `l2.dedup.check` | key `origin_realm:msg_id`; first false, second true; durable across restart under `MF_L2_STATE_DIR` |
| `l2.spool.append` / `l2.spool.list` | JSONL append with fsync; ordered read; corrupt line → `E_INTERNAL` |
| `l2.transport.info` | `local_ipc`/`quic`/`wss` = **NOT_IMPLEMENTED** (honest status, not a transport) |

State is test-only and lives under `MF_L2_STATE_DIR`; no real mailbox data is read.

## Results

| Check | Result |
|---|---|
| Shared L2 cases, per implementation | **11/11 pass** (Node, Go, Rust) |
| Shared L2 cases, all three | **33/33 pass, 0 fail** |
| L1 regression after L2 wiring | **213 pass / 0 fail / 9 skipped / 0 unavailable** (strict all) |
| Node/Go/Rust L1 individually | 161 / 0 / 9 / 0 each |
| Go `go test ./...` / `go build` | pass / exit 0 |
| Rust `cargo test` / `cargo build --release` | **19 passed, 0 failed** / exit 0 |
| Unit tests (Node suite incl. migration) | **19/19 pass** |
| Migration dry run | 3 synthetic records, 0 rejected, no output written |

L2 cases: transport status, valid 1 KB envelope, tampered body, tampered signature, valid
again, dedup first/second, spool append/list, restart spool persistence, restart dedup
persistence.

## L2 bench round 1 (local verification only)

Profile: `bench/l2-path.v0.json`; harness: `bench/l2-harness.mjs`; report:
`bench/reports/20261211-l2-round1.md`. 3 process samples, 5 warmups + 20 measured verifies
per size, same machine. Body sizes 1 KB / 64 KB / 1 MB-lab (under the 1 MiB control line
limit; lab-only by D17-A).

| Impl | 1 KB p50/p95 (ms) | 64 KB p50/p95 (ms) | 1 MB-lab p50/p95 (ms) |
|---|---:|---:|---:|
| Go | 0.398 / 0.526 | 1.130 / 1.963 | 12.223 / 14.398 |
| Node | 0.540 / 1.322 | 1.180 / 1.704 | 13.233 / 18.215 |
| Rust | 0.278 / 0.371 | 0.722 / 0.956 | 8.242 / 9.642 |

100 pipelined control requests (proxy, **not** connections): Go 14.497 ms, Node 17.497 ms,
Rust 12.394 ms median. **1/100 network connections, QUIC, WSS, TLS and local IPC are
NOT_IMPLEMENTED** and are not assigned numbers. These are local signature-verification
latencies, not Broker throughput; no default implementation is selected (D2/D18-A).

## Migration importer

`migrate/v1-import.mjs` reads a synthetic v1 JSONL fixture and writes unsigned staging
records + a manifest. It never reads the Windows mailbox and is not a cutover. See
`docs/migration-import-20261211.md`; tests are in `migrate/test/v1-import.test.mjs`.

## Limits / blockers

| Item | State | Why |
|---|---|---|
| Transport (local IPC/QUIC/WSS) | **blocked / new session** | No transport implementation; this slice is control-channel only. L3 interop cannot start until a local IPC/transport skeleton exists. |
| 1/100 network connections | **NOT_IMPLEMENTED** | No transport; only a 100-pipelined-request proxy was measured. |
| Cert/SAK chain, key custody | **not in slice** | ADR-004; needs key store/DPAPI/POSIX 0600 implementation. |
| Duplicate JSON keys | **not rejected in L2** | L1 vectors cover duplicate-key rejection; the L2 wrappers use standard JSON parsers. Follow-up hardening. |
| ECMAScript float JCS edge cases | **not implemented** | Shared L2 envelopes use integers/strings; full JCS float suite is P2. |
| L2 ack/receipt state machine, crash recovery | **not implemented** | Larger L2 backlog; this slice is verify/dedup/spool. |
| L3 interop, local realm, Windows client | **pending** | Blocked on transport/local IPC above. |

## Re-run

```powershell
npm run conformance:l2
npm run bench:l2
npm test
```

The full evidence bundle is reproducible with `scripts/freeze-evidence.ps1` into a new
evidence directory; it refuses to overwrite an existing `MANIFEST.md`.
