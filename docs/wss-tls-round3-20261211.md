# WSS/TLS transport slice — round 3 record (2026-12-11)

- **Status**: WSS/TLS implemented for Node and Go; L3 **162/162 pass, 0 fail** on this host;
  the round 3 transport matrix is measured. QUIC and the Rust transport are explicit
  `NOT_IMPLEMENTED`; no numbers are assigned to them. A follow-up WSL/Linux Unix-socket bench
  adds 8 measured rows at 1/100 connections and 1 KB/64 KB (1000 NOT_RUN;
  `bench/reports/20261211-transport-wsl-unix.md`, `docs/wsl-unix-bench-20261211.md`); it does
  not change the Windows 42-row counts or the Go recommendation.
- **Branch/worktree**: `feat/wss-tls` in
  `C:\Users\USER\source\repos\mail-fabric-wss-tls` (independent worktree, no push).
- **Code commit**: `84d75de` (`feat(transport): add WSS/TLS bindings and round 3 matrix`),
  rebased onto `0d158ab` (WSL Node↔Go Unix interop). The conflict in
  `impl/go/internal/transport/bindings.go` was limited to the `unix-socket` note: the WSL
  result is kept and "TLS over a Unix socket is not defined" is added. Trust/TLS semantics
  are unchanged.
- **Frozen base**: `mf/1.0.0` @ `43a76af9…`; `spec/` and the freeze manifest are untouched
  (`verify:freeze` passes).
- **Evidence**: `%USERPROFILE%\obs\evidence\mail-fabric\20261211-wss-tls-round3\`
  (`bench-transport-matrix-round3.json`, L3 JSON/JUnit/transcript, logs, `MANIFEST.md`).
- **Boundaries**: no cert private key is committed; CA/leaf material is generated into a
  temporary directory at test/bench time. No Windows mailbox/role/`.credentials.yaml`/DPAPI/
  key-store access; no production deployment; no push.

## 1. What was implemented

| Binding | Node | Go | Rust | Scheme |
|---|---|---|---|---|
| loopback IPC | IMPLEMENTED | IMPLEMENTED | NOT_IMPLEMENTED | `tcp://127.0.0.1:<port>` |
| raw TLS | IMPLEMENTED | IMPLEMENTED | NOT_IMPLEMENTED | `tls://127.0.0.1:<port>` |
| WebSocket | IMPLEMENTED | IMPLEMENTED | NOT_IMPLEMENTED | `ws://127.0.0.1:<port>/mf` |
| WebSocket over TLS | IMPLEMENTED | IMPLEMENTED | NOT_IMPLEMENTED | `wss://127.0.0.1:<port>/mf` |
| named pipe | IMPLEMENTED (win32) | IMPLEMENTED (win32) | NOT_IMPLEMENTED | `pipe://<name>` |
| Unix socket | IMPLEMENTED on POSIX | IMPLEMENTED (AF_UNIX) | NOT_IMPLEMENTED | `unix://<path>` |
| QUIC | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | `quic://` fails closed |

Both implementations use the same frozen frame/hello/envelope/ack/admission/journal path for
every binding; TLS/WebSocket change only the channel.

**TLS trust model (shared):**

| Concern | Rule |
|---|---|
| Server material | `--tls-cert` leaf PEM + `--tls-key` PEM; key/cert public keys are compared at startup (`E_TLS_CONFIG` on mismatch). |
| Client trust | `--tls-ca` PEM bundle **replaces** the system roots. Missing/empty CA is `E_TLS_CONFIG`; there is no insecure mode. |
| Server identity | Chain to the pinned CA, current validity, and `127.0.0.1` IP SAN or `--tls-server-name`. Wrong CA / expired / hostname mismatch → `E_TLS`. |
| Protocol | TLS 1.2 floor; negotiated version and cipher plus peer certificate SHA256 are reported in the ready line and `hello.transport.tls`. |
| Client auth | None at TLS (no mTLS); the envelope Ed25519 certificate/SAK chain remains the client identity proof. |
| Bind scope | Loopback only; wildcard/public binds are refused. TLS over a named pipe/Unix socket is refused (`E_UNSUPPORTED`). |

**WebSocket mapping:** one RFC 6455 binary message carries bytes of the mf/0 frame stream;
the frame codec is unchanged. Client frames must be masked, server frames must not; text
frames/reserved bits/unknown opcodes are protocol errors; ping/pong/close and fragmentation
are handled. The upgrade path is `/mf`; HTTP handshake failures never reach the mf hello
stage. The WebSocket payload cap is one full mf frame (`1 MiB + 4` bytes).

**CLI additions:** `transport-serve --tls-cert/--tls-key`, `transport-send` and
`transport-deliver --tls-ca/--tls-server-name`; `--tls` upgrades `tcp://`→`tls://` and
`ws://`→`wss://`. See `docs/transport-v0.md` §13.

## 2. L3 evidence (162/162)

The round 3 harness adds 50 cases and removes the 8 old fail-closed WSS/TLS skeleton cases
(the QUIC fail-closed cases remain 4): 120 − 8 + 50 = **162**.

| Group | Cases | Expectation |
|---|---:|---|
| Shared baseline (rounds 1/2) | 26 | status, handshake, accepted/duplicate, spool, restart, negative frames, cross-impl |
| Cert/SAK chain, time/replay | 32 | pinned RIK, self-signed/expired/key-swap/revocation, clock, replay, strict JSON |
| Crash recovery | 10 | crash before/after fsync, partial-tail truncation |
| Ack outbox | 8 | accepted/duplicate/rejected/resume/retry |
| Receipt state machine | 16 | accepted→delivered→consumed, terminal/duplicate/illegal |
| JCS float boundaries | 2 | signed cross-implementation float vectors |
| Named pipe | 16 | Node/Go clients, dedup, spool, version, restart |
| Unix socket | 2 | Go↔Go AF_UNIX on Windows |
| QUIC fail-closed | 4 | serve/send → non-zero + `NOT_IMPLEMENTED` |
| **TLS/WSS/ws (round 3)** | **46** | 18 ready/Node-client/Go-client acceptance over `tls`, `wss`, `ws`; 20 secure negatives (wrong CA, hostname mismatch, missing CA for both clients); 2 largest-frame-over-WSS; 4 expired-certificate; 2 pipe+TLS refusal |

Interop is Node↔Go in both directions for `tls` and `wss`; `ws` is the TLS-off control.
`conformance/l3/run-l3.mjs` launches real servers, drives Node and Go clients, validates
ack/error frames with the frozen schemas, and asserts unique case IDs.

Commands:

```powershell
npm run verify:freeze
npm run lint:spec
npm test
npm run conformance:all
npm run conformance:l2
node conformance/l3/run-l3.mjs --json <evidence>\l3.json --junit <evidence>\l3-junit.xml --evidence <evidence>\l3-run
```

## 3. Round 3 transport matrix

- Profile: `bench/transport-matrix.v0.json`; harness: `bench/transport-matrix.mjs`.
- Report: `bench/reports/20261211-transport-round3.md`; raw JSON outside the repo.
- Dimensions: loopback IPC TLS off/on, `ws`, `wss`, Windows named pipe; 1/100/1000
  connections; 1 KB / 64 KB / 1 MB-lab bodies; 2 process samples (1 MB × 1000 connections:
  1 lab sample). The 1 MB body is the largest that fits the frozen 1 MiB frame
  (1,047,075 B in this run), not 1,048,576 B of body.
- Client held constant: Node transport client, so servers are compared. Go-client parity is
  proven in L3, not timed.
- Resource facts: server `WorkingSet64`, `PeakWorkingSet64`, `PrivateMemorySize64`,
  `TotalProcessorTime`, journal bytes, sampled before/after each row.

**Headline (non-lab rows, medians across bindings/sizes):**

| Impl | Rows | Throughput (msg/s) | Ack p50 (ms) | RSS @1000 conns (MiB) | CPU/msg (ms) |
|---|---:|---:|---:|---:|---:|
| Go | 28 | **572.1** | **146.0** | **120.7** | **3.04** |
| Node | 28 | 300.3 | 229.3 | 229.1 | 3.34 |
| Rust | 0 | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |

| Impl | loopback / TLS | ws / wss | named pipe | Unix socket | QUIC | Measured rows |
|---|---|---|---|---|---|---|
| Node | measured (TLS off/on) | measured (TLS off/on) | measured (win32) | measured on WSL/Linux (1/100, 1 KB/64 KB; 1000 NOT_RUN); NOT_MEASURED on win32 | NOT_IMPLEMENTED | 42 + 8 follow-up |
| Go | measured (TLS off/on) | measured (TLS off/on) | measured (win32) | measured on WSL/Linux (1/100, 1 KB/64 KB; 1000 NOT_RUN); NOT_MEASURED on win32 | NOT_IMPLEMENTED | 42 + 8 follow-up |
| Rust | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | 0 |

The Unix follow-up measured 8 rows (2 impls × 2 sizes × 1/100 connections, 2 samples) with
the Node client held constant; it is reported separately in
`bench/reports/20261211-transport-wsl-unix.md` and is not part of the 42-row Windows counts.

Rust has no transport listener/client in this repo, so its matrix row is explicit
`NOT_IMPLEMENTED` and no Rust throughput/RSS number is inferred.

Representative 1/100/1000 rows (1 KB, loopback TLS off): Go 387.8 / 719.0 / 808.0 msg/s;
Node 367.4 / 419.7 / 436.2 msg/s. TLS adds handshake cost (Go 1 KB 1000 conns: 712.5 msg/s
vs 808.0 TLS-off; Node 442.2 vs 436.2) without changing the steady-state order of
magnitude. WSS 1 KB 1000 conns: Go 606.9, Node 459.4 msg/s.

**Recommendation**: use the **Go server** for the local transport slice (higher median
throughput, lower ack p50, lower RSS at 1000 connections), keep the **Node implementation as
the reference and interop client**. This is an operational choice from the measured
non-lab medians, not a protocol difference.

**Suggested resource caps (not enforced in this slice):**

- Server RSS cap **1536 MiB** (2.5× the non-lab measured peak, rounded up to 256 MiB).
  Non-lab max peak 530.8 MiB; max RSS at 1000 connections 418.2 MiB. The 1 MB-lab rows alone
  reached 3312.6 MiB and are explicitly not the sizing basis.
- **1000 soft / 2000 hard** connections per broker; 1000 was measured, nothing beyond it is.
- Frame cap **1,048,576 B** (frozen); one in-flight frame per connection (the protocol is
  sequential).
- TLS handshake timeout **10 s**; cap concurrent handshakes separately from established
  connections.
- Journal capacity: one fsynced line per accepted envelope; the 1 MB-lab rows wrote ~1 GB
  per 1000-message row. Rotation/retention is **NOT_IMPLEMENTED** and is the prerequisite
  for a production disk cap. Both implementations retain accepted journal records in
  memory, which is why the lab peak is large; a production spool must bound or page them.

## 4. Non-claims and limits

- **QUIC: NOT_IMPLEMENTED** (no QUIC stack wired). No QUIC number exists.
- **Rust transport: NOT_IMPLEMENTED** for every binding; the Rust row in the matrix is
  status-only. No Rust performance/resource number exists.
- **1000 named-pipe connections: NOT_IMPLEMENTED** (Windows caps one pipe name at 255
  instances).
- **Unix-socket bench: measured on WSL/Linux** at 1/100 connections (1 KB/64 KB; 1000
  NOT_RUN); Windows AF_UNIX is Go↔Go only and is not bench-comparable. The focused Unix
  medians are Go 325.4 msg/s / ack p50 127.280 ms and Node 239.6 / 138.500; see
  `bench/reports/20261211-transport-wsl-unix.md`.
- **No mTLS / client certificate**; no peer/topic/role authorization; revocation is a static
  trust-file list; no rotation/retention; this is not a production deployment or a Broker
  capacity result.
- Single Windows host, synthetic keys/envelopes, Go/Node built locally; absolute numbers are
  host-specific, relative comparisons use the same harness/client.
- The Node harness is still a P2 interop driver, not the independent D3-A black-box CLI.

## 5. Verification and rollback

- Re-run: build Go (`go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker`) and Rust
  (`cargo build --release`), then the commands in §2 and
  `node bench/transport-matrix.mjs --out <evidence>.json --report <report>.md`.
- Rollback: this is one implementation branch; `git revert 84d75de` (or reset to `0d158ab`)
  removes the WSS/TLS code and returns the bindings to NOT_IMPLEMENTED. No production data,
  service or key store is touched.
