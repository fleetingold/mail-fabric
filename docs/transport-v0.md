# Transport binding profile v0 (P2, not a frozen-spec change)

**Status**: P2 implementation profile. The frozen release `mf/1.0.0` (wire `mf/0`) does
not define transport bindings; this document records the bindings and the P2 hardening
slice used by the transport/L3 code so the two agree. It is **not** a new protocol version
and it does not change `spec/`. Peer/topic/principal policy remains a later slice. QUIC is
implemented in Go over quic-go (`quic://`, §17) and is an opt-in Rust feature (`--features
quic`, §16; `docs/quic-spike-20261213.md`); Node QUIC remains `NOT_IMPLEMENTED`. The default
Rust build does not compile QUIC. TLS and WebSocket are implemented for Node/Go in the round 3
slice described in §13 and for Rust in the round 4 slice described in §14. Round 5 (§15) adds
the Rust named pipe, Unix socket (POSIX), sender outbox and receipt state machine. A later
Node/Go/Rust mTLS slice adds opt-in client-certificate verification in §13; the Rust
named-pipe DACL is hardened in §15 and the Rust parity record is
`docs/rust-mtls-pipe-acl-20261213.md`.

## 1. Binding matrix

Status is **platform-aware**: a binding the runtime cannot open on the current host is
reported `NOT_IMPLEMENTED`, never as zero and never as a measured result.

| Binding | Node | Go | Rust | Endpoint |
|---|---|---|---|---|
| loopback IPC (`loopback-ipc`) | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | `tcp://127.0.0.1:<port>` |
| loopback TLS (`loopback-tls`) | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | `tls://127.0.0.1:<port>` |
| Windows named pipe (`named-pipe`) | IMPLEMENTED (win32) | IMPLEMENTED (win32) | IMPLEMENTED (win32) | `pipe://<name>` |
| Unix socket (`unix-socket`) | IMPLEMENTED on POSIX (Node↔Go PASS in WSL, 2026-12-11); NOT_IMPLEMENTED on Windows | IMPLEMENTED (AF_UNIX; Windows 10 + WSL Linux) | IMPLEMENTED on POSIX (Linux-target type-checked; runtime NOT_RUN on this Windows host because WSL is unavailable to SYSTEM); NOT_IMPLEMENTED on Windows | `unix://<path>` |
| WebSocket (`ws`) | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | `ws://127.0.0.1:<port>/mf` |
| WebSocket over TLS (`wss`) | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | `wss://127.0.0.1:<port>/mf` |
| QUIC (`quic`) | skeleton / NOT_IMPLEMENTED | IMPLEMENTED (quic-go, QUIC v1, TLS 1.3 ALPN `mf/0`) | feature-gated: IMPLEMENTED with `--features quic`; NOT_IMPLEMENTED in the default build | `quic://127.0.0.1:<port>` |

`transport-status` and `l3.transport.status` return this matrix per implementation and a
top-level `tls` block. The transport factory (`createServer` in Node, `NewServer` in Go)
resolves only `IMPLEMENTED` bindings; every other binding fails closed with a
`NOT_IMPLEMENTED` error. Go resolves `quic://`; Rust resolves it only when the `quic` Cargo
feature is compiled; Node parses it only to fail closed. No implementation silently pretends
a different implementation's QUIC ran.

**Why the loopback binding stays first:** it is the only same-host binding Node, Go and Rust
can all implement on this Windows host without new system services, and it satisfies the
boundary rule "listen only on a Unix socket or loopback" (`spec/protocol-v0.md` §11 W5). It
is not the production local API; the production target remains a named pipe or Unix socket.

**Named pipe:** Node, Go and Rust implement a byte-mode Windows named pipe with
`PIPE_REJECT_REMOTE_CLIENTS`. All three create every instance with an explicit protected
DACL that grants full control only to the current user and LOCAL SYSTEM; Everyone,
ANONYMOUS LOGON and any inherited/default ACE (including a dynamic logon-session SID) are
absent, and the live DACL is read back and checked. Go and Rust pass the descriptor to
`CreateNamedPipeW` atomically; Node has no create-time `SECURITY_ATTRIBUTES` API, so it
opens the live pipe with owner `READ_CONTROL|WRITE_DAC` rights through a bundled native
helper immediately after `listen()`, sets a protected DACL, reads it back, and verifies it
(with a short documented window; see `docs/pipe-acl-20261213.md`). Rust builds
`O:<user>G:<user>D:P(A;;GA;;;SY)(A;;GA;;;<user>)` from the token user SID and fails the
listener if the descriptor cannot be built; a live `GetSecurityInfo`/`GetAce` test checks
the protected flag, the exact SID set and full-control masks, and rejects Everyone
(`S-1-1-0`) and ANONYMOUS LOGON (`S-1-5-7`). In the 2026-12-13 agent session the process
token is LOCAL SYSTEM, so the live single-ACE branch was exercised; the two-ACE
(current-user) branch is covered by the SDDL unit test and awaits the desktop user session.
Windows caps one pipe name at **255 concurrent instances**; the 1000-connection bench is
therefore reported `NOT_IMPLEMENTED` for named pipes rather than approximated with a
different mechanism. The Rust binding is a minimal direct `kernel32` wrapper
(CreateNamedPipeW/ConnectNamedPipe/CreateFileW/ReadFile/WriteFile); it reuses the same
frame, hello, envelope admission and journal layers as every other binding.
Node↔Rust and Go↔Rust named-pipe interop is measured in both directions on 2026-12-13
(§15).

**Unix socket:** Node binds `unix://` on POSIX (Linux/WSL) and Go uses the standard
`net.Listen("unix", …)` / `net.Dial("unix", …)` path, which works on POSIX and on Windows
10 1803+ (AF_UNIX). Node↔Go interop over AF_UNIX is now measured in both directions on WSL
Ubuntu 24.04 (2026-12-11, 67/67 checks; `docs/wsl-unix-interop-20261211.md`). On this
Windows host Node/libuv cannot bind AF_UNIX, so the Windows Unix case remains Go↔Go. The
WSL run reached the already-running distro through a temporary USER-interactive task
because the DSH process is SYSTEM; it did not restart WSL or a service. Rust implements
the POSIX path with `std::os::unix::net`; on 2026-12-13 the Rust Linux target type-check
passed, but the runtime interop was **NOT_RUN** because this process is SYSTEM and WSL
returns `WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED` before reaching a distro. No Unix number is
claimed for Rust on this host.

## 2. Endpoint grammar

| Scheme | Form | Notes |
|---|---|---|
| `tcp` | `tcp://127.0.0.1:<port>` | Loopback only; wildcard/public binds are refused. Port `0` means an ephemeral listener port. |
| `tls` | `tls://127.0.0.1:<port>` | Raw mf/0 frames over TLS. Requires server `--tls-cert/--tls-key`; client requires `--tls-ca`. |
| `ws` | `ws://127.0.0.1:<port>/mf` | RFC 6455 WebSocket, TLS off. Path must be `/mf`. |
| `wss` | `wss://127.0.0.1:<port>/mf` | WebSocket over TLS; same certificate/trust rules as `tls://`. |
| `pipe` | `pipe://<name>` (also accepts `pipe://./pipe/<name>` / `\\.\pipe\<name>`) | Windows only; `<name>` matches `[A-Za-z0-9._-]{1,200}`. TLS is not layered over a pipe. |
| `unix` | `unix://<absolute-path>` (`unix:///tmp/mf.sock` on POSIX, `unix://C:/tmp/mf.sock` on Windows) | Absolute path only. A stale socket at the path is removed; a non-socket path is refused. TLS is not layered over a Unix socket. |
| `quic` | `quic://127.0.0.1:<port>` | QUIC v1 over loopback UDP, TLS 1.3 only, ALPN `mf/0`. Server requires `--tls-cert/--tls-key`; client requires `--tls-ca` (pinned CA). No plaintext mode; `--tls` is a no-op. Go and Rust `--features quic` implement it; Node fails closed. |

`--tls` is accepted as an alias that upgrades `tcp://` to `tls://` and `ws://` to
`wss://`; applying it to a pipe or Unix endpoint is refused (`E_UNSUPPORTED`) rather than
pretending TLS exists there.

`transport-serve` prints exactly one `MF_TRANSPORT_READY {json}` line with `impl`, `binding`,
the actual `endpoint`, `pid`, the TLS facts (`tls.active`, certificate fingerprint/subject/
issuer/SAN/validity), the trusted realm names and the journal recovery summary, then serves
until SIGINT/SIGTERM.

## 3. State matrix (L3 slice, current host)

| Capability | loopback-ipc | loopback-tls | ws | wss | named-pipe | unix-socket | QUIC |
|---|---|---|---|---|---|---|---|
| Node listen/connect | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED (win32) | NOT_IMPLEMENTED (win32) | NOT_IMPLEMENTED |
| Go listen/connect | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED (win32) | IMPLEMENTED (AF_UNIX) | IMPLEMENTED (quic-go) |
| Rust listen/connect | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED | IMPLEMENTED (win32) | IMPLEMENTED (POSIX; NOT_IMPLEMENTED on Windows) | NOT_IMPLEMENTED |
| L3 interop on this host | Node↔Go and Node/Go↔Rust, both directions | Node↔Go and Node/Go↔Rust, both directions | Node↔Go and Node/Go↔Rust, both directions | Node↔Go and Node/Go↔Rust, both directions | Node↔Go and Node/Go↔Rust, both directions (2026-12-13) | Node↔Go both directions (WSL/Linux); Go↔Go (Windows); Rust NOT_RUN (SYSTEM/WSL) | Go client↔Rust `--features quic` server, both directions (2026-12-13, 11/11) |
| Cert/SAK chain + replay | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Go/Rust POSIX code); Rust runtime NOT_RUN | — |
| Ack outbox / crash recovery | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Go/Rust POSIX code); Rust runtime NOT_RUN | — |
| Receipt state machine | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Node/Go/Rust) | IMPLEMENTED (Go/Rust POSIX code); Rust runtime NOT_RUN | — |
| Bench on this host | Node/Go + Rust 1/100/1000 | Node/Go + Rust 1/100/1000 | Node/Go + Rust 1/100/1000 | Node/Go + Rust 1/100/1000 | Node/Go + Rust 1/100; 1000 NOT_IMPLEMENTED (255-instance cap) | Node/Go 1/100 at 1 KB/64 KB (WSL/Linux); 1000 NOT_RUN; Windows NOT_MEASURED; Rust NOT_RUN | NOT_MEASURED (interop only; no QUIC bench) |
| Client authentication | envelope Ed25519 + cert/SAK chain | same + pinned server cert | same | same + pinned server cert | same | same | — |

The matrix in `transport-status` carries the platform and a `skeleton` flag (`true` for
Node QUIC, `false` for the Go and Rust feature builds). Numbers exist only where the bench
actually ran; see
`bench/reports/20261211-transport-round3.md` (Node/Go Windows),
`bench/reports/20261211-transport-wsl-unix.md` (WSL/Linux Unix socket) and
`bench/reports/20261211-rust-transport.md` (Rust). Rust measured 1 KB and 64 KB at
1/100/1000 over loopback IPC, loopback TLS, ws and wss, plus a loopback-IPC-only 1 MB-lab
row (largest frame that fits the frozen 1 MiB bound). Round 5 adds Rust named-pipe
interop and a focused Rust named-pipe bench (`bench/reports/20261213-rust-parity.md`);
1000 named-pipe connections remain `NOT_IMPLEMENTED` because of the Windows 255-instance
cap. The Rust Unix socket is Linux-target type-checked but its runtime row is `NOT_RUN`
on this Windows host because WSL is unavailable to the SYSTEM process. The Rust sender
outbox/receipt state machine is implemented and exercised by the same interop harness.

## 4. Frames and strict JSON

Exactly the frozen frame from `spec/protocol-v0.md` §4.1, unchanged for every binding:

- 4-byte big-endian unsigned length, then that many UTF-8 JSON bytes;
- `0 < len <= 1 048 576`; zero length and oversize are rejected;
- the body is exactly one JSON object; invalid JSON is rejected;
- unknown top-level fields are ignored.

Node, Go and Rust now use a **strict JSON parser** for frames, journal lines, certificate JSON,
trust files and local state files. It rejects:

- duplicate object keys at any nesting level (the standard parsers keep the last value);
- nesting deeper than 32 (`E_PROTO`);
- a UTF-8 BOM, invalid UTF-8 and non-finite numbers (including `1e400`);
- lone surrogate escapes and trailing non-whitespace data.

The JCS canonicalizer is used for the signed field set and the SAK certificate body. Node
uses ECMAScript `JSON.stringify` number formatting (already RFC 8785-compatible). Go uses a
dedicated JCS encoder (`jcs.go`) and Rust uses `transport/json.rs`; both implement the
ECMAScript shortest-round-trip layout, including `-0 → 0`, `1e+30`, `1e-7`, `0.002`,
`9007199254740992`, `5e-324` and `1.7976931348623157e+308`. The L3 harness proves these
boundaries through a real cross-implementation signature check for Node/Go, and the Rust
interop suite sends the same float boundary envelope to the Rust server
(`impl/rust/tests/interop.mjs`, case `rust-server.security.rejections`).

## 5. Handshake

The first client frame MUST be a `hello`:

```json
{ "type": "hello", "v": 0, "version": { "min": 0, "max": 0 },
  "impl": "node-client", "capabilities": ["ack", "dedup"] }
```

The server replies with a `hello` carrying the negotiated intersection:

```json
{ "type": "hello", "v": 0, "version": { "min": 0, "max": 0 },
  "impl": "go", "capabilities": ["ack", "dedup", "spool", "cert-chain", "replay-cache"],
  "realm": "wsl-b" }
```

- Only major version `0` is accepted; no intersection → `E_VERSION` error frame, then close.
- A second `hello`, a non-hello first frame, or a malformed hello → `E_PROTO`.
- The handshake carries no authentication. The envelope certificate chain is the identity
  proof; ack frames are unsigned per frozen §6 and rely on the channel.

## 6. Trust, certificate/SAK chain and admission

Trust is an out-of-band JSON file supplied by the caller; the broker never reads a Windows
key store, DPAPI, `.credentials.yaml`, mailbox or role file.

```json
{
  "v": 0,
  "realms": {
    "win-a": {
      "rik_key_id": "rik-win-a-20261211",
      "rik_pub": "<base64url 32-byte Ed25519 public key>",
      "rik_fingerprint": "SHA256:<64 lower-case hex>",
      "revoked_key_ids": ["sak-win-a-old"],
      "revoked_sak_pubs": ["<base64url SAK public key>"]
    }
  }
}
```

- `rik_fingerprint` is `SHA256(raw 32-byte RIK public key)`, lower-case hex with a `SHA256:`
  prefix. It must match `rik_pub` exactly or the trust file is rejected.
- The SAK certificate is base64url strict JSON with the frozen shape
  (`spec/schemas/sak-cert.v0.schema.json`). Its signed body is the JCS of
  `v,type,realm,subject,sak_pub,capabilities,valid_from,valid_until,rik_key_id`; `sig`
  (Ed25519, `key_id == rik_key_id`) is outside the signed body.
- `cert.rik_fingerprint` must equal the pinned trust entry; `cert.sak_cert` must verify
  under the pinned RIK, not under its own `sak_pub`. A self-signed certificate (or
  `sak_pub == rik_pub`) is rejected with `E_SIGNATURE`.
- `cert.realm/subject.kind/subject.id` must equal `envelope.from`; `sig.key_id` must equal
  `from.key_id`; the envelope signature must verify under `cert.sak_pub`. Key substitution
  fails at one of these checks; revoked key ids/SAK keys fail with `E_KEY_REVOKED`.
- The certificate `valid_from..valid_until` must cover `issued_at` and `now`; expired or
  not-yet-valid certificates fail with `E_KEY_EXPIRED`.
- Envelopes are accepted only when `abs(now - issued_at) <= 300 s`, `expires_at > now` and
  `expires_at - issued_at <= 30 d` (`E_CLOCK`, `E_TTL_EXPIRED`, `E_PROTO`). Limits are
  defaults in the trust profile and are not silently widened.
- The replay cache key is `(from.realm, from.key_id, nonce)` with a 24 h TTL and a bounded
  capacity. It is rebuilt from the durable journal at startup, so a restart does not forget
  a nonce that was already accepted. A duplicate message id is checked first and returns
  `ack.state=duplicate`; a different id with the same nonce returns `E_REPLAY`.
- Unknown realm → `E_REALM_UNKNOWN`. Malformed frame/fields → `E_PROTO` / `E_TOO_LARGE`.
  All chain/timestamp failures that have a usable envelope id are `ack.state=rejected` with
  a non-retryable frozen code.

## 7. Ack and error frames

Ack frames use the frozen `spec/schemas/ack.v0.schema.json` shape: `type=ack`, `v=0`,
`id=ack-<uuidv7>`, `ts`, `stream_id`, `payload {ack_for, state, code, detail, at, by
{realm, broker}}`. `by.realm` is the server's configured realm (`--realm`, default `local`);
`by.broker` is `mf-node` or `mf-go`. `ack_for` is the envelope UUIDv7.

Error frames use the frozen `spec/schemas/error.v0.schema.json` shape with the
code/num/retryable triple from `spec/errors.v0.json`. This slice can emit `E_PROTO`,
`E_VERSION`, `E_UNSUPPORTED`, `E_TOO_LARGE`, `E_REALM_UNKNOWN`, `E_SIGNATURE`,
`E_KEY_EXPIRED`, `E_KEY_REVOKED`, `E_REPLAY`, `E_CLOCK`, `E_POLICY`, `E_TTL_EXPIRED`,
`E_DELIVERY_FAILED`, `E_INTERNAL`, `E_UNAVAILABLE` and `E_SHUTDOWN`.

## 8. Dedup, spool, replay and crash recovery: one journal record

The frozen §8.1.2 rule requires dedup and inbox/accepted state to be written in the same
transaction before delivery. This slice uses one append-only journal per state directory,
split into bounded segments:

`<state-dir>/transport-journal.jsonl`

Each line is one accepted envelope:

```json
{ "v": 0, "type": "accepted", "key": "<origin_realm>:<msg_id>",
  "msg_id": "<uuidv7>", "origin_realm": "<realm>",
  "received_at": "<UTC ms>", "envelope": { "...": "..." } }
```

- The line is written with `O_APPEND`, fsynced, and only then is the ack sent. The journal
  lock also covers the dedup and replay checks, so two concurrent same-nonce envelopes
  cannot both append.
- A duplicate key is never appended; the ack is `duplicate`.
- On startup the journal is read with the strict parser. A **complete** but malformed line,
  a duplicate dedup key or a record whose `msg_id`/`origin_realm`/`envelope` disagree is
  fail-closed (`E_INTERNAL`, no delivery guess).
- An **incomplete trailing line** is not a committed record: it was never fsynced and never
  acknowledged. Startup truncates exactly that tail (and fsyncs), reports
  `journal.truncated_bytes` in the ready line, and continues. Committed lines are never
  discarded.
- The replay cache is rebuilt from the accepted records; no extra hot-path fsync is needed.
- Test-only crash hooks: `MF_TRANSPORT_CRASH_BEFORE_APPEND=1` exits 98 before the append;
  `MF_TRANSPORT_CRASH_AFTER_APPEND=1` exits 99 after the fsynced append and before the ack.
  The L3 harness proves that a retry after either crash loses nothing and duplicates nothing.
- `transport-spool --state-dir <dir>` returns the records in append order plus the recovery
  summary.
- This is test/P2 state under a caller-provided directory, never the real mailbox.

### 8.1 Rotation, retention and compaction (Node/Go/Rust)

The active file is `transport-journal.jsonl`; sealed files are
`transport-journal.<seq>.jsonl`. Before an append that would exceed
`segment_max_bytes`, the active file is fsynced, renamed to the next sequence and a new
active file starts. Startup reads sealed segments in sequence order and then the active
file, so dedup keys, spool order and the replay cache survive rotation and restart. A
rotation failure is reported in `journal.rotation_error`; the append still goes to the
active file and remains durable, so rotation is never a correctness dependency.

Storage policy is a separate strict JSON file (`--journal-policy <path>`), not part of the
trust document or the frozen protocol:

```json
{
  "v": 0,
  "segment_max_bytes": 67108864,
  "retention": {
    "max_age_days": 0,
    "max_total_bytes": 0,
    "apply_on_open": false
  }
}
```

| Key | Accepted range | Default | Meaning |
|---|---|---|---|
| `segment_max_bytes` | 1 KiB..1 GiB | 64 MiB | rotate before an append that would exceed this bound |
| `retention.max_age_days` | `0` or 1..3650 | `0` (disabled) | records older than the cutoff are eligible for deletion/compaction |
| `retention.max_total_bytes` | `0` or 1 KiB..1 TiB, and `>= segment_max_bytes` | `0` (disabled) | hard sealed-segment byte cap |
| `retention.apply_on_open` | boolean | `false` | apply (not just report) the policy during server open |

Unknown keys, out-of-range values and a `max_total_bytes` below `segment_max_bytes` are
configuration errors. The conservative default deletes nothing and only bounds the active
file by rotation.

Maintenance (`transport-journal-maintain`) is a dry-run report unless `--apply` is given;
the server applies it at open only when `apply_on_open` is true. A plan lists whole sealed
segments to delete and per-segment compaction rewrites, with byte/record before/after
counts. Safety rules:

- The active file is never deleted. Age retention may rewrite it in place to drop expired
  records; size retention reports `over_cap` instead of deleting it.
- Whole-segment deletion and rewrite apply only to **committed, fsynced** records. An
  incomplete or malformed sealed segment is fail-closed and is never cleanup input.
- A partially expired sealed (or active) segment is rewritten atomically with
  tmp-file + fsync + rename; a crash leaves either the old or the new complete file.
- Retention bounds the dedup/replay window: a record removed with its segment is no longer
  a dedup key and can be accepted again. The plan/report states this by listing the exact
  removed segments; it is never silent. The replay cache is rebuilt from the retained
  records after every apply.
- The report is emitted by `transport-journal-maintain` and included as
  `journal.retention` in the `MF_TRANSPORT_READY` line when a limit is configured. When the
  server applied maintenance at open, `journal.last_maintenance` carries the applied
  delete/compact list (so automatic `apply_on_open` is still visible, not silent).

Node, Go and Rust implement the same policy, segment naming, command and report fields;
see [`docs/journal-retention-20261213.md`](./journal-retention-20261213.md) for the slice
record, tests, cross-read evidence and compatibility notes. A Rust journal written before
segmentation (a single `transport-journal.jsonl`) opens unchanged and rotates later; a
binary downgrade after rotation still needs the manual merge recorded there.

## 9. Sender ack state machine (outbox)

Node, Go and Rust implement the same durable per-envelope outbox under `<state-dir>/outbox/`:

| State | Meaning | Next |
|---|---|---|
| `pending` | prepared / retryable wait | `sending`, `timeout`, `expired`, `failed` |
| `sending` | one attempt is in flight; persisted before the socket write | `accepted`, `duplicate`, `rejected`, `pending`, `timeout`, `expired`, `failed` |
| `accepted` | ack.state=accepted, persisted | terminal success |
| `duplicate` | ack.state=duplicate, dedup hit | terminal success (idempotent) |
| `rejected` | terminal non-retryable ack/error | terminal |
| `timeout` | retry deadline elapsed | terminal |
| `expired` | envelope TTL elapsed | terminal |
| `failed` | local invariant/ack-shape failure | terminal |

- Each transition is written with tmp-file + fsync + atomic rename before the side effect it
  describes. Retries reuse the exact same envelope id and stored envelope bytes, so a resend
  after a lost ack returns `duplicate` and never creates a second journal record.
- Retryable transport/error conditions use the frozen retry classification with exponential
  backoff (default 1 s → 2 s → 5 s → 15 s → 60 s) until the outbox deadline. A non-retryable
  `ack.state=rejected` is terminal and records the code.
- Re-running `transport-deliver` for a terminal `accepted`/`duplicate` record is a no-op.
  Reusing an envelope id with different bytes is rejected (`E_PROTO`).

## 10. Receipt state machine (end-to-end)

A receipt is a signed envelope with `topic=receipt`; Node, Go and Rust validate it through
the same cert/SAK chain and time window as any other envelope before touching state. State
is stored per message under `<state-dir>/receipts/<msg_id>.json`.

| State | Allowed next states |
|---|---|
| `accepted` | `delivered`, `failed`, `expired`, `rejected`, `revoked` |
| `delivered` | `consumed`, `failed`, `expired`, `revoked` |
| `consumed` | terminal |
| `failed` / `expired` / `rejected` / `revoked` | terminal |

- `receipt_for` is a UUIDv7 and must equal both `reply_to` and the original envelope id;
  `to` must be the original `from`; `expect` must be `none`.
- `receipt_state` must be one of the seven frozen states; `failed`, `rejected`, `expired`
  and `revoked` require a `receipt_code` from the frozen table (`consumed` does not). A
  receipt whose `receipt_for` is itself a receipt is ignored to stop receipt storms.
- Duplicate receipt ids are idempotent no-ops (dedup by `(from.realm, id)`); a backwards or
  illegal transition is rejected without changing the persisted state; a signature/chain
  failure never updates state.
- `transport-receipt-apply` and `transport-receipt-state` are test/P2 CLI surfaces.

## 11. CLI and control surface

Node, Go and Rust expose the same commands:

```text
transport-serve --listen tcp://127.0.0.1:<port>|tls://127.0.0.1:<port>|
                        ws://127.0.0.1:<port>/mf|wss://127.0.0.1:<port>/mf|
                        pipe://<name>|unix://<path>
                --trust <file> --state-dir <dir> [--realm <realm>] [--tls]
                [--tls-cert <pem> --tls-key <pem>] [--journal-policy <file>]
transport-send  --endpoint <endpoint> --envelope-file <file> [--handshake-only]
                [--tls] [--tls-ca <pem>] [--tls-server-name <name>]
transport-deliver --endpoint <endpoint> --envelope-file <file> --state-dir <dir>
                  [--tls] [--tls-ca <pem>] [--tls-server-name <name>]
                  [--max-attempts N] [--retry-window-ms N] [--backoff-ms 1,2,5]
transport-outbox --state-dir <dir> [--id <envelope-id>]
transport-receipt-apply --state-dir <dir> --trust <file> --receipt-file <file>
transport-receipt-state --state-dir <dir> --msg-id <uuidv7>
transport-status
transport-spool --state-dir <dir>
transport-journal-maintain --state-dir <dir> [--journal-policy <file>]
                           [--apply] [--now <RFC3339 UTC>]
```

`--public-key` is intentionally removed: a raw pinned SAK without a chain would defeat the
self-signed/key-substitution checks. `--trust` is required for serve/receipt operations.
`--tls` upgrades `tcp://`→`tls://` and `ws://`→`wss://`; a secure endpoint requires the
server certificate/key (`--tls-cert`/`--tls-key`) and the client CA pin (`--tls-ca`).
Control-channel additions (test-only, `spec/control-v0.md` channel):

- `l3.transport.status` → the binding matrix and the `tls` capability block;
- `l2.transport.info` → the legacy probe shape; Node/Go/Rust report `local_ipc`, `tls`, `ws`
  and `wss` as `IMPLEMENTED`, the platform-local socket/pipe as available, and Go plus the
  Rust `--features quic` build report QUIC `IMPLEMENTED`; Node QUIC remains
  `NOT_IMPLEMENTED`. Rust reports named pipe `IMPLEMENTED` on Windows and Unix socket
  `IMPLEMENTED` on POSIX, with the other row `NOT_IMPLEMENTED`.

All three implementations expose `transport-serve`, `transport-send`, `transport-deliver`,
`transport-outbox`, `transport-receipt-apply`, `transport-receipt-state`, `transport-spool`,
`transport-journal-maintain` and `transport-status`. `--now` is a test/evidence
clock for the maintenance command, not a server clock override.

Apply is explicit: `transport-journal-maintain` without `--apply` emits the same plan the
server would report and changes no file. With `--apply` it deletes only whole eligible
sealed segments and rewrites partially expired segments atomically. The command assumes it
is the only writer; stop the server before applying maintenance against a live directory.

## 12. Known limits and security boundaries

- TCP binds only `127.0.0.1`; wildcard/public binds are refused.
- Named pipe sets `PIPE_REJECT_REMOTE_CLIENTS`; Node and Go also enforce a protected DACL
  for the current user and LOCAL SYSTEM (verified against the live pipe in
  `docs/pipe-acl-20261213.md`). Node applies it after `listen()` and therefore has a short
  pre-DACL window; Go creates each instance with the descriptor. Rust keeps the process
  default DACL (`NOT_IMPLEMENTED` for ACL hardening), and client impersonation is not done
  by any implementation.
- Go named-pipe deadline methods are no-ops (synchronous `ReadFile`/`WriteFile` cannot be
  cancelled by a deadline); the bench and L3 cases do not depend on them.
- Unix-socket file cleanup is best-effort; a stale socket is removed only when it is a
  socket, a non-socket path is refused.
- Journal rotation/retention/compaction is implemented in Node, Go and Rust with the same
  segment naming, policy schema, dry-run/apply behavior and report fields. There is no
  background scheduler or daemon: retention is applied at open only with
  `retention.apply_on_open`, or by an explicit `transport-journal-maintain --apply`; the
  maintenance command assumes an exclusive writer. A Rust journal from before segmentation
  opens unchanged; a binary downgrade after rotation needs the merge step in
  `docs/journal-retention-20261213.md`.
- Retention defaults to disabled. Enabling it bounds the dedup/replay window to the retained
  segments; the maintenance report lists every removed segment, and a record removed with its
  segment can be accepted again.
- The Unix-socket bench is measured on WSL/Linux at 1/100 connections (1 KB/64 KB; Node
  client constant; 2 samples). 1000 is **NOT_RUN** and Windows AF_UNIX is Go↔Go only, so
  the Windows rows are not bench-comparable; see
  `bench/reports/20261211-transport-wsl-unix.md` and `docs/wsl-unix-bench-20261211.md`.
- TLS is server-authenticated by default. Node, Go and Rust support opt-in mTLS
  (`--tls-client-ca` plus `--tls-client-cert`/`--tls-client-key`): a client certificate
  chained to the pinned client CA and currently valid is mandatory. Without mTLS the
  envelope Ed25519 certificate/SAK chain remains the client identity proof; TLS is channel
  protection, not authorization. Rust supports the same opt-in mTLS material. mTLS is also
  defined over `quic://` (M3.1): with `--tls-client-ca` the server requests and verifies a
  client certificate during the QUIC TLS 1.3 handshake, and the client presents
  `--tls-client-cert`/`--tls-client-key`; see `docs/quic-mtls-20261214.md`.
- QUIC is implemented in Go over quic-go (§17) and in Rust behind `--features quic` (§16);
  Node `quic://` remains `NOT_IMPLEMENTED` and fails closed. Go↔Rust QUIC interop passed
  accepted + duplicate + replay in both directions on 2026-12-13 (11/11,
  `impl/go/tests/quic-interop.mjs`), with the client pinning one CA and ALPN `mf/0`. The
  M3.1 slice added mTLS in both directions plus no-cert, unknown-CA, expired and self-signed
  negatives (23/23, 2026-12-14). Go↔Go single-stream throughput is measured by
  `BenchmarkQUICStream` (same doc); no Node QUIC, 0-RTT, migration, datagram, multi-stream,
  Rust or cross-implementation throughput claim is made. The Go module now requires Go 1.24+
  because quic-go v0.59.1 does; the dependency is pure Go.
- The Rust slice implements loopback IPC/TLS/ws/wss, the Windows named pipe, the POSIX Unix
  socket, the sender outbox/receipt state machine (round 5) and the feature-gated QUIC spike
  (Windows runtime verified). The Rust Unix socket is Linux-target type-checked but its
  runtime was **NOT_RUN** on this Windows host because WSL is unavailable to the SYSTEM
  process; it is not claimed as measured.
- Rust TCP TLS uses rustls 0.23 with the pure-Rust RustCrypto provider; the QUIC feature uses
  rustls' TLS 1.3 QUIC cipher-suite wiring from the `ring` provider. Both are test/P2-grade,
  not FIPS-validated and not production crypto claims. mTLS client-certificate
  verification uses rustls `WebPkiClientVerifier` pinned to the caller-supplied client CA.
  `impl/rust/.cargo/config.toml` selects getrandom's `windows_legacy` backend through the
  bundled `advapi32` import library. The default Windows GNU build needs no C toolchain; only
  the `quic` feature (ring) needs MinGW `gcc`/`dlltool` on `PATH`. This is a build-environment
  requirement, not a protocol change.
- The Rust server uses one thread per connection (256 KiB stack); the 1 MB-lab row at 1000
  connections reached about 1.0 GiB peak working set. The 1 KB/64 KB rows stayed at or below
  213 MiB peak across the four bindings.
- Peer/topic/principal/role policy is not implemented; a valid chain is authentication, not
  authorization.
- Revocation is a static trust-file list; there is no online revocation distribution.
- No mailbox, `owner.json`, `roleOwners`, `.credentials.yaml`, DPAPI or key-store access.
- No production deployment and no push from the implementation worktree.
- L3/round 3 evidence is synthetic (ephemeral test RIK/SAK and X.509 CA/leaf keys, synthetic
  envelopes) and lives outside the repo; `docs/wss-tls-round3-20261211.md` records the
  commands, counts and raw-data path.

## 13. TLS and WebSocket slice (round 3)

**Scope**: Node, Go and Rust implement `tls://`, `ws://` and `wss://` over the same frozen
frame, hello, envelope/ack, certificate/SAK chain, replay and journal path as the plaintext
bindings. `spec/` is untouched; this is a transport profile addition, not a protocol
version. Opt-in mTLS is implemented by all three bindings as described below; the Rust
parity record is `docs/rust-mtls-pipe-acl-20261213.md`.

**Certificate and trust semantics (identical in Node, Go and Rust):**

| Concern | Rule |
|---|---|
| Server material | `--tls-cert` leaf PEM + `--tls-key` private-key PEM. The key is checked against the certificate public key at startup; a mismatched pair is `E_TLS_CONFIG`. |
| Client trust | `--tls-ca` PEM CA bundle replaces (never augments) the system trust store. No CA file → `E_TLS_CONFIG`; a file with no certificate → `E_TLS_CONFIG`. |
| Identity | The server certificate must chain to the pinned CA, be currently valid, and match `127.0.0.1` (IP SAN) or an explicit `--tls-server-name`. Wrong CA, expired certificate and hostname mismatch fail with `E_TLS`. |
| Protocol floor | TLS 1.2; the negotiated version/cipher and peer certificate SHA256 are reported in `hello.transport.tls` and the ready line, not assumed. |
| Client authentication (mTLS) | Opt-in via `--tls-client-ca` PEM: client-certificate request and verification are enabled, so a client certificate is mandatory, must chain to that CA and must be currently valid. A client presents `--tls-client-cert` + `--tls-client-key` (both required together; a half pair is `E_TLS_CONFIG`). Without `--tls-client-ca` no client certificate is requested and the envelope chain is the client identity proof. |
| mTLS rejection | No certificate, unknown/forged CA, expired certificate and self-signed certificate are rejected during the TLS handshake, before any mf hello or frame. In TLS 1.3 the server can send its Finished before validating the client certificate, so a rejected client may see a post-handshake alert or close; the client reports that as `E_TLS` (`TLS channel failed before hello`) and never sends a usable hello. |
| mTLS facts | The ready line and `hello.transport.tls` carry `client_cert_required` / `client_ca_count`; the server connection reports `peer_cert_present`, peer fingerprint and CN, and the client reports `client_cert_subject_cn` / `client_cert_issuer_cn` / `client_cert_fingerprint`. |
| Scope | Same-host, loopback-only; no public/wildcard bind. |

**WebSocket mapping**: one RFC 6455 binary message carries bytes of the mf/0 frame stream;
the mf frame codec (4-byte length + strict JSON) is unchanged. Client-to-server frames must
be masked, server-to-client frames must not be; text frames, reserved bits and unsupported
opcodes are protocol errors; ping/pong/close and fragmentation are handled. The upgrade path
is `/mf`; a bad HTTP handshake is rejected with an HTTP error and never reaches the mf hello
stage.

**CLI examples**:

```powershell
# server (WSS); a self-signed test CA/leaf lives outside the repo
transport-serve --listen wss://127.0.0.1:0/mf --trust trust.json --state-dir state `
  --tls-cert server.pem --tls-key server.key.pem
# client
transport-send --endpoint wss://127.0.0.1:<port>/mf --envelope-file env.json --tls-ca ca.pem
# mTLS server/client: the client certificate is mandatory and pinned to client-ca.pem
transport-serve --listen wss://127.0.0.1:0/mf --trust trust.json --state-dir state `
  --tls-cert server.pem --tls-key server.key.pem --tls-client-ca client-ca.pem
transport-send --endpoint wss://127.0.0.1:<port>/mf --envelope-file env.json --tls-ca ca.pem `
  --tls-client-cert client.pem --tls-client-key client.key.pem
# raw TLS and plaintext WebSocket use tls:// and ws:// with the same rules
```

At round 3, **QUIC** was still `NOT_IMPLEMENTED` (no QUIC stack wired); it is never measured
or assigned a number. The round 3 results are in
`bench/reports/20261211-transport-round3.md` and the slice record is
`docs/wss-tls-round3-20261211.md`.

## 14. Rust transport slice (round 4)

**Scope**: Rust implements `tcp://`, `tls://`, `ws://` and `wss://` over the same frozen
frame, hello, envelope/ack, certificate/SAK chain, strict JSON/JCS, replay cache and one-
fsync dedup+spool journal as Node/Go. `spec/` is untouched. At round 4 the Windows named
pipe, Unix socket and QUIC were `NOT_IMPLEMENTED`, and `transport-deliver`/
`transport-outbox`/receipt commands were not implemented; round 5 (§15) adds the named
pipe, POSIX Unix socket and the sender outbox/receipt state machine.

**TLS provider**: rustls 0.23 with the pure-Rust RustCrypto provider
(`rustls-rustcrypto 0.1.0-pre.0`). The provider was chosen because the frozen host is
`x86_64-pc-windows-gnu` with a linker-only GCC in the Rust sysroot and no assembler/C
compiler; `ring` and `aws-lc-rs` cannot be built there. The provider carries an upstream
"do not use in production" warning; this slice is test/P2 only and does not claim a
FIPS/audited TLS stack. Certificates, pinning, hostname checking, TLS 1.2 floor and the
ready/hello TLS facts are the same profile as §13.

**Interop evidence**: `impl/rust/tests/interop.mjs` drives the Rust server with the Node and
Go clients and the Rust client with the Node server over loopback IPC, TLS, ws and wss. It
also covers strict-JSON/version/oversize fail-closed frames, tampered signatures, replay,
self-signed/expired/policy/unknown-realm rejections, JCS float boundaries, cross-client
dedup, restart dedup persistence and both journal crash hooks (`MF_TRANSPORT_CRASH_BEFORE_
APPEND=1` exit 98, `MF_TRANSPORT_CRASH_AFTER_APPEND=1` exit 99). Raw JSON is outside the
repo under the Rust transport evidence directory.

**Bench evidence**: `bench/reports/20261211-rust-transport.md` records the Rust 1/100/1000 ×
1 KB/64 KB matrix over loopback IPC, loopback TLS, ws and wss (Node client, Rust server) and
the loopback-IPC-only 1 MB-lab row.

## 15. Rust transport parity (round 5, 2026-12-13)

**Scope**: P2 transport parity, not a protocol change. `spec/` is untouched and the wire
stays `mf/0` (`mf/1.0.0`). Rust adds:

- `pipe://<name>` on Windows, a byte-mode named pipe with `PIPE_REJECT_REMOTE_CLIENTS`,
  implemented directly over `kernel32` (CreateNamedPipeW / ConnectNamedPipe / CreateFileW /
  ReadFile / WriteFile / CloseHandle). It reuses the same frame codec, hello handshake,
  Ed25519 certificate/SAK admission, replay cache and one-fsync dedup+spool journal as the
  TCP bindings. Limits are: Rust uses the process default DACL (Node applies the protected
  DACL after `listen()`, Go passes it to `CreateNamedPipeW`), no TLS over the pipe, no
  readable/write deadline on synchronous pipe I/O, and the Windows 255-instance cap.
- `unix://<absolute-path>` on POSIX, using `std::os::unix::net`; a stale socket is removed
  only when it is a socket, a non-socket path is refused. TLS is not layered over a Unix
  socket. Windows builds report this binding `NOT_IMPLEMENTED`.
- Sender outbox and receipt state machine, matching Node/Go: `<state-dir>/outbox/` per
  envelope, `<state-dir>/receipts/<msg_id>.json` per message, tmp-file + fsync + atomic
  rename, the same legal transition tables, the same enclosing `transport-deliver` /
  `transport-outbox` / `transport-receipt-apply` / `transport-receipt-state` CLI, and the
  same ack/error classification (including retry after a lost ack).

**Interop matrix on this Windows host (2026-12-13)**:

| Direction | Binding | Result |
|---|---|---|
| Node client → Rust server | named-pipe | PASS (accepted + duplicate) |
| Go client → Rust server | named-pipe | PASS (accepted + duplicate) |
| Rust client → Node server | named-pipe | PASS (accepted) |
| Rust client → Go server | named-pipe | PASS (accepted) |
| Rust CLI → Rust server | loopback-ipc | PASS (outbox accepted / idempotent resume / rejected) |
| Rust CLI → Rust server | loopback-ipc | PASS (outbox pending → duplicate after crash-after-fsync, one journal record) |
| Rust CLI receipt apply/state | loopback-ipc state | PASS (accepted → delivered → consumed, duplicate no-op, terminal-backwards and tampered rejected) |
| Node/Go client → Rust server | loopback/tls/ws/wss | PASS (round 4 suite, re-run) |
| Rust client → Node server | loopback/tls/ws/wss | PASS (round 4 suite, re-run) |
| Node client → Rust server | unix-socket | **NOT_RUN** — WSL unavailable to the SYSTEM process (`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`) |
| Go client → Rust server | unix-socket | **NOT_RUN** — same reason |

The harness is `impl/rust/tests/interop.mjs`; the run on 2026-12-13 passed **33/33** cases
(20 round-4 cases plus 13 round-5 named-pipe/outbox/receipt cases). Raw JSON and logs live
outside the repo under `obs/evidence/mf-rust-parity-20261213/`.

**Unix build check**: the Rust source was type-checked against
`x86_64-unknown-linux-gnu` with a temporary rustup toolchain (`cargo check --release
--target x86_64-unknown-linux-gnu --locked`, exit 0). That proves the POSIX module compiles;
it does not prove runtime behavior, and no Unix throughput or interop number is claimed.

**Bench status on this host**:

| Rust binding | 1 / 100 connections | 1000 connections |
|---|---|---|
| loopback-ipc, loopback-tls, ws, wss | MEASURED (round 4) | MEASURED (round 4) |
| named-pipe | MEASURED (round 5 focused run, 1 KB/64 KB) | NOT_IMPLEMENTED (255-instance Windows cap) |
| unix-socket | NOT_RUN (SYSTEM/WSL) | NOT_RUN |
| QUIC | NOT_MEASURED (feature-gated spike; default build NOT_IMPLEMENTED) | NOT_RUN |

The focused round-5 report is `bench/reports/20261213-rust-parity.md`. The transport matrix
profile and harness now include Rust named-pipe rows; the Rust Unix row is explicitly
`NOT_RUN` on Windows instead of being assigned invented numbers.

**Still out of scope**: Node QUIC, Node↔Rust QUIC, QUIC benchmarking, 0-RTT/migration/
multi-stream/datagrams, QUIC mTLS/client certificates, Rust policy enforce/registry/RIK,
client impersonation on the named pipe, Unix runtime interop on this Windows host (a WSL
script is ready for the desktop-5656 session; see `scripts/rust-hardening-wsl.sh`), and any
production deployment or push. Go↔Rust QUIC interop is in scope (§17); Rust mTLS and
named-pipe ACL are in scope but their WSL/desktop-user checks remain pending.
(Rust journal rotation/retention landed in the following slice; see
`docs/journal-retention-20261213.md`.)

## 16. Rust QUIC spike (2026-12-13)

**Update (2026-12-13, Go slice)**: Go now implements `quic://` (§17) and Go↔Rust QUIC
interop is measured (11/11). The paragraphs below describe the earlier Rust-only spike;
their "Node/Go remain NOT_IMPLEMENTED" and "no cross-implementation claim" statements were
true at that point and are kept as the historical record.

A Rust-only, opt-in `quic://` binding is implemented on branch `feat/quic-spike-20261213`
(base `37ad3d8`, implementation commit `f266714`, not pushed). It is behind the `quic` Cargo
feature, so the default build does not compile quinn/ring and needs no C toolchain; with the
feature the binary reports quic `IMPLEMENTED`, without it `NOT_IMPLEMENTED`. It uses quinn
0.11.12 and rustls 0.23.48 TLS 1.3 with ALPN `mf/0`; one client-opened bidirectional stream
carries the unchanged `mf/0` frame stream, so the frame/hello/trust/journal layers are shared
with the other bindings. The client pins the server CA (`--tls-ca`) and the connection facts
record the peer leaf fingerprint. The spike has no plaintext mode, no 0-RTT, no migration, no
datagrams and no multi-stream multiplexing. At the spike, Node/Go QUIC remained
`NOT_IMPLEMENTED` and no cross-implementation claim was made; the later Go slice (§17) adds
Go↔Rust interop, while Node QUIC remains `NOT_IMPLEMENTED`.

Acceptance (`impl/rust/tests/quic-spike.mjs` with `--features quic`, 9/9 on Windows 10 x64)
covers accepted + duplicate + `E_REPLAY`, pinned-CA and wrong/missing-CA failures, a raw UDP
plaintext frame getting no reply, and journal persistence across a restart. At the QUIC spike
the default `cargo test` and `cargo test --features quic` were both 44/44; the later
journal-retention slice adds 13 default-build tests (57/57 now) and did not re-run the
`--features quic` build (it needs MinGW). Rust L2 on the default build is 11/11. Raw evidence
is under `$HOME/obs/evidence/mf-quic-spike-20261213/`; the full record is
`docs/quic-spike-20261213.md`.

## 17. Go QUIC first slice (2026-12-13)

**Status**: implemented in worktree `mail-fabric-go-quic`, branch
`feat/go-quic-20261213`, base master `29cf70e`; not pushed. The full record, evidence paths
and reproducibility commands are in `docs/go-quic-20261213.md`.

**Binding**: `quic://127.0.0.1:<port>` over quic-go v0.59.1 (QUIC v1). The Go module floor
rises from 1.22 to 1.24 because of that dependency; the default build remains pure Go (no C
toolchain, no cgo). One client-opened bidirectional QUIC stream is adapted to `net.Conn`
(`internal/transport/quic.go`), so the existing frame codec, hello exchange, certificate/SAK
admission, replay cache and one-fsync journal are reused unchanged. TLS 1.3 only, ALPN
`mf/0`, client pins one CA (`--tls-ca`); there is no plaintext mode and `--tls` is a no-op.

**Acceptance on Windows 10 x64 (2026-12-13)**:

- `go test ./...` and `go vet ./...` pass; the new `TestQUICServerClient` covers accepted,
  duplicate, `E_REPLAY`, wrong CA, missing CA, hostname mismatch and loopback-only grammar.
- Go client→Rust `--features quic` server and Rust client→Go server: accepted, duplicate,
  `E_REPLAY`, wrong-CA fail-closed; 11/11 interop checks passed with both journals retaining
  one record (`impl/go/tests/quic-interop.mjs`).
- M3.1 mTLS (2026-12-14): `TestQUICMTLS` covers a valid client plus no-cert, unknown-CA,
  expired and self-signed rejections on the Go runtime; `quic-interop.mjs` passed 23/23 with
  mTLS in both directions, the same four negatives against both servers, and both journals
  still holding exactly the one accepted record after the rejected handshakes.
- Go L2 11/11; L3 228/228 (Go QUIC is now `IMPLEMENTED`; Node QUIC remains the explicit
  `NOT_IMPLEMENTED` skeleton). `transport-status` and `l2.transport.info` report Go quic
  `IMPLEMENTED`, `skeleton=false`.

**Limits**: one client-opened stream per connection and no multiplexing (the CLI sends one
envelope per connection; the server can read further frames on that same stream); no 0-RTT,
connection migration, datagrams or multiple streams; no outbox delivery or Rust/cross-
implementation throughput/RSS benchmark over QUIC; the Go↔Go single-stream bench is a
loopback probe, not a capacity claim; no Linux runtime run. Node does not claim QUIC.
