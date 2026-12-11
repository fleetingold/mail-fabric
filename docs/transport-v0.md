# Transport binding profile v0 (P2, not a frozen-spec change)

**Status**: P2 implementation profile. The frozen release `mf/1.0.0` (wire `mf/0`) does
not define transport bindings; this document records the minimal bindings used by the P2
transport/L3 slice so the code and the harness agree. It is **not** a new protocol version
and it does not change `spec/`. Certificate/SAK chain validation, the timestamp window,
ack/receipt state machines, peer policy, TLS and QUIC remain later slices.

## 1. Binding matrix

Status is **platform-aware**: a binding the runtime cannot open on the current host is
reported `NOT_IMPLEMENTED`, never as zero and never as a measured result.

| Binding | Node | Go | Rust | Endpoint |
|---|---|---|---|---|
| loopback IPC (`loopback-ipc`) | IMPLEMENTED | IMPLEMENTED | NOT_IMPLEMENTED | `tcp://127.0.0.1:<port>` |
| Windows named pipe (`named-pipe`) | IMPLEMENTED (win32) | IMPLEMENTED (win32) | NOT_IMPLEMENTED | `pipe://<name>` |
| Unix socket (`unix-socket`) | NOT_IMPLEMENTED on Windows; POSIX code path exists, **not run** | IMPLEMENTED (AF_UNIX; measured on Windows 10) | NOT_IMPLEMENTED | `unix://<path>` |
| QUIC (`quic`) | skeleton / NOT_IMPLEMENTED | skeleton / NOT_IMPLEMENTED | NOT_IMPLEMENTED | `quic://…` fails closed |
| WSS (`wss`) | skeleton / NOT_IMPLEMENTED | skeleton / NOT_IMPLEMENTED | NOT_IMPLEMENTED | `wss://…` fails closed |
| TLS (`tls`) | skeleton / NOT_IMPLEMENTED | skeleton / NOT_IMPLEMENTED | NOT_IMPLEMENTED | `--tls` fails closed |

`transport-status` and `l3.transport.status` return this matrix per implementation. The
transport factory (`createServer` in Node, `NewServer` in Go) resolves only `IMPLEMENTED`
bindings; every other binding fails closed with a `NOT_IMPLEMENTED` error. QUIC/WSS/TLS
schemes and `--tls` are parsed only to fail closed, so a caller cannot silently believe
they ran.

**Why the loopback binding stays first:** it is the only same-host binding Node and Go can
both implement on this Windows host without new dependencies, and it satisfies the boundary
rule "listen only on a Unix socket or loopback" (`spec/protocol-v0.md` §11 W5). It is not
the production local API; the production target remains a named pipe or Unix socket.

**Named pipe:** Node and Go implement a byte-mode Windows named pipe with
`PIPE_REJECT_REMOTE_CLIENTS`. Windows caps one pipe name at **255 concurrent instances**;
the 1000-connection bench is therefore reported `NOT_IMPLEMENTED` for named pipes rather
than approximated with a different mechanism.

**Unix socket:** Go uses the standard `net.Listen("unix", …)` / `net.Dial("unix", …)` path,
which works on POSIX and on Windows 10 1803+ (AF_UNIX). Go↔Go L3 interop was measured on
Windows 10 19044. Node/libuv cannot bind AF_UNIX on Windows, and WSL is unavailable to this
SYSTEM-account process, so **Node↔Go Unix-socket interop on Linux/WSL is NOT_RUN**, not a
claimed PASS.

## 2. Endpoint grammar

| Scheme | Form | Notes |
|---|---|---|
| `tcp` | `tcp://127.0.0.1:<port>` | Loopback only; wildcard/public binds are refused. Port `0` means an ephemeral listener port. |
| `pipe` | `pipe://<name>` (also accepts `pipe://./pipe/<name>` / `\\.\pipe\<name>`) | Windows only; `<name>` matches `[A-Za-z0-9._-]{1,200}`. |
| `unix` | `unix://<absolute-path>` (`unix:///tmp/mf.sock` on POSIX, `unix://C:/tmp/mf.sock` on Windows) | Absolute path only. A stale socket at the path is removed; a non-socket path is refused. |
| `quic` / `wss` / `tls` | any | `NOT_IMPLEMENTED` fail-closed skeletons. |

`transport-serve` prints exactly one `MF_TRANSPORT_READY {json}` line with `impl`, `binding`,
the actual `endpoint` and `pid`, then serves until SIGINT/SIGTERM. `transport-send` and
`transport-spool` are unchanged apart from the endpoint schemes.

## 3. State matrix (L3 slice, current host)

| Capability | loopback-ipc | named-pipe | unix-socket | QUIC | WSS | TLS |
|---|---|---|---|---|---|---|
| Node listen/connect | IMPLEMENTED | IMPLEMENTED (win32) | NOT_IMPLEMENTED (win32) | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |
| Go listen/connect | IMPLEMENTED | IMPLEMENTED (win32) | IMPLEMENTED (AF_UNIX) | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |
| Rust listen/connect | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |
| L3 interop on this host | Node↔Go, both directions | Node↔Go, both directions | Go↔Go; Linux/WSL NOT_RUN | — | — | — |
| Bench on this host | 1/100/1000 connections | 1/100 connections; 1000 NOT_IMPLEMENTED (255-instance cap) | NOT_MEASURED | NOT_IMPLEMENTED | NOT_IMPLEMENTED | NOT_IMPLEMENTED |
| Client authentication | envelope Ed25519 only | envelope Ed25519 only | envelope Ed25519 only | — | — | — |

The matrix in `transport-status` carries the platform and a `skeleton` flag for the
QUIC/WSS/TLS rows. Numbers exist only where the bench actually ran; see
`bench/reports/20261211-transport-round2.md`.

## 4. Frames

Exactly the frozen frame from `spec/protocol-v0.md` §4.1, unchanged for every binding:

- 4-byte big-endian unsigned length, then that many UTF-8 JSON bytes;
- `0 < len <= 1 048 576`; zero length and oversize are rejected;
- the body is exactly one JSON object; invalid JSON is rejected;
- unknown top-level fields are ignored.

Known gap, stated explicitly: the transport frame parser uses the runtime's standard JSON
parser and does **not** add a strict duplicate-key rejection pass. Duplicate-key rejection
is proven by the L1 canonical-JSON vectors; the transport/L2 slices inherit the standard
parser behaviour (last key wins) and must not be cited as duplicate-key conforming.

## 5. Handshake

The first client frame MUST be a `hello`:

```json
{ "type": "hello", "v": 0, "version": { "min": 0, "max": 0 },
  "impl": "node-client", "capabilities": ["ack", "dedup"] }
```

The server replies with a `hello` carrying the negotiated intersection:

```json
{ "type": "hello", "v": 0, "version": { "min": 0, "max": 0 },
  "impl": "go", "capabilities": ["ack", "dedup", "spool"], "realm": "wsl-b" }
```

- Only major version `0` is accepted; no intersection → `E_VERSION` error frame, then close.
- A second `hello`, a non-hello first frame, or a malformed hello → `E_PROTO`.
- The handshake carries no authentication. Envelope signatures are the identity proof in
  this slice; ack frames are unsigned per frozen §6 and rely on the channel.

## 6. Envelope delivery

After the handshake, a client sends:

```json
{ "type": "envelope", "v": 0, "stream_id": 0, "envelope": { "...": "..." } }
```

Admission in this slice checks, in order:

1. frame/JSON shape and size;
2. `envelope.id` is a UUIDv7 (the frozen dedup key and the ack-schema requirement);
3. `envelope.v == 0` (otherwise `ack.state=rejected`, code `E_VERSION`);
4. `envelope.from.realm` / `from.id` presence and shape (`E_PROTO`);
5. Ed25519 signature over RFC 8785 JCS of the frozen signed field set
   (`spec/protocol-v0.md` §5.2); failure → `ack.state=rejected`, code `E_SIGNATURE`.

**Not checked in this slice** (do not claim otherwise): `issued_at`/`expires_at` windows,
`cert.sak_cert` chain to the RIK, key revocation, topic/principal/peer policy, body-size
policy beyond the frame bound, and duplicate JSON keys.

On success the server appends one journal record (see §8) and replies with an ack:

- accepted: `ack.state=accepted`, `code=null`;
- duplicate: `ack.state=duplicate`, `code=null`, no second journal append;
- rejected: `ack.state=rejected`, `code` a non-retryable frozen error code.

Malformed envelope shape/admission failures that leave no usable envelope id are returned
as an error frame (an ack could not satisfy the frozen ack schema); a terminal error closes
the connection.

## 7. Ack and error frames

Ack frames use the frozen `spec/schemas/ack.v0.schema.json` shape: `type=ack`, `v=0`,
`id=ack-<uuidv7>`, `ts`, `stream_id`, `payload {ack_for, state, code, detail, at, by
{realm, broker}}`. `by.realm` is the server's configured realm (`--realm`, default `local`);
`by.broker` is `mf-node` or `mf-go`. `ack_for` is the envelope UUIDv7.

Error frames use the frozen `spec/schemas/error.v0.schema.json` shape with the
code/num/retryable triple from `spec/errors.v0.json`. This slice can emit `E_PROTO`,
`E_VERSION`, `E_UNSUPPORTED`, `E_TOO_LARGE`, `E_SIGNATURE`, `E_INTERNAL` and `E_SHUTDOWN`.

## 8. Dedup and spool: one journal record

The frozen §8.1.2 rule requires dedup and inbox/accepted state to be written in the same
transaction before delivery. This slice uses one append-only file per state directory:

`<state-dir>/transport-journal.jsonl`

Each line is one accepted envelope:

```json
{ "v": 0, "type": "accepted", "key": "<origin_realm>:<msg_id>",
  "msg_id": "<uuidv7>", "origin_realm": "<realm>",
  "received_at": "<UTC ms>", "envelope": { "...": "..." } }
```

- The line is written with `O_APPEND`, fsynced, and only then is the ack sent.
- A duplicate key is never appended; the ack is `duplicate`.
- On startup the journal is read; an incomplete trailing line, a duplicate key or a
  malformed record is **fail-closed** (`E_INTERNAL`, no delivery guess).
- `transport-spool --state-dir <dir>` returns the records in append order.
- Retention, rotation and cleanup are not implemented; this is test/P2 state under a
  caller-provided directory, never the real mailbox.

## 9. CLI and control surface

Node and Go expose the same commands:

```text
transport-serve --listen tcp://127.0.0.1:<port>|pipe://<name>|unix://<path>
                --public-key <b64url> --state-dir <dir> [--realm <realm>] [--tls]
transport-send  --endpoint tcp://127.0.0.1:<port>|pipe://<name>|unix://<path>
                --envelope-file <file> [--handshake-only] [--tls]
transport-status
transport-spool --state-dir <dir>
```

`--tls` is accepted only to fail closed with `NOT_IMPLEMENTED`. Control-channel additions
(test-only, `spec/control-v0.md` channel):

- `l3.transport.status` → the binding matrix;
- `l2.transport.info` → the legacy probe shape; Node/Go report `local_ipc=IMPLEMENTED`,
  the platform-local socket/pipe as available, Rust `NOT_IMPLEMENTED`; QUIC/WSS/TLS are
  `NOT_IMPLEMENTED` everywhere.

Rust is a status-only skeleton: `transport-status` works; serve/send/spool print
`NOT_IMPLEMENTED` and exit 3.

## 10. Known limits and security boundaries

- TCP binds only `127.0.0.1`; wildcard/public binds are refused.
- Named pipe sets `PIPE_REJECT_REMOTE_CLIENTS` but uses the process default DACL; explicit
  ACL hardening and client impersonation are later work.
- Go named-pipe deadline methods are no-ops (synchronous `ReadFile`/`WriteFile` cannot be
  cancelled by a deadline); the bench and L3 cases do not depend on them.
- Unix-socket file cleanup is best-effort; a stale socket is removed only when it is a
  socket, a non-socket path is refused.
- No TLS, QUIC, WSS, client certificate or transport authentication in this slice.
- No mailbox, `owner.json`, `roleOwners`, `.credentials.yaml`, DPAPI or key-store access.
- No production deployment and no push from the implementation worktree.
- L3 evidence is synthetic (test key, synthetic envelopes) and lives outside the repo;
  `docs/transport-l3-round2-20261211.md` records the commands, counts and raw-data path.
