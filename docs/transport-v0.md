# Transport binding profile v0 (P2, not a frozen-spec change)

**Status**: P2 implementation profile. The frozen release `mf/1.0.0` (wire `mf/0`) does
not define transport bindings; this document records the minimal binding used by the P2
transport/L3 slice so the code and the harness agree. It is **not** a new protocol version
and it does not change `spec/`. Certificate/SAK chain validation, the timestamp window,
ack/receipt state machines, peer policy, TLS and QUIC remain later slices.

## 1. Binding matrix

| Binding | Status | Endpoint | Notes |
|---|---|---|---|
| loopback IPC (`loopback-ipc`) | **IMPLEMENTED** (Node, Go) | `tcp://127.0.0.1:<port>` | Same-host loopback only. This is the L3 interop and bench binding. |
| Unix domain socket | **NOT_IMPLEMENTED** | planned `unix://<path>` | POSIX local API target; not built on this Windows host. |
| Windows named pipe | **NOT_IMPLEMENTED** | planned `pipe://<name>` | Production local API target; not in this slice. |
| QUIC | **NOT_IMPLEMENTED** | — | Status/skeleton only. |
| WSS | **NOT_IMPLEMENTED** | — | Status/skeleton only. |
| TLS (on the loopback binding) | **NOT_IMPLEMENTED** | — | No TLS stack is wired; no TLS bench numbers exist. |

`transport-status` and the `l3.transport.status` control operation return this matrix. A
binding that is not implemented is reported as `NOT_IMPLEMENTED`, never as zero. The
transport abstraction factory (`createServer` in Node, `NewServer` in Go, `create_server`
in Rust) resolves only `loopback-ipc`; every other binding fails closed with a
`NOT_IMPLEMENTED` error, so a caller cannot silently believe QUIC/WSS ran.

The loopback binding is a deliberate P2 choice: it is the only same-host binding that Node
and Go can both implement on Windows without new dependencies, and it satisfies the
boundary rule "listen only on a Unix socket or loopback" (`spec/protocol-v0.md` §11 W5).
It is not the production local API; the production target remains a named pipe or Unix
socket, and it must not be exposed on a network interface.

## 2. Frames

Exactly the frozen frame from `spec/protocol-v0.md` §4.1:

- 4-byte big-endian unsigned length, then that many UTF-8 JSON bytes;
- `0 < len <= 1 048 576`; zero length and oversize are rejected;
- the body is exactly one JSON object; invalid JSON is rejected;
- unknown top-level fields are ignored.

Known gap, stated explicitly: the transport frame parser uses the runtime's standard JSON
parser and does **not** add a strict duplicate-key rejection pass. Duplicate-key rejection
is proven by the L1 canonical-JSON vectors; the transport/L2 slices inherit the standard
parser behaviour (last key wins) and must not be cited as duplicate-key conforming.

## 3. Handshake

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

## 4. Envelope delivery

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

On success the server appends one journal record (see §6) and replies with an ack:

- accepted: `ack.state=accepted`, `code=null`;
- duplicate: `ack.state=duplicate`, `code=null`, no second journal append;
- rejected: `ack.state=rejected`, `code` a non-retryable frozen error code.

Malformed envelope shape/admission failures that leave no usable envelope id are returned
as an error frame (an ack could not satisfy the frozen ack schema); a terminal error closes
the connection.

## 5. Ack and error frames

Ack frames use the frozen `spec/schemas/ack.v0.schema.json` shape: `type=ack`, `v=0`,
`id=ack-<uuidv7>`, `ts`, `stream_id`, `payload {ack_for, state, code, detail, at, by
{realm, broker}}`. `by.realm` is the server's configured realm (`--realm`, default `local`);
`by.broker` is `mf-node` or `mf-go`. `ack_for` is the envelope UUIDv7.

Error frames use the frozen `spec/schemas/error.v0.schema.json` shape with the
code/num/retryable triple from `spec/errors.v0.json`. This slice can emit `E_PROTO`,
`E_VERSION`, `E_UNSUPPORTED`, `E_TOO_LARGE`, `E_SIGNATURE`, `E_INTERNAL` and `E_SHUTDOWN`.

## 6. Dedup and spool: one journal record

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

## 7. CLI and control surface

Node and Go expose the same commands:

```text
transport-serve --listen tcp://127.0.0.1:<port> --public-key <b64url> --state-dir <dir> [--realm <realm>]
transport-send  --endpoint tcp://127.0.0.1:<port> --envelope-file <file> [--handshake-only]
transport-status
transport-spool --state-dir <dir>
```

`transport-serve` prints exactly one `MF_TRANSPORT_READY {json}` line to stdout with the
actual endpoint (port 0 is allowed), then serves until SIGINT/SIGTERM. The public key is a
test key supplied by the caller (harness); the broker does not generate or store keys.

Control-channel additions (test-only, `spec/control-v0.md` channel):

- `l3.transport.status` → the binding matrix;
- `l2.transport.info` → the legacy probe shape; Node/Go report `local_ipc=IMPLEMENTED`,
  Rust `NOT_IMPLEMENTED`; QUIC/WSS/TLS are `NOT_IMPLEMENTED` everywhere.

Rust is a status-only skeleton: `transport-status` works; serve/send/spool print
`NOT_IMPLEMENTED` and exit 3.

## 8. Security and evidence boundaries

- Bind only `127.0.0.1`; wildcard/public binds are refused.
- No TLS, QUIC, WSS, client certificate or transport authentication in this slice.
- No mailbox, `owner.json`, `roleOwners`, `.credentials.yaml`, DPAPI or key-store access.
- No production deployment and no push from the implementation worktree.
- L3 evidence is synthetic (test key, synthetic envelopes) and lives outside the repo;
  `docs/transport-l3-20261211.md` records the commands, counts and raw-data path.
