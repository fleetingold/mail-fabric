# Control v0 — test-only conformance channel (frozen with `mf/1.0.0`)

**Status**: Part of the frozen `mf/1.0.0` conformance surface. This is **not** the
production local API and is not part of the wire protocol. It exists so a language-neutral
harness can drive an empty implementation.

## Launch

The harness reads `impl/<id>/mf-impl.json`, resolves `run` against its `cwd`, and starts
the process with `MF_CONFORMANCE=1`. It must not open a network listener. The skeleton
has no store, no keys and no mailbox/credential access.

## Framing

- One UTF-8 JSON object per line; `\n` terminated; no BOM; no `NaN`/`Infinity`.
- Maximum line: 1 MiB.
- Requests are sequential; the harness waits for the matching `id`.
- The process must keep reading after a malformed line (it must not exit).

## Request

```json
{ "id": "c1", "op": "manifest" }
```

`id` is a string or number; `op` is one of the operations below. Unknown top-level fields
are ignored. A malformed JSON line is answered with `id:null` and `E_PROTO`.

## Response

Success:

```json
{ "id": "c1", "ok": true, "result": { } }
```

Failure:

```json
{ "id": "c1", "ok": false, "error": { "code": "E_UNSUPPORTED", "num": 1002,
  "message": "unsupported operation: x", "retryable": false } }
```

The error triple mirrors `spec/errors.v0.json`; `num` and `retryable` MUST match. Error
details MUST NOT contain keys, message bodies or absolute paths.

## Operations

### `manifest`

Returns the object validated by `spec/schemas/manifest.v0.schema.json`. Required:
`protocol:"mf/0"`, `impl.id` equal to the harness `id`, `impl.language`, a semantic
version, `status:"skeleton"`, `capabilities` including `boundary-guard`,
`conformance.control:0`, and `limits`.

### `hello`

Returns:

```json
{ "protocol": "mf/0", "impl": "node", "capabilities": [],
  "realm": null }
```

A skeleton has no realm and no transport capabilities. `realm` MUST be `null`; a skeleton
must not pretend to be a live realm.

### `conformance.info`

Returns `{ "scenarios": [<ids>], "pending": [<tier ids>] }`. The harness only requires
both arrays to exist.

### `boundary.check`

Request payload: `{ "config": <boundary-config> }`.

- Config shape invalid → error `E_PROTO`.
- Config valid → `result: { ok, checks:[{rule,ok,detail}], violations:[{rule,code,detail}] }`.
- Policy violation code is `E_POLICY`; `rule` is one of `W1..W7`, `P1`, `P2`.
- The guard reads no mailbox/roster/credential file; it only inspects the supplied strings.

### `shutdown`

Returns `{ "ok": true }`, closes stdin and exits 0. The harness waits for the exit code.

## Timeouts

- Per request: default 5 s (`--timeout`); shutdown: 2 s response + 3 s exit.
- A timeout is a `FAIL`, not a skip. The process is killed and reported.

## Non-goals

- Not a production API, not authenticated, not network-accessible.
- No envelope signing/verification, dedup persistence, ack/receipt state machine or
  transport in the P1 skeleton. Those are L2 and MUST be reported as pending.
