# L2 behavior slice — shared control contract (P2, not frozen protocol)

> **M3 path note (2026-12-12):** this tree now lives under `packages/core/`.
> Bare `impl/`, `conformance/` and `bench/` paths below are relative to
> `packages/core/` unless a command says otherwise.

This is a P2 conformance extension, not part of the frozen `mf/1.0.0` wire spec. The
language-neutral cases live in `conformance/l2/`. All three implementations must answer the
same control operations; L1 counts must not change.

## Control operations

All requests/responses use the existing test-only JSON-lines channel
(`spec/control-v0.md`) and the standard `{id, ok, result}` / `{id, ok:false, error}` shape.
The harness sets `MF_CONFORMANCE=1` and a per-run `MF_L2_STATE_DIR` (an empty directory).

### `l2.envelope.verify`

Payload:

```json
{
  "envelope": { "v": 0, "id": "...", "from": { ... }, "to": { ... }, "...": "..." },
  "public_key": "<base64url 32-byte Ed25519 public key>"
}
```

- The envelope is a complete v2-shaped object with `sig` and `cert` (for this test slice the
  certificate chain itself is **not** validated; only the envelope signature is).
- The implementation MUST canonicalize the exact **signed field set** from protocol §5.2:
  `v, id, issued_at, expires_at, from, to, topic, body, body_type, reply_to, expect, seq,
  nonce, headers, ext` using RFC 8785 JCS, then verify `sig.value` (base64url, 64 bytes)
  with Ed25519 over the JCS UTF-8 bytes.
- policy/1 additive rule: when an envelope declares a top-level `policy`, that field is
  also canonicalized into the signed set (after `ext`). An envelope without `policy`
  canonicalizes exactly as the frozen v0 set above; the existing vectors are unchanged.
- `sig.alg` MUST be `Ed25519`; `sig.key_id` is not required to match `from.key_id` for this
  slice (the cert slice is later).
- Result: `{ "valid": true }` on success; `{ "valid": false, "code": "E_SIGNATURE",
  "message": "<short reason>" }` on signature/canonicalization failure.
- Shape errors (missing fields, bad base64url, not an object) → control error `E_PROTO`.
- No keys, bodies or credentials are logged.

### `l2.dedup.check`

Payload: `{ "origin_realm": "win-a", "msg_id": "<uuid>" }`.

- Key = `origin_realm + ":" + msg_id` (literal colon, case-sensitive).
- First check → `{ "duplicate": false }`; same key again in the same process → `{ "duplicate": true }`.
- State is durable under `MF_L2_STATE_DIR`: it survives a process restart. A simple JSON
  file or equivalent is enough; write it atomically or fsync before returning.
- Missing `MF_L2_STATE_DIR` or invalid payload → `E_PROTO`.

### `l2.spool.append` / `l2.spool.list`

Append payload: `{ "item": <any JSON object> }`.

- Append one JSON line to `<MF_L2_STATE_DIR>/spool.jsonl`, flush and fsync before returning.
- Result: `{ "ok": true, "bytes": <UTF-8 bytes written including newline> }`.
- `l2.spool.list` payload `{}` → `{ "items": [<parsed objects in append order>] }`.
- Corrupt lines → `E_INTERNAL` (do not silently drop).
- Missing `MF_L2_STATE_DIR` or invalid payload → `E_PROTO`.

### `l2.policy.info` / `l2.policy.evaluate` (policy/1 observe slice)

This is an additive, test-only probe; it does not change `mf/0` or the frozen L2 cases.
Node, Go and Rust answer these ops: Node/Go implement off/observe/enforce, while Rust
implements the strict-parse observe slice (off/observe) in `impl/rust/src/policy.rs` and
rejects `enforce` with `E_UNSUPPORTED`.

- `l2.policy.info` payload `{}` → `{ v: 1, capability: "policy/1", modes: ["off","observe"],
  default_mode: "observe", enforce: "NOT_IMPLEMENTED", grant: "NOT_IMPLEMENTED", ... }`.
- `l2.policy.evaluate` payload `{ envelope, context }`; the envelope is v0-shaped and may
  carry the declared top-level `policy`. `context` injects the caller's realm view:
  `mode` (`off`/`observe`), `direction` (`receive`/`send`), `local_realm`, `now`, `peer`
  (`capabilities`, `required_capabilities`) and `registry` (`available`, `registry_epoch`,
  `roles[role]` with `holder`, `role_epoch`, optional `lease_id`/`lease_expires_at`,
  `topics`, `revoked`).
- Result: structured `{ policy, mode, decision, allowed, code, retryable, detail, checks,
  audit }`. Authorization failures are `decision:"would-deny"` with `allowed:true` in
  observe mode; R1-R4, unknown `policy.v`, malformed v1 policy and registry-unavailable
  are hard `deny` with `allowed:false`. Denials are `ok:true` control results; malformed
  control payloads are `E_PROTO`; `mode:"enforce"` is `E_UNSUPPORTED`.
- No grant/lease acquisition, no registry store, no production/DSH/mailbox access. Details
  and the test matrix live in `docs/policy-v1-observe-20261213.md`.

### `l2.transport.info`

Payload `{}`; result after the P2 transport slice:

```json
{
  "local_ipc": "IMPLEMENTED",
  "features": [],
  "quic": "NOT_IMPLEMENTED (default/Node/Go) | IMPLEMENTED (Rust --features quic)",
  "wss": "NOT_IMPLEMENTED",
  "binding": "loopback-ipc",
  "unix_socket": "NOT_IMPLEMENTED | IMPLEMENTED (platform/impl)",
  "named_pipe": "NOT_IMPLEMENTED | IMPLEMENTED (platform/impl)",
  "tls": "NOT_IMPLEMENTED",
  "note": "P2 transport slice: loopback IPC plus platform-local socket/named pipe; Rust QUIC is opt-in via --features quic; Node/Go QUIC NOT_IMPLEMENTED"
}
```

Node and Go implement the loopback IPC binding; on Windows both implement the named pipe
and Go also implements the Unix socket (AF_UNIX), while Node reports it NOT_IMPLEMENTED
(libuv limitation). Rust reports `local_ipc=NOT_IMPLEMENTED` (status-only skeleton).
QUIC/WSS/TLS stay explicitly `NOT_IMPLEMENTED` everywhere. This is a status probe, not a
substitute for the L3 interop harness (`conformance/l3/run-l3.mjs`).

## Shared test cases

The harness runs, per implementation:

1. valid 1 KB envelope → `valid:true`.
2. body changed after signing → `valid:false`, `code:E_SIGNATURE`.
3. signature byte changed → `valid:false`, `code:E_SIGNATURE`.
4. `valid` again (no state carry-over) → `valid:true`.
5. dedup same key twice → `false`, then `true`.
6. spool append two items → list returns both.
7. restart process, spool list still returns both; dedup same key still `true`.
8. transport info reports loopback IPC implemented for Node/Go, `NOT_IMPLEMENTED` for Rust, and QUIC/WSS `NOT_IMPLEMENTED` for all.

The harness uses a fresh random test key per run. Keys are test-only and never written to
the repository or evidence. The same envelope bytes and public key are sent to every
implementation.

## Implementation notes

- Node: `impl/node/src/l2.mjs`; wire into `impl/node/src/control.mjs`.
- Go: `impl/go/internal/l2/l2.go`; wire into `impl/go/internal/control/control.go`.
- Rust: `impl/rust/src/l2.rs`; add `ed25519-dalek`; wire into `impl/rust/src/control.rs`
  and `main.rs`.
- policy/1: Node `impl/node/src/policy.mjs`, Go `impl/go/internal/policy/policy.go`;
  Rust is `NOT_IMPLEMENTED` (status only). The policy field joins the signed set only when
  present.
- Bound the request size in the existing line reader (1 MiB); the 1 MB lab envelope may
  approach that bound, so the L2 harness keeps body sizes at 1 KB / 64 KB for the shared
  cases and treats 1 MB as a separate lab-only check.
- No network, mailbox, role, credential or production access.
