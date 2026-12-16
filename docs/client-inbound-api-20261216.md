# Client inbound API v0 (local, additive) — 2026-12-16

Status: **Node IMPLEMENTED (test/P2 local slice); Go/Rust `NOT_IMPLEMENTED`.**

This is an **additive local client API**, not a wire-protocol change and not the
production local IPC binding. The frozen release `mf/1.0.0` / wire `mf/0`
(`spec/`) is untouched: no new frame type, no new envelope field, no new ack or
receipt semantics. The API is callable through a Node module and the
`mf-broker` CLI against an explicit local state directory. It never opens a
network socket, never imports a DSH/session-mail module, and never reads or
writes any maildir, role roster, presence, wake or ledger state. The only files
it reads are an explicit trust file and the broker's accepted journal
(`transport-journal[.jsonl]`); the only files it writes live under
`<state-dir>/client-inbound/`.

The DSH seam alignment (Doubao's seam signature/fixtures) is intentionally a
separate step; this document defines the Mail-Fabric side first and records the
concrete DSH seam gap plus the proposed extension in §5.

## 1. Operations

### 1.1 `peers`

Input: local `realm` + a trust store (the pinned peer realm identities) and an
optional explicit DSH-style `mapping` (JSON file with `principal`,
`roleBindings`, `peerBindings`).

Output (CLI: `client-peers --realm <realm> --trust <file> [--mapping <file>]`):

```json
{
  "ok": true,
  "v": 0,
  "type": "mf-client-peers",
  "self": {
    "realm": "win-a",
    "rik_key_id": "rik-win-a-1",
    "rik_fingerprint": "SHA256:...",
    "revoked_key_ids": []
  },
  "peers": [
    {
      "realm": "wsl-b",
      "rik_key_id": "rik-wsl-b-1",
      "rik_fingerprint": "SHA256:...",
      "revoked_key_ids": []
    }
  ],
  "count": 1,
  "source": "trust_store",
  "online_inferred": false,
  "liveness": "not_reported",
  "mapped": false,
  "mapping": {
    "principal": null,
    "mapped": false,
    "peers": [],
    "roles": [],
    "counts": { "peers": 0, "roles": 0 },
    "online_inferred": false,
    "liveness": "not_reported"
  }
}
```

Rules:

- A peer is a **trusted realm identity pin** (`realm`, RIK key id, RIK
  fingerprint, revoked key ids). Peers are sorted by realm.
- The configured `self` realm is returned separately when present in the trust
  store; it is not listed among `peers`.
- **No online/offline/presence state is inferred, probed or reported.** There
  is no `online`, `status` or `presence` field on a peer row;
  `online_inferred=false` and `liveness="not_reported"` make that explicit.
  Presence is not part of this API.
- The trust store is the only source. A missing/corrupt trust file fails closed
  as `E_PROTO`/`E_INTERNAL`; an invalid realm is `E_PROTO`.
- **Explicit mapping only:** the optional `mapping` requires an explicit
  MF principal (default/recommended bridge principal: `dsh-bridge`) plus
  explicit `roleBindings` / `peerBindings` rows. Each `peerBindings` row is
  `{ realm, sessionId, agent? }` with `realm` present in the trust store; each
  `roleBindings` row is `{ role, sessionId, principal? }`. Rows are emitted
  exactly from those bindings, in order, with **no synthesized `sessionId`,
  `status`, `online` or `presence`**. Without a valid principal + non-empty
  bindings the result is an **empty collection with `mapped=false`** (raw
  `peers` trust identities remain separate from `mapping.peers`/`mapping.roles`).
  A reading that references an unknown realm fails closed with
  `E_PRINCIPAL_UNKNOWN` (`num=2003`); malformed mapping input is `E_PROTO`
  (`num=1000`).

Module API: `listPeers({ realm, trust | trustFile, mapping? })` and
`projectPeers({ peers, mapping? })` for the pure projection helper.

### 1.2 `receive-claim`

Input: `consumer` (local consumer label), `ttl_ms` (lease TTL, default
`60000`, `1..3600000`), `limit` (default `10`, `1..1000`), explicit state
directory and injectable clock (`now`, default wall clock).

Output (CLI:
`client-receive-claim --state-dir <dir> --consumer <name> [--ttl-ms N] [--limit N] [--now <UTC>]`):

```json
{
  "ok": true,
  "v": 0,
  "type": "mf-client-receive-claim",
  "consumer": "consumer-a",
  "claimed_at": "2026-12-16T00:00:00.000Z",
  "lease_ttl_ms": 60000,
  "count": 1,
  "items": [
    {
      "msg_id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      "origin_realm": "win-a",
      "dedup_key": "win-a:0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      "envelope": { "...": "the broker-stored signed envelope, unchanged" },
      "receipt": {
        "v": 0,
        "type": "mf-client-claim-receipt",
        "msg_id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
        "origin_realm": "win-a",
        "dedup_key": "win-a:0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
        "consumer": "consumer-a",
        "lease_id": "lease-0193...",
        "lease_expires_at": "2026-12-16T00:01:00.000Z",
        "attempt": 1,
        "state": "claimed"
      }
    }
  ],
  "envelopes": [
    { "...": "same envelope objects, index-aligned with items/deliveries" }
  ],
  "deliveries": [
    {
      "messageId": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      "deliveryToken": "lease-0193...",
      "leaseExpiresAt": "2026-12-16T00:01:00.000Z",
      "attempt": 1
    }
  ],
  "stats": {
    "available_remaining": 0,
    "leased": 1,
    "completed": 0,
    "expired_reclaimed": 0,
    "synced_from_journal": 1
  }
}
```

Semantics:

- `msg_id` is the envelope `id`; it is **stable** across redelivery. `envelope`
  is the broker-persisted envelope unchanged. `dedup_key` is
  `origin_realm + ":" + msg_id` (the frozen dedup key).
- `receipt` is a **local claim receipt**, not an `mf/0` signed receipt. It is
  never written to the wire and does not change the frozen receipt state
  machine. `lease_id`, `lease_expires_at` and `attempt` change on each new
  claim/redelivery; `msg_id`, `origin_realm` and `dedup_key` stay stable.
- **Compatibility projection:** `envelopes` and `deliveries` are index-aligned
  with each other and with `items` (same length, same order). `deliveries[i]`
  carries `messageId` (= `msg_id`), `deliveryToken` (= `receipt.lease_id`),
  `leaseExpiresAt` (= `receipt.lease_expires_at`, an **absolute ISO-8601 UTC
  timestamp**, not a relative TTL) and `attempt`. An empty claim returns
  `items: []`, `envelopes: []`, `deliveries: []`.
- Queue states are `available -> leased -> completed`; a lease past
  `lease_expires_at` (or released by `client-release`) returns to `available`.
  Claims select `available` messages in `(received_at, dedup_key)` order up to
  `limit`. Each claimed message gets a fresh `lease_id = "lease-" + uuidv7`,
  increments `attempt`, and is returned atomically with its receipt.
- **No duplicate delivery while leased:** a second claim (same or another
  consumer) does not receive a message that has an active lease. Claiming again
  by the same consumer does not renew or return its active lease.
- A message comes from a **read-only** scan of the broker's accepted journal
  (`transport-journal.jsonl` and sealed `transport-journal.<seq>.jsonl`). The
  scan never truncates, rewrites or locks the journal. An incomplete trailing
  line in the active journal is ignored (it may be an in-progress broker append
  or an unacknowledged crash tail); a corrupt **complete** line fails closed as
  `E_INTERNAL`. An existing journal dedup key with different envelope content
  fails closed as `E_INTERNAL`.
- Messages are materialized into the API's own state with an
  `envelope_sha256` (JCS canonical digest). After materialization the claim
  state no longer depends on the broker journal retaining the record.

CLI also accepts `--lock-timeout-ms` and `--lock-stale-ms`.

Module API: `receiveClaim({ stateDir, consumer, ttlMs, limit, now, ... })`.

### 1.3 `ack-complete`

Input: `consumer`, `lease_id`, optional `msg_id` (checked when supplied),
optional `outcome` (default and only supported value in this slice:
`"completed"`; other values fail closed as `E_UNSUPPORTED` `num=1002` without
changing state), state directory and injectable clock.

Output (CLI:
`client-ack-complete --state-dir <dir> --consumer <name> --lease-id <id> [--msg-id <id>] [--outcome completed] [--now <UTC>]`):

```json
{
  "ok": true,
  "v": 0,
  "type": "mf-client-ack-complete",
  "status": "acked",
  "messageId": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "msg_id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "origin_realm": "win-a",
  "dedup_key": "win-a:0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "lease_id": "lease-0193...",
  "deliveryToken": "lease-0193...",
  "consumer": "consumer-a",
  "outcome": "completed",
  "state": "completed",
  "duplicate": false,
  "completed_at": "2026-12-16T00:00:05.000Z",
  "retry": false,
  "redeliver": false,
  "code": null,
  "num": null,
  "retryable": false,
  "terminal": false,
  "informational": false
}
```

Ack status contract (all four are returned as JSON status; they are not thrown
exceptions; CLI exits 0 and lets the caller act on `status`):

| `status` | `ok` | `code` / `num` | Meaning / caller action |
| --- | --- | --- | --- |
| `acked` | true | `null` / `null` | Active lease completed in one atomic write. |
| `duplicate` | true | `E_DUPLICATE` / `4003` | Idempotent retry of the same completed lease; `duplicate=true`, original `completed_at` preserved, no state change. |
| `expired` | false | `E_LEASE_EXPIRED` / `3005` | Lease expired, was released, or was superseded by a later redelivery; token is invalid, `redeliver=true`; do **not** retry the same ack, call `receive-claim` again for a fresh token/attempt. |
| `not_found` | false | `E_DELIVERY_FAILED` / `4002` | Unknown `(messageId, deliveryToken)` pair, or consumer/message mismatch; `retry=false`, `redeliver=false`; do **not** retry. |

Rules:

- An active lease whose `lease_id` and `consumer` match an optional `msg_id`
  transitions to `completed` in one atomic write, then returns
  `status="acked"`, `duplicate=false`, `redeliver=false`.
- **Idempotent retry / duplicate ack:** repeating the exact ack for an already
  completed message (same `lease_id` and `consumer`) returns
  `status="duplicate"`, `duplicate=true`, `code="E_DUPLICATE"` (`num=4003`,
  informational) and the original `completed_at`. It does not change state.
- **Expired / stale / foreign lease:** a known expired/released/superseded
  lease returns `status="expired"` (`code="E_LEASE_EXPIRED"`, `num=3005`,
  `retryable=false`, `terminal=true`, `redeliver=true`); it does not complete
  or disturb any other lease. The expired message is redeliverable to a new
  claim with a new `lease_id` and incremented `attempt`. A foreign consumer or
  message mismatch returns `status="not_found"` and does not touch the active
  lease.
- **`not_found` is terminal for the caller:** `retry=false`; do not loop on the
  same token. An unknown token (`not_found`) is distinct from a known expired
  token (`expired`).
- A completed message is never redelivered by `receive-claim`.
- `outcome` is part of the idempotency key. In this slice only `"completed"` is
  accepted; a failed mapping/handoff must **not** be acked at all (leave the
  lease to expire and redeliver). A `"rejected"`/other outcome or an invalid ack
  is rejected as `E_UNSUPPORTED` (`num=1002`) / `E_PROTO` (`num=1000`) and does
  **not** ack, mutate state, or decide DSH dead-letter. No `failed` receipt or
  DSH dead-letter state is fabricated by MF.
- Error responses from the module/CLI carry the frozen `spec/errors.v0.json`
  metadata (`code`, `num`, `retryable`, `terminal`, `informational`); invalid
  input exits 2 in the CLI.

Module API: `ackComplete({ stateDir, consumer, leaseId, msgId, outcome, now, ... })`.

### 1.4 `release` (optional, immediate redelivery)

Input: `consumer`, `lease_id`, optional `msg_id`. CLI:
`client-release --state-dir <dir> --consumer <name> --lease-id <id> [--msg-id <id>] [--now <UTC>]`.

Semantics:

- Releasing an active lease (matching `lease_id`, `consumer`, optional
  `msg_id`) immediately moves the message back to `available` (no wait for
  `lease_ttl_ms`) and returns
  `status="released"`, `ok=true`, `released=true`, `state="available"`,
  `redeliver=true`, `code=null`. The next `receive-claim` can claim it
  immediately with a new `lease_id` and `attempt+1`.
- Releasing an already expired/released/superseded token returns
  `status="expired"` (`E_LEASE_EXPIRED` / `3005`, `redeliver=true`); releasing
  an already completed token returns `status="expired"` with
  `redeliver=false`; unknown token or consumer/message mismatch returns
  `status="not_found"` (`E_DELIVERY_FAILED` / `4002`). Release is not an ack
  and never marks a message completed.
- DSH seam mapping (when enabled): `source.release({ messageId, deliveryToken })`
  uses the bridge's configured MF `consumer` internally.

Module API: `releaseClaim({ stateDir, consumer, leaseId, msgId, now, ... })`.

### 1.5 `client-inbound-maintain` (recovery/cleanup)

CLI:
`client-inbound-maintain --state-dir <dir> [--now <UTC>] [--completed-retention-ms N] [--apply]`

Default is **dry-run**; `--apply` performs the plan.

- Reclaims expired leases back to `available` (they are redelivered later, never
  deleted).
- Prunes a `completed` record only when: retention is enabled
  (`completed_retention_ms > 0`, default 30 days), `completed_at` is older than
  the cutoff, **and** the dedup key is no longer present in the broker journal.
  The last condition prevents a later journal re-scan from resurrecting a
  pruned completed message.
- Removes leftover atomic-write temp files under the state directory while
  holding the state lock.
- Reports counts and the planned/applied lists; corrupt state fails closed.

## 2. Dedup boundary and claim domain

- Mail-Fabric dedup remains exactly the frozen `(origin_realm, msg_id)` key
  (`origin_realm + ":" + msg_id`, spec/protocol-v0.md §8.1). The inbound queue
  uses this key as its identity; the same `msg_id` from two different origin
  realms is two distinct records, while the same `(origin_realm, msg_id)` is
  one record.
- The inbound claim state (`available/leased/completed`, lease ids, attempts)
  is a **consumer lease projection** over accepted messages. It is not a second
  MF dedup table, does not replace or modify broker dedup, and never writes a
  second copy of an envelope into the broker journal.
- It is **separate from any DSH claim domain**. No session-mail/maildir claim,
  presence, wake or ledger file is read or written; cross-boundary delivery
  remains at-least-once plus the client's own idempotency key, not end-to-end
  exactly-once.
- The MF message delivery/claim lease (`receipt.lease_id`) is **not** the DSH
  single-consumer guard lease (the local consumer-lease file/token). They have
  different owners, scopes, expiry and error codes; see §5.1.
- Duplicate arrivals are already rejected by the broker journal
  (`ack.state=duplicate`); a replay of the same journal line or key does not
  create a second claim item.

## 3. State, crash recovery and locking

- State file: `<state-dir>/client-inbound/state.json` (mode `0600` in a `0700`
  directory). Written atomically with temp file + fsync + rename.
- Lock file: `<state-dir>/client-inbound/state.lock` (`O_EXCL`, holder token,
  stale-lock takeover). `receive-claim`, `ack-complete` and `release` take the
  lock around read -> validate -> mutate -> atomic write, so concurrent
  consumers cannot claim the same message.
- Each record tracks `expired_lease_ids` (bounded only by the record lifetime)
  so a late ack/release can be reported as `expired` (known invalidated lease)
  rather than `not_found` (unknown pair). `release` and lease expiry invalidate
  the old lease id and make the message immediately/eventually available.
- Crash windows:
  - Crash before the claim state write: no lease was returned; the message is
    still available.
  - Crash after the claim state write but before the response: the lease exists
    until `lease_expires_at`, then the message is redelivered. A lost response
    therefore means at-least-once, never duplicate concurrent delivery.
  - Crash before the completion state write: the lease expires and the message
    is redelivered (`status="expired"` for a late ack).
  - Crash after the completion write but before the response: retrying the same
    `lease_id`/`consumer` returns the idempotent `status="duplicate"` success.
- Corrupt state, a mismatched envelope digest, or a corrupt complete journal
  line fails closed (`E_INTERNAL`); the API never guesses. Leftover temp files
  are ignored on read and removed by maintenance.

## 4. Boundaries and current limits

- Node only (`packages/core/impl/node`). Go/Rust are `NOT_IMPLEMENTED`.
- Not a production IPC binding: no named-pipe/Unix-socket listener, no
  authentication of the local `consumer` label. `consumer` is an attribution and
  lease-ownership label for this test/P2 slice; authorization of local callers
  and a production local API binding remain later slices.
- One shared local inbound queue: there is no per-recipient/principal filtering
  in this slice. A deployment with multiple independent inboxes needs a later
  recipient-scoped API.
- The lock is same-host/same-user only (no distributed lock).
- First `receive-claim` must materialize a message before broker journal
  retention deletes its record; once materialized, claim state is independent
  of journal retention.
- No production state, no keys/credentials, no network, no push.

## 5. DSH seam gap and minimal extension contract

### 5.1 Two leases that must never be conflated

| | DSH consumer lease (single-consumer guard) | MF message delivery/claim lease |
| --- | --- | --- |
| Owner / issuer | DSH `runtime/consumer-lease.mjs` / `consumer-guard.mjs`; local file with `token`, `mode`, `identity`, `pid`, `expiresAt` | Mail-Fabric client inbound API; per-message `receipt.lease_id` (`deliveryToken`), `consumer`, `lease_expires_at`, `attempt` |
| Scope | Same-host/same-user **single-consumer arbitration** around a whole `drain`/`peers` call; prevents two DSH processes (bridge vs CLI/facade/canary) from splitting the DSH pool | Per-message **MF inbox claim** over the accepted journal keyed by `(origin_realm, msg_id)`; guarantees one active claimant per message and drives redelivery |
| Expiry | Guard heartbeat/TTL; stale by file expiry or dead PID | Per-claim `ttl_ms`; expired claim returns to `available` and is redelivered with a new `lease_id` and `attempt+1` |
| Error domain | `E_CONSUMER_BUSY`, `E_CONSUMER_LEASE_REQUIRED`, `E_CONSUMER_LEASE_INVALID`, `E_LEASE_REQUIRED`, `E_LEASE_INVALID` | ack statuses `acked` / `duplicate` (`E_DUPLICATE` 4003) / `expired` (`E_LEASE_EXPIRED` 3005) / `not_found` (`E_DELIVERY_FAILED` 4002); `E_UNSUPPORTED` 1002 outcome |
| Binding | Acquired before any DSH drain; never sent to MF and never accepted as a claim token | Returned only by MF `receive-claim`; required for ack/release; never satisfies or is stored as a DSH guard lease |

Rules:

- The DSH guard token is **never** accepted as a MF `deliveryToken`/`lease_id`,
  and a MF delivery lease is **never** used to pass the DSH consumer guard.
  There is no token translation table between the two.
- The `consumer` label passed to MF is the bridge's configured MF identity
  (e.g. `dsh-bridge` / consumer name), **not** the DSH guard token, file path or
  PID. MF `consumer` is an attribution/ownership label in this slice, not
  authentication.
- A DSH guard failure rejects `drain`/`peers` before any MF call. A successful
  guard does not imply a claim; calling MF `receive-claim` still requires the
  MF delivery lease to be returned and acked with its own token.
- The two leases may be held at the same time by the same drain, but their
  state, expiry and errors remain independent. **TTL is independent:** the DSH
  guard TTL (heartbeat) never extends or shortens MF `lease_ttl_ms`, and a MF
  lease expiry never releases or invalidates the DSH guard lease. The module
  and contract contain explicit assertions/comments for this separation.
- A `release` only abandons the MF delivery lease (message returns to
  `available` immediately); it never touches the DSH consumer guard lease.

### 5.2 Current DSH seam facts (post-P2b, read-only review)

`dsh-custom-plugins` `live/inbound-port.mjs` currently exposes only:

- `source.receive({ backlog })` -> bare `envelopes[]` (no delivery token, no
  message lease, no limit, no ack);
- `source.listPeers()` -> DSH session rows `{ sessionId, agent, status }` or
  strings (session-mail peers, not Mail-Fabric realm identities);
- no `claim`, `ack`, `complete`, `limit` or delivery-lease-expiry path.

Gap versus this API:

| Need | Current DSH seam | Mail-Fabric side today |
| --- | --- | --- |
| Claim with lease | `receive` returns only envelopes; caller has no token | `client-receive-claim` returns `items` plus ordered `envelopes`/`deliveries` (`messageId`, `deliveryToken`, `leaseExpiresAt`, `attempt`) |
| Ack/complete idempotently | no ack method | `client-ack-complete` returns status `acked`/`duplicate`/`expired`/`not_found` with frozen error-code metadata |
| Release/requeue | no release method | optional `client-release` returns status `released`/`expired`/`not_found`; active lease becomes immediately available |
| Failure/expiry redelivery | no message lease, so no redelivery contract; mapping exception has nowhere to hold a claim | unacked lease expires -> `available` -> new claim with new `lease_id`, `attempt+1` |
| Peers | `listPeers` shape is DSH session rows | `client-peers` exposes raw realm/RIK rows plus explicit `mapping` projection (`mapped:false` empty when no mapping) |
| Maildir/claim ownership | DSH domain owns session-mail files | MF never reads/writes those files; both domains stay separate |

### 5.3 Minimal DSH seam extension (backward-compatible)

To be implemented in `dsh-custom-plugins` on
`feat/mf-doubao-p2b-inbound-wire-20261216` (currently based on `6dec134`),
after owner/ADR approval. This repo does not modify DSH code.

1. **`source.receive` overload with legacy compatibility.**
   - **Legacy call** `source.receive({ backlog })` (no `consumer`, no `limit`)
     keeps returning bare `envelope[]` for existing injected mocks/tests. This
     is compatibility/no-claim mode: there is **no** `deliveryToken`, so the
     bridge must not treat it as a claim and must not ack it. On the live claim
     path a bare array is rejected as `E_SOURCE_OUTPUT_INVALID`.
   - **Claim call** `source.receive({ backlog, consumer, limit })` (claim mode
     is triggered by `consumer` and/or `limit`; `consumer` is required, `limit`
     defaults to 10 and is a positive integer) returns the same
     envelopes + deliveries compatibility projection MF already returns:
     ```json
     {
       "envelopes": [ { "...": "signed envelope, unchanged" } ],
       "deliveries": [
         {
           "messageId": "0193f1a2-...",
           "deliveryToken": "lease-0193...",
           "leaseExpiresAt": "2026-12-16T00:01:00.000Z",
           "attempt": 1
         }
       ]
     }
     ```
     `envelopes` is the legacy mapping input (index order preserved);
     `deliveries[i]` corresponds 1:1 to `envelopes[i]` (same length, same
     order). `messageId` is MF `msg_id`, `deliveryToken` is MF
     `receipt.lease_id`, `leaseExpiresAt` is MF `receipt.lease_expires_at` as an
     **absolute ISO-8601 UTC timestamp** (never a relative TTL and never a
     local-time string). An empty result is `{ envelopes: [], deliveries: [] }`.
     `backlog` remains a local hint only; MF has no separate peek/backlog mode,
     and it must not create a second delivery path.
   - Invalid claim mode (missing/blank consumer, invalid limit) fails closed:
     `E_CLAIM_CONSUMER_REQUIRED` / `E_CLAIM_REQUEST_INVALID`. Missing token,
     length mismatch or malformed `deliveries` -> `E_SOURCE_OUTPUT_INVALID`.
2. **`source.ack({ messageId, deliveryToken, outcome })`** (idempotent):
   - Maps to MF `client-ack-complete` with the same configured `consumer`:
     `deliveryToken` -> `lease_id`, `messageId` -> `msg_id`, `outcome` ->
     `outcome`. Returns the MF status directly:
     `{ status: "acked" | "duplicate" | "expired" | "not_found", ... }`.
     - `acked` -> completed once.
     - `duplicate` -> idempotent retry of the same completed lease; keep the
       original completion; `code=E_DUPLICATE` (4003).
     - `expired` -> lease is invalidated (expired/released/superseded);
       `redeliver=true`, message will be/ was redelivered with a new token and
       `attempt+1`; do **not** retry the old ack.
     - `not_found` -> unknown `(messageId, deliveryToken)` pair or
       consumer/message mismatch; `retry=false`, `redeliver=false`; do not retry.
   - `outcome` is `"completed"` in this slice; any other outcome fails closed as
     `E_ACK_OUTCOME_UNSUPPORTED` **without** acking and without changing state.
     Missing `deliveryToken`/`messageId` -> `E_DELIVERY_TOKEN_REQUIRED`;
     malformed token/messageId -> `E_DELIVERY_TOKEN_INVALID` (backed by
     `E_PROTO` 1000).
   - Idempotency key is `(messageId, deliveryToken, outcome)`. Retrying the
     same successful ack returns `status="duplicate"` with the original
     completion. A foreign consumer/message mismatch returns `not_found` and
     does not disturb another lease. A known expired token returns `expired`,
     not `not_found`.
   - **Rejected/dead-letter rule:** a `"rejected"` outcome or any MF rejection
     is not an ack and must not decide DSH dead-letter state. MF never writes
     DSH dead-letter/claim files; DSH/session-mail owns that policy (separate
     ADR). Do not mark a message dead-letter merely because an ack returned
     rejected/expired/not_found.
   - **Failure/no-ack rule:** mapping errors (`E_TARGET_MISMATCH` held,
     `E_MAPPING_*`, malformed envelope), serialization or DSH handoff failures
     must **not** call ack. The MF lease expires and the message is redelivered
     after lease expiry with a new token and `attempt+1`. Only successfully
     mapped **and** accepted/staged handoffs are acked (per message; partial
     batch success acks only the successful messages). A terminal-failure
     outcome/nack is a separate additive decision, not implied here.
3. **Peers: explicit principal `dsh-bridge` + `roleBindings` mapping, no
   fabrication.**
   - Keep `source.listPeers()` (no arguments) **unchanged** for compatibility:
     it still returns DSH/session-mail rows (`{ sessionId, agent, status }` or
     strings).
   - Add a separate MF source call, e.g. `source.listFabricPeers()` (or an
     additive `source.listPeers({ fabric: true })`) returning MF's
     `client-peers` shape including `mapping`. MF peer rows are **realm/RIK
     identities**, not DSH sessions.
   - Projection into DSH `listPeers()` rows happens only through an explicit
     bridge configuration table with a declared principal (default/recommended
     `dsh-bridge`) and `roleBindings`/`peerBindings`, for example:
     ```json
     {
       "principal": "dsh-bridge",
       "roleBindings": [
         { "role": "ops", "sessionId": "session-...", "principal": "session-..." }
       ],
       "peerBindings": [
         { "realm": "wsl-b", "sessionId": "sess_..." }
       ]
     }
     ```
     Exact-match only: no inference from realm/host/session-id shape, no
     wildcard, no automatic creation of a DSH session, no synthetic
     `agent`/`sessionId`. **Without a valid explicit principal + non-empty
     bindings, return an empty collection with `mapped:false`** and never
     fabricate `sessionId`, `status`, `online` or `presence`. Unmapped MF peers
     remain visible only through the raw MF-side `peers` list and are omitted
     from the mapped projection. The DSH row's `status` must come from DSH
     session-mail (or `"unknown"`), never from MF and never defaulted to
     `"idle"`/online.
   - Fail-closed mapping errors: malformed MF peer output or mapping input ->
     `E_PEER_SOURCE_INVALID` / `E_PROTO` (1000); a binding referencing an
     unknown realm/principal -> `E_PRINCIPAL_UNKNOWN` (2003) /
     `E_PEER_MAPPING_UNKNOWN`; duplicate conflicting bindings ->
     `E_PEER_MAPPING_CONFLICT`. With no `peerBindings`/`roleBindings`, old
     `listPeers()` output is unchanged and the MF mapping projection is empty
     with `mapped:false`.
4. **`release({ messageId, deliveryToken })` (optional).** When the bridge
   decides to abandon a successfully claimed delivery without completing it
   (e.g. local preflight refused before handoff), it may call `source.release`
   (mapped to MF `client-release` with the configured `consumer`). MF returns
   `status="released"` and makes the message immediately claimable again
   (no TTL wait); the old token becomes `expired`. A crash/omission still falls
   back to TTL expiry/redelivery.
5. **`drain()` ownership and crash behavior.** The bridge takes the DSH consumer
   guard first, then calls MF with `{ consumer, limit }`; it maps each envelope
   and acks only after the DSH-side handoff succeeds. It should persist the
   pending `(messageId, deliveryToken, idempotency key)` before the side effect;
   a crash leaves the MF lease to expire and redeliver, and the bridge's own
   idempotency key prevents duplicate DSH-side side effects (at-least-once,
   not cross-boundary exactly-once). The MF side never writes DSH maildir,
   claim, presence, wake or ledger state. The DSH guard lease and MF delivery
   lease remain separate tokens with no exchange and independent TTLs.

### 5.4 Error-code mapping summary (DSH seam ↔ MF)

Local API error/status metadata is pinned to the frozen
`spec/errors.v0.json` table (checked by a test against the file):

| Code | `num` | retryable | terminal | informational | Where used |
| --- | --- | --- | --- | --- | --- |
| `E_PROTO` | 1000 | false | true | false | Invalid args/token/lease format, malformed mapping, corrupt request |
| `E_UNSUPPORTED` | 1002 | false | true | false | Unsupported ack outcome/command |
| `E_PRINCIPAL_UNKNOWN` | 2003 | false | true | false | Peer mapping references an unknown realm/principal |
| `E_QUOTA` | 3001 | false | true | false | Broker/transport quota passthrough (DSH seam) |
| `E_RATE_LIMIT` | 3002 | true | false | false | Broker/transport rate-limit passthrough (DSH seam) |
| `E_TTL_EXPIRED` | 3003 | false | true | false | Broker/transport/message TTL-expiry passthrough |
| `E_LEASE_EXPIRED` | 3005 | false | true | false | Ack/release status `expired` (delivery lease) |
| `E_DELIVERY_FAILED` | 4002 | false | true | false | Ack/release status `not_found` |
| `E_DUPLICATE` | 4003 | false | false | true | Ack status `duplicate` (idempotent success) |
| `E_INTERNAL` | 5000 | true | false | false | Corrupt state/journal/state write failure |
| `E_UNAVAILABLE` | 5001 | true | false | false | State lock/directory unavailable |

| Situation | MF result | DSH seam code / action |
| --- | --- | --- |
| Guard lease missing/invalid/busy | not called | Existing `E_LEASE_REQUIRED` / `E_LEASE_INVALID` / `E_CONSUMER_BUSY` / `E_CONSUMER_LEASE_*` (unchanged; guard domain) |
| Claim mode missing consumer | `E_PROTO` (1000) | `E_CLAIM_CONSUMER_REQUIRED` |
| Invalid claim limit/args | `E_PROTO` (1000) | `E_CLAIM_REQUEST_INVALID` |
| Claim output wrong shape/length or missing token | — | `E_SOURCE_OUTPUT_INVALID` |
| Legacy bare envelope array on live claim path | — | `E_SOURCE_OUTPUT_INVALID` |
| Ack missing `messageId`/`deliveryToken` | — | `E_DELIVERY_TOKEN_REQUIRED` |
| Ack malformed token/messageId | `E_PROTO` (1000) | `E_DELIVERY_TOKEN_INVALID` |
| Ack active matching lease | status `acked` | `acked` (complete once) |
| Ack duplicate retry (same token/message/outcome) | status `duplicate`, `E_DUPLICATE` (4003) | `duplicate` |
| Ack expired/released/superseded token | status `expired`, `E_LEASE_EXPIRED` (3005), `redeliver:true` | `expired`; do not retry old token; next receive redelivers |
| Ack unknown pair or consumer/message mismatch | status `not_found`, `E_DELIVERY_FAILED` (4002), `retry:false` | `not_found`; do not retry |
| Ack unsupported outcome | `E_UNSUPPORTED` (1002) | `E_ACK_OUTCOME_UNSUPPORTED`; no ack/state change/dead-letter |
| Mapping/target/handoff failure | no call | existing `E_TARGET_MISMATCH`/`E_MAPPING_*` pass through; **no ack**; DSH dead-letter not decided |
| Malformed MF peer output | `E_INTERNAL`(5000)/`E_PROTO`(1000) | `E_PEER_SOURCE_INVALID` |
| Peer mapping unknown realm/principal | `E_PRINCIPAL_UNKNOWN` (2003) | `E_PEER_MAPPING_UNKNOWN` / no fabricated row |
| Peer binding missing / conflict | — | empty mapped:false / `E_PEER_MAPPING_CONFLICT` |

No DSH-side files are modified by this change. Alignment with Doubao's seam
signature/fixtures remains pending; the MF side is ready to be injected into
that seam behind the same fail-closed gate and DSH consumer lease. The MF API
never decides or writes DSH dead-letter state.

## 6. Verification and rollback

- Module: `packages/core/impl/node/src/transport/client-inbound.mjs`.
- CLI: `packages/core/impl/node/src/client-inbound-cli.mjs`, dispatched by
  `mf-broker client-*`.
- Tests: `packages/core/impl/node/test/client-inbound.test.mjs`.
- Verification commands:

```text
node --test packages/core/impl/node/test/client-inbound.test.mjs
npm test
npm run boundary:check
npm run verify:freeze
npm run lint:spec
node scripts/check-oss-hygiene.mjs --fail-on-paths
```

- Rollback: revert the feature commits on this branch; the API only writes new
  files under `<state-dir>/client-inbound/` and changes no frozen/wire artifacts
  (the state file is private to this API; an older state layout can be removed
  after stopping local consumers).
