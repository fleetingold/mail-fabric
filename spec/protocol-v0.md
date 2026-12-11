# Mail Fabric Protocol v0 (`mf/0`) — frozen release `mf/1.0.0`

- **Status**: **FROZEN** on 2026-12-11 (Asia/Shanghai) as release **`mf/1.0.0`**. The wire
  protocol is **`mf/0`** and the JSON major version is **`v = 0`**; `mf/1.0.0` is the
  spec/release identity, not a new wire version and not a Broker release.
- **Freeze authority**: owner D1–D18 all A (mail `20261211-145228-d2d9e43c`), execution
  orders `20261211-145317-db9b1ddf` / `20261211-145535-e7b25e08`, and the committed P1 input
  freeze `mingyee_framework@c807ec59a` `docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`
  (sha256 `f3e0dbf1ce898ecb04714d6dbc9d9a4b44cac7e4130a248da5a29713d498f1c1`). The freeze
  record is `docs/freeze-mf-1.0.0.md`; artifact hashes are in
  `spec/freeze-mf-1.0.0.json`.
- **Provenance**: derived from the P0 design set committed in
  `mingyee_framework@cfa1868eb` (`docs(mail-fabric): add v2 P0 design, ADRs, threat
  model, protocol and migration plan`). Read-only at derivation time:
  - `docs/计划/DSH-Mail-Fabric-v2-P0-设计-20261211.md`
    sha256 `aaaf326b39cef520aa34c5c4b42443af95caed76c24e22e98e8c6b83f38c68c0`
  - `docs/计划/Mail-Fabric-v2-P0-Protocol-v0-20261211.md`
    sha256 `71e7e72576611479720aa889febe3b5e3da4aa1322f617d253656392d1c60e84`
  - `docs/计划/Mail-Fabric-v2-P0-ADR/ADR-001..007-*.md`
  - `docs/计划/Mail-Fabric-v2-P0-威胁模型-STRIDE-20261211.md`
  - `docs/计划/Mail-Fabric-v2-P0-迁移与切换-20261211.md`
  - `docs/计划/Mail-Fabric-v2-P0-测试矩阵-20261211.md`
- **Scope of this release**: the P0/P1 conformance slice: version/capabilities, addresses,
  JSON canonicalization, envelope, ack, receipt, dedup/replay, error model, boundary guard
  contract, and the P1 conformance surface. Transport bindings, federation, role leases and
  mobile are **referenced but not normative here**; they remain later slices (P2/P3/P5).
- **Normative language**: MUST / MUST NOT / SHOULD / SHOULD NOT / MAY per RFC 2119.
- **Compliance caveat**: this document is frozen, but a Broker is not `mf/0`-compliant until
  it passes L2 behavior and L3 interop (P2). At freeze only L0/L1 are executable; Go/Rust
  are `UNAVAILABLE`. See `spec/conformance-v0.md`.
- **Safety**: no production, no system service, no mailbox/role/credential access, no push.
  This document contains no keys and no real message bodies.

## 0. Freeze clarifications against the P0 Protocol v0 draft

These are the points where an implementation-grade reading required a decision. They are
**adopted by the `mf/1.0.0` freeze** as the normative reading of v0; they do not change the
wire major version. A different reading requires a **new owner decision** and a new release,
not a silent edit. The D1–D18 owner decisions themselves are recorded in
`docs/freeze-mf-1.0.0.md`; this section only covers the draft-level clarifications.

| ID | Topic | Frozen decision | Why |
|---|---|---|---|
| D-01 | `seq` range | `0 .. 2^53-1` (JSON safe integer) | P0 says `<2^63`; Node/JS cannot represent that exactly without BigInt-aware parsing. A wire protocol should not depend on one language's BigInt. |
| D-02 | `headers.classification` | adds `legacy` to the enum | P0 legacy rule says `classification=legacy`, but P0 §4.4 only allowed `public/internal/secret`. |
| D-03 | session reference | `session-<uuid>` is the canonical DSH session ref in `from.id`, `to.id` and `session:` addresses | P0 §7.1 says "canonical UUID", while every P0 example uses the `session-` prefix and real DSH session ids carry it. |
| D-04 | boundary violations | reuse `E_POLICY` with `detail.boundary_rule` | The P0 error table has no `E_BOUNDARY`; adding a code before freeze needs owner sign-off. |
| D-05 | `E_DUPLICATE` | informational only; not an error frame | P0 note; dedup is expressed by `ack.state=duplicate`. |
| D-06 | JCS profile | RFC 8785 with: duplicate keys rejected, lone surrogates rejected, max depth 32, no `NaN`/`Infinity` | P0 requires JCS; these are parser-safety rules needed for cross-language equivalence. |
| D-07 | timestamps | UTC with exactly three fractional digits and `Z` | P0 says "RFC3339 UTC milliseconds"; a single accepted shape avoids accidental timezone ambiguity. |
| D-08 | duplicate JSON keys | MUST be rejected (`E_PROTO`) | `JSON.parse` silently keeps the last value in several runtimes; signed payloads cannot allow that ambiguity. |
| D-09 | `ext` | part of the signed field set | P0 Protocol v0 §4.1/§4.3 includes `ext`; main design §8.1 omitted it. This draft follows the newer Protocol v0. |
| D-10 | `from.kind=legacy` | allowed only for bridge import; never crosses a realm | P0 updated rule; carried forward verbatim in §5.5. |

The D-01..D-10 clarifications are frozen with this release. The remaining open items in §12
are either resolved by D1–D18-A, deferred to a named later tier, or explicitly out of the v0
normative scope.

## 1. Version and capabilities

1. The protocol major version is the integer `v`. This document defines `v = 0`.
2. A receiver MUST reject any other major version with `E_VERSION`.
3. Handshake version negotiation (transport slice, not normative here) uses
   `version: {min, max}` and takes the intersection. No intersection → `E_VERSION`.
4. Capability names are lower-case tokens. The v0 set is:
   `quic`, `wss`, `e2e`, `role-federation`, `relay`, `push`, `ha`, `external-sql`,
   `web-admin`. Unknown capabilities MUST be ignored for forward compatibility.
5. Missing capability MUST produce `E_UNSUPPORTED`; it MUST NOT cause a silent
   downgrade of identity or security.
6. `boundary-guard` is a **local implementation capability**, advertised in the
   conformance manifest only. It is not a wire capability and does not change routing.
7. `e2e` is **optional** in v0 (D5-A). A deployment that does not advertise or implement
   end-to-end body encryption is still v0-conforming at L0/L1/L2 when the envelope
   signature chain and transport confidentiality are present. E2E MUST NOT be treated as a
   mandatory P1 exit gate or as a silent substitute for envelope signatures.

## 2. Terms

| Term | Meaning |
|---|---|
| Realm | Trust/key/role/store domain (ADR-001). |
| Broker | The single authoritative service of one realm (ADR-002). |
| Envelope | End-to-end signed message. |
| Ack | Hop-by-hop transport confirmation. Not end-to-end. |
| Receipt | End-to-end state report, itself a signed envelope with `topic=receipt`. |
| SAK / RIK / TLK | Session key / realm identity key / transport link key (ADR-004). |
| Dedup | Idempotency table keyed by `(origin_realm, msg_id)`. |
| Peer | A realm explicitly admitted by a signed peer record. |
| Frame | Transport unit: 4-byte big-endian length + UTF-8 JSON object. |
| Local API | Session↔local Broker IPC (Named Pipe / Unix socket). Not defined here. |

## 3. Addresses

### 3.1 Grammar

```
address       = realm-address | local-address
realm-address = "mf://" realm "/" kind "/" name
local-address = "session:" session-ref | "role:" role-name | "device:" device-ref
realm         = 3..32 chars, ^[a-z][a-z0-9-]{2,31}$
kind          = "session" | "role" | "device"
session-ref   = "session-" uuid
device-ref    = "dev-" uuid
uuid          = canonical lower-case hyphenated UUID
role-name     = 2..32 chars, ^[a-z][a-z0-9-]{1,31}$
```

- `session-ref` is the DSH session id (D-03). A bare UUID is not a session address.
- A local address resolves **only** inside the current realm. It MUST NOT trigger an
  implicit peer lookup or fallback.
- `mf://` addresses are always fully qualified; no wildcard routing exists in v0.
- Aliases are local policy and are not part of the wire address. An alias MUST NOT
  appear in `to`/`from`; it is resolved before signing.

### 3.2 Normalization and rejection

1. Addresses are UTF-8, NFC-normalized, then compared byte-for-byte.
2. Realm, kind and role MUST be lower-case ASCII; no case folding is performed.
3. The parser MUST reject: empty input; whitespace; NUL/control characters;
   `..`; `/` or `\` inside a name; `%` (no percent-decoding); query/fragment;
   Unicode letters in realm/role; a missing or extra path segment; a realm or role
   outside its length bound; a non-canonical UUID.
4. Invalid address syntax → `E_PROTO`. A syntactically valid address with no local
   principal is `E_PRINCIPAL_UNKNOWN`; a valid remote address without a peer is
   `E_REALM_DENIED`.

## 4. JSON, framing and canonicalization

1. A frame is `len` (4 bytes, big-endian) followed by `len` bytes of UTF-8 JSON.
   `0 < len <= 1048576`; `len=0` is invalid.
2. The JSON must be exactly one object (except a `batch` frame). No BOM.
   `NaN`, `Infinity`, `undefined`, comments and trailing commas are invalid.
3. Duplicate object keys MUST be rejected (`E_PROTO`). A parser that keeps the last
   value is non-conforming for signed payloads.
4. Nesting depth MUST be limited to 32; exceeding it → `E_PROTO`.
5. Unknown top-level fields on a frame MUST be ignored for forward compatibility,
   but MUST NOT be used for authorization or routing.
6. For signing, the **signed field set** is canonicalized with RFC 8785 JCS:
   - UTF-8, no BOM, no whitespace, object keys sorted by UTF-16 code units;
   - strings use JSON escaping (short escapes where defined), non-ASCII is UTF-8;
   - numbers use the ECMAScript shortest round-trip form; `-0` becomes `0`;
   - lone surrogates, `NaN` and `Infinity` are rejected.
7. Conformance vectors in `spec/vectors/canonical-json.v0.json` are normative for the
   canonicalizer. A full RFC 8785 float edge-case suite is a P2 addition; the P1
   harness covers the vectors committed here.

## 5. Envelope

### 5.1 Structure

```json
{
  "v": 0,
  "id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "issued_at": "2026-12-11T04:00:00.000Z",
  "expires_at": "2026-12-18T04:00:00.000Z",
  "from": { "realm": "win-a", "kind": "session",
            "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
            "key_id": "sak-win-a-session-0193f1a2-20261211" },
  "to": { "realm": "wsl-b", "kind": "role", "id": "ops" },
  "topic": "task",
  "body": "anchor: docs/plan/x.md; commit abc1234",
  "body_type": "text/markdown",
  "reply_to": null,
  "expect": "ack",
  "seq": 42,
  "nonce": "AAAAAAAAAAAAAAAAAAAAAA",
  "headers": { "classification": "internal" },
  "ext": {},
  "sig": { "alg": "Ed25519", "key_id": "sak-win-a-session-0193f1a2-20261211",
           "value": "<86 base64url chars>" },
  "cert": { "sak_cert": "<base64url of SAK certificate JSON>",
            "rik_fingerprint": "SHA256:<64 lower-case hex>" }
}
```

### 5.2 Fields

| Field | Type | Required | Rules |
|---|---|---|---|
| `v` | int | yes | `0`; other → `E_VERSION`. |
| `id` | string | yes | UUIDv7, generated in `from.realm`; global dedup key. |
| `issued_at` | string | yes | UTC `YYYY-MM-DDTHH:mm:ss.sssZ`; ±5 min window. |
| `expires_at` | string | yes | Same shape; `> issued_at`; default TTL cap 30 d. |
| `from` | object | yes | `realm/kind/id/key_id`; must equal certificate subject. |
| `from.kind` | enum | yes | `session` / `device` / `legacy` (import only). |
| `from.id` | string | yes | `session-<uuid>` / `dev-<uuid>` / `legacy:<v1-from>` for legacy. |
| `from.key_id` | string | yes | SAK/device key id; `legacy-import` for legacy. |
| `to` | object | yes | `realm/kind/id`; fully qualified across realms. |
| `to.kind` | enum | yes | `session` / `role` / `device`; `legacy` is not a destination. |
| `topic` | string | yes | Base enum or `x-<vendor>-<name>`; ≤64 chars. |
| `body` | string | yes | UTF-8; ≤64 KiB (1 MiB lab profile). |
| `body_type` | enum | yes | `text/plain` / `text/markdown` / `application/json`. |
| `reply_to` | string/null | no | Original envelope `id`; UUIDv7. |
| `expect` | enum | no | `none` / `ack` / `action`; default `ack`. |
| `seq` | int | yes | `0 .. 2^53-1`; monotonic per `(from,to)`. |
| `nonce` | string | yes | 22 base64url chars (16 random bytes). |
| `headers` | object | no | Whitelisted keys; ≤4 KiB. |
| `ext` | object | no | Signed extension; ≤1 KiB; unknown keys ignored. |
| `sig` | object | yes | Ed25519 over JCS(signed set); `alg` only `Ed25519`. |
| `cert` | object | yes | SAK certificate + pinned RIK fingerprint. |

**Signed field set** (exact order does not matter; JCS sorts):
`v, id, issued_at, expires_at, from, to, topic, body, body_type, reply_to,
expect, seq, nonce, headers, ext`.

**Not signed** (transport metadata; MUST NOT authorize): `received_at`,
`transport`, `peer_realm`, `hops`, `resolved_to`, `trace_id`, `size`.

### 5.3 Validation order

A receiver MUST perform, in order:
1. Frame/JSON syntax and size limits.
2. Envelope schema and semantic checks (address, timestamps, sizes, whitelist).
3. Signature verification over JCS of the signed field set.
4. Certificate chain: `cert.sak_cert` is signed by the realm RIK; the certificate
   `realm/subject/kind/id/sak_pub` equals `from`; the validity interval covers
   `issued_at`; the RIK fingerprint equals the pinned peer RIK; capabilities include
   the requested operation; the key is not revoked.
5. Rule: `sig.key_id == from.key_id`; no algorithm other than Ed25519.
6. Replay cache and dedup (§8).
7. Peer/topic/principal/role policy (federation slice).
Only after step 7 may an envelope be routed or delivered.

Failure mapping:
- malformed frame/JSON/fields/address/size/whitelist → `E_PROTO` / `E_TOO_LARGE`;
- signature chain → `E_SIGNATURE`, `E_KEY_EXPIRED`, `E_KEY_REVOKED`;
- timestamp/replay → `E_REPLAY`, `E_CLOCK`;
- peer/policy → `E_REALM_DENIED`, `E_POLICY`;
- unknown principal → `E_PRINCIPAL_UNKNOWN`.

### 5.4 Topics

Base topics: `task`, `info`, `ack`, `receipt`, `blocker`, `question-for-owner`,
`delivery-failed`, `lease`, `peer`, `key`, `audit`.
Custom topics MUST match `^x-[a-z0-9]+-[a-z0-9-]{1,48}$` and be allowed by policy.
Topic is a filter, never an authorization substitute.

### 5.5 `legacy` envelopes (bridge import only)

`from.kind=legacy` is allowed only for a v1 bridge import inside one realm:
- `from.id` is `legacy:<v1-from>`;
- `from.key_id` and `sig.key_id` are `legacy-import`;
- the SAK certificate has `capabilities=["import"]`;
- `headers.classification` MUST be `legacy`;
- `to.realm` MUST equal `from.realm`;
- `cert` proves only that this realm's bridge imported the message; it does **not**
  prove the original v1 sender.
A non-bridge sender using `kind=legacy` → `E_SIGNATURE`/`E_POLICY`.

### 5.6 Headers whitelist

`correlation_id`, `causation_id`, `content_language`, `classification` (one of
`public`, `internal`, `secret`, `legacy`), `attachments`, `receipt_for`,
`receipt_state`, `receipt_code`, `wake`, `no_preview`, `role_epoch`.

- `attachments` MUST be an array of at most 8
  `{name, uri, sha256, size}` objects; `uri` starts with `https://` or
  `mf-artifact://`; `sha256` is 64 lower-case hex; no inline binary.
- Unknown keys starting with `x-` are allowed (≤1 KiB total for the extension
  namespace). Any other unknown key → `E_PROTO`.
- `headers` total UTF-8 size ≤4 KiB; `ext` ≤1 KiB.

### 5.7 Sizes

- Body: ≤65 536 UTF-8 bytes by default; 1 048 576 only in the lab/opt-in profile.
- Envelope: ≤262 144 UTF-8 bytes including `cert`; larger → `E_TOO_LARGE`.
- Frame: ≤1 MiB.
- Sizes are measured on the transmitted UTF-8 JSON. A conservative JCS byte length
  may be used as an early rejection bound.

## 6. Ack (hop-by-hop)

```json
{
  "type": "ack",
  "v": 0,
  "id": "frame-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
  "ts": "2026-12-11T04:00:02.000Z",
  "stream_id": 0,
  "payload": {
    "ack_for": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
    "state": "accepted",
    "code": null,
    "detail": null,
    "at": "2026-12-11T04:00:02.000Z",
    "by": { "realm": "wsl-b", "broker": "broker-wsl-b" }
  }
}
```

Rules:
1. `ack` proves only that the destination Broker received and persisted the envelope.
   It is not a receipt and MUST NOT be forwarded as proof of consumption.
2. `state` is `accepted`, `duplicate` or `rejected`.
3. `accepted`: the Broker persisted the inbox/outbox row. `code` MUST be `null`.
4. `duplicate`: dedup hit; `code` MUST be `null`; `detail` MAY carry the original
   state but MUST NOT contain the body.
5. `rejected`: terminal; `code` MUST be a non-retryable error code from §9.
6. `ack_for` MUST equal the envelope `id`. `by.realm` identifies the acknowledging
   Broker; it is not an authorization claim.
7. `ack` is not signed in v0; it relies on the TLS channel. A relay MAY attach a
   transport attestation outside the ack semantics.
8. A sender MUST NOT mark its outbox `accepted` before receiving `accepted`.
   A missing ack is ambiguous and follows the retry rules; it is not proof of failure.

## 7. Receipt (end-to-end)

A receipt is a signed envelope with `topic=receipt`, signed by the receiving
principal's SAK/device key. It can be routed and stored like any other envelope.

Required receipt headers:
- `receipt_for`: original envelope `id` (UUIDv7); MUST equal `reply_to`.
- `receipt_state`: `accepted` | `delivered` | `consumed` | `failed` | `expired` |
  `rejected` | `revoked`.
- `receipt_code`: `null` or an error code from §9. For `failed`, `rejected`,
  `expired`, `revoked` it SHOULD be non-null.
- `wake`: only meaningful for `delivered`/`failed`; `ack` frames never carry it.

Rules:
1. `to` MUST be the original `from` (or an explicitly audited proxy).
2. `reply_to` MUST equal `receipt_for`.
3. A receipt MUST NOT itself request a receipt (`expect` MUST be `none`); receiving a
   receipt-for-a-receipt is ignored and audited to prevent a receipt storm.
4. Receipts are deduplicated by their own `(from.realm, id)` key. A duplicate receipt
   MUST NOT update state twice.
5. `delivered` means "placed in the target inbox"; `consumed` means "the target model
   committed a response or explicitly handled it". `woke` is not implied by
   `delivered`.
6. A receipt signature failure MUST NOT update state; the failure is audited.
7. The source side MUST NOT assume "no receipt = failure"; it may query or let the
   TTL expire.
8. **Cross-realm wake defaults to deny (D6-A).** A receipt or delivery MUST NOT be treated
   as proof that a model turn was opened. The `wake` header is local policy input; a
   `wake=true` value MUST NOT override a realm's wake-deny policy. Cross-realm peering in
   v0 is deliver-only unless a later explicit federation grant says otherwise (P3).

State table:

| State | Meaning | Terminal |
|---|---|---|
| `accepted` | Destination Broker persisted the message. | no |
| `delivered` | Placed in the target principal inbox. | no |
| `consumed` | Target model/agent handled it once. | yes |
| `failed` | Terminal delivery/wake failure. | yes |
| `expired` | TTL expired before delivery/consumption. | yes |
| `rejected` | Signature/policy/quota rejection. | yes |
| `revoked` | Peer/role revoked before delivery. | yes |

## 8. Dedup and replay

### 8.1 Dedup

1. Key: `origin_realm + ":" + msg_id`, where `origin_realm = from.realm` and
   `msg_id = id`. The colon is literal and the key is case-sensitive.
2. The receiver MUST write dedup and inbox/accepted state in the **same transaction**
   **before** delivery.
3. A unique-key conflict MUST return `ack.state=duplicate` (or the original receipt)
   and MUST NOT deliver again.
4. Dedup retention: at least `max_ttl + 7 d`, default 30 d. Receipts: 90 d.
   Cleanup MUST NOT remove a key with an unterminated outbox/receipt reference.
5. A missing or corrupt dedup table is fail-closed: reject delivery and alert. Do not
   guess "probably not delivered".
6. **Retention defaults (D14-A)**: messages 30 d, receipts 90 d, audit records 180 d.
   Dedup retention is at least `max_ttl + 7 d` (default 30 d). Deployments MAY configure
   longer retention; shortening below the defaults requires an explicit policy and an
   audit record. Audit retention MUST NOT be reduced as a performance tuning step.

### 8.2 Replay cache

1. Key: `(from.realm, from.key_id, nonce)`. TTL 24 h; bounded capacity.
2. Accept only if `abs(now - issued_at) <= 5 min` and `expires_at > now`.
3. Skew greater than 5 min → `E_CLOCK` and an audit record; do not silently widen.
4. 0-RTT is allowed only for idempotent `hello` and already-deduplicated envelopes;
   role/key changes MUST NOT use 0-RTT.
5. Duplicate types: transport retry, 0-RTT replay, attacker replay and duplicate
   receipt all take the same dedup path; none may cause a second consumption.

## 9. Errors

### 9.1 Shape

```json
{
  "type": "error",
  "v": 0,
  "ts": "2026-12-11T04:00:03.000Z",
  "payload": {
    "code": "E_REALM_DENIED",
    "num": 2002,
    "message": "cross-realm denied",
    "retryable": false,
    "retry_after_ms": null,
    "detail": { "boundary_rule": "W2" },
    "connection_id": "sha256:..."
  }
}
```

- `code` MUST be in `spec/errors.v0.json`; `num` MUST match that table.
- `retryable` MUST match the table; `retry_after_ms` is only valid for retryable
  errors.
- `message` is a stable English short phrase; `detail` is redacted and MUST NOT
  contain keys, bodies, credentials, or absolute paths.
- `E_DUPLICATE` is informational; dedup is normally expressed by `ack.state`.

The normative code table is `spec/errors.v0.json`. Summary:

| Range | Class | Examples |
|---|---|---|
| 1000–1003 | framing/version | `E_PROTO`, `E_VERSION`, `E_UNSUPPORTED`, `E_TOO_LARGE` |
| 2000–2009 | identity/auth | `E_AUTH`, `E_REALM_UNKNOWN`, `E_REALM_DENIED`, `E_PRINCIPAL_UNKNOWN`, `E_SIGNATURE`, `E_KEY_EXPIRED`, `E_KEY_REVOKED`, `E_REPLAY`, `E_CLOCK`, `E_EARLY_DATA_REJECTED` |
| 3000–3008 | policy/delivery | `E_POLICY`, `E_QUOTA`, `E_RATE_LIMIT`, `E_TTL_EXPIRED`, `E_ROLE_CONFLICT`, `E_LEASE_EXPIRED`, `E_ROLE_UNKNOWN`, `E_ROLE_FORBIDDEN`, `E_FENCE_STALE` |
| 4000–4005 | routing | `E_NO_ROUTE`, `E_PEER_OFFLINE`, `E_DELIVERY_FAILED`, `E_DUPLICATE`, `E_LOOP`, `E_CANCELLED` |
| 5000–5002 | server | `E_INTERNAL`, `E_UNAVAILABLE`, `E_SHUTDOWN` |

### 9.2 Retry classification

Retryable: `E_RATE_LIMIT`, `E_NO_ROUTE`, `E_PEER_OFFLINE`, `E_UNAVAILABLE`,
`E_SHUTDOWN`, `E_EARLY_DATA_REJECTED`, and bounded retries of `E_INTERNAL`.
Non-retryable: signature, policy, version, quota, size, role and address errors.
Backoff: 1 s → 2 s → 5 s → 15 s → 60 s → 5 m → 15 m → 1 h, ±20% jitter, until TTL.

## 10. Conformance surface (v0)

This frozen release defines two executable tiers and three pending tiers:

| Tier | Name | v0 status | What it proves |
|---|---|---|---|
| L0 | static spec lint | required | schemas, vectors, error table, address/canonicalization/dedup reference model |
| L1 | control conformance | required per buildable impl | manifest, error shape, malformed input, boundary guard, shutdown |
| L2 | behavior | pending | envelope validation, ack/receipt state machine, dedup persistence, crash recovery |
| L3 | interop | pending | Rust↔Go↔Node over QUIC/WSS |
| L4 | chaos/bench | pending | crash, network, quota, performance |

The language-neutral harness contract is in `spec/conformance-v0.md`; the test-only
stdio control channel is in `spec/control-v0.md`. The harness is not the production
local API and MUST NOT be exposed outside a test process.

An **empty implementation** is conforming at L1 when it:
- emits a valid manifest with `status: "skeleton"` and no wire capabilities;
- answers `hello` with no realm (a skeleton has no realm);
- returns `E_UNSUPPORTED` for unknown operations;
- returns `E_PROTO` for malformed control JSON;
- implements the boundary guard and rejects the negative vectors;
- shuts down cleanly.

L2 and above MUST be reported as `PENDING`, never as `PASS`. A conformance report that
silently skips a tier is non-conforming. At the `mf/1.0.0` freeze only L0/L1 are executable
(Node L1: 161 pass / 0 fail / 9 pending; Go/Rust `UNAVAILABLE`); L2/L3 are P2 work and are
not waived by the spec freeze.

## 11. Realm boundary (v0 guard contract)

The `mf/1.0.0` implementation MUST ship a **pure configuration guard** for the WSL/Windows
boundary. It reads no mailbox and no credential file; it validates the realm config:

- `W1`: a WSL store MUST be POSIX/ext4, never `/mnt/c`, `/mnt/d`, `\\wsl$`, UNC,
  9p/drvfs/cifs/nfs/smb.
- `W2`: a WSL realm MUST NOT share the Windows maildir, `owner.json`, role roster, or
  `roleOwners`; `shared_windows_mailbox` and `shared_role_registry` MUST be false.
- `W3`: a WSL realm MUST NOT read/copy Windows `.credentials.yaml`, DPAPI or TLS keys;
  `credential_source` MUST be `none`, `os-keystore`, or a POSIX file outside `/mnt`.
- `W4`: role namespaces are per realm; no shared registry.
- `W5`: a WSL Broker listens only on a Unix socket or loopback; never `0.0.0.0`/public.
- `W6`: cross-realm presence is `none` or `coarse`; never `full` (no pid/cwd leak).
- `W7`: backup/export paths are not on a Windows share or `/mnt`.
- `P1`: store dir mode `0700`, key files `0600`; no group/other bits.
- `P2`: realm id and addresses satisfy §3.

Violations map to `E_POLICY` with `detail.boundary_rule`. This is a **policy check**,
not a substitute for the P3 live check (`statfs`, ACL, socket binding). The P1 guard
cannot prove the WSL kernel/filesystem; it only rejects dangerous configurations.
Live WSL validation is blocked in this environment (the DSH process runs as
`nt authority\system`; WSL returns `WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`).

## 12. Open items after the freeze

The protocol is frozen; these items are either resolved by the freeze, explicitly deferred
to a named tier, or outside the v0 normative scope. None blocks the `mf/1.0.0` spec freeze.

| ID | Question | Status at `mf/1.0.0` | Where |
|---|---|---|---|
| Q-S1 | Is `session-<uuid>` the canonical session ref? | **Resolved** (D-03, adopted) | §3.1 |
| Q-S2 | Add `E_BOUNDARY` or keep `E_POLICY`? | **Resolved**: keep `E_POLICY` + `detail.boundary_rule` (D-04) | §9, §11 |
| Q-S3 | Full JCS float edge cases | Deferred: committed vectors are normative; P2 expands the suite | P2 conformance |
| Q-S4 | `seq` 2^53 vs 2^63 | **Resolved**: JSON safe-integer range `0..2^53-1` (D-01) | §5.2 |
| Q-S5 | Duplicate-key strict parser | Frozen requirement; P2 behavior test proves it | §4.3, P2 |
| Q-S6 | Receipt for a receipt | Frozen behavior: ignore + audit | §7.3, P2 |
| Q-S7 | SAK cert JSON vs COSE | **Resolved for v0**: base64url JSON certificate | §5.1 |
| Q-S8 | 1 MiB lab profile | **Resolved** (D17-A): 64 KiB default; 1 MiB lab/opt-in only | §5.7 |
| Q-S9 | Wire transport (QUIC/WSS) | Deferred to P2; ADR-003 design input, not normative here | ADR-003 / P2 |
| Q-S10 | Federation/role/mobile | Deferred: P3/P5; not normative here | ADR-005/006/007 |

## 13. References

- P0 design and ADR set: `mingyee_framework@cfa1868eb` (design baseline) and
  `mingyee_framework@c807ec59a` (D1–D18 decision freeze).
- P1 input freeze: `docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`
  (sha256 `f3e0dbf1ce898ecb04714d6dbc9d9a4b44cac7e4130a248da5a29713d498f1c1`).
- Freeze record: `docs/freeze-mf-1.0.0.md`; artifact hashes:
  `spec/freeze-mf-1.0.0.json`; release changelog: `spec/CHANGELOG-v0.md`.
- RFC 2119, RFC 8032 (Ed25519), RFC 8446 (TLS 1.3), RFC 8785 (JCS),
  RFC 9000 (QUIC), RFC 9562 (UUIDv7).
- `spec/schemas/*.schema.json`, `spec/errors.v0.json`, `spec/vectors/*.json`.
- `spec/conformance-v0.md`, `spec/control-v0.md`, `docs/realm-boundary-v0.md`.

> End of the frozen `mf/1.0.0` release. Any semantic change requires a new owner decision,
> a new release identity and regenerated vectors; do not edit this file silently.
