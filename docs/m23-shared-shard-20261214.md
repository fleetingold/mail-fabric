# M2.3 first slice: Shape B same-host shared shards + Rust grant quota

Status: **WIP, local branch, not pushed. No `spec/`, wire, transport, DSH or
mailbox change.** Base `mail-fabric` `master` @ `0c904df`; worktree
`..\mail-fabric-m23-shared-shard`; branch `feat/m23-shared-shard`.

Scope (dispatch 2026-12-14 03:15 +08):

1. Implement **Shape B same-host multi-process shared shards** on top of the
   merged M2.2 Shape A grant quota (Node + Go): grant-key hash, fenced shard
   lease, reservation block and `O_EXCL` lock / temp+fsync+rename store.
   Fail closed; no overshoot.
2. Add **Rust grant quota (Shape A/local)** aligned with the merged Node/Go
   grant quota, or record an explicit blocked status if parity cannot be
   reached in this slice.
3. Tests: multi-process concurrency, lock timeout, reservation waste, Rust
   parity. No multi-host, DB, Redis, wire or transport wiring.

## 1. Shape B design used by this slice

Follows `docs/quota-distributed-design-20261213.md` §5 (Shape B only; Shape C
multi-host and Shape D partition are explicitly not implemented).

### 1.1 Config (additive, local configs stay valid)

`mf-grant-quota-config/1` gains an optional `shared` object. A config without
`shared` parses exactly as M2.2 did and is serialized byte-identically for
`store.kind=local` (no `shared:null` key written), so old binaries can keep
reading local configs.

```json
{
  "format": "mf-grant-quota-config/1",
  "mode": "enforce",
  "window_ms": 60000,
  "absent": "unlimited",
  "default_limit": null,
  "store": { "kind": "shared" },
  "shared": {
    "shard_count": 16,
    "lease_ttl_ms": 5000,
    "renew_ms": 1000,
    "reserve_block": 0,
    "lock_timeout_ms": 2000
  },
  "metrics": { "enabled": true }
}
```

- `reserve_block=0` means auto `clamp(limit/8, 1, 32)`.
- `broker_id` is a **per-process** option (`--broker-id`, default
  `hostname:pid`), not config: processes sharing one state dir must not share
  an owner identity. Each process adds a random boot nonce.
- `store.kind=local` keeps the M2.2 files and behaviour unchanged.

### 1.2 Layout

```text
<grant-state-dir>/shared/
  manifest.json        mf-grant-quota-shared/1
  shard-NN.json        mf-grant-quota-shard/1 (authority checkpoint)
  shard-NN.lock        O_CREATE|O_EXCL, token + stale takeover
  shard-NN.lease       mf-grant-quota-lease/1
```

`shard = fnv1a64("grant:<grant_id>") % shard_count`. FNV-1a-64 vectors are
shared by Node/Go/Rust. `shard_count` is pinned in the manifest; a mismatch
fails closed as `E_POLICY/quota_shard_mismatch` (migration is a new directory,
never an in-place rehash).

### 1.3 Lock, lease, reservation (minimal correct version)

- Lock: exclusive create with a random token, stale takeover after
  `stale_ms` (default 30 s), timeout `lock_timeout_ms` (default 2 s) →
  `E_UNAVAILABLE/quota_lock_timeout`, retry 100 ms. No mutation on failure.
- Lease: acquired lazily under the shard lock. Absent/expired lease →
  `epoch += 1`, write a new lease; live lease owned by another process →
  `E_UNAVAILABLE/quota_lease_held` (fail closed, no waiting for the grant
  decision). A live holder extends its own lease. A stale owner's epoch cannot
  write the shard (checked under the lock).
- Reservation: under the shard lock the process checks the epoch, reads the
  shard checkpoint, takes `min(want, remaining)` from the bucket, appends a
  `reservation_id` to a bounded 64-entry ring, and atomically replaces the
  checkpoint (temp + fsync + rename + best-effort dir fsync). The local block
  cache then spends one unit per admitted message without IO.
- Block deadline is `min(window_end, lease_deadline)`; after the deadline no
  further spend, new reservations fail closed. Unspent units are counted as
  `reserved_waste` (under-utilisation, never overshoot).
- Crash/failover: durable `remaining` is already reduced, so a new lease owner
  continues from it. A reservation retry with the same `reservation_id` is
  idempotent (ring lookup).
- Init probe: `grant-init` in shared mode (and the first shared check if the
  dir exists) verifies exclusive create, atomic replace, fsync and lock
  timeout semantics in the target directory; failure refuses shared mode with
  `E_POLICY/quota_store_unsupported` (no silent local fallback).

### 1.4 Decision order and error mapping

Receiver/local composition order is unchanged from M2.2: grant layer first,
then the five local dimensions; a local denial does not refund the grant unit.
Shared mode uses the same frozen codes (`E_RATE_LIMIT`, `E_UNAVAILABLE`,
`E_POLICY`, `E_PROTO`); only new `reason` strings are added. No new wire field,
no new error code.

Shape B exactness claim: while a shard lease is live only its owner reserves,
and every spend was deducted from the durable checkpoint first, so the sum of
admitted units for a grant over all processes is ≤ the grant limit. The cost is
bounded reservation waste during failover, not overshoot.

## 2. Rust grant quota (Shape A/local)

Port the merged Node/Go Shape A engine into the Rust `quota` module as an
additive grant layer, not a replacement for the five-dimension quota:

- `grant-quota-config.json` (`mf-grant-quota-config/1`) and
  `grant-quota.json` (`mf-grant-quota/1`) with strict key/type validation;
- fixed 60 s window, absent=unlimited/default, role-lease fence binding,
  bounded audit, clock rollback, lock with stale takeover;
- `mf-quota` additive CLI ops: `grant-init`, `grant-check`, `grant-report`,
  `grant-show`, `grant-verify` (the existing five-dimension ops are unchanged);
- no shared store in Rust this slice (`store.kind=shared` fails closed with
  `E_POLICY/grant_quota_shared_not_implemented` in Rust), unless time permits;
- parity test against the Node CLI over the same deterministic sequence.

## 3. Test plan

| Area | Cases |
| --- | --- |
| hash | FNV-1a-64 vectors Node/Go/Rust; shard range and manifest mismatch |
| lock | live lock timeout; stale takeover; no state mutation on timeout |
| lease | acquire/renew/expire; live holder denies another process; stale epoch rejected; failover increments epoch |
| reservation | block=1 exact; auto block; global admitted ≤ limit across 8 processes; crash/failover leaves durable remaining; waste counted; reservation_id retry idempotent |
| window | 59 999/60 000 ms boundary; retry clamp; clock rollback; lease deadline vs window end |
| config | M2.2 local config still parses/writes unchanged; shared probe failure; strict unknown keys |
| composition | grant deny before local dimensions; no refund; observe never consumes |
| Rust | grant local strict state/config, role lease, window, CLI exit codes; Node↔Rust parity; no `src/transport`/`spec` diff |
| guards | `git diff 0c904df -- spec packages/core/impl/node/src/transport packages/core/impl/rust/src/transport` empty; no DSH/mailbox/production access |

## 4. Progress log

- 2026-12-14 03:2x: worktree created from `0c904df`; this WIP doc.
- Next: Node shared-shard engine + tests; Go parity; Rust grant local + parity;
  docs/evidence; WIP commit(s), no push.
