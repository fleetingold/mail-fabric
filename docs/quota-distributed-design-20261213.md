# Distributed quota for multi-broker / multi-process M2 — first-slice design

Status: **design + minimal draft; not wired, not pushed, no protocol change.**
Base: `724bc27` (`origin/master`), worktree `mail-fabric-quota-dist`, branch
`docs/quota-distributed-design-20261213`. Prepared for the M2 dispatch of
2026-12-14 00:12 +08; file date follows the dispatch (`20261213`).

Scope guard: this document designs only. It does **not** change `spec/`, the
wire protocol, the quota transport gate, DSH, mailbox or any production state.
No code from this slice is required to build or test the current tree.

## 0. Recommendation (TL;DR)

1. Keep the existing local quota store/config **byte-compatible and default**.
   The distributed slice must not change `quota.json` / `quota-config.json`
   semantics (`packages/core/impl/node/src/quota.mjs:24-28`,
   `docs/quota-rate-limit-20261213.md:77-95`).
2. Add a **separate grant-quota layer** (`grant-quota.json`,
   `grant-quota-config.json`) keyed by `grant_id`, fixed 60 s window, limit from
   the grant's `max_msgs_per_min`. Separate files avoid a v1 state/config schema
   break and let old binaries ignore the feature.
3. Exploit the existing **role lease/fence** first: if a grant targets a role
   served by exactly one broker, per-grant counting stays local and is exact.
   This is the zero-new-machinery shape.
4. For same-host active/active (or any shared role), use a **shared directory
   of quota shards with fenced leases and reservation blocks**: a broker leases
   a shard, atomically deducts a block of units from the durable remaining
   count, then spends the block locally. A reserved unit is deducted before it
   is spent, so the global cap is never exceeded; the cost is bounded
   under-utilisation, not overshoot.
5. Multi-host exact counting only after a **shared-volume capability probe**
   passes (exclusive create, atomic replace, fsync, lock semantics). SMB/NFS
   are not assumed. Otherwise use **static partitioned shares** or defer.
6. **Fail closed** by default. Reserved blocks already held are safe to spend
   until their lease deadline (the global cap still holds); after that the
   decision is `E_UNAVAILABLE`. No `fail_open` switch.
7. Rust gets a local `quota` module + `mf-quota` CLI with Node/Go parity first;
   shared store behind a mode flag. No transport wiring in this slice.
8. Deferred: Redis, cross-dimension distributed transactions, per-topic grant
   split, byte/queue quota (`E_QUOTA`), multi-host membership protocol.

## 1. Scope, constraints and current facts

### 1.1 In scope

- Counting model for cross-process and multi-broker grant quota.
- Shared store, fenced lease, atomic decrement, crash/failure policy.
- Per-grant `max_msgs_per_min` semantics, Rust quota, backpressure,
  metrics/alerts, compatibility, comparison, migration/rollback, tests,
  performance risks.
- A minimal draft: schemas, algorithms, error mapping, Rust API/CLI shape.

### 1.2 Out of scope (hard)

- No `spec/` or wire-frame change; no new error code; no hello/capability bit.
- No transport gate wiring, no server/client changes, no DSH/mailbox/production
  access, no push.
- No multi-broker leader election/quorum: P0 explicitly excludes it
  (`docs/v2-p0/DSH-Mail-Fabric-v2-P0-设计-20261211.md:311`); multi-broker HA is
  a later roadmap item (`docs/roadmap-20261212.md:101`). The design therefore
  uses static broker identity and optional shared-store membership, never a
  consensus protocol.

### 1.3 Facts and anchors

| Fact | Evidence |
| --- | --- |
| Local quota is Node/Go only, 5 dimensions, token bucket / fixed window, all-or-nothing, file lock, local authority | `docs/quota-rate-limit-20261213.md:30-95`, `:169-180` |
| Lock is `O_EXCL` with 2 s timeout / 30 s stale takeover; writes are temp + fsync + rename, `0600` | `packages/core/impl/node/src/quota.mjs:41-50`, `:360-374`, `:578-640` |
| Transport gate maps exhaustion to `E_RATE_LIMIT` + `retry_after_ms`, store failure to `E_UNAVAILABLE`; no wire change | `packages/core/impl/node/src/transport/quota-gate.mjs:20-31`, `:153-168` |
| `E_QUOTA` (3001) is non-retryable; `E_RATE_LIMIT` (3002) and `E_UNAVAILABLE` (5001) are retryable | `spec/errors.v0.json:148-164`, `:283-290` |
| Protocol v0 grant carries `max_msgs_per_min` (example 30) | `docs/v2-p0/Mail-Fabric-v2-P0-Protocol-v0-20261211.md:448-458` |
| ADR-002 target: per peer `max_queued_bytes=100 MiB`, `max_msgs_per_min=600` | `docs/v2-p0/ADR/ADR-002-Broker技术栈-20261211.md:219-224` |
| Rust quota is NOT_IMPLEMENTED; `max_msgs_per_min` is not counted | `packages/core/impl/rust/mf-impl.json:11`, `docs/quota-rate-limit-20261213.md:169-180` |
| Current local grant record key list has **no** `max_msgs_per_min` | `packages/core/impl/node/src/registry.mjs:94-107`, `packages/core/impl/rust/src/registry/mod.rs:407-419` |
| Current peer-grant verifier signs 14 body keys and has **no** `max_msgs_per_min`; strict key list is 15 with `sig` | `packages/core/impl/rust/src/transport/peer_grants.rs:41-73`, `packages/core/impl/node/src/transport/peer-grants.mjs:40-56` |
| `docs/cross-realm-rik-20261213.md:146` says the field is "signed-carried but not counted", but the code above does not carry it | finding, not a doc claim; reconcile in Q2 |
| `E_QUOTA` is reserved for a future hard quota/queue bound; current slice is rate/window only | `docs/quota-rate-limit-20261213.md:179` |

Consequence: the per-grant field must be added to the grant record, the RIK
signed body and the peer-grant verifier before it can be authoritative. That is
an internal state/schema change, not a wire change, but it has a rolling-upgrade
constraint (see §3.3 and §10).

## 2. Requirements and invariants

| ID | Requirement |
| --- | --- |
| R1 | Global per-grant cap: no combination of brokers may admit more than `max_msgs_per_min` for a grant in one 60 s window. |
| R2 | Existing local-mode decisions, JSON shapes and CLI exit codes are unchanged. |
| R3 | No external service is required for the first slice. |
| R4 | The store is strict JSON, atomic, durable, and fails closed on corruption/unavailability. |
| R5 | A broker that loses its lease must stop spending immediately and must not be able to reserve with a stale epoch. |
| R6 | A crash/restart may under-count (reserved-but-unused) but must not over-count. |
| R7 | Observability: decisions, denials, retry hints, lock waits, lease state, store errors. No message bodies or unbounded labels. |
| R8 | All three implementations agree on the CLI JSON and state/config schema; cross-implementation access to a shared store is a goal, not a first-slice gate. |
| R9 | Migration is reversible by config; no destructive reset of counters. |

Invariants (the proof sketch is in §15.4):

- **G1** `sum(committed units for grant g in window w) <= limit(g)`.
- **G2** A reservation is applied at most once per `reservation_id`, even across
  a crash and retry.
- **G3** A reservation carrying a stale shard epoch is rejected.
- **G4** Lease expiry causes unavailability, never overshoot.
- **G5** A grant without `max_msgs_per_min` is unlimited (backward compatible).
- **G6** Local mode reads/writes only the existing files.

## 3. Counting model

### 3.1 Existing five dimensions stay local

`peer`, `realm`, `role`, `topic`, `principal` remain per-broker authority state.
This preserves the current contract: local quota limits are per broker, and
multi-broker aggregation of those five dimensions is **not** claimed. Counting
them globally would need a distributed transaction across unrelated buckets;
that is out of scope and unnecessary for the grant requirement.

### 3.2 New grant layer

A separate layer, evaluated before the existing five dimensions:

- Key: `grant:<grant_id>` (receiver-side authority).
- Algorithm: `fixed_window`, epoch-aligned 60 000 ms. The grant schema expresses
  a per-minute rate, not a burst, so no token bucket for this layer.
- Limit: `grant.max_msgs_per_min`; absent = unlimited (G5).
- One admitted message consumes exactly one unit, regardless of topic or size.
- Scope of the first slice: per grant, not per `(grant, topic)`. A future
  `per_topic: true` field can split the same window without changing the store
  shape (key suffix `:topic:<topic>`).
- Enforcement point (design only): inbound, after cross-realm RIK verification
  and dedupe/replay check, before enqueue/ack. A rejected message is never
  enqueued.
- Sender-side pre-check is advisory only; the receiver remains the authority.
  No envelope field is added: the receiver already has `policy.grant_id`.

### 3.3 Grant field and rolling-upgrade constraint

Add an optional `max_msgs_per_min` to:

1. the local registry grant record (`GRANT_KEYS` in Node/Rust/Go);
2. the RIK-signed grant body (`GRANT_BODY_KEYS`; the JCS signature then covers
   it);
3. the confirmed peer-grant store's strict key validation and body keys.

Validation: integer, `1..60000`, absent = unlimited, `0`/negative/non-integer
= `E_POLICY` at grant creation and `E_POLICY`/`grant_quota_invalid` at inbound
confirmation. Do not coerce.

Rollout order is **verifier first, issuer second**:

- New verifiers accept both old records (field absent) and new records (field
  present, signature over the body including the field).
- Old verifiers reject a new record because of the strict key list, and fail
  closed. Therefore issuers must not emit the field until every broker that can
  confirm the grant has the new verifier. This is the same shape as the existing
  strict-schema upgrades and must be documented in the release note.
- Rollback after issuance: verifiers may not be downgraded below the new key
  list while a field-bearing record can still arrive; disabling enforcement is
  safe, downgrading the parser is not.

Alternative bootstrap if the signed schema cannot change in this milestone:
a local `grants` override table in `grant-quota-config.json` keyed by
`grant_id`. It is operator-configured, not issuer-authoritative, and is only a
fallback; the signed field is the target.

### 3.4 Decision order and atomicity

Local mode (two files, one process):

1. `grant` check: reserve/spend one unit (grant store).
2. Existing `checkQuota` on the five dimensions (existing store).
3. If step 2 denies, the grant unit is already consumed and is not refunded.

This is deliberately conservative: a local denial can waste at most one grant
unit, and the global cap still holds. The reverse order would drain local
buckets on the common grant-denial path, which is worse. A future two-phase
reserve/commit can remove the waste, but is not needed for the first slice.

Shared mode:

1. `grant` check: spend from the locally reserved block, or reserve a new block
   from the shared shard.
2. Existing five dimensions: local store, unchanged.
3. A local denial after a grant spend wastes one unit, same as above.
4. Distributed atomicity across the five local dimensions is **not** claimed.

### 3.5 Window and clock

- Window start: `floor(now_ms / 60000) * 60000`, UTC.
- `retry_after_ms = window_end - now_ms`, clamped to `[100, 60000]`.
- A clock rollback never extends or resets the current window: the stored
  `window_start_ms` is monotonic per bucket; a smaller candidate window is
  ignored and counted as `clock_rollback`.
- Broker clocks must be NTP-synced. Skew ≤ 1 s is accepted; 1–5 s is accepted
  with an alert; > 5 s fails the shared-mode startup/probe if
  `require_synced_clock=true` (default in shared mode).

## 4. Deployment shapes

The right mechanism depends on how many brokers can accept traffic for the same
role/grant. This must be an explicit deployment choice, not an implicit
assumption.

| Shape | Description | Quota mechanism | Exact? |
| --- | --- | --- | --- |
| A. Role-fenced local | A role is owned by one broker via the existing role lease/fence; grants target that role | `grant-quota.json` in the broker's local state dir | Yes, for that role |
| B. Same-host shared directory | Several broker processes on one host share a state dir | Shared shards + fenced lease + reservation blocks | Yes (G1) |
| C. Multi-host shared volume | Brokers on different hosts share a volume that passes the probe | Same as B | Yes if probe passes |
| D. Multi-host, no shared FS | Active/active across hosts, no shared volume | Static partitioned shares per broker (`ceil(limit/N)`) or defer | No single global counter; cap holds per share |

Recommendation: ship A and B first. Treat C as conditional on the probe. Treat D
as a documented fallback with a static `broker_count`/`broker_index`; if one
broker is down, its share is unavailable (safe, not overshoot). Never use D with
a dynamic membership guess.

## 5. Shared store design (Shape B, conditional C)

### 5.1 Modes

`grant-quota-config.json` (`mf-grant-quota-config/1`):

```json
{
  "format": "mf-grant-quota-config/1",
  "mode": "off",
  "window_ms": 60000,
  "absent": "unlimited",
  "store": {
    "kind": "local",
    "state_dir": "<stateDir>/grant-quota"
  },
  "shared": null,
  "metrics": { "enabled": true }
}
```

- `mode`: `off` (no file/state required), `observe` (evaluate + counters, never
  deny, never consume), `enforce` (consume and deny).
- `store.kind`: `local` (single file + lock, Shape A) or `shared` (Shape B/C).
- `shared`: `{ "shard_count": 16, "lease_ttl_ms": 5000, "renew_ms": 1000,
  "reserve_block": 8, "lock_timeout_ms": 2000, "fail_policy": "closed",
  "broker_id": "broker-a", "require_synced_clock": true }`.
- `absent`: `unlimited` (default) or `default`; with `default`, a fixed
  `default_limit` applies to grants without the field. Default is `unlimited`
  to avoid silently limiting old signed grants.

This file is new and optional. Existing binaries never read it, so v1 local
quota is untouched.

### 5.2 Layout

```text
<stateDir>/grant-quota/
  manifest.json                 # mf-grant-quota-shared/1
  shard-00.json ... shard-NN.json
  shard-00.lock ... shard-NN.lock
  shard-00.lease ... shard-NN.lease
  audit.log                     # bounded, append-only audit of denials/reservations
  quarantine/                   # corrupt shards moved here, never deleted
```

`manifest.json` pins `shard_count`, `format`, `created_at`, `updated_at` and the
optional static broker list. Changing `shard_count` requires a new directory
(migration), never an in-place rehash.

### 5.3 Store contract and capability probe

Shared mode may only start if all of the following pass on the actual volume,
in the actual state dir:

1. exclusive create (`O_CREATE|O_EXCL`) of a probe file;
2. atomic replace by `temp + fsync + rename` (readers never see a partial file);
3. fsync of a file and (where supported) the directory;
4. a second process observes the first process's write after rename;
5. stale-lock takeover and live-lock timeout behave within the configured
   bounds;
6. a monotonic clock is available for lease deadlines;
7. measured wall-clock offset between the probe writer and reader is ≤ 5 s (if
   `require_synced_clock`).

If any check fails, `shared` mode refuses to start with
`E_POLICY/quota_store_unsupported`; it never silently falls back to a weaker
mode. SMB/NFS must be treated as unverified until this probe passes; the probe
is part of the deployment checklist.

### 5.4 Shards and keys

- `shard = fnv1a64(key) % shard_count`; `key = "grant:<grant_id>"`.
- Shard count is fixed at init. 16 is the default for ≤ 10k active grants; a
  deployment can choose 64. Resharding is a migration, not a runtime operation.
- A shard file holds only grant buckets and reservation metadata; the existing
  five dimensions never enter the shared store.

### 5.5 Fenced lease

Lease record (`shard-NN.lease`, `mf-grant-quota-lease/1`):

```json
{
  "format": "mf-grant-quota-lease/1",
  "shard": 7,
  "owner": "broker-a",
  "owner_boot": "b7c3...",
  "epoch": 42,
  "acquired_at": "2026-12-14T00:20:00.000Z",
  "renewed_at": "2026-12-14T00:20:03.000Z",
  "expires_at": "2026-12-14T00:20:08.000Z",
  "ttl_ms": 5000
}
```

Acquire/renew algorithm (all under `shard-NN.lock`):

```text
lock(shard)                                  # O_EXCL + stale takeover, 2 s
read lease; if absent/expired -> epoch += 1, write new lease (temp+fsync+rename)
if lease.owner == me and lease.owner_boot == my_boot and lease.epoch == my_epoch:
    extend expires_at by ttl; write; return ok
else if lease.owner != me: return LeaseHeld
unlock
```

- Renew every `ttl/5` (1 s for a 5 s TTL) so three consecutive failures still
  leave time to stop cleanly.
- The holder must stop spending when `monotonic_now > local_deadline`
  (`acquired + ttl`, based on the local monotonic clock), regardless of what
  the lease file says.
- A reservation write carries `epoch`; the shard writer rejects it if the
  current lease epoch differs. A stale owner cannot mutate the shard even if it
  still holds an old lock file after a pause.
- Owner identity is `broker_id` + random boot nonce; a restart never reuses an
  old epoch.
- Lease acquisition is lazy: only the first check for a shard needs it. Hot
  grants stay in the local block cache.

### 5.6 Reservation blocks: atomic decrement without per-message IO

The durable counter is decremented in blocks, not per message:

```text
reserve(shard, key, window_start, want):
  lock(shard)
  ckpt = load(shard-NN.json)                    # strict JSON
  lease = load(shard-NN.lease)
  if lease.owner != me or lease.epoch != my_epoch or expired: fail LeaseLost
  bucket = ckpt.bucket(key, window_start, limit)
      # new window -> {window_start_ms, used: 0, remaining: limit}
      # older window in file -> keep for audit, start a new bucket
  n = min(want, bucket.remaining)
  if n == 0: unlock; return Exhausted(retry_after = window_end - now)
  bucket.used += n; bucket.remaining -= n
  ckpt.seq += 1; ckpt.updated_at = now
  append reservation record (reservation_id, key, window_start, n, epoch)
  atomic_write(ckpt)                            # temp + fsync + rename
  unlock
  return n
```

Spend path:

```text
check(grant):
  block = cache.get(grant, window)
  if block is absent or block.remaining == 0 or window changed:
      want = clamp(limit/8, 1, 32)              # configurable
      n = reserve(shard, key, window_start, want)
      block = cache.put(grant, window, n, deadline = min(window_end, lease_deadline))
  if block.remaining == 0: deny E_RATE_LIMIT with retry_after_ms
  if now > block.deadline: drop block; deny E_UNAVAILABLE/quota_lease_expired
  block.remaining -= 1
  allow
```

Why this meets G1: every unit that can ever be spent was first subtracted from
the durable `remaining` under the shard lock. Blocks are per broker and never
shared. A broker can waste reserved units (under-utilise), but cannot spend
more than it reserved. The global admitted count is therefore ≤ limit, with no
overshoot.

Block sizing trade-off:

| `reserve_block` | IO per window | Worst-case waste (B brokers) | Use |
| --- | --- | --- | --- |
| 1 | limit writes | 0 | correctness reference / tests |
| `limit/8` (clamp 1..32) | ~8–32 per window per hot grant | ≤ B × block | default |
| `limit` | 1 | up to limit × (B−1) | only when utilisation is irrelevant |

At `limit=30`, block=4: 8 reservations/minute per active grant, i.e. one small
fsync roughly every 7.5 s per active grant. That is the intended amortisation.

### 5.7 Checkpoint vs journal

- The checkpoint (`shard-NN.json`) is the authority. It is replaced atomically,
  so a reader sees either the old or the new complete state.
- The reservation append (if enabled) is an audit/recovery aid, not a second
  authority. It is written before the checkpoint; a crash between the two
  leaves a reservation record that is not in the checkpoint. Recovery treats the
  checkpoint as truth and records the difference as `reservation_orphan`; it
  never adds the orphan back (that could double count) and never subtracts it
  again (already reserved conservatively).
- `reservation_id` is a UUID recorded in a bounded recent ring (64) inside the
  checkpoint. A retry after a timeout that finds its ID in the ring returns the
  previous count instead of deducting twice (G2). The ring is bounded so the
  checkpoint does not grow without limit.
- Audit log: bounded (10 000 lines or 180 days, matching the registry's
  existing retention style), rotated under the shard lock. Never contains
  message bodies or principals in clear text beyond the grant key (which is an
  opaque ID).

### 5.8 Failure policy matrix

| Condition | Detection | Decision | State handling |
| --- | --- | --- | --- |
| Store dir missing/unwritable at start | init probe | refuse start `E_POLICY/quota_store_unavailable` | no file created |
| Lock timeout (2 s) | `lock()` | `E_UNAVAILABLE/quota_lock_timeout`, retryable, `retry_after_ms=100` | no mutation |
| Lease held by another broker | acquire | wait up to lock timeout; then `E_UNAVAILABLE/quota_lease_held` | no mutation |
| Lease expired while holding block | monotonic deadline | stop spending; `E_UNAVAILABLE/quota_lease_expired` after deadline | drop residual block; no refund |
| Lease renew fails 3× | renewer | mark lost, stop spending, alert | keep checkpoint; next owner takes over |
| Corrupt shard JSON | parse | `E_UNAVAILABLE/quota_state_corrupt`; move to `quarantine/` on operator action only | never reset to zero |
| fsync/rename error | write | `E_UNAVAILABLE/quota_store_io`; do not spend | previous checkpoint remains |
| Disk full | write | `E_UNAVAILABLE/quota_store_full` | no mutation |
| Clock rollback | window compare | current window retained; `clock_rollback` counter | no reset |
| Clock skew > 5 s (shared) | probe/periodic | refuse shared mode or alert+fail closed if configured | operator action |
| Shared FS loses semantics | probe/periodic | stop reservations; residual blocks until deadline; then `E_UNAVAILABLE` | no silent local fallback |
| `mode=observe` | config | always allow; counters/audit only | no consumption |

Fail-closed is the default and the only supported production setting. There is
no `fail_open` switch: a quota service that cannot prove the global count must
not admit unbounded traffic. Residual reserved blocks are the only bounded
grace window, and they are safe by construction (already deducted).

### 5.9 Crash and restart

- Restart: process reloads `manifest.json`, ignores shards it does not own,
  acquires leases lazily, and rebuilds blocks. Durable `remaining` is always
  ≤ true remaining, so a crash under-counts admitted traffic at worst.
- Crash while holding the lock: lock file has an owner token and mtime; stale
  takeover after 3 × lease TTL (15 s default). A live process's lock is never
  stolen within the lease window.
- Crash after checkpoint write, before the caller sends: units are lost for the
  window (conservative). This is the accepted cost of G1.
- No cleanup may delete a shard file. A corrupt shard is moved to
  `quarantine/` only by an explicit `mf-quota grant-repair` operation, which
  preserves the original bytes and writes a new epoch.

### 5.10 Clock rules

- Lease duration uses the local monotonic clock; wall-clock fields are for
  cross-process display and expiry checks.
- Window math uses wall clock in UTC; a rollback never resets a window.
- Periodic clock check: every 60 s compare wall and monotonic deltas; a jump
  > 5 s raises `clock_jump` and, in `enforce` mode with
  `require_synced_clock=true`, stops reservations until stable.
- Never trust a peer's timestamp for a quota decision.

### 5.11 Multi-host notes

- Shape C requires the probe in §5.3. A volume that passes local tests but
  fails the probe is not usable; this includes many SMB/NFS configurations
  where rename/lock semantics differ.
- Shape D (partitioned) is a config-only fallback: `broker_count=N`,
  `broker_index=i`, each broker's grant limit = `ceil(limit/N)`. This is safe
  (cap per share) but loses a dead broker's share. It is acceptable for
  active/standby or role-sharded deployments; it is not a substitute for a
  global counter.
- Do not add cross-broker RPC just for quota in M2. If future requirements need
  exact multi-host counts with dynamic membership, evaluate a small external
  service (Redis) or an existing broker authority, not a new consensus protocol.

## 6. Backpressure

There are four layers; the first two already exist in the error model and the
last two are follow-ups.

1. **Rate signal** (`E_RATE_LIMIT`, retryable, `retry_after_ms`): grant or
   window exhausted. The sender must not retry before the hint; the receiver
   does not enqueue.
2. **Hard queue bound** (`E_QUOTA`, non-retryable): target queue would exceed
   `max_queued_bytes` / `max_inbox_msgs` (ADR-002). This is a drop/reject at
   admission, not a retry loop. Not implemented in the current transport; the
   design keeps the code reserved (`docs/quota-rate-limit-20261213.md:179`).
3. **Store unavailable** (`E_UNAVAILABLE`, retryable): `quota_lock_timeout`,
   `quota_lease_expired`, `quota_state_corrupt`, `quota_store_io`. Retry with
   backoff; never treat as allow.
4. **Transport flow control**: per-connection in-flight/credit windows and a
   bounded outbox. Future; no quota dependency.

Sender behaviour (design, not implemented here):

- Honour `retry_after_ms` exactly; add ±20 % jitter, cap at 60 s.
- Exponential backoff with a cap; do not hammer a closed gate.
- Keep a bounded per-grant/peer pending queue; on overflow, fail the local send
  with `E_QUOTA` rather than growing memory.
- Circuit-break after N consecutive `E_UNAVAILABLE` for the same state dir;
  probe with a single request before resuming.
- ACK/control traffic may be prioritised at admission, but never bypasses the
  grant quota (a grant's own messages are still counted).

Receiver admission order: authenticate → dedupe/replay → grant quota → local
five dimensions → queue bound → enqueue/ack. Rejections are returned on the
existing §9 error frame; no new wire field.

## 7. Metrics and alerts

Metric names are proposals; no implementation in this slice. Labels must stay
bounded: no `grant_id`, `peer` or message IDs as labels (audit log carries IDs).
If per-grant visibility is needed, export a top-K snapshot through `report`,
not a metric label.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `mf_quota_decisions_total` | counter | `mode`, `outcome=allow/deny`, `code`, `dimension=grant/local` | decisions |
| `mf_quota_retry_after_ms` | histogram | `code` | retry hint distribution |
| `mf_quota_lock_wait_ms` | histogram | `store=local/shared` | lock contention |
| `mf_quota_store_ops_total` | counter | `op=load/save/reserve`, `result=ok/error` | store health |
| `mf_quota_lease_state` | gauge | `shard_bucket` (bounded) | 0=not held, 1=held, 2=lost |
| `mf_quota_lease_renew_failures_total` | counter | — | lease churn |
| `mf_quota_bucket_remaining` | gauge | `dimension` | sampled, bounded |
| `mf_quota_window_used_ratio` | histogram | `dimension` | utilisation |
| `mf_quota_reservations_total` | counter | `result=ok/exhausted/lease_lost` | block reservations |
| `mf_quota_reserved_waste_total` | counter | — | reserved-but-unused units |
| `mf_quota_audit_dropped_total` | counter | — | bounded audit overflow |
| `mf_quota_store_bytes` | gauge | `kind=local/shared` | state growth |

Alerts (initial thresholds, to be tuned after a baseline):

- `E_UNAVAILABLE` rate > 0 for 1 min in `enforce` mode — page (fail-closed
  means traffic is being rejected).
- Deny ratio > 20 % for 5 min — warn (limit too low or sender misbehaving).
- `lease_renew_failures_total` increases 3× in 1 min — warn/page.
- `lock_wait_ms` p99 > 500 ms for 5 min — warn (contention or slow volume).
- `reserved_waste_total / reserved_total > 50 %` for 10 min — warn (block too
  large or many idle brokers).
- Corrupt shard / probe failure / clock jump > 5 s — page.
- `audit_dropped_total > 0` — warn (retention too small).
- `store_bytes` growth > 20 %/day — warn.

Structured logs: `event`, `mode`, `decision`, `code`, `retry_after_ms`,
`lock_wait_ms`, `lease_epoch`, `shard`; no bodies, no principals, no keys.
Use the existing audit-trail style for denials (bounded, append-only).

## 8. Rust quota slice

### 8.1 Module layout

```text
packages/core/impl/rust/src/quota/
  mod.rs          # public types, decision, errors
  config.rs       # mf-grant-quota-config/1, validation
  state.rs        # mf-grant-quota/1, buckets, counters, audit
  bucket.rs       # fixed-window math (shared with local token bucket later)
  lock.rs         # O_EXCL lock + stale takeover, cross-platform
  store.rs        # local store: load/save/atomic write
  shared.rs       # shards, lease, reservation block (mode=shared)
  cli.rs          # ops for the bin
packages/core/impl/rust/src/bin/mf-quota.rs
```

Do not touch `src/lib.rs`'s transport modules, `src/transport/*`, `spec/`, or
the manifest capability bits in this slice. The bin is a separate binary, like
`mf-registry`/`mf-rik` (`packages/core/impl/rust/Cargo.toml`).

### 8.2 API draft (non-wired)

```rust
pub const GRANT_CONFIG_FORMAT: &str = "mf-grant-quota-config/1";
pub const GRANT_STATE_FORMAT: &str = "mf-grant-quota/1";
pub const SHARED_FORMAT: &str = "mf-grant-quota-shared/1";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode { Off, Observe, Enforce }

pub struct GrantQuotaConfig {
    pub mode: Mode,
    pub window_ms: i64,
    pub absent: AbsentPolicy,          // Unlimited | Default(u32)
    pub store: StoreConfig,            // Local | Shared(SharedConfig)
}

pub struct GrantRequest<'a> {
    pub grant_id: &'a str,
    pub limit: Option<u32>,            // signed max_msgs_per_min
    pub now_ms: i64,
}

pub struct GrantDecision {
    pub allowed: bool,
    pub code: Option<&'static str>,    // E_RATE_LIMIT | E_UNAVAILABLE
    pub reason: Option<&'static str>,  // quota_rate_limited | ...
    pub retry_after_ms: Option<u64>,
    pub remaining: Option<u32>,
    pub window_start_ms: i64,
    pub degraded: bool,                // spent from residual block
}

pub trait GrantStore {
    fn check(&mut self, req: &GrantRequest<'_>) -> Result<GrantDecision, QuotaError>;
    fn report(&self, now_ms: i64) -> Report;
    fn verify(&self) -> Result<(), QuotaError>;
}

pub struct LocalGrantStore { /* state_dir, lock */ }
pub struct SharedGrantStore { /* shard cache, lease, block cache, broker_id */ }
```

Error type carries `code`, `reason`, `retry_after_ms`, and never contains user
message content. Exit codes match the existing CLI: `0` decision computed,
`2` state/config unavailable/invalid, `3` usage.

### 8.3 CLI (additive)

```text
mf-quota init       --state-dir <dir> [--grant-state-dir <dir>] [--config <file>]
mf-quota check      --state-dir <dir> [--peer ...] ... [--grant-id <id>]
                    [--grant-limit <n>] [--now <RFC3339>] [--dry-run]
mf-quota report|show|verify  --state-dir <dir> [--now]
mf-quota grant-report  --grant-state-dir <dir>
mf-quota grant-verify  --grant-state-dir <dir>
mf-quota grant-shards  --grant-state-dir <dir>   # manifest/lease/epoch view
```

`check` with `--grant-id` composes grant + existing five dimensions. Without
`--grant-id`, behaviour and JSON are unchanged. `grant-*` ops are additive.

### 8.4 Parity and no-wire rule

- Port the Node test matrix (14 cases) and the Node↔Go parity sequence to Rust;
  JSON deep-equal for `init/check/report/show/verify` and the grant ops.
- Cross-implementation lock test: Node holds `grant-quota.lock`, Rust times out
  with the same reason string.
- Shared-store test: Node writes a shard, Rust reads/reserves it; both must
  agree on epoch and remaining.
- `cargo build --no-incremental` 0 error; `cargo test`; no diff under `spec/`,
  no change under `src/transport/`, no change to `mf-impl.json` capability bits.

### 8.5 What Rust does not do in this slice

- No hello advertisement, no transport gate, no acceptance/deny at the wire.
- No `E_QUOTA` queue bound.
- No multi-host membership or discovery.

## 9. Approach comparison

| Criterion | Local file lock (today) | Shared FS + lease (recommended) | SQLite WAL | Redis |
| --- | --- | --- | --- | --- |
| External service | none | none (needs volume) | none (embedded) | yes (server, auth, TLS) |
| Multi-process same host | yes | yes | yes | yes |
| Multi-host | no | conditional on probe | no (network FS unsafe) | yes |
| Atomic decrement | lock + rename | lock + lease + rename | `BEGIN IMMEDIATE` | Lua/`INCR` |
| Global exact cap | per broker | yes (G1) | yes, one file | yes |
| Failure mode | fail closed | fail closed; residual block | local corruption risk | availability vs consistency |
| Latency / op | ~0.2–5 ms local fsync | same, amortised by blocks | ~0.1–1 ms | ~0.2–2 ms RTT |
| Ops burden | low | low, but volume semantics | low | high |
| Windows | works today | works on local NTFS | works | client only |
| Verdict | keep as default | **recommended for shared** | optional single-host alternative; extra dependency | defer; only if exact multi-host and ops budget exist |

Why not SQLite now: it adds a dependency to all three implementations (Rust
`rusqlite` needs a C toolchain; Node/Go drivers differ), and it does not solve
multi-host. The current repository is dependency-conservative and has just
completed a supply-chain cleanup. Why not Redis: it is the only option that
gives exact multi-host counts with low effort, but it introduces an external
service, credentials, availability and a new attack surface; the dispatch
explicitly prefers no external service.

## 10. Migration and rollback

Phased, each phase independently revertible:

| Phase | Change | Default | Rollback |
| --- | --- | --- | --- |
| M0 | This design; no code | — | n/a |
| M1 | Rust local quota module + `mf-quota` CLI (existing five dimensions only) | off (no state) | remove bin/module; no state migration |
| M2 | `max_msgs_per_min` in grant record + RIK body + peer-grant verifier, `observe` only | field absent; no enforcement | stop issuing the field; keep new verifiers (do not downgrade parsers) |
| M3 | Grant quota local (`grant-quota.json`), `observe` then `enforce` per realm | `off` | set `mode=off`; file kept; existing quota untouched |
| M4 | Shared store, same host, `enforce` after shadow period | `local` | set `store.kind=local`; shared dir kept read-only; no deletion |
| M5 | Multi-host probe / partitioned fallback | disabled | disable shared; keep last checkpoint |

Operational migration steps (M3/M4):

1. Write the new config with `mode=observe`; run for at least one full window
   and compare `would_deny` counters with the sender's view.
2. For M4, run the capability probe; if it fails, stay local and record the
   reason in the deployment log.
3. Switch `mode=enforce`; keep the old `quota.json` untouched.
4. Keep a copy of the last shared checkpoint before any `shard_count` change.
5. A shard-count change is a new directory (`grant-quota-v2/`) and a
   re-initialisation with conservative remaining counts; never rehash in place.

Rollback guarantees:

- `mode=off` is a single config edit and needs no file deletion.
- Existing local quota has no schema change, so reverting the whole feature
  returns the exact pre-slice behaviour.
- A corrupt shard is quarantined, not deleted; `verify` reports it.
- Do not reset a counter to `limit` to "repair" it; that is a fail-open. Seed
  conservatively from the last good checkpoint, or leave the shard unavailable
  until an operator decides.

## 11. Test matrix

| Area | Cases | Layer |
| --- | --- | --- |
| Unit | fixed-window boundary (59 999/60 000 ms), limit 1, limit 60 000, `retry_after_ms` clamp, absent field, invalid limit, config validation, window rollback | Rust/Node/Go |
| Local process | 8/32 concurrent checks exactly `limit`; lock timeout; stale takeover; crash between temp write and rename; corrupt state; read-only dir; disk-full mock | all |
| Grant semantics | one grant exhausted; independent grants; topic-scoped future; revoked/expired grant denied before quota; replay/dedupe does not consume twice; local denial wastes ≤ 1 unit | all |
| Lease | acquire/renew/expire; two brokers race; stale epoch write rejected; renew failures stop spend; clock jump; old owner resumes after pause | shared |
| Reservation | block=1 exact; block>1 global cap across N processes; crash after checkpoint before spend; retry idempotency; wasted-block accounting; window rollover with in-flight block | shared |
| Failure | probe fail (no atomic rename / no fsync / no lock); volume disappears mid-window; corrupt shard; fsync error; disk full; clock skew > 5 s | shared |
| Multi-broker sim | 2/4/8 processes same dir, 10k checks, global admitted ≤ limit; lease failover; partition one broker, residual block until deadline, then `E_UNAVAILABLE` | shared |
| Rust parity | 3-way Node/Go/Rust JSON deep-equal; Node holds lock, Rust timeout; cross-impl shard read/reserve | all |
| Negative | unknown fields rejected; old-format records accepted; new field with old verifier fails closed (documented); no fail-open config; `mode=observe` never denies | all |
| Performance | throughput and p50/p99 at 1/4/16 brokers; lock wait; reservations/window; state size; 10k grants; fsync cost on NTFS and SMB | bench |
| Wire guard | `git diff 724bc27 -- spec/` empty; `src/transport` unchanged; no hello/capability diff | CI |

Acceptance for the eventual implementation: `cargo build --no-incremental`
0 error, `cargo test`, `npm run quota:test`, `go test ./...`, parity suite
green, and the wire guard empty.

## 12. Performance risks and budgets

| Risk | Impact | Mitigation |
| --- | --- | --- |
| fsync per reservation | tail latency on busy disks | block sizing; reserve on window start; measure p99; no fsync on deny |
| Shard lock contention | serialised decisions on a hot grant | 16–64 shards; block batching; per-broker cache |
| Lease renewal load | one small write per shard per second | only shards with traffic; lazy acquisition; jitter |
| JSON parse/state size | CPU and memory with 10k+ grants | shard by key; compact closed windows; cap audit; `report` sampled |
| Windows Defender / SMB | rename/fsync latency spikes | capability probe; retry budget; alert on lock p99; do not claim SMB support before probe |
| Clock skew | window split/overlap | NTP; 1 s accept, 5 s alert/fail; no peer timestamps |
| Reserved waste | lost throughput near limit | block = limit/8 (1..32); waste metric/alert; tune per deployment |
| Crash after reserve | units lost for the window | accepted (safe direction); monitor `reserved_waste` |
| Multi-host volume semantics | silent corruption | probe + fail closed; no silent fallback |

Budgets (to be measured, not asserted): local check p99 ≤ 2 ms (current
file-lock path), hot-path shared check with a valid block p99 ≤ 1 ms (no IO),
shared reserve on local NTFS p99 ≤ 20 ms, SMB reserve p99 ≤ 100 ms. A reserve
miss is allowed to be slower than a normal check; it happens once per block,
not per message.

## 13. Open decisions

| # | Question | Recommendation |
| --- | --- | --- |
| 1 | Is multi-host active/active for the same role in M2? | No. Ship Shape A + B; keep C conditional; D only for role-sharded deployments. |
| 2 | Signed `max_msgs_per_min` now, or local override first? | Signed field as target; if schema rollout is too slow, local override in `observe` only. |
| 3 | Fail policy default | Fail closed; no `fail_open`. Residual blocks are the bounded grace. |
| 4 | Block size default | `clamp(limit/8, 1, 32)`; make it configurable. |
| 5 | Count before or after dedupe? | After authentication and dedupe/replay, before enqueue. Duplicates never consume a unit twice. |
| 6 | Per-grant counters in metrics? | No `grant_id` label; top-K via `report`/audit. |
| 7 | Rust bin name | `mf-quota`, additive `grant-*` ops; no change to the existing CLI ops. |
| 8 | Queue bound code | `E_QUOTA` (3001, non-retryable) for hard queue bounds; `E_RATE_LIMIT` for rate. No spec change now. |
| 9 | Shared store cross-implementation? | Yes for schema; start with single-writer per state dir, then cross-impl read/reserve tests. |

## 14. Implementation slices (M2-Q0..Q5)

| Slice | Content | Files | Exit criteria | Est. |
| --- | --- | --- | --- | --- |
| Q0 | This design + minimal draft | `docs/quota-distributed-design-20261213.md` | reviewed; no code/wire change | 0.5 d |
| Q1 | Rust local quota (existing five dimensions) + `mf-quota` CLI | `rust/src/quota/*`, `rust/src/bin/mf-quota.rs`, tests | 3-way parity; 0-error build; no wire | 2 d |
| Q2 | Grant field in registry + RIK body + peer-grant verifier; `observe` | Node/Rust registry, `peer_grants`, fixtures | old records still pass; new record signature verified; rollout note | 1 d |
| Q3 | Local grant quota store + enforcement + metrics | `grant-quota*.{json}` engine, CLI, tests | local cap exact under 32 processes; `E_RATE_LIMIT`; no wire | 1.5 d |
| Q4 | Shared store (same host): shards, lease, reservation blocks, fault tests | `shared.rs`/`shared.mjs`/Go equivalent, bench | G1 under 8 processes; lease/crash tests; probe | 2.5 d |
| Q5 | Multi-host probe + partitioned fallback + deployment docs | probe, config, docs | probe rejects SMB without semantics; D documented | 1.5 d |
| Q6 | Transport wiring/backpressure (separate dispatch) | transport gate, queue bounds | not in this slice | 2 d |

Order: Q0 → Q1 → Q2 → Q3 → Q4 → Q5. Q1 and Q2 can run in parallel; Q3 depends
on Q2; Q4 depends on Q3; Q5 depends on Q4.

## 15. Minimal draft appendix

### 15.1 Schemas

Grant record addition (protocol already has the field; implementation does not):

```json
{
  "type": "grant",
  "v": 1,
  "grant_id": "grant-...",
  "from_realm": "win-a",
  "to_realm": "wsl-b",
  "from_role": "main",
  "to_role": "ops",
  "topics": ["task", "info"],
  "max_msgs_per_min": 30,
  "valid_from": "2026-12-13T00:00:00.000Z",
  "valid_until": "2027-12-13T00:00:00.000Z",
  "issued_at": "2026-12-13T00:00:00.000Z",
  "sig": { "alg": "Ed25519", "key_id": "rik-win-a", "value": "..." }
}
```

`max_msgs_per_min` is optional; absent = unlimited. It must be in both
`GRANT_BODY_KEYS` and `GRANT_KEYS` on the verifier before any issuer emits it.

Local grant state (`grant-quota.json`, `mf-grant-quota/1`):

```json
{
  "format": "mf-grant-quota/1",
  "realm": "wsl-b",
  "updated_at": "2026-12-14T00:20:10.000Z",
  "buckets": {
    "grant:grant-...": {
      "algorithm": "fixed_window",
      "window_ms": 60000,
      "window_start_ms": 1765671600000,
      "limit": 30,
      "used": 7,
      "remaining": 23
    }
  },
  "counters": { "accepted": 7, "rejected": 0 },
  "audit": []
}
```

Shared checkpoint (`shard-NN.json`, `mf-grant-quota-shard/1`):

```json
{
  "format": "mf-grant-quota-shard/1",
  "shard": 7,
  "shard_count": 16,
  "epoch": 42,
  "seq": 128,
  "updated_at": "2026-12-14T00:20:10.000Z",
  "buckets": {
    "grant:grant-...": {
      "window_start_ms": 1765671600000,
      "limit": 30,
      "used": 12,
      "remaining": 18
    }
  },
  "recent_reservations": [
    {
      "reservation_id": "b0c1...",
      "key": "grant:grant-...",
      "window_start_ms": 1765671600000,
      "count": 4,
      "epoch": 42
    }
  ]
}
```

Lease (`shard-NN.lease`, `mf-grant-quota-lease/1`): see §5.5.

Reservation record (audit log, optional):

```json
{
  "type": "reservation",
  "at": "2026-12-14T00:20:10.000Z",
  "shard": 7,
  "epoch": 42,
  "reservation_id": "b0c1...",
  "key": "grant:grant-...",
  "window_start_ms": 1765671600000,
  "count": 4,
  "remaining_after": 18
}
```

### 15.2 Decision pseudocode (all modes)

```text
grant_quota_check(grant_id, limit, now):
  if mode == off: allow
  if limit is absent and absent == unlimited: allow
  effective = limit if present else default_limit
  window = floor(now / window_ms) * window_ms
  if mode == observe:
      bucket = evaluate_readonly(grant_id, window, effective)
      counters.would_deny += bucket.remaining == 0
      return allow
  decision = store.check(grant_id, window, effective, now)
  if decision.allowed:
      counters.accepted += 1
      return allow
  if decision.code == E_RATE_LIMIT:
      counters.rejected += 1; audit.append(...)
      return deny(E_RATE_LIMIT, retry_after_ms)
  counters.unavailable += 1
  return deny(E_UNAVAILABLE, retry_after_ms=100)
```

### 15.3 Error mapping

| Case | Code | retryable | retry_after_ms |
| --- | --- | --- | --- |
| Grant window exhausted | `E_RATE_LIMIT` | true | window end |
| Lock timeout | `E_UNAVAILABLE` | true | 100 |
| Lease expired / held | `E_UNAVAILABLE` | true | 1000 (or lease TTL) |
| Corrupt state / IO | `E_UNAVAILABLE` | true | 1000 |
| Invalid config / limit | `E_POLICY` | false | null |
| Unknown grant / no auth | `E_REALM_DENIED` (existing path) | false | null |
| Hard queue bound (future) | `E_QUOTA` | false | null |

No new error code. The grant path reuses `E_RATE_LIMIT`, `E_UNAVAILABLE` and
`E_POLICY`, all already frozen.

### 15.4 Invariant proof sketch

- **G1**: `remaining` is decremented under the shard lock before any unit is
  cached. `remaining` starts at `limit` and never increases within a window.
  Every spent unit belongs to a reservation that was subtracted. Therefore the
  sum of spent units over all brokers ≤ `limit`. A stale block can only spend
  units already subtracted from `remaining`, so lease expiry cannot break G1.
- **G2**: a reservation is written into `recent_reservations` in the same
  atomic checkpoint update as the decrement. A retry with the same
  `reservation_id` returns the recorded count. A crash before the checkpoint
  write leaves `remaining` unchanged (no deduction, retry is fresh); a crash
  after it leaves the ID recorded (retry is idempotent). Either way, at most one
  deduction is committed.
- **G3**: the shard writer checks `lease.epoch == reservation.epoch` under the
  lock; a stale owner cannot write after a new epoch is installed.
- **G4**: see G1; the only effect of expiry is that unspent reserved units are
  dropped and new reservations fail closed.
- **G5**: absence is checked before any bucket is created; no state is written.
- **G6**: the new layer uses only `grant-quota*` files; the existing
  `quota.json`/`quota-config.json` code path is untouched.

### 15.5 Verification / rollback for this document

```powershell
cd C:\Users\USER\source\repos\mail-fabric-quota-dist
git diff --stat 724bc27
git diff 724bc27 -- spec packages/core/impl/node/src/transport packages/core/impl/rust/src/transport
```

Expect only the new document. Rollback: `git checkout -- docs/...` or revert the
single docs commit; no code, state or wire artifact exists.

## 16. Explicit non-claims

- No implementation of the shared store, the Rust quota module or the grant
  field is included in this slice.
- No claim that SMB/NFS works; only the probe may establish that.
- No claim that multi-broker active/active is supported today; P0 excludes
  leader election/quorum and the roadmap lists HA as future work.
- No claim that `max_msgs_per_min` is currently signed; the opposite is shown by
  the strict key lists in §1.3.
- No production, DSH, mailbox or push action was taken.
