# M2.3 first slice: Shape B same-host shared shards + Rust grant quota

Status: **implemented locally, not pushed. No `spec/`, wire, transport, DSH or
mailbox change.** Base `mail-fabric` `master` @ `0c904df`; worktree
`..\mail-fabric-m23-shared-shard`; branch `feat/m23-shared-shard`; feature
commit `5f1bef9` (WIP design commit `8778606`; follow-ups `af5d73c` full-suite
concurrency timeout, `642c2b1` shared-timeout flag precedence).

Delivered:

1. **Shape B same-host shared shards** for the Node and Go grant quota layers
   (the merged M2.2 Shape A implementations): FNV-1a-64 grant-key sharding,
   `O_EXCL` shard lock with stale takeover, fenced shard lease with epochs,
   reservation blocks, atomic `temp + fsync + rename` checkpoints, a capability
   probe, and fail-closed error mapping.
2. **Rust grant quota (local Shape A)** with Node/Go parity: strict
   `grant-quota-config.json` / `grant-quota.json`, fixed 60 s window, role-lease
   fence binding, bounded audit, lock/timeout/rollback semantics, and the
   additive `mf-quota grant-*` CLI operations. Rust explicitly rejects
   `store.kind=shared` with `E_POLICY/grant_quota_shared_not_implemented`.
3. Tests: multi-process concurrency, lock timeout/stale takeover, lease
   held/expiry/failover, reservation waste, window rollover, observe/dry-run,
   Node↔Go shared parity, Node↔Rust local parity, cross-implementation lock.

Explicit non-scope: Shape C (multi-host shared volume), Shape D (static
partitions), Redis/DB, signed `max_msgs_per_min`, transport/wire wiring,
`spec/` changes, DSH/mailbox/production access, push.

## 1. Shape B implementation

### 1.1 Config (additive; M2.2 local configs unchanged)

`mf-grant-quota-config/1` gains an optional `shared` object. A config without
`shared` parses and serializes exactly as M2.2 did (`shared` is not written for
`store.kind=local`), so an M2.2 local config remains byte-compatible and old
binaries can keep reading it.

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

- `store.kind` is `local` (M2.2) or `shared` (Shape B); only these two values.
- `shared` is required for `shared` and forbidden for `local`. Strict keys.
- `reserve_block=0` means auto `clamp(limit/8, 1, 32)`.
- `broker_id` is **per process**, supplied by `--broker-id` (default
  `hostname:pid`); each runtime adds a random boot nonce. It is deliberately not
  in the shared config, because processes sharing one state dir must not share
  an owner identity.
- Validation bounds: `shard_count` 1..256, `lease_ttl_ms` 1000..60000,
  `renew_ms` 100..ttl/2, `reserve_block` 0..256, `lock_timeout_ms` 1..30000.

### 1.2 Layout and hashing

```text
<grant-state-dir>/shared/
  manifest.json        mf-grant-quota-shared/1
  shard-NN.json        mf-grant-quota-shard/1 (durable authority)
  shard-NN.lock        O_CREATE|O_EXCL token lock
  shard-NN.lease       mf-grant-quota-lease/1
```

`shard = fnv1a64("grant:<grant_id>") % shard_count`. FNV-1a-64 vectors are
asserted in Node, Go and Rust tests (`hello` = `a430d84680aabd0b`,
`grant:<test id>` = `477568a4aaf502ed`). `shard_count` is pinned in the
manifest; a config/manifest mismatch fails closed as
`E_POLICY/quota_shard_mismatch` (resharding is a new directory, never an
in-place rehash).

Manifest (`mf-grant-quota-shared/1`): `format`, `shard_count`, `window_ms`,
`realm`, `created_at`, `updated_at`. Shard checkpoints (`mf-grant-quota-shard/1`)
hold `shard`, `shard_count`, `epoch`, `seq`, `updated_at`, per-grant buckets
(`window_start_ms`, `limit`, `used`, `remaining`), a bounded 64-entry
`recent_reservations` ring, and bounded counters (`rejected`, `would_deny`,
`unavailable`, `clock_rollback`, `reserved_waste`, `reservations`, `by_code`).
Leases (`mf-grant-quota-lease/1`) hold `owner`, `owner_boot`, `epoch`,
timestamps and `ttl_ms`.

### 1.3 Lock, lease, reservation

- **Lock**: exclusive create with a random token; stale takeover after 30 s;
  timeout fails closed as `E_UNAVAILABLE/grant_quota_lock_timeout` (retry
  100 ms). A lock that is still live is never taken.
- **Lease**: acquired lazily under the shard lock. An absent/expired lease is
  replaced with `epoch += 1`; a live lease owned by another process makes the
  caller wait up to the configured lock timeout and then fail closed as
  `E_UNAVAILABLE/quota_lease_held`. Same-owner renewal extends the deadline.
  A stale owner's epoch cannot write the shard (checked under the lock).
- **Reservation**: under the shard lock the epoch is checked, the checkpoint is
  read, `n = min(want, remaining)` is deducted, a reservation record is appended
  to the ring, and the checkpoint is atomically replaced (temp + fsync +
  rename + best-effort directory fsync). The process then spends the block
  locally; only units already deducted can be admitted.
- **Deadline/waste**: block deadline is `min(window_end, lease_deadline)`.
  Unspent units are accounted as `reserved_waste` on graceful release, window
  rollover, or lease loss; a failed accounting write can only under-report
  waste, never overshoot.
- **Probe**: `grant-init` in shared mode probes the target directory for
  exclusive create, `temp + fsync + rename`, read-back and exclusive-create
  semantics. Failure refuses shared mode with
  `E_POLICY/quota_store_unsupported`; there is no silent local fallback.
- **Failover**: durable `remaining` is reduced before any spend, so a new lease
  owner continues from the durable count. A crash can waste reserved units but
  cannot admit more than the limit.

### 1.4 Exactness and failure policy

Claim (Shape B, same host): while a shard lease is live only its owner reserves;
every admitted unit was first deducted from the durable checkpoint under that
lease. Therefore, for a grant, `sum(admitted) <= limit` across all processes.
The cost is bounded under-utilisation during failover, not overshoot.

The shared path reuses the frozen error set (`E_RATE_LIMIT`, `E_UNAVAILABLE`,
`E_POLICY`, `E_PROTO`) and only adds reasons (`quota_lease_held`,
`quota_lease_expired`, `quota_lease_stale`, `quota_shard_mismatch`,
`quota_store_unsupported`). A `check`/`grant-check` returns exit 0 for a
computed allow/deny; store/config errors exit 2; usage errors exit 3.

Composition is unchanged: the grant layer runs first, then the local
five dimensions; a local denial does not refund the grant unit. `mode=observe`
and `dry_run` never consume shared state. In shared observe mode the decision is
read-only (no shadow state is written) and `would_deny` is computed from the
durable remaining count.

### 1.5 Node/Go surfaces

| Implementation | Engine | CLI |
| --- | --- | --- |
| Node | `packages/core/impl/node/src/grant-quota.mjs` + `grant-quota-shared.mjs` | `src/quota-cli.mjs` |
| Go | `packages/core/impl/go/internal/grantquota` + `shared.go` | `go/cmd/mf-quota` |

Both CLIs add `--broker-id` for `grant-check`/composed `check`; a one-shot CLI
check releases its lease (and accounts unspent units as waste) before exit.
`grant-report`, `grant-show` and `grant-verify` project the assembled shared
state: buckets across shards, summed counters, manifest, per-shard epoch/seq and
reservation counts. Shared mode does not keep the M2.2 per-decision audit trail
in the shared store; `audit` is returned as an empty list.

## 2. Rust grant quota (Shape A)

Implemented in `packages/core/impl/rust/src/quota/grant.rs`, wired into
`src/quota/cli.rs` and `src/bin/mf-quota.rs` through the existing binary. It
mirrors the merged Node/Go Shape A engine:

- strict `mf-grant-quota-config/1` and `mf-grant-quota/1` (unknown/missing
  fields fail closed; `used + remaining = limit`; bounded 1000-entry audit;
  `by_code` only `E_RATE_LIMIT`/`E_UNAVAILABLE`);
- fixed 60 s window, `floor(now/60000)*60000`, retry clamp 100..60000 ms,
  clock rollback keeps the stored window and increments `clock_rollback`;
- bucket bound to `(role, role_epoch, lease_id)`; a missing/expired lease or a
  same-window fence change fails closed; limits can come from the request (the
  signed `max_msgs_per_min` field remains unwired), config `absent=default`, or
  unlimited when absent;
- `O_EXCL` lock with stale takeover and 2 s timeout, temp + fsync + rename
  writes, 0600 files;
- CLI: `grant-init`, `grant-check` (with `--grant-id`, `--grant-limit`,
  `--grant-role`, `--registry-state-dir`, `--now`, `--dry-run`,
  `--lock-timeout-ms`, `--lock-stale-ms`), `grant-report`, `grant-show`,
  `grant-verify`. The existing five-dimension `init/check/report/show/verify`
  operations are unchanged. The Rust `check` command does not compose the grant
  layer; composition is Node/Go only in this slice.
- `store.kind=shared` is rejected with
  `E_POLICY/grant_quota_shared_not_implemented` (explicit status, no silent
  local fallback).

Parity: `tests/grant-parity.mjs` drives Node and Rust through the same
deterministic sequence (init, absent/unlimited, allow/deny, dry-run,
report/show/verify, window boundary, observe mode, error paths) over separate
state dirs and one local registry fixture; every parsed JSON result is
deep-equal. It also proves a Node-held `grant-quota.lock` makes Rust time out
with `E_UNAVAILABLE/grant_quota_lock_timeout`.

## 3. Tests

| Suite | Cases | Result |
| --- | --- | --- |
| Node shared (`grant-quota-shared.test.mjs`) | 14 | pass |
| Go shared (`go/internal/grantquota`, `TestShared*`) | 13 | pass |
| Rust grant (`tests/grant_cli.rs`) | 9 | pass |
| Node↔Go shared parity (`grant-quota-shared-parity.test.mjs`) | 1 | pass |
| Node↔Rust local parity (`rust/tests/grant-parity.mjs`) | 1 sequence | pass |
| Existing Node M2.2 grant suite | 16 | pass |
| Existing Node↔Go local parity | 1 | pass |
| Full `npm test` | 289 tests, 288 pass, 1 Windows-only skip, 0 fail | pass |
| Go `go test ./...` | all packages | pass |
| Rust `cargo test --locked` | 116 unit + integration suites | pass |

The Node shared suite includes a real 10-process CLI race against one state dir
(6 admitted, 4 denied, no overshoot), a live-lock timeout and stale takeover, a
live-lease denial, lease-expiry failover, reservation-waste accounting, window
rollover, observe/dry-run non-consumption, config compatibility, shard
mismatch, corrupt shard, probe failure and report/show/verify. The Go suite
mirrors the engine cases at library level plus a 20-goroutine exact-limit test.
The Rust suite covers strict config/state, counting and window boundary, role
lease missing/expired/fence change, observe mode, lock timeout/takeover,
explicit shared rejection, corrupt state and CLI exit codes.

## 4. Verification (2026-12-14, this worktree)

```powershell
npm run grant-quota:shared          # 14 pass
npm run grant-quota:shared-parity   # Node<->Go pass
npm run grant-quota:go-test         # Go pass
npm run grant-quota:rust-test       # 9 pass
npm run grant-quota:rust-parity     # PASS: Node<->Rust
npm test                            # 289 tests, 1 Windows-only skip, 0 fail
npm run verify:freeze               # PASS mf/1.0.0, 20 artifacts
npm run lint:spec                   # L0 135/135
npm run boundary:check              # PASS
npm run hygiene:check               # PASS
npm run conformance:node            # 161 passed, 9 skipped, 0 failed
cd packages/core/impl/go; go build ./...; go test ./...
cd packages/core/impl/rust
cargo clean -p mf-broker
$env:CARGO_INCREMENTAL='0'; cargo build --locked   # Finished, 0 error
cargo test --locked                                # all green
```

Wire/scope guard:

```powershell
git diff 0c904df -- spec packages/core/impl/node/src/transport packages/core/impl/rust/src/transport
```

Expect empty (verified empty).

## 5. Rollback

- Shape B only: rewrite the grant config to `"store": {"kind":"local"}` and
  keep the `shared/` directory read-only; no deletion, no counter reset. Or
  revert commit `5f1bef9`; M2.2 local files and commands are untouched.
- Rust grant layer: remove/revert the additive `grant.rs`, `grant-*` CLI specs
  and tests; `quota.json` / `quota-config.json` and the five-dimension CLI are
  unchanged.
- `mode=off` remains a single config edit and needs no file deletion.
- A shared directory is never reset to `limit` to "repair" it; a corrupt shard
  fails closed and `grant-verify` reports it.

## 6. Known limitations / non-claims

- Shape C (multi-host shared volume) and Shape D (static partitions) are not
  implemented; only same-host Shape B is claimed.
- A shard lease is per shard: same-grant writers behind a live lease wait or
  fail closed; this is fail-closed serialization, not active/active overshoot.
- Shared mode keeps counters/reservations in the shard checkpoints, but does
  not implement the M2.2 per-decision audit array or a separate audit log.
- `reserve_block>1` can waste unspent units on crash/failover; this is
  accounted and bounded by `reserved_waste`, never overshoot.
- No signed `max_msgs_per_min` field, no transport gate wiring, no `spec/` or
  wire change, no queue/`E_QUOTA` bound.
- Rust implements Shape A only; shared configs fail closed explicitly.
- No push, no DSH/mailbox/production action, no multi-host volume probe.
