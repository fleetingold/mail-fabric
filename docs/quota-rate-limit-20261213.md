# Local quota / rate-limit policy (2026-12-13)

Status: **WIP** (local CLI/policy slice; no wire announcement, no protocol change,
no push, no DSH/mailbox/production state). Base `44a3004`; branch
`feat/quota-ratelimit` in the `mail-fabric-quota` worktree. Rust is a follow-up.

## Decision: frozen codes, not a new `E_LIMIT`

The dispatch shorthand says "`E_LIMIT`/`E_UNAVAILABLE`". `spec/errors.v0.json` is
frozen and has no `E_LIMIT`; it defines `E_QUOTA` (3001, terminal) and
`E_RATE_LIMIT` (3002, retryable). Adding `E_LIMIT` would change the frozen error
table, which this slice must not do.

Local mapping:

| decision | code | retryable | retry_after_ms |
| --- | --- | --- | --- |
| bucket/window exhausted (rate) | `E_RATE_LIMIT` | true | computed |
| hard quota/queue bound (follow-up) | `E_QUOTA` | false | null |
| state/config/lock unavailable | `E_UNAVAILABLE` | true | lock wait hint |
| invalid config/request | `E_POLICY` / `E_PROTO` | false | null |

`E_UNAVAILABLE` is scoped to quota state (`quota_not_initialized`,
`quota_state_corrupt`, `quota_lock_timeout`). It never stands in for a missing
registry; the quota path does not read the registry at all, so a policy gate's
`registry_unavailable` cannot be confused with a quota outcome.

## Model

Five independent dimensions, one bucket per present dimension value:

`peer`, `realm`, `role`, `topic`, `principal` (fixed evaluation order).

A check request carries any subset. For every present dimension whose config is
`enforce`, the bucket for `(dimension, value)` must allow; one unit is consumed
from all matching buckets atomically. If any bucket denies, none is consumed
(all-or-nothing), the first deny in fixed order is returned, the rejection is
counted per rule/dimension/code and appended to a bounded audit trail.

Algorithms:

- `token_bucket`: capacity `burst`, refill `limit` per `window_ms`; integer
  milli-token arithmetic (Node BigInt, Go int64) so Node/Go decisions match.
- `fixed_window`: epoch-aligned windows (`floor(now/window_ms)*window_ms`),
  count `limit` per window.

Conservative defaults on `init`: `token_bucket`, `limit=30`, `burst=5`,
`window_ms=60000` for every dimension.

## Local state

- `quota-config.json` (`mf-quota-config/1`): dimensions + exact-value overrides.
- `quota.json` (`mf-quota/1`): bucket state, counters (accepted/rejected,
  per-dimension, per-rule, per-code), bounded audit entries.
- `quota.lock`: O_EXCL lock with stale takeover, covering load-evaluate-save and
  audit append. Restart recovery is the persisted bucket+counter state; no
  in-memory source of truth.
- Atomic writes (temp + fsync + rename, 0600). Missing/corrupt config/state is
  fail-closed `E_UNAVAILABLE`, never "allow".

## CLI

`node packages/core/impl/node/src/quota-cli.mjs <op>` and Go `cmd/mf-quota`:

- `init --state-dir <dir> [--realm <realm>] [--now <RFC3339>]`
- `check --state-dir <dir> [--peer ...] [--realm ...] [--role ...] [--topic ...]
  [--principal ...] [--now] [--dry-run]`
- `report|show|verify --state-dir <dir> [--now]`

`check` returns one JSON decision. Exit 0 means the decision was computed
(allowed or rejected); exit 2 means state/config was unavailable or invalid.
`--dry-run` evaluates and returns the would-be decision without writing buckets,
counters or audit.

## Not done (this slice)

- No transport/hello announcement, no wire gate, no `policy/1` change.
- No Rust implementation (follow-up).
- No per-envelope automatic extraction; callers pass dimension values explicitly.
- No cross-realm shared counters (each realm/state-dir is local authority).
