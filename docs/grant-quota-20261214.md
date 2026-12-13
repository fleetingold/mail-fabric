# Grant quota (Shape A): local per-grant fixed window + role lease/fence

Status: **implemented locally, not pushed; no wire, no transport wiring, no
`spec/` change, no DSH/mailbox/production access.** Base `mail-fabric` `master`
@ `2b5f063`; worktree `..\mail-fabric-m2-grant-quota`; branch
`feat/m2-grant-quota`. Node + Go; Rust is deliberately deferred.

> **Postscript (M2.3, branch `feat/m23-shared-shard`, commit `5f1bef9`):**
> Shape B same-host shared shards are now implemented for Node and Go, and Rust
> has a local Shape A grant layer with Node/Go parity. See
> `docs/m23-shared-shard-20261214.md`. The M2.2 statements below describe the
> Shape A slice as it was merged; the "not implemented"/"deferred" limitations
> are superseded for Node/Go Shape B and Rust local Shape A, while Shape C/D,
> the signed field and transport wiring remain out of scope.

Scope: M2.2 of `docs/max-hardening-roadmap-20261213.md`, following
`docs/quota-distributed-design-20261213.md` §3 and deployment Shape A (§4 A):

- **A. Role-fenced local**: a grant targets one role; the broker may only
  count the grant while it holds that role's current registry lease/fence.
  Counting stays in the broker's local state dir — no Redis, no DB, no shared
  volume, no cross-broker RPC.
- Shape B/C (shared shards / multi-host volume) and Shape D (static partitions)
  are **not implemented**. `store.kind=shared` fails closed with
  `E_POLICY/grant_quota_shared_not_implemented`.

## 1. Files and formats

Three new files; the v1 quota `quota.json` / `quota-config.json` /
`quota.lock` semantics are untouched (G6).

### 1.1 `grant-quota-config.json` (`mf-grant-quota-config/1`)

```json
{
  "format": "mf-grant-quota-config/1",
  "mode": "off",
  "window_ms": 60000,
  "absent": "unlimited",
  "default_limit": null,
  "store": { "kind": "local" },
  "metrics": { "enabled": true }
}
```

- `mode`: `off` | `observe` | `enforce`; `grant-init` defaults to `off`.
- `window_ms`: fixed at `60000` (the grant schema is a per-minute rate, not a
  burst). Any other value is invalid.
- `absent`: `unlimited` (G5 default) or `default`; `default_limit` is required
  in `[1, 60000]` for `default` and must be `null` for `unlimited`.
- `store.kind`: only `local` in this slice.
- Strict key list; missing/unknown fields fail closed.

### 1.2 `grant-quota.json` (`mf-grant-quota/1`)

```json
{
  "format": "mf-grant-quota/1",
  "realm": "win-a",
  "updated_at": "2026-12-14T04:00:00.000Z",
  "buckets": {
    "grant:grant-...": {
      "grant_id": "grant-...",
      "role": "ops",
      "role_epoch": 1,
      "lease_id": "lease-...",
      "window_ms": 60000,
      "window_start_ms": 1797220800000,
      "limit": 30,
      "used": 7,
      "remaining": 23,
      "shadow_used": 0,
      "updated_at": "2026-12-14T04:00:00.000Z"
    }
  },
  "counters": {
    "accepted": 7,
    "rejected": 0,
    "would_deny": 0,
    "unavailable": 0,
    "clock_rollback": 0,
    "by_code": {}
  },
  "audit": []
}
```

- Key: `grant:<grant_id>`; one admitted message consumes exactly one unit.
- The bucket is bound to `(role, role_epoch, lease_id)` — the local registry
  role lease that authorized it. A different binding in the same window fails
  closed (`quota_role_fence_changed`) instead of spending from a bucket whose
  authority is no longer exclusive.
- `shadow_used` is an observe-mode tally only; it never authorizes a spend.
  `used + remaining = limit` is enforced for the real counter.
- `audit` is bounded to 1000 entries and records denials / would-denials only.
  Values are timestamps and IDs; no message bodies or principals.

State writes use temp + fsync + rename (0600). The cross-process lock is
`O_CREATE|O_EXCL` with stale takeover (30 s default) and a 2 s timeout that
fails closed as `E_UNAVAILABLE/grant_quota_lock_timeout`.

## 2. Decision model

### 2.1 Grant limit source

The signed `max_msgs_per_min` field (registry grant record, RIK-signed body,
confirmed peer-grant verifier) is **not added in this slice** (design Q2).
Reason: the Rust verifier has a strict key list and M2.2 defers Rust; adding
only Node/Go would make field-bearing records fail closed on Rust (the design
requires verifier-first). The verified-limit injection point is therefore the
caller:

- library: `limit` in the check request;
- CLI: `--grant-limit <n>` (1..60000);
- if no limit is supplied: config `absent=unlimited` (default) means unlimited;
  `absent=default` applies `default_limit`.

This keeps the counting engine independent of the signed-schema rollout; Q2
wires the verifier output into the same `limit` parameter later.

### 2.2 Decision order and atomicity

Local mode (design §3.4):

1. grant quota check: consume one unit (or deny `E_RATE_LIMIT`);
2. existing five dimensions (`peer/realm/role/topic/principal`);
3. if step 2 denies, the grant unit is already consumed and is **not
   refunded**. This is deliberate: a local denial wastes at most one unit; the
   reverse order would drain local buckets on the common grant-denial path.
4. `dry_run` evaluates both layers without consuming or auditing either.

Receiver admission order remains design §6: authenticate → dedupe/replay →
grant quota → local five dimensions → queue bound. This slice does not wire the
transport; the CLI `check` (with `--grant-state-dir`) exercises the composed
order.

### 2.3 Window and clock

- Window start: `floor(now_ms / 60000) * 60000`, UTC.
- Deny `retry_after_ms = clamp(window_end - now_ms, 100, 60000)`.
- A clock rollback never resets or extends the stored window: a smaller
  candidate window is ignored, the current bucket is kept, and
  `counters.clock_rollback` increments.
- A limit change inside one window is conservative: the effective limit is
  `min(stored_limit, requested_limit)`, so a raised limit takes effect at the
  next window; a lowered limit applies immediately.

### 2.4 Role lease / fence exclusivity

The CLI resolves the role lease from a local registry store passed with
`--registry-state-dir` and `--grant-role`:

- role record absent / unowned / revoked → `E_UNAVAILABLE`
  `quota_role_lease_unavailable`, retry 1000 ms;
- `now >= expires_at` → `E_UNAVAILABLE/quota_role_lease_expired`, retry 1000 ms;
- same-window bucket bound to another `(role_epoch, lease_id)` →
  `E_UNAVAILABLE/quota_role_fence_changed`, retry 1000 ms;
- registry store missing/corrupt → CLI `E_UNAVAILABLE`
  `grant_role_registry_unavailable` (fail closed; never a silent allow).

No role lease is required for a no-grant message or an unlimited grant: no
unit is counted, so there is no exclusivity claim to make.

**Exactness condition (Shape A).** Counting is exact for a role while one
broker owns the role's lease and keeps its state dir. A mid-window lease
transfer to a **different** broker with a different local store cannot see the
old broker's bucket; the new broker would start a fresh count within the same
window, which can over-admit up to `limit`. Shape A therefore does not claim
exactness across a mid-window failover; use Shape B (shared shards, not
implemented) when that matters. Within one state dir the fence conflict above
fails closed instead of reusing the bucket.

## 3. Error mapping (frozen codes only)

| Case | Code | retryable | retry_after_ms |
| --- | --- | --- | --- |
| Grant window exhausted | `E_RATE_LIMIT` | true | window end (clamped) |
| Role lease missing/expired/changed | `E_UNAVAILABLE` | true | 1000 |
| Registry unreadable | `E_UNAVAILABLE` | true | — (error) |
| Grant lock timeout | `E_UNAVAILABLE` | true | 100 |
| Corrupt state / IO | `E_UNAVAILABLE` | true | — (error) |
| Invalid config / limit | `E_POLICY` | false | null |
| Malformed check request | `E_PROTO` | false | null |
| Missing/unlimited grant | allow, no state write | — | — |

No new error code and no `spec/errors.v0.json` change. When the grant layer
denies inside `check`, the combined payload uses `dimension="grant"`,
`rule_id`/`key="grant:<id>"`, `window_ms=60000`, `burst=0`; the grant summary
is always attached under `grant`.

## 4. Surface

| Implementation | Library | CLI |
| --- | --- | --- |
| Node | `packages/core/impl/node/src/grant-quota.mjs` | `src/quota-cli.mjs` |
| Go | `packages/core/impl/go/internal/grantquota` | `go/cmd/mf-quota` |

CLI ops (additive to the v1 quota CLI):

```text
grant-init   --grant-state-dir <dir> [--realm <realm>] [--now] [--config <file>]
             [--mode off|observe|enforce]
grant-check  --grant-state-dir <dir> [--grant-id <id>] [--grant-limit <n>]
             [--grant-role <role>] [--registry-state-dir <dir>]
             [--now] [--dry-run] [--lock-timeout-ms <n>] [--lock-stale-ms <n>]
grant-report|grant-show --grant-state-dir <dir> [--now]
grant-verify --grant-state-dir <dir>
```

`check` is unchanged without grant flags. With `--grant-state-dir` it composes
the grant layer first, then the five dimensions, and returns the combined
decision (exit 0 for a computed allow/deny; exit 2 for an unavailable
state/config/registry; exit 3 for CLI usage).

`grant-check` is the grant-layer-only entry point used by the focused tests;
`check --grant-state-dir` is the composed admission path.

`grant-report` and `grant-show` include `shadow_used` and the bounded audit
tail; `grant-verify` re-reads and strictly validates both files.

## 5. Tests

Node (`packages/core/impl/node/test/grant-quota.test.mjs`, 16 tests):

- strict config/state, init/refuse-clobber, separate files;
- absent/unlimited (no bucket, no state rewrite), absent=default;
- over limit + `retry_after_ms`, invalid limits, malformed request;
- window boundary (59 999/60 000 ms), 100 ms retry clamp, clock rollback;
- role lease missing/expired/fence change; multi-role independence;
- CLI role-lease resolution from a local registry; unavailable registry;
- observe shadow (never denies, never consumes the real counter);
- live lock timeout + stale takeover;
- 16 concurrent CLI processes admit exactly the limit;
- composed order and no refund of a grant unit on a local denial;
- composed dry-run consumes neither layer;
- CLI exit codes; report/show/verify; corrupt state.

Go (`packages/core/impl/go/internal/grantquota/grantquota_test.go`): the same
matrix at the library level, plus a 16-goroutine concurrency test.

Node↔Go parity (`packages/core/impl/node/test/grant-quota-parity.test.mjs`):
both CLIs run the same deterministic sequence (grant-init/check/report/show/
verify, observe, composed check, error paths) over separate state dirs and a
shared local registry fixture; every parsed JSON result is deep-equal.

Commands:

```powershell
npm run grant-quota:test          # Node
npm run grant-quota:go-test       # Go
npm run grant-quota:parity        # Node <-> Go
cd packages/core/impl/go; go test ./...
cd <worktree>; npm test
npm run verify:freeze
```

## 6. Verification and rollback

Wire/scope guards:

```powershell
git diff 2b5f063 -- spec packages/core/impl/node/src/transport packages/core/impl/rust/src/transport
```

Expect empty. Rollback: `mode=off` in `grant-quota-config.json` (single config
edit, no file deletion) or revert the branch; v1 quota state is untouched.
Test artifacts live only in temporary directories. Do not push.

## 7. Known limitations / non-claims

- No signed `max_msgs_per_min` (Q2), no transport gate wiring, no wire change.
- No shared shards / multi-host counting (Shape B/C/D); `store.kind=shared`
  fails closed.
- No exactness claim across a mid-window role failover to a different local
  store (§2.4).
- Observe mode records a shadow tally; switching to `enforce` ignores the
  shadow count.
- Rust grant quota is deferred (Rust local five-dimension quota is separate
  and was merged before this slice).
- No production, DSH, mailbox or push action was taken.
