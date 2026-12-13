# Local quota / rate-limit policy (2026-12-13)

Status: **implemented locally, not pushed**. Base `44a3004` (master); branch
`feat/quota-ratelimit` in the `mail-fabric-quota` worktree. This slice is
**local CLI/policy only**: no wire announcement, no protocol/capability change,
no transport gate, no registry read, no DSH/mailbox/production access. Rust is a
follow-up.

## 1. Decision: frozen codes, no new `E_LIMIT`

The dispatch shorthand said `E_LIMIT`/`E_UNAVAILABLE`. `spec/errors.v0.json` is
frozen and has no `E_LIMIT`; adding one would change the frozen error table. The
coordinator approved the deviation in mailbox message
`20261213-081646-33a1db0a`: use `E_RATE_LIMIT` (retryable + `retry_after_ms`)
and `E_UNAVAILABLE`; do not change the frozen errors table.

| decision | code | retryable | retry_after_ms |
| --- | --- | --- | --- |
| bucket/window exhausted | `E_RATE_LIMIT` (3002) | true | computed |
| state/config/lock unavailable | `E_UNAVAILABLE` (5001) | true | lock wait hint |
| invalid config | `E_POLICY` (3000) | false | null |
| invalid request | `E_PROTO` (1000) | false | null |

`E_UNAVAILABLE` is scoped to quota state (`quota_not_initialized`,
`quota_state_corrupt`, `quota_config_not_found`, `quota_store_unavailable`,
`quota_lock_timeout`, `quota_lock_unavailable`). The quota path never reads the
registry, so a policy gate's `registry_unavailable` cannot be confused with a
quota outcome. Tests assert both reasons side by side.

## 2. Model

Five independent dimensions, in fixed evaluation order:

`peer`, `realm`, `role`, `topic`, `principal`.

A check carries any subset. For every present dimension whose config is
`enforce`, the bucket for `(dimension, value)` must allow. One unit is consumed
from **all** matching buckets atomically; if any denies, none is consumed
(all-or-nothing), the first deny in fixed order is returned, and the rejection
is counted per dimension/rule/code plus appended to a bounded audit trail.

Algorithms:

- `token_bucket`: capacity `burst`, refill `limit` per `window_ms`; integer
  milli-token arithmetic (Node `BigInt`, Go `int64` with bounded multiply) so
  Node/Go decisions match. `retry_after_ms` is the time to the next token.
- `fixed_window`: epoch-aligned windows (`floor(now/window_ms)*window_ms`),
  count `limit` per window. A clock rollback never resets the current window.

Conservative `init` defaults for every dimension: `token_bucket`, `limit=30`,
`burst=5`, `window_ms=60000`, `mode=enforce`.

Config (`quota-config.json`, `mf-quota-config/1`):

```json
{
  "quota": "mf-quota-config/1",
  "realm": "win-a",
  "dimensions": {
    "peer":      { "algorithm": "token_bucket", "limit": 30, "burst": 5, "window_ms": 60000, "mode": "enforce" },
    "realm":     { "algorithm": "token_bucket", "limit": 30, "burst": 5, "window_ms": 60000, "mode": "enforce" },
    "role":      { "algorithm": "token_bucket", "limit": 30, "burst": 5, "window_ms": 60000, "mode": "enforce" },
    "topic":     { "algorithm": "token_bucket", "limit": 30, "burst": 5, "window_ms": 60000, "mode": "enforce" },
    "principal": { "algorithm": "token_bucket", "limit": 30, "burst": 5, "window_ms": 60000, "mode": "enforce" }
  },
  "overrides": [
    { "id": "topic-task", "dimension": "topic", "value": "task",
      "algorithm": "fixed_window", "limit": 120, "burst": 0, "window_ms": 60000,
      "mode": "enforce" }
  ]
}
```

`mode: "off"` skips that dimension/value. Overrides are exact-value only (no
wildcards); all fields are explicit so the file is auditable.

## 3. State, locking and audit

`quota.json` (`mf-quota/1`) holds:

- `buckets` keyed `dimension:value`, with algorithm parameters and current
  token/window state;
- `counters`: accepted/rejected, per dimension, per rule id and per code;
- `audit`: bounded (1000) rejection trail (`init` + `check` reject entries).

Persistence is the restart-recovery mechanism: every real check loads state,
evaluates, and atomically writes (temp + fsync + rename, `0600`) while holding
`quota.lock`. The lock is `O_CREATE|O_EXCL` with a token owner, stale takeover
(default 30 s) and a timeout (default 2 s) that fails closed as
`E_UNAVAILABLE/quota_lock_timeout`. Concurrent processes are serialized; a stale
lock is taken over and released.

`--dry-run` evaluates and returns the would-be decision without writing buckets,
counters or audit. A rejection is never silently dropped: it is counted and
audited; an unavailable store returns an explicit `E_UNAVAILABLE`.

## 4. Surface

| Implementation | Library | CLI |
| --- | --- | --- |
| Node | `packages/core/impl/node/src/quota.mjs` | `src/quota-cli.mjs` |
| Go | `packages/core/impl/go/internal/quota` | `go/cmd/mf-quota` |

CLI ops:

```text
init   --state-dir <dir> [--realm <realm>] [--now <RFC3339>] [--config <file>]
check  --state-dir <dir> [--peer v] [--realm v] [--role v] [--topic v]
       [--principal v] [--now] [--dry-run]
report|show --state-dir <dir> [--now]
verify --state-dir <dir>
```

`check` exit 0 means the decision was computed (allowed **or** rejected;
inspect `allowed`/`code`); exit 2 means quota state/config was unavailable or
invalid; exit 3 is CLI usage. Node and Go emit the same JSON object shape.

## 5. Tests

Node (`packages/core/impl/node/test/quota.test.mjs`), 14 tests:

- token-bucket burst, `E_RATE_LIMIT`, `retry_after_ms`, refill;
- fixed-window epoch reset and window-end retry;
- multi-dimension all-or-nothing;
- `--dry-run` does not consume or audit;
- per-value override and per-dimension `off`;
- conservative defaults and refusal to clobber;
- missing/corrupt config/state fail closed;
- restart recovery across a new process;
- 8 concurrent processes serialized by the lock (exactly burst allowed);
- live lock timeout + stale-lock takeover;
- registry-unavailable vs quota-unavailable are distinct;
- CLI exit codes distinguish a decision from an unavailable store;
- `show` config/bucket projection;
- config edits adapt token capacity (clamp, no corrupt state) and fixed-window
  alignment.

Go (`packages/core/impl/go/internal/quota/quota_test.go`), 14 tests covering the
same matrix plus a goroutine concurrency test and a registry-vs-quota
independence test.

Node↔Go parity (`packages/core/impl/node/test/quota-parity.test.mjs`): both CLIs
run the same 13-command sequence on separate state dirs and every JSON result is
deep-equal; `report` counters (accepted 6, rejected 2, two audit rejections) are
asserted. The error path (`E_UNAVAILABLE/quota_not_initialized`) is compared too.

## 6. Verification

```powershell
# Node
npm run quota:test
npm run quota:parity

# Go (0 error)
cd packages/core/impl/go
go build ./...
go test ./...
go vet ./...

# full Node suite
npm test
```

Rollback: revert branch `feat/quota-ratelimit` (commits on top of `44a3004`); no
`spec/` change, no transport wiring, no production store. Test state lives only
in temporary directories; delete any local `quota.json`/`quota-config.json` test
store if left behind. Do not push.

## 7. Limits / not done

- No hello advertisement or wire change; the transport wiring now exists in
  Node/Go (`docs/quota-transport-20261213.md`) and still uses the frozen §9
  error frame. Rust remains NOT_IMPLEMENTED.
- No per-grant `max_msgs_per_min` accounting; that remains an open follow-up.
- No Rust implementation.
- Counters are local authority state; there is no cross-realm/cross-host counter
  sharing.
- Locking is a local file lock (one state dir); it is not a distributed lock.
- `E_QUOTA` is reserved for a future hard quota/queue bound; this slice only
  implements rate/window limits.
