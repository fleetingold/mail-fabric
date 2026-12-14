# M2.4: shared-volume capability probe + static partition fallback

Status: **implemented locally, not pushed.** Base `mail-fabric` `master`
@ `2566dbe`; worktree `..\mail-fabric-m24-volume-probe`; branch
`feat/m24-volume-probe`; feature commit `8cbe5cb` (WIP design commit `5d08a5a`).
No `spec/`, wire-frame, transport or mailbox change; no production/WSL/3090
access. (`master` advanced to `8447943` during the slice to sanitize the M5.2
drill doc; this branch stays based on the dispatched `2566dbe`.)

This slice builds on M2.3 Shape B (same-host shared shards). It adds the
conditional Shape C gate and the explicit Shape D fallback:

1. a structured capability probe that must be `PASS` before shared mode starts;
2. an explicit static partition store (`ceil(limit/N)` upper bound, exact split)
   for deployments without a trusted shared volume.

Multi-machine active/active is **not assumed**. Cross-host checks are
`NOT_RUN` without a second host; single-host multi-process is tested with real
child processes.

## 1. Capability probe

### 1.1 Checks

The probe runs against the actual `<grant-state-dir>/shared` directory:

| Check | Required | What it proves |
| --- | --- | --- |
| `store_dir` | yes | the state directory can be created/written |
| `exclusive_create` | yes | `O_CREATE\|O_EXCL` is exclusive |
| `atomic_replace` | yes | `temp + fsync + rename` preserves complete bytes across two replacements |
| `file_fsync` | yes | file data is fsync-able |
| `dir_fsync` | no | directory fsync where supported; `UNSUPPORTED` on Windows (`EPERM`) |
| `multi_process_visibility` | yes | a real child process observes the parent's renamed value 64 times, never a partial JSON file, and publishes its own value the parent can read |
| `exclusive_lock` | yes | the child's second exclusive create fails `EEXIST` while the parent's lock is live |
| `lock_timeout` | yes | a live parent lock blocks the child within the timeout window |
| `stale_takeover` | yes | a lock backdated past the stale window is taken over by the child |
| `monotonic_clock` | yes | a monotonic clock advances for lease deadlines |
| `wall_clock_consistency` | yes | wall time and monotonic time do not diverge > 10 s during the probe |
| `cross_process_clock_offset` | yes | child and parent wall clocks agree within 10 s (same host) |
| `cross_host_visibility` | multi-host | `NOT_RUN` without a second host |
| `cross_host_clock_offset` | multi-host | `NOT_RUN` without a second host |
| `evidence_persist` | yes | the result file itself can be atomically written |

Per-check status: `PASS`, `FAIL`, `NOT_RUN`, `UNSUPPORTED` (`UNSUPPORTED` is
non-fatal for `dir_fsync`). Overall status:

- `FAIL` if any required check fails or is missing;
- `NOT_RUN` if a required check could not run (e.g. multi-host scope without a
  second host);
- `PASS` otherwise.

### 1.2 Evidence and gate

- `PASS` evidence for same-host scope is stored in `<stateDir>/shared/probe.json`
  (`mf-grant-quota-probe/1`); multi-host scope uses `probe.multi-host.json`, so
  a `NOT_RUN` multi-host probe never overwrites a same-host `PASS`.
- `grant-init` in shared mode runs the probe; any status other than `PASS` (or a
  failed evidence write) refuses init with
  `E_POLICY/quota_store_unsupported`. There is no silent local fallback.
- Every existing shared-store read path (`grant-check`, `grant-report`,
  `grant-show`, `grant-verify`) requires persisted `PASS` evidence for the
  required same-host checks. A missing, corrupt, failed or incomplete evidence
  file fails closed with `E_POLICY/quota_store_unsupported` and a
  `probe_missing` / `probe_invalid` / `probe_not_pass` detail reason.
- `grant-probe` can preflight a volume before init; it exits `0` only for
  `PASS`, `2` for `FAIL`/`NOT_RUN`.

Result shape (abridged):

```json
{
  "format": "mf-grant-quota-probe/1",
  "status": "PASS",
  "scope": "same-host",
  "host": "...",
  "platform": "win32/x64",
  "impl": "node",
  "started_at": "2026-12-14T06:50:00.000Z",
  "checks": [
    { "id": "exclusive_create", "status": "PASS", "detail": null },
    { "id": "dir_fsync", "status": "UNSUPPORTED", "detail": { "error": "EPERM" } }
  ]
}
```

## 2. Static partition (Shape D)

### 2.1 Config

```json
{
  "format": "mf-grant-quota-config/1",
  "mode": "enforce",
  "window_ms": 60000,
  "absent": "unlimited",
  "default_limit": null,
  "store": { "kind": "partitioned" },
  "partition": { "broker_count": 4, "broker_index": 1 },
  "metrics": { "enabled": true }
}
```

- `store.kind` is now `local` (M2.2), `shared` (M2.3) or `partitioned` (M2.4).
- `partition` is required for `partitioned` and forbidden for `local`/`shared`;
  strict keys (`broker_count`, `broker_index`), `broker_count` 1..256,
  `broker_index` in `[0, broker_count)`. An M2.2/M2.3 config remains valid and
  is not rewritten.

### 2.2 Split semantics

`share(limit, N, i) = floor(limit/N) + (i < limit % N ? 1 : 0)`.

- Each broker share is `<= ceil(limit/N)`.
- The `N` shares sum to exactly `limit`, so a misconfigured/double-counted
  broker cannot push the aggregate above the grant limit. This is the strict
  variant of the design's `ceil(limit/N)` wording, which would otherwise allow
  up to `N-1` overshoot.
- `limit < N` yields zero shares for the tail brokers; a zero-share broker
  denies every check with `E_RATE_LIMIT` and writes no bucket.
- An unlimited grant (`limit = null`) stays unlimited in every broker.

### 2.3 State and identity

```text
<grant-state-dir>/
  grant-quota-config.json          root config (unchanged name)
  partitioned/
    partition.json                 mf-grant-quota-partition/1
    grant-quota.json               local per-broker state (mf-grant-quota/1)
    grant-quota.lock               local lock
```

- The root `grant-quota.json` is not used in partitioned mode; no `shared/`
  directory or probe is required.
- `partition.json` pins `broker_count`, `broker_index`, `realm`, timestamps.
  A config/manifest mismatch fails closed with
  `E_POLICY/quota_partition_mismatch`; rebasing to a new count/index requires a
  new state directory, never an in-place edit.
- The role-lease/fence, fixed window, observe/dry-run, audit and error
  semantics are the same as the local Shape A store; only the effective limit
  is the partition share.

## 3. Surfaces

| Implementation | Probe | Partition | Notes |
| --- | --- | --- | --- |
| Node | `src/grant-quota-probe.mjs` + `src/grant-quota-probe-child.mjs` | `src/grant-quota.mjs` (`store.kind=partitioned`) | child spawned via `node`; no new dependency |
| Go | `internal/grantquota/probe.go` | `internal/grantquota/partition.go` | probe child is the `mf-quota` binary in hidden `__probe-child` argv mode; Go tests intercept the same mode in `TestMain` |
| Rust | — | explicit rejection | `E_POLICY/grant_quota_partitioned_not_implemented`; `shared` remains `E_POLICY/grant_quota_shared_not_implemented` |

CLI additions (Node and Go):

```text
grant-probe --grant-state-dir <dir> [--scope same-host|multi-host] [--peer <host>] [--now]
```

`--peer` is recorded but cannot make a cross-host check runnable in this slice;
the checks remain `NOT_RUN` and multi-host scope cannot reach `PASS`.

## 4. Multi-machine stance

- No second host is available in this slice; `cross_host_visibility` and
  `cross_host_clock_offset` are always `NOT_RUN`, and `scope=multi-host` is
  therefore `NOT_RUN` (never `PASS`).
- A same-host `PASS` only authorizes the Shape B shared directory on this host;
  it is not evidence for SMB/NFS or active/active across hosts.
- A multi-host deployment without a trusted shared volume uses the explicit
  partitioned store; a failed probe is never silently converted into
  partitioned mode. The operator changes the config (and starts a new state
  directory), which is a visible, reversible action.

## 5. Tests

| Suite | Cases | Result |
| --- | --- | --- |
| Node probe (`grant-quota-probe.test.mjs`) | 9 | pass |
| Node partition (`grant-quota-partitioned.test.mjs`) | 9 | pass |
| Node↔Go probe/partition parity (`grant-quota-partition-parity.test.mjs`) | 1 | pass |
| Existing Node shared suite (`grant-quota-shared.test.mjs`) | 14 | pass |
| Existing Node local/parity suites | included in `npm test` | pass |
| Go package (`go test ./internal/grantquota`) | existing + 11 new | pass |
| Rust explicit partitioned rejection | 1 new (10 total in `grant_cli`) | pass |
| Full `npm test` | 353 tests, 352 pass, 1 Windows-only skip, 0 fail | pass |
| Full `go test ./...` | all packages | pass |

Probe tests include: real PASS on a temp directory; a real child process for
visibility/lock/stale takeover; failed `mkdir`; fake child visibility/clock/
crash failures; multi-host `NOT_RUN` without overwriting same-host evidence;
missing/corrupt/FAIL evidence gate; CLI PASS/NOT_RUN exit codes; evidence
bounds. Partition tests include: split math (`limit<N`, 60k/256); strict config;
init/report/show/verify; four real processes admitting exactly the limit;
manifest mismatch; zero share; observe/dry-run; role-lease fence.

## 6. Verification

Commands run in this worktree on 2026-12-14 (evidence kept outside the repo in
an owner-local `obs/evidence/mail-fabric-m24-20261214/` directory):

```powershell
npm run grant-quota:probe                 # 9 pass
npm run grant-quota:partitioned           # 9 pass
npm run grant-quota:partition-parity      # Node<->Go pass
npm run grant-quota:shared                # 14 pass
npm run grant-quota:shared-parity         # Node<->Go pass
npm test                                  # 353 tests, 352 pass, 1 skip, 0 fail
cd packages/core/impl/go; go test ./...   # all packages pass
cd packages/core/impl/rust; cargo test --locked --test grant_cli   # 10 pass
npm run verify:freeze                     # PASS mf/1.0.0, 20 artifacts
npm run lint:spec                         # L0 135/135 PASS
npm run boundary:check                    # PASS
npm run conformance:node                  # 161 passed, 9 skipped, 0 failed
git diff 2566dbe -- spec packages/core/impl/node/src/transport packages/core/impl/go/internal/transport packages/core/impl/rust/src/transport
```

Result:

- Wire/transport/`spec/` diff is empty (exit 0, no output).
- `npm run hygiene:check` fails on this base with 3 pre-existing
  user-profile-variable findings in `docs/m52b-cold-standby-drill-20261214.md`;
  the same 3 findings fail on a clean `2566dbe` checkout. `master` `8447943` (later)
  sanitizes that file. The M2.4 slice introduces no new finding and does not
  edit that file.
- No production/WSL/3090 command was executed; no push.

## 7. Rollback

- Probe only: remove `shared/probe.json` (and `probe.multi-host.json`); shared
  mode then fails closed. Re-run `grant-probe` to restore evidence. No counter
  or shard is reset.
- Shared mode: switch the config to `local` or `partitioned`; do not delete the
  `shared/` directory.
- Partitioned mode: switch the config back to `local`/`shared`. The
  `partitioned/` directory stays read-only; a count/index change must use a new
  state directory.
- Full slice: revert the M2.4 commits. M2.2 local and M2.3 shared configs remain
  readable; the new fields are optional. A failed probe never mutates an
  initialized store.

## 8. Known limitations / non-claims

- No multi-host claim; no second-host test, no SMB/NFS evidence. The probe
  never returns `PASS` for `scope=multi-host`.
- No dynamic membership, no leader election, no cross-host RPC/Redis/DB.
- The probe runs at init/explicit preflight, not periodically; a volume that
  degrades after init is not re-probed automatically. Existing evidence
  continues to authorize the store until an operator re-runs `grant-probe` or
  the I/O fails closed.
- A same-host shared store is still Shape B: one shard lease owner at a time;
  this is fail-closed serialization, not active/active overshoot.
- Static partition loses a dead broker's share (safe, not overshoot) and the
  per-broker state counts only that broker's share.
- Rust implements local Shape A only; both shared and partitioned configs are
  rejected explicitly.
- No `spec/`, wire, transport, DSH/mailbox or production change; no push.
