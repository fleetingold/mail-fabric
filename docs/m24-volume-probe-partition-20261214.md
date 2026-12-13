# M2.4: shared-volume capability probe + static partition fallback

Status: **WIP** (started 2026-12-14 06:41 +08). Base `mail-fabric` `master`
@ `2566dbe`; worktree `..\mail-fabric-m24-volume-probe`; branch
`feat/m24-volume-probe`. Local only: no push, no wire/transport/`spec/` change,
no production/WSL/3090 access.

## Scope

Builds on M2.3 Shape B (same-host shared shards). Two additions:

1. **Capability probe v2.** Before shared mode may start, probe the actual state
   directory for: exclusive create, atomic `temp + fsync + rename`, file fsync,
   directory fsync where supported, cross-process visibility, exclusive-create
   lock semantics, live-lock timeout, stale-lock takeover, monotonic clock and
   wall-clock consistency. A structured, persisted result gates shared mode:
   only `PASS` may be used.
2. **Static partition (Shape D).** Explicit `store.kind=partitioned` fallback
   for deployments without a trusted shared volume: `broker_count=N`,
   `broker_index=i`; a grant's per-broker share is the strict quotient/remainder
   split of `limit` (each share ≤ `ceil(limit/N)`, shares sum to `limit` exactly).

Multi-machine active/active is **not assumed**. Checks that need a second host
are reported `NOT_RUN`; the probe never claims multi-host support from
single-host evidence. Single-host multi-process is tested for real (child
process).

## Probe result (draft)

```json
{
  "format": "mf-grant-quota-probe/1",
  "status": "PASS",
  "scope": "same-host",
  "checks": [
    { "id": "exclusive_create", "status": "PASS" },
    { "id": "atomic_replace", "status": "PASS" },
    { "id": "file_fsync", "status": "PASS" },
    { "id": "dir_fsync", "status": "UNSUPPORTED" },
    { "id": "multi_process_visibility", "status": "PASS" },
    { "id": "exclusive_lock", "status": "PASS" },
    { "id": "lock_timeout", "status": "PASS" },
    { "id": "stale_takeover", "status": "PASS" },
    { "id": "monotonic_clock", "status": "PASS" },
    { "id": "wall_clock_consistency", "status": "PASS" },
    { "id": "cross_host_visibility", "status": "NOT_RUN" },
    { "id": "cross_host_clock_offset", "status": "NOT_RUN" }
  ]
}
```

- Per-check status: `PASS` / `FAIL` / `NOT_RUN` / `UNSUPPORTED`
  (`UNSUPPORTED` is non-fatal, e.g. directory fsync on Windows).
- Overall status: `FAIL` if any required check fails; `NOT_RUN` if a required
  check could not run; otherwise `PASS`. Cross-host checks are not required for
  `scope=same-host`.
- The probe result is persisted inside the shared directory as `probe.json`.
  Shared `grant-check`/`report`/`show`/`verify` require persisted `PASS`
  evidence; missing/failed evidence fails closed with
  `E_POLICY/quota_store_unsupported`.

## Static partition (draft)

```json
{
  "format": "mf-grant-quota-config/1",
  "mode": "enforce",
  "window_ms": 60000,
  "absent": "unlimited",
  "default_limit": null,
  "store": { "kind": "partitioned" },
  "partition": { "broker_count": 4, "broker_index": 0 },
  "metrics": { "enabled": true }
}
```

- `partition` is required for `store.kind=partitioned`, forbidden otherwise;
  strict keys.
- `share(limit, N, i) = floor(limit/N) + (i < limit % N ? 1 : 0)`, `null` stays
  unlimited. Per-broker share ≤ `ceil(limit/N)`; `sum(shares) = limit`.
- State lives under `<grant-state-dir>/partitioned/` with a
  `mf-grant-quota-partition/1` manifest pinning `broker_count`/`broker_index`.
  A count/index mismatch fails closed
  (`E_POLICY/quota_partition_mismatch`); rebasing needs a new state dir.
- A zero share (limit < N for the tail brokers) denies every check for that
  broker (`E_RATE_LIMIT`).

## Planned tests

| Suite | Cases |
| --- | --- |
| Node probe | PASS on temp dir; FAIL on unwritable dir; fake-child visibility/clock failures; multi-host `NOT_RUN`; shared gate (missing/FAIL evidence); no partial files |
| Node partition | split math incl. limit<N; strict config; manifest mismatch; multi-process exact sum; observe/dry-run; CLI JSON |
| Go probe/partition | same library cases; multi-goroutine exact sum |
| Node↔Go parity | probe normalized result; partition command sequence deep-equal |
| Full suites | `npm test`, `go test ./...`, Rust unchanged (explicit partitioned rejection) |

## Non-goals

- No multi-host active/active claim, no second-host test, no SMB/NFS claim.
- No shared-mode redis/DB, no new wire frame, no transport wiring.
- No `spec/` change, no DSH/mailbox/production access, no push.
- No in-place resharding; no destructive counter reset.

## Verification (to fill on completion)

TBD.

## Rollback (draft)

- Revert the M2.4 commits; M2.3 local/shared configs remain readable.
- Switch config back to `store.kind=local` (M2.2) or `shared` (M2.3); no file
  deletion, no counter reset. Partitioned state stays read-only.
- A failed probe never mutates an initialized store.
