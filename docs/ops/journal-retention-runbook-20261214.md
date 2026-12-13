# Journal retention and compaction — operator runbook

Date: 2026-12-14.
Status: **operations first slice, locally verified, not pushed.** This runbook covers the
segmented transport journal implemented in `docs/journal-retention-20261213.md`. It does not
change the protocol, the journal format or the CLI. Commands below are generic; `<state-dir>`
is the broker state directory and `<evidence-root>` is outside the repository.

## 1. Scope and safety rules

- Applies to `transport-serve` state directories only: `transport-journal*.jsonl`, plus the
  broker's other state files (`policy-mode.json`, `policy-audit.jsonl`, `outbox/`,
  `receipts/`, `peer-grants*.json*`, quota files). Never point it at a mailbox, role,
  credential or production directory.
- The journal is the durable authority. Maintenance deletes or rewrites only **complete,
  fsynced** records in sealed segments, and compacts the active file in place when all of its
  records are past the age cutoff; it never deletes the active file
  (`packages/core/impl/node/src/transport/journal.mjs:481`, `:635`).
- **Stop the broker before dry-run or apply.** There is no cross-process maintenance lock and
  no background maintenance timer. Running maintenance while another writer is active is
  unsupported (`docs/journal-retention-20261213.md` §CLI and §Not done). The dry-run wrapper
  detects a changing directory and fails, but detection is not a lock.
- Dry-run is the default. A plan changes nothing. Only an explicit apply performs deletion or
  compaction. This runbook's wrapper never applies.
- Deletion is irreversible. A backup is the only undo for records removed by retention.
- Retention intentionally weakens the dedup/replay window for removed records; a removed
  record can be accepted again. State that in the change ticket before applying age retention.
- Run the same implementation and version that wrote the journal. Node, Go and Rust share the
  record shape and segment naming, and cross-read has passed, but applying with a different
  binary is a separate risk decision; always dry-run and `transport-spool`-verify first.
- Evidence goes outside the repository. Do not commit state directories, spool dumps or
  host-specific paths.

## 2. Inputs to record before touching anything

```text
change ticket / approval:
operator + reviewer:
UTC start time:
repository commit:          git rev-parse HEAD
binary + version:           mf-broker --version
state directory:            <state-dir>
journal policy file:        <journal-policy.json>  sha256:
broker pid + endpoint:      <pid> <endpoint>
journal bytes + segments:   from step 3
free disk on the volume:    bytes
backup path (if any):
expected plan:              deletes=<n/bytes/records> compactions=<n/bytes/records>
```

The policy file is strict JSON (`v`, `segment_max_bytes`, `retention.max_age_days`,
`retention.max_total_bytes`, `retention.apply_on_open`). Unknown keys, duplicate keys, wrong
types and out-of-range values are configuration errors. A missing policy file means the
defaults: bounded rotation, **no retention**.

Set `apply_on_open` to `false` for operator-controlled maintenance. If it is `true`, the
broker applies retention during `transport-serve` open; that is an unattended apply and is not
this runbook's procedure.

## 3. Stop and inventory the broker

1. Stop accepting work using the normal service/process mechanism for the deployment. Node
   and Go install SIGINT/SIGTERM handling and close the listener; Rust has no signal handler
   in the serve path, so a signal terminates the process. Do not use a generic "restart"
   shortcut that can start the new process before the old one exits.
2. Verify the process is gone and the endpoint is free. Do not continue while a PID still
   owns the state directory.
3. Record the inventory without changing it:

```powershell
Get-ChildItem -LiteralPath <state-dir> | Select-Object Name,Length,LastWriteTime
Get-FileHash -Algorithm SHA256 -LiteralPath <journal-policy.json>
node packages/core/impl/node/src/main.mjs transport-spool --state-dir <state-dir> > <evidence-root>/pre-spool.json
```

For Go/Rust use the built binary:

```text
packages/core/impl/go/bin/mf-broker.exe transport-spool --state-dir <state-dir>
packages/core/impl/rust/target/release/mf-broker.exe transport-spool --state-dir <state-dir>
```

`transport-spool` prints `{ items, journal }`; `journal.records`, `journal.segments[]` and
`journal.truncated_bytes` are the pre-change facts. It is read-only.

4. If the journal matters, copy the whole state directory while it is stopped and verify the
   copy before any apply:

```powershell
Copy-Item -LiteralPath <state-dir> -Destination <backup-dir> -Recurse
node packages/core/impl/node/src/main.mjs transport-spool --state-dir <backup-dir> > <evidence-root>/backup-spool.json
```

Do not copy a live directory as a backup. There is no snapshot protocol; a live copy can mix
an old sealed segment with a newer active file.

## 4. Dry-run (mandatory gate)

The wrapper snapshots journal files by SHA-256, calls `transport-journal-maintain` without
any apply flag, requires a dry-run report with an empty `applied` list, then snapshots again
and fails on any change. It also refuses an output path inside the state directory.

It additionally refuses a journal whose last byte is not a newline **before invoking the CLI**.
An incomplete active tail is truncated by the journal's open-time recovery, which is a write;
the preflight must not trigger it. Recover explicitly by starting the broker once and stopping
it (the documented unacknowledged-tail recovery), then re-run the preflight. An incomplete
sealed segment is fail-closed damage and must not be cleaned at all.

```powershell
node scripts/ops/journal-retention-dryrun.mjs `
  --state-dir <state-dir> `
  --journal-policy <journal-policy.json> `
  --impl node `
  --out <evidence-root>/dryrun.json
```

`--impl go|rust` requires `--bin <mf-broker binary>`; `--now <RFC3339 UTC>` is an evidence
clock only and must not be used to fake a production cutoff. The command exits 0 only when
every state directory passes.

Review gates in `<evidence-root>/dryrun.json`:

| Gate | Required |
|---|---|
| `summary.failed` | `0` |
| `checks[].report.dry_run` | `true` |
| `checks[].report.ok` | `true` |
| `checks[].report.applied.deleted/compacted/errors` | all empty |
| `checks[].changes` | `[]`, and `snapshot_before.digest == snapshot_after.digest` |
| `checks[].plan.deletes` | only sealed `transport-journal.<seq>.jsonl`; never the active file |
| `checks[].plan.over_cap` | `false`; if `true`, stop and fix capacity/policy (the active file is not deleted) |
| expected deletes/compactions | match the approved ticket; bytes and record counts are recorded |

`report.enabled=false` means the policy has no age or size limit. Use `--require-enabled`
when the ticket expects retention to be active; the wrapper then fails instead of silently
producing an empty plan.

If the wrapper reports `state directory changed during a dry run`, a writer is still active
or another process touched the directory. Stop it and repeat; do not treat the plan as valid.

## 5. Approval and apply window

Apply only with an explicit approval that names the state directory, policy hash, expected
delete/compaction list, backup path and rollback owner. Re-check the process is stopped and
the directory snapshot is unchanged since the dry-run; if not, repeat the dry-run.

```powershell
node packages/core/impl/node/src/main.mjs transport-journal-maintain `
  --state-dir <state-dir> `
  --journal-policy <journal-policy.json> > <evidence-root>/apply.json
```

- The raw command is used here because the wrapper deliberately cannot apply.
- Do not add `--now` in production unless the evidence procedure explicitly requires a fixed
  clock; the cutoff is computed from the real clock.
- Capture stdout even on failure. Exit 0 means `ok=true`; exit 2 can still carry a JSON
  report, so read the report rather than relying only on the exit code.
- Compare `applied.deleted` and `applied.compacted` with the approved plan. `applied.errors`
  must be empty. A partial apply is possible; the report is the record of what completed.

## 6. Post-apply verification

1. Dry-run again. A complete apply normally leaves no delete/compaction plan (an age boundary
   or an active-file compaction can legitimately appear; explain it in the ticket).
2. Parse the journal and compare counts:

```powershell
node packages/core/impl/node/src/main.mjs transport-spool --state-dir <state-dir> > <evidence-root>/post-spool.json
```

`journal.records` must equal the apply report's `totals.projected_records`. `journal.truncated_bytes`
must remain 0 and `journal.rotation_error` must be `null`. If `transport-spool` fails to parse
a segment, stop and restore the backup; do not run another apply.

3. Start the broker and check the `MF_TRANSPORT_READY` line. Its `journal` object carries the
   same summary plus `last_maintenance` for an apply performed at open. For an operator apply,
   the apply JSON is the maintenance record.
4. Send a known test envelope through the normal test path and verify `accepted`, then resend
   the same envelope and verify `duplicate`. This proves the restart rebuilt dedup from the
   retained journal.
5. Store the dry-run, apply, pre/post spool files, policy hash, timestamps, commit and binary
   version under `<evidence-root>`. Record whether any record was intentionally removed.

## 7. Failure handling

| Symptom | Meaning | Action |
|---|---|---|
| wrapper exit 1, `changes` non-empty | writer still active or unexpected process | stop the writer, repeat dry-run; do not apply |
| wrapper exit 1, `incomplete trailing line` | active tail is unacknowledged recovery material, or a sealed segment is damaged | active: start the broker once to recover the tail, stop it, re-run the dry-run; sealed: fail-closed damage, preserve and restore/investigate; never truncate a sealed file |
| `report.ok=false` / `applied.errors` non-empty | one or more delete/compact operations failed | preserve output; run dry-run to see residual plan; do not repeat blindly; restore backup if consistency is uncertain |
| `over_cap=true` | active file alone exceeds `max_total_bytes` | do not delete the active file; rotate/offload records, raise the cap with approval, or shorten retention |
| sealed segment malformed/incomplete | fail-closed damage, not cleanup material | stop; restore backup or investigate the segment; never "repair" by truncating a sealed file |
| disk full / permission denied / file lock | apply cannot write or delete | free space or fix ACLs/AV/backup locks, then dry-run and re-apply; deletions already reported are not undone |
| interrupted apply | partial delete/compaction | run dry-run, compare with the report, restore the backup if the residual state is unclear |
| wrong binary/version | cross-implementation apply risk | stop; use the matching binary; if a downgrade is intended, merge sealed segments first (see rollback) |
| clock skew / wrong date | wrong age cutoff | fix NTP; dry-run again; never use `--now` to mask a bad clock |
| policy change mid-flight | plan no longer matches approval | stop; re-approve with the new policy hash |

## 8. Rollback

- **Data rollback:** stop the broker, move the current state directory aside (do not delete
  it), copy the verified backup into place, run `transport-spool`, then start the broker. The
  restored journal may predate records accepted after the backup; those records are lost by
  definition of the backup, not by maintenance.
- **Deleted records:** retention deletions are destructive by design and cannot be undone by
  reverting code. Only the backup restores them.
- **Policy rollback:** restore the previous policy file. Retention already applied stays
  applied; a policy revert does not recreate records.
- **Binary downgrade:** an older single-file reader ignores sealed segments. Stop the
  broker, concatenate sealed segments in ascending sequence followed by the active file into
  `transport-journal.jsonl`, verify with `transport-spool` on the target binary, then
  downgrade. This is the merge documented in `docs/journal-retention-20261213.md` §Rollback.
- **Wrapper rollback:** revert its commit. It never changes journal data, so no state
  restoration is needed for the wrapper alone.

## 9. Explicit non-goals (M5.1 first slice)

- No background timer/daemon, no scheduled apply, no auto-approval.
- No cross-process maintenance lock; quiescence remains an operator responsibility.
- No multi-host/shared-volume maintenance procedure. See
  `docs/ops/ha-boundary-20261214.md`; a network filesystem is not a supported state store.
- No performance or capacity claim from maintenance itself; see
  `docs/ops/metrics-slo-capacity-20261214.md`.
- No production action, no DSH/mailbox access, no push.
