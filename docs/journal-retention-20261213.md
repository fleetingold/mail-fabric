# Journal retention, rotation and compaction — 2026-12-13

Status: **Node `IMPLEMENTED`, Go `IMPLEMENTED`, Rust `NOT_IMPLEMENTED`.** This is a
hardening slice for the test/P2 transport journal, not a protocol change: `spec/` is
untouched and `mf/1.0.0` (wire `mf/0`) still verifies against its freeze manifest. No push,
no production path, no mailbox/role/credential access.

Base: `6e1262a` (`master`). Worktree: sibling `..\mail-fabric-journal`,
branch `feat/journal-retention`.

## What changed

- The journal is now segmented. The active file keeps the old name
  `<state-dir>/transport-journal.jsonl`; sealed files are
  `<state-dir>/transport-journal.<seq>.jsonl`.
- Before an append that would exceed `segment_max_bytes`, the active file is fsynced,
  renamed to the next sequence and a new active file starts on the next append.
- Startup reads sealed segments in sequence order and then the active file, so dedup, spool
  order and the replay cache survive rotation and restart. A duplicate dedup key across
  segments remains fail-closed.
- Age retention (`max_age_days`) and size retention (`max_total_bytes`) are implemented as
  an explicit maintenance plan. Whole sealed segments are deleted; a partially expired
  sealed or active segment is rewritten atomically (tmp-file + fsync + rename) with only the
  retained records. The active file is never deleted.
- Dry-run is the default for the maintenance command; `--apply` executes. A server applies
  at open only when the policy explicitly sets `retention.apply_on_open`; otherwise the
  plan is reported in the `MF_TRANSPORT_READY` line and no file changes.
- A reported apply reloads the journal from disk and rebuilds dedup/replay from the
  retained records.
- Node and Go expose the same policy schema, report field names and CLI command.

Files:

| Implementation | Files |
|---|---|
| Node | `packages/core/impl/node/src/transport/journal-policy.mjs`, `journal.mjs`, `server.mjs`, `cli.mjs`, `test/journal-retention.test.mjs` |
| Go | `packages/core/impl/go/internal/transport/journal_policy.go`, `journal.go`, `server.go`, `cmd/mf-broker/main.go`, `internal/transport/journal_retention_test.go` |

## Configuration

Storage policy is a separate strict JSON file passed with `--journal-policy <file>`; it is
not part of the trust document. Unknown keys, duplicate keys, wrong types and out-of-range
values are configuration errors.

```json
{
  "v": 0,
  "segment_max_bytes": 67108864,
  "retention": {
    "max_age_days": 0,
    "max_total_bytes": 0,
    "apply_on_open": false
  }
}
```

| Key | Accepted range | Default | Meaning |
|---|---|---|---|
| `v` | `0` | `0` | policy version |
| `segment_max_bytes` | 1 KiB..1 GiB | 64 MiB | rotate before an append that would exceed this bound |
| `retention.max_age_days` | `0` or 1..3650 | `0` (disabled) | records older than the cutoff are eligible for deletion/compaction |
| `retention.max_total_bytes` | `0` or 1 KiB..1 TiB, and `>= segment_max_bytes` | `0` (disabled) | hard byte cap for the journal; only sealed segments can be deleted |
| `retention.apply_on_open` | boolean | `false` | apply (not just report) the policy during server open |

Conservative defaults: rotation is bounded, but no record is deleted unless an operator
sets a limit and either runs `transport-journal-maintain --apply` or sets
`apply_on_open: true`. A `max_total_bytes` below `segment_max_bytes` is rejected rather
than silently unable to meet the cap.

## Safety properties

- **Confirmed data only.** Deletion and rewrite operate on complete, fsynced lines. An
  incomplete or malformed sealed segment is fail-closed and never used as cleanup input.
  An incomplete active tail is still truncated only as the existing unacknowledged-tail
  recovery rule, and the byte count is reported in `truncated_bytes`.
- **No silent deletion.** Maintenance without `--apply` changes nothing and emits the plan;
  the server ready line carries the same plan unless `apply_on_open` is explicitly set.
  When `apply_on_open` applies changes, the ready line's `journal.last_maintenance` carries
  the applied delete/compact list. Every apply lists deleted segments and compacted
  segments with before/after bytes and record counts.
- **Active file survives size retention.** The cap is enforced by deleting whole sealed
  segments, oldest first. If the active file alone exceeds the cap (only possible with a
  single oversized record), the report sets `over_cap: true` and `over_cap_bytes` and leaves
  the file intact.
- **Atomic rewrite.** Compaction writes a sibling tmp file with mode `0600`, fsyncs it,
  renames it over the segment and fsyncs the directory on POSIX. A crash leaves the old or
  the new complete file, never a torn one.
- **Rotation is not a correctness dependency.** A rotation failure is reported in
  `rotation_error`; the append continues in the active file and is still fsynced before the
  ack.
- **Dedup/replay window follows retention.** A record removed with its segment is no longer
  a dedup key and can be accepted again; the replay cache is rebuilt from the retained
  records after apply. This is stated here because retention intentionally bounds the
  dedup window; it is not silent and the default disables it.
- **Protocol unchanged.** Journal segments are internal state, not `mf/0` frames; no
  `spec/` file, schema, vector or control-channel shape changed.

## CLI

```text
transport-serve ... [--journal-policy <file>]
transport-journal-maintain --state-dir <dir> [--journal-policy <file>]
                           [--apply] [--now <RFC3339 UTC>]
transport-spool --state-dir <dir>
```

`transport-journal-maintain` prints one JSON `MaintainReport`:

```json
{
  "ok": true,
  "dry_run": true,
  "enabled": true,
  "max_age_days": 2,
  "max_total_bytes": 0,
  "cutoff": "2026-12-11T00:00:00.000Z",
  "totals": { "segments": 3, "bytes": 2385, "records": 5, "...": "..." },
  "deletes": [ { "name": "transport-journal.000001.jsonl", "reason": "retention_age", "...": "..." } ],
  "compactions": [ { "name": "transport-journal.000002.jsonl", "records_before": 2, "records_after": 1, "...": "..." } ],
  "over_cap": false,
  "over_cap_bytes": 0,
  "applied": { "deleted": [], "compacted": [], "errors": [], "reloaded": false }
}
```

`--now` is a test/evidence clock, not a server clock override. The maintenance command
assumes it is the only writer; stop the server before applying it against a live directory.

## Tests and evidence

All state directories are fresh OS temp directories; no mailbox, role, credential, DPAPI or
production path is read. Evidence root: `$HOME/obs/evidence/journal-retention-20261213`
(outside the repository; host-specific absolute paths are intentionally not committed).

| Check | Command | Result |
|---|---|---|
| Node focused journal tests | `node --test packages/core/impl/node/test/journal-retention.test.mjs` | 10/10 pass |
| Node full suite | `npm test` | 87 tests, 86 pass, 1 skipped (win32 unix socket), 0 fail |
| Go full suite | `go test ./... -count=1` (in `packages/core/impl/go`) | 5 packages pass, 0 fail |
| Node L1 | `npm run conformance:node` | 161 pass, 0 fail, 9 skipped |
| L2 Node | `node packages/core/conformance/l2/run-l2.mjs --impl node` | 11/11 pass |
| L2 Go | `node packages/core/conformance/l2/run-l2.mjs --impl go` | 11/11 pass |
| Spec freeze | `npm run verify:freeze` | 20/20 artifacts match |
| Boundary | `npm run boundary:check` | PASS |
| Hygiene | `npm run hygiene:check` | PASS (0 private paths) |
| L3 Node/Go/Rust | `node packages/core/conformance/l3/run-l3.mjs --json <evidence>/l3.json --junit <evidence>/l3.xml --evidence <evidence>` | 184/184 pass, 0 fail (2026-12-13 03:05:39–03:05:53 +08) |
| Cross-read Node→Go | Node journal (1 sealed + active, 4 records) read by Go `transport-spool` | same spool order (`<evidence>/xread-compare.txt`) |
| Go maintain CLI | Node-written 2-record journal, Go `transport-journal-maintain` dry-run then `--apply` | dry-run byte-identical, `apply.ok` + reloaded, active file kept (`<evidence>/go-maintain-compare.txt`) |

Takeover verification (2026-12-13 03:03–03:06 +08): the slice was independently rerun after
taking over the worktree. The conformance runner edit present in the original WIP was
reverted, so this branch changes no `spec/` or `conformance/` file; the L3 count above is from
the base runner. The final Node/Go unit runs and the L3 run used the tree described here.

Focused coverage:

- policy defaults, unknown keys, duplicate keys, wrong types, range caps and the
  `max_total_bytes >= segment_max_bytes` rule;
- rotation boundary, sealed file size, order/dedup/spool/replay across restart;
- age cutoff exactness (`received_at == cutoff` retained; an older record removed);
- dry-run immutability and apply reporting;
- partial-segment compaction content equality and no tmp leftovers;
- active-file compaction without deletion;
- size retention deletes oldest sealed segments, never the active file, and reports
  `over_cap` for an oversized active record;
- sealed incomplete-tail fail-closed vs active-tail recovery;
- `apply_on_open` true applies and reloads; false reports the same plan but leaves every file
  byte-identical and records no applied maintenance;
- maintenance CLI dry-run/apply.

A cross-read check also passed: a Node-written journal (one sealed segment + active file,
4 records) was read by the Go `transport-spool` command with the same spool order; this is
not a protocol guarantee, only evidence that the shared internal record shape is compatible.
The command output is kept in `<evidence>/xread-compare.txt` (`same: true`).

## Not done / follow-ups

- **Rust:** rotation/retention/compaction is `NOT_IMPLEMENTED`; the Rust journal is still
  the single `transport-journal.jsonl` file with startup recovery. The Rust `mf-impl.json`
  and transport status are unchanged. No Rust code was modified.
- No background timer/daemon and no cross-process maintenance lock. Applying maintenance
  while another writer is active is unsupported and documented as such.
- No disk-full, permission-denied or Windows file-lock injection for rotation/compaction;
  the code fails closed or reports the error, but those negative paths are not simulated in
  this slice.
- Retention deliberately weakens the dedup window for removed records; a future slice could
  keep compact dedup tombstones separately if indefinite dedup is required.
- No production deployment, no push, no benchmark claim. Bench numbers from the earlier
  transport records are unchanged and do not include retention.

## Rollback

- Revert the slice commits on `feat/journal-retention`; the active file name and record
  shape are unchanged.
- A binary rollback after segments were created needs a merge step: older code reads only
  `transport-journal.jsonl` and would ignore sealed files. Stop the server, concatenate the
  sealed files in ascending sequence followed by the active file into the active path
  (the line format is identical), verify `transport-spool` on the new binary, then
  downgrade. Retention/compaction deletions are destructive by design and cannot be undone
  by rollback; restore the state directory from backup if those records are needed.
