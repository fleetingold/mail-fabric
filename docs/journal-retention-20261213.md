# Journal retention, rotation and compaction — 2026-12-13

Status: **Node `IMPLEMENTED`, Go `IMPLEMENTED`, Rust `IMPLEMENTED`.** This is a
hardening slice for the test/P2 transport journal, not a protocol change: `spec/` is
untouched and `mf/1.0.0` (wire `mf/0`) still verifies against its freeze manifest. No push,
no production path, no mailbox/role/credential access.

Base: `6e1262a` (`master`) for the Node/Go slice in sibling `..\mail-fabric-journal`,
branch `feat/journal-retention`. The Rust completion is based on `8205ce5` (`master`) in
sibling `..\mail-fabric-rust-journal`, branch `feat/rust-journal-retention`.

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
- Node, Go and Rust expose the same policy schema, report field names and CLI command.
- Rust completed the slice without changing the record line, the active file name or the
  CLI vocabulary. A journal written before segmentation (one `transport-journal.jsonl`)
  opens unchanged and rotates on a later append; a directory left with only sealed segments
  after a crash between the rename and the next append recovers an empty active file instead
  of failing. `transport-spool` now returns the same `journal` summary shape as Node/Go
  (segments, policy, retention plan, rotation error, last maintenance); the
  `truncated_bytes`/`records` fields are unchanged.

Files:

| Implementation | Files |
|---|---|
| Node | `packages/core/impl/node/src/transport/journal-policy.mjs`, `journal.mjs`, `server.mjs`, `cli.mjs`, `test/journal-retention.test.mjs` |
| Go | `packages/core/impl/go/internal/transport/journal_policy.go`, `journal.go`, `server.go`, `cmd/mf-broker/main.go`, `internal/transport/journal_retention_test.go` |
| Rust | `packages/core/impl/rust/src/transport/journal_policy.rs`, `journal.rs`, `mod.rs`, `server.rs`, `main.rs`, `tests/interop.mjs` |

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
Node, Go and Rust use the same command names and policy file; Rust accepts the same UTC
RFC3339 `--now` (optional 1..3 digit fraction, normalized to milliseconds).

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
| L3 Node/Go/Rust | `node packages/core/conformance/l3/run-l3.mjs --json <evidence>/l3.json --junit <evidence>/l3.xml --evidence <evidence>` | 228/228 pass, 0 fail (2026-12-13) |
| Cross-read Node→Go | Node journal (1 sealed + active, 4 records) read by Go `transport-spool` | same spool order (`<evidence>/xread-compare.txt`) |
| Go maintain CLI | Node-written 2-record journal, Go `transport-journal-maintain` dry-run then `--apply` | dry-run byte-identical, `apply.ok` + reloaded, active file kept (`<evidence>/go-maintain-compare.txt`) |
| Rust unit tests | `cargo test` (in `packages/core/impl/rust`) | 57 pass, 0 fail (2026-12-13) |
| Rust retention interop | `node packages/core/impl/rust/tests/interop.mjs --out <evidence>/rust-interop.json` | 34/34 pass (2026-12-13); `rust-journal.retention.cross-read` and `rust-server.journal.apply-on-open` pass |
| Cross-read Rust→Node/Go | Rust journal (2 sealed + active, 3 records) read by Node and Go `transport-spool` | same 3 `msg_id`s and order (inside the interop case) |

Takeover verification (2026-12-13 03:03–03:06 +08): the Node/Go slice was independently rerun
after taking over its worktree. That branch changes no `spec/` or `conformance/` file. The
Rust completion was verified on 2026-12-13: `cargo test` 57/57, the Rust
interop suite 34/34 (including rotation, Node/Go cross-read, dry-run no-write, apply, and
server `apply_on_open`), and the master L3 suite 228/228 against the Rust release binary.
The Rust completion updates one `notClaimed` string in `packages/core/conformance/l3/run-l3.mjs`
(no case logic or assertion) so the L3 report no longer says retention is unimplemented;
`spec/` is untouched in both slices. Evidence root:
`$HOME/obs/evidence/journal-retention-20261213` (`rust-cargo-test.log`, `rust-interop.json`,
`l3.json`, `l3.xml`).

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
- maintenance CLI dry-run/apply;
- Rust: legacy single-file journal opens and rotates later; the documented downgrade merge
  (sealed ascending + active concatenated into the active path) reopens as a single-file
  journal with the same order and dedup; a sealed-only directory recovers an empty active
  file; retention plans/reports are byte-compatible with Node/Go (same field names and
  segment naming);
- Rust server: `apply_on_open: false` reports the plan and leaves the journal byte-identical;
  `apply_on_open: true` applies, reloads, and the ready line exposes `last_maintenance`
  (interop case `rust-server.journal.apply-on-open`).

A cross-read check also passed: a Node-written journal (one sealed segment + active file,
4 records) was read by the Go `transport-spool` command with the same spool order; this is
not a protocol guarantee, only evidence that the shared internal record shape is compatible.
The command output is kept in `<evidence>/xread-compare.txt` (`same: true`).
The Rust completion was cross-read in both directions as well: a Rust-written journal
(3 records, 2 sealed segments + active) was read by Node and Go `transport-spool` with the
same ids and order, and the Rust read path consumes Node/Go segment names.

## Not done / follow-ups

- No background timer/daemon and no cross-process maintenance lock. Applying maintenance
  while another writer is active is unsupported and documented as such. This applies to all
  three implementations.
- No disk-full, permission-denied or Windows file-lock injection for rotation/compaction;
  the code fails closed or reports the error, but those negative paths are not simulated in
  this slice.
- Retention deliberately weakens the dedup window for removed records; a future slice could
  keep compact dedup tombstones separately if indefinite dedup is required.
- No downgrade helper CLI. A binary downgrade after Rust (or Node/Go) rotation still needs
  the manual merge described under Rollback; the runtime never rewrites sealed segments back
  into the active file by itself.
- Rust reports no directory fsync on Windows (same platform rule as Node/Go); the NTFS
  journal is the bound.
- No production deployment, no push, no benchmark claim. Bench numbers from the earlier
  transport records are unchanged and do not include retention.

## Rollback

- Revert the slice commits on `feat/journal-retention`; the active file name and record
  shape are unchanged. For the Rust completion, revert the commits on
  `feat/rust-journal-retention`; the state directory remains readable by the previous
  single-file Rust binary only after the merge below.
- A binary rollback after segments were created needs a merge step: older code reads only
  `transport-journal.jsonl` and would ignore sealed files. Stop the server, concatenate the
  sealed files in ascending sequence followed by the active file into the active path
  (the line format is identical), verify `transport-spool` on the new binary, then
  downgrade. Retention/compaction deletions are destructive by design and cannot be undone
  by rollback; restore the state directory from backup if those records are needed.
