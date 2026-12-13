# M5.2b — cold standby / restore drill

Date: 2026-12-14.
Status: **local test/P2 slice delivered; no push, no live run, no protocol/spec change, no
production or DSH/mailbox action.** Base `mail-fabric` `master` @ `2d0213c`; worktree
`..\mail-fabric-m52b-standby`; branch `feat/m52b-standby-drill-20261214`.

This slice turns the class-B/C backup/restore procedure from
[`docs/ops/ha-boundary-20261214.md`](./ops/ha-boundary-20261214.md) into an executable,
re-runnable drill with a fail-closed restore gate. It does not add a second writer, automatic
failover, replication, shared-volume support or a quorum.

## Deliverables

| Area | Deliverable | Path |
|---|---|---|
| Drill | Loopback test realm → stop source → cold copy → new state dir → standby → verify messages/cursor/RIK/quota → fail-closed mutations; one JSON report and evidence manifest | `scripts/ops/cold-standby-drill.mjs` |
| Test | Usage guards + full 2-message drill (7 negative cases) + RPO/cursor/evidence-hash assertions | `scripts/ops/cold-standby-drill.test.mjs` |
| Runbook | Scope, state inventory, operator procedure, verification matrix, negative cases, rollback, limitations | `docs/ops/cold-standby-restore-runbook-20261214.md` |
| Wiring | `npm run standby:drill`, `npm run standby:drill:test`; test added to `npm test` | `package.json` |

## What the drill proves

1. **Message/journal continuity.** The source accepts 7 unique envelopes (default run), the
   stopped journal has 7 records and 7 segments (6 sealed + active), and the standby ready
   line and `transport-spool` show the same record count, segment inventory and ordered spool
   digest.
2. **Cursor/replay position.** The drill defines the cursor as the durable spool prefix plus
   the dedup/replay position (the broker has no separate consumer-cursor file). After restore:
   - the first 7 spool items are byte-identical to the source (prefix digest);
   - resending the last accepted envelope returns `duplicate` and adds no record;
   - two new sends are accepted and append exactly two records;
   - the cursor advances by exactly 2, with zero duplicate consumption.
3. **RIK continuity.** The trust-file hash, RIK keyring hash and ready-line active key match
   the source. An untrusted realm is `E_REALM_UNKNOWN` and a SAK listed in the trust file's
   `revoked_key_ids` is `E_KEY_REVOKED` on both sides.
4. **Quota continuity.** The `quota.json` SHA-256 and report counters are identical after the
   standby starts and before new sends. The fixed-window counter continues from the restored
   value: the post-restore sequence ends at 12 accepted checks and one `E_RATE_LIMIT`, and the
   rejected advertise appends no journal record.
5. **Fail-closed restore.** Seven mutated copies each fail closed before an accepted record is
   written.

## Measured run

Default run (`--messages 7`), clean tree at commit `0945781`, 2026-12-14 ~06:40 +08 on the
test host:

| Fact | Value |
|---|---|
| Checks | 58/58 pass |
| Negative cases | 7/7 pass |
| Source journal | 7 records, 7 segments (6 sealed + active) |
| Standby before new sends | 7 records, identical segment inventory and spool digest |
| Standby after new sends | 9 records (2 new accepted) |
| Quota | 12 accepted decisions, 1 `E_RATE_LIMIT`, 0 extra records |
| RTO (detect→verified) | **1,136 ms** (limit 30 min; earlier runs on the same host: 1.2–2.0 s) |
| RPO | **0 lost**, **0 duplicate consumption** |
| Cursor | prefix preserved; advanced by exactly 2; retry `duplicate` |
| Run id | `m52b-20261214-standby-drill-committed` |
| Commit | `0945781c447e6fe3f358aa5f502d5820a87596dc` |
| Report SHA-256 | `4938e5c37e427766238f41bf09ca030a4c45d2aa30ac294cb890f82dcd0f8f87` |
| Evidence | `<user-profile>\obs\evidence\m52b-cold-standby-drill-20261214\<run-id>\` |
| Run state | `<user-profile>\AppData\Local\mf-cold-standby-drill\runs\<run-id>\` |

The run id, report hash and full check list are in `drill.json` and `MANIFEST.md` under the
evidence directory. RTO is a single-host measurement, not an SLO.

## Fail-closed negative matrix

| Case | Mutation | Observed |
|---|---|---|
| `truncated_sealed` | remove 5 bytes from a sealed segment | restore verify `size_mismatch`; broker exit 3, “incomplete trailing line” |
| `missing_sealed` | delete a sealed segment | restore verify `missing_file`; broker has no segment index, so the manifest is the gate |
| `permission_open_denied` | exclusive OS handle on a sealed segment (no ACL change) | restore verify `read_failed:EBUSY`; broker exit 3 on the locked file |
| `version_journal` | journal record `v=1` | broker exit 3, “unsupported record type” |
| `version_policy` | unknown `policy-mode.json` format | serve exit 2, JSON `E_POLICY` before listening |
| `version_quota` | unknown `quota.json` format | broker starts; first admit `E_UNAVAILABLE`; 0 records appended |
| `missing_quota` | delete `quota.json` | broker starts; first admit `E_UNAVAILABLE`; 0 records appended |

The permission case is a non-destructive open-denial probe. It is not an ACL edit; an
ACL-specific check can be run separately on the target host.

## Verification (this worktree)

| Check | Command | Result (2026-12-14 ~06:33 +08) |
|---|---|---|
| Drill test | `node --test scripts/ops/cold-standby-drill.test.mjs` | 3/3 pass |
| Full Node suite | `npm test` | 334 tests, 333 pass, 1 skipped (Windows unix socket), 0 fail |
| Spec freeze | `npm run verify:freeze` | PASS, 20/20 artifacts, `manifest_sha256 2ee04aec…` |
| Boundary | `npm run boundary:check` | PASS |
| OSS hygiene | `npm run hygiene:check` | PASS, 592 files, 0 findings |
| Protocol/spec diff | `git diff --stat 2d0213c -- spec packages/core adapters` | empty |
| Full drill | `node scripts/ops/cold-standby-drill.mjs` | 58/58 checks, 7/7 negatives, RTO 1,136 ms, RPO 0/0 |

The slice changes only `scripts/ops/**`, `docs/**`, `package.json` and this status document.
It does not touch `spec/`, `packages/core/**`, `adapters/**`, the broker runtime or any
production/DSH path.

## Boundaries and non-claims

- No production, live mailbox, DSH state, credential, service or port action; loopback
  ephemeral ports only, never 3080/3081/3090.
- No automatic failover, replication, second writer, shared-volume support or multi-broker
  global dedup. The drill enforces a stopped source before the copy but is not a fence.
- No signed manifest. The manifest is an integrity gate, not an attestation; store it
  separately from the copy.
- The broker cannot detect a complete-line deletion from a sealed/active segment; the restore
  manifest and the verified prefix are the compensating controls. An incomplete active tail is
  the documented crash-recovery case, not a failure.
- RTO/RPO are measured for this synthetic single-host run only; no SLO or availability claim.
- No `git push`.

## Rollback

- Code: remove the worktree/branch and revert this slice; the drill is additive.
- Test state: stop drill brokers (the script does this in `finally`), then remove
  `<user-profile>\AppData\Local\mf-cold-standby-drill` and, after review, the evidence
  directory. These are test-only paths.
- A real restore rollback: stop the standby, preserve its state directory, restore the last
  verified backup into a clean directory; never run two writers. Retention deletions are
  irreversible and are not part of this drill.

## Follow-ups

1. M5.3: exercise the runbook with a second operator; record the timing and any missing
   command.
2. Sign/attest the restore manifest and store the hash out of band.
3. Add the Windows directory-fsync/durability caveat to the copy procedure.
4. Keep class D/E (shared/network volume, multi-writer) unsupported until a single-writer
   fence exists.
