# M5.2a 1a — Node journal resident memory

Date: 2026-12-14 (historical measurements); S2 replay 2026-12-23.

> **Replay note (2026-12-23).** This is a historical result document, measured on
> 2026-12-14 in the original `feat/m52a-mem-20261214` worktree (base
> `feat/m52-soak-20261214` @ `f2ddb40`, merged `de0c6d8`). The current branch
> `feat/s2-soak-20261223` only replays this document together with the S2 commits on top
> of the verified S1 journal-memory slice (`c07ad8e` → `69cb8f2` → `60b5f38`, based on
> `master` @ `6ffdd49`). The numbers below are carried historical evidence, not a fresh
> 2026-12-23 rerun. The owner's later A+B+C decision replaced the relative memory gate with
> an absolute cap (see `docs/m52-soak-20261214.md` §1b and §12); the relative-gate analysis
> here stands as the measurement that motivated that decision. The fresh replay results
> are in `docs/m52-soak-20261214.md`: run 1 (§13) completed but **failed `latency.p99`**
> (667.083 ms > 500 ms) and its measured window is **CONTAMINATED** by concurrent host
> work disclosed by the dsh owner; it stays a failed/contaminated record, neither pass
> nor clean failure. The Owner-approved full-machine-exclusive rerun (§14, run
> `soak-20261223-200755-28d616` on clean `f4dd9ed`) completed **PASS**, exit 0, 16 pass /
> 0 fail / 2 info, measured p95 5.103 ms / p99 6.478 ms, and was independently verified
> by dsh and accepted by the main coordinator as S2 G2 PASS.

Status: **journal fix implemented and verified; two reruns remove the journal-related
memory failure (end RSS 1,383.6 → 81.6/83.3 MiB, restart 1,994 → 806/926 ms) but
`memory.rss_growth` still fails (+15.235% / +18.666%). The accept-path serialisation
change is byte-exact and CPU-neutral-to-better. The relative gate is mathematically
unsatisfiable at the M5.1 gate profile with any exact dedup index (§5), so the remaining
choice is a baseline/gate decision, not a code change; this build (`1000b5f`, run
`091431`) is the accepted measured baseline.** The M5.2a findings F1/F2 in
`docs/m52-soak-20261214.md` stand as measured; this slice addresses F1 only (resident
memory). No gate, threshold or baseline constant is changed. Not pushed.

| | |
|---|---|
| Base | `feat/m52-soak-20261214` @ `f2ddb40` (merged `de0c6d8`) |
| Worktree | `..\mail-fabric-m52a-mem` |
| Branch | `feat/m52a-mem-20261214` (local) |
| Commits | `ff5972f` journal index; `63e2db6` parser detachment + memory test + test clock; `fdc756b`/`aa73989` result docs; `1000b5f` scratch-buffer append |
| Rerun 1 | `soak-20261214-082947-d9d0b4` (30 min @15 msg/s, code `63e2db6`) |
| Rerun 2 | `soak-20261214-091431-2ae067` (30 min @15 msg/s, code `1000b5f`, label `smoke-30m-accept`) — **accepted baseline** |
| Measured code | rerun 1 `63e2db6` (report `dirty:true` only from the then-untracked result doc); rerun 2 `1000b5f` (`dirty:false`) |
| Evidence | `<user-profile>\obs\evidence\m52-soak-20261214\<run-id>\` |

## 1. What was resident, and why

`Journal.open` read every segment with `fs.readFileSync` + `split("\n")`, parsed every
record with the strict parser and kept `{record, line}` in two arrays (`segment.entries`
and `journal.entries`) for the life of the process. `accept` appended to the same arrays.
Consequences measured in M5.2a §4:

| Phase | Records | RSS | Slope |
|---|---:|---:|---:|
| Pre-restart steady state | 0 → 18,000 | 52.3 → 199.5 MiB | 8,575 B/record |
| Midpoint reopen (one-off) | 18,008 | 1,328.6 MiB | 65,746 B/record |
| Post-restart marginal | 18,008 → 31,401 | 1,328.6 → 1,383.6 MiB | 4,306 B/record |

The reopen burst had two independent causes, and both had to be removed:

1. **Resident records.** Every parsed record (envelope, body, certificate) plus its
   serialised JSON line stayed reachable, so RSS was linear in retained records.
2. **Reopen churn.** The one-shot load copied each file, split it into a string array,
   then parsed every record; the strict parser itself allocated per character
   (`parseString`) and copied the rest of the document for every number
   (`parseNumber`). A fresh process opening a 79 MB journal grew its V8 heap to
   147 MB (`heapTotal`) even after the parsed records were dropped.

A third cause surfaced only after the first two were fixed: the parser returned
`String.slice` views of the line. A dedup key kept in a `Set` is a 43-byte value but a
slice pins the whole 2.7 KB line. The first version of the index therefore retained
58 MB of keys + 28 MB of replay entries for a 31.5k-record journal.

## 2. Change

`packages/core/impl/node/src/transport/journal.mjs` (`ff5972f`):

- Resident state is an **index**: the dedup-key `Set`, the capacity-bounded replay
  cache (expiry only) and per-segment `bytes` / `records` / `oldest`/`newest`
  `received_at` aggregates. No record body or serialised line is retained.
- Startup **streams** each segment in 256 KiB chunks and validates every line in order,
  so peak memory is one chunk (plus a line that straddles a boundary), not a copy of
  the journal. Recovery truncation scans backwards in 64 KiB chunks.
- Bodies are read on demand: `list()` (`transport-spool`, quickstart) streams the
  retained files; retention planning only re-reads a segment when the age cutoff falls
  *inside* its received_at range (aggregates make the common case O(1)); compaction
  streams the source and rewrites kept lines verbatim. The on-disk format is unchanged.
- Dedup, replay, rotation, fail-closed corruption handling and the ready-line/summary
  shapes are unchanged; the journal is internal state, no wire or spec change.

`packages/core/impl/node/src/transport/strict-json.mjs` (`63e2db6`) — behaviour preserved,
allocation churn removed:

- one process-wide `TextDecoder` instead of one per line;
- `parseNumber` scans the number instead of `text.slice(this.index)` (the rest of the
  document) for every number; the accepted language and errors are the same;
- `parseString` scans segments instead of concatenating one character at a time. Short
  values (≤128 chars: ids, realms, keys, timestamps) are detached from the source
  string so a retained index entry cannot pin a 2–3 KiB line; long values (body,
  certificate) stay zero-copy slices.

`packages/core/impl/node/test/journal-memory.test.mjs` (new, registered in `npm test`):
opens a synthetic 4,000-record / 10.8 MB journal in a fresh `--expose-gc` process and
asserts retained heap ≤ 1 KiB/record (measured ~207 B/record). The pre-fix shape is
~6 KiB/record (≈24 MB), so a regression fails by an order of magnitude.

`journal-retention.test.mjs`: the rotation/replay test now opens on its synthetic clock.
It was a pre-existing wall-clock time bomb — records are `BASE_MS`-relative and the
24 h replay TTL was compared with the real clock, so the test fails after wall-clock
`BASE_MS + 24 h`. Reproduced unchanged on the base branch at 2026-12-14 08:26 +08 (test
`rotation bounds segment size and preserves dedup, spool order and replay`).

`journal.mjs` (`1000b5f`) — append path: serialisation and fsync are separate steps. The
exact `JSON.stringify(record) + "\n"` bytes are encoded into a per-journal scratch buffer
(grown on demand, 8 KiB initial) and written with `writeAllSync`; the append no longer
allocates a fresh ~2.7 KiB Buffer per accepted record. Bytes on disk are unchanged, and
`journal-memory.test.mjs` now pins the file against `JSON.stringify(record) + "\n"`
(including unicode, escapes and a record larger than the initial buffer). Durability is
unchanged: short writes are retried, fsync completes before `accept()` returns, and a
throw leaves no ack.

## 3. Micro evidence (synthetic reopen, same corpus shape as the soak)

Synthetic journal: 31,500 records, 83,191,500 B, 2,641 B/record, 4 segments
(20 MiB max), ~79 MB — the shape the 30 min @15 msg/s run produces
(`obs/evidence/m52a-mem-20261214/wip/`).

| Build | Open ms | heapUsed after open | heapTotal | RSS after open | Source |
|---|---:|---:|---:|---:|---|
| Streaming index, no parser change | 997.9 | 17.4 MB | 146.8 MB | 210.1 MB | first probe run; `open-31500.json` (RSS 209.3) |
| + parser churn fix, slices still pinned | 744.9 | 89.4 MB | 219.8 MB | 245.6 MB | `parse-strict-after.json` |
| + short-string detachment (final) | 906.7 | 10.4 MB | 43.6 MB | 84.0 MB | `parse-strict-after3.json` |
| Plain `JSON.parse` scan (reference floor) | 155.3 | 4.2 MB | 13.1 MB | 51.4 MB | `parse-probe.mjs json` |

Attribution after the final build: keys 31,500 / replay 10,000 retain 10.3 MB heap in
total; dropping the key set leaves 7.7 MB, dropping the replay cache leaves 4.4 MB
(process + module baseline). The M5.2a §4 rate (65.7 KB/record) would put the same
reopen at ≈2.0 GiB; this host did not measure the old build at 31.5k records.

## 4. Rerun — 30 min @15 msg/s

Command (same profile and flags as the M5.2a run, new label):

```powershell
node scripts/soak/soak.mjs run --minutes 30 --warmup-min 5 --rate 15 --connections 100 --sample-ms 10000 --label smoke-30m-mem1a
```

Run: `soak-20261214-082947-d9d0b4`; evidence
`<user-profile>\obs\evidence\m52-soak-20261214\soak-20261214-082947-d9d0b4\`
(`report.json` is authoritative). Load started 2026-12-14T00:29:49Z; 5 min warmup +
30 min measured + midpoint restart at 00:49:49Z. 15 msg/s is the only deviation from
the M5.1 gate profile (same deviation as the M5.2a run; recorded in
`deviations_from_gate_profile`).

**Result: 14 pass / 2 fail / 2 info** (18 report rows). Failing rows:

| Gate | Observed | Why |
|---|---|---|
| `memory.rss_growth` | warmup 74,256,384 B (70.8 MiB) → end 85,569,536 B (81.6 MiB), **+15.235%**; peak 100,765,696 B (96.1 MiB); slope 245.6 B/record; 212 samples | §5 — remaining accept-path churn, not retained records |
| `journal.model_accuracy` | 2,706.65 B/record vs 2,545, **+6.352%** | M5.2a F2 (corpus), unchanged and not this slice |

The two `info` rows are `memory.rss_peak_growth` (peak 100,765,696 B, +35.7%) and
`memory.rss_absolute` (96.1 MiB against the 512 MiB proposal); M5.1 §5.2 does not
judge them.

Key passing rows (same run):

| Gate | Observed |
|---|---|
| `data.safety.no_lost_acks` | accepted 31,402 = journal end 31,402 = reopen 31,402 |
| `data.safety.dedup_retry` | `duplicate`, journal unchanged (18,001 before/after), fresh probe `accepted` |
| `errors.unexpected` / `errors.retryable_ratio` | 0 / 0 of 31,402 |
| `latency.p95` / `latency.p99` | 16.436 ms / 391.184 ms (measured window, n=26,901) |
| `journal.rotation_health` | 5 segments, 4 rotations, 0 rescans, `truncated_bytes=0`, `rotation_error=null` |
| `maintenance.dryrun_immutable` / `apply_on_copy` | 0 changes, applied empty / 4 sealed segments deleted, 411 records == projected 411 |
| `restart.ready` | ready in **806 ms** (M5.2a: 1,994 ms), 18,001 records before and after |
| `validity.loopback_only` / `offered_rate` / `sampler_coverage` | 2 loopback TLS endpoints / 15.00 msg/s, 31,401 sent + 99 skipped = 31,500 planned / 212 samples, last at 0 ms |
| `disk.reserve` | min free 41.2 GiB vs 1 GiB reserve, `over_cap=false` |

The `latency.p99` 391 ms does not belong to the broker or the journal: split into
10-minute windows the measured p99 is 95.5 / 97.4 / 15.3 / 5,095 ms, and the tail sits
at load 1,884 s and 1,979 s (about 6 s each) where client dispatch lateness reaches
5.22 s — the **client process itself stalled**. Source not attributed (the host had
other load in that window); recorded as a client pause, not as evidence for or against
the broker's ack path.

Comparison with the M5.2a run (same profile; records and bytes nearly equal):

| Metric | `soak-20261214-065535-0afe77` (base) | `soak-20261214-082947-d9d0b4` (this) |
|---|---:|---:|
| Records / bytes | 31,401 / 84,991,401 | 31,402 / 84,994,108 |
| End RSS | 1,383.6 MiB | **81.6 MiB** |
| `memory.rss_growth` | +871.6% | **+15.235%** |
| Peak RSS | 1,387.3 MiB | 96.1 MiB |
| `restart.ready` | 1,994 ms | 806 ms |
| `journal.model_accuracy` | +6.352% | +6.352% |
| Failing rows | `journal.model_accuracy`, `memory.rss_growth` | `journal.model_accuracy`, `memory.rss_growth` |

The journal-related failure is gone; the remaining memory failure is quantified in §5.
No threshold was changed.

## 4b. Accept-path rerun (`smoke-30m-accept`, code `1000b5f`)

`1000b5f` writes the append line from a reused scratch buffer (§2). Same command and
profile as §4, label `smoke-30m-accept`. Run `soak-20261214-091431-2ae067`; measured code
`1000b5f`, `report.environment.git.dirty:false`.

**Result: 14 pass / 2 fail / 2 info** — the same two rows fail
(`memory.rss_growth`, `journal.model_accuracy`). Everything else is green:

| Metric | Rerun 1 (`…082947`, before) | Rerun 2 (`…091431`, after) |
|---|---:|---:|
| Records / bytes | 31,402 / 84,994,108 | 31,401 / 84,991,401 |
| Warmup / end RSS | 70.8 / 81.6 MiB | 70.2 / 83.3 MiB |
| `memory.rss_growth` | +15.235% | +18.666% |
| Slope | 245.6 B/record | 215.0 B/record |
| Peak RSS | 96.1 MiB | 96.4 MiB |
| p95 / p99 | 16.436 / 391.184 ms | 4.243 / 10.716 ms |
| `restart.ready` / records | 806 ms / 18,001=18,001 | 926 ms / 18,000=18,000 |
| `journal.observed.bytes_per_record` | 2,706.65 | 2,706.65 |
| CPU avg / peak | 4.8% / 136.7% | 3.3% / 8.5% |

The append change is byte-exact (`bytes_per_record` unchanged) and does **not** move
`memory.rss_growth`: the two end samples differ by 1.7 MiB while the 10 s RSS series
oscillates by ±3 MiB, and the slope is slightly better (215 vs 246 B/record). CPU and
latency are better, but those are not the failing gate. Conclusion: the append write path
is not where the remaining 4–6 MB is. Run `091431` / code `1000b5f` was accepted as the
new measured baseline; no further reruns.

## 5. Where the remaining budget is (measured, not retained records)

The journal index is not the remaining failure either. It retains ~180–420 B/record
(dedup key + capped replay), and the steady slope is 215–246 B/record. Isolation of the
accept path (15,000 iterations, `obs/evidence/m52a-mem-20261214/wip/accept-decomp.mjs`):

| Component | RSS after gc | Per record |
|---|---:|---:|
| open/write/fsync/close with a preallocated 2.7 KB buffer | +2.8 MB | 190 B |
| envelope build + `JSON.stringify` only | +4.8 MB | 320 B |
| dedup `Set` + replay `Map` updates (incl. envelope build) | +12.4 MB | 830 B |
| full accept (before/after `1000b5f`) | +21.6–23.0 MB | 1.4–1.5 KB |

The reusable buffer removed the ~2.7 KiB per-record Buffer allocation, but the isolated
full-accept RSS is unchanged (21.6 vs 22.6 MB, within noise): the write syscalls are only
~190 B/record, and the rest is wire parse + serialisation + the index. The largest
removable component is the index (Set/Map capacity and string keys).

Budget for rerun 2: warmup 73,621,504 B → end must be ≤ 80,983,654 B; observed end
87,363,584 B, i.e. **−6,379,930 B (≈203 B/record for this run) needed**.

**The relative gate is mathematically unsatisfiable at the M5.1 gate profile with any
exact per-record index.** Solving `end ≤ 1.1 × warmup` for a marginal cost `k` per
record with base `B` and record counts `N_w`/`N_e` gives
`k ≤ 0.1·B / (N_e − 1.1·N_w)`. With `B ≈ 73.6 MB` (the observed warmup):

| Profile | N warmup / end | `k` budget | This build | Verdict |
|---|---:|---:|---:|---|
| 15 msg/s (this run) | 4,500 / 31,500 | 274 B/record | 511 B/record (`13.74 MB / 26.9k`) | needs −46% |
| 100 msg/s gate profile | 30,000 / 210,000 | **41.6 B/record** | — | the dedup key alone (realm + `:` + 36-char UUID ≈ 52 B) exceeds the budget before any replay state |

So at the gate profile **no exact index can pass the relative gate**, and a compact index
is therefore not a gate-passing lever (it could at best help the 15 msg/s tier). This is a
property of the gate's arithmetic, not of the accept path or the journal fix.

Options, for the owner to pick (none applied, no further code change made):

1. Change the relative memory gate (e.g. an absolute cap) — an M5.1 baseline decision;
   requires explicit owner approval; not done.
2. Bound the retained window inside the measured window (apply retention during the run) —
   changes what `data.safety.no_lost_acks`/reopen mean; a separate decision.
3. Accept this baseline: `1000b5f` / run `091431`; journal resident memory is fixed, the
   accept path is byte-exact and faster, and the residual is the required index + gate
   arithmetic.

Non-claims:

- The accept-path optimisation (`1000b5f`) is byte-exact and CPU-neutral-to-better but did
  not move `memory.rss_growth`; it is kept because it removes a per-record allocation and
  pins the bytes with a test, not because it closes the gate.
- The dedup key set is still linear (~76 B/record): fine for 31.4k records and a
  100 msg/s / 30 min run (~180k → ~14 MB), but a 24 h run at 15 msg/s (~1.3M records)
  would retain ~100 MB of keys. The gate-profile budget (41.6 B/record) is below the key
  size, so index compaction is not pursued as a gate fix.
- No 100 msg/s run, no 24 h run, no Go/Rust broker, no multi-host, no production or
  live mailbox path. Go/Rust journals were not touched and their memory is not measured
  here.
- The runner's preflight estimates (`profile.mjs` `ESTIMATED_*`) are pre-fix numbers and
  are not evidence; they are left unchanged in this slice.
- `npm run hygiene:check` was failing on a pre-existing private-path token in
  `docs/m52-soak-20261214.md:170` when this slice started; the base branch fixes it in
  `de0c6d8` (merged here), and the check is clean afterwards. This slice adds no finding
  and does not edit the M5.2a result document.

## 6. Verification

| Check | Command | Result (2026-12-14) |
|---|---|---|
| Journal retention suite | `node --test packages/core/impl/node/test/journal-retention.test.mjs` | 10/10 pass |
| Journal memory guard | `node --test packages/core/impl/node/test/journal-memory.test.mjs` | 2/2 pass (index ≤1,024 B/record, measured ~207; append bytes == `JSON.stringify(record)+newline`) |
| Full suite | `npm test` | 355 tests, 354 pass, 1 skipped (Windows unix socket), 0 fail |
| Spec lint | `npm run lint:spec` | PASS, 135/135 |
| Freeze | `npm run verify:freeze` | PASS, 20/20 spec artifacts; manifest `2ee04aec…` |
| Boundary | `npm run boundary:check` | PASS |
| OSS hygiene | `npm run hygiene:check` | PASS after base `de0c6d8` (merged): 0 findings; this slice adds no private-path token and does not edit the M5.2a report |
| Rerun 1 | `node scripts/soak/soak.mjs run --minutes 30 --rate 15 …` | see §4: 14 pass / 2 fail / 2 info (`memory.rss_growth` +15.235%, `journal.model_accuracy` +6.352%) |
| Rerun 2 | same command, `--label smoke-30m-accept` | see §4b: 14 pass / 2 fail / 2 info (`memory.rss_growth` +18.666%, `journal.model_accuracy` +6.352%) |

## 7. Rollback

- Revert `ff5972f` and `63e2db6` (journal + strict parser + the two tests + the
  `npm test` registration). The journal file format did not change: a state directory
  written by this build is readable by the base build and vice versa (the tests cover
  reopen, rotation, replay and compaction).
- Reverting only `63e2db6` keeps the streaming index but brings back the reopen parse
  churn and slice pinning (keys/replay retain whole lines): use both commits or neither.
- `1000b5f` is independent and byte-preserving: revert it alone to restore the per-record
  Buffer allocation (the bytes on disk and the semantics are identical either way).
- No run state is shared: each soak run owns its run/evidence directory; the M5.2a
  evidence `soak-20261214-065535-0afe77` is untouched.

## 8. Follow-ups

1. **§4.1 bytes-per-record constant** — unchanged and still over the ±5% gate on this
   corpus (2,706.65 B/record vs 2,545 at a 1 KiB body, +6.35%); this is the
   win-a-test/L3 corpus difference from M5.2a F2, not a memory regression. Owner
   decision: re-baseline the constant for this corpus or run with the L3 fixture
   envelope.
2. **Runner preflight estimates** — `scripts/soak/profile.mjs` still uses the
   pre-fix `ESTIMATED_OVERHEAD_BYTES_PER_RECORD` (18.6 KB) and
   `ESTIMATED_REOPEN_OVERHEAD_BYTES_PER_RECORD` (55 KB) for a warning. They are not
   gates, but they now overstate a reopen by ~2 orders of magnitude; re-measure before
   quoting them.
3. **Dedup index is still linear** (≈100 B/record): fine at 31.5k records and for a
   100 msg/s / 30 min run (≈180k records, ≈18 MB) but a 24 h run at 15 msg/s would
   store ≈1.3M keys (≈130 MB). It is **not** a gate fix: at the gate profile the relative
   gate allows 41.6 B/record, below the dedup key itself (§5).
4. A 100 msg/s / 30 min gate-profile run is now memory-feasible; it still needs the
   host and owner GO (M5.2a §2 deviation remains recorded), and it would still fail the
   relative memory gate for the arithmetic reason in §5.
5. Go/Rust journals are not touched; their resident-memory shape is not measured here.
