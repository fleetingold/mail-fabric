# M5.2a 1a — Node journal resident memory

Date: 2026-12-14.
Status: **journal fix implemented and verified; the rerun removes the journal-related
memory failure (end RSS 1,383.6 → 81.6 MiB, restart 1,994 → 806 ms) but
`memory.rss_growth` still fails at +15.235% because of per-message allocation churn in
the accept path (§5), not retained records.** The M5.2a findings F1/F2 in
`docs/m52-soak-20261214.md` stand as measured; this slice addresses F1 only (resident
memory). No gate, threshold or baseline constant is changed. Not pushed.

| | |
|---|---|
| Base | `feat/m52-soak-20261214` @ `f2ddb40` |
| Worktree | `..\mail-fabric-m52a-mem` |
| Branch | `feat/m52a-mem-20261214` (local) |
| Commits | `ff5972f` journal index; `63e2db6` parser detachment + memory test + test clock |
| Rerun | `soak-20261214-082947-d9d0b4` (30 min @15 msg/s, same runner/flags as `soak-20261214-065535-0afe77`) |
| Measured code | `63e2db6` (`report.environment.git.commit`); the report's `dirty: true` is only the then-untracked result document, committed as `fdc756b` — no measured source file was uncommitted |
| Evidence | `<user-profile>\obs\evidence\m52-soak-20261214\soak-20261214-082947-d9d0b4\` |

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

The journal-related failure is gone; the remaining memory failure is quantified in §5
and is a different cost (per-message allocation in the accept path), not retained
records. No threshold was changed.

## 5. Remaining constraints and non-claims

**The journal index is not the remaining failure.** It retains ~180–420 B/record
(dedup key + capped replay), and the measured steady slope is 245.6 B/record. The
remaining RSS growth is per-record **allocation churn in the accept path**, which raises
V8 heap capacity rather than retaining data:

- isolated 15,000 accepts of a 2.7 KB record (fsynced, no broker): RSS +22.6 MB
  (~1.5 KB/record), `heapTotal` 25.6 MB, `heapUsed` 8.1 MB;
- the same loop without the journal (only the 2.7 KB JSON serialisation): +5.1 MB.

So ~1.1–1.5 KB/record is the write path `JSON.stringify(record)` + `Buffer.from(line)`
+ open/write/fsync/close, not a leak: after the replay cache reaches capacity the slope
decelerates and RSS oscillates with GC (the end sample is a post-GC 81.6 MiB; the
minute before it the process oscillated 81.6–88.3 MiB).

Why the relative gate still fails: the +10% budget over a 70.8 MiB warmup baseline is
7.1 MB. Between warmup (4,645 records) and end (31,402 records) the *required* index
alone grows ~3.8 MB (dedup keys for 26.8k new records; replay entries 4.6k → 10k cap),
leaving ~3.2 MB for transient heap growth — the restart's fresh-process reopen plus
per-record churn exceed that. The midpoint restart also compares two different process
lifetimes: the end sample comes from a process that started after 18,001 records and
never saw the warmup phase.

Options, for the owner to pick (none applied):

1. Cut the accept-path allocation: the parsed envelope is already available as bytes in
   the frame (the decoder exposes the raw body), so the journal could write the raw
   envelope member instead of re-serialising it, and write header/body with `writev`
   instead of building one 2.7 KB string then a Buffer. This touches
   `server.mjs`/`frame.mjs`/`journal.accept` and needs crash/recovery and cross-read
   tests; it is the only option that can plausibly move `memory.rss_growth` under 10%
   without touching a gate.
2. Re-baseline the relative memory gate (e.g. an absolute cap) — this is an M5.1
   baseline change and requires explicit owner approval; not done.
3. Report the journal fix as complete and treat the remaining churn as a documented
   follow-up; the runtime gates, data safety, rotation and restart are all green.

Non-claims:

- The dedup key set is still linear (~76 B/record): fine for 31.4k records and a
  100 msg/s / 30 min run (~180k → ~14 MB), but a 24 h run at 15 msg/s (~1.3M records)
  would retain ~100 MB of keys. A compact hash index is future work, not part of this
  slice.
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
| Journal memory guard | `node --test packages/core/impl/node/test/journal-memory.test.mjs` | 1/1 pass (~207 B/record, limit 1,024) |
| Full suite | `npm test` | 354 tests, 353 pass, 1 skipped (Windows unix socket), 0 fail |
| Spec lint | `npm run lint:spec` | PASS, 135/135 |
| Freeze | `npm run verify:freeze` | PASS, 20/20 spec artifacts; manifest `2ee04aec…` |
| Boundary | `npm run boundary:check` | PASS |
| OSS hygiene | `npm run hygiene:check` | PASS after base `de0c6d8` (merged): 0 findings; this slice adds no private-path token and does not edit the M5.2a report |
| Rerun | `node scripts/soak/soak.mjs run --minutes 30 --rate 15 …` | see §4: 14 pass / 2 fail / 2 info (`memory.rss_growth` +15.235%, `journal.model_accuracy` +6.352%) |

## 7. Rollback

- Revert `ff5972f` and `63e2db6` (journal + strict parser + the two tests + the
  `npm test` registration). The journal file format did not change: a state directory
  written by this build is readable by the base build and vice versa (the tests cover
  reopen and cross-read via `transport-spool`).
- Reverting only `63e2db6` keeps the streaming index but brings back the reopen parse
  churn and slice pinning (keys/replay retain whole lines): use both commits or neither.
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
   store ≈1.3M keys (≈130 MB). If the 512 MiB absolute RSS cap becomes a gate, the
   next step is a compact hash index (or an on-disk dedup structure), not a bigger host.
4. A 100 msg/s / 30 min gate-profile run is now memory-feasible; it still needs the
   host and owner GO (M5.2a §2 deviation remains recorded).
5. Go/Rust journals are not touched; their resident-memory shape is not measured here.
