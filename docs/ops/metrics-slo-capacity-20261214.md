# Broker metrics, SLO and capacity/soak baseline

Date: 2026-12-14.
Status: **measurement/operations first slice, no code change, no measured SLO claim.** This
document defines what can be observed today, what each field means, and the capacity and soak
procedure for the next slice. All numbers here are either measured on a test host (capacity
coefficient) or explicitly marked as a proposal.

> **Replay note (2026-12-23).** This capacity/SLO baseline is replayed as part of the S2
> soak slice on `feat/s2-soak-20261223`, on top of the verified S1 journal-memory fix
> (`60b5f38`, based on `master` @ `6ffdd49`). Numbers and runs dated 2026-12-14 are
> historical; the replayed branch changes no threshold. The fresh clean-HEAD replay result
> is recorded in `docs/m52-soak-20261214.md` §13: the run completed but **failed
> `latency.p99`** (667.083 ms > 500 ms) and the measured window is **CONTAMINATED** by
> concurrent host work disclosed by the dsh owner, so it is neither a pass nor a clean
> failure. The Owner-approved full-machine-exclusive rerun is in §14: run
> `soak-20261223-200755-28d616` on clean `f4dd9ed` **passed** (exit 0, 16 pass / 0 fail /
> 2 info, measured p95 5.103 ms / p99 6.478 ms), was independently verified by dsh and
> accepted by the main coordinator as S2 G2 PASS. Run 1 stays a failed/contaminated
> record and is not overwritten.

## 1. Instrument reality

The broker has **no metrics endpoint, no Prometheus exporter and no in-process request
histogram**. The observable surfaces are:

| Surface | How it is read | What it contains | Limitation |
|---|---|---|---|
| Ready line | stdout at start, prefix `MF_TRANSPORT_READY ` | `impl`, `binding`, `endpoint`, `pid`, `tls`, `trust`, `journal` summary, `policy`, `quota`, `announce` | one shot per process; lost if stdout is not captured |
| `transport-spool` | one CLI invocation | `items[]` (retained accepted records) and `journal`: `truncated_bytes`, `records`, `segments[]`, `policy`, `retention`, `rotation_error`, `last_maintenance` | reads the whole journal; not a live counter; stops nothing, but can be expensive on a large journal |
| `transport-journal-maintain` | one CLI invocation | dry-run/apply plan: `totals`, `deletes[]`, `compactions[]`, `over_cap`, `applied` | dry-run by default; apply is intentionally manual |
| `transport-outbox` | one CLI invocation | per-record `state`, `attempts`, `terminal`, `success`, `last_ack_state/code`, deadlines | outbox is optional/adjacent; not a broker-wide counter |
| `policy-audit.jsonl` | log file | non-allow policy decisions only (`op=policy.decision`) | not a request log; allows are not recorded |
| `mf-quota report` / `grant-report` | one CLI invocation | quota counters (`accepted`, `rejected`, `by_code`, ...) and grant shard counters | only if the quota gate is enabled; local/same-host state |
| OS process facts | `Get-Process`, `ps`, service manager | PID, RSS, CPU time, handle/fd count, start time | not broker-semantic; sample externally |

Every metric below is therefore a **sampled or derived** value. Record the sample time and the
command in evidence; do not present a delta as a rate without the two sample times.

## 2. Metric catalog

Naming: `J*` journal, `S*` spool/ingest, `O*` outbox, `P*` policy, `Q*` quota, `R*` process.

| ID | Metric | Type/unit | Source and field | How to derive | Notes |
|---|---|---|---|---|---|
| J1 | `journal_bytes` | gauge, bytes | `transport-spool` → `sum(journal.segments[].bytes)` | direct | includes active + sealed |
| J2 | `journal_records` | gauge, records | `journal.records` | direct | retained accepted records |
| J3 | `journal_segments` | gauge, count | `journal.segments.length` | direct | active included |
| J4 | `journal_active_bytes` | gauge, bytes | `journal.segments[]` where `active=true` | direct | growth without rotation is an alert |
| J5 | `journal_sealed_bytes` | gauge, bytes | J1 − J4 | derived | retention candidates |
| J6 | `journal_truncated_bytes` | event, bytes | `journal.truncated_bytes` | direct | non-zero means an unacknowledged tail was truncated at open; 0 in steady state. The dry-run preflight refuses an incomplete tail before triggering this recovery |
| J7 | `journal_rotation_error` | event, object/null | `journal.rotation_error` | direct | must be `null`; a value means rotation failed and the active file kept growing |
| J8 | `journal_last_maintenance` | event, object/null | `journal.last_maintenance` | direct | set for `apply_on_open`; for manual apply use the apply JSON |
| J9 | `retention_plan_deletes` | gauge, count | maintain report `deletes.length` | direct | dry-run plan, not applied |
| J10 | `retention_plan_delete_bytes` | gauge, bytes | `sum(deletes[].bytes)` | derived | irreversible if applied |
| J11 | `retention_plan_compactions` | gauge, count | `compactions.length` | direct | active compaction is allowed |
| J12 | `retention_over_cap` | gauge, bool/bytes | `over_cap`, `over_cap_bytes` | direct | active file alone over the cap |
| S1 | `spool_items` | gauge, records | `transport-spool` → `items.length` | direct | **retained accepted records**, not a delivery backlog |
| S2 | `ingest_records_delta` | counter delta, records | J2 at t1/t2 | `J2(t2) − J2(t1)` | only valid with no retention in between |
| S3 | `ingest_bytes_delta` | counter delta, bytes | J1 at t1/t2 | `J1(t2) − J1(t1)` | same caveat |
| S4 | `bytes_per_record` | gauge, bytes/record | J1 / J2 | derived | should track the capacity model; jumps indicate larger payloads or corruption |
| O1 | `outbox_pending` | gauge, records | `transport-outbox` → count where `terminal=false` | derived | only when the outbox path is used |
| O2 | `outbox_failed` | gauge, records | count where `terminal=true && success=false` | derived | inspect `last_ack_code` |
| P1 | `policy_denials` | counter, lines | `policy-audit.jsonl` lines with `op=policy.decision` | count | allows are not logged; not a total request count |
| P2 | `policy_mode` | gauge, enum | ready line `policy.mode` | direct | `off`/`observe`/`enforce` |
| Q1 | `quota_rejected` | counter, decisions | `mf-quota report` → `counters.rejected` | direct | only with quota enabled |
| Q2 | `quota_unavailable` | counter, decisions | `counters.by_code.E_UNAVAILABLE` | derived | fail-closed events; alert |
| Q3 | `grant_reserved_waste` | counter, units | `grant-report` shared counters | direct | only with Shape B shared grants |
| R1 | `process_rss_bytes` | gauge, bytes | OS | direct | no in-process memory metric |
| R2 | `process_cpu_seconds` | counter, seconds | OS | direct | sample both time and CPU |
| R3 | `process_start_time` | gauge, timestamp | OS / ready line `pid` | direct | pid change = restart |
| R4 | `ready_to_first_ack` | duration, ms | log timestamps | derived | one-shot startup proxy |

### 2.1 Collection pattern

At minimum, sample the same set on a fixed cadence and keep the raw JSON:

```powershell
node packages/core/impl/node/src/main.mjs transport-spool --state-dir <state-dir> > <evidence-root>/spool-<utc>.json
node scripts/ops/journal-retention-dryrun.mjs --state-dir <state-dir> --journal-policy <policy> --out <evidence-root>/retention-<utc>.json
```

The retention dry-run is daily or pre/post-change, not per-minute; it reads and hashes the
journal. `transport-spool` is the lightweight sample. Neither is a substitute for a live
metrics endpoint; that is a known gap.

### 2.2 Derived rates and retention interaction

`ingest_records_delta` and `ingest_bytes_delta` are only valid between samples with **no
retention apply**. Segment deletion lowers J1/J2 without any drop in ingest. For a rate
dashboard, keep a monotonic source-side counter (client accepted count) or record maintenance
events separately. This document does not invent a server counter that does not exist.

## 3. SLO / SLI list

These are **initial proposals** for approval and measurement, not measured results. No
availability percentage is claimed in M5.1. Each row names the exact instrument and the
measurement window; if the instrument cannot produce it today, the status says so.

| ID | SLI | Proposed objective | Window | Instrument | Status |
|---|---|---|---|---|---|
| C1 | Acked-record durability: every `accepted` ack has a record that survives a restart | 100% | every restart/crash test | kill/restart + spool count + dedup retry | covered by the existing journal/crash tests, which ran in this worktree; restart-in-place during a soak still unmeasured |
| C2 | Duplicate suppression on retry to the same journal | 100% of retries return `duplicate`, no second record | every failover/restart test | send same envelope twice | existing transport tests cover the in-process case; failover case must be added |
| S1 | Ack success ratio: `accepted` / (`accepted` + retryable server errors), excluding client 4xx and maintenance windows | ≥ 99.9% | 30 days | client-side ack stream + `E_*` classification | not measured; no server counter |
| S2 | Ack latency p95/p99 at a declared load | p95 ≤ 250 ms, p99 ≤ 500 ms at 100 msg/s, 100 connections, 1 KiB body | 30 min soak | client harness, one fsync per ack | proposal; baseline bench p95 was 160–201 ms at a 100-connection burst, not sustained |
| S3 | Journal cap discipline | `over_cap=false` on every daily dry-run; projected bytes ≤ `max_total_bytes` when size retention is enabled | daily | maintain dry-run | not measured over time |
| S4 | Rotation health | `rotation_error=null` and `truncated_bytes=0` outside a declared crash-recovery check | every sample | spool summary | not measured over time |
| S5 | Maintenance safety | 100% of applies have a preceding dry-run with `changes=[]`, an approval, and `applied.errors=[]` | every apply | runbook evidence | process control, not a runtime metric |
| S6 | Maintenance outcome | post-apply `journal.records` equals `totals.projected_records`; second dry-run has no unexpected plan | every apply | spool + dry-run | process control |
| S7 | Cold-start/manual-failover time | detect + stop + start + verify ≤ 5 min | each drill | timestamps in the failover record | proposal; not measured |
| S8 | Capacity headroom | journal bytes < 80% of the configured cap; free disk ≥ 20% and ≥ 2× `segment_max_bytes` | daily | spool + OS disk | proposal |
| S9 | Quota/policy fail-closed | no silent allow when the store is missing/corrupt/locked | every incident/drill | error code `E_UNAVAILABLE`/deny audit | covered by unit tests, not a running SLO |

Rule for all rows: a sample without its command, timestamp and state-directory identity is not
evidence. Do not convert a single bench run into an SLO result.

## 4. Capacity model

### 4.1 Measured record size (test host)

Method: write N synthetic envelopes with the L3 fixture generator into a fresh Node journal,
then divide `transport-journal.jsonl` bytes by N. Five body sizes, 100 records each, on
2026-12-14 04:06 +08. Evidence: `$HOME/obs/evidence/m51-ops-ha-20261214/capacity-measure.json`.

| Body bytes | Journal bytes / 100 records | Bytes per record |
|---:|---:|---:|
| 0 | 152,092 | 1,521 |
| 256 | 177,692 | 1,777 |
| 1,024 | 254,492 | 2,545 |
| 4,096 | 561,692 | 5,617 |
| 16,384 | 1,790,492 | 17,905 |

The fit is exactly linear for this fixture shape:

```text
bytes_per_record ≈ 1,521 + body_bytes
```

The 1,521 B constant covers the record wrapper, the envelope fields, the Ed25519 signature,
the dedup key and the newline. Larger topics/headers/ids add bytes; measure the deployment's
own corpus before sizing if it differs materially.

**Re-baseline for the win-a-test envelope (2026-12-14, owner decision C).** The soak runner
uses the win-a-test envelope, which carries `headers`, `ext`, `reply_to` and a base64 SAK
certificate; it is 161 B larger than the L3 fixture shape. Three independent soak runs
(`soak-20261214-065535-0afe77`, `-082947-d9d0b4`, `-100248-8a3396`, 15 and 100 msg/s, 1 KiB
body) measured 2,706.65, 2,706.73 and 2,707.47 B/record — a spread of 0.003% — so the constant
for this corpus is fixed at **1,683 + body_bytes (2,707 B at a 1 KiB body)**, and the runner's
`journal.model_accuracy` gate uses it. The 1,521 B figure stays as the L3-fixture measurement
it was; it is not a universal wrapper size.

### 4.2 Sizing formula

```text
# win-a-test envelope (the soak runner's corpus, current)
journal_bytes(records)        ≈ records × (1,683 + body_bytes)
records_for_cap(cap)          ≈ floor(cap / (1,683 + body_bytes))
retention_time_at_rate(cap, rate_per_s) ≈ records_for_cap(cap) / rate_per_s
daily_bytes(rate_per_s)       ≈ rate_per_s × 86,400 × (1,683 + body_bytes)

# L3 fixture corpus (the original M5.1 measurement, kept for reference)
journal_bytes(records)        ≈ records × (1,521 + body_bytes)
```

Worked examples at 1 KiB body (**2,707 B/record**):

| `max_total_bytes` | Records held | Time at 1 msg/s | Time at 10 msg/s | Time at 100 msg/s |
|---:|---:|---:|---:|---:|
| 64 MiB | 24,790 | 6.9 h | 41 min | 4.1 min |
| 256 MiB | 99,163 | 27.5 h | 2.8 h | 16.5 min |
| 1 GiB | 396,653 | 110 h | 11.0 h | 66 min |
| 10 GiB | 3,966,537 | 1,102 h (45.9 d) | 110 h (4.6 d) | 11.0 h |

Daily growth at 1 KiB body (2,707 B/record):

| Rate | MiB/day | GiB/day |
|---:|---:|---:|
| 1 msg/s | 223.0 | 0.22 |
| 10 msg/s | 2,230.1 | 2.18 |
| 100 msg/s | 22,301.3 | 21.78 |
| 500 msg/s | 111,506.4 | 108.89 |

The default 64 MiB cap is a test default, not a capacity plan. At 100 msg/s it holds about
4.1 minutes of traffic. Size the cap from the required retention window, then choose
`segment_max_bytes` small enough for whole-segment deletion to have useful granularity
(a common starting point is 1/4 to 1/8 of the cap; the only hard rule is
`max_total_bytes >= segment_max_bytes`). Remember that size retention deletes oldest sealed
segments first and never deletes the active file; if the active file alone exceeds the cap,
the report sets `over_cap` and the file is left in place.

A bound expressed in **records** (the soak runner's `--retention-cap-records`) is converted to
bytes with this model: `cap_bytes = cap_records × (1,683 + body_bytes)`, and the retained set can
exceed the cap by at most the active segment, which is never deleted
(`effective_cap_records = cap_records + segment_records`).

### 4.3 Disk budget

```text
required free ≈ journal_cap
              + 2 × segment_max_bytes (rotation/compaction headroom)
              + outbox/receipts/audit growth
              + 20% filesystem reserve
```

Outbox/receipts/audit are not covered by the journal cap; measure their growth separately.
A backup copy roughly doubles the space requirement while it exists.

## 5. Soak methodology (historical baseline; runner implemented and exercised in M5.2a)

The existing transport bench (`packages/core/bench/transport-harness.mjs`) measures short
bursts (1/100/1000 connections, 200/10/1 messages per connection, 3 process samples, 1 KiB
body) and reports connect/ack p50/p95/p99 plus throughput. It is a start, not a soak: it has no
sustained-rate mode, no long-duration sampling, no RSS sampling and no restart-in-place step.
M5.1 defines the soak; M5.2 should implement the runner.

### 5.1 Profile

| Parameter | Gate run | Nightly run |
|---|---|---|
| Duration | 30 min after 5 min warmup | 8 h after 5 min warmup |
| Offered rate | 100 msg/s, fixed (client-paced) | 50% of the measured single-broker throughput |
| Connections | 100 | 100 |
| Body | 1 KiB; repeat with 16 KiB | 1 KiB |
| Journal policy | age 1 day, cap sized to ≥ 2× the run's growth, `apply_on_open=false` | same for a bounded run: cap expressed in records (`--retention-cap-records`), `apply_on_open=true` and a restart + dry-run + apply cycle every hour |
| Sampling | spool + OS counters every 10 s; maintain dry-run at start/end | every 30 s; dry-run hourly |
| Restart step | stop, restart, send the same envelope twice, verify `accepted` → `duplicate` | same, once at the midpoint |

The long-run profile is bounded on purpose: at 1 KiB body a 24 h run at 10 msg/s writes
2.23 GiB, so an unbounded journal would need a 4.5 GiB cap. The runner's bounded profile keeps
100,000 records (≈258 MiB) and applies the cap at an hourly restart, each preceded by the
read-only dry-run, with the retained-at-open count checked against the cap.

The fixed-rate client must pace sends and record client-observed ack latency and ack state; a
closed-loop "send as fast as possible" run measures throughput, not the SLO above. Do not
mix the two in one result.

### 5.2 Acceptance gates for the gate run

| Gate | Pass condition |
|---|---|
| Data safety | zero accepted acks lost after restart; retry returns `duplicate`; no duplicate record. With bounded retention the dual is `retained + deleted == accepted` (the deleted total is reported by every apply) and a reopen never loses a record |
| Errors | zero unexpected `E_INTERNAL`; retryable errors ≤ 0.1%; every error classified |
| Latency | p95 ≤ 250 ms, p99 ≤ 500 ms (proposal; record the measured baseline too) |
| Journal growth | observed bytes within ±5% of the model in §4.2; no `rotation_error`; `truncated_bytes=0` |
| Maintenance | start/end dry-run does not mutate; end-to-end apply (on a copy) leaves `records == projected_records`; under bounded retention every in-run apply is preceded by a dry-run and followed by `records == projected_records` |
| Memory | **peak broker RSS after the warmup boundary — the midpoint/retention reopen transients included — ≤ 512 MiB** (absolute; owner-approved 2026-12-14). The former "RSS end ≤ warmup + 10%" bound is **retired**: it prices fixed-base amortisation, not retention, and at the gate profile it allows ≈46 B per retained record against a 230–718 B/record index, so no implementation can pass it |
| Disk | free space never below the §4.3 reserve; no `over_cap` |
| Restart | ready line appears; spool count matches; dedup retry passes |
| Bounded retention (24 h profile) | retained at open ≤ cap + the never-deleted active segment, at every cycle |

Any failure is a soak failure; do not average it away. Keep the raw sample JSON, the client
error list, the spool snapshots and the OS samples in the evidence directory.

### 5.3 Not measured here

- No soak was run in M5.1. No throughput, latency, memory-leak or availability result is
  claimed. (M5.2a implements the runner and records its measured runs in
  `docs/m52-soak-20261214.md`.)
- No production traffic, no DSH/mailbox path, no multi-host/shared-volume run.
- No automated alerting; the SLO table is a specification for the next slice.

## 6. Open gaps

1. No live metrics endpoint or request counters. A future slice can add a read-only local
   status surface (not a protocol change) or keep the file-based sampling above.
2. ~~No sustained-rate soak runner.~~ Implemented in M5.2a: `scripts/soak/` paces a fixed
   offered rate, samples OS + journal, restarts in place and evaluates these gates. The
   100 msg/s gate profile ran on 2026-12-14 before the memory/model re-baselines (14 pass /
   2 fail / 2 info) and passed after the owner-approved A+B+C re-baseline (16 pass / 0 fail
   / 2 info); see `docs/m52-soak-20261214.md` §1b and §12. The replayed branch records its
   own fresh run in §13 of that document: on 2026-12-23 the 30-minute run completed but
   failed only `latency.p99` (667.083 ms > 500 ms; p95 223.378 ms passed), so the
   historical PASS is not transferred to the replay branch. Its measured window is
   recorded as **CONTAMINATED** by concurrent host build/test/push work disclosed by the
   dsh owner, so it is also not a clean G2 failure. The Owner-approved full-machine-
   exclusive rerun (`soak-20261223-200755-28d616`, clean `f4dd9ed`, §14) then **passed**:
   exit 0, 16 pass / 0 fail / 2 info, measured p95 5.103 ms / p99 6.478 ms, independently
   verified by dsh and accepted as S2 G2 PASS. The failed run remains preserved.
3. No recorded SLO baseline over days. All SLO numbers in §3 are proposals.
4. No multi-host/shared-volume measurement; it is explicitly unsupported (see
   `docs/ops/ha-boundary-20261214.md`).
5. Retention removes the dedup window for deleted records; capacity planning must account for
   that semantic, not only for bytes. A retry of a record that retention already deleted is
   accepted again, so the dedup retry check only uses the newest accepted envelope.
