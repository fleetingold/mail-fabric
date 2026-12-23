# Soak runner (M5.2a)

Date: 2026-12-14 (historical contract); S2 replay 2026-12-23.

> **Replay note (2026-12-23).** The measured runs cited here are historical, taken on
> 2026-12-14 in the original `feat/m52-soak-20261214` worktree (base `mail-fabric`
> `master` @ `2d0213c`, plus the 1a journal-memory work). The current branch
> `feat/s2-soak-20261223` only replays the runner, gates, tests and documents on top of
> the verified S1 slice (`60b5f38`, based on `master` @ `6ffdd49`). See
> `docs/m52-soak-20261214.md` §13 for fresh replay run 1: it **failed `latency.p99`**
> (667.083 ms > 500 ms) and its measured window is **CONTAMINATED** by concurrent host
> work disclosed by the dsh owner; it remains a failed/contaminated record, neither pass
> nor clean failure. After a full-machine-exclusive rerun (Owner option ①), run
> `soak-20261223-200755-28d616` on clean `f4dd9ed` completed **PASS** in §14 (exit 0,
> 16 pass / 0 fail / 2 info, measured p95 5.103 ms / p99 6.478 ms), independently verified
> by dsh and accepted as S2 G2 PASS. Historical numbers are not a new-run claim.

Status (historical): **implemented in a local worktree; not pushed.** Base `mail-fabric`
`master` @ `2d0213c`; worktree `..\mail-fabric-m52-soak`; branch
`feat/m52-soak-20261214`. The replay branch is also local and not pushed.

This document is the runner contract: what it measures, how a run maps onto the soak
defined in `docs/ops/metrics-slo-capacity-20261214.md` §5, what it writes as evidence, and
what it deliberately does not do. The first measured run (30 min smoke: 16 of 18 gates) is in
`docs/m52-soak-20261214.md`.

## 1. What this is

`scripts/soak/soak.mjs` drives the existing Node transport broker through a sustained,
**fixed-rate** offered load in the loopback test realm, samples the broker process and the
journal, restarts the broker in place at the measured midpoint, and evaluates the M5.1 §5.2
acceptance gates.

It replaces the missing piece named in M5.1 §5 and §6: the transport bench measures short
bursts (1/100/1000 connections, 200/10/1 messages per connection), has no sustained-rate
mode, no long-duration sampling, no RSS sampling and no restart step.

Not a product feature: it starts no service, opens no port beyond a random loopback port of
its own broker, and touches no production state.

## 2. Profile

The default is the M5.1 gate profile, so `npm run soak` is the 30-minute smoke.

| Parameter | Gate profile (default) | Notes |
|---|---|---|
| Warmup | 5 min | load at the target rate, excluded from latency/error gates |
| Measured duration | 30 min | `--minutes n` or `--hours n` |
| Offered rate | 100 msg/s, fixed | client-paced; a closed-loop "as fast as possible" run would measure throughput, not the SLO |
| Connections | 100 persistent mTLS sockets | each connection carries one in-flight request at a time |
| Body | 1 KiB | `--body-bytes`, 0..65,536 |
| Sampling | OS + journal every 10 s | `--sample-ms` |
| Restart | midpoint of the measured window | `--restart off` disables it (the restart gate then fails: the gate run requires it) |
| Journal policy | one segment = cap/8, cap = 2 × expected growth (min 8 MiB), age 1 day, `apply_on_open=false` | derived from the profile so the run cannot rotate itself out of its own data |
| Bounded retention | off | `--retention-cap-records n` turns it on: cap = n records, segment = cap/10, `apply_on_open=true`, and a restart every `--restart-every-min` (default 60) minutes, each preceded by the read-only dry-run |

Anything that differs from the gate profile is written to the report as
`deviations_from_gate_profile`; it is never silently re-labelled.

## 3. What one run does

1. **Preflight.** Resolve the profile; refuse a `--root`/`--evidence` inside the repository;
   require free space for `journal cap + 2 × segment + one apply copy + 1 GiB reserve`;
   warn when the estimated broker RSS at reopen exceeds half of physical RAM.
2. **Realm.** Generate a synthetic Ed25519 RIK, a bridge SAK and an ECDSA test CA with a
   `127.0.0.1` server leaf and a device client leaf; write `trust.json`; initialise the
   registry; switch policy to `enforce`; quota `off`. Realm name stays `win-a-test`.
3. **Pre-run dry-run.** `scripts/ops/journal-retention-dryrun.mjs` on the (empty) state
   directory. It never applies retention; it snapshots every file and fails on any change.
4. **Broker.** `transport-serve --listen tls://127.0.0.1:0`, mTLS required, policy enforce,
   quota off, the run's journal policy. A ready-line, a loopback-endpoint assertion and a
   hello (realm + `policy/1`) are recorded.
5. **Load.** One worker per connection takes the next global ticket; ticket N is due at
   `origin + N/rate`. Latency is measured client-side from send to ack; dispatch lateness
   (actual minus due) is recorded separately. Rejections are classified by ack code.
6. **Restart at the midpoint.** Pause the pacer, wait until every worker is parked and
   nothing is in flight, close the clients, terminate the broker, start it again on the same
   state directory, read the reopen summary, resend the last accepted envelope (expect
   `duplicate`), send one fresh envelope (expect `accepted`), reconnect and resume. Tickets
   held across the pause are dropped and counted as `skipped`, so the resume cannot turn
   into a catch-up burst.
7. **End.** Stop the sampler and the broker, take a final sample, then **reopen** the broker
   once more to recount the journal from disk and report `truncated_bytes` /
   `rotation_error`.
8. **Post-run checks.** The retention dry-run again (quiescent, broker stopped), then an
   apply **on a copy** of the state directory with a deliberately tight cap, and a re-read
   that must show `records == projected_records`. The copy is removed afterwards; the
   broker's own state directory is never modified by maintenance.
9. **Report.** `report.json` (authoritative), `report.md`, `MANIFEST.md` (SHA-256 of every
   evidence file), raw samples and raw ack arrays.

On SIGINT, `soak.mjs stop`, a dead broker or a watchdog expiry the run stops at the next
sample, writes a partial report with `status: aborted`, and still stops the broker.

## 4. Gates

The report always lists 18 rows. `pass`/`fail` decide the result; `info` rows are recorded
but never decide it.

| Gate | Pass condition | Instrument |
|---|---|---|
| `validity.loopback_only` | every broker endpoint matched `tls://127.0.0.1:<port>` | ready line |
| `validity.offered_rate` | `sent + skipped == planned` and achieved rate within 2% of the declared rate | client counters, pause-adjusted span |
| `validity.sampler_coverage` | ≥ 2 OS samples, last one within 3 sample intervals of the end | samples |
| `data.safety.no_lost_acks` | without retention: journal records == client accepted acks, before and after the final reopen. With bounded retention: retained + deleted == accepted, and the reopen count equals the end count | journal counter (fresh full scan at each boundary) + ready line |
| `data.safety.dedup_retry` | retry after restart returns `duplicate` and adds no record | ack + journal counter |
| `errors.unexpected` | zero `E_INTERNAL`/`E_PROTO`/unclassified | client errors |
| `errors.retryable_ratio` | retryable / (accepted + retryable) ≤ 0.1% | client errors |
| `latency.p95` / `latency.p99` | ≤ 250 ms / ≤ 500 ms on the measured window | client acks |
| `journal.model_accuracy` | observed bytes/record within ±5% of the win-a-test model `1,683 + body` (2,707 B at a 1 KiB body; M5.2a §1b item C). The L3 fixture constant `1,521 + body` stays the measurement of its own corpus | journal counter |
| `journal.rotation_health` | `rotation_error` null, `truncated_bytes` 0, no segment rewrites | reopen line + counter |
| `maintenance.dryrun_immutable` | both dry-runs exit 0, applied empty, zero file changes | dry-run wrapper |
| `maintenance.apply_on_copy` | apply on a copy: no errors, records == projected_records | CLI on a copy |
| `memory.rss_absolute` | peak RSS after the warmup boundary, reopen transients included, ≤ 512 MiB (owner-approved 2026-12-14; the relative +10% row is retired) | OS sampler |
| `memory.rss_end` (info) | no threshold; reported separately from the peak | OS sampler |
| `memory.rss_slope` (info) | no threshold; RSS per retained record, the retention cost of the design | OS sampler |
| `data.safety.bounded` (only when retention is on) | retained at open ≤ cap + the never-deleted active segment, at every cycle, and the deleted total is exact | restart record + journal counter |
| `disk.reserve` | free space never below the reserve and `over_cap=false` | `statfs` + post dry-run |
| `restart.ready` | ready line within 60 s and no accepted record lost | restart record |

## 5. Evidence layout

Everything is outside the repository.

| Path | Content |
|---|---|
| `<user-profile>\AppData\Local\mf-soak\runs\<run-id>\` | synthetic keys, TLS material, broker state/journal, logs, `run.json`, `apply-copy-policy.json` |
| `<user-profile>\obs\evidence\m52-soak-20261214\<run-id>\` | `report.json`, `report.md`, `MANIFEST.md`, `setup.json`, `profile.json`, `health.json`, `ready-start.json`, `ready-restart-<cycle>.json`, `ready-final-reopen.json`, `samples.jsonl`, `acks.bin`, `acks.json`, `retention-pre.json`, `retention-cycle-<n>.json`, `retention-post.json`, `apply-copy.json`, `final-reopen.json`, `restarts.json` |
| `<user-profile>\AppData\Local\mf-soak\current.json` | last run: run id, pids, state (used by `status`/`stop`) |

`report.json` is the authoritative record; `report.md` is a rendering of it. If the renderer
is fixed after a run, `node scripts/soak/render-report.mjs <evidence-dir>` re-renders
`report.md` and refreshes `MANIFEST.md` without touching `report.json` or the raw samples, and
writes a `RENDER-NOTE.md` with the before/after hash of `report.json`.

`acks.bin` is the raw per-ticket record — `f64 latency_ms`, `u8 state`
(0 accepted / 1 duplicate / 2 rejected / 3 skipped / 4 transport error), `f64 send offset` —
so the percentiles can be recomputed exactly from the evidence instead of being trusted.

## 6. Commands

```powershell
# the 30-minute smoke (M5.1 gate profile, 100 msg/s)
node scripts/soak/soak.mjs run

# a 24 h run with bounded retention: 100k retained records, an hourly apply cycle
node scripts/soak/soak.mjs run --hours 24 --rate 10 --retention-cap-records 100000 --restart-every-min 60

# report the resolved profile, preflight and evidence paths without running
node scripts/soak/soak.mjs run --minutes 30 --dry-run

# observe / stop the last run
node scripts/soak/soak.mjs status
node scripts/soak/soak.mjs stop
```

`npm run soak` is `run`; `npm run soak:test` runs the runner tests (and the suite is part of
`npm test`).

## 7. Boundaries

- Loopback test realm only: `tls://127.0.0.1:<random port>`, synthetic RIK/SAK/CA under the
  run directory, quota off, policy enforce. No production broker, no live mailbox, no DSH
  state, no production key and no production service port is read or touched.
- No `spec/` file, no wire shape and no protocol semantic is changed; the journal is internal
  state.
- The runner never applies retention to the broker state directory. The only apply it
  performs is on a copy, and the run path's only maintenance call is the read-only dry-run
  wrapper. Both facts are asserted by a source-level test.
- No `git push`, no background service, no scheduled task.
- One host, one client process: ack latency includes local scheduling, not a network path.
  Go and Rust brokers are not exercised.

## 8. Rollback

- Revert the slice commit. The change is additive (`scripts/soak/`, `docs/`, two npm
  scripts, one test registration); no runtime state or protocol file is touched.
- Stop a running broker with `node scripts/soak/soak.mjs stop`; if the runner itself was
  killed, its pid is in `current.json` and the broker can be stopped by pid.
- Run directories and evidence directories are the run's own artifacts; deleting them is an
  explicit owner action, not part of the runner. Retention on a real state directory is not
  performed by this slice at all.
