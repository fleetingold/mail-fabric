// Gate evaluation for the M5.2a soak.
//
// The gates are the M5.1 §5.2 acceptance table (docs/ops/metrics-slo-capacity-20261214.md)
// plus three runner-validity rows that decide whether the measurement is worth
// anything (loopback only, offered rate actually delivered, sampler coverage).
//
// Pure: takes the assembled result object, returns rows. No I/O, no clock. That is
// what lets soak.test.mjs inject a failure and assert exactly one row flips.

export const GATE_STATUS = Object.freeze({ PASS: "pass", FAIL: "fail", INFO: "info" });

export const THRESHOLDS = Object.freeze({
  latency_p95_ms: 250,
  latency_p99_ms: 500,
  retryable_error_ratio: 0.001,
  journal_model_delta_pct: 5,
  rss_growth_pct: 10,
  rss_absolute_mib: 512,
  restart_ready_ms: 60_000,
  achieved_rate_tolerance: 0.02,
});

export const UNEXPECTED_ERROR_CODES = new Set(["E_INTERNAL", "E_PROTO", "E_UNKNOWN"]);

function pct(value) {
  return Number.isFinite(value) ? Number(Number(value).toFixed(3)) : null;
}

function summarizeCodes(list) {
  if (!Array.isArray(list)) return null;
  const counts = {};
  for (const error of list) {
    const code = error?.code ?? "E_UNKNOWN";
    counts[code] = (counts[code] ?? 0) + 1;
  }
  return counts;
}

export function evaluateGates(result) {
  const gates = [];
  const add = (id, title, status, observed, threshold, note = null) => {
    gates.push({ id, title, status, observed, threshold, ...(note === null ? {} : { note }) });
  };
  const check = (id, title, condition, observed, threshold, note = null) => {
    add(id, title, condition ? GATE_STATUS.PASS : GATE_STATUS.FAIL, observed, threshold, note);
  };
  const info = (id, title, observed, threshold, note = null) => add(id, title, GATE_STATUS.INFO, observed, threshold, note);

  const { profile, load, latency, journal, restart, retention, finalReopen, maintenance, memory, disk, loopback } = result;

  // ---- runner validity -----------------------------------------------------
  check(
    "validity.loopback_only",
    "broker endpoint is loopback TLS for the whole run",
    loopback?.endpoint_ok === true,
    { endpoints: loopback?.endpoints ?? [loopback?.endpoint ?? null], endpoint_ok: loopback?.endpoint_ok ?? false },
    "every endpoint matches tls://127.0.0.1:<port>",
    "test realm only; no public interface, no production broker"
  );

  const accounted = (load?.sent ?? 0) + (load?.skipped ?? 0);
  const achieved = load?.achieved_rate_per_s ?? null;
  const achievedDelta =
    achieved === null || !profile?.rate_per_s ? null : Math.abs(achieved - profile.rate_per_s) / profile.rate_per_s;
  check(
    "validity.offered_rate",
    "the declared offered rate was actually delivered",
    accounted === profile?.planned_messages && achievedDelta !== null && achievedDelta <= THRESHOLDS.achieved_rate_tolerance,
    { sent: load?.sent ?? 0, skipped: load?.skipped ?? 0, planned: profile?.planned_messages ?? 0, achieved_rate_per_s: achieved },
    `sent + skipped == planned and |achieved - ${profile?.rate_per_s}/s| <= ${THRESHOLDS.achieved_rate_tolerance * 100}%`,
    "a soak that did not offer the declared load is not evidence for the declared load"
  );

  const sampleCount = memory?.samples ?? 0;
  const lastSampleMs = memory?.last_sample_ms ?? null;
  check(
    "validity.sampler_coverage",
    "the OS sampler produced a usable series",
    sampleCount >= 2 && lastSampleMs !== null && lastSampleMs <= 3 * (profile?.sample_ms ?? 10_000),
    { samples: sampleCount, last_sample_age_ms: lastSampleMs },
    "at least 2 samples and the last one within 3 sample intervals of the end",
    "RSS/CPU and disk gates are only meaningful with samples"
  );

  // ---- §5.2 data safety ---------------------------------------------------
  // Bounded-retention profile (decision B, 2026-12-14): retention deletes whole sealed
  // segments, so "journal records == accepted" stops being the right invariant. The
  // durable/retained dual is: every accepted ack is either still retained or counted in
  // the deleted total reported by the applies, and a reopen never loses a record.
  const accepted = load?.accepted ?? 0;
  const endRecords = journal?.end?.records ?? null;
  const reopenRecords = finalReopen?.records ?? null;
  const retentionOn = retention?.enabled === true;
  const deleted = retention?.deleted_total ?? 0;
  const durableOk = retentionOn
    ? endRecords !== null && endRecords + deleted === accepted
    : endRecords === accepted;
  const reopenOk = retentionOn ? reopenRecords === endRecords : reopenRecords === accepted;
  check(
    "data.safety.no_lost_acks",
    retentionOn
      ? "every accepted ack is still retained or accounted as deleted"
      : "every accepted ack has one durable record, also after a reopen",
    durableOk && reopenOk,
    {
      client_accepted: accepted,
      journal_records_end: endRecords,
      reopen_records: reopenRecords,
      retention_enabled: retentionOn,
      ...(retentionOn ? { deleted_total: deleted, invariant: `${endRecords} retained + ${deleted} deleted == ${accepted} accepted` } : {}),
    },
    retentionOn
      ? "retained + deleted == accepted, and the reopen count equals the end count"
      : "journal records == client accepted acks, before and after the final broker reopen",
    retentionOn
      ? "retention is only allowed to remove records it accounts for; the invariant is checked at every cycle"
      : "the final reopen recounts the records from disk"
  );

  if (retentionOn) {
    check(
      "data.safety.bounded",
      "bounded retention kept the retained window under its cap",
      retention?.retained_at_open_max !== null &&
        retention?.retained_at_open_max !== undefined &&
        retention.retained_at_open_max <= (retention.effective_cap_records ?? retention.cap_records) &&
        retention.invariant_ok === true,
      {
        cap_records: retention?.cap_records ?? null,
        effective_cap_records: retention?.effective_cap_records ?? null,
        retained_at_open_max: retention?.retained_at_open_max ?? null,
        cycles: retention?.cycles ?? null,
        deleted_total: deleted,
        invariant_ok: retention?.invariant_ok ?? null,
      },
      `retained at open <= ${retention?.effective_cap_records ?? retention?.cap_records ?? "n/a"} records (cap + the never-deleted active segment) at every cycle`,
      "the cap is records, not bytes: cap_bytes = cap_records x model bytes per record; between two cycles the journal may overshoot by rate x period"
    );
  }

  const dedup = restart?.dedup ?? null;
  check(
    "data.safety.dedup_retry",
    "a retry after restart is suppressed as a duplicate",
    dedup?.state === "duplicate" && dedup?.journal_unchanged === true,
    dedup === null ? null : { state: dedup.state, code: dedup.code ?? null, journal_unchanged: dedup.journal_unchanged === true },
    "retry of an accepted envelope returns duplicate and writes no record",
    "M5.1 C2"
  );

  // ---- §5.2 errors --------------------------------------------------------
  const unexpected = load?.errors?.unexpected ?? null;
  check(
    "errors.unexpected",
    "no unclassified transport failure",
    Array.isArray(unexpected) && unexpected.length === 0,
    { count: Array.isArray(unexpected) ? unexpected.length : null, codes: summarizeCodes(unexpected) },
    "zero E_INTERNAL / E_PROTO / unclassified transport errors",
    "any transport-level failure outside a declared maintenance window is a soak failure"
  );

  const retryable = load?.errors?.retryable ?? 0;
  const denominator = accepted + retryable;
  const ratio = denominator === 0 ? null : retryable / denominator;
  check(
    "errors.retryable_ratio",
    "retryable error ratio stays below the gate",
    ratio !== null && ratio <= THRESHOLDS.retryable_error_ratio,
    { retryable, accepted, ratio: pct(ratio) },
    `retryable / (accepted + retryable) <= ${THRESHOLDS.retryable_error_ratio * 100}%`,
    "client 4xx rejections are counted separately, not here"
  );

  // ---- §5.2 latency (measured window only) --------------------------------
  const measured = latency?.measured ?? null;
  check(
    "latency.p95",
    "measured p95 ack latency",
    measured !== null && measured.n > 0 && measured.p95_ms <= THRESHOLDS.latency_p95_ms,
    { p95_ms: measured?.p95_ms ?? null, n: measured?.n ?? 0 },
    `p95 <= ${THRESHOLDS.latency_p95_ms} ms on the measured window`,
    "proposal from M5.1 §3 S2; the measured baseline is in the report"
  );
  check(
    "latency.p99",
    "measured p99 ack latency",
    measured !== null && measured.n > 0 && measured.p99_ms <= THRESHOLDS.latency_p99_ms,
    { p99_ms: measured?.p99_ms ?? null, n: measured?.n ?? 0 },
    `p99 <= ${THRESHOLDS.latency_p99_ms} ms on the measured window`,
    "proposal from M5.1 §3 S2"
  );

  // ---- §5.2 journal -------------------------------------------------------
  const observedBpr = journal?.observed?.bytes_per_record ?? null;
  const modelBpr = profile?.bytes_per_record_model ?? null;
  const deltaPct =
    observedBpr === null || modelBpr === null || modelBpr === 0 ? null : ((observedBpr - modelBpr) / modelBpr) * 100;
  check(
    "journal.model_accuracy",
    "observed journal growth matches the capacity model",
    deltaPct !== null && Math.abs(deltaPct) <= THRESHOLDS.journal_model_delta_pct,
    { observed_bytes_per_record: observedBpr, model_bytes_per_record: modelBpr, delta_pct: pct(deltaPct) },
    `|observed - model| / model <= ${THRESHOLDS.journal_model_delta_pct}% (M5.1 §4.1 model)`,
    "validates the capacity model against a sustained run, not a 100-record probe"
  );

  // The broker's own recovery fields are the authoritative damage signals. The counter's
  // `rescans` stays informational: under bounded retention a segment can be rotated and then
  // deleted between two scans, which makes the cheap incremental counter recount even though
  // no file was rewritten by hand.
  const rotationClean = journal?.rotation_error === null && journal?.truncated_bytes === 0;
  check(
    "journal.rotation_health",
    "rotation and reopen are clean",
    rotationClean,
    {
      rotation_error: journal?.rotation_error ?? null,
      truncated_bytes: journal?.truncated_bytes ?? null,
      segments: journal?.end?.segments ?? null,
      rotations: journal?.end?.rotations ?? null,
      rescans: journal?.end?.rescans ?? null,
    },
    "rotation_error null and truncated_bytes 0 at every reopen",
    "truncated_bytes > 0 means an unacknowledged tail was recovered at open; rescans and rotations are reported but not gated"
  );

  // ---- §5.2 maintenance ---------------------------------------------------
  const pre = maintenance?.pre ?? null;
  const post = maintenance?.post ?? null;
  const dryOk = (entry) =>
    entry !== null &&
    entry.ok === true &&
    Array.isArray(entry.changes) &&
    entry.changes.length === 0 &&
    entry.applied_empty === true;
  check(
    "maintenance.dryrun_immutable",
    "start and end retention dry-run changed nothing",
    dryOk(pre) && dryOk(post),
    {
      pre: pre === null ? null : { ok: pre.ok, changes: pre.changes?.length ?? null, exit_code: pre.exit_code ?? null },
      post: post === null ? null : { ok: post.ok, changes: post.changes?.length ?? null, exit_code: post.exit_code ?? null },
    },
    "both dry-runs exit 0, applied empty, zero file changes",
    "M5.1 S5/S6 process control, executed by scripts/ops/journal-retention-dryrun.mjs (never applies)"
  );

  const applyCopy = maintenance?.apply_copy ?? null;
  check(
    "maintenance.apply_on_copy",
    "retention apply on a copy lands where the plan said",
    applyCopy?.ok === true && applyCopy?.records_after === applyCopy?.projected_records,
    applyCopy === null
      ? null
      : {
          ok: applyCopy.ok,
          deleted: applyCopy.deleted,
          compacted: applyCopy.compacted,
          records_after: applyCopy.records_after,
          projected_records: applyCopy.projected_records,
        },
    "applied.errors empty and records == projected_records",
    "the broker's own state directory is never modified by this check"
  );

  // ---- §5.2 memory --------------------------------------------------------
  // Owner decision A+B+C (2026-12-14): the relative "end <= warmup + 10%" bound is
  // retired. It measures fixed-base amortisation, not retention cost, and it cannot
  // pass at the gate profile while any per-record state exists (budget ≈46 B per
  // retained record at 210k records; the dedup/replay index alone is 230-718 B).
  // The gate is now the absolute cap M5.1 §5.2 already proposed: peak RSS after the
  // warmup boundary — including the midpoint restart's reopen transient — <= 512 MiB.
  const warmupRss = memory?.warmup_rss_bytes ?? null;
  const endRss = memory?.end_rss_bytes ?? null;
  const peakRss = memory?.peak_rss_bytes ?? null;
  const capBytes = THRESHOLDS.rss_absolute_mib * 1024 * 1024;
  check(
    "memory.rss_absolute",
    "peak broker RSS under the absolute cap",
    peakRss !== null && peakRss <= capBytes,
    {
      peak_rss_bytes: peakRss,
      end_rss_bytes: endRss,
      warmup_rss_bytes: warmupRss,
      cap_mib: THRESHOLDS.rss_absolute_mib,
      samples: sampleCount,
    },
    `peak RSS after warmup (reopen transients included) <= ${THRESHOLDS.rss_absolute_mib} MiB`,
    "M5.1 §5.2 absolute cap, approved by the owner on 2026-12-14; the relative +10% row is retired"
  );
  info(
    "memory.rss_end",
    "broker RSS at the end (informational)",
    { end_rss_bytes: endRss, warmup_rss_bytes: warmupRss },
    "no threshold",
    "reported separately from the peak so a transient can be told apart from retained state"
  );
  info(
    "memory.rss_slope",
    "RSS per retained journal record (informational)",
    {
      slope_bytes_per_record: memory?.bytes_per_record_slope ?? null,
      peak_growth_pct: pct(warmupRss === null || peakRss === null || warmupRss === 0 ? null : ((peakRss - warmupRss) / warmupRss) * 100),
    },
    "no threshold",
    "the retention cost of the current design; it is what a bounded-retention profile or a gate re-baseline would price"
  );

  // ---- §5.2 disk ----------------------------------------------------------
  check(
    "disk.reserve",
    "free space kept above the reserve",
    disk?.min_free_bytes !== null &&
      disk?.min_free_bytes !== undefined &&
      disk.min_free_bytes >= disk.reserve_bytes &&
      disk?.over_cap === false,
    {
      initial_free_bytes: disk?.initial_free_bytes ?? null,
      min_free_bytes: disk?.min_free_bytes ?? null,
      reserve_bytes: disk?.reserve_bytes ?? null,
      over_cap: disk?.over_cap ?? null,
    },
    "free space never below the reserve and retention reports over_cap=false",
    "M5.1 §5.2 disk gate"
  );

  // ---- §5.2 restart -------------------------------------------------------
  check(
    "restart.ready",
    "restart-in-place kept every accepted record",
    restart?.ready === true && restart?.ready_ms !== null && restart.ready_ms <= THRESHOLDS.restart_ready_ms,
    {
      ready: restart?.ready ?? null,
      ready_ms: restart?.ready_ms ?? null,
      records_before: restart?.records_before ?? null,
      records_after: restart?.records_after ?? null,
    },
    `ready line within ${THRESHOLDS.restart_ready_ms} ms and no accepted record lost`,
    "stop/start on the same state directory, same journal"
  );

  const failures = gates.filter((gate) => gate.status === GATE_STATUS.FAIL);
  return { gates, failures, status: failures.length === 0 ? "pass" : "fail" };
}
