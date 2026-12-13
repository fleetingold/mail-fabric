// Evidence writing and the human-readable soak report.
//
// All files land in the evidence directory (outside the repository). The JSON
// report is the authoritative record; report.md is a rendering of the same object
// so the two cannot disagree.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export function writeJson(file, value, mode = 0o644) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const temporary = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temporary, `${JSON.stringify(value, null, 2)}\n`, { encoding: "utf8", mode });
  fs.renameSync(temporary, file);
  return file;
}

export function writeText(file, value, mode = 0o644) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, value, { encoding: "utf8", mode });
  return file;
}

export function sha256File(file) {
  const hash = crypto.createHash("sha256");
  const handle = fs.openSync(file, "r");
  const buffer = Buffer.allocUnsafe(1024 * 1024);
  try {
    for (;;) {
      const read = fs.readSync(handle, buffer, 0, buffer.length, null);
      if (read === 0) break;
      hash.update(buffer.subarray(0, read));
    }
  } finally {
    fs.closeSync(handle);
  }
  return hash.digest("hex");
}

export function listFiles(dir) {
  const files = [];
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else files.push(full);
    }
  };
  if (fs.existsSync(dir)) walk(dir);
  return files;
}

export function writeManifest(dir, { runId, generatedAt, notes = [] } = {}) {
  const files = listFiles(dir).filter((file) => path.basename(file) !== "MANIFEST.md");
  const lines = [
    `# Soak evidence manifest — ${runId ?? path.basename(dir)}`,
    "",
    `- generated: ${generatedAt ?? new Date().toISOString()}`,
    `- directory: \`${dir}\``,
    `- files: ${files.length}`,
    "",
    "| File | Bytes | SHA256 |",
    "|---|---:|---|",
  ];
  let total = 0;
  for (const file of files) {
    const stat = fs.statSync(file);
    total += stat.size;
    lines.push(`| \`${path.relative(dir, file).split(path.sep).join("/")}\` | ${stat.size} | \`${sha256File(file)}\` |`);
  }
  lines.push("", `Total: ${total} bytes across ${files.length} files.`, "");
  for (const note of notes) lines.push(`- ${note}`);
  if (notes.length > 0) lines.push("");
  const manifestPath = path.join(dir, "MANIFEST.md");
  writeText(manifestPath, `${lines.join("\n")}\n`);
  return { path: manifestPath, files: files.length, bytes: total };
}

// ---------------------------------------------------------------- formatting

export function formatBytes(bytes) {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return "n/a";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let value = bytes;
  let unit = 0;
  while (Math.abs(value) >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}

function num(value, digits = 1) {
  return value === null || value === undefined || !Number.isFinite(Number(value)) ? "n/a" : Number(value).toFixed(digits);
}

function ms(value) {
  return value === null || value === undefined || !Number.isFinite(Number(value)) ? "n/a" : `${Number(value).toFixed(2)} ms`;
}

function seconds(value) {
  if (value === null || value === undefined || !Number.isFinite(Number(value))) return "n/a";
  const total = Number(value);
  if (total < 120) return `${total.toFixed(1)} s`;
  const minutes = Math.floor(total / 60);
  return `${minutes} min ${(total - minutes * 60).toFixed(0)} s`;
}

function escapeCell(value) {
  if (value === null || value === undefined) return "n/a";
  if (typeof value === "object") return `\`${JSON.stringify(value)}\``;
  return String(value).replace(/\|/g, "\\|");
}

function gateBadge(status) {
  if (status === "pass") return "PASS";
  if (status === "fail") return "**FAIL**";
  return "info";
}

function observedText(value) {
  if (value === null || value === undefined) return "not measured";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return value;
  const parts = [];
  for (const [key, inner] of Object.entries(value)) {
    if (inner === null || inner === undefined) parts.push(`${key}=n/a`);
    else if (typeof inner === "object") parts.push(`${key}=${JSON.stringify(inner)}`);
    else parts.push(`${key}=${inner}`);
  }
  return parts.join("; ");
}

// ---------------------------------------------------------------- report

export function renderMarkdown(result) {
  const { profile, environment, load, latency, journal, restart, maintenance, memory, disk } = result;
  const finalReopen = result.final_reopen ?? result.finalReopen ?? null;
  const lines = [];
  lines.push(`# Soak report — ${result.run_id}`);
  lines.push("");
  lines.push(`- **Status**: ${result.status === "pass" ? "PASS" : `**${String(result.status).toUpperCase()}**`}`);
  lines.push(`- **Measured window**: ${result.windows?.measured?.from ?? "n/a"} → ${result.windows?.measured?.to ?? "n/a"}`);
  lines.push(`- **Started / finished**: ${result.started_at} → ${result.finished_at}`);
  lines.push(`- **Realm**: \`${profile.realm}\` (loopback test realm, synthetic keys only)`);
  lines.push(`- **Base commit**: \`${environment?.git?.commit ?? "unknown"}\` on \`${environment?.git?.branch ?? "unknown"}\``);
  lines.push(`- **Host**: ${environment?.host} · ${environment?.platform}/${environment?.arch} · ${environment?.cpu} · ${environment?.cpu_count} logical CPUs · ${environment?.total_mem_gb} GiB RAM · Node ${environment?.node}`);
  lines.push(`- **Evidence**: \`${result.evidence_dir}\``);
  if (result.label) lines.push(`- **Label**: ${result.label}`);
  lines.push("");

  if (result.failures?.length > 0) {
    lines.push("## Failures");
    lines.push("");
    for (const failure of result.failures) {
      lines.push(`- **${failure.id}** — ${failure.title}: ${observedText(failure.observed)} (threshold: ${observedText(failure.threshold)})`);
      if (failure.note) lines.push(`  - ${failure.note}`);
    }
    lines.push("");
  }

  lines.push("## Gates (M5.1 §5.2 + runner validity)");
  lines.push("");
  lines.push("| Gate | Status | Observed | Threshold |");
  lines.push("|---|---|---|---|");
  for (const gate of result.gates ?? []) {
    lines.push(`| ${gate.id}<br>${escapeCell(gate.title)} | ${gateBadge(gate.status)} | ${escapeCell(observedText(gate.observed))} | ${escapeCell(observedText(gate.threshold))} |`);
  }
  lines.push("");
  lines.push("`info` rows are recorded but never decide the result; M5.1 requires owner approval before the absolute RSS cap becomes a gate.");
  lines.push("");

  lines.push("## Profile");
  lines.push("");
  lines.push("| Parameter | Value |");
  lines.push("|---|---|");
  lines.push(`| Warmup | ${profile.warmup_minutes} min |`);
  lines.push(`| Measured duration | ${num(profile.duration_minutes, 3)} min |`);
  lines.push(`| Offered rate | ${profile.rate_per_s} msg/s (fixed, client-paced) |`);
  lines.push(`| Connections | ${profile.connections} mTLS sockets |`);
  lines.push(`| Body | ${profile.body_bytes} B (record model ${profile.bytes_per_record_model} B) |`);
  lines.push(`| Sampling | every ${profile.sample_ms} ms |`);
  lines.push(`| Restart | ${profile.restart}${profile.restart_at_ms === null ? "" : ` at +${seconds(profile.restart_at_ms / 1000)} of load`} |`);
  lines.push(`| Planned messages | ${profile.planned_messages} |`);
  lines.push(`| Journal policy | segment ${formatBytes(profile.segment_max_bytes)}, cap ${formatBytes(profile.journal_cap_bytes)}, max_age 1 day, apply_on_open=false |`);
  lines.push(`| Disk preflight | ${formatBytes(profile.disk_required_bytes)} free required, ${formatBytes(profile.disk_reserve_bytes)} reserve |`);
  lines.push("");

  lines.push("## Load");
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("|---|---|");
  lines.push(`| Planned / sent / skipped | ${profile.planned_messages} / ${load.sent} / ${load.skipped} |`);
  lines.push(`| Accepted (unique records) | ${load.accepted} |`);
  lines.push(`| Duplicate acks | ${load.duplicate} (restart dedup retry: ${restart?.dedup?.state ?? "n/a"}) |`);
  lines.push(`| Rejected acks | ${load.rejected}${load.by_code && Object.keys(load.by_code).length > 0 ? ` (${JSON.stringify(load.by_code)})` : ""} |`);
  lines.push(`| Transport errors | ${load.errors?.total ?? 0} (unexpected ${load.errors?.unexpected?.length ?? 0}, retryable ${load.errors?.retryable ?? 0}) |`);
  lines.push(`| Achieved rate (measured window) | ${num(load.achieved_rate_per_s, 2)} msg/s |`);
  lines.push(`| Dispatch lateness p95 / max | ${ms(load.dispatch?.p95_ms)} / ${ms(load.dispatch?.max_ms)} |`);
  lines.push("");

  lines.push("## Latency (client-observed ack)");
  lines.push("");
  lines.push("| Window | n | mean | p50 | p95 | p99 | max |");
  lines.push("|---|---:|---:|---:|---:|---:|---:|");
  for (const [name, summary] of [
    ["all", latency?.all],
    ["warmup", latency?.warmup],
    ["measured", latency?.measured],
  ]) {
    if (!summary) continue;
    lines.push(`| ${name} | ${summary.n} | ${ms(summary.mean_ms)} | ${ms(summary.p50_ms)} | ${ms(summary.p95_ms)} | ${ms(summary.p99_ms)} | ${ms(summary.max_ms)} |`);
  }
  lines.push("");
  lines.push("Gates use the measured window only (after warmup); the restart probe messages are excluded.");
  lines.push("");

  lines.push("## Journal");
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("|---|---|");
  lines.push(`| Records at end | ${journal?.end?.records ?? "n/a"} (segments ${journal?.end?.segments ?? "n/a"}) |`);
  lines.push(`| Bytes at end | ${formatBytes(journal?.end?.bytes)} |`);
  lines.push(`| Observed bytes/record | ${num(journal?.observed?.bytes_per_record, 1)} |`);
  lines.push(`| Model bytes/record | ${profile.bytes_per_record_model} (delta ${num(journal?.observed?.delta_pct, 2)}%) |`);
  lines.push(`| Reopen records | ${finalReopen?.records ?? "n/a"} |`);
  lines.push(`| truncated_bytes | ${journal?.truncated_bytes ?? "n/a"} |`);
  lines.push(`| rotation_error | ${journal?.rotation_error === null ? "null" : JSON.stringify(journal?.rotation_error)} |`);
  lines.push("");

  lines.push("## Restart");
  lines.push("");
  if (!restart || restart.enabled !== true) {
    lines.push("Not run (`--restart off`).");
  } else {
    lines.push("| Metric | Value |");
    lines.push("|---|---|");
    lines.push(`| Stop / start / ready | ${ms(restart.stop_ms)} / ${ms(restart.start_ms)} / ${ms(restart.ready_ms)} |`);
    lines.push(`| Records before stop | ${restart.records_before ?? "n/a"} |`);
    lines.push(`| Records after reopen | ${restart.records_after ?? "n/a"} |`);
    lines.push(`| Dedup retry | ${restart.dedup?.state ?? "n/a"}${restart.dedup?.code ? ` (${restart.dedup.code})` : ""} |`);
    lines.push(`| Journal unchanged by retry | ${restart.dedup?.journal_unchanged === true ? "yes" : "no"} |`);
    lines.push(`| Fresh probe after restart | ${restart.dedup?.probe?.state ?? "n/a"} |`);
    lines.push(`| Pause (pacer) | ${seconds(restart.pause_ms / 1000)} |`);
  }
  lines.push("");

  lines.push("## Maintenance");
  lines.push("");
  lines.push("| Step | Result |");
  lines.push("|---|---|");
  lines.push(`| Pre dry-run | ${maintenance?.pre?.ok === true ? "ok" : "FAIL"} · exit ${maintenance?.pre?.exit_code ?? "n/a"} · changes ${maintenance?.pre?.changes?.length ?? "n/a"} · plan deletes ${maintenance?.pre?.plan?.deletes ?? "n/a"} |`);
  lines.push(`| Post dry-run | ${maintenance?.post?.ok === true ? "ok" : "FAIL"} · exit ${maintenance?.post?.exit_code ?? "n/a"} · changes ${maintenance?.post?.changes?.length ?? "n/a"} · plan deletes ${maintenance?.post?.plan?.deletes ?? "n/a"} · over_cap ${maintenance?.post?.plan?.over_cap ?? "n/a"} |`);
  if (maintenance?.apply_copy) {
    lines.push(`| Apply on copy | ${maintenance.apply_copy.ok === true ? "ok" : "FAIL"} · policy \`${maintenance.apply_copy.policy}\` · deleted ${maintenance.apply_copy.deleted} · compacted ${maintenance.apply_copy.compacted} · records ${maintenance.apply_copy.records_after} vs projected ${maintenance.apply_copy.projected_records} |`);
  }
  lines.push("");

  lines.push("## Memory and CPU (broker process)");
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("|---|---|");
  lines.push(`| Samples | ${memory?.samples ?? 0} |`);
  lines.push(`| RSS after warmup | ${formatBytes(memory?.warmup_rss_bytes)} |`);
  lines.push(`| RSS at end | ${formatBytes(memory?.end_rss_bytes)} |`);
  lines.push(`| RSS peak | ${formatBytes(memory?.peak_rss_bytes)} |`);
  lines.push(`| RSS growth (end vs warmup) | ${num(memory?.growth_pct, 2)}% |`);
  lines.push(`| RSS growth (peak vs warmup) | ${num(memory?.peak_growth_pct, 2)}% |`);
  lines.push(`| RSS slope vs journal records | ${num(memory?.bytes_per_record_slope, 0)} B/record |`);
  lines.push(`| CPU seconds (total) | ${num(memory?.cpu_seconds, 1)} |`);
  lines.push(`| CPU % of one core (avg / peak) | ${num(memory?.cpu_pct_avg, 1)}% / ${num(memory?.cpu_pct_peak, 1)}% |`);
  lines.push("");

  lines.push("## Disk");
  lines.push("");
  lines.push("| Metric | Value |");
  lines.push("|---|---|");
  lines.push(`| Free at start | ${formatBytes(disk?.initial_free_bytes)} |`);
  lines.push(`| Free minimum | ${formatBytes(disk?.min_free_bytes)} |`);
  lines.push(`| Reserve | ${formatBytes(disk?.reserve_bytes)} |`);
  lines.push(`| over_cap | ${disk?.over_cap === null || disk?.over_cap === undefined ? "n/a" : String(disk.over_cap)} |`);
  lines.push("");

  if (result.errors?.length > 0) {
    lines.push("## Errors");
    lines.push("");
    lines.push("| At | Code | Message |");
    lines.push("|---|---|---|");
    for (const error of result.errors.slice(0, 50)) {
      lines.push(`| ${error.at} | ${error.code ?? "n/a"} | ${escapeCell(String(error.message ?? "").slice(0, 200))} |`);
    }
    if (result.errors.length > 50) lines.push(`| … | | ${result.errors.length - 50} more in errors.json |`);
    lines.push("");
  }

  lines.push("## Timeline");
  lines.push("");
  lines.push("| At | Event | Detail |");
  lines.push("|---|---|---|");
  for (const event of result.timeline ?? []) {
    lines.push(`| ${event.at} | ${event.event} | ${escapeCell(observedText(event.detail))} |`);
  }
  lines.push("");

  lines.push("## Non-claims");
  lines.push("");
  for (const line of result.limits ?? []) lines.push(`- ${line}`);
  lines.push("");

  lines.push("## Evidence files");
  lines.push("");
  lines.push("| File | Bytes | SHA256 |");
  lines.push("|---|---:|---|");
  for (const file of result.evidence_files ?? []) {
    lines.push(`| \`${file.name}\` | ${file.bytes} | \`${file.sha256}\` |`);
  }
  lines.push("");
  lines.push("Rollback: stop any running broker with `node scripts/soak/soak.mjs stop --root <root>`; the repository change is the local branch/worktree only. Deleting the run directory or the evidence directory is an explicit owner action, not part of the runner.");
  lines.push("");
  return `${lines.join("\n")}\n`;
}
