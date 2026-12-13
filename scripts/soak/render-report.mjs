#!/usr/bin/env node
// Re-render report.md (and refresh MANIFEST.md) from an existing report.json.
//
// The JSON report is the authoritative record; the Markdown is a rendering of it.
// This command exists so a renderer fix can be applied to an existing evidence
// directory without touching the evidence itself: report.json is hashed before and
// after, and the command refuses to continue if it changed.
//
// Usage:
//   node scripts/soak/render-report.mjs <evidence-dir>
//   node scripts/soak/render-report.mjs --report <evidence-dir>/report.json
//
// It writes <evidence-dir>/report.md, <evidence-dir>/RENDER-NOTE.md and refreshes
// <evidence-dir>/MANIFEST.md. Nothing else in the directory is written or removed.

import fs from "node:fs";
import path from "node:path";
import { renderMarkdown, sha256File, writeManifest, writeText } from "./report.mjs";

function usage(message) {
  if (message) process.stderr.write(`${message}\n`);
  process.stderr.write("usage: node scripts/soak/render-report.mjs <evidence-dir> | --report <report.json>\n");
  return 2;
}

function main(argv) {
  let reportFile = null;
  if (argv.length === 2 && argv[0] === "--report") reportFile = path.resolve(argv[1]);
  else if (argv.length === 1 && !argv[0].startsWith("--")) reportFile = path.join(path.resolve(argv[0]), "report.json");
  else return usage("expected an evidence directory or --report <report.json>");

  if (!fs.existsSync(reportFile)) return usage(`no report.json at ${reportFile}`);
  const before = sha256File(reportFile);
  const report = JSON.parse(fs.readFileSync(reportFile, "utf8"));
  if (report.schema !== "mf-soak-report/1") return usage(`unexpected report schema: ${report.schema}`);

  const dir = path.dirname(reportFile);
  writeText(path.join(dir, "report.md"), renderMarkdown(report));
  writeText(
    path.join(dir, "RENDER-NOTE.md"),
    [
      `# Render note — ${report.run_id}`,
      "",
      `- re-rendered: ${new Date().toISOString()}`,
      `- report.json sha256: \`${before}\` (unchanged before and after this command)`,
      `- rendered by: \`scripts/soak/render-report.mjs\``,
      "",
      "report.md is a rendering of report.json; the JSON, the raw samples and the raw ack",
      "arrays are the evidence and were not modified by this command. MANIFEST.md was",
      "refreshed afterwards so its hashes match the files on disk.",
      "",
    ].join("\n")
  );
  const manifest = writeManifest(dir, {
    runId: report.run_id,
    generatedAt: new Date().toISOString(),
    notes: [
      "MANIFEST.md is refreshed after a re-render; report.json and the raw samples are unchanged.",
      `report.json sha256 before and after the render: ${before}`,
    ],
  });
  const after = sha256File(reportFile);
  if (after !== before) {
    process.stderr.write(`refusing: report.json changed during the render (${before} -> ${after})\n`);
    return 1;
  }
  process.stdout.write(`${JSON.stringify({ ok: true, run_id: report.run_id, report_json_sha256: after, manifest }, null, 2)}\n`);
  return 0;
}

process.exitCode = main(process.argv.slice(2));
