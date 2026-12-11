// Minimal JUnit XML writer for conformance reports.

import fs from "node:fs";
import path from "node:path";

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function seconds(ms) {
  return (Math.max(0, ms) / 1000).toFixed(3);
}

export function junitXml({ suiteName = "mf-conformance", cases = [], timestamp = new Date().toISOString() }) {
  const failures = cases.filter((c) => c.status === "fail").length;
  const skipped = cases.filter((c) => c.status === "skip").length;
  const lines = [];
  lines.push('<?xml version="1.0" encoding="UTF-8"?>');
  lines.push(
    `<testsuite name="${esc(suiteName)}" tests="${cases.length}" failures="${failures}" errors="0" skipped="${skipped}" timestamp="${esc(timestamp)}">`
  );
  for (const c of cases) {
    const cls = esc(c.classname ?? "mf");
    const name = esc(c.name ?? "unnamed");
    const time = seconds(c.timeMs ?? 0);
    if (c.status === "fail") {
      lines.push(`  <testcase classname="${cls}" name="${name}" time="${time}">`);
      lines.push(`    <failure message="${esc(c.message ?? "failed")}">${esc(c.message ?? "")}</failure>`);
      lines.push("  </testcase>");
    } else if (c.status === "skip") {
      lines.push(`  <testcase classname="${cls}" name="${name}" time="${time}">`);
      lines.push(`    <skipped message="${esc(c.message ?? "skipped")}"/>`);
      lines.push("  </testcase>");
    } else {
      lines.push(`  <testcase classname="${cls}" name="${name}" time="${time}"/>`);
    }
  }
  lines.push("</testsuite>");
  return `${lines.join("\n")}\n`;
}

export function writeJUnit(file, report) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  fs.writeFileSync(path.resolve(file), junitXml(report), "utf8");
}
