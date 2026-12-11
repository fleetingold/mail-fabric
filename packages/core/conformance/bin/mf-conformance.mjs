#!/usr/bin/env node
// mf-conformance CLI: static spec lint and the language-neutral control runner.
//
// Usage:
//   mf-conformance lint [--spec <dir>] [--json <file>] [--junit <file>]
//   mf-conformance run --impl <id|all> [--allow-unavailable] [--timeout <ms>]
//                      [--json <file>] [--junit <file>] [--evidence <dir>]
//   mf-conformance list

import fs from "node:fs";
import path from "node:path";
import { loadSpec, lintSpec, summarizeChecks } from "../lib/spec.mjs";
import { listImpls, runConformance } from "../lib/runner.mjs";
import { junitXml } from "../lib/junit.mjs";
import { resolveImplCommand } from "../lib/control-client.mjs";
import { REPO_ROOT, SPEC_DIR } from "../../lib/layout.mjs";

// Repository root (owns spec/ and adapters/). The runner resolves the nested
// packages/core/impl tree itself; the frozen spec stays at the repo root.
const repoRoot = REPO_ROOT;
const argv = process.argv.slice(2);

function usage(code = 3) {
  console.error(`mf-conformance (mf/1.0.0 frozen; L0/L1 bootstrap)
  lint  [--spec <dir>] [--json <file>] [--junit <file>]
  run   --impl <id|all> [--allow-unavailable] [--timeout <ms>]
        [--json <file>] [--junit <file>] [--evidence <dir>]
  list`);
  process.exit(code);
}

function parseOptions(args) {
  const opts = { impl: "all", allowUnavailable: false, timeoutMs: 5000 };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--spec") opts.specDir = args[++i];
    else if (a === "--json") opts.json = args[++i];
    else if (a === "--junit") opts.junit = args[++i];
    else if (a === "--evidence") opts.evidence = args[++i];
    else if (a === "--impl") opts.impl = args[++i];
    else if (a === "--timeout") opts.timeoutMs = Number(args[++i]);
    else if (a === "--allow-unavailable") opts.allowUnavailable = true;
    else if (a === "--help" || a === "-h") usage(0);
    else throw new Error(`unknown option: ${a}`);
  }
  if (!Number.isFinite(opts.timeoutMs) || opts.timeoutMs <= 0) {
    throw new Error("--timeout must be a positive number");
  }
  return opts;
}

function writeFile(file, text) {
  const resolved = path.resolve(file);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, text, "utf8");
}

function printLint(summary) {
  console.log(`L0 static: ${summary.passed}/${summary.total} passed, ${summary.failed} failed`);
  for (const f of summary.failures) {
    console.log(`  FAIL ${f.id}: ${f.detail}`);
  }
  console.log(summary.ok ? "RESULT: PASS" : "RESULT: FAIL");
}

function lintCases(checks) {
  return checks.map((c) => ({
    classname: "L0-static",
    name: c.id,
    status: c.ok ? "pass" : "fail",
    message: c.ok ? "" : c.detail,
    timeMs: 0,
  }));
}

function writeEvidence(dir, report, junit, command) {
  const resolved = path.resolve(dir);
  fs.mkdirSync(resolved, { recursive: true });
  fs.writeFileSync(path.join(resolved, "run.json"), `${JSON.stringify(report, null, 2)}\n`, "utf8");
  fs.writeFileSync(path.join(resolved, "junit.xml"), junit, "utf8");
  const transcript = (report.transcripts ?? [])
    .map((t) => {
      const lines = [`### impl ${t.impl} (available=${t.available})`];
      if (t.reason) lines.push(`reason: ${t.reason}`);
      for (const ev of t.transcript ?? []) {
        lines.push(`${ev.at} ${ev.dir}: ${ev.text}`);
      }
      if (t.stderr) lines.push(`stderr:\n${t.stderr}`);
      return lines.join("\n");
    })
    .join("\n\n");
  fs.writeFileSync(path.join(resolved, "transcript.log"), transcript + "\n", "utf8");
  fs.writeFileSync(
    path.join(resolved, "command.json"),
    `${JSON.stringify({ command, cwd: process.cwd(), startedAt: report.startedAt, finishedAt: report.finishedAt }, null, 2)}\n`,
    "utf8"
  );
}

async function main() {
  const cmd = argv[0];
  if (!cmd || cmd === "--help" || cmd === "-h") usage(cmd ? 0 : 3);
  const opts = parseOptions(argv.slice(1));

  if (cmd === "list") {
    for (const impl of listImpls(repoRoot)) {
      const resolved = resolveImplCommand(impl, repoRoot);
      console.log(`${impl.id}\t${impl.language}\t${impl.status}\t${resolved.available ? "available" : `unavailable: ${resolved.reason}`}`);
    }
    return 0;
  }

  const specDir = path.resolve(opts.specDir ?? SPEC_DIR);
  const spec = loadSpec(specDir);

  if (cmd === "lint") {
    const checks = lintSpec(spec);
    const summary = summarizeChecks(checks);
    const cases = lintCases(checks);
    if (opts.json) writeFile(opts.json, `${JSON.stringify({ ok: summary.ok, summary, checks }, null, 2)}\n`);
    if (opts.junit) writeFile(opts.junit, junitXml({ suiteName: "mf-conformance-L0", cases }));
    printLint(summary);
    return summary.ok ? 0 : 2;
  }

  if (cmd === "run") {
    const report = await runConformance({
      repoRoot,
      spec,
      implId: opts.impl,
      allowUnavailable: opts.allowUnavailable,
      timeoutMs: opts.timeoutMs,
    });
    const junit = junitXml({ suiteName: "mf-conformance", cases: report.cases, timestamp: report.startedAt });
    if (opts.json) writeFile(opts.json, `${JSON.stringify(report, null, 2)}\n`);
    if (opts.junit) writeFile(opts.junit, junit);
    if (opts.evidence) writeEvidence(opts.evidence, report, junit, ["mf-conformance", ...argv]);

    console.log(`spec ${report.spec.name} (protocol ${report.spec.protocol}, frozen=${report.spec.frozen})`);
    for (const impl of report.impls) console.log(`impl ${impl.id} (${impl.language}): ${impl.status}`);
    console.log(
      `checks: ${report.summary.passed} passed, ${report.summary.failed} failed, ${report.summary.skipped} skipped, ${report.summary.unavailable} unavailable`
    );
    for (const u of report.unavailability) console.log(`  UNAVAILABLE ${u.impl}: ${u.reason}`);
    for (const c of report.cases.filter((x) => x.status === "fail")) {
      console.log(`  FAIL ${c.classname}/${c.name}: ${c.message}`);
    }
    const pending = report.cases.filter((x) => x.status === "skip" && !x.name.startsWith("control.availability"));
    if (pending.length) console.log(`  pending/skipped: ${pending.length} (see JUnit)`);
    console.log(report.ok ? "RESULT: PASS" : "RESULT: FAIL");
    return report.ok ? 0 : 2;
  }

  usage(3);
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    console.error(`mf-conformance: ${err.stack ?? err.message}`);
    process.exitCode = 3;
  }
);
