// Conformance runner: L0 static lint + L1 control checks per implementation.

import fs from "node:fs";
import path from "node:path";
import { lintSpec } from "./spec.mjs";
import { runControlChecks } from "./control-client.mjs";
import { resolveCoreRoot } from "../../lib/layout.mjs";

export function listImpls(repoRoot) {
  const implDir = path.join(resolveCoreRoot(repoRoot), "impl");
  if (!fs.existsSync(implDir)) return [];
  return fs
    .readdirSync(implDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => {
      const file = path.join(implDir, d.name, "mf-impl.json");
      if (!fs.existsSync(file)) return null;
      try {
        return JSON.parse(fs.readFileSync(file, "utf8"));
      } catch (err) {
        return { id: d.name, language: d.name, protocol: "mf/0", status: "broken", run: [], error: err.message };
      }
    })
    .filter(Boolean)
    .sort((a, b) => String(a.id).localeCompare(String(b.id)));
}

export function loadPendingScenarios(repoRoot) {
  const file = path.join(resolveCoreRoot(repoRoot), "conformance", "scenarios", "behavior-pending.v0.json");
  if (!fs.existsSync(file)) return [];
  const doc = JSON.parse(fs.readFileSync(file, "utf8"));
  return Array.isArray(doc.scenarios) ? doc.scenarios : [];
}

function toCase(check, classname) {
  return {
    classname,
    name: check.id,
    status: check.ok ? "pass" : "fail",
    message: check.ok ? "" : check.detail || "failed",
    timeMs: 0,
  };
}

export async function runConformance({
  repoRoot,
  spec,
  implId = "all",
  allowUnavailable = false,
  timeoutMs = 5000,
} = {}) {
  const startedAt = new Date().toISOString();
  const cases = [];
  const transcripts = [];
  const unavailability = [];

  for (const check of lintSpec(spec)) {
    cases.push(toCase(check, "L0-static"));
  }

  const impls = listImpls(repoRoot).filter((impl) => implId === "all" || impl.id === implId);
  if (impls.length === 0) {
    throw new Error(`no implementation matched --impl ${implId}`);
  }

  for (const impl of impls) {
    const result = await runControlChecks(impl, repoRoot, { spec, timeoutMs });
    transcripts.push({ impl: impl.id, ...result });
    if (!result.available) {
      unavailability.push({ impl: impl.id, reason: result.reason });
      cases.push({
        classname: `impl.${impl.id}`,
        name: "control.availability",
        status: "skip",
        message: result.reason,
        timeMs: 0,
      });
      continue;
    }
    if (!result.checks || result.checks.length === 0) {
      cases.push({
        classname: `impl.${impl.id}`,
        name: "control.availability",
        status: "fail",
        message: "control run produced no checks",
        timeMs: 0,
      });
      continue;
    }
    for (const c of result.checks) cases.push(c);
  }

  for (const scenario of loadPendingScenarios(repoRoot)) {
    cases.push({
      classname: scenario.tier ?? "L2",
      name: scenario.id,
      status: "skip",
      message: scenario.reason ?? "pending (L2+ not implemented / toolchain not available)",
      timeMs: 0,
    });
  }

  const passed = cases.filter((c) => c.status === "pass").length;
  const failed = cases.filter((c) => c.status === "fail").length;
  const skipped = cases.filter((c) => c.status === "skip").length;
  const unavailable = unavailability.length;
  const ok = failed === 0 && (unavailable === 0 || allowUnavailable);
  const finishedAt = new Date().toISOString();

  return {
    ok,
    spec: {
      name: "mf/1.0.0",
      protocol: "mf/0",
      frozen: true,
      specDir: path.relative(repoRoot, spec.specDir),
    },
    impls: impls.map((i) => ({ id: i.id, language: i.language, status: i.status })),
    summary: { total: cases.length, passed, failed, skipped, unavailable },
    unavailability,
    cases,
    transcripts,
    startedAt,
    finishedAt,
    allowUnavailable,
  };
}
