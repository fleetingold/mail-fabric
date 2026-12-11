import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { loadSpec, lintSpec, summarizeChecks } from "../lib/spec.mjs";

const specDir = path.resolve(import.meta.dirname, "..", "..", "spec");

test("L0 static lint is green", () => {
  const spec = loadSpec(specDir);
  const checks = lintSpec(spec);
  const summary = summarizeChecks(checks);
  const failures = summary.failures.map((f) => `${f.id}: ${f.detail}`).join("\n");
  assert.equal(summary.ok, true, failures);
  assert.ok(summary.total >= 100, `expected a meaningful lint set, got ${summary.total}`);
});
