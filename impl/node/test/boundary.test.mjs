import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { loadSpec } from "../../../conformance/lib/spec.mjs";
import { checkBoundary } from "../src/boundary.mjs";

const specDir = path.resolve(import.meta.dirname, "..", "..", "..", "spec");
const spec = loadSpec(specDir);

test("boundary vectors: valid configs pass", () => {
  for (const c of spec.vectors.boundary.cases.filter((x) => x.expect.ok)) {
    const result = checkBoundary(c.config);
    assert.equal(result.error, undefined, c.name);
    assert.equal(result.ok, true, `${c.name}: ${JSON.stringify(result.violations)}`);
    assert.deepEqual(result.violations, [], c.name);
  }
});

test("boundary vectors: policy violations hit the expected rule", () => {
  for (const c of spec.vectors.boundary.cases.filter((x) => !x.expect.ok)) {
    const result = checkBoundary(c.config);
    assert.equal(result.error, undefined, c.name);
    assert.equal(result.ok, false, c.name);
    assert.ok(
      result.violations.some((v) => v.rule === c.expect.rule && v.code === c.expect.code),
      `${c.name}: ${JSON.stringify(result.violations)}`
    );
  }
});

test("boundary vectors: schema-invalid configs are E_PROTO", () => {
  for (const c of spec.vectors.boundary.schema_cases) {
    const result = checkBoundary(c.config);
    assert.ok(result.error, c.name);
    assert.equal(result.error.code, "E_PROTO", c.name);
  }
});
