import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { loadSpec } from "../lib/spec.mjs";
import { canonicalize } from "../lib/canonical-json.mjs";

const specDir = path.resolve(import.meta.dirname, "..", "..", "spec");
const spec = loadSpec(specDir);

test("RFC 8785 vectors in spec/vectors/canonical-json.v0.json", () => {
  for (const c of spec.vectors.canonicalJson.cases) {
    assert.equal(canonicalize(c.value), c.canonical, c.name);
  }
});

test("object keys sorted by UTF-16 code units", () => {
  assert.equal(canonicalize({ b: 1, a: 2, A: 3 }), '{"A":3,"a":2,"b":1}');
});

test("negative zero serializes as 0", () => {
  assert.equal(canonicalize(-0), "0");
});

test("finite number formatting", () => {
  assert.equal(canonicalize(1e30), "1e+30");
  assert.equal(canonicalize(1e-27), "1e-27");
  assert.equal(canonicalize(4.5), "4.5");
});

test("lone surrogate rejected", () => {
  assert.throws(() => canonicalize("\ud800"), /lone surrogate/);
});

test("non-finite rejected", () => {
  assert.throws(() => canonicalize(Number.NaN), /non-finite/);
  assert.throws(() => canonicalize(Number.POSITIVE_INFINITY), /non-finite/);
});

test("cycles rejected", () => {
  const a = {};
  a.self = a;
  assert.throws(() => canonicalize(a), /cycle/);
});
