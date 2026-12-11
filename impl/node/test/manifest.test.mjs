import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { loadSpec } from "../../../conformance/lib/spec.mjs";
import { getManifest } from "../src/manifest.mjs";

const specDir = path.resolve(import.meta.dirname, "..", "..", "..", "spec");

test("node manifest matches the schema", () => {
  const spec = loadSpec(specDir);
  const manifest = getManifest();
  const result = spec.schemaValidator.validate("manifest.v0.schema.json", manifest);
  assert.equal(result.valid, true, JSON.stringify(result.errors));
  assert.equal(manifest.protocol, "mf/0");
  assert.equal(manifest.impl.id, "node");
  assert.equal(manifest.impl.status, "skeleton");
  assert.ok(manifest.capabilities.includes("boundary-guard"));
  assert.deepEqual(manifest.conformance.tiers, ["L0-static", "L1-control"]);
});
