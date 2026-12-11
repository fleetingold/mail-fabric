import test from "node:test";
import assert from "node:assert/strict";
import { loadSpec } from "../../../conformance/lib/spec.mjs";
import { getManifest } from "../src/manifest.mjs";
import { SPEC_DIR } from "../../../lib/layout.mjs";

const specDir = SPEC_DIR;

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
