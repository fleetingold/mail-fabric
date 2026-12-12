import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { SchemaValidator } from "../lib/schema-validator.mjs";
import { SPEC_DIR } from "../../lib/layout.mjs";

const schemaDir = path.join(SPEC_DIR, "schemas");
const validator = new SchemaValidator(schemaDir);

const manifest = {
  protocol: "mf/0",
  impl: { id: "node", language: "node", version: "0.1.0-alpha.1", status: "skeleton", build: "none" },
  capabilities: ["boundary-guard"],
  conformance: { control: 0, tiers: ["L0-static"], pending: ["L2-behavior"] },
  limits: { max_frame_bytes: 1048576, max_body_bytes: 65536 },
};

test("valid manifest passes", () => {
  const result = validator.validate("manifest.v0.schema.json", manifest);
  assert.equal(result.valid, true, JSON.stringify(result.errors));
});

test("extra manifest property fails", () => {
  const result = validator.validate("manifest.v0.schema.json", { ...manifest, extra: true });
  assert.equal(result.valid, false);
  assert.equal(result.errors[0].keyword, "additionalProperties");
});

test("required field path is reported", () => {
  const broken = structuredClone(manifest);
  delete broken.limits;
  const result = validator.validate("manifest.v0.schema.json", broken);
  assert.equal(result.valid, false);
  assert.ok(result.errors.some((e) => e.path === "/limits" && e.keyword === "required"));
});

test("cross-file receipt schema ref resolves", () => {
  // A receipt-shaped object is invalid here (missing envelope fields) but the
  // point is that the cross-file $ref loads and validates rather than throwing.
  const result = validator.validate("receipt.v0.schema.json", {});
  assert.equal(result.valid, false);
  assert.ok(result.errors.length > 0);
});
