import test from "node:test";
import assert from "node:assert/strict";
import { policyInfo, POLICY_VERSION, POLICY_CAPABILITY } from "../src/policy.mjs";

test("policy info reports policy/1 observe layer and deferred grant", () => {
  const info = policyInfo();
  assert.equal(info.v, POLICY_VERSION);
  assert.equal(info.capability, POLICY_CAPABILITY);
  assert.deepEqual(info.modes, ["off", "observe", "enforce"]);
  assert.equal(info.grant, "NOT_IMPLEMENTED");
});
