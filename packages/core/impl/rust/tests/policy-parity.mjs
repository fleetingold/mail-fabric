#!/usr/bin/env node
// Node↔Rust policy/1 observe fixture parity.
//
// `packages/core/conformance/policy-parity/vectors.json` is generated from the
// Node evaluator and already consumed by the Go parity test. The Rust observe
// slice implements off/observe (enforce is rejected at the control edge), so
// this script compares the Rust `l2.policy.evaluate` result with the live Node
// evaluator for exactly the vectors whose mode is off/observe, and also checks
// them against the committed expected fields.
//
// Usage:
//   node packages/core/impl/rust/tests/policy-parity.mjs
//   MF_RUST_BIN=target/debug/mf-broker(.exe) node ...   # alternate binary
//
// Fixtures are literal; no DSH/mailbox/production state is read.

import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import assert from "node:assert/strict";

import { evaluatePolicy } from "../../node/src/policy.mjs";

const rustDir = path.resolve(import.meta.dirname, "..");
const coreRoot = path.resolve(rustDir, "..", "..");
const vectorsPath = path.join(coreRoot, "conformance", "policy-parity", "vectors.json");
const defaultBin = path.join(
  rustDir,
  "target",
  "release",
  process.platform === "win32" ? "mf-broker.exe" : "mf-broker",
);
const bin = process.env.MF_RUST_BIN ? path.resolve(process.env.MF_RUST_BIN) : defaultBin;
const modes = new Set(["off", "observe"]);

function normalize(value) {
  return JSON.parse(JSON.stringify(value));
}

function comparable(decision) {
  return normalize({
    policy: decision.policy,
    mode: decision.mode,
    decision: decision.decision,
    allowed: decision.allowed,
    code: decision.code,
    retryable: decision.retryable,
    reason: decision.detail?.reason ?? null,
    checks: decision.checks,
    audit_kinds: (decision.audit ?? []).map((entry) => entry.kind),
  });
}

function expectedFields(expected) {
  return normalize({
    decision: expected.decision,
    allowed: expected.allowed,
    code: expected.code,
    retryable: expected.retryable,
    reason: expected.reason ?? null,
    checks: expected.checks,
    audit_kinds: expected.audit_kinds ?? [],
  });
}

function startControl() {
  const child = spawn(bin, ["conformance"], {
    cwd: rustDir,
    stdio: ["pipe", "pipe", "inherit"],
  });
  const pending = new Map();
  let nextId = 1;
  let buffer = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buffer += chunk;
    let newline = buffer.indexOf("\n");
    while (newline >= 0) {
      const line = buffer.slice(0, newline).trim();
      buffer = buffer.slice(newline + 1);
      if (line) {
        const message = JSON.parse(line);
        const resolve = pending.get(message.id);
        if (resolve) {
          pending.delete(message.id);
          resolve(message);
        }
      }
      newline = buffer.indexOf("\n");
    }
  });
  child.on("exit", (code) => {
    for (const [id, reject] of pending) {
      pending.delete(id);
      reject(new Error(`mf-broker exited (${code}) before answering request ${id}`));
    }
  });
  function request(op, payload) {
    const id = nextId++;
    const message = { id, op };
    if (payload !== undefined) message.payload = payload;
    return new Promise((resolve, reject) => {
      pending.set(id, resolve);
      child.stdin.write(`${JSON.stringify(message)}\n`);
    });
  }
  async function close() {
    await request("shutdown");
    child.stdin.end();
    await new Promise((resolve) => child.once("exit", resolve));
  }
  return { request, close };
}

const document = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
const vectors = document.vectors.filter((vector) => modes.has(vector.context.mode));
assert(vectors.length > 0, "no off/observe vectors found");
assert(fs.existsSync(bin), `Rust binary not found: ${bin} (build with cargo build --release)`);

const control = startControl();
let compared = 0;
let mismatches = 0;
try {
  const info = await control.request("l2.policy.info");
  assert.equal(info.ok, true, `l2.policy.info failed: ${JSON.stringify(info)}`);
  assert.equal(info.result.v, 1);
  assert.equal(info.result.capability, "policy/1");
  assert.equal(info.result.default_mode, "observe");
  assert.equal(info.result.enforce, "NOT_IMPLEMENTED");

  for (const vector of vectors) {
    const nodeDecision = evaluatePolicy(vector.envelope, vector.context);
    const expected = expectedFields(vector.expected);
    const nodeComparable = comparable(nodeDecision);
    const nodeFields = Object.fromEntries(
      Object.keys(expected).map((key) => [key, nodeComparable[key]]),
    );
    assert.deepEqual(nodeFields, expected, `Node reference drift for ${vector.name}`);

    const response = await control.request("l2.policy.evaluate", {
      envelope: vector.envelope,
      context: vector.context,
    });
    assert.equal(
      response.ok,
      true,
      `Rust control error for ${vector.name}: ${JSON.stringify(response)}`,
    );
    const rustFields = comparable(response.result);
    const rustFixtureFields = Object.fromEntries(
      Object.keys(expected).map((key) => [key, rustFields[key]]),
    );
    try {
      assert.deepEqual(rustFields, nodeComparable, `Node↔Rust mismatch for ${vector.name}`);
      assert.deepEqual(rustFixtureFields, expected, `Rust↔fixture mismatch for ${vector.name}`);
      compared += 1;
      process.stderr.write(`policy-parity: ok ${vector.name}\n`);
    } catch (err) {
      mismatches += 1;
      process.stderr.write(`policy-parity: FAIL ${vector.name}: ${err.message}\n`);
    }
  }
} finally {
  await control.close();
}

if (mismatches > 0) {
  console.error(`policy-parity: ${compared} compared, ${mismatches} mismatches`);
  process.exit(1);
}
console.log(
  `policy-parity: ${compared} off/observe cases (Node reference ↔ Rust l2.policy.evaluate), mismatches: 0`,
);
