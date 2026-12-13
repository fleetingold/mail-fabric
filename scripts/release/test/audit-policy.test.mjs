// Dependency audit policy tests. They run offline against synthetic OSV reports
// so expired/stale/zero-tolerance rules are exercised deterministically.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../..");
const SCRIPTS = path.join(ROOT, "scripts/release");
const POLICY = path.join(SCRIPTS, "policies/dependency-audit.json");

function run(script, args = []) {
  return spawnSync(process.execPath, [path.join(SCRIPTS, script), ...args], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
}

function tempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "mf-audit-policy-test-"));
}

function loadPolicy() {
  return JSON.parse(fs.readFileSync(POLICY, "utf8"));
}

function writePolicy(dir, policy) {
  const file = path.join(dir, "policy.json");
  fs.writeFileSync(file, `${JSON.stringify(policy, null, 2)}\n`);
  return file;
}

function writeReport(dir, vulnerabilities) {
  const file = path.join(dir, "osv.json");
  fs.writeFileSync(
    file,
    `${JSON.stringify(
      {
        tool: "osv-api",
        generatedAt: "2026-12-14T00:00:00Z",
        packageCount: 1,
        vulnerabilityCount: vulnerabilities.length,
        vulnerabilities,
      },
      null,
      2
    )}\n`
  );
  return file;
}

function finding(overrides = {}) {
  return {
    id: "RUSTSEC-TEST-0001",
    severity: "unknown",
    package: { ecosystem: "crates.io", name: "example-crate", version: "1.0.0" },
    fixedVersions: [],
    ...overrides,
  };
}

function allowEntry(overrides = {}) {
  return {
    id: "RUSTSEC-TEST-0001",
    package: "example-crate",
    version: "1.0.0",
    kind: "unmaintained",
    fixedVersion: null,
    reason: "test fixture",
    owner: "release-owner",
    approvedAt: "2026-12-14",
    expiresAt: "2027-02-01",
    tracking: "docs/test",
    ...overrides,
  };
}

function policyWithEntry(overrides = {}) {
  const policy = loadPolicy();
  policy.allowlist["crates.io"] = [allowEntry(overrides)];
  policy.limits.maxEntries["crates.io"] = 2;
  return policy;
}

function evaluate(dir, policy, report, now) {
  const args = [
    "--policy",
    writePolicy(dir, policy),
    "--report",
    writeReport(dir, report),
    "--json",
  ];
  if (now) args.push("--now", now);
  return run("audit-policy.mjs", args);
}

test("policy compiles to a machine-readable artifact and current date passes", () => {
  const dir = tempDir();
  try {
    const out = path.join(dir, "policy-compiled.json");
    const result = run("audit-policy.mjs", ["--check", "--out", out, "--json"]);
    assert.equal(result.status, 0, result.stderr);
    const report = JSON.parse(result.stdout);
    assert.equal(report.schema, "mf-dep-audit-policy-compiled/1");
    assert.equal(report.result, "pass");
    assert.equal(report.allowlist.length, 0);
    assert.equal(report.limits.maxEntries.npm, 0);
    assert.equal(report.ecosystems.npm.zeroTolerance, true);
    assert.equal(report.ecosystems.Go.gate, "report");
    assert.deepEqual(report.counts, { npm: 0, Go: 0, "crates.io": 0 });
    assert.ok(fs.existsSync(out));
    const written = JSON.parse(fs.readFileSync(out, "utf8"));
    assert.equal(written.schema, "mf-dep-audit-policy-compiled/1");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("an unexpired allowlist entry exempts an unfixed advisory", () => {
  const dir = tempDir();
  try {
    const result = evaluate(
      dir,
      policyWithEntry(),
      [finding()],
      "2026-12-20T00:00:00Z"
    );
    assert.equal(result.status, 0, result.stdout + result.stderr);
    const decision = JSON.parse(result.stdout);
    assert.equal(decision.result, "pass");
    assert.equal(decision.counts.allowed, 1);
    assert.equal(decision.counts.blocking, 0);
    assert.equal(decision.findings[0].status, "allowed");
    assert.equal(decision.findings[0].allowlist.expiresAt, "2027-02-01");
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("an expired allowlist entry fails and does not exempt the advisory", () => {
  const dir = tempDir();
  try {
    const policy = policyWithEntry();
    policy.nextReviewAt = "2027-03-01";
    const result = evaluate(
      dir,
      policy,
      [finding()],
      "2027-02-02T00:00:00Z"
    );
    assert.equal(result.status, 1);
    const decision = JSON.parse(result.stdout);
    assert.equal(decision.result, "fail");
    assert.equal(decision.findings[0].status, "expired");
    assert.ok(
      decision.violations.some((violation) => violation.kind === "expired-allowlist")
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a fixable advisory cannot be allowlisted and an unknown finding blocks", () => {
  const dir = tempDir();
  try {
    let result = evaluate(
      dir,
      policyWithEntry(),
      [finding({ fixedVersions: ["1.0.1"] })],
      "2026-12-20T00:00:00Z"
    );
    assert.equal(result.status, 1);
    let decision = JSON.parse(result.stdout);
    assert.equal(decision.findings[0].status, "blocked");
    assert.ok(
      decision.violations.some((violation) => violation.kind === "fix-available")
    );

    result = evaluate(
      dir,
      loadPolicy(),
      [finding({ id: "RUSTSEC-TEST-0002", package: { ecosystem: "crates.io", name: "other", version: "2.0.0" } })],
      "2026-12-20T00:00:00Z"
    );
    assert.equal(result.status, 1);
    decision = JSON.parse(result.stdout);
    assert.ok(
      decision.violations.some((violation) => violation.kind === "blocked-advisory")
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("unknown severity block mode ignores an allowlist entry", () => {
  const dir = tempDir();
  try {
    const policy = policyWithEntry();
    policy.severity.unknown = "block";
    const result = evaluate(
      dir,
      policy,
      [finding()],
      "2026-12-20T00:00:00Z"
    );
    assert.equal(result.status, 1);
    const decision = JSON.parse(result.stdout);
    assert.equal(decision.findings[0].status, "blocked");
    assert.ok(
      decision.violations.some((violation) => violation.kind === "blocked-advisory")
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("a stale allowlist entry fails the policy", () => {
  const dir = tempDir();
  try {
    const result = evaluate(dir, policyWithEntry(), [], "2026-12-20T00:00:00Z");
    assert.equal(result.status, 1);
    const decision = JSON.parse(result.stdout);
    assert.equal(decision.counts.stale, 1);
    assert.ok(
      decision.violations.some((violation) => violation.kind === "stale-allowlist")
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("npm is zero-tolerance and rejects an npm allowlist entry", () => {
  const dir = tempDir();
  try {
    let result = evaluate(
      dir,
      loadPolicy(),
      [finding({ id: "GHSA-TEST", severity: "low", package: { ecosystem: "npm", name: "left-pad", version: "1.0.0" } })],
      "2026-12-20T00:00:00Z"
    );
    assert.equal(result.status, 1);
    let decision = JSON.parse(result.stdout);
    assert.ok(
      decision.violations.some((violation) => violation.kind === "npm-zero-tolerance")
    );

    const policy = loadPolicy();
    policy.allowlist.npm = [allowEntry({ id: "GHSA-TEST" })];
    result = run("audit-policy.mjs", ["--check", "--policy", writePolicy(dir, policy)]);
    assert.equal(result.status, 2);
    assert.match(
      result.stderr,
      /allowlist\.npm|npm allowlist .* above maxEntries|npm allowlist must be empty/
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("Go OSV findings are recorded but report-gated; Go allowlist hygiene still fails", () => {
  const dir = tempDir();
  try {
    const report = [
      finding({
        id: "GO-2026-0001",
        severity: "high",
        package: { ecosystem: "Go", name: "golang.org/x/net", version: "0.1.0" },
      }),
    ];
    let result = evaluate(dir, loadPolicy(), report, "2026-12-20T00:00:00Z");
    assert.equal(result.status, 0, result.stdout + result.stderr);
    let decision = JSON.parse(result.stdout);
    assert.equal(decision.counts.reportOnlyBlocked, 1);
    assert.equal(decision.violations.length, 0);
    assert.equal(decision.findings[0].gate, "report");

    const stalePolicy = loadPolicy();
    stalePolicy.allowlist.Go = [allowEntry({ id: "GO-2025-9999", package: "golang.org/x/crypto", version: "0.0.1" })];
    result = evaluate(dir, stalePolicy, report, "2026-12-20T00:00:00Z");
    assert.equal(result.status, 1);
    decision = JSON.parse(result.stdout);
    assert.ok(
      decision.violations.some((violation) => violation.kind === "stale-allowlist")
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("an overdue policy review fails closed", () => {
  const dir = tempDir();
  try {
    const check = run("audit-policy.mjs", [
      "--check",
      "--now",
      "2027-02-01T00:00:00Z",
      "--json",
    ]);
    assert.equal(check.status, 1);
    const report = JSON.parse(check.stdout);
    assert.equal(report.result, "fail");
    assert.ok(
      report.violations.some((violation) => violation.kind === "policy-review-overdue")
    );

    const result = evaluate(
      dir,
      loadPolicy(),
      [],
      "2027-02-01T00:00:00Z"
    );
    assert.equal(result.status, 1);
    assert.match(result.stdout, /policy-review-overdue/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("invalid policies are rejected", () => {
  const dir = tempDir();
  try {
    const cases = [];
    const noExpiry = policyWithEntry({ expiresAt: undefined });
    cases.push([noExpiry, /expiresAt must be a YYYY-MM-DD date/]);

    const tooLong = policyWithEntry({ approvedAt: "2026-01-01", expiresAt: "2026-12-31" });
    cases.push([tooLong, /above maxAllowlistDays/]);

    const nonZeroNpm = loadPolicy();
    nonZeroNpm.limits.maxEntries.npm = 1;
    nonZeroNpm.allowlist.npm = [allowEntry({ id: "GHSA-TEST" })];
    cases.push([nonZeroNpm, /npm allowlist/]);

    const duplicate = policyWithEntry();
    duplicate.allowlist["crates.io"].push(allowEntry());
    cases.push([duplicate, /duplicate allowlist entry/]);

    for (const [policy, pattern] of cases) {
      const result = run("audit-policy.mjs", [
        "--check",
        "--policy",
        writePolicy(dir, policy),
      ]);
      assert.equal(result.status, 2, result.stdout + result.stderr);
      assert.match(result.stderr, pattern);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
