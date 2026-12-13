#!/usr/bin/env node
// Validate the dependency audit policy and turn an OSV report into a
// machine-readable release decision.
//
// Policy source: scripts/release/policies/dependency-audit.json
//
// Rules:
//   * npm is zero-tolerance: the allowlist must be empty and any npm finding is
//     a violation, regardless of severity;
//   * Rust/Go entries must be exact-id/exact-version, carry a reason, owner and
//     tracking anchor, and expire within `limits.maxAllowlistDays`;
//   * an allowlist entry only exempts an advisory with no fixed release; a
//     fixable advisory must be upgraded;
//   * expired and stale entries fail the policy (a stale entry means the entry
//     was not needed and should be deleted in review);
//   * the policy itself expires at `nextReviewAt`;
//   * `gate: report` ecosystems (Go OSV inventory) record findings without
//     blocking; govulncheck remains the Go release gate.
//
// Usage:
//   node scripts/release/audit-policy.mjs --check --out dist/dependency-audit-policy.json
//   node scripts/release/audit-policy.mjs --report dist/osv-node-rust.json \
//     --out dist/dependency-audit-decision.json
//   node scripts/release/audit-policy.mjs --report <osv.json> --now 2027-04-01T00:00:00Z
//
// Exit codes: 0 = pass, 1 = policy violation, 2 = invalid policy/report/I/O.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { REPO_ROOT, parseArgs, readJson, repoRelative, writeText } from "./lib.mjs";

export const DEFAULT_POLICY = path.join(
  REPO_ROOT,
  "scripts/release/policies/dependency-audit.json"
);
const SCRIPT_PATH = fileURLToPath(import.meta.url);
const POLICY_SCHEMA = "mf-dep-audit-policy/1";
const DECISION_SCHEMA = "mf-dep-audit-decision/1";
const COMPILED_SCHEMA = "mf-dep-audit-policy-compiled/1";
const ECOSYSTEMS = ["npm", "Go", "crates.io"];
const RANK = { low: 1, moderate: 2, medium: 2, high: 3, critical: 4 };
const DAY_MS = 24 * 60 * 60 * 1000;
const DATE_ONLY_RE = /^\d{4}-\d{2}-\d{2}$/;
const DATE_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/;

function fail(message) {
  const error = new Error(message);
  error.exitCode = 2;
  throw error;
}

function requireString(value, field) {
  if (typeof value !== "string" || value.trim().length === 0) {
    fail(`policy: ${field} must be a non-empty string`);
  }
  return value;
}

function requireNumber(value, field) {
  if (!Number.isInteger(value) || value < 0) {
    fail(`policy: ${field} must be a non-negative integer`);
  }
  return value;
}

function parseDateOnly(value, field) {
  if (typeof value !== "string" || !DATE_ONLY_RE.test(value)) {
    fail(`policy: ${field} must be a YYYY-MM-DD date`);
  }
  const date = new Date(`${value}T00:00:00.000Z`);
  if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value) {
    fail(`policy: ${field} is not a valid calendar date: ${value}`);
  }
  return date;
}

function parseNow(value) {
  if (value === undefined) return new Date();
  const text = String(value);
  if (DATE_ONLY_RE.test(text)) {
    const date = new Date(`${text}T00:00:00.000Z`);
    if (Number.isNaN(date.getTime())) fail(`invalid --now: ${text}`);
    return date;
  }
  if (DATE_TIME_RE.test(text)) {
    const date = new Date(text);
    if (Number.isNaN(date.getTime())) fail(`invalid --now: ${text}`);
    return date;
  }
  fail(`--now must be YYYY-MM-DD or an ISO-8601 UTC timestamp: ${text}`);
}

function daysBetween(start, end) {
  return Math.floor((end.getTime() - start.getTime()) / DAY_MS);
}

function validateEntry(entry, ecosystem, loaded, seen) {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
    fail(`policy: allowlist.${ecosystem} entries must be objects`);
  }
  const field = (name) => requireString(entry[name], `allowlist.${ecosystem}.${name}`);
  const id = field("id");
  const pkg = field("package");
  const version = field("version");
  field("kind");
  field("reason");
  field("owner");
  const approvedAt = parseDateOnly(entry.approvedAt, "approvedAt");
  const expiresAt = parseDateOnly(entry.expiresAt, "expiresAt");
  const tracking = field("tracking");
  if (entry.fixedVersion !== null && typeof entry.fixedVersion !== "string") {
    fail(`policy: allowlist.${ecosystem}.${id}.fixedVersion must be null or a string`);
  }
  if (expiresAt.getTime() <= approvedAt.getTime()) {
    fail(`policy: allowlist.${ecosystem}.${id} expiresAt must be after approvedAt`);
  }
  const days = daysBetween(approvedAt, expiresAt);
  if (days > loaded.limits.maxAllowlistDays) {
    fail(
      `policy: allowlist.${ecosystem}.${id} is approved for ${days} days, ` +
        `above maxAllowlistDays=${loaded.limits.maxAllowlistDays}`
    );
  }
  const key = `${ecosystem}\0${id}\0${pkg}\0${version}`;
  if (seen.has(key)) {
    fail(`policy: duplicate allowlist entry ${id} ${pkg}@${version}`);
  }
  seen.add(key);
  return {
    ecosystem,
    id,
    package: pkg,
    version,
    kind: entry.kind,
    fixedVersion: entry.fixedVersion ?? null,
    reason: entry.reason,
    owner: entry.owner,
    approvedAt: entry.approvedAt,
    expiresAt: entry.expiresAt,
    tracking,
    approvedDate: approvedAt,
    expiresDate: expiresAt,
  };
}

export function loadPolicy(file = DEFAULT_POLICY) {
  const absolute = path.resolve(file);
  if (!fs.existsSync(absolute)) fail(`policy not found: ${absolute}`);
  let policy;
  try {
    policy = readJson(absolute);
  } catch (error) {
    fail(`policy is not valid JSON: ${error.message}`);
  }
  if (policy.schema !== POLICY_SCHEMA) {
    fail(`policy: schema must be ${POLICY_SCHEMA}`);
  }
  const version = requireString(policy.version, "version");
  const owner = requireString(policy.owner, "owner");
  const reviewedAt = parseDateOnly(policy.reviewedAt, "reviewedAt");
  const nextReviewAt = parseDateOnly(policy.nextReviewAt, "nextReviewAt");
  if (nextReviewAt.getTime() <= reviewedAt.getTime()) {
    fail("policy: nextReviewAt must be after reviewedAt");
  }

  const severity = policy.severity ?? {};
  if (!(severity.blockAtOrAbove in RANK)) {
    fail(
      `policy: severity.blockAtOrAbove must be one of ${Object.keys(RANK).join(", ")}`
    );
  }
  if (!["allowlist", "block", "report"].includes(severity.unknown)) {
    fail("policy: severity.unknown must be allowlist, block or report");
  }

  const ecosystems = policy.ecosystems ?? {};
  for (const ecosystem of ECOSYSTEMS) {
    const entry = ecosystems[ecosystem];
    if (entry === null || typeof entry !== "object") {
      fail(`policy: ecosystems.${ecosystem} is required`);
    }
    if (!["block", "report"].includes(entry.gate)) {
      fail(`policy: ecosystems.${ecosystem}.gate must be block or report`);
    }
    requireString(entry.tool, `ecosystems.${ecosystem}.tool`);
  }
  if (ecosystems.npm.zeroTolerance !== true) {
    fail("policy: ecosystems.npm.zeroTolerance must be true (Node allowlist is forbidden)");
  }
  if (policy.remediation?.nodeAllowlist !== "forbidden") {
    fail("policy: remediation.nodeAllowlist must be forbidden");
  }
  if (policy.remediation?.upgradeAvailable !== "block") {
    fail("policy: remediation.upgradeAvailable must be block");
  }
  if (policy.remediation?.noFixedRelease !== "allowlist-with-expiry") {
    fail("policy: remediation.noFixedRelease must be allowlist-with-expiry");
  }

  const limits = policy.limits ?? {};
  if (limits.requireExpiry !== true) {
    fail("policy: limits.requireExpiry must be true");
  }
  const maxAllowlistDays = requireNumber(
    limits.maxAllowlistDays,
    "limits.maxAllowlistDays"
  );
  if (maxAllowlistDays === 0) {
    fail("policy: limits.maxAllowlistDays must be positive");
  }
  if (typeof limits.failOnStale !== "boolean") {
    fail("policy: limits.failOnStale must be a boolean");
  }
  const maxEntries = limits.maxEntries ?? {};
  for (const ecosystem of ECOSYSTEMS) {
    requireNumber(maxEntries[ecosystem], `limits.maxEntries.${ecosystem}`);
  }

  const allowlist = policy.allowlist ?? {};
  const compiled = [];
  const seen = new Set();
  for (const ecosystem of ECOSYSTEMS) {
    const entries = allowlist[ecosystem];
    if (!Array.isArray(entries)) {
      fail(`policy: allowlist.${ecosystem} must be an array`);
    }
    if (entries.length > maxEntries[ecosystem]) {
      fail(
        `policy: allowlist.${ecosystem} has ${entries.length} entries, ` +
          `above maxEntries=${maxEntries[ecosystem]}`
      );
    }
    if (ecosystem === "npm" && entries.length > 0) {
      fail("policy: npm allowlist must be empty (Node zero tolerance)");
    }
    for (const entry of entries) {
      compiled.push(validateEntry(entry, ecosystem, { limits }, seen));
    }
  }

  const resolved = policy.resolved ?? [];
  if (!Array.isArray(resolved)) {
    fail("policy: resolved must be an array");
  }
  for (const entry of resolved) {
    if (entry === null || typeof entry !== "object") {
      fail("policy: resolved entries must be objects");
    }
    requireString(entry.id, "resolved.id");
    requireString(entry.package, "resolved.package");
    requireString(entry.resolution, "resolved.resolution");
    parseDateOnly(entry.resolvedAt, "resolved.resolvedAt");
  }

  return {
    path: absolute,
    policy,
    version,
    owner,
    reviewedAt,
    nextReviewAt,
    severity,
    ecosystems,
    limits: { ...limits, maxAllowlistDays, maxEntries },
    entries: compiled,
  };
}

function isBlockingSeverity(severity, loaded) {
  if (severity === "unknown") {
    return loaded.severity.unknown !== "report";
  }
  const rank = RANK[severity];
  if (rank === undefined) {
    return true; // an unknown severity label is treated as blocking
  }
  return rank >= RANK[loaded.severity.blockAtOrAbove];
}

function findingKey(finding) {
  return [
    finding.ecosystem,
    finding.id,
    finding.package,
    finding.version,
  ].join("\0");
}

export function evaluateReport(report, loaded, now = new Date()) {
  if (report === null || typeof report !== "object") {
    fail("report must be an OSV JSON object");
  }
  if (!Array.isArray(report.vulnerabilities)) {
    fail("report.vulnerabilities must be an array");
  }
  if (now.getTime() > loaded.nextReviewAt.getTime() + DAY_MS - 1) {
    return {
      result: "fail",
      now,
      counts: {
        findings: report.vulnerabilities.length,
        blocking: 0,
        allowed: 0,
        expired: 0,
        stale: 0,
        reported: 0,
        reportOnlyBlocked: 0,
      },
      findings: [],
      allowlist: { entries: [], used: 0, stale: [], expiringSoon: [] },
      violations: [
        {
          kind: "policy-review-overdue",
          message: `policy review was due on ${loaded.policy.nextReviewAt}`,
        },
      ],
    };
  }

  const entries = loaded.entries.map((entry) => {
    const expiresInDays = Math.floor(
      (entry.expiresDate.getTime() - now.getTime()) / DAY_MS
    );
    return { ...entry, expiresInDays };
  });
  const byKey = new Map(entries.map((entry) => [findingKey(entry), entry]));
  const used = new Set();
  const findings = [];
  const violations = [];

  for (const raw of report.vulnerabilities) {
    const ecosystem = raw?.package?.ecosystem;
    const pkg = raw?.package?.name;
    const version = raw?.package?.version;
    const id = raw?.id;
    if (
      typeof id !== "string" ||
      typeof ecosystem !== "string" ||
      typeof pkg !== "string" ||
      typeof version !== "string"
    ) {
      fail("report contains a vulnerability without id/package/version");
    }
    const severity = typeof raw.severity === "string" ? raw.severity : "unknown";
    const fixedVersions = Array.isArray(raw.fixedVersions)
      ? raw.fixedVersions.filter((value) => typeof value === "string")
      : [];
    const key = findingKey({ ecosystem, id, package: pkg, version });
    const entry = byKey.get(key) ?? null;
    const gate = loaded.ecosystems[ecosystem]?.gate ?? "block";
    const zeroTolerance =
      ecosystem === "npm" && loaded.ecosystems.npm.zeroTolerance === true;
    const blockingSeverity = isBlockingSeverity(severity, loaded);

    let status = "reported";
    let reason = null;
    if (entry !== null) {
      used.add(key);
      if (entry.expiresInDays < 0) {
        status = "expired";
        reason = `allowlist entry expired on ${entry.expiresAt}`;
        violations.push({
          kind: "expired-allowlist",
          id,
          package: `${ecosystem}:${pkg}@${version}`,
          message: reason,
        });
      } else if (fixedVersions.length > 0) {
        status = "blocked";
        reason = `fixed release exists (${fixedVersions.join(", ")}); upgrade instead of allowlisting`;
        if (gate === "block") {
          violations.push({
            kind: "fix-available",
            id,
            package: `${ecosystem}:${pkg}@${version}`,
            message: reason,
          });
        }
      } else {
        status = "allowed";
      }
    } else if (blockingSeverity) {
      status = "blocked";
      reason = "no unexpired allowlist entry";
    }

    if (severity === "unknown" && loaded.severity.unknown === "block") {
      status = "blocked";
      reason = "unknown severity blocks by policy";
      if (gate === "block") {
        violations.push({
          kind: "blocked-advisory",
          id,
          package: `${ecosystem}:${pkg}@${version}`,
          message: reason,
        });
      }
    }

    if (zeroTolerance) {
      status = "blocked";
      reason = "npm zero tolerance: any npm finding is a release blocker";
      violations.push({
        kind: "npm-zero-tolerance",
        id,
        package: `${ecosystem}:${pkg}@${version}`,
        message: reason,
      });
    } else if (status === "blocked" && gate === "block" && entry === null) {
      violations.push({
        kind: "blocked-advisory",
        id,
        package: `${ecosystem}:${pkg}@${version}`,
        message: reason,
      });
    }

    findings.push({
      id,
      aliases: Array.isArray(raw.aliases) ? raw.aliases : [],
      severity,
      ecosystem,
      package: pkg,
      version,
      fixedVersions,
      gate,
      blockingSeverity,
      status,
      reason,
      allowlist: entry === null ? null : { expiresAt: entry.expiresAt, tracking: entry.tracking },
    });
  }

  const stale = entries
    .filter((entry) => !used.has(findingKey(entry)))
    .map((entry) => ({
      id: entry.id,
      ecosystem: entry.ecosystem,
      package: entry.package,
      version: entry.version,
      expiresAt: entry.expiresAt,
    }));
  for (const entry of entries) {
    if (entry.expiresInDays < 0 && !used.has(findingKey(entry))) {
      violations.push({
        kind: "expired-allowlist",
        id: entry.id,
        package: `${entry.ecosystem}:${entry.package}@${entry.version}`,
        message: `allowlist entry expired on ${entry.expiresAt}`,
      });
    }
  }
  if (loaded.limits.failOnStale && stale.length > 0) {
    for (const entry of stale) {
      violations.push({
        kind: "stale-allowlist",
        id: entry.id,
        package: `${entry.ecosystem}:${entry.package}@${entry.version}`,
        message: "allowlist entry does not match any finding; remove it in review",
      });
    }
  }

  const expiringSoon = entries
    .filter((entry) => entry.expiresInDays >= 0 && entry.expiresInDays <= 14)
    .map((entry) => ({
      id: entry.id,
      ecosystem: entry.ecosystem,
      package: entry.package,
      version: entry.version,
      expiresAt: entry.expiresAt,
      expiresInDays: entry.expiresInDays,
    }));

  const counts = {
    findings: findings.length,
    blocking: findings.filter((finding) => finding.status === "blocked").length,
    allowed: findings.filter((finding) => finding.status === "allowed").length,
    expired: findings.filter((finding) => finding.status === "expired").length,
    stale: stale.length,
    reported: findings.filter((finding) => finding.status === "reported").length,
    reportOnlyBlocked: findings.filter(
      (finding) => finding.status === "blocked" && finding.gate === "report"
    ).length,
  };

  return {
    result: violations.length === 0 ? "pass" : "fail",
    now,
    counts,
    findings,
    allowlist: {
      entries: entries.map((entry) => ({
        id: entry.id,
        ecosystem: entry.ecosystem,
        package: entry.package,
        version: entry.version,
        expiresAt: entry.expiresAt,
        expiresInDays: entry.expiresInDays,
        tracking: entry.tracking,
      })),
      used: used.size,
      stale,
      expiringSoon,
    },
    violations,
  };
}

function compiledPolicy(loaded, now) {
  return {
    schema: COMPILED_SCHEMA,
    compiledAt: now.toISOString(),
    source: repoRelative(loaded.path),
    version: loaded.version,
    owner: loaded.owner,
    reviewedAt: loaded.policy.reviewedAt,
    nextReviewAt: loaded.policy.nextReviewAt,
    reviewDue: now.getTime() > loaded.nextReviewAt.getTime() + DAY_MS - 1,
    severity: loaded.severity,
    ecosystems: loaded.ecosystems,
    limits: loaded.limits,
    entries: loaded.entries.map((entry) => ({
      id: entry.id,
      ecosystem: entry.ecosystem,
      package: entry.package,
      version: entry.version,
      kind: entry.kind,
      fixedVersion: entry.fixedVersion,
      owner: entry.owner,
      approvedAt: entry.approvedAt,
      expiresAt: entry.expiresAt,
      expiresInDays: Math.floor(
        (entry.expiresDate.getTime() - now.getTime()) / DAY_MS
      ),
      tracking: entry.tracking,
    })),
    counts: {
      npm: loaded.entries.filter((entry) => entry.ecosystem === "npm").length,
      Go: loaded.entries.filter((entry) => entry.ecosystem === "Go").length,
      "crates.io": loaded.entries.filter((entry) => entry.ecosystem === "crates.io")
        .length,
    },
  };
}

function printSummary(decision) {
  console.log("mail-fabric dependency audit policy");
  console.log(`policy: ${decision.policy.source} v${decision.policy.version}`);
  console.log(`review next due: ${decision.policy.nextReviewAt}`);
  console.log(
    `findings: ${decision.counts.findings} ` +
      `(blocked ${decision.counts.blocking}, allowed ${decision.counts.allowed}, ` +
      `expired ${decision.counts.expired}, stale ${decision.counts.stale}, ` +
      `reported ${decision.counts.reported})`
  );
  for (const violation of decision.violations) {
    console.log(`FAIL  ${violation.kind}: ${violation.message} (${violation.package ?? ""})`);
  }
  console.log(`result: ${decision.result.toUpperCase()}`);
}

function main(argv) {
  const opts = parseArgs(argv, {
    defaults: {
      policy: DEFAULT_POLICY,
      report: null,
      out: null,
      now: null,
      check: false,
      json: false,
      help: false,
    },
    flags: { "--check": "check", "--json": "json" },
    values: {
      "--policy": "policy",
      "--report": "report",
      "--out": "out",
      "--now": "now",
    },
  });
  if (opts.help) {
    console.log(
      "Usage: node scripts/release/audit-policy.mjs [--check] [--report <osv.json>] [--policy <file>] [--out <file>] [--now <iso>] [--json]"
    );
    return 0;
  }
  if (!opts.check && opts.report === null) {
    throw new Error("pass --check or --report <osv.json>");
  }
  const now = parseNow(opts.now ?? undefined);
  const loaded = loadPolicy(opts.policy);

  let report = null;
  if (opts.report !== null) {
    const reportPath = path.resolve(opts.report);
    if (!fs.existsSync(reportPath)) {
      throw new Error(`report not found: ${reportPath}`);
    }
    try {
      report = readJson(reportPath);
    } catch (error) {
      throw new Error(`report is not valid JSON: ${error.message}`);
    }
  }

  let decision;
  if (report === null) {
    const compiled = compiledPolicy(loaded, now);
    decision = {
      schema: COMPILED_SCHEMA,
      result: compiled.reviewDue ? "fail" : "pass",
      compiledAt: compiled.compiledAt,
      policy: {
        source: compiled.source,
        version: compiled.version,
        owner: compiled.owner,
        reviewedAt: compiled.reviewedAt,
        nextReviewAt: compiled.nextReviewAt,
      },
      severity: compiled.severity,
      ecosystems: compiled.ecosystems,
      limits: compiled.limits,
      allowlist: compiled.entries,
      counts: compiled.counts,
      violations: compiled.reviewDue
        ? [
            {
              kind: "policy-review-overdue",
              message: `policy review was due on ${compiled.nextReviewAt}`,
            },
          ]
        : [],
    };
    if (compiled.reviewDue) decision.result = "fail";
  } else {
    const evaluation = evaluateReport(report, loaded, now);
    decision = {
      schema: DECISION_SCHEMA,
      generatedAt: now.toISOString(),
      result: evaluation.result,
      policy: {
        source: repoRelative(loaded.path),
        version: loaded.version,
        reviewedAt: loaded.policy.reviewedAt,
        nextReviewAt: loaded.policy.nextReviewAt,
        severity: loaded.severity,
        limits: loaded.limits,
        ecosystems: loaded.ecosystems,
      },
      report: {
        source: repoRelative(path.resolve(opts.report)),
        generatedAt: report.generatedAt ?? null,
        packageCount: report.packageCount ?? null,
        vulnerabilityCount: evaluation.counts.findings,
      },
      counts: evaluation.counts,
      findings: evaluation.findings,
      allowlist: evaluation.allowlist,
      violations: evaluation.violations,
    };
  }

  if (opts.out !== null) {
    writeText(path.resolve(opts.out), `${JSON.stringify(decision, null, 2)}\n`);
  }
  if (opts.json) {
    console.log(JSON.stringify(decision, null, 2));
  } else {
    printSummary(decision);
    if (opts.out !== null) console.log(`output: ${repoRelative(path.resolve(opts.out))}`);
  }
  return decision.result === "pass" ? 0 : 1;
}

const invokedDirectly =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(SCRIPT_PATH);

if (invokedDirectly) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (error) {
    console.error(`error: ${error.message}`);
    process.exitCode = error.exitCode ?? 2;
  }
}
