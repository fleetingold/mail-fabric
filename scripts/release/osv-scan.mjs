#!/usr/bin/env node
// Query the public OSV API for every resolved Node, Go and Rust component.
//
// The scanner is dependency-free and uses OSV's batch endpoint. It fetches
// vulnerability details only for IDs that the batch endpoint returns, so a
// clean lockfile set costs one request per ecosystem batch.
//
// Severity policy: high and critical block by default. A vulnerability with no
// machine-readable severity is treated as blocking ("unknown") unless
// --allow-unknown is set, because an unclassified advisory still needs a
// human decision before a release.
//
// Usage:
//   node scripts/release/osv-scan.mjs --out dist/osv-report.json
//   node scripts/release/osv-scan.mjs --fail-on critical --allow-unknown
//
// Exit codes: 0 = no blocking advisory, 1 = blocking advisory, 2 = scan error
// (network/API/parse), which must be reported as NOT_RUN rather than PASS.

import fs from "node:fs";
import path from "node:path";
import { evaluateReport, loadPolicy } from "./audit-policy.mjs";
import {
  REPO_ROOT,
  parseArgs,
  readJson,
  readText,
  repoRelative,
  writeText,
} from "./lib.mjs";

const OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch";
const OSV_VULN_URL = "https://api.osv.dev/v1/vulns/";
const BATCH_SIZE = 500;
const SEVERITY_RANK = { low: 1, moderate: 2, medium: 2, high: 3, critical: 4, unknown: 5 };
const FAIL_ON_RANK = { low: 1, moderate: 2, high: 3, critical: 4, none: 99 };

function npmComponents(root) {
  const lock = readJson(path.join(root, "package-lock.json"));
  const components = [];
  for (const [key, entry] of Object.entries(lock.packages ?? {})) {
    if (key === "" || entry === null || entry.link === true) continue;
    if (!key.includes("node_modules/")) continue; // workspace/path package
    const name =
      entry.name ?? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
    if (!name || !entry.version) continue;
    components.push({ ecosystem: "npm", name, version: entry.version });
  }
  return components;
}

function goComponents(root) {
  const gosum = readText(path.join(root, "packages/core/impl/go/go.sum"));
  const components = [];
  for (const line of gosum.split(/\r?\n/)) {
    const match = /^(\S+)\s+(\S+)\s+h1:\S+$/.exec(line);
    if (match === null) continue;
    const [, name, version] = match;
    if (version.endsWith("/go.mod")) continue;
    components.push({ ecosystem: "Go", name, version });
  }
  return components;
}

function rustComponents(root) {
  const lock = readText(path.join(root, "packages/core/impl/rust/Cargo.lock"));
  const blocks = lock.split(/\n\[\[package\]\]\n/).slice(1);
  const components = [];
  for (const block of blocks) {
    const name = /^name = "(.+)"$/m.exec(block)?.[1];
    const version = /^version = "(.+)"$/m.exec(block)?.[1];
    const source = /^source = "(.+)"$/m.exec(block)?.[1] ?? "";
    if (!name || !version) continue;
    if (!source.includes("registry+")) continue;
    components.push({ ecosystem: "crates.io", name, version });
  }
  return components;
}

function dedupe(components) {
  const seen = new Map();
  for (const component of components) {
    const key = `${component.ecosystem}\0${component.name}\0${component.version}`;
    if (!seen.has(key)) seen.set(key, component);
  }
  return [...seen.values()];
}

async function postJson(url, body, timeoutMs) {
  const response = await fetch(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "user-agent": "mail-fabric-release-osv-scan/1",
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) {
    throw new Error(`OSV ${url} returned HTTP ${response.status}`);
  }
  return response.json();
}

async function getJson(url, timeoutMs) {
  const response = await fetch(url, {
    headers: {
      "user-agent": "mail-fabric-release-osv-scan/1",
    },
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!response.ok) {
    throw new Error(`OSV ${url} returned HTTP ${response.status}`);
  }
  return response.json();
}

function roundUp(value) {
  return Math.ceil(value * 10) / 10;
}

// CVSS v3.0/v3.1 base score from the vector. Returns null when the vector is
// incomplete; the caller then falls back to "unknown" instead of guessing.
function cvssV3Score(vector) {
  if (typeof vector !== "string" || !vector.startsWith("CVSS:3")) return null;
  const metrics = {};
  for (const part of vector.split("/").slice(1)) {
    const [key, value] = part.split(":");
    if (key && value) metrics[key] = value;
  }
  const scopeChanged = metrics.S === "C";
  const av = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[metrics.AV];
  const ac = { L: 0.77, H: 0.44 }[metrics.AC];
  const pr = scopeChanged
    ? { N: 0.85, L: 0.68, H: 0.5 }[metrics.PR]
    : { N: 0.85, L: 0.62, H: 0.27 }[metrics.PR];
  const ui = { N: 0.85, R: 0.62 }[metrics.UI];
  const c = { H: 0.56, L: 0.22, N: 0 }[metrics.C];
  const i = { H: 0.56, L: 0.22, N: 0 }[metrics.I];
  const a = { H: 0.56, L: 0.22, N: 0 }[metrics.A];
  if ([av, ac, pr, ui, c, i, a].some((value) => value === undefined)) return null;
  if (scopeChanged && (metrics.PR === undefined || metrics.S === undefined)) return null;

  const iscBase = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged
    ? 7.52 * (iscBase - 0.029) - 3.25 * Math.pow(iscBase - 0.02, 15)
    : 6.42 * iscBase;
  const exploitability = 8.22 * av * ac * pr * ui;
  if (impact <= 0) return 0;
  const raw = scopeChanged
    ? Math.min(1.08 * (impact + exploitability), 10)
    : Math.min(impact + exploitability, 10);
  return roundUp(raw);
}

function severityFromScore(score) {
  if (score >= 9.0) return "critical";
  if (score >= 7.0) return "high";
  if (score >= 4.0) return "moderate";
  if (score > 0) return "low";
  return "unknown";
}

function severityOf(vulnerability) {
  const raw =
    vulnerability.database_specific?.severity ??
    vulnerability.ecosystem_specific?.severity ??
    vulnerability.affected
      ?.map((affected) => affected.ecosystem_specific?.severity)
      .find((value) => typeof value === "string") ??
    null;
  if (typeof raw === "string") {
    const normalized = raw.toLowerCase();
    if (normalized === "medium") {
      return { severity: "moderate", cvssScore: null, source: "database" };
    }
    if (normalized in SEVERITY_RANK && normalized !== "unknown") {
      return { severity: normalized, cvssScore: null, source: "database" };
    }
  }
  for (const entry of vulnerability.severity ?? []) {
    if (!String(entry.type ?? "").startsWith("CVSS_V3")) continue;
    const vectorScore = cvssV3Score(entry.score);
    if (vectorScore !== null) {
      return {
        severity: severityFromScore(vectorScore),
        cvssScore: vectorScore,
        source: "cvss",
      };
    }
    if (typeof entry.score === "string" && /^\d+(\.\d+)?$/.test(entry.score)) {
      const score = Number(entry.score);
      return { severity: severityFromScore(score), cvssScore: score, source: "cvss" };
    }
  }
  return { severity: "unknown", cvssScore: null, source: null };
}

function advisoryUrl(vulnerability) {
  if (typeof vulnerability.database_specific?.url === "string") {
    return vulnerability.database_specific.url;
  }
  for (const reference of vulnerability.references ?? []) {
    if (reference.type === "ADVISORY" && typeof reference.url === "string") {
      return reference.url;
    }
  }
  return `https://osv.dev/vulnerability/${vulnerability.id}`;
}

// Fixed versions for the exact component that matched the advisory. OSV
// returns ranges per affected package; only the fixed events of the queried
// package are relevant to the audit policy.
function fixedVersionsOf(vulnerability, component) {
  const fixed = new Set();
  for (const affected of vulnerability.affected ?? []) {
    if (
      affected?.package?.name !== component.name ||
      affected?.package?.ecosystem !== component.ecosystem
    ) {
      continue;
    }
    for (const range of affected.ranges ?? []) {
      for (const event of range.events ?? []) {
        if (typeof event.fixed === "string") fixed.add(event.fixed);
      }
    }
  }
  return [...fixed].sort();
}

async function main(argv) {
  const opts = parseArgs(argv, {
    defaults: {
      out: path.join(REPO_ROOT, "dist/osv-report.json"),
      failOn: "high",
      strictUnknown: false,
      ecosystems: null,
      timeoutMs: 30000,
      policy: null,
      now: null,
      json: false,
      help: false,
    },
    flags: { "--strict-unknown": "strictUnknown", "--json": "json" },
    values: {
      "--out": "out",
      "--fail-on": "failOn",
      "--ecosystems": "ecosystems",
      "--timeout-ms": "timeoutMs",
      "--policy": "policy",
      "--now": "now",
    },
  });
  if (opts.help) {
    console.log(
      "Usage: node scripts/release/osv-scan.mjs [--out <file>] [--fail-on critical|high|moderate|low|none] [--ecosystems npm,crates.io,Go] [--policy <file>] [--strict-unknown] [--timeout-ms <n>] [--json]"
    );
    return 0;
  }
  if (!(opts.failOn in FAIL_ON_RANK)) {
    throw new Error(`invalid --fail-on: ${opts.failOn}`);
  }
  const timeoutMs = Number(opts.timeoutMs);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new Error(`invalid --timeout-ms: ${opts.timeoutMs}`);
  }

  const wanted = opts.ecosystems
    ? new Set(
        opts.ecosystems
          .split(",")
          .map((value) => value.trim())
          .filter(Boolean)
      )
    : null;
  if (wanted !== null && wanted.size === 0) {
    throw new Error("--ecosystems requires at least one ecosystem");
  }
  const components = dedupe([
    ...npmComponents(REPO_ROOT),
    ...goComponents(REPO_ROOT),
    ...rustComponents(REPO_ROOT),
  ]).filter((component) => wanted === null || wanted.has(component.ecosystem));
  if (components.length === 0) {
    throw new Error("no lockfile components found; refusing to report an empty scan as PASS");
  }

  const findings = [];
  for (let offset = 0; offset < components.length; offset += BATCH_SIZE) {
    const batch = components.slice(offset, offset + BATCH_SIZE);
    const response = await postJson(
      OSV_BATCH_URL,
      {
        queries: batch.map((component) => ({
          package: { name: component.name, ecosystem: component.ecosystem },
          version: component.version,
        })),
      },
      timeoutMs
    );
    const results = response.results ?? [];
    if (results.length !== batch.length) {
      throw new Error(
        `OSV batch returned ${results.length} results for ${batch.length} queries`
      );
    }
    for (let index = 0; index < results.length; index += 1) {
      for (const match of results[index].vulns ?? []) {
        findings.push({ component: batch[index], id: match.id });
      }
    }
  }

  const uniqueIds = [...new Set(findings.map((finding) => finding.id))];
  const details = new Map();
  for (const id of uniqueIds) {
    details.set(id, await getJson(`${OSV_VULN_URL}${encodeURIComponent(id)}`, timeoutMs));
  }

  const vulnerabilities = findings.map((finding) => {
    const detail = details.get(finding.id);
    const severity = severityOf(detail);
    return {
      id: finding.id,
      aliases: detail.aliases ?? [],
      summary: detail.summary ?? detail.details ?? "",
      severity: severity.severity,
      cvssScore: severity.cvssScore,
      severitySource: severity.source,
      package: {
        ecosystem: finding.component.ecosystem,
        name: finding.component.name,
        version: finding.component.version,
      },
      fixedVersions: fixedVersionsOf(detail, finding.component),
      url: advisoryUrl(detail),
      modified: detail.modified ?? null,
    };
  });

  const threshold = FAIL_ON_RANK[opts.failOn];
  let policy = null;
  let policyEvaluation = null;
  let blocking = vulnerabilities.filter((vulnerability) => {
    if (vulnerability.severity === "unknown") return opts.strictUnknown;
    return (SEVERITY_RANK[vulnerability.severity] ?? SEVERITY_RANK.unknown) >= threshold;
  });

  if (opts.policy !== null) {
    const loaded = loadPolicy(opts.policy);
    let now = new Date();
    if (opts.now !== null) {
      now = new Date(String(opts.now));
      if (Number.isNaN(now.getTime())) {
        throw new Error(`invalid --now: ${opts.now}`);
      }
    }
    policyEvaluation = evaluateReport({ vulnerabilities }, loaded, now);
    policy = {
      source: repoRelative(loaded.path),
      version: loaded.version,
      nextReviewAt: loaded.policy.nextReviewAt,
      blockAtOrAbove: loaded.severity.blockAtOrAbove,
      unknown: loaded.severity.unknown,
      result: policyEvaluation.result,
      counts: policyEvaluation.counts,
    };
    if (opts.failOn === "none") {
      blocking = [];
    } else {
      const keyOf = (vulnerability) =>
        [
          vulnerability.id,
          vulnerability.package.ecosystem,
          vulnerability.package.name,
          vulnerability.package.version,
        ].join("\0");
      const byKey = new Map(vulnerabilities.map((entry) => [keyOf(entry), entry]));
      blocking = policyEvaluation.findings
        .filter((finding) => finding.status === "blocked" && finding.gate === "block")
        .map((finding) =>
          byKey.get(
            [finding.id, finding.ecosystem, finding.package, finding.version].join("\0")
          )
        )
        .filter(Boolean);
    }
  }

  const policyFailed =
    policyEvaluation !== null &&
    (policyEvaluation.violations.length > 0 ||
      (opts.failOn !== "none" && policyEvaluation.result === "fail"));

  vulnerabilities.sort(
    (a, b) =>
      (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
      a.id.localeCompare(b.id) ||
      a.package.name.localeCompare(b.package.name)
  );

  const report = {
    tool: "osv-api",
    generatedAt: new Date().toISOString(),
    packageCount: components.length,
    ecosystems: wanted === null ? "all" : [...wanted].sort(),
    vulnerabilityCount: vulnerabilities.length,
    blockingCount: blocking.length,
    failOn: opts.failOn,
    strictUnknown: opts.strictUnknown,
    policy,
    policyEvaluation:
      policyEvaluation === null
        ? null
        : {
            result: policyEvaluation.result,
            counts: policyEvaluation.counts,
            violations: policyEvaluation.violations,
            allowlist: policyEvaluation.allowlist,
          },
    vulnerabilities,
  };

  const out = path.resolve(opts.out);
  writeText(out, `${JSON.stringify(report, null, 2)}\n`);

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log("mail-fabric OSV dependency scan");
    console.log(`components: ${components.length}`);
    console.log(`vulnerabilities: ${vulnerabilities.length}`);
    console.log(
      `unknown severity: ${vulnerabilities.filter((v) => v.severity === "unknown").length}` +
        (opts.strictUnknown ? " (strict: blocks)" : " (reported; triage required)")
    );
    console.log(`blocking (${opts.failOn}+): ${blocking.length}`);
    if (policy !== null) {
      console.log(
        `policy: ${policy.source} v${policy.version} ` +
          `(block ${policy.blockAtOrAbove}+, unknown ${policy.unknown})`
      );
      console.log(
        `policy allowlisted: ${policyEvaluation.counts.allowed}, ` +
          `expired: ${policyEvaluation.counts.expired}, ` +
          `stale: ${policyEvaluation.counts.stale}`
      );
      for (const violation of policyEvaluation.violations.slice(0, 20)) {
        console.log(`POLICY ${violation.kind}: ${violation.message}`);
      }
    }
    for (const vulnerability of blocking.slice(0, 20)) {
      console.log(
        `BLOCK ${vulnerability.severity.toUpperCase()} ${vulnerability.id} ` +
          `${vulnerability.package.ecosystem}:${vulnerability.package.name}@${vulnerability.package.version}`
      );
      console.log(`      ${vulnerability.url}`);
    }
    console.log(`report: ${repoRelative(out)}`);
    console.log(
      `result: ${blocking.length === 0 && !policyFailed ? "PASS" : "FAIL"}`
    );
  }

  return blocking.length === 0 && !policyFailed ? 0 : 1;
}

try {
  process.exitCode = await main(process.argv.slice(2));
} catch (error) {
  console.error(`error: OSV scan could not complete: ${error.message}`);
  console.error("result: NOT_RUN (do not report this as PASS)");
  process.exitCode = 2;
}
