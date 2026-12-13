#!/usr/bin/env node
// Validate the required-check manifest against the workflows, and optionally
// compare it with the live GitHub branch protection.
//
// This makes the branch-protection plan executable without granting the
// repository write access: the default mode is a local consistency check; the
// remote mode is read-only and needs an authenticated `gh`.
//
// Usage:
//   node scripts/release/required-checks.mjs
//   node scripts/release/required-checks.mjs --json
//   node scripts/release/required-checks.mjs --remote
//   node scripts/release/required-checks.mjs --print-payload
//
// Exit codes: 0 = consistent, 1 = drift, 2 = usage/remote NOT_RUN.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { REPO_ROOT, git, parseArgs, readJson, readText } from "./lib.mjs";

const MANIFEST_PATH = path.join(REPO_ROOT, ".github/required-checks.json");

function stripQuotes(value) {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

// Tiny, job-focused YAML reader. It intentionally ignores everything that is
// not a top-level job id, a job display name, or an inline matrix list; the
// workflows in this repository follow that subset.
function parseWorkflow(file) {
  const text = readText(file);
  const lines = text.split(/\r?\n/);
  const jobs = new Map();
  let inJobs = false;
  let current = null;

  for (const line of lines) {
    if (/^jobs:\s*$/.test(line)) {
      inJobs = true;
      continue;
    }
    if (!inJobs) continue;
    if (/^\S/.test(line)) break;

    const job = /^ {2}([A-Za-z0-9_-]+):\s*$/.exec(line);
    if (job) {
      current = { id: job[1], name: null, matrix: {} };
      jobs.set(current.id, current);
      continue;
    }
    if (current === null) continue;

    const name = /^ {4}name:\s*(.+?)\s*$/.exec(line);
    if (name) {
      current.name = stripQuotes(name[1]);
      continue;
    }
    const matrix = /^ {8}([A-Za-z0-9_]+):\s*\[(.*)\]\s*$/.exec(line);
    if (matrix) {
      current.matrix[matrix[1]] = matrix[2]
        .split(",")
        .map((value) => stripQuotes(value))
        .filter(Boolean);
    }
  }

  return { text, jobs };
}

function expandContexts(job) {
  if (job.name === null) return [job.id];
  const variables = [...job.name.matchAll(/\$\{\{\s*matrix\.([A-Za-z0-9_]+)\s*\}\}/g)].map(
    (match) => match[1]
  );
  if (variables.length === 0) return [job.name];

  let combinations = [{}];
  for (const variable of variables) {
    const values = job.matrix[variable];
    if (!values || values.length === 0) {
      throw new Error(`job ${job.id}: matrix.${variable} is not an inline list`);
    }
    combinations = combinations.flatMap((combination) =>
      values.map((value) => ({ ...combination, [variable]: value }))
    );
  }
  return combinations.map((combination) => {
    let context = job.name;
    for (const [variable, value] of Object.entries(combination)) {
      context = context.replace(
        new RegExp(`\\$\\{\\{\\s*matrix\\.${variable}\\s*\\}\\}`, "g"),
        value
      );
    }
    return context;
  });
}

function loadManifest() {
  if (!fs.existsSync(MANIFEST_PATH)) {
    throw new Error(`required-check manifest not found: ${MANIFEST_PATH}`);
  }
  return readJson(MANIFEST_PATH);
}

function localCheck(manifest) {
  const errors = [];
  const warnings = [];
  const workflowPath = path.join(REPO_ROOT, manifest.workflow);
  if (!fs.existsSync(workflowPath)) {
    errors.push(`workflow not found: ${manifest.workflow}`);
    return { errors, warnings, expected: [] };
  }
  const workflow = parseWorkflow(workflowPath);
  if (!/^\s{0,4}pull_request:\s*$/m.test(workflow.text)) {
    errors.push(`${manifest.workflow} does not trigger on pull_request`);
  }
  if (!/^\s{0,4}push:\s*$/m.test(workflow.text)) {
    errors.push(`${manifest.workflow} does not trigger on push`);
  }

  const expected = [];
  for (const check of manifest.required ?? []) {
    if (typeof check.context !== "string" || typeof check.job !== "string") {
      errors.push(`invalid required check entry: ${JSON.stringify(check)}`);
      continue;
    }
    const job = workflow.jobs.get(check.job);
    if (job === undefined) {
      errors.push(`required check "${check.context}" maps to missing job "${check.job}"`);
      continue;
    }
    const contexts = expandContexts(job);
    if (!contexts.includes(check.context)) {
      errors.push(
        `required check "${check.context}" does not match job "${check.job}" ` +
          `(expected one of: ${contexts.join(", ")})`
      );
      continue;
    }
    if (expected.includes(check.context)) {
      errors.push(`duplicate required check context: ${check.context}`);
      continue;
    }
    expected.push(check.context);
  }

  // Advisory checks are not required, but the names must still exist so a
  // scheduled run is findable in the Actions UI.
  if (manifest.advisory_workflow) {
    const advisoryPath = path.join(REPO_ROOT, manifest.advisory_workflow);
    if (!fs.existsSync(advisoryPath)) {
      errors.push(`advisory workflow not found: ${manifest.advisory_workflow}`);
    } else {
      const advisory = parseWorkflow(advisoryPath);
      const contexts = new Set(
        [...advisory.jobs.values()].flatMap((job) => expandContexts(job))
      );
      for (const name of manifest.advisory_jobs ?? []) {
        if (!contexts.has(name)) {
          errors.push(`advisory job "${name}" not found in ${manifest.advisory_workflow}`);
        }
      }
    }
  }

  if ((manifest.settings?.required_approving_review_count ?? 0) === 0) {
    warnings.push(
      "required_approving_review_count is 0 (solo-owner default); raise it when a second maintainer joins"
    );
  }
  return { errors, warnings, expected };
}

function remoteCheck(manifest) {
  let origin;
  try {
    origin = git(["remote", "get-url", "origin"]);
  } catch {
    return { error: "no origin remote; cannot check live branch protection" };
  }
  const match =
    /github\.com[:/]([^/]+)\/([^/]+?)(?:\.git)?$/.exec(origin) ??
    /^([^/]+)\/([^/]+)$/.exec(origin);
  if (match === null) return { error: `cannot parse GitHub repo from origin: ${origin}` };
  const [, owner, repo] = match;
  const endpoint = `repos/${owner}/${repo}/branches/${manifest.branch}/protection`;
  let raw;
  try {
    raw = execFileSync("gh", ["api", endpoint], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (error) {
    return {
      error:
        `gh api ${endpoint} failed (gh missing, unauthenticated, or no admin read access): ` +
        `${String(error.stderr ?? error.message).trim()}`,
    };
  }
  const protection = JSON.parse(raw);
  const contexts = protection.required_status_checks?.contexts ?? [];
  const expected = (manifest.required ?? []).map((check) => check.context);
  const missing = expected.filter((context) => !contexts.includes(context));
  const extra = contexts.filter((context) => !expected.includes(context));
  const drift = [];
  if (missing.length > 0) drift.push(`missing required contexts: ${missing.join(", ")}`);
  if (extra.length > 0) drift.push(`extra required contexts: ${extra.join(", ")}`);
  if (manifest.settings?.strict === true && protection.required_status_checks?.strict !== true) {
    drift.push("required_status_checks.strict is not true");
  }
  if (manifest.settings?.enforce_admins === true && protection.enforce_admins?.enabled !== true) {
    drift.push("enforce_admins is not true");
  }
  if (
    manifest.settings?.required_linear_history === true &&
    protection.required_linear_history?.enabled !== true
  ) {
    drift.push("required_linear_history is not true");
  }
  if (
    manifest.settings?.allow_force_pushes === false &&
    protection.allow_force_pushes?.enabled === true
  ) {
    drift.push("allow_force_pushes is enabled");
  }
  if (
    manifest.settings?.allow_deletions === false &&
    protection.allow_deletions?.enabled === true
  ) {
    drift.push("allow_deletions is enabled");
  }
  return { owner, repo, contexts, expected, missing, extra, drift };
}

function payloadFor(manifest) {
  const settings = manifest.settings ?? {};
  return {
    required_status_checks: {
      strict: settings.strict !== false,
      contexts: (manifest.required ?? []).map((check) => check.context),
    },
    enforce_admins: settings.enforce_admins !== false,
    // Keep the PR requirement even in the solo-owner phase: 0 approvals still
    // requires a pull request; it just does not require a second reviewer.
    required_pull_request_reviews: {
      dismiss_stale_reviews: settings.dismiss_stale_reviews !== false,
      require_code_owner_reviews: false,
      required_approving_review_count: settings.required_approving_review_count ?? 0,
      require_last_push_approval: settings.require_last_push_approval === true,
    },
    restrictions: null,
    required_linear_history: settings.required_linear_history !== false,
    allow_force_pushes: settings.allow_force_pushes === true,
    allow_deletions: settings.allow_deletions === true,
    block_creations: false,
    required_conversation_resolution: settings.required_conversation_resolution !== false,
    lock_branch: false,
    allow_fork_syncing: true,
  };
}

function main(argv) {
  const opts = parseArgs(argv, {
    defaults: { json: false, remote: false, printPayload: false, help: false },
    flags: {
      "--json": "json",
      "--remote": "remote",
      "--print-payload": "printPayload",
    },
  });
  if (opts.help) {
    console.log(
      "Usage: node scripts/release/required-checks.mjs [--json] [--remote] [--print-payload]"
    );
    return 0;
  }

  const manifest = loadManifest();
  if (opts.printPayload) {
    console.log(JSON.stringify(payloadFor(manifest), null, 2));
    return 0;
  }

  const local = localCheck(manifest);
  const report = {
    branch: manifest.branch,
    workflow: manifest.workflow,
    required: (manifest.required ?? []).map((check) => check.context),
    expected: local.expected,
    advisory: manifest.advisory_jobs ?? [],
    errors: local.errors,
    warnings: local.warnings,
    remote: null,
  };

  if (opts.remote) {
    const remote = remoteCheck(manifest);
    report.remote = remote;
    if (remote.error) {
      if (opts.json) console.log(JSON.stringify(report, null, 2));
      else console.error(`NOT_RUN  ${remote.error}`);
      return 2;
    }
    if ((remote.drift ?? []).length > 0) local.errors.push(...remote.drift);
  }

  report.result = local.errors.length === 0 ? "pass" : "fail";
  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log("mail-fabric required checks");
    console.log(`branch: ${manifest.branch}`);
    console.log(`workflow: ${manifest.workflow}`);
    console.log(`required contexts: ${report.required.length}`);
    for (const context of report.required) console.log(`  REQUIRED  ${context}`);
    if (report.advisory.length > 0) {
      console.log(`advisory contexts: ${report.advisory.join(", ")}`);
    }
    for (const warning of report.warnings) console.log(`WARN  ${warning}`);
    for (const error of local.errors) console.log(`FAIL  ${error}`);
    if (report.remote) {
      console.log(
        `remote: ${report.remote.owner}/${report.remote.repo} ` +
          `(${report.remote.contexts.length} contexts)`
      );
    } else {
      console.log("remote: NOT_RUN (local consistency only; use --remote with gh auth)");
    }
    console.log("");
    console.log(`result: ${report.result.toUpperCase()}`);
    console.log("");
    console.log("Apply after owner review:");
    console.log(
      "  node scripts/release/required-checks.mjs --print-payload | " +
        `gh api -X PUT repos/<owner>/<repo>/branches/${manifest.branch}/protection --input -`
    );
  }
  return local.errors.length === 0 ? 0 : 1;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(`error: ${error.message}`);
  process.exitCode = 2;
}
