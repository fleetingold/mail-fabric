#!/usr/bin/env node
// Render a draft release-notes file from git history and the template.
//
// The draft is deliberately conservative: it fills the mechanical fields and
// the commit list, but leaves Highlights, Known issues and "Not run" for a
// human. It never claims a test result that was not captured in the workflow.
//
// Usage:
//   node scripts/release/release-notes.mjs --version 0.1.0-beta.1
//   node scripts/release/release-notes.mjs --version X --from v0.1.0-alpha.2 --to HEAD
//   node scripts/release/release-notes.mjs --version X --out dist/RELEASE_NOTES.md
//
// Exit codes: 0 = written, 2 = usage/template/git error.

import fs from "node:fs";
import path from "node:path";
import { REPO_ROOT, git, parseArgs, readText, repoRelative, writeText } from "./lib.mjs";

const GROUP_ORDER = [
  "security",
  "feat",
  "fix",
  "perf",
  "ci",
  "build",
  "docs",
  "test",
  "refactor",
  "chore",
  "other",
];

const GROUP_TITLES = {
  security: "Security",
  feat: "Features",
  fix: "Fixes",
  perf: "Performance",
  ci: "CI and automation",
  build: "Build and dependencies",
  docs: "Documentation",
  test: "Tests",
  refactor: "Refactors",
  chore: "Chores",
  other: "Other changes",
};

function resolveRange(from, to) {
  const toCommit = git(["rev-parse", "--verify", `${to}^{commit}`]);
  let fromRef = from;
  if (fromRef === null) {
    const candidates = [`${to}^`, to];
    for (const candidate of candidates) {
      try {
        fromRef = git(["describe", "--tags", "--abbrev=0", "--match", "v*", candidate]);
        if (fromRef) break;
      } catch {
        // No tag at this candidate; keep looking.
      }
    }
    if (!fromRef) {
      fromRef = git(["rev-list", "--max-parents=0", toCommit]).split(/\r?\n/)[0];
    }
  }
  const fromCommit = git(["rev-parse", "--verify", `${fromRef}^{commit}`]);
  return { fromRef, fromCommit, toCommit };
}

function groupCommits(range) {
  const raw = git(["log", "--no-merges", "--format=%H%x09%s", range]);
  const groups = new Map(GROUP_ORDER.map((name) => [name, []]));
  for (const line of raw.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const [hash, ...rest] = line.split("\t");
    const subject = rest.join("\t");
    const match = /^([a-zA-Z]+)(?:\([^)]*\))?!?:\s*(.*)$/.exec(subject);
    let group = "other";
    if (match) {
      const type = match[1].toLowerCase();
      group = GROUP_ORDER.includes(type) ? type : "other";
    }
    groups.get(group).push({ hash, short: hash.slice(0, 7), subject });
  }
  return groups;
}

function renderChanges(groups) {
  const lines = [];
  for (const group of GROUP_ORDER) {
    const commits = groups.get(group);
    if (commits.length === 0) continue;
    lines.push(`### ${GROUP_TITLES[group]}`, "");
    for (const commit of commits) {
      lines.push(`- \`${commit.short}\` ${commit.subject}`);
    }
    lines.push("");
  }
  return lines.length > 0 ? lines.join("\n").trimEnd() : "_No commits in the selected range._";
}

function main(argv) {
  const opts = parseArgs(argv, {
    defaults: {
      version: null,
      from: null,
      to: "HEAD",
      out: path.join(REPO_ROOT, "dist/RELEASE_NOTES.md"),
      template: path.join(REPO_ROOT, "docs/release-notes-template.md"),
      status: "internal alpha",
      help: false,
    },
    values: {
      "--version": "version",
      "--from": "from",
      "--to": "to",
      "--out": "out",
      "--template": "template",
      "--status": "status",
    },
  });
  if (opts.help) {
    console.log(
      "Usage: node scripts/release/release-notes.mjs --version <X> [--from <ref>] [--to <ref>] [--out <file>] [--status <text>]"
    );
    return 0;
  }
  if (!opts.version) throw new Error("--version is required");

  const template = fs.readFileSync(path.resolve(opts.template), "utf8");
  const range = resolveRange(opts.from, opts.to);
  const groups = groupCommits(`${range.fromCommit}..${range.toCommit}`);
  const changes = renderChanges(groups);
  const commit = git(["rev-parse", range.toCommit]);
  const date = git(["log", "-1", "--format=%cs", commit]);
  const previous = range.fromRef.startsWith("v")
    ? range.fromRef
    : range.fromRef.slice(0, 12);

  const replacements = {
    VERSION: opts.version,
    STATUS: opts.status,
    DATE: date,
    COMMIT: commit,
    PREVIOUS_TAG: previous,
    CHANGES: changes,
  };
  let rendered = template;
  for (const [key, value] of Object.entries(replacements)) {
    rendered = rendered.split(`{{${key}}}`).join(value);
  }
  const unresolved = rendered.match(/\{\{[A-Z0-9_]+\}\}/g);
  if (unresolved) {
    throw new Error(`template has unresolved placeholders: ${[...new Set(unresolved)].join(", ")}`);
  }

  const out = path.resolve(opts.out);
  writeText(out, rendered.endsWith("\n") ? rendered : `${rendered}\n`);

  const count = [...groups.values()].reduce((sum, commits) => sum + commits.length, 0);
  console.log("mail-fabric release notes draft");
  console.log(`version: ${opts.version}`);
  console.log(`range: ${range.fromRef}..${range.toCommit.slice(0, 12)}`);
  console.log(`commits: ${count}`);
  console.log(`output: ${repoRelative(out)}`);
  console.log("note: Highlights and Known issues are still TBD; edit before release.");
  return 0;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(`error: ${error.message}`);
  process.exitCode = 2;
}
