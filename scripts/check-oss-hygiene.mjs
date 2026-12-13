#!/usr/bin/env node
// Read-only open-source hygiene check.
//
// Three independent sections:
//   1. credential material and sensitive filenames  -> gate (exit 1 on findings)
//   2. local/private absolute paths                -> report by default; gate with
//                                                     --fail-on-paths
//   3. naming status                               -> report only; never affects the
//                                                     exit code
//
// The scan is static and read-only. It never follows symlinks, never writes, never
// executes repository content, and never reads outside the selected root. File
// selection is `git ls-files -z` (tracked and staged files) by default, or a
// filesystem walk with --all (used by tests and for non-git exports).
//
// Usage:
//   node scripts/check-oss-hygiene.mjs [--root <dir>] [--all] [--json]
//                                      [--fail-on-paths] [--no-name-report]
//
// Exit codes: 0 = no gate findings, 1 = gate findings, 2 = usage/scan error.

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..");

const WORKING_NAME = "mail-fabric";
const TAGLINE = "Cross-platform message fabric for agents.";
const NAME_CANDIDATES = Object.freeze([
  "Missor",
  "Skeinwei",
  "Jingwein",
  "Skein",
  "Jingwei",
  "Cursarius",
]);

const MAX_FILE_BYTES = 4 * 1024 * 1024;
const MAX_FINDINGS = 200;

const SKIP_DIR_NAMES = new Set([
  ".git",
  "node_modules",
  "target",
  "out",
  "dist",
  ".cache",
  "__pycache__",
]);

// A path that looks like a committed secret container. These are findings even
// when the file content is empty: the name itself is the signal.
const SENSITIVE_FILES = Object.freeze([
  Object.freeze({
    id: "v1-owner-roster",
    test: (p) => path.posix.basename(p) === "owner.json",
    reason: "v1 owner/role roster must never be committed",
  }),
  Object.freeze({
    id: "credentials-file",
    test: (p) => /(^|\/)\.credentials(\.ya?ml)?$/i.test(p) || /(^|\/)credentials\.json$/i.test(p),
    reason: "credential store",
  }),
  Object.freeze({
    id: "dotenv-file",
    test: (p) => {
      const base = path.posix.basename(p);
      if (base === ".env") return true;
      if (!base.startsWith(".env.")) return false;
      return !/^\.env\.(example|sample|template)$/i.test(base);
    },
    reason: "environment file usually contains credentials",
  }),
  Object.freeze({
    id: "private-key-file",
    test: (p) => {
      // A public key is not secret material and the release trust anchor is
      // committed on purpose (scripts/release/keys/provenance-release.pub.pem).
      // A PEM that still contains a PRIVATE KEY block is caught by SECRET_RULES.
      if (/\.pub(\.pem)?$/i.test(path.posix.basename(p))) return false;
      return (
        /\.(pem|key|p12|pfx|kdbx|jks|keystore)$/i.test(p) ||
        /(^|\/)id_(rsa|dsa|ecdsa|ed25519)(\.[a-z0-9]+)?$/i.test(p)
      );
    },
    reason: "private key or key store material",
  }),
  Object.freeze({
    id: "npmrc",
    test: (p) => path.posix.basename(p) === ".npmrc",
    reason: "npm registry token file",
  }),
  Object.freeze({
    id: "session-mailbox",
    test: (p) => p.split("/").includes(".session-mailbox"),
    reason: "live v1 mailbox directory must not be committed",
  }),
]);

const SECRET_RULES = Object.freeze([
  Object.freeze({
    id: "private-key-block",
    test: /-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----/,
  }),
  Object.freeze({
    id: "github-token",
    test: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/,
  }),
  Object.freeze({
    id: "github-fine-grained-token",
    test: /\bgithub_pat_[A-Za-z0-9_]{22,}\b/,
  }),
  Object.freeze({
    id: "aws-access-key-id",
    test: /\bAKIA[0-9A-Z]{16}\b/,
  }),
  Object.freeze({
    id: "slack-token",
    test: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,
  }),
  Object.freeze({
    id: "openai-style-key",
    test: /\bsk-[A-Za-z0-9]{20,}\b/,
  }),
  Object.freeze({
    id: "npm-token",
    test: /\bnpm_[A-Za-z0-9]{36}\b/,
  }),
  Object.freeze({
    id: "jwt",
    test: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
  }),
]);

const PRIVATE_PATH_RULES = Object.freeze([
  Object.freeze({
    id: "windows-home",
    test: /(?:^|[^A-Za-z0-9_])[A-Za-z]:\\Users\\[^\\\s"'`<>|]+/,
  }),
  Object.freeze({
    // JSON/source-escaped form (two backslashes before Users)
    id: "windows-home-escaped",
    test: /(?:^|[^A-Za-z0-9_])[A-Za-z]:\\\\Users\\\\[^\\\s"'`<>|]+/,
  }),
  Object.freeze({
    id: "windows-home-forward",
    test: /(?:^|[^A-Za-z0-9_])[A-Za-z]:\/Users\/[^/\s"'`<>|]+/,
  }),
  Object.freeze({
    // The delimiter class includes a backtick so a Unix home path wrapped
    // directly in a Markdown/source code span is not missed.
    id: "unix-home",
    test: /(?:^|[\s"'(:=`])\/home\/[A-Za-z0-9._-]+/,
  }),
  Object.freeze({
    id: "macos-home",
    test: /(?:^|[\s"'(:=`])\/Users\/[A-Za-z0-9._-]+/,
  }),
  Object.freeze({
    // A Windows user profile reached through a WSL mount.
    id: "windows-user-under-mnt",
    test: /(?:^|[\s"'(:=`])\/mnt\/[A-Za-z]\/Users\/[^/\s"'`<>|]+/,
  }),
  Object.freeze({
    id: "userprofile-variable",
    // Built from parts so this source file does not match its own rule.
    test: new RegExp("%USER" + "PROFILE%", "i"),
  }),
  Object.freeze({
    id: "private-ipv4",
    test: /(?:^|[^\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])/,
  }),
]);

// Exact-path public exclusions for frozen synthetic fixtures. These files are
// part of the frozen mf/1.0.0 release (or its deterministic generator) and must
// not be edited just to satisfy this scan: changing them would drift the freeze
// manifest/hash. Every suppressed reference is counted and printed on each run.
// This is an exact-path list, never a directory or extension waiver.
const PATH_EXEMPTIONS = Object.freeze([
  Object.freeze({
    path: "spec/vectors/boundary.v0.json",
    reason:
      "frozen mf/1.0.0 synthetic boundary vectors; their placeholder home paths and " +
      "deliberate mailbox-rejection fixtures must stay byte-identical or the spec hash drifts",
  }),
  Object.freeze({
    path: "spec/conformance-v0.md",
    reason:
      "frozen mf/1.0.0 conformance spec; its portable user-profile environment placeholder " +
      "points to an external evidence directory and must stay byte-identical or the spec hash drifts",
  }),
  Object.freeze({
    path: "scripts/gen-p1-vectors.mjs",
    reason:
      "deterministic generator of the frozen boundary vectors; it must stay byte-consistent " +
      "with spec/vectors/boundary.v0.json, so its synthetic fixture paths are not sanitized",
  }),
]);

function usage() {
  return [
    "Usage: node scripts/check-oss-hygiene.mjs [options]",
    "",
    "Options:",
    "  --root <dir>        Scan this directory instead of the repository root.",
    "  --all               Walk the filesystem instead of using `git ls-files`.",
    "  --json              Print a machine-readable report.",
    "  --fail-on-paths     Exit 1 when non-exempt private/local path references",
    "                      are found (exact frozen-fixture exemptions are",
    "                      listed and counted on every run).",
    "  --no-name-report    Skip the report-only naming section.",
    "  --help, -h          Show this help.",
    "",
    "Exit codes: 0 = pass, 1 = gate findings, 2 = usage/scan error.",
  ].join("\n");
}

function parseArgs(argv) {
  const opts = {
    root: REPO_ROOT,
    all: false,
    json: false,
    failOnPaths: false,
    nameReport: true,
    help: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    switch (arg) {
      case "--root": {
        const value = argv[i + 1];
        if (!value || value.startsWith("--")) throw new Error("--root requires a directory");
        opts.root = path.resolve(value);
        i += 1;
        break;
      }
      case "--all":
        opts.all = true;
        break;
      case "--json":
        opts.json = true;
        break;
      case "--fail-on-paths":
        opts.failOnPaths = true;
        break;
      case "--no-name-report":
        opts.nameReport = false;
        break;
      case "--help":
      case "-h":
        opts.help = true;
        break;
      default:
        throw new Error(`unknown argument: ${arg}`);
    }
  }
  return opts;
}

function toPosix(value) {
  return value.split(path.sep).join("/");
}

function listTrackedFiles(root) {
  const result = spawnSync("git", ["-C", root, "ls-files", "-z"], {
    encoding: "buffer",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) return null;
  return result.stdout
    .toString("utf8")
    .split("\0")
    .filter(Boolean)
    .map(toPosix);
}

function walkFiles(root) {
  const files = [];
  const stack = [""];
  while (stack.length > 0) {
    const rel = stack.pop();
    const abs = path.join(root, rel);
    let entries;
    try {
      entries = fs.readdirSync(abs, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      const child = rel === "" ? entry.name : path.posix.join(rel, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!SKIP_DIR_NAMES.has(entry.name)) stack.push(child);
      } else if (entry.isFile()) {
        files.push(child);
      }
    }
  }
  files.sort();
  return files;
}

function readCandidate(root, rel) {
  const abs = path.join(root, rel);
  let stat;
  try {
    stat = fs.lstatSync(abs);
  } catch (err) {
    return { skipped: `stat: ${err.code ?? "error"}` };
  }
  if (stat.isSymbolicLink()) return { skipped: "symlink" };
  if (!stat.isFile()) return { skipped: "not-a-file" };
  if (stat.size > MAX_FILE_BYTES) return { skipped: "size" };
  let buf;
  try {
    buf = fs.readFileSync(abs);
  } catch (err) {
    return { skipped: `read: ${err.code ?? "error"}` };
  }
  if (buf.includes(0)) return { skipped: "binary" };
  return { text: buf.toString("utf8"), size: stat.size };
}

function addLimited(list, finding) {
  if (list.length < MAX_FINDINGS) list.push(finding);
}

function scanFile(rel, text, gateFindings, pathFindings, exemptions) {
  const lines = text.split(/\r?\n/);
  const exemption = exemptions.get(rel);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.length === 0) continue;
    for (const rule of SECRET_RULES) {
      if (rule.test.test(line)) {
        addLimited(gateFindings, {
          kind: "secret",
          rule: rule.id,
          file: rel,
          line: i + 1,
          value: "[redacted]",
        });
      }
    }
    for (const rule of PRIVATE_PATH_RULES) {
      if (rule.test.test(line)) {
        if (exemption !== undefined) {
          exemption.suppressions += 1;
        } else {
          addLimited(pathFindings, {
            kind: "path",
            rule: rule.id,
            file: rel,
            line: i + 1,
          });
        }
      }
    }
  }
}

function countByFile(findings) {
  const files = new Set(findings.map((f) => f.file));
  return files.size;
}

function escapeRegExp(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function nameReport(root, records) {
  const readme = records.get("README.md")?.text ?? "";
  let packageJson = null;
  try {
    packageJson = JSON.parse(records.get("package.json")?.text ?? "null");
  } catch {
    packageJson = null;
  }

  const candidates = NAME_CANDIDATES.map((name) => {
    const pattern = new RegExp(`\\b${escapeRegExp(name)}\\b`, "gi");
    let count = 0;
    const files = new Set();
    for (const [file, record] of records) {
      if (!record.text) continue;
      const matches = record.text.match(pattern);
      if (matches) {
        count += matches.length;
        files.add(file);
      }
    }
    return { name, count, files: [...files].sort() };
  });

  return {
    workingName: WORKING_NAME,
    taglinePresent: readme.includes(TAGLINE),
    readmePresent: readme.length > 0,
    packageName: packageJson?.name ?? null,
    packageDescription: packageJson?.description ?? null,
    candidates,
    availabilityChecks: "not-performed",
    availabilityNote:
      "npm/GitHub/domain/trademark availability has not been checked in this slice; " +
      "this section is report-only and never fails the check.",
    policy: "docs/naming-decision-20261211.md",
  };
}

function printHuman(report, opts) {
  const out = [];
  out.push(`${WORKING_NAME} OSS hygiene check`);
  out.push(`root: ${report.root}`);
  out.push(
    `files: ${report.fileCount} selected, ${report.scanned} scanned, ` +
      `${report.skipped.length} skipped`
  );
  if (report.source === null) {
    out.push("source: filesystem walk (--all)");
  } else {
    out.push(`source: ${report.source}`);
  }

  out.push("");
  out.push("gate: credentials and sensitive filenames");
  if (report.gate.findings.length === 0) {
    out.push("  PASS - 0 finding(s)");
  } else {
    out.push(`  FAIL - ${report.gate.findings.length} finding(s)`);
    for (const finding of report.gate.findings) {
      const kind = finding.kind === "filename" ? `filename:${finding.rule}` : `secret:${finding.rule}`;
      out.push(`  FAIL ${kind} ${finding.file}${finding.line ? `:${finding.line}` : ""}`);
    }
  }

  out.push("");
  out.push(
    `private paths: ${report.paths.findings.length} finding(s) in ` +
      `${countByFile(report.paths.findings)} file(s) ` +
      `${opts.failOnPaths ? "(gate: --fail-on-paths)" : "(report only)"}`
  );
  if (report.paths.findings.length > 0) {
    out.push(`  WARN - review before any public release; no value is printed`);
    for (const finding of report.paths.findings) {
      out.push(`  WARN path:${finding.rule} ${finding.file}:${finding.line}`);
    }
  }
  if (report.paths.exemptions.length > 0) {
    const suppressed = report.paths.exemptions.reduce(
      (sum, entry) => sum + entry.suppressions,
      0
    );
    out.push(
      `  exemptions: ${report.paths.exemptions.length} exact path(s), ` +
        `${suppressed} reference(s) suppressed`
    );
    for (const entry of report.paths.exemptions) {
      out.push(`  EXEMPT ${entry.path} (${entry.suppressions} refs): ${entry.reason}`);
    }
  }

  if (report.names) {
    out.push("");
    out.push("name status (report only; never fails this check)");
    out.push(`  working name: ${report.names.workingName}`);
    out.push(`  tagline present in README.md: ${report.names.taglinePresent ? "yes" : "NO"}`);
    out.push(`  package name: ${report.names.packageName ?? "n/a"}`);
    out.push(`  availability checks: ${report.names.availabilityChecks}`);
    out.push(`  policy: ${report.names.policy}`);
    const referenced = report.names.candidates.filter((c) => c.count > 0);
    if (referenced.length === 0) {
      out.push("  candidate names: 0 references");
    } else {
      for (const candidate of referenced) {
        out.push(
          `  candidate ${candidate.name}: ${candidate.count} reference(s) in ` +
            `${candidate.files.length} file(s)`
        );
      }
    }
    out.push(`  note: ${report.names.availabilityNote}`);
  }

  out.push("");
  out.push(`result: ${report.result.toUpperCase()}`);
  return out.join("\n");
}

function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    console.error(`error: ${err.message}\n\n${usage()}`);
    return 2;
  }
  if (opts.help) {
    console.log(usage());
    return 0;
  }

  let root;
  try {
    root = fs.realpathSync(opts.root);
    if (!fs.statSync(root).isDirectory()) throw new Error("not a directory");
  } catch {
    console.error(`error: root is not a readable directory: ${opts.root}`);
    return 2;
  }

  let source;
  let files;
  if (opts.all) {
    source = null;
    files = walkFiles(root);
  } else {
    source = "git ls-files";
    files = listTrackedFiles(root);
    if (files === null) {
      console.error(
        "error: cannot list tracked files (not a git checkout, or git is unavailable). " +
          "Use --all to scan the filesystem instead."
      );
      return 2;
    }
  }

  const gateFindings = [];
  const pathFindings = [];
  const skipped = [];
  const records = new Map();
  const exemptions = new Map(
    PATH_EXEMPTIONS.map((entry) => [entry.path, { ...entry, suppressions: 0 }])
  );

  for (const rel of files) {
    for (const rule of SENSITIVE_FILES) {
      if (rule.test(rel)) {
        addLimited(gateFindings, {
          kind: "filename",
          rule: rule.id,
          file: rel,
          line: null,
          reason: rule.reason,
        });
      }
    }

    const record = readCandidate(root, rel);
    if (record.skipped) {
      skipped.push({ file: rel, reason: record.skipped });
      continue;
    }
    records.set(rel, record);
    scanFile(rel, record.text, gateFindings, pathFindings, exemptions);
  }

  // Deterministic order: path, then line.
  const sortFindings = (a, b) =>
    a.file.localeCompare(b.file) || (a.line ?? 0) - (b.line ?? 0) || a.rule.localeCompare(b.rule);
  gateFindings.sort(sortFindings);
  pathFindings.sort(sortFindings);

  const names = opts.nameReport ? nameReport(root, records) : null;
  const failed =
    gateFindings.length > 0 || (opts.failOnPaths && pathFindings.length > 0);

  const report = {
    root,
    source,
    fileCount: files.length,
    scanned: records.size,
    skipped,
    gate: { findings: gateFindings },
    paths: {
      failOnPaths: opts.failOnPaths,
      findings: pathFindings,
      exemptions: [...exemptions.values()],
    },
    names,
    result: failed ? "fail" : "pass",
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(printHuman(report, opts));
  }
  return failed ? 1 : 0;
}

process.exitCode = main();
