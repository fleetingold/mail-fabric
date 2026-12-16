#!/usr/bin/env node
// Verify that every version surface in the repository carries the same
// package/release version, and optionally that a release tag matches it.
//
// The package/release version is the SemVer version of the repository
// (docs/versioning-policy.md). The protocol version (mf/1.0.0) is frozen and
// independent, so this script does not inspect spec/.
//
// Usage:
//   node scripts/release/verify-version.mjs
//   node scripts/release/verify-version.mjs --tag v0.1.0-alpha.3 --require-head
//   node scripts/release/verify-version.mjs --json
//
// Exit codes: 0 = consistent, 1 = mismatch/tag problem, 2 = usage or I/O.

import fs from "node:fs";
import path from "node:path";
import {
  REPO_ROOT,
  fail,
  git,
  parseArgs,
  readJson,
  readText,
} from "./lib.mjs";

const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

function firstMatch(text, re, label, file) {
  const match = text.match(re);
  if (match === null) {
    throw new Error(`${label}: pattern not found in ${file}`);
  }
  return match[1];
}

function cargoTomlVersion(text) {
  const section = text.match(/\[package\]([\s\S]*?)(?=\n\[|$)/);
  if (section === null) throw new Error("Cargo.toml: [package] section not found");
  return firstMatch(section[1], /^version\s*=\s*"([^"]+)"/m, "Cargo.toml", "Cargo.toml");
}

function cargoLockVersion(text, packageName) {
  const re = new RegExp(
    `\\[\\[package\\]\\]\\nname = "${packageName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"\\nversion = "([^"]+)"`
  );
  return firstMatch(text, re, `Cargo.lock ${packageName}`, "Cargo.lock");
}

function collectVersions(root) {
  const read = (rel) => readText(path.join(root, rel));
  const packageJson = readJson(path.join(root, "package.json"));
  const coreJson = readJson(path.join(root, "packages/core/package.json"));
  const lockJson = readJson(path.join(root, "package-lock.json"));

  const entries = [];
  const add = (label, surface, version) => entries.push({ label, surface, version });

  add("root package.json", "package.json", packageJson.version);
  add("core package.json", "packages/core/package.json", coreJson.version);
  add("lockfile root", "package-lock.json#packages['']", lockJson.packages[""].version);
  add(
    "lockfile core",
    "package-lock.json#packages['packages/core']",
    lockJson.packages["packages/core"].version
  );

  add(
    "Cargo package",
    "packages/core/impl/rust/Cargo.toml",
    cargoTomlVersion(read("packages/core/impl/rust/Cargo.toml"))
  );
  add(
    "Cargo lock mf-broker",
    "packages/core/impl/rust/Cargo.lock",
    cargoLockVersion(read("packages/core/impl/rust/Cargo.lock"), "mf-broker")
  );
  add(
    "Go implementation manifest",
    "packages/core/impl/go/internal/manifest/manifest.go",
    firstMatch(
      read("packages/core/impl/go/internal/manifest/manifest.go"),
      /Version:\s+"([^"]+)"/,
      "Go manifest",
      "manifest.go"
    )
  );
  add(
    "Rust implementation manifest",
    "packages/core/impl/rust/src/manifest.rs",
    firstMatch(
      read("packages/core/impl/rust/src/manifest.rs"),
      /version:\s+"([^"]+)"/,
      "Rust manifest",
      "manifest.rs"
    )
  );
  add(
    "Node implementation manifest",
    "packages/core/impl/node/src/manifest.mjs",
    firstMatch(
      read("packages/core/impl/node/src/manifest.mjs"),
      /IMPL_VERSION\s*=\s*"([^"]+)"/,
      "Node manifest",
      "manifest.mjs"
    )
  );
  add(
    "Node registry CLI --version",
    "packages/core/impl/node/src/registry-cli.mjs",
    firstMatch(
      read("packages/core/impl/node/src/registry-cli.mjs"),
      /console\.log\("(\d+\.\d+\.\d+(?:-[^"]+)?)"\)/,
      "Node registry CLI",
      "registry-cli.mjs"
    )
  );
  add(
    "Node RIK CLI --version",
    "packages/core/impl/node/src/rik-cli.mjs",
    firstMatch(
      read("packages/core/impl/node/src/rik-cli.mjs"),
      /const VERSION = "(\d+\.\d+\.\d+(?:-[^"]+)?)"/,
      "Node RIK CLI",
      "rik-cli.mjs"
    )
  );
  add(
    "Rust registry CLI --version",
    "packages/core/impl/rust/src/registry/cli.rs",
    firstMatch(
      read("packages/core/impl/rust/src/registry/cli.rs"),
      /println!\("(\d+\.\d+\.\d+(?:-[^"]+)?)"\)/,
      "Rust registry CLI",
      "registry/cli.rs"
    )
  );
  add(
    "Rust RIK CLI --version",
    "packages/core/impl/rust/src/rik_cli/mod.rs",
    firstMatch(
      read("packages/core/impl/rust/src/rik_cli/mod.rs"),
      /println!\("(\d+\.\d+\.\d+(?:-[^"]+)?)"\)/,
      "Rust RIK CLI",
      "rik_cli/mod.rs"
    )
  );

  return entries;
}

function inspectTag(root, tag, requireHead) {
  if (!tag.startsWith("v")) {
    fail(`release tag must start with "v": ${tag}`);
  }
  const objectType = git(["cat-file", "-t", `refs/tags/${tag}`]);
  if (objectType !== "tag") {
    fail(`release tag ${tag} is lightweight; annotated tags are required`);
  }
  const commit = git(["rev-parse", "--verify", `refs/tags/${tag}^{commit}`]);
  if (requireHead) {
    const head = git(["rev-parse", "HEAD"]);
    if (commit !== head) {
      fail(`tag ${tag} points at ${commit.slice(0, 12)}, HEAD is ${head.slice(0, 12)}`);
    }
  }
  const tagVersion = tag.slice(1);
  if (!SEMVER_RE.test(tagVersion)) {
    fail(`tag ${tag} does not contain a SemVer version`);
  }
  return { tag, objectType, commit, version: tagVersion };
}

function main(argv) {
  const opts = parseArgs(argv, {
    defaults: { tag: null, requireHead: false, json: false, help: false },
    flags: { "--require-head": "requireHead", "--json": "json" },
    values: { "--tag": "tag" },
  });
  if (opts.help) {
    console.log(
      "Usage: node scripts/release/verify-version.mjs [--tag <vX.Y.Z> [--require-head]] [--json]"
    );
    return 0;
  }

  // Run from the repository root (or a worktree root) unless this script is
  // executed from a copy; REPO_ROOT is derived from the script location.
  const root = REPO_ROOT;
  if (!fs.existsSync(path.join(root, "package.json"))) {
    fail(`not a mail-fabric checkout: ${root}`);
  }

  const entries = collectVersions(root);
  const versions = [...new Set(entries.map((entry) => entry.version))];
  const errors = [];

  for (const entry of entries) {
    if (typeof entry.version !== "string" || entry.version.length === 0) {
      errors.push(`${entry.label}: missing version (${entry.surface})`);
    } else if (!SEMVER_RE.test(entry.version)) {
      errors.push(`${entry.label}: not SemVer: ${entry.version}`);
    }
  }
  if (versions.length > 1) {
    errors.push(`version mismatch across surfaces: ${versions.join(", ")}`);
  }

  let tagInfo = null;
  if (opts.tag !== null) {
    try {
      tagInfo = inspectTag(root, opts.tag, opts.requireHead);
      if (!errors.length && tagInfo.version !== versions[0]) {
        errors.push(
          `tag ${opts.tag} version ${tagInfo.version} != repository version ${versions[0]}`
        );
      }
    } catch (error) {
      errors.push(error.message);
    }
  }

  const report = {
    repository: root,
    version: versions.length === 1 ? versions[0] : null,
    versions,
    entries,
    tag: tagInfo,
    result: errors.length === 0 ? "pass" : "fail",
    errors,
  };

  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log("mail-fabric version consistency");
    console.log(`repository: ${root}`);
    console.log("");
    for (const entry of entries) {
      const ok = entry.version === versions[0] && SEMVER_RE.test(entry.version);
      console.log(`${ok ? "PASS" : "FAIL"}  ${entry.version ?? "<missing>"}  ${entry.label}`);
      console.log(`      ${entry.surface}`);
    }
    if (tagInfo !== null) {
      console.log("");
      console.log(
        `tag: ${tagInfo.tag} (${tagInfo.objectType}) -> ${tagInfo.commit.slice(0, 12)}`
      );
    }
    if (errors.length > 0) {
      console.log("");
      for (const error of errors) console.log(`FAIL  ${error}`);
    }
    console.log("");
    console.log(`result: ${report.result.toUpperCase()}`);
  }

  return errors.length === 0 ? 0 : 1;
}

try {
  process.exitCode = main(process.argv.slice(2));
} catch (error) {
  console.error(`error: ${error.message}`);
  process.exitCode = error.exitCode ?? 2;
}
