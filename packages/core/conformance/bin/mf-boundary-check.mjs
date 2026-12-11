#!/usr/bin/env node
// Mail-Fabric core boundary guard (read-only).
//
// Enforces the binding rules in docs/architecture-boundary-20261211.md:
//   - core (packages/core/impl/, packages/core/conformance/) must not import
//     @deepseek-ai/*, dsh-session-mail, or cordis;
//   - core must not read or reference the v1 .session-mailbox path or owner.json;
//   - core must not import any adapter under adapters/ (the dependency is
//     one-way: adapters depend on core, never the reverse);
//   - the read-only adapter (adapters/dsh-v1/) must not reference the live
//     v1 mailbox artifacts or credentials;
//   - core and adapter package metadata must not declare the DSH packages.
//
// The guard only reads files below the selected root. It never follows
// symlinks, never writes, never starts a process, and never touches the live
// DSH mailbox, owner.json, credentials, or production state. Files that
// legitimately contain the v1 artifact names as deny-list constants (the realm
// boundary validators, this guard, and its negative tests) are exempted by
// exact path in EXEMPTIONS; every suppression is reported.
//
// Usage:
//   node packages/core/bin/mf-boundary-check.mjs [--root <dir>] [--json]
//
// Exit codes: 0 = clean, 1 = boundary violations, 2 = usage/read error.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { REPO_ROOT } from "../../lib/layout.mjs";

// M3 layout: the core tree lives under packages/core/. The legacy flat roots
// are still supported so temporary fixtures and pre-M3 checkouts scan the same
// way; detectCoreRoots() picks one layout per selected root.
export const CORE_ROOTS = Object.freeze(["packages/core/impl", "packages/core/conformance"]);
export const LEGACY_CORE_ROOTS = Object.freeze(["impl", "conformance"]);

export function detectCoreRoots(root) {
  const resolved = path.resolve(root);
  const nested = path.join(resolved, "packages", "core");
  if (fs.existsSync(path.join(nested, "impl")) || fs.existsSync(path.join(nested, "conformance"))) {
    return CORE_ROOTS;
  }
  return LEGACY_CORE_ROOTS;
}

// The read-only predecessor adapter. It may contain DSH/v1-specific formats,
// but only for explicit synthetic input and never with live-artifact access.
// Missing adapter roots are not an error (temporary fixtures often omit them).
export const ADAPTER_ROOTS = Object.freeze(["adapters/dsh-v1"]);

// A specifier is forbidden if it is one of these packages, a subpath of one,
// or (for Rust) the underscore spelling of one.
export const FORBIDDEN_PACKAGES = Object.freeze([
  Object.freeze({
    label: "@deepseek-ai/*",
    test: (s) => s === "@deepseek-ai" || s.startsWith("@deepseek-ai/"),
  }),
  Object.freeze({
    label: "dsh-session-mail",
    test: (s) => s === "dsh-session-mail" || s.startsWith("dsh-session-mail/"),
  }),
  Object.freeze({
    label: "cordis",
    test: (s) => s === "cordis" || s.startsWith("cordis/"),
  }),
]);

export const V1_PATH_TOKENS = Object.freeze([".session-mailbox", "owner.json"]);

// Live v1/production artifact names the read-only adapter must never mention or
// open. It only receives an explicit synthetic `--input` file and an explicit
// `--out` staging directory. Case-insensitive match.
export const ADAPTER_LIVE_TOKENS = Object.freeze([
  ".session-mailbox",
  "owner.json",
  ".credentials",
  "dpapi",
]);

// Exact-path exemptions. Rules: forbidden-import, forbidden-dependency,
// v1-path-reference. A path is exempt only for the listed rules; there is no
// directory-wide or extension-wide exemption.
export const EXEMPTIONS = Object.freeze([
  Object.freeze({
    path: "conformance/bin/mf-boundary-check.mjs",
    rules: Object.freeze(["v1-path-reference"]),
    reason:
      "boundary guard itself: the v1 names are detector constants and are never read",
  }),
  Object.freeze({
    path: "conformance/test/mf-boundary-check.test.mjs",
    rules: Object.freeze([
      "v1-path-reference",
      "forbidden-import",
      "forbidden-dependency",
      "core-imports-adapter",
    ]),
    reason:
      "negative-fixture tests intentionally contain forbidden literals in temporary fixtures",
  }),
  Object.freeze({
    path: "adapters/dsh-v1/test/adapter-boundary.test.mjs",
    rules: Object.freeze(["adapter-live-reference"]),
    reason:
      "adapter boundary test asserts the live-artifact token list and that adapter sources are free of it",
  }),
  Object.freeze({
    path: "impl/node/src/boundary.mjs",
    rules: Object.freeze(["v1-path-reference"]),
    reason:
      "realm boundary validator: matches v1 artifact names to reject them; never reads them",
  }),
  Object.freeze({
    path: "impl/go/internal/boundary/boundary.go",
    rules: Object.freeze(["v1-path-reference"]),
    reason:
      "realm boundary validator: matches v1 artifact names to reject them; never reads them",
  }),
  Object.freeze({
    path: "impl/rust/src/boundary.rs",
    rules: Object.freeze(["v1-path-reference"]),
    reason:
      "realm boundary validator: matches v1 artifact names to reject them; never reads them",
  }),
]);

const TEXT_EXTS = new Set([
  ".mjs",
  ".js",
  ".cjs",
  ".mts",
  ".cts",
  ".ts",
  ".tsx",
  ".jsx",
  ".go",
  ".rs",
  ".toml",
  ".json",
]);

const SKIP_DIR_NAMES = new Set([
  "node_modules",
  ".git",
  "target",
  "out",
  "dist",
  ".cache",
  "__pycache__",
]);

// Do not skip every directory named bin: conformance/bin is core tooling.
const SKIP_RELATIVE_DIRS = new Set([
  "impl/go/bin",
  "impl/go/target",
  "packages/core/impl/go/bin",
  "packages/core/impl/go/target",
]);

// In the M3 layout the core package entry (index.mjs, package.json, lib/, bin/)
// sits outside impl/ and conformance/, so scan it as core too. This keeps the
// guard from developing a blind spot around the new package boundary.
const EXTRA_CORE_ENTRIES = Object.freeze([
  "packages/core/index.mjs",
  "packages/core/package.json",
  "packages/core/lib",
  "packages/core/bin",
]);

const DEP_SECTIONS = Object.freeze([
  "dependencies",
  "devDependencies",
  "peerDependencies",
  "optionalDependencies",
]);

function normalizeRel(rel) {
  return String(rel).split(path.sep).join("/");
}

function lineAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function forbiddenPackage(specifier) {
  const raw = String(specifier ?? "").trim();
  if (!raw) return null;
  const candidates = raw.includes("_") ? [raw, raw.replace(/_/g, "-")] : [raw];
  for (const candidate of candidates) {
    for (const forbidden of FORBIDDEN_PACKAGES) {
      if (forbidden.test(candidate)) return forbidden.label;
    }
  }
  return null;
}

// True when an import specifier points into any adapter directory. Core must
// not depend on an adapter; adapters depend on core (one-way).
function isAdapterSpecifier(specifier) {
  const raw = String(specifier ?? "").trim().replace(/\\/g, "/");
  if (!raw) return false;
  return raw === "adapters" || /(^|\/)adapters(\/|$)/.test(raw);
}

function isExemptRule(exemption, rule) {
  return Boolean(exemption) && exemption.rules.includes(rule);
}

function addViolation(state, rel, rule, violation) {
  const exemption = state.exemptionByPath.get(rel);
  if (isExemptRule(exemption, rule)) {
    exemption.suppressed += 1;
    return;
  }
  state.violations.push({
    rule,
    file: rel,
    line: violation.line ?? null,
    package: violation.package ?? null,
    token: violation.token ?? null,
    detail: violation.detail,
  });
}

function addCoreAdapterViolation(state, rel, specifier, index, text, kind) {
  addViolation(state, rel, "core-imports-adapter", {
    line: lineAt(text, index),
    token: "adapters/",
    detail: `${kind} specifier "${specifier}" reaches an adapter; core must not import adapters`,
  });
}

function scanJsImports(text, rel, state, scope) {
  const patterns = [
    { kind: "import", re: /\bimport\s+(?:[^"'`]*?\s+from\s+)?["']([^"']+)["']/g },
    { kind: "export", re: /\bexport\s+(?:[^"'`]*?\s+from\s+)["']([^"']+)["']/g },
    { kind: "dynamic import", re: /\bimport\s*\(\s*["']([^"']+)["']\s*\)/g },
    { kind: "require", re: /\brequire\s*\(\s*["']([^"']+)["']\s*\)/g },
  ];
  for (const { kind, re } of patterns) {
    re.lastIndex = 0;
    for (let match; (match = re.exec(text)) !== null; ) {
      const label = forbiddenPackage(match[1]);
      if (label) {
        addViolation(state, rel, "forbidden-import", {
          line: lineAt(text, match.index),
          package: label,
          detail: `${kind} specifier "${match[1]}" is forbidden (${label})`,
        });
      }
      if (scope === "core" && isAdapterSpecifier(match[1])) {
        addCoreAdapterViolation(state, rel, match[1], match.index, text, kind);
      }
      if (match[0].length === 0) re.lastIndex++;
    }
  }
}

function scanGoImports(text, rel, state, scope) {
  const check = (specifier, index) => {
    const label = forbiddenPackage(specifier);
    if (label) {
      addViolation(state, rel, "forbidden-import", {
        line: lineAt(text, index),
        package: label,
        detail: `Go import "${specifier}" is forbidden (${label})`,
      });
    }
    if (scope === "core" && isAdapterSpecifier(specifier)) {
      addCoreAdapterViolation(state, rel, specifier, index, text, "Go import");
    }
  };

  const single = /\bimport\s+(?:[._A-Za-z][\w.]*\s+)?["`]([^"`]+)["`]/g;
  for (let match; (match = single.exec(text)) !== null; ) {
    check(match[1], match.index);
  }

  const block = /\bimport\s*\(([\s\S]*?)\)/g;
  for (let match; (match = block.exec(text)) !== null; ) {
    const innerStart = match.index + match[0].indexOf("(") + 1;
    const inner = match[1];
    const quoted = /["`]([^"`]+)["`]/g;
    for (let q; (q = quoted.exec(inner)) !== null; ) {
      check(q[1], innerStart + q.index);
    }
  }
}

function scanRustImports(text, rel, state, scope) {
  const check = (name, index, kind) => {
    const label = forbiddenPackage(name);
    if (label) {
      addViolation(state, rel, "forbidden-import", {
        line: lineAt(text, index),
        package: label,
        detail: `${kind} "${name}" is forbidden (${label})`,
      });
    }
    if (scope === "core" && isAdapterSpecifier(name)) {
      addCoreAdapterViolation(state, rel, name, index, text, kind);
    }
  };

  const useRe = /\b(?:pub\s+)?use\s+(?:::)?([A-Za-z_][A-Za-z0-9_]*)/g;
  for (let match; (match = useRe.exec(text)) !== null; ) {
    check(match[1], match.index, "Rust use");
  }

  const externRe = /\bextern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)/g;
  for (let match; (match = externRe.exec(text)) !== null; ) {
    check(match[1], match.index, "Rust extern crate");
  }

  const pathRe = /#\[path\s*=\s*"([^"]+)"\]/g;
  for (let match; (match = pathRe.exec(text)) !== null; ) {
    check(match[1], match.index, "Rust #[path]");
  }
}

function scanCargoDependencies(text, rel, state) {
  let section = "";
  const lines = text.split(/\r?\n/);
  const addDep = (name, line) => {
    const label = forbiddenPackage(name);
    if (!label) return;
    addViolation(state, rel, "forbidden-dependency", {
      line,
      package: label,
      detail: `Cargo dependency "${name}" is forbidden (${label})`,
    });
  };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const header = line.match(/^\s*\[([^\]]+)\]\s*(?:#.*)?$/);
    if (header) {
      section = header[1].trim();
      const named = section.match(
        /(?:^|\.)(?:dependencies|dev-dependencies|build-dependencies)\.([A-Za-z0-9_-]+)$/
      );
      if (named) addDep(named[1], i + 1);
      continue;
    }
    if (/(?:^|\.)(?:dependencies|dev-dependencies|build-dependencies)$/.test(section)) {
      const kv = line.match(/^\s*([A-Za-z0-9_-]+)\s*=/);
      if (kv) addDep(kv[1], i + 1);
    }
  }
}

function scanPackageJson(text, rel, state) {
  let doc;
  try {
    doc = JSON.parse(text);
  } catch (err) {
    addViolation(state, rel, "invalid-manifest", {
      detail: `cannot parse package.json: ${err.message}`,
    });
    return;
  }
  if (doc === null || typeof doc !== "object" || Array.isArray(doc)) return;

  const addDep = (name, section) => {
    const label = forbiddenPackage(name);
    if (!label) return;
    addViolation(state, rel, "forbidden-dependency", {
      package: label,
      detail: `${section} declares "${name}" (forbidden: ${label})`,
    });
  };

  for (const section of DEP_SECTIONS) {
    const deps = doc[section];
    if (deps === null || typeof deps !== "object" || Array.isArray(deps)) continue;
    for (const name of Object.keys(deps)) addDep(name, section);
  }
  for (const section of ["bundledDependencies", "bundleDependencies"]) {
    const deps = doc[section];
    if (!Array.isArray(deps)) continue;
    for (const name of deps) addDep(String(name), section);
  }
}

function scanPathReferences(text, rel, state) {
  const lower = text.toLowerCase();
  for (const token of V1_PATH_TOKENS) {
    let index = 0;
    while ((index = lower.indexOf(token, index)) !== -1) {
      addViolation(state, rel, "v1-path-reference", {
        line: lineAt(text, index),
        token,
        detail: `contains v1 mailbox reference "${token}"`,
      });
      index += token.length;
    }
  }
}

// The read-only adapter is allowed to know the v1 data shape but not the live
// artifacts. It gets an explicit synthetic file, never a discovery path.
function scanAdapterLiveReferences(text, rel, state) {
  const lower = text.toLowerCase();
  for (const token of ADAPTER_LIVE_TOKENS) {
    let index = 0;
    while ((index = lower.indexOf(token, index)) !== -1) {
      addViolation(state, rel, "adapter-live-reference", {
        line: lineAt(text, index),
        token,
        detail: `read-only adapter references live artifact "${token}"`,
      });
      index += token.length;
    }
  }
}

function scanTextFile(root, rel, state, scope) {
  const absolute = path.join(root, rel);
  const text = fs.readFileSync(absolute, "utf8");
  const ext = path.extname(rel).toLowerCase();
  const base = path.basename(rel).toLowerCase();

  if (scope === "core") scanPathReferences(text, rel, state);
  else if (scope === "adapter") scanAdapterLiveReferences(text, rel, state);

  if (base === "package.json") {
    state.scanned.manifests += 1;
    scanPackageJson(text, rel, state);
  }

  if (ext === ".mjs" || ext === ".js" || ext === ".cjs" || ext === ".mts" ||
      ext === ".cts" || ext === ".ts" || ext === ".tsx" || ext === ".jsx") {
    scanJsImports(text, rel, state, scope);
  } else if (ext === ".go") {
    scanGoImports(text, rel, state, scope);
  } else if (ext === ".rs") {
    scanRustImports(text, rel, state, scope);
  } else if (ext === ".toml" && base === "cargo.toml") {
    scanCargoDependencies(text, rel, state);
  }
}

function collectFiles(root, relDir, state, scope) {
  const absoluteDir = path.join(root, relDir);
  let entries;
  try {
    entries = fs.readdirSync(absoluteDir, { withFileTypes: true });
  } catch (err) {
    if (err.code === "ENOENT") {
      if (scope === "core") state.warnings.push(`missing core root: ${normalizeRel(relDir)}`);
      return;
    }
    throw err;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const rel = normalizeRel(path.join(relDir, entry.name));
    if (entry.isSymbolicLink()) {
      state.scanned.symlinksSkipped += 1;
      continue;
    }
    if (entry.isDirectory()) {
      if (SKIP_DIR_NAMES.has(entry.name) || SKIP_RELATIVE_DIRS.has(rel)) {
        state.scanned.dirsSkipped += 1;
        continue;
      }
      collectFiles(root, rel, state, scope);
      continue;
    }
    if (!entry.isFile()) continue;
    const ext = path.extname(entry.name).toLowerCase();
    if (!TEXT_EXTS.has(ext)) {
      state.scanned.nonText += 1;
      continue;
    }
    state.scanned.files += 1;
    if (scope === "adapter") state.scanned.adapterFiles += 1;
    scanTextFile(root, rel, state, scope);
  }
}

function sortViolations(a, b) {
  if (a.file !== b.file) return a.file.localeCompare(b.file);
  const al = a.line ?? Number.MAX_SAFE_INTEGER;
  const bl = b.line ?? Number.MAX_SAFE_INTEGER;
  if (al !== bl) return al - bl;
  return a.rule.localeCompare(b.rule);
}

// Exemption paths are written relative to the core root (pre-M3 form). When the
// nested M3 layout is scanned, prefix the core-relative entries so the same
// exact-path contract applies without duplicating the exemption table.
function layoutExemptions(exemptions, coreRoots) {
  const nested = coreRoots.some(
    (entry) => entry === "packages/core/impl" || entry === "packages/core/conformance"
  );
  if (!nested) return exemptions;
  return exemptions.map((entry) => {
    const rel = normalizeRel(entry.path);
    if (!rel.startsWith("impl/") && !rel.startsWith("conformance/")) return entry;
    return { ...entry, path: `packages/core/${rel}` };
  });
}

export function checkBoundary({
  root = process.cwd(),
  exemptions = EXEMPTIONS,
  coreRoots = null,
  adapterRoots = ADAPTER_ROOTS,
} = {}) {
  const resolvedRoot = path.resolve(root);
  const stat = fs.statSync(resolvedRoot);
  if (!stat.isDirectory()) throw new Error(`not a directory: ${resolvedRoot}`);

  const resolvedCoreRoots = coreRoots ?? detectCoreRoots(resolvedRoot);
  const exemptionState = layoutExemptions(exemptions, resolvedCoreRoots).map((entry) => ({
    path: normalizeRel(entry.path),
    rules: [...entry.rules],
    reason: entry.reason,
    suppressed: 0,
  }));

  const state = {
    violations: [],
    warnings: [],
    scanned: {
      files: 0,
      manifests: 0,
      adapterFiles: 0,
      dirsSkipped: 0,
      symlinksSkipped: 0,
      nonText: 0,
    },
    exemptionByPath: new Map(exemptionState.map((entry) => [entry.path, entry])),
  };

  for (const coreRoot of resolvedCoreRoots) collectFiles(resolvedRoot, coreRoot, state, "core");
  if (resolvedCoreRoots.includes("packages/core/impl")) {
    for (const rel of EXTRA_CORE_ENTRIES) {
      const absolute = path.join(resolvedRoot, rel);
      if (!fs.existsSync(absolute)) continue;
      const entryStat = fs.lstatSync(absolute);
      if (entryStat.isDirectory()) {
        collectFiles(resolvedRoot, rel, state, "core");
      } else if (entryStat.isFile()) {
        state.scanned.files += 1;
        scanTextFile(resolvedRoot, rel, state, "core");
      }
    }
  }
  for (const adapterRoot of adapterRoots) collectFiles(resolvedRoot, adapterRoot, state, "adapter");

  // package.json at the repository root is core package metadata even though
  // it sits outside impl/ and conformance/.
  const rootManifest = path.join(resolvedRoot, "package.json");
  if (fs.existsSync(rootManifest)) {
    const manifestStat = fs.lstatSync(rootManifest);
    if (manifestStat.isSymbolicLink()) {
      state.scanned.symlinksSkipped += 1;
    } else if (manifestStat.isFile()) {
      state.scanned.files += 1;
      scanTextFile(resolvedRoot, "package.json", state, "core");
    }
  }

  const unusedExemptions = exemptionState
    .filter((entry) => entry.suppressed === 0)
    .map(({ path: entryPath, rules, reason }) => ({
      path: entryPath,
      rules,
      reason,
    }));

  return {
    ok: state.violations.length === 0,
    root: resolvedRoot,
    scope: [...resolvedCoreRoots],
    adapterScope: [...adapterRoots],
    scanned: state.scanned,
    violations: state.violations.sort(sortViolations),
    exemptions: exemptionState,
    unusedExemptions,
    warnings: state.warnings,
  };
}

export function formatReport(result) {
  const lines = [
    "Mail-Fabric core boundary guard (read-only)",
    `root: ${result.root}`,
    `scope: ${result.scope.map((entry) => `${entry}/`).join(", ")} + ` +
      `${result.adapterScope.map((entry) => `${entry}/`).join(", ")} + package.json manifests`,
    `scanned: ${result.scanned.files} text file(s) (${result.scanned.adapterFiles} adapter), ` +
      `${result.scanned.manifests} manifest(s); ` +
      `skipped ${result.scanned.dirsSkipped} dir(s), ${result.scanned.symlinksSkipped} symlink(s), ` +
      `${result.scanned.nonText} non-text file(s)`,
  ];

  const applied = result.exemptions.filter((entry) => entry.suppressed > 0);
  const suppressed = applied.reduce((total, entry) => total + entry.suppressed, 0);
  lines.push(
    `exemptions: ${applied.length}/${result.exemptions.length} applied, ${suppressed} suppression(s)`
  );
  for (const entry of applied) {
    lines.push(
      `  - ${entry.path} [${entry.rules.join(", ")}] x${entry.suppressed}: ${entry.reason}`
    );
  }
  if (result.unusedExemptions.length > 0) {
    lines.push("unused exemptions (visible, not a failure):");
    for (const entry of result.unusedExemptions) {
      lines.push(`  - ${entry.path} [${entry.rules.join(", ")}]`);
    }
  }
  for (const warning of result.warnings) lines.push(`warning: ${warning}`);

  if (result.ok) {
    lines.push("PASS: no forbidden imports, dependencies, adapter imports, or v1/live-artifact references");
  } else {
    lines.push(`FAIL: ${result.violations.length} boundary violation(s)`);
    for (const violation of result.violations) {
      const location = violation.line ? `${violation.file}:${violation.line}` : violation.file;
      lines.push(`  - [${violation.rule}] ${location}: ${violation.detail}`);
    }
  }
  return lines.join("\n");
}

function usage() {
  return [
    "usage: node packages/core/bin/mf-boundary-check.mjs [--root <dir>] [--json]",
    "",
    "  --root <dir>  repository root to scan (default: this repository)",
    "  --json        print machine-readable JSON",
    "",
    "Exit codes: 0 clean, 1 boundary violations, 2 usage/read error.",
  ].join("\n");
}

function parseArgs(argv) {
  const opts = {
    root: REPO_ROOT,
    json: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--root") {
      const value = argv[++i];
      if (!value) throw new Error("--root requires a directory");
      opts.root = path.resolve(value);
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--help" || arg === "-h") {
      opts.help = true;
    } else {
      throw new Error(`unknown option: ${arg}`);
    }
  }
  return opts;
}

export function main(argv = process.argv.slice(2)) {
  let opts;
  try {
    opts = parseArgs(argv);
  } catch (err) {
    console.error(`boundary guard: ${err.message}`);
    console.error(usage());
    return 2;
  }
  if (opts.help) {
    console.log(usage());
    return 0;
  }

  let result;
  try {
    result = checkBoundary({ root: opts.root });
  } catch (err) {
    console.error(`boundary guard: ${err.message}`);
    return 2;
  }

  if (opts.json) console.log(JSON.stringify(result, null, 2));
  else console.log(formatReport(result));
  return result.ok ? 0 : 1;
}

const invokedDirectly = (() => {
  if (!process.argv[1]) return false;
  try {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  process.exitCode = main();
}
