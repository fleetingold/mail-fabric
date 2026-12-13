// Shared helpers for the release-engineering scripts.
//
// These scripts are dependency-free: they run with the repository's Node
// version and never install packages. They only read repository files, git
// metadata and (for OSV) the public OSV API.

import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
  ".."
);

export function run(command, args, options = {}) {
  return execFileSync(command, args, {
    cwd: options.cwd ?? REPO_ROOT,
    encoding: "utf8",
    stdio: options.stdio ?? ["ignore", "pipe", "pipe"],
    maxBuffer: 64 * 1024 * 1024,
    ...options,
  });
}

export function git(args, options = {}) {
  return run("git", args, options).trim();
}

export function readText(file) {
  return fs.readFileSync(file, "utf8");
}

export function readJson(file) {
  return JSON.parse(readText(file));
}

export function writeText(file, text) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
}

export function sha256(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

export function sha256File(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

export function toPosix(value) {
  return value.split(path.sep).join("/");
}

export function walkFiles(dir, options = {}) {
  const root = path.resolve(dir);
  const files = [];
  const stack = [""];
  while (stack.length > 0) {
    const rel = stack.pop();
    const abs = path.join(root, rel);
    for (const entry of fs.readdirSync(abs, { withFileTypes: true })) {
      const child = rel === "" ? entry.name : path.join(rel, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (options.skipDirs?.includes(entry.name)) continue;
        stack.push(child);
      } else if (entry.isFile()) {
        files.push(child);
      }
    }
  }
  files.sort((a, b) => toPosix(a).localeCompare(toPosix(b)));
  return files;
}

export function parseArgs(argv, spec) {
  const opts = { ...spec.defaults };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.help = true;
      continue;
    }
    const key = spec.flags?.[arg];
    if (key) {
      opts[key] = true;
      continue;
    }
    const valueKey = spec.values?.[arg];
    if (valueKey) {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`${arg} requires a value`);
      }
      opts[valueKey] = value;
      i += 1;
      continue;
    }
    throw new Error(`unknown argument: ${arg}`);
  }
  return opts;
}

export function fail(message) {
  const error = new Error(message);
  error.exitCode = 1;
  throw error;
}

// Deterministic SPDX element id from the component identity. The readable
// name is kept in `name`; the id only has to be stable and valid.
export function spdxId(kind, name, version) {
  const digest = sha256(`${kind}\0${name}\0${version}`).slice(0, 16);
  return `SPDXRef-Package-${digest}`;
}

// OSV/pub package purl. PURL spec keeps the npm scope encoded as %40.
export function purlName(npmName) {
  if (!npmName.startsWith("@")) return npmName;
  return `%40${npmName.slice(1)}`;
}

export function repoRelative(file) {
  return toPosix(path.relative(REPO_ROOT, path.resolve(file)));
}
