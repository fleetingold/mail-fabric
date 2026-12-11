// Layout resolution for the Mail-Fabric monorepo (M3 path compatibility layer).
//
// Before M3 the core tree sat at the repository root (`impl/`, `conformance/`,
// `bench/`). M3 moved those three trees under `packages/core/`; the frozen
// protocol release (`spec/`) deliberately stays at the repository root because
// `spec/freeze-mf-1.0.0.json` records `spec/...` paths and its SHA256 is the
// release identity. This module is the single place that knows both layouts so
// scripts and tests never hard-code one of them.
//
// It only performs synchronous existence checks: no network, no environment
// mutation, no process spawning, no writes.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const LIB_DIR = path.dirname(fileURLToPath(import.meta.url));

/** This package's root: `<repo>/packages/core`. */
export const CORE_ROOT = path.resolve(LIB_DIR, "..");

/** Repository root that owns `spec/`, `adapters/`, `docs/` and `migrate/`. */
export const REPO_ROOT = path.resolve(CORE_ROOT, "..", "..");

/** Frozen protocol release directory (retained at the repository root). */
export const SPEC_DIR = path.join(REPO_ROOT, "spec");

function isDirectory(candidate) {
  try {
    return fs.statSync(candidate).isDirectory();
  } catch {
    return false;
  }
}

/**
 * Walk up from `start` to the repository root (the directory that owns the
 * frozen `spec/freeze-mf-1.0.0.json` release manifest).
 */
export function findRepoRoot(start = CORE_ROOT) {
  let dir = path.resolve(start);
  for (;;) {
    if (fs.existsSync(path.join(dir, "spec", "freeze-mf-1.0.0.json"))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return REPO_ROOT;
}

/**
 * Resolve the directory that owns `impl/`, `conformance/` and `bench/`.
 *
 * Accepts either the repository root (M3 layout: returns `packages/core`) or
 * that core directory itself. A flat pre-M3 checkout is returned unchanged, so
 * the resolver is a compatibility layer rather than a second layout.
 */
export function resolveCoreRoot(root = REPO_ROOT) {
  const resolved = path.resolve(root);
  const nested = path.join(resolved, "packages", "core");
  if (isDirectory(path.join(nested, "impl")) || isDirectory(path.join(nested, "conformance"))) {
    return nested;
  }
  return resolved;
}

/** Resolve the frozen spec directory from either repository or core root. */
export function resolveSpecDir(root = REPO_ROOT) {
  const repoRoot = findRepoRoot(root);
  return path.join(repoRoot, "spec");
}

/** All layout paths used by the core scripts, resolved once and frozen. */
export function corePaths(root = REPO_ROOT) {
  const repoRoot = findRepoRoot(root);
  const coreRoot = resolveCoreRoot(root);
  return Object.freeze({
    repoRoot,
    coreRoot,
    specDir: path.join(repoRoot, "spec"),
    implDir: path.join(coreRoot, "impl"),
    conformanceDir: path.join(coreRoot, "conformance"),
    benchDir: path.join(coreRoot, "bench"),
  });
}

/** Layout resolved from this module's real location. */
export const PATHS = corePaths(CORE_ROOT);
