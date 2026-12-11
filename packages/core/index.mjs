// Stable entry point for @mail-fabric/core (M3 layout).
//
// Consumers should import this module instead of reaching into `impl/` or
// `conformance/` paths. Paths are layout-derived through ./lib/layout.mjs, which
// also understands the pre-M3 flat layout.

export const RELEASE = "mf/1.0.0";
export const PROTOCOL = "mf/0";
export const WIRE_MAJOR = 0;

export {
  CORE_ROOT,
  REPO_ROOT,
  SPEC_DIR,
  PATHS,
  corePaths,
  findRepoRoot,
  resolveCoreRoot,
  resolveSpecDir,
} from "./lib/layout.mjs";

export { loadSpec, lintSpec, summarizeChecks } from "./conformance/lib/spec.mjs";
export { listImpls, runConformance } from "./conformance/lib/runner.mjs";
