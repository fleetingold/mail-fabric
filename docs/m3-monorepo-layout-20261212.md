# M3 — first monorepo-layout slice

Status: **first slice complete, 2026-12-12.** Worktree
`C:\Users\USER\source\repos\mail-fabric-m3-layout`, branch `feat/m3-layout`, based
on `master` `7b52050` (M2); code commit `73ae2c9` (this record is the docs
commit). The task moved the core trees under `packages/core/`,
added a workspace root and a stable core entry/path resolver, and kept the root
scripts as the single command surface. No rename, no merge into
`dsh-custom-plugins`, no repository move, no production/mailbox/credential
access and no push.

## 1. Layout before and after

Before (M2, `7b52050`):

```text
package.json
impl/{node,go,rust}/           core implementation
conformance/                   core harness (bin, lib, l2, l3, scenarios, test)
bench/                         core benches and reports
spec/                          frozen mf/1.0.0 release
adapters/dsh-v1/               read-only synthetic v1 adapter
migrate/                       deprecated adapter compatibility shim
scripts/                       release/evidence tooling
docs/
```

After (this slice):

```text
package.json                   private workspace root; workspaces ["packages/*"]; unified scripts
packages/
  core/
    package.json               @mail-fabric/core (private)
    index.mjs                  stable core entry (release/protocol/paths/harness exports)
    lib/layout.mjs             M3 path compatibility layer
    bin/mf-conformance.mjs     stable core CLI wrapper
    bin/mf-boundary-check.mjs  stable core CLI wrapper
    impl/{node,go,rust}/       moved unchanged
    conformance/               moved unchanged
    bench/                     moved unchanged
adapters/dsh-v1/               unchanged, still independent
spec/                          unchanged at the repository root
migrate/                       unchanged deprecated shim
scripts/                       root tooling; paths updated
docs/
```

`git mv` moved `impl/`, `conformance/` and `bench/` with history; their relative
imports (`conformance/l3` → `../../impl/node`, `bench` → `../conformance`) still
resolve because the three trees moved together. The frozen `spec/` was **not**
moved: `spec/freeze-mf-1.0.0.json` records `spec/...` artifact paths and its
SHA256 is the release identity. Relocating it would change the release manifest;
that needs an owner-approved new release, not a layout patch.

## 2. Path compatibility layer

`packages/core/lib/layout.mjs` is the single layout authority:

```text
CORE_ROOT      <repo>/packages/core
REPO_ROOT      <repo>
SPEC_DIR       <repo>/spec            (retained at root)
resolveCoreRoot(root)                 accepts repo root or core root; flat pre-M3
                                      checkouts are returned unchanged
findRepoRoot(start)                   nearest ancestor owning
                                      spec/freeze-mf-1.0.0.json
corePaths(root)                       frozen {repoRoot, coreRoot, specDir,
                                      implDir, conformanceDir, benchDir}
PATHS                                 layout resolved from the module location
```

The conformance runner/control client resolve `impl/` through
`resolveCoreRoot()`, so `mf-impl.json` keeps `cwd: "impl/<id>"` (core-relative)
and works in both layouts. The L3 harness, boundary guard, bench harness, Node
tests, Rust interop driver and evidence/WSL scripts now derive the spec root
through the layout module instead of hard-coded `../../spec`.

Stable core entry (exercised by the root scripts):

- `packages/core/index.mjs` — exports `RELEASE`, `PROTOCOL`, layout paths,
  `loadSpec`/`lintSpec` and `listImpls`/`runConformance`.
- `packages/core/bin/mf-conformance.mjs` — `npm run lint:spec`, `conformance:*`.
- `packages/core/bin/mf-boundary-check.mjs` — `npm run boundary:check`.
- `packages/core/package.json` — private package with mirrored core-level
  scripts and `bin` entries; no dependencies.

Root `package.json` remains the command surface (`verify:freeze`, `lint:spec`,
`boundary:check`, `boundary:test`, `adapter:test`, `test`, `conformance:*`,
`migrate:*`, `bench:*`, `check`); only its paths changed.

## 3. Boundary guard

The read-only guard now scans the M3 core roots and the new core entry:

```text
scope: packages/core/impl/, packages/core/conformance/ + adapters/dsh-v1/ + package.json manifests
extra core entries: packages/core/index.mjs, packages/core/package.json,
                    packages/core/lib/, packages/core/bin/
scanned: 104 text file(s) (3 adapter), 2 manifest(s); 6/6 exemptions, 44 suppressions
```

`CORE_ROOTS` is the M3 pair and `LEGACY_CORE_ROOTS` (`impl/`, `conformance/`) is
still auto-selected for flat fixtures/pre-M3 checkouts, so the 21 guard tests and
their temporary fixtures are unchanged. Exemption paths stay written in
core-relative form and are prefixed with `packages/core/` only when the nested
layout is scanned. This adds 5 scanned files (the core entry/package/layout/bin
wrappers) and one manifest; no violation, and no exemption was added or widened.

## 4. Verification (baseline vs after)

Both runs are in the same worktree. Baseline ran at `7b52050` before any edit;
after ran on the pre-commit working tree that became code commit `73ae2c9`
(docs-only changes follow). Toolchains: Node 24.14.0, Go 1.27.5,
Rust/Cargo 1.99.1. No `--allow-unavailable`. Evidence:
`C:\Users\USER\obs\mail-fabric-m3\baseline` and
`C:\Users\USER\obs\mail-fabric-m3` (logs `before`/`after` names).

| Gate | Baseline (`7b52050`) | After layout | Drift |
|---|---|---|---|
| `npm run verify:freeze` | PASS, 20 artifacts, `2ee04aec…` | PASS, 20 artifacts, `2ee04aec…` | none |
| `npm run lint:spec` (L0) | 135/135 | 135/135 | none |
| `npm run boundary:check` | PASS, 99 files (3 adapter), 1 manifest, 6/6, 44 suppressions | PASS, 104 files (3 adapter), 2 manifests, 6/6, 44 suppressions | +5 core-entry files, +1 manifest, 0 violations |
| `npm test` | 66: 65 pass, 1 skip, 0 fail | 66: 65 pass, 1 skip, 0 fail | none |
| `npm run conformance:node` | 161 pass / 0 fail / 9 skip | 161 / 0 / 9 | none |
| `npm run conformance:all` | 213 / 0 / 9 / 0 unavailable | 213 / 0 / 9 / 0 | none |
| `npm run conformance:l2` | 33/33 | 33/33 | none |
| `npm run conformance:l3` | 162/162 | 162/162 | none |
| `go test ./...` (core/impl/go) | PASS (4 packages) | PASS (4 packages) | none |
| `go build … ./cmd/mf-broker` | PASS | PASS | none |
| `cargo test` (core/impl/rust) | 44/44 | 44/44 | none |
| `cargo build --release` | PASS | PASS | none |
| `npm run check` | PASS | PASS | none |

The skip is the pre-existing Windows Unix-socket case. `git diff -- spec` is
empty; `spec/freeze-mf-1.0.0.json` is byte-identical, so protocol, schemas,
vectors and conformance semantics did not drift. The only intentional output
change is the boundary report path scope/counts.

## 5. Remaining (not done in this slice)

- `spec/` is still at the repository root. Moving it under `packages/core`
  requires a new frozen-release manifest (paths and SHA256) and owner approval.
- The target layout in `docs/repository-strategy-20261211.md` also has
  `packages/protocol` and `packages/cli`; only `packages/core` exists now.
- No `pnpm-workspace.yaml`, `go.work`, Cargo workspace or `Makefile/justfile`
  yet; the root npm scripts are the unified entry.
- Old literal paths (`impl/…`, `conformance/…`, `bench/…`) are not kept as
  shims. Consumers must use the root scripts or `packages/core` entry; docs
  were updated, but external scripts that hard-code the old paths will need a
  one-line path update.
- CI still runs only the boundary guard steps; the full matrix is unchanged.
- No push, no merge, no rename, no adapter/repo move.

## 6. Rollback

Revert the layout commit(s) on `feat/m3-layout`, or delete the worktree/branch.
`git mv packages/core/impl impl` etc. restores the exact M2 tree; `spec/` and
the freeze manifest were never touched. No external state was changed.
