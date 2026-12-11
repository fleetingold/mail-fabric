# Repository strategy — independent monorepo

Status: target architecture, first M3 slice executed 2026-12-12 in
`mail-fabric-m3-layout` (`feat/m3-layout`, no push). M1 (generic core dogfood +
automated boundary guard) passed and M2 (read-only adapter split under
`adapters/dsh-v1/`) landed on 2026-12-11. The first M3 slice moved
`impl/`, `conformance/` and `bench/` under `packages/core/`, added the
workspace root and a stable core entry; the frozen `spec/` stays at the
repository root until an owner-approved release can re-bind the manifest.
The remaining layout work (`packages/protocol`, `packages/cli`, multi-language
workspace files) is still deferred.
Date: 2026-12-11 (updated 2026-12-12).

## Decision

The project should become an **independent monorepo** when adapters multiply.

It should **not** be placed inside `dsh-custom-plugins`.

```text
independent repo (name tentative)
  packages/
  adapters/
  spec/
  docs/
```

Current `mail-fabric` remains the working repository. The M1 gate (core
dogfood and automated boundary checks) passed on 2026-12-11; the first M3 slice
moved the core implementation/harness/bench trees under `packages/core/` on
2026-12-12, with the frozen `spec/` retained at the root and no rename or push.

## Target layout

```text
mail-fabric/                 # future independent repo
  package.json               # private root; workspaces ["packages/*"] (landed)
  pnpm-workspace.yaml        # future JS/TS packages
  go.work                    # future Go workspace
  Cargo.toml                 # future Rust workspace
  packages/
    protocol/                # future; spec/ retained at root for mf/1.0.0
    core/                    # landed 2026-12-12: entry + impl + conformance + bench
    cli/                     # future
  adapters/
    dsh-v1/                  # read-only migration adapter
    dsh-v2/                  # future DSH plugin
    mcp/                     # future
    http/                    # future
  spec/                      # frozen mf/1.0.0 release (root, unchanged)
  migrate/                   # deprecated adapter shim
  scripts/                   # release/evidence tooling
  docs/
```

## Multi-language workspaces

This is a multi-language monorepo, not a single pnpm workspace.

```text
JS/TS: pnpm-workspace.yaml
Go:    go.work
Rust:  Cargo workspace
root:  Makefile / justfile / task runner
CI:    matrix for Node, Go, Rust
```

No single package manager is expected to own all languages. The first M3 slice
uses the root `package.json` npm workspace only; `pnpm-workspace.yaml`,
`go.work`, the Cargo workspace and a task runner are still future work.

## Adapter boundary

```text
core does not import any adapter
adapters depend on core
adapter can be removed without breaking core
```

Each adapter declares:

```text
supported protocol version
supported core version
```

## Versioning

```text
protocol: mf/1.x, independent
core:     independent semver
adapter:  independent semver + supported protocol range
```

## Why monorepo

```text
core + adapter can change in one commit
one conformance suite
no adapter version drift
one CI
public boundary is explicit
```

## Why not dsh-custom-plugins

```text
public project must not be defined by DSH
DSH is one adapter, not the repository identity
v1 is predecessor, not the core model
```

## Why not now

```text
formal name is not selected
public target should not be locked before naming
M3 first slice executed (packages/core + workspace root, 2026-12-12)
M3 remainder (spec/protocol move, packages/cli, multi-language workspaces) is not executed
M1/M2 and the M3 slice are complete; the remaining layout still needs explicit owner approval
```

## Migration order

```text
M1: generic core dogfood in current repo   (done 2026-12-11)
M2: adapter split under adapters/          (done 2026-12-11; read-only dsh-v1)
M3: independent monorepo layout            (first slice 2026-12-12; spec/ retained at root)
M4: public beta
```

The move is a layout change, not a rewrite. Protocol and conformance must remain
unchanged during the move. M1/M2 passing does not itself authorize the layout
move; the M3 slice stayed in a worktree and did not rename, publish or push.
