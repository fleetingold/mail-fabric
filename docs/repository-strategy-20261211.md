# Repository strategy — independent monorepo

Status: target architecture, not executed yet.
Date: 2026-12-11.

## Decision

The project should become an **independent monorepo** when adapters multiply.

It should **not** be placed inside `dsh-custom-plugins`.

```text
independent repo (name tentative)
  packages/
  adapters/
  impl/
  spec/
  conformance/
  bench/
  docs/
```

Current `mail-fabric` remains the working repository until the core dogfood
and boundary checks pass.

## Target layout

```text
mail-fabric/                 # future independent repo
  package.json               # private root
  pnpm-workspace.yaml        # JS/TS packages
  go.work                    # Go workspace
  Cargo.toml                 # Rust workspace
  packages/
    protocol/                # schemas, vectors, spec bindings
    core/                    # broker / routing / delivery
    cli/
  adapters/
    dsh-v1/                  # read-only migration adapter
    dsh-v2/                  # future DSH plugin
    mcp/                     # future
    http/                    # future
  impl/
    go/                      # Go implementation
    rust/                    # Rust implementation
  spec/
  conformance/
  bench/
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

No single package manager is expected to own all languages.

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
core dogfood is not complete
boundary guards are not automated yet
formal name is not selected
public target should not be locked before M1
```

## Migration order

```text
M1: generic core dogfood in current repo
M2: adapter split under adapters/
M3: independent monorepo layout
M4: public beta
```

The move is a layout change, not a rewrite. Protocol and conformance must remain
unchanged during the move.
