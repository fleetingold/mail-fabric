# Architecture boundary — core vs DSH adapter

Status: binding for the current `mail-fabric` codebase.
Date: 2026-12-11

## 1. What the core is

The core is:

> message sending, delivery and routing between agents/sessions across platforms and networks.

It is **not**:

- an email system
- an MTA
- a DSH plugin
- a `.session-mailbox` implementation
- a role/owner file format for DSH

## 2. Package boundary

```text
packages/core/        # protocol, envelope, broker, transport, realms, roles (M3, 2026-12-12)
  no DSH imports
  no .session-mailbox paths
  no owner.json
  no cordis
  no @deepseek-ai/* dependency

spec/                 # frozen mf/1.0.0 release; stays at the repo root
  release manifest binds spec/... paths and its SHA256

adapters/dsh-v1/      # predecessor bridge only (M2, 2026-12-11)
  read-only synthetic v1 importer
  never reads live v1 state; never imported by core

migrate/              # deprecated compatibility shim only
  delegates to adapters/dsh-v1/; not core, not a second implementation

adapters/dsh-v2/      # future DSH integration only
  thin plugin/CLI wrapper over core
```

The core must run standalone:

```text
mail-fabric broker ...
mail-fabric send ...
mail-fabric recv ...
```

No DSH process, profile, mailbox or credential is required.

## 3. Hard rules

1. `core/` must not import `dsh-session-mail`, `@deepseek-ai/*`, `cordis`, or any DSH type.
2. `core/` must not reference `.session-mailbox`, `owner.json`, role inboxes, or DSH session IDs.
3. DSH-specific file formats live only under `adapters/dsh-v1/`.
4. v1 is a **migration source**, not the core model.
5. The core protocol must be defined by language-neutral spec/vectors, not by DSH behavior.
6. Dogfood of the core must use generic agents, not the live DSH mailbox.
7. Any DSH integration is a separate adapter/package and can be deleted without breaking core.
8. Core must not import any adapter under `adapters/`; the dependency is one-way
   (adapters depend on core, never the reverse).
9. `adapters/dsh-v1/` is read-only and synthetic-only: it accepts one explicit
   `--input` file, never discovers or opens `.session-mailbox`, `owner.json`,
   role/credential stores, DPAPI or any production state, and uses no network.

## 4. CI guards

Implemented 2026-12-11 (read-only):

```text
packages/core/bin/mf-boundary-check.mjs        # guard; exit 1 on violation
packages/core/conformance/test/mf-boundary-check.test.mjs  # 21 positive/negative cases (M2)
npm run boundary:check
npm run boundary:test
npm run adapter:test                         # adapter-owned read-only tests
.github/workflows/core-boundary.yml          # CI
```

Scan scope: `packages/core/impl/`, `packages/core/conformance/`, the core entry
(`packages/core/index.mjs`, `package.json`, `lib/`, `bin/`), `package.json`
manifests, and the read-only `adapters/dsh-v1/` scope (optional for temporary
fixtures). The guard checks JS/TS static/dynamic imports, `require`,
`export ... from`, Go imports, Rust `use`/`extern crate`/`#[path]`, Cargo
dependency keys, `package.json` dependency sections, case-insensitive
`.session-mailbox` / `owner.json` references in core text files, core imports
that reach `adapters/`, and case-insensitive `.session-mailbox` / `owner.json` /
`.credentials` / DPAPI references in adapter text files.

Current result (M3): **104 text files (3 adapter) + 2 manifests, 0 violations,
6/6 exact-path exemptions, 44 suppressions.** The extra 5 files and second
manifest are the new core entry/package/layout/bin wrappers; the exemption
count did not change.

Exemptions are exact-path with a stated reason, never directory-wide (paths are
core-relative in the table and prefixed with `packages/core/` when the nested
layout is scanned):

```text
conformance/bin/mf-boundary-check.mjs        # guard's own detector constants
conformance/test/mf-boundary-check.test.mjs  # negative-fixture tests
adapters/dsh-v1/test/adapter-boundary.test.mjs  # adapter live-artifact deny-list
impl/node/src/boundary.mjs                   # realm boundary deny-list
impl/go/internal/boundary/boundary.go        # realm boundary deny-list
impl/rust/src/boundary.rs                    # realm boundary deny-list
```

The three realm validators only compare v1 artifact names to reject them; they
never read those paths. The adapter test holds the live-artifact deny-list that
its source scan asserts against. This is a static source/metadata guard, not a
runtime sandbox. "Core runs without DSH installed" remains a separate runtime
check.

## 5. Naming

`mail-fabric` is an internal codename.  
The formal name is not chosen yet.  
The core name must not contain `dsh`.

## 6. Current correction

The earlier dogfood task mentioned a v1 fixture. That is moved out of core dogfood:

```text
core dogfood: generic agents only
v1 fixture: adapters/dsh-v1 tests only
```

M2 (2026-12-11) executed that split in the current repository: the importer,
fixture and tests live under `adapters/dsh-v1/`; `migrate/v1-import.mjs` is a
deprecated shim for backward compatibility. M3 (2026-12-12) executed the first
layout slice: `impl/`, `conformance/` and `bench/` now live under
`packages/core/`, while the frozen `spec/` stays at the repository root until a
new owner-approved release re-binds the manifest.
