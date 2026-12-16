# Versioning policy — mail-fabric

Status: adopted for the internal alpha on 2026-12-12; updated for the
`0.1.0-beta.2` release candidate on 2026-12-16.
Applies to the repository packages and the release tags; it does not change the
frozen protocol.

## Two independent versions

- **Package / release version** — SemVer, currently `0.1.0-beta.2` (local release
  candidate; tag pending). This is the version of the repository and its
  `@mail-fabric/core` workspace package.
- **Protocol version** — `mf/1.0.0` (wire version `mf/0`). The protocol is frozen by
  [`spec/freeze-mf-1.0.0.json`](../spec/freeze-mf-1.0.0.json) and is versioned
  independently. Package `0.1.0-beta.2` does not mean protocol `0.1.0`, and a package
  release does not imply a protocol change.

## Pre-1.0 rules

- `0.1.0-alpha.N` — internal alphas. No compatibility promise; interfaces may change.
- `0.1.0-beta.N` — public beta, once the public-release gates are met. Still pre-1.0.
- `0.1.0` — first stable package release; SemVer compatibility applies from `1.0.0`.
- A patch release must not change the frozen wire format. A protocol change requires a
  new owner-approved freeze and a new manifest, never an in-place edit to `spec/`.
- All workspace and implementation versions move together while the repository is a
  single release unit; per-package independent versioning is later work.
- The root `package.json` version is the source of truth. The other version surfaces
  (`package-lock.json`, `packages/core/package.json`, the Rust `Cargo.toml`/`Cargo.lock`,
  the Go/Rust/Node implementation manifests and the Node registry, Node RIK, Rust
  registry and Rust RIK CLI `--version` output — 13 surfaces) are checked by
  `npm run release:version`; a release tag must match them.
- Bump procedure: edit the root and core versions, the Rust package version, the
  implementation version constants and the lockfile entries together, then run
  `npm run release:version`; do not bump one surface alone. The `v0.1.0-alpha.2` line
  initially drifted (Go/Rust/CLI surfaces said `alpha.1`) and was aligned on 2026-12-13.

## Tags and publication

- Release tags are annotated `v<package-version>` tags, for example
  `v0.1.0-beta.1` or the planned `v0.1.0-beta.2`.
- Tag signing is recommended and is an owner decision; annotated tags are mandatory.
  The release workflow refuses a lightweight tag.
- A tag points at a commit whose tree passed the release gate. The tag is local until
  the owner explicitly approves a push or a public release.
- No `git push`, npm publish or GitHub release is performed by a release worktree.
- Both the root package and `@mail-fabric/core` stay `private: true` until the public
  release decision.

## Release gate

A release candidate must pass, from a clean clone:

- `npm run check` (freeze, L0, boundary, hygiene, Node tests, Node L1);
- `npm run boundary:check` explicitly;
- L0 static spec lint and the frozen manifest check;
- L1 for Node, Go and Rust (`npm run conformance:all`);
- L2 shared slice (`npm run conformance:l2`);
- L3 transport/security/state-machine matrix (`npm run conformance:l3`);
- Go `vet`, `test` and `build`;
- Rust `cargo test --locked` and `cargo build --release --locked`;
- `npm run release:version` (all version surfaces + tag), `npm run release:sbom`,
  `npm run release:checksums -- --verify` and the dependency scans described in
  [`release-engineering-20261213.md`](./release-engineering-20261213.md).

No live mailbox, credential store, production service or DSH mailbox is accessed. The
frozen `spec/` tree is not edited by a release candidate.

## Current release line

| Package version | Tag | Status |
|---|---|---|
| `0.1.0-alpha.1` | `v0.1.0-alpha.1` | Internal alpha; local tag only, not published |
| `0.1.0-alpha.2` | `v0.1.0-alpha.2` | Internal alpha; local tag only, not published; implementation version strings aligned on 2026-12-13 |
| `0.1.0-beta.1` | `v0.1.0-beta.1` | Public beta; annotated tag `775e1b9` → commit `542204b`; tag pushed, public repository; not npm-published |
| `0.1.0-beta.2` | `v0.1.0-beta.2` (planned) | Release candidate prepared on `release/beta-2-20261216` from `master` `e407629`; **no tag, no push, no publish**; owner tag/signing plan in [`releases/v0.1.0-beta.2-tag-signing-plan.md`](./releases/v0.1.0-beta.2-tag-signing-plan.md) |
