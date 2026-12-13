# Public beta gates (draft)

> **Superseded in part on 2026-12-14.** The repository is now public; branch protection (7 required
> checks), secret scanning/push protection, the `release` environment reviewer and Dependabot are
> enabled per owner remote verify. The "blocked by private free plan" status below is historical.
> Current state and evidence: [`docs/audit/audit-scope-20261214.md`](./audit/audit-scope-20261214.md) §2.1.
> The beta.1 release workflow ran (run `49119908882` success); the current M4.1 signed path has not.

Date: 2026-12-13.
Scope: internal alpha -> public beta. This is a checklist, not a release approval.

## Owner decisions

```text
[ ] final public name: keep mail-fabric or choose another
[ ] trademark/domain/npm/GitHub org checks
[ ] public repository GO (private -> public)
[ ] public release GO and date
[ ] who owns security reports after publication
```

Current working name remains `mail-fabric`; no rename has been performed.

## Recorded status (2026-12-13)

```text
name: keep mail-fabric (owner)
Dependabot alerts + security updates: ENABLED
release environment `release` with v* tag policy: CREATED
required reviewer: BLOCKED by private free plan (422)
branch protection: BLOCKED by private free plan (403)
secret scanning / push protection: BLOCKED by private free plan (422)
decision: accept limits for private phase; enable at public switch
runbook: docs/public-beta-release-runbook-20261213.md
```


## Repository gates

```text
[ ] public/private decision recorded
[ ] branch protection on master
[ ] required CI checks enabled
[ ] secret scanning / push protection
[ ] Dependabot / dependency review
[ ] SECURITY.md private reporting enabled
[ ] CODE_OF_CONDUCT.md contact reachable
[ ] issue/PR templates
[ ] release permissions limited
```

## Release gates

```text
[ ] version 0.1.0-beta.1 (or approved version)
[ ] release notes from alpha.2
[ ] annotated/signed tag policy
[ ] checksums / SBOM
[ ] no private paths, credentials or hostnames
[ ] npm package remains private or publish decision recorded
[ ] clean-clone install/quickstart verified
```

## Security gates

```text
[ ] Node QUIC removal retained (no @matrixai/quic)
[ ] Rust QUIC feature-gated; ring/quinn out of default build
[ ] Go quic-go dependency pinned and reviewed
[ ] dependency advisories reviewed for Node/Go/Rust
[ ] mTLS, ACL, RIK, quota limits documented
[ ] no production/DSH/mailbox state in repo or artifacts
```

## Documentation gates

```text
[ ] standalone quickstart
[ ] adapter authoring guide
[ ] protocol/transport limits
[ ] QUIC support matrix and build requirements
[ ] RIK CLI import/export + quota CLI docs
[ ] known gaps and non-goals
```

## Acceptance

```text
[ ] clean clone builds and tests
[ ] two generic agents exchange messages
[ ] restart/recovery works
[ ] L3 conformance passes
[ ] optional QUIC jobs are non-blocking
[ ] public repository has no private-path/credential finding
```

## Current evidence

```text
master 29c023b (local; remote cbf0dcc)
alpha.2 tag cbf0dcc
npm test 204 pass / 1 skip
npm run check PASS
cargo test 137 pass
L3 228/228
hygiene PASS
```

## Non-goals until approved

```text
no public switch
no npm publish
no production deployment
no live mailbox/DSH access
```
