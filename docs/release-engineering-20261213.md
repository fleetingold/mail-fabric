# Release engineering gate — 2026-12-13 (WIP)

Status: **WIP** — worktree created and evidence capture started. This file is the
deliverable for the release-engineering gate requested in mailbox message
`20261213-194550-78028617`.

## Baseline

| Fact | Value |
|---|---|
| Base branch | `master` |
| Base commit | `5bf2ef9` (`docs: add public beta gate checklist`) |
| Worktree | `C:\Users\USER\source\repos\mail-fabric-release-20261213` |
| Branch | `release/engineering-20261213` |
| Push | **none** (local-only) |
| Public switch / npm publish | **not performed** |

## Planned artifacts

1. `docs/release-engineering-20261213.md` — this document: version strategy, release
   notes template, SBOM, checksums, CI/branch protection, dependency and secret scanning.
2. `.github/workflows/release.yml` — tag-triggered build of artifacts, SBOM, checksums,
   no publication step.
3. `.github/workflows/dependency-scan.yml` (or CI jobs) — npm audit/OSV, cargo audit/OSV,
   Go vuln, secret scanning.
4. `scripts/release/` — local, repeatable SBOM/checksum/version helpers.
5. `docs/release-notes-template.md` and `docs/branch-protection.md` (or sections here).
6. Required-checks manifest for branch protection and an executable checker.

## Boundaries

- No push, no public switch, no npm publish, no GitHub release.
- No production, DSH or live mailbox state access.
- Frozen `spec/` tree is not edited.
