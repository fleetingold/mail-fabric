# Branch protection and required checks — master

> **Applied 2026-12-14.** Owner remote verify reports branch protection with 7 required checks,
> secret scanning/push protection and Dependabot enabled at the public switch. This document remains
> the payload/runbook; current remote state is recorded in
> [`docs/audit/audit-scope-20261214.md`](./audit/audit-scope-20261214.md) §2.1.

Status: **applied per owner remote verify (2026-12-14)** (was "plan only; not applied"). Date: 2026-12-13. Base: `master` `5bf2ef9`.
Owner/desktop applies the GitHub settings; this worktree has no write access and
does not push.

## 1. Required checks

These are the only checks that block a merge to `master`. They all come from
`.github/workflows/ci.yml` and are declared machine-readably in
`.github/required-checks.json`.

| Required context | Job id | What it proves |
|---|---|---|
| `OSS hygiene` | `hygiene` | no credentials/sensitive filenames, no private paths in the tracked tree |
| `Boundary, freeze and adapter` | `boundary` | frozen spec manifest, L0 lint, core/adapter boundary |
| `Node tests (Node 20)` | `node` | Node 20 unit/conformance suite |
| `Node tests (Node 24)` | `node` | Node 24 unit/conformance suite |
| `Go tests` | `go` | Go vet, test, build |
| `Rust tests` | `rust` | Rust test + release build, default features only |
| `Release tooling` | `release` | version surfaces, required-check manifest, SBOM, checksums, release-script tests |

Why these are required: they are deterministic, run on every PR, need no
secrets, and cover the spec/boundary promise plus all three implementations.
The release tooling job makes the release gates themselves executable and
tested, instead of documentation-only.

**Advisory, not required** — `.github/workflows/dependency-scan.yml`:
`npm audit`, `OSV scan`, `Go vulnerability check`, `Secret scan`. A new upstream
advisory must not block unrelated PRs; the release workflow re-runs the same
scan and is release-blocking. Scheduled failures are visible in Actions but do
not merge-block.

## 2. Settings to apply

| Setting | Value | Rationale |
|---|---|---|
| Require a pull request before merging | on | no direct pushes to `master` |
| Required approvals | `0` for the solo-owner phase; `1` once a second maintainer exists | GitHub does not allow self-approval; `enforce_admins=true` + 1 approval would deadlock a solo owner |
| Dismiss stale approvals | on | new commits invalidate review |
| Require approval of the most recent push | off (solo) | no second reviewer |
| Require status checks to pass | on, **strict** | branch must be up to date; all seven contexts above |
| Require conversation resolution | on | review threads must be resolved |
| Require linear history | on | squash/rebase merges only |
| Allow force pushes | off | no history rewrite on `master` |
| Allow deletions | off | protect the branch |
| Enforce for administrators | on | the owner is not exempt |
| Allow fork syncing | on (harmless while private) | default |
| Lock branch | off | normal merge flow |

Apply payload (review it first; the command is for the owner/desktop, not this
worktree):

```bash
# from the repository root, authenticated as an admin of <owner>/mail-fabric
node scripts/release/required-checks.mjs --print-payload > /tmp/branch-protection.json
gh api -X PUT repos/<owner>/mail-fabric/branches/master/protection \
  --input /tmp/branch-protection.json
```

PowerShell equivalent:

```powershell
node scripts/release/required-checks.mjs --print-payload | Set-Content -Encoding utf8 branch-protection.json
gh api -X PUT repos/<owner>/mail-fabric/branches/master/protection --input branch-protection.json
```

Verify the live state (read-only):

```bash
node scripts/release/required-checks.mjs --remote
```

Expected local result: `PASS` with the seven contexts. Remote result is
`NOT_RUN` in this worktree because `gh` is not authenticated here. The payload
keeps `required_pull_request_reviews` with `required_approving_review_count: 0`,
which requires a pull request without requiring a second reviewer. If the GitHub
API rejects 0 on the repository's plan, set "Require a pull request before
merging" with 0 approvals in the UI and apply the remaining settings separately.

## 3. Tag protection

- Protect `v*` tags: restrict creation and deletion to the owner, or use a
  repository ruleset with the same effect.
- Keep `mf/*` protocol tags frozen; do not create release tags under `mf/`.
- Release tags must be annotated; the release workflow rejects lightweight tags
  (`verify-version.mjs --tag ... --require-head`).
- Signing is recommended but remains an owner decision; the current local tags
  are annotated, not necessarily signed.

## 4. Release environment

Create a GitHub environment named `release` and add the owner (or a second
maintainer) as a required reviewer. The release workflow's `build-artifacts`
job names this environment, so a tag build waits for approval. The workflow has
no deployment and no publication step; the environment is a human gate, not a
deploy target.

## 5. Secret scanning and push protection

Primary plan: enable GitHub **Secret scanning** and **push protection** for the
repository. For a private repository this may require GitHub Secret Protection
(or GitHub Advanced Security); verify the plan before promising it.

Fallback that works today without GitHub Advanced Security:

- `npm run hygiene:check` in the required `OSS hygiene` job scans every tracked
  file for private keys, provider tokens, credential filenames and private
  absolute paths; it also tests its own rules (`npm run hygiene:test`).
- Local history review before a public switch: run a secret scanner of choice
  (for example `gitleaks detect --source . --redact`) and record `NOT_RUN` when
  the tool is unavailable. This worktree did **not** run a history scanner.
- Rotate first, then rewrite history only with owner approval; a public switch
  must start from a history that has no live credential.

## 6. Dependabot and dependency review

Owner/desktop actions (repository settings, not code):

- enable Dependabot alerts and security updates;
- enable the dependency graph;
- optional: enable dependency review for PRs (private repos may require
  Advanced Security);
- decide whether to add `.github/dependabot.yml` for npm, gomod, cargo and
  GitHub Actions; it is intentionally not added here to avoid unsolicited PRs.

## 7. Limitations and open decisions

- Branch protection on a private repository may require GitHub Pro/Team; if the
  plan does not offer it, record the gap and use a ruleset only if available.
- The solo-owner phase has zero required approvals; this is a deliberate
  availability trade-off, not a review claim.
- The required contexts are matched by display name. Renaming a CI job without
  updating `.github/required-checks.json` will leave the old context required
  and block merges; `npm run release:required-checks` catches that locally.
- The `release` environment and secret scanning are GitHub-side settings; this
  repository cannot verify them in CI without an admin token. The local check
  reports `NOT_RUN`, never `PASS`.

## 8. Owner/desktop checklist

```text
[ ] confirm the repository plan supports branch protection / rulesets
[ ] apply the protection payload on master
[ ] verify with `node scripts/release/required-checks.mjs --remote`
[ ] protect v* tags (creation/deletion) and keep mf/* frozen
[ ] create the `release` environment with a required reviewer
[ ] enable secret scanning + push protection (or record the plan gap)
[ ] enable Dependabot alerts / security updates
[ ] decide on signed tags and a second reviewer before public beta
```

## 9. Rollback

- Remove protection: `gh api -X DELETE repos/<owner>/mail-fabric/branches/master/protection`
  (owner only).
- Remove the `release` environment or its reviewers in repository settings.
- No repository content changes are required to roll back; the manifest and
  scripts stay valid with protection off.
