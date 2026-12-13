# Release tag resolution fix — 2026-12-13

Status: **implemented and locally verified** in an isolated worktree; nothing was pushed,
tagged, published or run on GitHub.

| Fact | Value |
|---|---|
| Base | `master` `542204b` |
| Worktree | sibling `mail-fabric-release-tag` |
| Branch | `fix/release-tag-resolve-20261213` |
| Fix commit | `d8e056e` (workflow + regression test) |
| Push / tag creation / publication | **none** |
| Frozen `spec/` tree | unchanged |

## 1. Defect

`.github/workflows/release.yml` has two trigger paths. The `workflow_dispatch` path ran
`git fetch --force --tags origin` and checked out `refs/tags/<tag>`; the tag-push path only
set `TAG="${GITHUB_REF_NAME}"` and trusted the checkout. On a tag push,
`actions/checkout` can materialise `refs/tags/<tag>` as a **lightweight** ref that resolves
directly to the commit. The next step,
`node scripts/release/verify-version.mjs --tag <tag> --require-head`, requires an annotated
tag object (`git cat-file -t` must be `tag`) and fails with:

```text
FAIL  release tag <tag> is lightweight; annotated tags are required
```

No artifact is produced, but the tag-push path cannot build a valid release. The local
control run against the pre-fix workflow reproduces exactly this (`commit` instead of
`tag`; evidence `03-old-workflow-negative.txt`).

## 2. Fix

The resolve step now validates the tag name first and then uses one path for both triggers:

```bash
case "${TAG}" in
  v[0-9]*) ;;
  *) echo "release tag must start with v<digit>: ${TAG}" >&2; exit 1 ;;
esac
# A tag-push checkout can leave refs/tags/<tag> as a lightweight ref
# created from the commit. `verify-version --tag` requires the
# annotated tag object, so rebuild the local ref from origin on both
# trigger paths instead of trusting whatever checkout left behind.
git update-ref -d "refs/tags/${TAG}"
git fetch --force origin "refs/tags/${TAG}:refs/tags/${TAG}"
git checkout --detach "refs/tags/${TAG}"
```

Only after this does the step emit `tag`, `version` and `commit` outputs. The existing
`verify-version` step is unchanged and remains the gate.

Why this is correct:

- The explicit refspec fetches the **annotated tag object** from `origin`; `--force`
  replaces whatever lightweight or stale ref the checkout left behind.
- The tag must exist on `origin`. The old input path could leave a local-only tag in
  place; the explicit fetch now fails when the tag is absent from `origin`.
- A genuinely lightweight **remote** tag is fetched as lightweight and still rejected by
  `verify-version`; the fix does not synthesise an annotated tag.
- If the fetch fails, `set -euo pipefail` stops the job before any artifact is built.

## 3. Regression test

`scripts/release/test/release-tag-resolve.test.mjs` creates a temporary bare `origin` and
seed repository with an annotated tag, clones it, and replaces the local
`refs/tags/<tag>` with a lightweight commit ref (the state checkout can leave behind). It
then extracts the actual `run:` block from `release.yml` and executes it with bash instead
of testing a copy, so the test fails if the workflow regresses.

| Case | Assertion |
|---|---|
| tag push (`GITHUB_REF_NAME`) | local ref is the annotated tag object again; `HEAD` is detached at the tag commit; outputs match |
| `workflow_dispatch` input (`INPUT_TAG`) | same |
| tag absent from `origin` | step exits non-zero, the local tag is not left behind, and the existing annotated tag is untouched |

Control against the base workflow (`542204b`): the tag-push case fails with
`'commit' !== 'tag'` and the missing-tag case is accepted by the old resolve step; the
input case passes because the old `git fetch --force --tags` happened to repair it. This
isolates the defect to the tag-push path and shows the new step fails closed.

## 4. Verification performed

| Command | Result | Evidence (outside the repository) |
|---|---|---|
| `actionlint v1.7.7 .github/workflows/release.yml` | **PASS**, exit 0, no findings | `<evidence-root>\mail-fabric-release-tag-20261213\01-actionlint-release.txt` |
| `node --test scripts/release/test/release-tag-resolve.test.mjs` | **PASS** 3/3 | `...\02-tag-resolve-test-new.txt` |
| same test against the `542204b` workflow | **expected failure** 1 pass / 2 fail; tag-push case reports `'commit' !== 'tag'` | `...\03-old-workflow-negative.txt` |
| `node --test scripts/release/test/*.test.mjs` | **PASS** 9/9 | `...\04-release-tests-all.txt` |
| `node scripts/release/verify-version.mjs` | **PASS**, 12 surfaces | `...\05-verify-version.txt` |

Environment: Node 24.14.0, Git 2.56.0.windows.4 (Git Bash), actionlint 1.7.7, Go 1.27.5.
The actionlint run used the local Go module cache as a file `GOPROXY` because outbound
network was unavailable; the tool version is the same one recorded in the release
engineering baseline.

## 5. Not done / limits

- The workflow was **not executed on GitHub Actions**; no tag was pushed or re-run. The
  `actions/checkout`/runner interaction is simulated locally, not observed on a runner.
- `actionlint` is syntax/semantic validation, not execution. `shellcheck` was not run.
- No change to `verify-version.mjs`, the versioning policy, `docs/branch-protection.md`, or
  the frozen protocol/spec. The annotated-tag rule itself is unchanged.
- Nothing was pushed, tagged, published or made public.

## 6. Rollback

- Content: `git revert d8e056e` (or restore the previous resolve step and drop the test),
  then run `node --test scripts/release/test/*.test.mjs` and
  `node scripts/release/verify-version.mjs`. No remote state was created, so there is no
  registry/release to roll back.
- The worktree can be removed with `git worktree remove <path>` after archiving the
  evidence directory; the branch has no pushed commits.
