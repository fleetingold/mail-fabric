# M4 open-source hygiene (minimal slice) — 2026-12-12

Status: **slice executed in an independent worktree; not published.** Worktree
`mail-fabric-m4-hygiene`, branch `feat/m4-oss-hygiene`, base `master` at `d8df389`.
No rename, no merge into `dsh-custom-plugins`, no push, no production/mailbox/credential
access, and no `spec/` change.

## Scope

Deliver the minimum open-source hygiene slice requested for M4:

1. an independent worktree/branch (`feat/m4-oss-hygiene`);
2. a public-facing README with the fixed tagline and the non-email/non-MTA/non-DSH-plugin
   boundary, plus LICENSE (MIT proposal), SECURITY, CONTRIBUTING, CODE_OF_CONDUCT and
   issue/PR templates;
3. CI covering `boundary:check` and Node/Go/Rust tests;
4. a read-only sensitive-path/credential check;
5. a naming check that reports only.

This slice does not choose a public name, does not sanitize the historical `docs/`, does
not rewrite the frozen spec, and does not release anything.

## Delivered files

| Path | Purpose |
|---|---|
| `README.md` | Public entry point: fixed tagline, what it is / is not, layout, quick start, conformance snapshot, security, limits, migration, license. |
| `LICENSE` | MIT proposal; copyright line is provisional (`The mail-fabric contributors`). |
| `SECURITY.md` | Supported versions, private reporting path, scope/out of scope, safe harbor, test boundaries, known security limits. |
| `CONTRIBUTING.md` | Scope, setup, commands, boundary rules, tests/CI, commit/PR rules, inbound=outbound MIT. |
| `CODE_OF_CONDUCT.md` | Contributor Covenant 2.1 with a provisional private enforcement contact. |
| `.github/ISSUE_TEMPLATE/bug_report.yml` | Bug-report form with secret/live-state confirmations. |
| `.github/ISSUE_TEMPLATE/feature_request.yml` | Feature-request form with scope/boundary fields. |
| `.github/ISSUE_TEMPLATE/config.yml` | Blank issues disabled. |
| `.github/PULL_REQUEST_TEMPLATE.md` | Verification, boundary/security and license checklist. |
| `.github/workflows/ci.yml` | Renamed from `core-boundary.yml` and extended: hygiene, boundary, Node, Go and Rust jobs. |
| `scripts/check-oss-hygiene.mjs` | Read-only hygiene scanner: credential/sensitive-filename gate, private-path report, name report. |
| `scripts/check-oss-hygiene.test.mjs` | 8 tests, including negative fixtures for tokens, key blocks, sensitive filenames, paths, binaries and JSON output. |
| `package.json` | Added `hygiene:check` / `hygiene:test`; `check` now runs the hygiene gate and `npm test` includes the new tests. |
| `.gitignore` | Ignores local `.env`, private-key/TLS, npm token and credential files. |
| `docs/engineering-status-20261212.md` | The former root README, archived verbatim as evidence and marked historical. |
| `docs/m4-oss-hygiene-20261212.md` | This record. |

The old README was not deleted; it is preserved at `docs/engineering-status-20261212.md`
and in the `d8df389` history. The current README links the milestone records for the
verification numbers.

## README positioning

- Tagline, verbatim and fixed: **Cross-platform message fabric for agents.**
- What it is not: **not an email system or MTA**, **not a DSH plugin**, **not a
  `.session-mailbox` implementation**, **not production software**.
- `mail-fabric` is presented as a working name. The README states that no public name,
  npm scope, domain or trademark has been selected or verified.
- No DSH package import or live mailbox/credential access is claimed; the optional
  read-only adapter is described as an adapter, not as the project identity.

## CI

`.github/workflows/ci.yml` (single workflow; the old `core-boundary.yml` was renamed, not
duplicated):

| Job | Steps |
|---|---|
| `hygiene` | `npm run hygiene:check`, `npm run hygiene:test` |
| `boundary` | `npm run verify:freeze`, `lint:spec`, `boundary:check`, `boundary:test`, `adapter:test` |
| `node` | Node 20 and 24 matrix: `npm test`, `npm run conformance:node` |
| `go` | `go vet ./...`, `go test ./...`, `go build -trimpath ./...` (Go 1.22 from `go.mod`) |
| `rust` | `cargo test --locked`, `cargo build --release --locked` |

All CI jobs are Linux (`ubuntu-latest`). No CI run has happened for this branch: the
repository has no remote and nothing was pushed. The local Windows results below mirror
the commands, but **the Linux CI jobs are unverified until the first remote run**. This is
an explicit open item, not a claim of a green pipeline.

## Verification (local, Windows, 2026-12-12)

| Command | Result |
|---|---|
| `npm run verify:freeze` | PASS — 20 spec artifacts match; manifest SHA256 `2ee04aec1ebf9e6a37281b2d113548773af279a54546708f1bbbb7a7b4a851f0` (unchanged) |
| `npm run lint:spec` | PASS — 135/135, 0 failed |
| `npm run boundary:check` | PASS — 104 text files (3 adapter) + 2 manifests, 0 violations, 6/6 exemptions, 44 suppressions |
| `npm run boundary:test` | PASS — 21/21 |
| `npm run adapter:test` | PASS — 11/11 |
| `npm test` | PASS — 74 tests: 73 pass, 0 fail, 1 skipped (pre-existing Windows Unix-socket skip); includes the 8 new hygiene tests |
| `npm run conformance:node` | PASS — 161 passed, 0 failed, 9 skipped, 0 unavailable |
| `go vet ./...`, `go test ./...`, `go build -trimpath ./...` | PASS — boundary/l2/manifest/transport packages; build clean |
| `cargo test --locked` | PASS — 44/44 |
| `cargo build --release --locked` | PASS — release profile built |
| `npm run check` | PASS — freeze, lint, boundary, hygiene, `npm test` and Node L1 |
| `npm run hygiene:check` | PASS — 213 tracked files scanned, 0 gate findings, 92 report-only private-path references in 27 files |
| `npm run hygiene:test` | PASS — 8/8 |

Evidence (outside the repository): `mail-fabric-m4-20261212/hygiene-check.txt`,
`hygiene-check.json`, `npm-check.txt` and `master-history.patch` under the owner's external
evidence root.

## Sensitive path and credential check

`node scripts/check-oss-hygiene.mjs` is read-only. It uses `git ls-files` by default,
skips symlinks and binaries, never echoes a matched secret value, and caps output. Rules:

- **Gate (exit 1):** private-key blocks, GitHub/AWS/Slack/OpenAI-style/npm/JWT token
  shapes; committed `owner.json`, `.credentials*`, `.env*`, `*.pem`/`*.key`/key-store
  files, `.npmrc`, or a `.session-mailbox` directory.
- **Report-only by default:** Windows/Unix/macOS home paths, user-profile environment
  variables and private IPv4 ranges. `--fail-on-paths` turns this into a gate once the
  historical references are reviewed.
- **Report-only, never fails:** naming status.

Result on this branch:

| Section | Result |
|---|---|
| Credential material | **0 findings** |
| Sensitive filenames | **0 findings** |
| Private-path references | **92 in 27 files** (report-only) |
| Name report | Report-only; see below |

Private-path breakdown: `unix-home` 42, `windows-home` 37, `userprofile-variable` 9,
`private-ipv4` 4. 35 of the references are in the frozen `spec/` tree (33 in
`spec/vectors/boundary.v0.json`, 2 in `spec/conformance-v0.md`); the rest are historical
docs, synthetic boundary fixtures and evidence scripts. None is in a file added by this
slice.

**Open public-release gate:** this slice does **not** claim the tree is clean of private
paths. The historical docs and frozen fixtures need an owner decision (sanitize the docs,
or record exact frozen-fixture exceptions), after which `--fail-on-paths` can be enabled
in CI. The frozen spec was not edited.

Credential-shaped strings were also scanned across the full `master` history (37 commits,
`git log -p`): 0 hits for private-key blocks, GitHub/AWS/Slack/npm/JWT token shapes, and
no sensitive filename was ever added in that history. That is a credential-pattern scan,
not a complete private-data or history audit; a full history review remains a public
release item.

## Naming check (report-only)

`npm run hygiene:check` prints, without affecting the exit code:

- working name: `mail-fabric`;
- fixed tagline present in `README.md`: yes;
- package name: `mail-fabric`;
- candidate-name references: confined to `docs/naming-decision-20261211.md` and the
  historical records; the checker prints their counts and never gates on them;
- availability checks (npm/GitHub/`.dev`/`.io`/trademark): **not performed in this
  slice**; the script reports `not-performed` and never gates on it.

No rename, no package/scope change and no public naming claim was made.

## Non-actions

- No `git push`; the repository has no remote.
- No repository rename, package rename or npm scope change.
- No merge into `dsh-custom-plugins`; `adapters/` stays optional and read-only.
- No production deployment, service unit, mailbox/role/credential access or key-store
  read.
- No edit to `spec/`, vectors or the frozen manifest.
- No deletion of the old README or historical records; no worktree/session log removed.
- No archive, tag or release.

## Open items before a public release

1. Review the 92 private-path references; sanitize the historical docs or define exact
   frozen-fixture exceptions, then enable `--fail-on-paths` in CI.
2. Run the name/domain/npm/GitHub/trademark availability checks; keep this report-only
   until a name is selected.
3. Publish a real security and conduct contact; the current policy uses private project
   channels.
4. Confirm the MIT copyright holder (currently `The mail-fabric contributors`).
5. Run the new CI on a remote and fix any Linux-only failure; add branch protection and
   private vulnerability reporting.
6. Perform the full history/private-data audit and decide whether to squash or curate
   history before publication.

## Rollback

The slice is isolated in a worktree and branch; `master` is untouched at `d8df389`. To
roll back locally:

```powershell
git worktree remove <path-to-mail-fabric-m4-hygiene-worktree>
git branch -D feat/m4-oss-hygiene
```

No pushed commit, release or production state needs reverting.
