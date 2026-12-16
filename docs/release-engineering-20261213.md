# Release engineering gate — 2026-12-13

Status: **implemented and locally verified**. The tag -> artifacts/checksums path is
executable, the release gate is blocking, and nothing was pushed, published or made
public. Branch protection, secret scanning and the release environment remain
owner/desktop actions (see §11).

> **Superseding follow-up 2026-12-14 (M4.4):** signed provenance is now mandatory
> and fail-closed for every release run. The optional/`UNSIGNED` path described in
> this document is removed; see
> [`docs/m4.4-signed-release-20261214.md`](./m4.4-signed-release-20261214.md) for
> the default value, key configuration, public-key commit and rotation procedure.
>
> **2026-12-16 note (beta.2 RC):** `verify-version.mjs` now also checks the Node
> `mf-rik` CLI `--version` output, so the gate covers 13 surfaces. The
> 12-surface count below is the 2026-12-13 state.

| Fact | Value |
|---|---|
| Base | `master` `5bf2ef9` (`docs: add public beta gate checklist`) |
| Worktree | sibling `mail-fabric-release-20261213` (outside the primary checkout) |
| Branch | `release/engineering-20261213` |
| Push / public switch / npm publish | **none** |
| Production, DSH, live mailbox | **not accessed** |
| Frozen `spec/` tree | unchanged (`npm run verify:freeze` PASS) |

## 1. Deliverables

| Artifact | Purpose |
|---|---|
| `.github/workflows/release.yml` | tag/dispatch -> tests, artifacts, SBOM, checksums; no publication |
| `.github/workflows/dependency-scan.yml` | weekly/PR advisory `npm audit`, OSV, govulncheck, secret/hygiene scans |
| `.github/required-checks.json` | machine-readable required-check manifest |
| `.github/workflows/ci.yml` | adds the required `Release tooling` job |
| `scripts/release/verify-version.mjs` | all version surfaces + annotated tag + HEAD check |
| `scripts/release/sbom.mjs` | SPDX 2.3 JSON SBOM from npm/Go/Rust lockfiles |
| `scripts/release/checksums.mjs` | generate/verify sha256sum-compatible artifact checksums |
| `scripts/release/check-package.mjs` | reject a bloated npm tarball or build output in it |
| `scripts/release/release-notes.mjs` | render a release-notes draft from git history |
| `scripts/release/osv-scan.mjs` | OSV API scan of npm/Go/Rust lockfiles with severity policy |
| `scripts/release/required-checks.mjs` | validate the manifest, print the protection payload, compare live state |
| `scripts/release/test/release.test.mjs` | executable tests for the release scripts |
| `docs/release-notes-template.md` | release-notes template |
| `docs/branch-protection.md` | required checks, GitHub settings, apply/verify/rollback |
| `docs/versioning-policy.md` | source of truth, bump procedure, tag rules (updated) |
| `packages/core/.npmignore` | excludes Rust `target/` and Go `bin/` from the npm tarball |

## 2. Version strategy

Root `package.json` is the single source of truth. `npm run release:version` checks the
following 12 surfaces and fails on any mismatch:

- root `package.json` and `packages/core/package.json`;
- `package-lock.json` root and workspace entries;
- Rust `Cargo.toml` and the `mf-broker` entry in `Cargo.lock`;
- Go, Rust and Node implementation manifests;
- Node registry CLI, Rust registry CLI and Rust RIK CLI `--version` output.

Runtime rule: `v<package-version>` annotated tags only; `mf/*` stays the frozen protocol
namespace; the release workflow checks the tag is annotated, its version matches every
surface, and it points at the checked-out HEAD. Signing is recommended but an owner
decision.

**Drift found and fixed.** The `v0.1.0-alpha.2` release commit bumped only the two npm
`package.json` files; Go/Rust/CLI surfaces still said `0.1.0-alpha.1`, and the versioning
policy/README still called alpha.1 current. The gate now catches that: all surfaces were
aligned to `0.1.0-alpha.2`, the Rust lockfile and CLI strings were updated, and the policy
and README current-release pointers were corrected. A synthetic conformance fixture that
contains `0.1.0-alpha.1` is deliberately excluded (it is a fixture, not a version claim).

Bump procedure: edit all surfaces together, run `npm run release:version`, then
`npm run release:notes ...`; never bump one surface alone. Details:
[`docs/versioning-policy.md`](./versioning-policy.md).

## 3. Release notes

Template: [`docs/release-notes-template.md`](./release-notes-template.md). The generator
fills version, date, commit, previous tag and a conventional-commit change list; the
Highlights, Known issues and "not run" sections stay `TBD` and must be edited by a human.
The template never claims a test result that was not captured.

```bash
node scripts/release/release-notes.mjs --version 0.1.0-beta.1 \
  --from v0.1.0-alpha.2 --to HEAD --out dist/RELEASE_NOTES.md
```

The release workflow runs the same command with the previous `v*` tag. The draft is an
artifact, not a published GitHub release.

## 4. SBOM

`scripts/release/sbom.mjs` writes SPDX 2.3 JSON (`dist/sbom.spdx.json`) from:

- `package-lock.json` (npm workspace + resolved dependencies);
- `packages/core/impl/go/go.sum` (Go module inventory, direct/indirect marker);
- `packages/core/impl/rust/Cargo.lock` (registry crates + dependency graph).

Current output: **186 packages, 440 relationships** (1 npm, 9 Go, 175 Rust including the
local `mf-broker` crate). Each package has a purl; npm `integrity` and Cargo `checksum`
values become SPDX checksums. The document timestamp defaults to the commit timestamp, so
the SBOM is reproducible for a fixed tree/version/commit.

Limits (also in the script header): licenses are `NOASSERTION` (inventory, not a legal
review); npm and Go relationships are a flat root inventory, not a full graph; Go
`go.sum` h1 hashes are recorded as comments because they are module dirhashes, not file
checksums. The Rust graph follows `Cargo.lock` dependencies.

## 5. Checksums and artifacts

`node scripts/release/checksums.mjs --dir dist` writes `SHA256SUMS` in
`sha256sum -c` format (`<hex>  <relative path>`), excluding the checksum file itself.
`--verify` checks missing/extra/changed/malformed/duplicate entries.

The artifact set produced by the workflow is:

| Artifact | Source |
|---|---|
| `mail-fabric-core-<version>.tgz` | `npm pack` of `@mail-fabric/core` (private; not published) |
| `mf-broker-<version>-{linux,windows}-x86_64[.exe]` | Go broker, `CGO_ENABLED=0` |
| `mf-quota-...`, `mf-registry-...` | Go auxiliary CLIs, same targets |
| `mf-broker-<version>-linux-x86_64.rust` | Rust release binary (Linux runner) |
| `RELEASE_NOTES.md` | generated draft |
| `sbom.spdx.json` | SPDX 2.3 SBOM |
| `SHA256SUMS` | checksums for every artifact above |

**Packaging bug caught by the guard.** `npm pack` initially included the local Rust
`target/` directory: the tarball was 400,284,148 bytes. `packages/core/.npmignore` now
excludes `impl/rust/target/` and `impl/go/bin/`; the guard enforces <= 5 MiB compressed /
<= 20 MiB unpacked and rejects build-output paths. Current tarball: **610,992 bytes,
2,783,669 bytes unpacked, 276 files**.

No signing, SLSA provenance or GitHub artifact attestation was configured at the
time of this slice; that was an owner decision before a public release.

> Follow-up 2026-12-14 (M4.1): [`docs/m4.1-release-security-20261214.md`](./m4.1-release-security-20261214.md)
> adds a local in-toto/SLSA v1 statement and DSSE Ed25519 policy. Production
> signing was still unconfigured (no key was created); GitHub artifact attestation
> is still not used.
>
> Follow-up 2026-12-14 (M4.4): signing is now **mandatory**, verified against the
> public key committed at `scripts/release/keys/provenance-release.pub.pem`, and
> a missing secret/key/signature fails the job. Key provisioning remains an owner
> action. See [`docs/m4.4-signed-release-20261214.md`](./m4.4-signed-release-20261214.md).

## 6. Release workflow

[`.github/workflows/release.yml`](../.github/workflows/release.yml) triggers on annotated
`v<digit>*` tags and on manual dispatch (existing tag input). It has three jobs:

1. `build-artifacts` (environment `release`): resolves/checks out the tag, runs the
   signed-release preflight (secret + committed public key), checks version
   surfaces and tag, runs the CI-level release gates (Node `npm run check` including Node
   L1, Go vet/test/build, Rust test/release build), builds the tarball and binaries,
   renders notes, generates SBOM, creates and signs provenance, verifies the
   signature against the committed public key, generates + verifies checksums,
   asserts the signed report, writes a job summary and uploads the artifacts
   (30-day retention).
2. `dependency-gate`: `npm audit` (blocking), OSV npm+Rust (blocking), OSV Go (inventory
   report), `govulncheck` (blocking on called vulnerabilities), uploads the reports.
3. `release-gate`: fails the workflow unless both jobs passed.

The workflow has `permissions: contents: read`, uses no write-capable or publish
secret and has **no** step that pushes, tags, publishes, creates a GitHub release or
changes visibility. (The 2026-12-14 M4.4 follow-up requires a read-only provenance
signing secret and a committed public key; there is no unsigned fallback.) A
lightweight or mismatched tag fails before any artifact is produced. `environment: release`
lets the owner require a reviewer; the environment is not a deployment target. The negative
path was exercised locally: `verify-version.mjs --tag v0.1.0-alpha.1 --require-head` exits 1
because that tag points at `8078329`, not the worktree HEAD; the signed-release
negative paths are listed in the M4.4 document.

Not executed on GitHub in this worktree (no push). Locally simulated: npm tarball, six Go
cross-built binaries, Rust release build, notes, SBOM and checksums all produced; checksums
verify; actionlint v1.7.7 passes all four workflows.

**Tag-push resolution fix (follow-up).** A tag-push checkout can leave
`refs/tags/<tag>` as a local lightweight ref, while the original resolve step only
re-fetched on the `workflow_dispatch` path. The step now drops the local ref, fetches
`refs/tags/<tag>` from `origin` and checks it out detached on both paths; the regression
test executes the workflow's actual `run:` block in a temporary repository. See
[`docs/release-tag-resolve-fix-20261213.md`](./release-tag-resolve-fix-20261213.md)
(fix commit `d8e056e`).

## 7. Dependency and security scanning

Severity policy:

- **Blocking:** `npm audit` high/critical; OSV high/critical for npm/Rust; `govulncheck`
  called vulnerabilities; high/critical advisories without a recorded rationale.
- **Reported, not automatically blocking:** OSV `unknown` severity; Go lockfile advisories
  that `govulncheck` shows are not called; moderate/low advisories.
- **Fail closed on scan failure:** the OSV script exits 2 (`NOT_RUN`, never PASS) on
  network/API/parse failure. The release gate job fails; it does not silently pass.

| Check | Tool / version | Result (2026-12-13) |
|---|---|---|
| npm audit | npm 11.9.0 | **PASS** — 0 vulnerabilities |
| OSV npm + Rust | `osv-scan.mjs` (OSV API) | **PASS** — 174 components, 3 advisories, 0 blocking |
| OSV Go inventory | `osv-scan.mjs` | 9 components, 55 advisories, 9 high/critical, **report-only** (govulncheck is the Go gate) |
| Go reachability | govulncheck v1.11.0 | **PASS** — 0 called; 1 imported-but-uncalled; 19 module-level |
| Rust audit | cargo-audit | **NOT_RUN** — binary not installed; OSV/RustSec is the substitute |
| Secret scan (tracked tree) | `check-oss-hygiene.mjs` | **PASS** — 0 credential/sensitive-filename findings, 0 private paths |
| Secret scan (history/push protection) | GitHub native | **NOT_RUN** — repository setting, see §11 |
| Workflow syntax/semantics | actionlint v1.7.7 | **PASS** — 4 workflows |

Residual advisories:

- **Go (55 lockfile advisories, 9 high/critical).** Concentrated in
  `golang.org/x/crypto@v0.41.0` (34), `golang.org/x/net@v0.43.0` (20),
  `golang.org/x/sys@v0.35.0` (1), pulled through `github.com/quic-go/quic-go@v0.59.1`.
  `govulncheck` reports **no called** vulnerable symbol, so the release gate passes; the
  lockfile inventory remains in `osv-go.json`. This is an over-approximation by design:
  update the Go module graph in a separate, reviewed dependency worktree and re-run
  govulncheck before relying on it long-term.
- **Rust (3 advisories, all unknown severity).** `RUSTSEC-2024-0436` (`paste 1.0.15`
  unmaintained), `RUSTSEC-2025-0134` (`rustls-pemfile 2.2.0` unmaintained),
  `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.3`, AVX-512 scalar-multiplication bug; the
  affected backend is not enabled on the tested target). No high/critical score is
  assigned in OSV, so these are reported for triage rather than auto-blocked. Record the
  reachability rationale or upgrade in a dependency worktree.
- **Unknown severity (42 advisories, mostly Go).** Reported and required to be triaged;
  they do not silently disappear.

`dependency-scan.yml` runs weekly, on manifest changes, on PRs touching those paths, and
on master pushes. It is advisory (not a required check) so a new upstream advisory does not
block unrelated PRs; the release workflow re-runs the gate.

## 8. Required CI checks and branch protection

Required contexts (all in `ci.yml`, declared in `.github/required-checks.json`):

```text
OSS hygiene
Boundary, freeze and adapter
Node tests (Node 20)
Node tests (Node 24)
Go tests
Rust tests
Release tooling
```

`node scripts/release/required-checks.mjs` validates that each context maps to a real job
(including matrix expansion), that the advisory job names exist, and that `ci.yml` still
triggers on `push`/`pull_request`. **Local result: PASS (7 contexts).** The live GitHub
comparison is **NOT_RUN** because `gh` is not authenticated here; `--remote` is read-only
and reports `NOT_RUN` rather than guessing.

`Release tooling` is new and required: it runs the version check, package guard,
required-check validation, SBOM generation, checksum generate/verify and the release-script
tests, so this gate cannot rot silently.

The full GitHub-side plan (settings, payload, apply/verify commands, tag rules, environment,
secret scanning, Dependabot, rollback) is in
[`docs/branch-protection.md`](./branch-protection.md). Nothing was applied by this worktree.

## 9. Verification performed

| Command | Result | Evidence file (outside the repository) |
|---|---|---|
| `node scripts/release/verify-version.mjs` | PASS, 12 surfaces | `<evidence-root>\release-engineering-20261213\01-version.txt` |
| `node scripts/release/required-checks.mjs` | PASS, 7 contexts; remote NOT_RUN | `...\02-required-checks.txt` |
| `npm audit --json` | PASS, 0 vulnerabilities | `...\03-npm-audit.json` |
| OSV npm+Rust | PASS, 174 components, 0 blocking | `...\04-osv-node-rust.{txt,json}` |
| OSV Go inventory | 9 components, 55 advisories, report-only | `...\05-osv-go.{txt,json}` |
| `govulncheck v1.11.0` | PASS, 0 called; 1 imported-uncalled; 19 module-level | `...\06-govulncheck.txt` |
| actionlint v1.7.7 | PASS, 4 workflows | `...\07-actionlint.txt` |
| `npm run check` | PASS — 204 tests pass / 1 skipped, Node L1 161 pass | `...\08-node-check.txt` |
| Go `vet`/`test`/`build` | PASS (one quota-lock flake under parallel load; standalone and sequential reruns pass) | `...\09-go.txt` |
| Rust `test --locked` / `build --release --locked` | PASS — 137 tests; release build | `...\10-rust.txt` |
| Release-script tests | 6/6 pass at delivery; 9/9 after the tag-resolution follow-up | `...\11-release-tests.txt` |
| Local artifact build + checksums | 10 files; `SHA256SUMS` verifies | `...\12-artifacts\` |

Environment: Node 24.14.0, npm 11.9.0, Go 1.27.5, Rust/cargo 1.99.1, actionlint 1.7.7,
govulncheck 1.11.0. The local `govulncheck` v1.1.4 binary panicked under Go 1.27.5
(x/tools incompatibility); v1.11.0 works and is the version pinned in both workflows. The
CI Go build uses `go-version-file` (1.24); the vulnerability job uses Go `stable`.

## 10. Limitations

- The release workflow was not executed on GitHub; it was syntax-checked with actionlint
  and its steps were simulated locally on Windows. Linux Rust artifact naming and runner
  behavior remain unverified until a tag/run exists (owner action).
- L1-all, L2 and L3 from the versioning policy are **not** wired into the release workflow:
  the workflow enforces Node L1, the Go/Rust unit suites and builds, the dependency gate and
  SBOM/checksums. L1-all/L2/L3 remain the manual pre-tag gate (L3 is Windows named-pipe
  oriented); run them from the release manager's platform and attach the evidence before
  tagging.
- Go and Rust cross-platform binary claims: Go binaries were cross-built locally for
  linux/windows amd64; the Rust local artifact is a Windows binary, while the workflow
  builds the Linux binary on `ubuntu-latest`.
- `cargo audit` is not installed; OSV/RustSec is the substitute. No history secret scan was
  run. No tag signing or artifact attestation is configured.
- The M4.4 signed-release path was not executed on GitHub and no production key
  exists in this branch. The workflow is fail-closed until the owner commits the
  public key and provisions the `release` environment secret; see
  [`docs/m4.4-signed-release-20261214.md`](./m4.4-signed-release-20261214.md).
- SBOM licenses are `NOASSERTION`; npm/Go dependency edges are flat.
- Branch protection, the `release` environment, secret scanning/push protection and
  Dependabot are settings that only the owner/desktop can apply. Remote verification
  remains `NOT_RUN` until then.
- The Go lockfile has 55 advisories; the gate passes on reachability, not on a clean
  lockfile. This is a recorded risk, not a claim that the modules are current.
- One Go quota test flaked once while the Rust release build was consuming the machine;
  it passed standalone and in a full sequential rerun. It is not attributed to this change.

## 11. Owner/desktop actions

1. Review and apply branch protection from `docs/branch-protection.md`; verify with
   `node scripts/release/required-checks.mjs --remote`.
2. Create the `release` environment with a required reviewer (tag builds wait for approval).
3. Enable GitHub secret scanning + push protection, or record the private-repo plan gap;
   enable Dependabot alerts/security updates.
4. Provision the signed-release key (owner action): generate the Ed25519 key
   outside the repository, commit only
   `scripts/release/keys/provenance-release.pub.pem` plus its
   `releaseKey.keyId`, and set the `release` environment secret
   `RELEASE_PROVENANCE_KEY`. The workflow fails closed until this is done. See
   [`docs/m4.4-signed-release-20261214.md`](./m4.4-signed-release-20261214.md).
5. Decide signed tags and artifact attestations; pin Actions to commit SHAs before public
   beta (current workflows follow the repository's tag-pinned convention).
6. Triage the 3 Rust advisories and the 55 Go lockfile advisories; update dependencies in
   a separate worktree and re-run govulncheck/OSV.
7. Approve any push, public switch, npm publish or GitHub release separately. None is done
   by this branch or by `release.yml`.

## 12. Rollback

- Content: revert the release-engineering commit(s); `dist/` is gitignored and can be
  deleted; the worktree can be removed with `git worktree remove <path>` after archiving
  evidence. No remote state was created. For the M4.4 signed-release changes, revert
  the implementation/doc commit and remove the committed public key; the environment
  secret is owner-managed and is not changed by a revert.
- If a release workflow run exists later: cancel the run and delete its artifacts. Nothing
  was published, so there is no registry/release to roll back.
- GitHub settings: see the rollback section of `docs/branch-protection.md`
  (`gh api -X DELETE .../branches/master/protection`; remove the environment/reviewers).
- Re-verify: `npm run check`, `node scripts/release/verify-version.mjs`,
  `node --test scripts/release/test/*.test.mjs`.
