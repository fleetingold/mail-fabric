# M2 — read-only `adapters/dsh-v1` boundary

Status: **M2 gate met, 2026-12-11.** Worktree
`C:\Users\USER\source\repos\mail-fabric-m2-adapters`, branch
`feat/m2-dsh-v1-adapter`, based on `master` `87bc50a`; code commit `a676018`.
The task added the adapter boundary, guard extension, tests and docs. No rename,
no monorepo move (M3), no merge into `dsh-custom-plugins`, no production access,
no live `.session-mailbox`/`owner.json`/credential read and no push.

## 1. What moved and what stayed

```text
adapters/dsh-v1/                          canonical read-only adapter
  adapter.mjs                             pure mapping; imports only node:crypto
  v1-import.mjs                           CLI; explicit --input / --out only
  fixtures/v1-sample.jsonl                synthetic fixture (3 records)
  test/adapter-boundary.test.mjs          11 adapter-boundary tests
  README.md                               adapter contract

migrate/v1-import.mjs                     deprecated shim -> adapter CLI
migrate/fixtures/v1-sample.jsonl          byte-identical compatibility copy
migrate/test/v1-import.test.mjs           preserved pre-M2 tests (3 cases)
```

The mapping output is unchanged: `stage:"v1-import"`, `signed:false`, the same
deterministic `legacy-<sha256>` id, nonce, realm/role mapping, 30-day expiry and
warnings. The adapter test asserts byte-identical `staging.jsonl` and
`manifest.json` between the legacy shim and the canonical CLI, and the adapter's
three `migrate/test/v1-import.test.mjs` cases remain untouched and green.

The pure mapping module has no filesystem, process, environment or network
access; only the CLI wrapper opens the explicit `--input` file and explicit
`--out` directory. `--dry-run` writes nothing. `--help`/missing arguments exit
3, rejected lines exit 2, clean runs exit 0 (the pre-M2 contract).

## 2. Boundary guard extension

`conformance/bin/mf-boundary-check.mjs` (read-only, still zero dependencies) now
has two scopes:

| Scope | Rules |
|---|---|
| core: `impl/`, `conformance/`, root `package.json` | existing forbidden DSH imports/dependencies and `.session-mailbox`/`owner.json` references; **new** `core-imports-adapter` for any import specifier reaching `adapters/` (JS/TS static, dynamic and `require`; Go imports; Rust `use`, `extern crate` and `#[path]`) |
| adapter: `adapters/dsh-v1/` (optional for temporary fixtures) | **new** `adapter-live-reference` for `.session-mailbox`, `owner.json`, `.credentials` and DPAPI, case-insensitive; the same forbidden DSH import/dependency checks |

`npm run boundary:check` (M2 tree):

```text
scope: impl/, conformance/ + adapters/dsh-v1/ + package.json manifests
scanned: 99 text file(s) (3 adapter), 1 manifest(s); skipped 0 dir(s), 0 symlink(s), 7 non-text file(s)
exemptions: 6/6 applied, 44 suppression(s)
PASS: no forbidden imports, dependencies, adapter imports, or v1/live-artifact references
```

Exact-path exemptions are unchanged in kind and stay reported every run; the
new sixth entry is `adapters/dsh-v1/test/adapter-boundary.test.mjs` for
`adapter-live-reference` only (it holds the deny-list that asserts adapter
sources are free of those names). The core test file's exemption now also covers
`core-imports-adapter` because its negative fixtures intentionally contain
adapter import paths. No directory-wide exemption was added.

Guard tests: **21/21 pass** (6 new negative/positive cases: core JS/Go/Rust
adapter imports, dynamic import, adapter→core allowance, live-artifact
references, clean/optional adapter scope, exact-path adapter exemption).

## 3. Verification

All commands ran in `mail-fabric-m2-adapters` on 2026-12-11 (Node 24.14.0,
Go 1.27.5, Rust/Cargo 1.99.1). No `--allow-unavailable`, no production state.
Evidence: `C:\Users\USER\obs\evidence\mail-fabric\m2-adapter-20261211\20261211T235503Z-m2ad`.

| Command | Result |
|---|---|
| `npm run verify:freeze` | **PASS** — 20 spec artifacts match; manifest `2ee04aec…` |
| `npm run lint:spec` (L0) | **135/135 pass**, 0 fail |
| `npm run boundary:check` | **PASS** — 99 files (3 adapter) + 1 manifest, 0 violations, 6/6 exemptions, 44 suppressions |
| `npm run boundary:test` | **21/21 pass**, 0 fail |
| `npm run adapter:test` | **11/11 pass**, 0 fail |
| `npm test` | **66 tests: 65 pass, 0 fail, 1 skipped** (pre-existing Windows Unix-socket skip) |
| `npm run conformance:node` | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| `npm run conformance:all` | **213 pass, 0 fail, 9 skipped, 0 unavailable** |
| `npm run conformance:l2` | **33/33 pass**, 0 fail |
| `npm run conformance:l3` | **162/162 pass**, 0 fail |
| `go build -trimpath -o bin/mf-broker.exe ./cmd/mf-broker` (impl/go) | **PASS** |
| `go test ./...` (impl/go) | **PASS** (boundary, l2, manifest, transport packages) |
| `cargo build --release` (impl/rust) | **PASS** — release build 40.5 s |
| `cargo test` (impl/rust) | **44/44 pass**, 0 fail |
| `npm run check` | **PASS** (integrated L0 + boundary + unit + Node L1) |

These match the pre-M2 baseline from `docs/m1-dogfood-boundary-20261211.md`
(L0 135/135; Node L1 161/0/9; strict all 213/0/9; L2 33/33; L3 162/162), so the
adapter split and guard extension did not change the frozen protocol,
conformance behavior or implementation test counts. The first `conformance:all`
attempt in the fresh worktree was `UNAVAILABLE` for Go/Rust because the
gitignored binaries had not been built yet; after the real builds the strict run
passed with 0 unavailable. That is recorded, not waived.

## 4. Boundaries and limits

- No live DSH state was read: no `.session-mailbox`, `owner.json`, role registry,
  `.credentials.yaml`, DPAPI, key store or production service. No network, no
  signing and no push.
- The guarantee is static/structural: the adapter has no discovery path for live
  state, but an operator can still pass any file to `--input`. The guard does
  not prove runtime isolation or intercept dynamically constructed imports; it
  is a source/metadata scan, consistent with the M1 limitation.
- `core-imports-adapter` does not yet inspect `package.json` workspace
  dependencies on adapter packages (no adapter package metadata exists in M2).
- The adapter is not a production importer, cutover or signed-envelope path; the
  output remains unsigned staging.
- M3 (monorepo layout move, package workspaces, root renames) was deliberately
  not started. `spec/` and the freeze manifest are untouched.

## 5. Rollback

Delete the worktree/branch, or revert code commit `a676018` (and the M2 docs
commit) if integrated. The adapter is additive; `migrate/v1-import.mjs` can be
restored from `87bc50a` to return to a single-file importer. No external state
was changed by this task.
