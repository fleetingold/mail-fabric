# M1 — core dogfood PASS and read-only boundary guard

Status: **M1 gate met, 2026-12-11.** Worktree `mail-fabric-m1-boundary`, branch
`feat/m1-boundary-guard`, based on `master` `1a0fc9e`. The task added a guard and
documentation only. No rename, no monorepo move, no push, and no DSH mailbox,
`.session-mailbox`, `owner.json`, credential or production access.

## 1. Core dogfood — PASS 35/35

| Item | Value |
|---|---|
| Run id | `20261211T145946Z-cb04` |
| Result | **PASS** — 35 checks passed, 0 failed |
| Repo | `C:\Users\USER\source\repos\mail-fabric` @ `1a0fc9e44108f5f93264926d0c95b13a25ffd26c`, branch `master`, clean before/after |
| State root | `C:\Users\USER\.mail-fabric-dogfood` (isolated) |
| Plan root | `C:\Users\USER\.mail-fabric-dogfood\dogfood-20261211` |
| Realm / transport | `dogfood` / loopback-ipc `tcp://127.0.0.1:<port>` |
| Agents | `agent-a`, `agent-b`; identity kind `device`; independent state dirs |
| Journal | 2 records, 2 unique dedup keys, 2 messages, 2 duplicate acks |
| Source of truth | `C:\Users\USER\.mail-fabric-dogfood\dogfood-20261211` |
| Preserved evidence | `C:\Users\USER\obs\evidence\mail-fabric\dogfood-20261211\20261211T145946Z-cb04` |

The seven plan cases all passed: accepted delivery, duplicate without a second
journal record, agent restart with a readable spool, broker restart with
journal/dedup survival, sender-observed ack, tampered/malformed rejection, and
separate per-agent state. The run recorded 20 command records (14 key commands:
10 exit 0, 2 tampered/malformed exit 2, 2 cross-state exit 3), a loopback-only
listener, 20/20 isolated command paths, 20/20 isolated Node entrypoints, generic
identities only, disjoint inboxes, and a clean repo before and after.

Journal/spool hashes:

```text
journal_sha256        d54ab69f0bb0099db026b6dec739c00840e9c0fa675e692de3d9056be912b3f9
agent_a_inbox_sha256  d34c12cbf1b83bc12f00027845027fbbbd7825d956b240bd2dd0e6136b3abccb
agent_b_inbox_sha256  0e6cd48515595e224a409391226bd0a07549d455f68de3a5fec24734f5ece5ed
agent_a_acks_sha256   094fff86aa6b69e621529f1ab09c2963a56bec6fb52c924ff8dfad3f6797f97d
agent_b_acks_sha256   1f72d6d68172fd541e9cc204cf0d8d50b3b63095388dce1516b265a4a3972300
```

The independent isolation audit scanned 202 files with 17 patterns and found
`0` hits (`audit-20261211T145946Z-cb04.json`); private-key hits were `0`.
Evidence includes `report.md`, `summary.json`, `commands/` (20 records with exit
codes) and `artifacts/`.

Known gaps from that run (not hidden as PASS): per-agent spool isolation is
client-level (G1), no broker push/inbox API (G2), no peer/topic/role policy
(G3), restart means a CLI process restart (G4), no kernel-level file-access
audit (G5), only loopback was exercised (G6), and tamper coverage is narrow
(G7). None blocked this scoped dogfood.

## 2. Read-only core boundary guard

The binding rules are in `docs/architecture-boundary-20261211.md`. The guard is:

| Item | Value |
|---|---|
| Script | `conformance/bin/mf-boundary-check.mjs` (Node, zero deps, read-only) |
| Counterexample tests | `conformance/test/mf-boundary-check.test.mjs` (15 cases) |
| Command | `npm run boundary:check` |
| Tests | `npm run boundary:test` |
| CI | `.github/workflows/core-boundary.yml` |
| Integration | `npm run check` runs `boundary:check`; `npm test` runs the guard tests |

### Scope

- Core roots: `impl/` and `conformance/`.
- Root `package.json` plus any `package.json` under the core roots.
- Text/code extensions: JS/TS/MJS/CJS, Go, Rust, TOML, JSON.
- Structural skips: `node_modules/`, `target/`, `out/`, `dist/`, `.cache/`,
  `impl/go/bin/`, non-text files, and symlinks (never followed).
- Counts at this run: **96 text files**, **1 manifest**, 2 directories skipped,
  5 non-text files skipped, 0 symlinks followed.

### Rules and failure mode

The guard fails (`exit 1`) on:

1. **Forbidden imports** of `@deepseek-ai/*`, `dsh-session-mail`, or `cordis`:
   - JS/TS static `import`, `export ... from`, dynamic `import()`, `require()`;
   - Go single and grouped imports;
   - Rust `use` and `extern crate`;
   - Cargo dependency keys.
2. **Forbidden dependencies** in `package.json` `dependencies`,
   `devDependencies`, `peerDependencies`, `optionalDependencies`,
   `bundledDependencies` / `bundleDependencies` (root and nested).
3. **Forbidden v1 path references** to `.session-mailbox` or `owner.json`
   (case-insensitive) in core text files.

Exit codes: `0` clean, `1` boundary violations, `2` usage/read error.
`--json` emits the full result for CI evidence; `--root <dir>` allows a
temporary fixture.

### Explicit exemptions

Exemptions are **exact-path and rule-scoped**, never directory-wide or
extension-wide. Every suppression is printed on each run; unused exemptions are
also printed.

| Path | Rules | Reason |
|---|---|---|
| `conformance/bin/mf-boundary-check.mjs` | `v1-path-reference` | Guard itself: the v1 names are detector constants; never read. |
| `conformance/test/mf-boundary-check.test.mjs` | `v1-path-reference`, `forbidden-import`, `forbidden-dependency` | Negative-fixture tests intentionally contain forbidden literals in temporary fixtures. |
| `impl/node/src/boundary.mjs` | `v1-path-reference` | Realm boundary validator matches v1 names to reject them; never reads them. |
| `impl/go/internal/boundary/boundary.go` | `v1-path-reference` | Same deny-list validator in Go. |
| `impl/rust/src/boundary.rs` | `v1-path-reference` | Same deny-list validator in Rust. |

### Counterexample coverage

The 15 tests use temporary fixtures created with `mkdtemp` (outside the repo)
and assert both the library result and the CLI exit code:

- clean fixture passes; this repository passes with only the five exemptions;
- `@deepseek-ai/*` import is blocked (`impl/node/src/main.mjs:1`);
- `dsh-session-mail` and `cordis` imports are blocked;
- dynamic `import()` and `require()` are blocked;
- root `package.json` dependencies/dev/peer/optional are blocked;
- nested `package.json` dependencies are blocked;
- Go import, Rust `use`, and Cargo dependency are blocked;
- `.session-mailbox` and `owner.json` references are blocked, case-insensitively;
- an exact exemption is honored, but a sibling file with the same literal fails;
- `node_modules/`, `target/` and `impl/go/bin/` are skipped;
- CLI exits 1 on a violating fixture and 0 on a clean one;
- CLI exits 2 for a missing root;
- the human report names the rule and location;
- the guard is read-only: file sizes, mtimes and SHA-256 are unchanged after a run.

### Current result

```text
Mail-Fabric core boundary guard (read-only)
scope: impl/, conformance/ + package.json manifests
scanned: 96 text file(s), 1 manifest(s); skipped 2 dir(s), 0 symlink(s), 5 non-text file(s)
exemptions: 5/5 applied, 30 suppression(s)
PASS: no forbidden imports, dependencies, or v1 mailbox references
```

The negative fixtures return `exit 1`; the guard itself writes nothing, starts no
process, opens no network connection, and does not follow symlinks. It cannot
prove runtime behavior: it is a static source/metadata scan, so it does not
catch dynamically constructed path strings or `eval`-style code. It also does
not scan `docs/`, `spec/`, `bench/`, `migrate/` or `scripts/`; "core runs
without DSH installed" remains a separate runtime check.

## 3. Verification

All commands ran in `mail-fabric-m1-boundary` on 2026-12-11 (Node 24.14.0,
Go 1.27.5, Rust/Cargo 1.99.1). No `--allow-unavailable` was used.

| Command | Result |
|---|---|
| `npm run boundary:check` | **PASS** — 96 files + 1 manifest, 0 violations, 5/5 exemptions, 30 suppressions |
| `npm run boundary:test` | **15/15 pass**, 0 fail |
| `npm test` | **48 pass, 0 fail, 1 skipped** (49 tests; skip is the pre-existing Windows Unix-socket case) |
| `npm run lint:spec` | **135/135 pass**, 0 fail |
| `npm run verify:freeze` | **PASS** — 20 spec artifacts match, manifest `2ee04aec…` |
| `npm run conformance:node` | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| `npm run conformance:all` | **213 pass, 0 fail, 9 skipped, 0 unavailable** |
| `npm run conformance:l2` | **33/33 pass**, 0 fail |
| `npm run conformance:l3` | **162/162 pass**, 0 fail |
| `go test ./...` (impl/go) | **PASS** (boundary, l2, manifest, transport packages) |
| `cargo test` (impl/rust) | **44/44 pass**, 0 fail |

These match the pre-existing baseline (L0 135/135; Node L1 161/0/9; strict all
213/0/9; L2 33/33; L3 162/162), so this task did not regress the frozen protocol
or the conformance suites. The 9 skips are the explicit pending scenarios, not
green claims.

Evidence for this task is preserved outside the repository at
`C:\Users\USER\obs\evidence\mail-fabric\m1-boundary-20261211\20261211T153413Z-m1bd`
(command logs, guard JSON, test/conformance output, summary and report). The M1
source evidence is the dogfood tree above.

## 4. Boundaries and rollback

- No DSH mailbox, `.session-mailbox`, `owner.json`, role registry, credential,
  service or production state was read or changed.
- No rename, no monorepo migration, no package rename, no `git push`, no force,
  no history rewrite.
- The frozen `spec/` tree and the existing conformance behavior were not
  changed; the new guard is additive under `conformance/`.
- Rollback: delete the branch/worktree, or revert the implementation commit if
  it has been integrated. The guard and docs are additive; the external dogfood
  and boundary evidence trees are preserved and untouched by a revert.
