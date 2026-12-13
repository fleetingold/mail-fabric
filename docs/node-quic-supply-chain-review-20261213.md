# Node QUIC supply-chain review (2026-12-13)

**Decision: REMOVE.** The optional Node QUIC feature and both
`@matrixai/quic` packages are removed from this repository. Node QUIC stays
`NOT_IMPLEMENTED` in the default transport; the Go (quic-go) and Rust
(quinn/rustls, opt-in `quic` Cargo feature) QUIC slices are unaffected.

- Base: master `44a3004` (same commit as `audit/node-quic-sca-20261213`).
- Worktree: `mail-fabric-quic-sca`.
- Scope: `@matrixai/quic@2.0.9` + `@matrixai/quic-win32-x64@2.0.9`, as pinned
  by the pre-review root `optionalDependencies`.
- Evidence (outside the repo): `$HOME/obs/evidence/mf-node-quic-sca-20261213/`.
- Environment: Windows 10 Enterprise LTSC 10.0.19044 x64, Node v24.14.0,
  npm 11.9.0; captured 2026-12-13 08:03–08:33 +08 (UTC `2026-12-13T00:03Z`–
  `00:33Z`).

## 1. Why removal

The package itself is pinned and registry-signed, and the npm advisory
databases currently report zero vulnerabilities for the npm packages. The
blocking facts are in the **prebuilt native binary** and in the **unpatched
supply chain around it**:

1. **Unpatchable native CVEs.** The published `node.napi.node` embeds
   `quiche-0.18.0`, `ring-0.16.20`, `boring-3.1.0` and `tokio-1.22.0` (build
   paths found in the binary strings; see §3.4). OSV reports:
   | Crate | Advisory | Fixed in | Effect |
   |---|---|---|---|
   | quiche 0.18.0 | CVE-2024-1765 / GHSA-78wx-jg4j-5j6g | 0.19.2 | unbounded memory from QUIC CRYPTO frame flooding (network DoS) |
   | quiche 0.18.0 | CVE-2025-7054 / GHSA-m3hh-f9gh-74c2 | 0.24.5 | connection-ID retirement infinite loop (network DoS) |
   | quiche 0.18.0 | CVE-2023-6193 / GHSA-w3vp-jw9m-f9pm | 0.19.1 | unbounded path-validation message queue |
   | quiche 0.18.0 | CVE-2024-1410 / GHSA-xhg9-xwch-vr7x | 0.19.2 | unbounded CID-retirement storage |
   | ring 0.16.20 | CVE-2025-4432 / RUSTSEC-2025-0009 | 0.17.12 | AES overflow panic |
   | ring 0.16.20 | RUSTSEC-2025-0010 | 0.17.0 | crate is unmaintained |
   | tokio 1.22.0 | CVE-2023-22466 / RUSTSEC-2023-0001 | 1.23.1 | Windows named-pipe `reject_remote_clients` corruption |
   | tokio 1.22.0 | RUSTSEC-2023-0005 | 1.24.2 | unsound `ReadHalf::unsplit` |
   | tokio 1.22.0 | RUSTSEC-2025-0023 | 1.44.2 | broadcast-channel `Sync` violation |
   | tokio 1.22.0 | RUSTSEC-2026-0386 | 1.53.3 | `AsyncFd` I/O-safety violation |
   The consumer cannot rebuild or patch the binary: the npm tarball ships
   `Cargo.toml`/`Cargo.lock`/`build.rs` but **no Rust `src/`**, and the release
   asset is an unsigned PE with no version resource.
2. **No provenance, stale upstream.** `dist.attestations` is absent for both
   packages (npm provenance not published). `@matrixai/quic@2.0.9` was published
   `2025-03-27T22:55:36.939Z`; at capture it had **625 days / 20.5 months**
   without a release, while upstream quiche has already shipped the fixes
   above. The publisher is the automation account `matrixai-bot`.
3. **Default installs it anyway.** `npm ci` with no flags installs 14 packages
   (17 npm packages in the lock, 5.76 MB under `node_modules`, including the
   4.36 MB native binary) even though no test or default transport imports it.
   Only `npm ci --omit=optional` avoids the download.
4. **No production need.** The feature was experimental and explicitly not
   wired into the default transport: default `transport-status` reports
   `quic: NOT_IMPLEMENTED, skeleton: true` and `transport-send quic://` exits 3.
   README, `docs/transport-v0.md`, the Node manifest and ADR-003 already state
   Node QUIC is `NOT_IMPLEMENTED`. Removing it therefore changes no advertised
   capability; a future Node QUIC slice must be re-decided on a maintained,
   source-buildable stack.

The exact integrity is reproducible (§2); the problem is not tampering, it is
an unpatchable stale binary that every default `npm ci` would fetch.

## 2. Reproducible hashes (keep-path evidence)

| Artifact | Bytes | SHA-1 | SHA-256 | SHA-512 (base64) |
|---|---|---|---|---|
| `quic-2.0.9.tgz` | 91 079 | `dd3dddf3a9bb431ff4ac2e1f0d96d1f2f684427f` | `b2fac4cbce59695674ee9ea0f5364e54d222ea5b5ac3a4a3e7e7b82874f685dd` | `3Ld/RTZsqOVTggOYalt0U9yCmoseY9IfzUM+QOSU5+nxCs23ds4ol7dmbXon9NcGXsuePs6UkVFsNwwL7x9ZlQ==` |
| `quic-win32-x64-2.0.9.tgz` | 1 597 820 | `2f89047c5bd9ac7ca465c3792cb188488ef2f51c` | `db8507f957c92d41eaf428cf18c94113f42e6c851b8174a1a0ae1ef5a25b602a` | `VNdEh74Db/pX2BByuYaZ/3haGCejrAfDmVe+7OD/FKlHyIJkicKWjhNaeTDK2Nh2laaRF54MDZV+1FqO6TGePg==` |
| `node.napi.node` (from native tarball) | 4 358 656 | `c8e1ab52ceb67d6a2ad15825e7a1d3356f430ff7` | `84c91bb85b1eaf6f2742bfd03dd484e86b9617ac313575e66b40366ef7641f53` | — |

The SHA-512 values equal `package-lock.json` and the registry `dist.integrity`
for both tarballs; the SHA-1 values equal `dist.shasum`. The
`quic-win32-x64.node.tar` GitHub release asset
(`releases/download/v2.0.9/`, 4 362 240 bytes) contains a `node.napi.node` with
the **same SHA-256** `84c91bb8…f7641f53`, linking the npm tarball to the tagged
release artifact (`gitHead 81bcd6bbccce7f9db3a4e3b4ccc7fcd51ab2284b` = peeled
tag `v2.0.9` commit, release published 8 s after the npm publish).

## 3. Audit detail

### 3.1 Maintainers, repository, provenance

- Registry metadata: `@matrixai/quic@2.0.9`, license Apache-2.0, repository
  `git+https://github.com/MatrixAI/js-quic.git`, homepage the same, bugs
  `MatrixAI/js-quic/issues`.
- Maintainers: `brianbotha74 <brian.botha@matrix.ai>`,
  `cmcdragonkai <roger.qiu@polyhack.io>`, `matrixai-bot <enquiry@matrix.ai>`.
  Publisher `_npmUser` = `matrixai-bot`.
- `dist.attestations` is **null** for both the wrapper and the native package:
  no npm provenance attestation, no Sigstore bundle.
- Registry signatures are present and were verified: `npm audit signatures`
  reports **13 packages have verified registry signatures**.
- Upstream repository is public and not archived (33 stars, 15 open issues,
  last push `2025-06-12T02:09:59Z`). Tag `v2.0.9` peels to
  `81bcd6bbccce7f9db3a4e3b4ccc7fcd51ab2284b`, which equals the npm `gitHead`.
- The shipped `Cargo.toml`, `Cargo.lock` and `build.rs` are byte-identical to
  the same files at that tag (SHA-256 match). The tarball has **no `src/`**.

### 3.2 Tarball integrity and install scripts

- Both tarballs were downloaded from `registry.npmjs.org` and their SHA-512
  values match `package-lock.json` and the registry metadata (§2).
- Wrapper package (`fileCount 57`, unpacked 435 801 B) has no
  `install`/`preinstall`/`postinstall` script. It has `prepare`, `prebuild`,
  `prepublishOnly` and build/test scripts, none of which npm runs for a
  registry install. Its `dist/native/quiche.js` tries `require()` of
  `prebuild/quic-<target>.node` and then `@matrixai/quic-<target>`, i.e. the
  native binding is loaded at **import** time.
- Native package (`fileCount 3`, unpacked 4 359 102 B) has no `scripts` at all;
  files are `node.napi.node`, `package.json`, `README.md`.
- `npm ci --ignore-scripts`/plain `npm ci` therefore runs no code from these
  packages at install time; the risk is the fetched binary and its later load.

### 3.3 Transitive dependencies and licenses

The pre-review lock had 20 entries: root, the `@mail-fabric/core` workspace
link, and 17 registry packages (15 `@matrixai/*` + `ip-num` + `ts-custom-error`).

| Group | Packages | License |
|---|---|---|
| MatrixAI runtime/optional packages | `quic`, `quic-{win32-x64,linux-x64,darwin-x64,darwin-arm64,darwin-universal}`, `async-cancellable`, `async-init`, `async-locks`, `contexts`, `errors`, `events`, `logger`, `resources`, `timer` | Apache-2.0 (declared) |
| Third-party | `ip-num@1.6.2`, `ts-custom-error` | MIT |

All 15 `@matrixai/*` packages share the same three maintainers and
`matrixai-bot` publisher; none publishes npm provenance (`attestations` null
for all). The native package declares Apache-2.0 but ships **no LICENSE/NOTICE
file** (only the wrapper does); this is a license-compliance gap for the
native tarball.

### 3.4 Native binary contents

The binary contains Rust build paths under
`<cargo-home>\registry\src\github.com-1ecc6299db9ec823\` for
`quiche-0.18.0`, `ring-0.16.20`, `boring-3.1.0`, `tokio-1.22.0`,
`napi-2.10.1`, `once_cell-1.18.0`, `smallvec-1.10.0`, `thread_local-1.1.4` —
so these crates are linked into the published PE. `serde_json-1.0.89` and
`shlex-1.1.0` are in the shipped `Cargo.lock` but were not observed as
panic-path strings; `serde_json` is enabled through napi's `serde-json`
feature and may be linked, `shlex` is a build-time dependency. The lockfile
resolution is 76 crates.

The PE has **no Authenticode signature**, no `FileVersion`/`CompanyName`
resource, and no reproducibility claim from upstream. GitHub release assets
carry no `digest` metadata either.

### 3.5 npm audit and OSV (npm packages)

- `npm audit --json`: **0 vulnerabilities** (`info/low/moderate/high/critical`
  all 0; 17 optional + 3 prod dependencies in the pre-review lock).
- OSV `querybatch` for all 16 npm packages in the quic subtree at their locked
  versions: **no advisories**.
- GitHub Advisory Database query `ecosystem=npm&affects=@matrixai/quic`:
  **0 advisories**.

So the npm-level packages are clean; the findings above are at the embedded
Rust-crate layer that npm audit cannot see.

## 4. Isolation verification (before removal)

All captured on the audit worktree at base `44a3004`.

| Check | Command | Result |
|---|---|---|
| CI does not install dependencies | `.github/workflows/ci.yml` has no `npm ci`/`npm install`; it runs `npm test` directly | no optional package is ever fetched in CI |
| `npm test` on a clean tree | `npm test` (no `node_modules`) | exit 0 — 188 tests, 187 pass, 1 skip, 0 fail |
| Default install pulls the native binary | `npm ci` | exit 0 — "added 14 packages", `node_modules/@matrixai/*` present, 362 files / 5 759 402 B |
| Default tests do not load it | `NODE_OPTIONS=--require dlopen-hook.cjs npm test` with the package installed | exit 0 — 188/187/1; hook recorded **0 `dlopen`** and **0 `@matrixai`** module loads |
| Hook positive control | `node --input-type=module -e "await import('@matrixai/quic')"` | hook records `dlopen …\@matrixai\quic-win32-x64\node.napi.node` (proves the hook works) |
| Opt-out install | `npm ci --omit=optional` | exit 0 — `@matrixai` absent, 7 files in `node_modules` |
| Opt-out tests | `npm test` after `--omit=optional` | exit 0 — 188/187/1 |
| Feature gate | `npm run test:quic-gate` (pre-removal) | 5/5 pass |
| Explicit feature | `npm run e2e:quic` (pre-removal) | PASS — one 1452-byte envelope over loopback `127.0.0.1`, 142.8 ms |
| Default status | `node …/src/main.mjs transport-status` | `quic: NOT_IMPLEMENTED`, `skeleton: true` |
| Default send | `node …/src/main.mjs transport-send --endpoint quic://…` | exit 3, `quic is NOT_IMPLEMENTED: no QUIC stack is wired in this slice` |

**Correction to the earlier claim:** `npm test` never installs or loads the
native package, but `npm ci`/`npm install` **does** install it by default.
The isolation property holds for tests and CI only; it does not hold for the
documented `npm install` reproduce path.

## 5. What was removed

- `package.json`: root `optionalDependencies` and the `test:quic-gate`,
  `e2e:quic`, `interop:quic-go` scripts; `quic-feature.test.mjs` dropped from
  the `test` list (replaced by `node-quic-removed.test.mjs`).
- `package-lock.json`: regenerated; 201 lines / 17 packages removed, no
  `@matrixai` entries remain.
- `packages/core/impl/node/src/transport/quic-feature.mjs`.
- `packages/core/impl/node/test/quic-feature.test.mjs`, `quic-e2e.mjs`,
  `quic-go-interop.mjs`, and `test/quic-go-interop/` (Go peer).
- `docs/node-quic-20261213.md` (superseded by this decision record).

Kept: Node QUIC stays `NOT_IMPLEMENTED` in `mf-impl.json`, README,
`docs/transport-v0.md`; no spec, wire, conformance or default-transport code
changes. Go QUIC (`docs/go-quic-20261213.md`) and Rust QUIC
(`docs/quic-spike-20261213.md`) are untouched.

Regression guard: `packages/core/impl/node/test/node-quic-removed.test.mjs`
asserts the dependency/scripts/lockfile entries stay absent, the feature and
harness paths stay deleted, this decision record stays present, and default
`quic://` still fails closed with `TransportNotImplementedError`.

## 6. CI impact

None on dependency fetching: CI never runs `npm ci`/`npm install`, so the
optional package was never installed there. The only CI-visible changes are
the `npm test` file list (one file swapped) and the removal of three npm
scripts that CI never calls. `npm run check` (freeze, spec lint, boundary,
hygiene, `npm test`, Node conformance) passes after removal — see
`npm-run-check.log`.

If a future CI job adds `npm ci`, it will install nothing beyond the workspace
link; no native download, no install scripts.

## 7. Reproduce

```powershell
$ev = "$HOME\obs\evidence\mf-node-quic-sca-20261213"
# hashes
Get-FileHash "$ev\tarballs\quic-2.0.9.tgz" -Algorithm SHA512
Get-FileHash "$ev\extract\quic-win32-x64\package\node.napi.node" -Algorithm SHA256
# registry / provenance
npm view @matrixai/quic@2.0.9 dist.attestations maintainers _npmUser
# npm + OSV
cd $HOME\source\repos\mail-fabric-quic-sca
npm audit --json
# isolation (post-removal: must be empty)
npm ci --omit=optional
npm test
```

Raw evidence: `npm-view-quic-2.0.9.json`, `registry-quic-2.0.9.json`,
`registry-quic-win32-x64-2.0.9.json`, `tarball-hashes.json`,
`npm-subtree-metadata.json`, `osv-querybatch.json`,
`osv-crates-querybatch.json`, `osv-vuln-details.json`,
`github-release-v2.0.9.json`, `github-advisories-quic.json`,
`npm-audit.json`, `npm-audit-signatures.log`, `npm-ci.log`,
`npm-ci-omit-optional.log`, `test-no-node-modules.log`,
`test-with-optional-installed.log`, `hook-positive.log`,
`hook-npm-test.log`, `quic-gate.log`, `quic-e2e.log`,
`transport-status-default.json`, `transport-send-quic-default.log`,
`npm-run-check.log`, `summary.json`.

## 8. Rollback

`git revert <removal-commit>` restores the optional dependency, feature
module, harnesses and the 2026-12-13 feature doc. Re-adding the dependency
without a new decision record is exactly what the regression test forbids.
No protocol, wire or state migration is involved; `npm install` prunes or
restores the native packages.
