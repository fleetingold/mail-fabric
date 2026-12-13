# Dependency advisory triage — 2026-12-13

Status: **locally complete, not pushed**. The Go advisory gate is clean, the Rust tree
drops the one upgradable advisory, and the two remaining Rust findings are unmaintained
crates with no fixed release (rationale below).

| Fact | Value |
|---|---|
| Base | `master` `494a5fb` (`feat(release): add tag-driven release gate, SBOM and scans`) |
| Worktree | sibling `mail-fabric-dep-triage-20261213` |
| Branch | `audit/dep-triage-20261213` |
| Commits | `1f65d1e` (WIP doc), `7723c47` (fix), doc commit on top |
| Push / tag / publish | **none** |
| Protocol (`spec/`, `mf/1.0.0`) | unchanged (`npm run verify:freeze` PASS) |
| New C dependency | none (default Rust build stays pure Rust) |
| Production, DSH, live mailbox | not accessed |

## 1. Result

| Ecosystem | Before (`494a5fb`) | After | Blocking (high+) |
|---|---:|---:|---:|
| npm | 0 | 0 | 0 |
| Go (lockfile inventory) | 55 (7 critical, 2 high, 7 moderate, 39 unknown) | **0** | 0 |
| Rust (OSV/RustSec) | 3 (all unknown) | 2 (all unknown) | 0 |
| `govulncheck` | 0 called / 1 imported-uncalled / 19 module-level | **0 / 0 / 0** | 0 |

The 42 "unknown" advisories in the CI report were 39 Go + 3 Rust. The final tree has
2 unknown (both Rust) and no Go advisory at all.

Reproduction of the failing state: `osv-scan.mjs` on the base lockfiles returns
`blocking (high+): 9`, all in `golang.org/x/crypto@v0.41.0` (the CI failure
`49110354303`). After `7723c47`: `blocking (high+): 0`, Go `vulnerabilities: 0`.

## 2. Why "Go 1.24 compatible" was not possible

The nine blocking advisories are fixed in `golang.org/x/crypto v0.52.0` (OSV `fixed`
event for every one of them). `v0.52.0` declares `go 1.25.0` in its `go.mod`
(evidence: `x-crypto-v0.52.0.mod` in the evidence root). The newest 1.24-compatible
release is `v0.48.0`, which predates the fixes:

| x/crypto line | Go directive | Contains the 9 fixes |
|---|---|---|
| `v0.42.0` – `v0.48.0` | `go 1.24.0` | no |
| `v0.49.0` – `v0.55.0` | `go 1.25.0` | yes (>= `v0.52.0`) |
| `v0.56.0` + | `go 1.26.0` | yes |

So any fix necessarily raises the Go minimum. The same pattern holds for the rest of the
tree: `x/net` fixes land in `v0.60.0`/`v0.62.0`/`v0.64.0` (Go 1.26), `x/sys v0.44.0+`
needs Go 1.25, and seven of the advisories also affect the standard library with fixes in
Go `1.26.9`, `1.26.12`, `1.27.2` and `1.27.5` — Go 1.24 is end-of-life and gets none of
them.

Decision: pin the module to **Go 1.27.5**, the version already used by the local
toolchain and conformance evidence, because it clears the Go lockfile inventory to zero
*and* the standard-library findings. A less aggressive fallback is recorded in §8.

## 3. Changes (`7723c47`)

### Go (`packages/core/impl/go`)

| Module | Before | After |
|---|---|---|
| `go` directive | `1.24.0` | `1.27.5` |
| `golang.org/x/crypto` | `v0.41.0` | `v0.61.0` |
| `golang.org/x/net` | `v0.43.0` | `v0.65.0` |
| `golang.org/x/sys` | `v0.35.0` | `v0.51.0` |
| `github.com/quic-go/quic-go` | `v0.59.1` | unchanged |

`quic-go v0.59.1` still builds and its tests pass against the newer `x/*` modules
(module graph resolution only; no API change in our code). `go.sum` is locked to the new
versions.

### Rust (`packages/core/impl/rust`)

| Crate | Before | After | Advisory |
|---|---|---|---|
| `ed25519-dalek` | `2.2.0` | `3.0.0` | pulls in the fix for RUSTSEC-2026-0620 |
| `curve25519-dalek` | `4.1.3` (via ed25519-dalek 2) | `5.1.0` (via ed25519-dalek 3) | **fixed** |
| `paste` | `1.0.15` | unchanged | RUSTSEC-2024-0436 (unmaintained) |
| `rustls-pemfile` | `2.2.0` | unchanged | RUSTSEC-2025-0134 (unmaintained) |

`ed25519-dalek 3.0.0` is edition 2024 / MSRV 1.85; the workspace already used 3.0.0
transitively through `rustls-rustcrypto`, so the upgrade unifies the graph and removes
`ed25519 2.x`, `signature 2.x`, `curve25519-dalek 4.1.3`, `pkcs8 0.10`, `der 0.7`,
`spki 0.7`, `fiat-crypto 0.2` and `rand_core 0.6`. The used surface
(`SigningKey`, `VerifyingKey`, `Signature`, `verify_strict`, `to_bytes`) is unchanged and
the protocol fixtures still match byte-for-byte.

## 4. Reachability classification

Method: `govulncheck v1.11.0 -show verbose` (symbol, package, module levels) plus the OSV
lockfile inventory. The OSV Go inventory is a lockfile over-approximation; `govulncheck`
is the reachability gate used by the release workflow.

Imported `x/*` packages from the built modules: `x/crypto/chacha20`,
`x/crypto/chacha20poly1305`, `x/crypto/hkdf`, `x/sys/cpu`, `x/sys/windows`. No
`x/crypto/ssh`, no `x/crypto/openpgp`, and no `x/net` module package is imported (the
`vendor/golang.org/x/net/*` entries are the Go standard library's internal copies).

Before the upgrade: **0 called**, 1 imported-but-uncalled, 19 module-level.
After the upgrade: **0 called, 0 imported-but-uncalled, 0 module-level**, and the
`go1.27.5` standard library scan is clean.

The nine blocking `x/crypto` advisories were never called by this code — the release gate
was failing on lockfile inventory, not on a reachable path. The fix is still taken
because the release policy is a clean lockfile.

## 5. Rust residual — rationale, risk, plan

| Advisory | Crate / version | Fixed version | Reachability / rationale | Risk | Plan |
|---|---|---|---|---|---|
| RUSTSEC-2024-0436 | `paste 1.0.15` | none (unmaintained) | Proc-macro used only at compile time by `rustls-rustcrypto 0.1.0-pre.0` (the latest release); no `paste` code is linked into the binary. | Build-time only, no runtime exposure, no CVE. | Track `rustls-rustcrypto`; drop `paste` when the provider drops it. Re-evaluate if a maintained replacement provider lands. |
| RUSTSEC-2025-0134 | `rustls-pemfile 2.2.0` | none (unmaintained) | Latest release (`2.2.0`) is the final one. Used only in `transport/tls.rs` to parse PEM certs and one private key when building the rustls config. No CVE is assigned. | Runtime parsing of operator-supplied PEM at startup; dependency is frozen but small. | Migrate to the `rustls-pki-types` PEM API (already in the graph via `rustls`), with negative-path tests for malformed cert/key input. Separate change, not a protocol change. |

`curve25519-dalek 4.1.3` (RUSTSEC-2026-0620) was upgraded away. The advisory only
affected the AVX-512 backend, which is nightly-only, but the upgrade removes the finding
entirely.

## 6. Tests and scans

Environment: Node 24.14.0 / npm 11.9.0, Go 1.27.5, Rust/cargo 1.99.1, govulncheck 1.11.0,
Windows x64. Evidence root:
`C:\Users\USER\obs\evidence\dep-triage-20261213\` (outside the repository).

| Check | Command | Result | Evidence |
|---|---|---|---|
| OSV, all ecosystems | `node scripts/release/osv-scan.mjs` | **PASS**, 173 components, 2 advisories, 0 blocking | `osv-final.json` |
| OSV, Go | `--ecosystems Go` | **PASS**, 0 advisories | `osv-go-126.json`, `osv-go.json` (before) |
| OSV, Rust | `--ecosystems crates.io` | 2 unknown, 0 blocking | `osv-rust.json`, `osv-final.json` |
| Go reachability | `govulncheck -show verbose ./...` | **PASS**, 0 called / 0 imported / 0 module-level | `govulncheck-final.txt` |
| Go vet | `go vet ./...` | exit 0 | `go-vet.txt` |
| Go tests | `go test -count=1 ./...` | exit 0, 7 test packages pass | `go-test-final.txt` |
| Go build | `go build ./...` and `CGO_ENABLED=0 go build ./...` | exit 0 | `go-build.txt` |
| Rust tests | `cargo test --locked` | **137 passed**, 0 failed | `rust-test.txt` |
| Rust release build | `cargo build --release --locked` | exit 0 | `rust-build.txt` |
| npm audit | `npm audit --json` | 0 vulnerabilities (info/low/moderate/high/critical) | `npm-audit.json` |
| npm check | `npm run check` | **PASS**, 213 tests (212 pass, 1 skipped), node conformance 161 pass / 9 skipped | `npm-check.txt` |

Not run: GitHub Actions (no push), `cargo audit` (not installed; OSV/RustSec is the
substitute), the opt-in `quic` feature build (requires the C toolchain on Windows GNU,
unchanged by this work), tag/release workflow.

## 7. Risks and limits

1. **Go minimum is now 1.27.5.** `ci.yml`/`release.yml` read the version from
   `go.mod`, so CI moves with it; contributors and downstream builders need Go >= 1.27.5.
   This is a deliberate, breaking toolchain bump — fixing the nine CVEs inside Go 1.24 is
   impossible (§2). If the owner must keep a lower minimum, use the fallback in §8.
2. **Module download constraint.** `proxy.golang.org`/`sum.golang.org` were unreachable
   from this host; the modules were fetched through `goproxy.cn` (which proxies the
   checksum database). `go.sum` pins the hashes and CI re-verifies them with the default
   proxy; no unsigned `GOFLAGS`/`GONOSUMDB` settings are committed.
3. **Rust unmaintained crates remain.** `paste` and `rustls-pemfile` have no fixed
   release; both are non-blocking and carry no CVE. The `rustls-pemfile` migration is the
   main follow-up.
4. **OSV Go is an inventory check.** It can report advisories in packages that are not
   imported; `govulncheck` is the reachability gate. The release workflow already encodes
   that split (`--fail-on none` for the Go OSV report, blocking `govulncheck`).
5. **`docs/release-engineering-20261213.md` still records the old 55/3 numbers** as of
   its own date. That branch/document is release evidence; update its residual section
   when this branch is merged, rather than rewriting history here.
6. **ed25519-dalek major upgrade.** Covered by 137 Rust tests and the shared Node
   fixtures; any external consumer of the crate's API would need review, but the crate is
   `publish = false` and only the broker binary uses it.

## 8. Fallback if Go 1.27.5 is too aggressive

An intermediate state was measured and verified: `go 1.25.0` with
`x/crypto v0.55.0`, `x/net v0.58.0`, `x/sys v0.47.0`.

- Blocking: **0** (the nine CVEs are fixed at >= `v0.52.0`). Tests pass.
- Residual: 12 unknown advisories (3 `x/crypto`, 9 `x/net`), all fixed only in
  Go 1.26+ modules; 3 are module-level, 9 are lockfile-only (not imported), 0 are called.
- Evidence: `osv-go-after.json` / `osv-go-after-summary.json`.

The final branch chose 1.27.5 because 1.25 is already end-of-life and cannot receive the
stdlib fixes. The fallback is documented so the owner can trade Go minimum against the
12 unknowns without redoing the work.

## 9. Rollback

- Code: `git revert 7723c47` (dependency fix) and the doc commit; the branch is local and
  unpushed. `git worktree remove <worktree>` after archiving evidence.
- Toolchain: restoring `go 1.24.0` also restores the Go 1.24 CI job and the failing OSV
  gate; no remote state is created by any step.
- No registry, tag, release, branch-protection or environment state was touched.

## 10. Follow-ups

1. Owner decision: accept Go 1.27.5, or take the §8 fallback.
2. Replace `rustls-pemfile` with `rustls-pki-types` PEM parsing (separate commit,
   negative tests for malformed PEM).
3. Re-run CI `dependency-scan` on push and confirm `blocking 0`; update the release
   engineering doc's residual section on merge.
4. Consider Dependabot/Renovate for the Go/Rust lockfiles so new advisories surface
   ahead of the weekly scan.
