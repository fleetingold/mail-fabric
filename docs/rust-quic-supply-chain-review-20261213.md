# Rust QUIC supply-chain review (2026-12-13)

**Decision: KEEP (option 2 — feature-gated + fixed patch strategy).** The opt-in
Rust `quic` feature stays. It is not promoted to the default build, CI or
transport, and it gains an explicit patch policy plus a SECURITY.md statement.
No removal regression is added because nothing is removed.

- Base: master `cbf0dcc` (`chore(release): prepare v0.1.0-alpha.2 internal alpha`).
- Worktree: `mail-fabric-rust-quic-sca`; branch `audit/rust-quic-sca-20261213`.
  Local only, not pushed.
- Scope: the Rust `quic` Cargo feature and its dependency closure:
  `quinn 0.11.12`, `quinn-proto 0.11.19`, `quinn-udp 0.5.16`,
  `rustls 0.23.48`, `rustls-pemfile 2.2.0`, `rustls-pki-types 1.16.0`,
  `rustls-webpki 0.103.17`, `rustls-rustcrypto 0.1.0-pre.0`,
  `ring 0.17.14`, `tokio 1.54.2`.
- Not in scope: protocol/spec changes, DSH, mailbox, Go/Node implementations,
  production, pushes.
- Environment: Windows 10 Enterprise LTSC 10.0.19044 x64; cargo/rustc `1.99.1`
  (`x86_64-pc-windows-gnu`); Node `v24.14.0`; **no `gcc`/`dlltool` on PATH**.
  Captured 2026-12-13 19:28–19:35 +08 (11:28–11:35Z).
- Evidence (outside the repo):
  `$HOME/obs/evidence/mf-rust-quic-sca-20261213/`.

## 1. Why keep

The Node QUIC removal was driven by an **unpatchable prebuilt native binary**
that every default `npm ci` fetched. None of those conditions exist here:

1. **Source-buildable, checksum-pinned.** All ten crates are ordinary crates.io
   packages; `Cargo.lock` pins the exact versions and SHA-256 checksums, and
   `cargo build --locked` rebuilt the graph from source on this host. There is
   no vendor blob, no bundled old `ring`/`tokio`, and no install script.
2. **Clean advisory state on the named stack.** OSV reports zero advisories for
   `quinn`, `quinn-proto`, `rustls`, `ring` and `tokio` at the locked versions.
   The three full-lock hits are pre-existing default-build findings, not
   introduced by the QUIC feature (§4), and none is a remotely reachable
   vulnerability in this build.
3. **Isolation actually holds.** The default build compiles no `quinn` and no
   `ring`; it also needs no C toolchain (verified with `gcc` absent). CI's
   required Rust job runs `cargo test --locked` / `cargo build --release
   --locked` without `--features quic`, and a `cargo tree` guard fails the job
   if `quinn` or `ring` appears. MinGW exists only in the non-blocking optional
   workflow.
4. **No advertised capability changes.** QUIC stays experimental and opt-in:
   without the feature the transport reports `NOT_IMPLEMENTED` and `quic://`
   fails closed. Keeping the slice preserves the only source-buildable Rust
   QUIC reference and the Go↔Rust interop harness.

A plain "keep + note" (option 1) would leave the update/triage response
implicit. Option 2 adds the concrete policy in §6, which is the difference from
the status quo.

## 2. Evidence table — versions, source, license, owners, advisories

Advisory state queried from OSV (`ecosystem=crates.io`) at
`2026-12-13T11:31Z`; owner/license metadata from crates.io at the same time.

| Crate | Locked | Published (UTC) | Source | License (SPDX) | crates.io owners | OSV / RUSTSEC |
|---|---|---|---|---|---|---|
| `quinn` | 0.11.12 | 2026-09-14 | crates.io + `github.com/quinn-rs/quinn` | MIT OR Apache-2.0 | djc, Ralith | none |
| `quinn-proto` | 0.11.19 | 2026-09-30 | crates.io + `github.com/quinn-rs/quinn` | MIT OR Apache-2.0 | djc, Ralith | none |
| `quinn-udp` | 0.5.16 | 2026-09-30 | crates.io + `github.com/quinn-rs/quinn` | MIT OR Apache-2.0 | djc, Ralith, mxinden | none |
| `rustls` | 0.23.48 | 2026-12-03 | crates.io + `github.com/rustls/rustls` | Apache-2.0 OR ISC OR MIT | ctz, djc, rustls:publishers | none |
| `rustls-pemfile` | 2.2.0 | 2024-09-30 | crates.io + `github.com/rustls/pemfile` | Apache-2.0 OR ISC OR MIT | ctz, djc, rustls:publishers | RUSTSEC-2025-0134 (unmaintained; no CVE) |
| `rustls-pki-types` | 1.16.0 | 2026-11-10 | crates.io + `github.com/rustls/pki-types` | MIT OR Apache-2.0 | djc, rustls:publishers | none |
| `rustls-rustcrypto` | 0.1.0-pre.0 | 2026-11-09 | crates.io + `github.com/RustCrypto/rustls-rustcrypto` | MIT OR Apache-2.0 | tarcieri, rustcrypto:rustls | none |
| `rustls-webpki` | 0.103.17 | 2026-11-12 | crates.io + `github.com/rustls/webpki` | ISC | ctz, djc, rustls:publishers | none |
| `ring` | 0.17.14 | 2025-03-11 | crates.io + `github.com/briansmith/ring` | Apache-2.0 AND ISC | briansmith | none |
| `tokio` | 1.54.2 | 2026-12-11 | crates.io + `github.com/tokio-rs/tokio` | MIT | carllerche, Darksonn, tokio-rs:core | none |

All versions are unyanked and are the current stable release at capture time
(`quinn` 0.11.12, `ring` 0.17.14, `tokio` 1.54.2; `rustls` 0.23.48 is the latest
0.23 stable — 0.24.0-dev.3 is a pre-release and is not selected).

### 2.1 Integrity

| Crate | SHA-256 in `Cargo.lock` = crates.io `checksum` |
|---|---|
| `quinn@0.11.12` | `4051e23e9185c255a7e33ef59cdbca87a22d359052eecd22fc6b901fb37d9d11` |
| `quinn-proto@0.11.19` | `0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe` |
| `quinn-udp@0.5.16` | `af66907df18639dcf4db56ca65490cabc4b27a97dbadd96f2926cca73298f016` |
| `rustls@0.23.48` | `86c8de8f13bac4bb046743409c751e2343621c0293a805c143ede57c5c95c3f8` |
| `rustls-pemfile@2.2.0` | `dce314e5fee3f39953d46bb63bb8a46d40c2f8fb7cc5a3b6cab2bde9721d6e50` |
| `rustls-pki-types@1.16.0` | `102f35f7de7b06d8c61f1cff6592f5253e0dea431c74867aad5dfd70f44663fb` |
| `rustls-rustcrypto@0.1.0-pre.0` | `c2856ab13701744c79101d343f8cebb5164eec3aafcf3ee1867b5b6033587daa` |
| `rustls-webpki@0.103.17` | `e3a0760a887c14823fca5a1c970b01d47c328c696c0c64829d1df50e8f853fd5` |
| `ring@0.17.14` | `a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7` |
| `tokio@1.54.2` | `f7702d3d4e86c25d85d951165f46c3ca888d603a63ed730268bec62f60d67312` |

- Full lock: **175 packages; 0 git/path sources** other than the workspace
  package `mf-broker` itself; every dependency resolves to
  `registry+https://github.com/rust-lang/crates.io-index`.
- **10/10** locked SHA-256 values equal the crates.io version checksums
  (`checksum-compare.json`). Cargo verifies these on download; a `--locked`
  build succeeded from a clean target.
- Every one of the ten crate sources contains its license files
  (`LICENSE*`/`NOTICE*`) — no Node-style "declared Apache-2.0 but no LICENSE in
  the artifact" gap.
- crates.io publishes **no npm-style provenance attestation / Sigstore bundle**.
  Source-to-repo binding therefore rests on the maintainer-published `.crate`
  checksum and the declared repository, not on a build attestation. This is a
  registry-wide property, not a finding against these crates; the lockfile +
  checksum + maintained-owner combination is the available control here.
- `rust-version` (MSRV) of the ten crates is ≤ 1.87; the workspace builds with
  `1.99.1`.

## 3. Default build and test isolation

| Check | Command / anchor | Result |
|---|---|---|
| Default feature set | `Cargo.toml:8` `default = []` | QUIC is opt-in |
| Feature definition | `Cargo.toml:11` `quic = ["dep:quinn", "dep:tokio", "rustls/ring"]` | adds quinn, tokio, rustls/ring |
| Default dependency tree | `cargo tree --locked -e normal --prefix none` | **104 packages; 0 `quinn`; 0 `ring`**; `rustls 0.23.48`, `rustls-rustcrypto`, `rustls-pemfile` are present (TCP TLS, not QUIC) |
| Feature dependency tree | `cargo tree --locked --features quic -e normal --prefix none` | **127 packages**; adds 23 crates on this Windows GNU host (platform-specific members vary): `bytes, libc, log, lru-slab, mio, pin-project-lite, quinn, quinn-proto, quinn-udp, rand, rand_pcg, ring, rustc-hash, slab, socket2, tinyvec, tokio, tracing, tracing-core, windows-link, windows-sys, windows-targets, windows_x86_64_gnu` |
| Default build (no C toolchain) | `cargo build --locked` with `gcc`/`dlltool` absent | **exit 0** in 36.29 s; compile log contains no `quinn` and no `ring` |
| Default tests | `cargo test --locked` | **137 passed, 0 failed** (111 unit + 26 integration across 9 binaries), exit 0 |
| Feature build on this host | `cargo check --locked --features quic` without MinGW | exit 101: `failed to find tool "gcc.exe"` from `cc-rs` (ring) — the C-toolchain requirement is real and feature-only |
| Code gating | `#[cfg(feature = "quic")]` in `transport/{mod,protocol,quic,server,stream,tls}.rs` | no feature code compiled by default; `quic.rs` is only declared under the feature |

The default build still compiles `rustls 0.23.48` with the pure-Rust
RustCrypto provider for TCP TLS; the review's isolation target is the
QUIC-specific `quinn` + `ring` pair, and that target holds.

## 4. Advisories in the full lock

OSV `querybatch` over all 175 locked packages found three hits. None is a
network-reachable vulnerability in this build, and none is introduced by
enabling the QUIC feature.

| Crate | Advisory | Kind | Fixed in | Reachability here |
|---|---|---|---|---|
| `rustls-pemfile 2.2.0` | RUSTSEC-2025-0134 | unmaintained (no CVE) | none — migrate to `rustls-pki-types` `PemObject` (≥1.9) | default build; no code vulnerability; repo archived 2025-08; 2.2.0 is a thin wrapper over the same parser |
| `paste 1.0.15` | RUSTSEC-2024-0436 | unmaintained (no CVE) | none — alternatives `pastey`/`with_builtin_macros` | build-time proc-macro only (via `rustls-rustcrypto`); not linked into the shipped binary |
| `curve25519-dalek 4.1.3` | RUSTSEC-2026-0620 | AVX-512 scalar-multiplication arithmetic bug | `5.1.0` | pulled by `ed25519-dalek 2.2.0` (default); 4.0.0–4.1.3 is only affected when compiled on **nightly** with the AVX-512 backend selected; this build is stable `1.99.1`; the lock also contains unaffected `curve25519-dalek 5.1.0` |

The five named crates (`quinn`, `quinn-proto`, `rustls`, `ring`, `tokio`) have
**zero** OSV/RUSTSEC advisories at the locked versions (individual and batch
queries agree). The three hits above are pre-existing default-tree findings,
not QUIC regressions; they are recorded here so the review does not hide them.

## 5. CI isolation

| CI | QUIC exposure | Evidence |
|---|---|---|
| Required `ci.yml` / `rust` | `cargo test --locked` (line 141), `cargo build --release --locked` (line 144); no `--features quic`; the `cargo tree` guard (line 149) fails if a QUIC-only crate appears — `^quinn ` at base, extended to `^(quinn|ring) ` here | default job on `ubuntu-latest`, no MinGW install |
| Optional `quic-optional.yml` | only `workflow_dispatch` or a PR labelled `quic-ci`; every job `continue-on-error: true`; MinGW/`stable-x86_64-pc-windows-gnu` installed only in `rust-quic-mingw`; runs `cargo test/build --features quic` + Go↔Rust interop | not a required check; skipped by default |
| Default Node/Go jobs | QUIC-free since the Node removal; Go `go test ./...` covers quic-go, which is pure Go (`CGO_ENABLED=0`) | `ci.yml` lines 82–125 |

One gap was found and fixed in this slice: the guard matched only `^quinn `,
so a future unconditional `rustls/ring` would have compiled `ring` without
tripping it. The guard now matches `^(quinn|ring) ` and names both in its error
message.

## 6. Patch strategy (part of the decision)

Recorded in `SECURITY.md` under "Rust QUIC (opt-in)":

1. `Cargo.lock` is authoritative. CI and feature builds use `--locked`; no git
   or path dependencies are accepted in the QUIC closure.
2. Within-0.11 `quinn`, within-0.23 `rustls`, 1.x `tokio` and 0.17 `ring`
   updates are taken by a reviewed `cargo update -p <crate> --precise <ver>`
   that keeps the lock diff small, then a full default + feature test run.
3. RUSTSEC/OSV is checked before each release and when an advisory is
   published. A reachable high/critical advisory is patched, or the feature is
   disabled, before the next release; an unreachable advisory is recorded with
   the reachability rationale (as in §4).
4. The feature stays non-default and non-blocking. MinGW is installed only in
   `quic-optional.yml`; no production or cross-implementation QUIC claim is
   made. Revisit this decision if a reachable advisory has no fixed release, or
   if quinn/rustls upstream maintenance stalls.

## 7. Changes in this slice

- `docs/rust-quic-supply-chain-review-20261213.md` (this record).
- `SECURITY.md`: replace the stale blanket "QUIC is `NOT_IMPLEMENTED`" line with
  the accurate default/feature distinction and add the Rust QUIC patch policy.
- `.github/workflows/ci.yml`: extend the default-build guard from `quinn` to
  `quinn|ring`.
- No protocol, wire, default-transport, DSH, mailbox or production changes. No
  dependency version was changed; the lock is untouched.

## 8. Reproduce

```powershell
$wt = "$HOME\source\repos\mail-fabric-rust-quic-sca"
cd "$wt\packages\core\impl\rust"
cargo tree --locked -e normal --prefix none            # no quinn/ring
cargo tree --locked --features quic -e normal --prefix none | Select-String '^(quinn|ring) '
cargo build --locked                                    # exit 0, no gcc needed
cargo test --locked                                     # 137 passed
cargo check --locked --features quic                    # exit 101 without MinGW gcc
```

OSV / crates.io metadata:

```powershell
$ev = "$HOME\obs\evidence\mf-rust-quic-sca-20261213"
Get-Content "$ev\osv-all-locked.json" | ConvertFrom-Json   # 3 hits, listed in §4
Get-Content "$ev\checksum-compare.json" | ConvertFrom-Json # 10/10 match
```

Raw evidence: `osv-querybatch.json`, `osv-all-locked.json`,
`osv-RUSTSEC-2025-0134.json`, `osv-RUSTSEC-2024-0436.json`,
`osv-RUSTSEC-2026-0620.json`, `cratesio-metadata.json`,
`cratesio-versions-owners.json`, `checksum-compare.json`,
`cargo-lock-packages.json`, `license-files.json`, `cargo-tree-default.txt`,
`cargo-tree-quic.txt`, `quic-feature-added-crates.txt`,
`cargo-tree-invert-paste.txt`,
`cargo-tree-invert-curve25519-4.1.3.txt`,
`cargo-tree-invert-rustls-pemfile.txt`, `cargo-build-test-default.log`,
`cargo-check-quic-no-mingw.log`, `summary.json`.

## 9. Rollback

`git revert <this commit>` restores the previous SECURITY.md line and the
single-crate `quinn` guard; no dependency, lockfile or protocol state is
involved. Removing the feature itself is a separate decision and was not taken
here; the existing default fail-closed behaviour remains the fallback.
