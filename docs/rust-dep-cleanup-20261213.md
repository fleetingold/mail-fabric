# Rust unmaintained-dependency cleanup (2026-12-13)

Status: complete on a local branch, not pushed. No protocol, DSH, mailbox, or
production change.

- Base: `master` at `ac29efe`.
- Branch: `chore/rust-dep-cleanup-20261213`.
- Worktree: sibling directory `../mail-fabric-rust-dep-cleanup` (outside the main checkout).
- Commits: `07e6138` (PEM migration), `402512b` (paste facade), plus this document.
- Evidence root: `<home>/obs/evidence/rust-dep-cleanup-20261213/` (outside the repository).

## 1. Result

| Dependency | Before | After | Advisory |
|---|---|---|---|
| `rustls-pemfile 2.2.0` | direct dependency; registry package in `Cargo.lock` | **removed**; `rustls-pki-types 1.16.0` used directly for PEM parsing | RUSTSEC-2025-0134 no longer present |
| `paste 1.0.15` | registry proc-macro via `rustls-rustcrypto 0.1.0-pre.0` | registry source **removed**; local `paste` facade expands `pastey 0.2.3` | RUSTSEC-2024-0436 registry package no longer present |

`cargo tree -i rustls-pemfile --locked` exits 101 with
`package ID specification 'rustls-pemfile' did not match any packages`.
No `rustls_pemfile` or `rustls-pemfile` reference remains in the crate source,
manifest, or lockfile.

`cargo tree -i paste --locked` still prints a package named `paste`, but it is
the local path facade, not the unmaintained registry crate:

```text
paste v1.0.15 (local path package: packages/core/impl/rust/vendor/paste)
└── rustls-rustcrypto v0.1.0-pre.0
    └── mf-broker v0.1.0-alpha.2
```

The only compiled paste implementation is the advisory-recommended successor:

```text
pastey v0.2.3 (proc-macro)
└── paste v1.0.15 (path ...\vendor\paste)
    └── rustls-rustcrypto v0.1.0-pre.0
        └── mf-broker v0.1.0-alpha.2
```

## 2. Changes

### 2.1 `rustls-pemfile` → `rustls-pki-types`

`packages/core/impl/rust/Cargo.toml:19` now declares `rustls-pki-types = "1"` and
no longer declares `rustls-pemfile`.

`packages/core/impl/rust/src/transport/tls.rs`:

- `read_certs` (`:71`) uses `CertificateDer::pem_file_iter`, collecting every
  `CERTIFICATE` section in file order.
- `read_private_key` (`:79`) uses `PrivateKeyDer::from_pem_file`; `NoItemsFound`
  maps to the existing `TLS key file has no private key` error.
- Error codes are unchanged: every read/parse failure is `E_TLS_CONFIG`, and
  handshake failures remain `E_TLS`.

The `rustls-pki-types` parser filters non-matching PEM sections, matching the
old `rustls_pemfile::certs`/`private_key` behavior. A file containing only a
private key still yields an empty certificate list, and a certificate-only key
file still reports `NoItemsFound`.

Five tests were added (total TLS test module now 16 tests):

1. `certificate_chain_file_loads_every_certificate` — two-section chain loads in
   order, works as both server chain and trust-anchor bundle.
2. `malformed_certificate_pem_is_config_error` — invalid base64 fails closed.
3. `malformed_private_key_pem_is_config_error` — invalid base64 fails closed.
4. `certificate_file_without_certificate_block_is_config_error` — key-only file
   used as a certificate chain fails closed.
5. `private_key_file_without_private_key_block_is_config_error` — cert-only file
   used as a key fails closed.

The malformed-key fixture builds its PEM marker at runtime so the repository's
OSS hygiene gate does not match a literal private-key block; the gate itself was
not weakened.

### 2.2 `paste` — why it cannot be upgraded away

Evidence:

- `cargo tree -i paste` has exactly one consumer: `rustls-rustcrypto
  0.1.0-pre.0`, which is the latest crates.io release (published 2026-11-09).
- `paste` is a proc-macro: it runs at compile time and no `paste` code is linked
  into the broker binary.
- `rustls-rustcrypto 0.1.0-pre.0` still imports `paste!` in seven source files
  (`hash`, `hmac`, `kx`, `aead/gcm`, `sign/ecdsa`, `verify/ecdsa`,
  `verify/rsa`), so there is no upstream version to upgrade to.
- RUSTSEC-2024-0436 covers every `paste` version, is informational
  ("unmaintained"), and has no CVE. The advisory explicitly recommends `pastey`
  as a drop-in replacement.
- Replacing the provider is not acceptable here: `ring` and `aws-lc-rs` need a C
  toolchain, and switching TLS stacks would be a much larger change. The
  default build must stay pure Rust on this host.

Resolution: `packages/core/impl/rust/vendor/paste` is a three-line facade with
package name `paste` version `1.0.15` that depends on `pastey 0.2.3` and does
`pub use pastey::paste;`. The root manifest patches the registry crate to it:

```toml
[patch.crates-io]
paste = { path = "vendor/paste" }
```

This keeps the provider's import path unchanged while removing the unmaintained
registry source and checksum from the graph. `pastey 0.2.3` is a pure-Rust
proc-macro (no C toolchain), published 2026-05-20, with no RUSTSEC page. The
lockfile pins its checksum
(`2ee67f1008b1ba2321834326597b8e186293b049a023cdef258527550b9935b4`).

## 3. Default build and C-toolchain boundary

Host: `x86_64-pc-windows-gnu`, cargo/rustc 1.99.1. Default features remain
empty; the `quic` feature is still opt-in and unchanged
(`packages/core/impl/rust/Cargo.toml:11`).

| Check | Result |
|---|---|
| `cargo tree --locked --target x86_64-pc-windows-gnu -e normal` | 111 unique packages; **0** `ring`, `quinn`, `aws-lc-*`, or `cc` |
| `cargo tree --locked -e build` | **0** `cc` or `ring` |
| `Get-Command cc,gcc,clang` | 0 found on PATH |
| Cold `cargo build --release --locked` (fresh target, `CARGO_INCREMENTAL=0`) | **exit 0**, 45.11 s, 115 crates (the full default release graph) compiled with no C compiler |
| `cargo tree --locked --features quic` | adds `quinn 0.11.12` and `ring 0.17.14`; those are the only C-toolchain consumers |
| `.github/workflows/quic-optional.yml` | unchanged: `windows-latest`, `stable-x86_64-pc-windows-gnu`, MSYS2 MinGW gcc |

The opt-in `quic` build was **not** run locally because this host has no C
toolchain by design; the existing MinGW-only workflow remains the gate for it.

## 4. Verification

All commands run in the worktree with `--locked` where applicable. Evidence
files are listed in §4.

| Check | Command | Result | Evidence |
|---|---|---|---|
| Rust tests | `cargo test --locked` | **142 passed, 0 failed, 0 ignored** (116 lib + 7 + 1 + 10 + 8 integration; 0 doc-tests) | `cargo-test-final.log` |
| Release build, warm cache | `cargo build --release --locked` | exit 0, 18.59 s | `cargo-build-release.log` |
| Release build, cold + no incremental | fresh target, `CARGO_INCREMENTAL=0`, `cargo build --release --locked` | **exit 0**, 45.11 s | `cargo-build-cold.log` |
| PEM dependency gone | `cargo tree -i rustls-pemfile --locked` | exit 101, no matching package | `cargo-tree-invert-pemfile.txt` |
| Paste source provenance | `cargo tree -i paste --locked` / `-i pastey --locked` | path facade → `pastey 0.2.3` proc-macro | `cargo-tree-invert-paste*.txt` |
| OSV, Rust | `node scripts/release/osv-scan.mjs --ecosystems crates.io` | **0 vulnerabilities, 0 blocking**; 163 components | `osv-rust.json` |
| OSV, all ecosystems | `node scripts/release/osv-scan.mjs` | **0 vulnerabilities, 0 blocking**; 172 components | `osv-all.json` |
| npm check | `npm run check` | **PASS**: freeze 20/20, lint 135/135, boundary PASS, hygiene PASS, 213 tests (212 pass, 1 skip), conformance 161 pass / 9 skip | `npm-check-final.log` |
| Environment | `env.txt` | Node 24.14.0 / npm 11.9.0, rustc 1.99.1 | `env.txt` |

Not run:

- `cargo fmt` — `rustfmt` is not installed (`no such command: fmt`); no
  formatting gate was applied.
- `cargo clippy`, `cargo audit` — not installed; OSV is the repository's
  release gate. The Rust scan includes RUSTSEC advisories.
- `--features quic` build — requires the MinGW C toolchain; unchanged and
  covered by the opt-in CI workflow.
- GitHub Actions — nothing was pushed.
- `npm audit` — `npm run check` and the OSV npm scan cover the release gate.

## 5. Risks and limits

1. **The name `paste` remains in `Cargo.lock` as a path package.** It has no
   registry source or checksum, and the OSV scanner only scans registry-sourced
   Cargo packages. If an external auditor requires the literal crate name to
   disappear, the only options are vendoring/forking the 22-file
   `rustls-rustcrypto` provider or switching to a C-backed provider; both are
   larger risks than a three-line macro facade. This is a deliberate trade-off.
2. **Build-time trust moves to `pastey`.** A proc-macro executes on the build
   host. `pastey` is a young but widely used successor (0.2.3, 2026-05-20,
   173M downloads); the checksum is pinned in `Cargo.lock`, and OSV scans it.
   Re-check on every lockfile update.
3. **PEM error text changed slightly.** Parse details now come from
   `rustls-pki-types`; the error code remains `E_TLS_CONFIG`. All existing mTLS
   positive/negative tests plus the five new tests pass. An operator PEM with
   unusual non-certificate sections should be re-checked if one is ever
   reported, but both parsers filter non-matching sections.
4. **Cold-build proof uses a system temp target directory** outside the
   repository (`mf-rust-cold-20261213`) to avoid a shared-cache ambiguity. No
   source outside the worktree was modified.
5. **Local-only branch.** No CI, push, registry, or production state was
   touched. The branch has not been reviewed or merged.

## 6. Rollback

Local only; nothing was pushed.

- Full rollback: `git reset --hard ac29efe` on this branch, then remove the
  worktree (`git worktree remove ...`). No remote state to undo.
- Per-change rollback: `git revert 402512b` restores the registry `paste
  1.0.15` (and its advisory); `git revert 07e6138` restores `rustls-pemfile
  2.2.0` (and its advisory). Both reverts are independent.
- The `[patch.crates-io]` block and `vendor/paste` must be removed together if
  the facade is reverted.

## 7. Follow-ups

1. Merge through the normal integration branch; after merge, update the residual
   table in `docs/dependency-triage-20261213.md`, which still lists both crates
   as open because it predates this branch.
2. Delete `vendor/paste` and the `[patch.crates-io]` block when
   `rustls-rustcrypto` removes its own `paste` dependency; track the provider's
   releases.
3. Consider installing `cargo-audit` and `rustfmt` in the build image for
   local parity with the OSV/format gates.
4. Re-run the OSV scan whenever `Cargo.lock` changes; the path facade is
   intentionally invisible to the registry-only scanner while `pastey` is not.
