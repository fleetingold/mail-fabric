# Rust mTLS and named-pipe ACL parity (2026-12-13)

**Status**: implementation + tests complete in an independent worktree; not pushed.
This slice closes the two Rust gaps recorded in `docs/transport-v0.md`: opt-in mTLS
client-certificate verification and the Windows named-pipe DACL.

- Base: master `29cf70e` (`docs: sanitize host-specific evidence paths in hardening records`)
- Branch: `feat/rust-mtls-pipe-acl`
- Implementation commit: `ac03228` (`feat(rust): verify mTLS client certificates and harden named-pipe DACL`)
- Worktree: `C:\Users\USER\source\repos\mail-fabric-rust-hardening`
- Scope: `packages/core/impl/rust`, `scripts/rust-hardening-wsl.sh`; `spec/` untouched.

## 1. mTLS

The Rust binding now matches the Node/Go semantics in `docs/transport-v0.md` §13:

| Concern | Rust implementation |
|---|---|
| Server flag | `--tls-client-ca <pem>`; rustls `WebPkiClientVerifier` built from that pinned CA (system roots are not used). Without the flag the server calls `with_no_client_auth()` and does not request a certificate. |
| Client flags | `--tls-client-cert <pem>` + `--tls-client-key <pem>`; both required together, a half pair is `E_TLS_CONFIG`. Material is loaded with `with_client_auth_cert`. |
| Enforcement | A missing, unknown-CA, expired or self-signed client certificate is rejected during the TLS handshake, before any mf hello/frame. On TLS 1.3 a rejected client can see the alert after its own Finished; the Rust client reports `E_TLS` (`TLS channel failed before hello`) instead of `E_IO` and never sends a usable hello. |
| Ready/hello facts | `client_cert_required`, `client_ca_count` in the ready line and `hello.transport.tls`; server connections report `peer_cert_present`, `peer_subject_cn`, `peer_fingerprint`; clients report `client_cert_subject_cn`, `client_cert_issuer_cn`, `client_cert_fingerprint`, `client_cert_san`, validity. |
| QUIC | mTLS is **not defined over `quic://`** in this build: `--tls-client-ca` / client cert material with a QUIC endpoint returns `E_UNSUPPORTED` instead of silently downgrading. |

## 2. Windows named-pipe ACL

- Every `CreateNamedPipeW` instance now receives a `SECURITY_ATTRIBUTES` whose protected
  DACL is built from the token user SID:
  `O:<user>G:<user>D:P(A;;GA;;;SY)(A;;GA;;;<user>)`. When the process token is LOCAL
  SYSTEM the single ACE `(A;;GA;;;SY)` is used.
- `D:P` sets `SE_DACL_PROTECTED`, so no inherited/default ACE can widen access. Everyone
  (`S-1-1-0`) and ANONYMOUS LOGON (`S-1-5-7`) are absent; no explicit deny ACE is used
  because it would also deny the current user and SYSTEM.
- Descriptor construction failure fails the listener (`E_UNAVAILABLE`); there is no
  fallback to the process default DACL. `PIPE_REJECT_REMOTE_CLIENTS` is retained.
- Tests read the **live** kernel DACL with `GetSecurityInfo` + `GetAclInformation`/`GetAce`:
  the protected flag, the exact SID set, full-control masks (`0x1F01FF`) and the absence of
  Everyone/ANONYMOUS LOGON/Administrators are asserted, and a real loopback byte
  round-trip proves the DACL does not break local clients.

## 3. Verification (2026-12-13 06:01–06:03 Asia/Shanghai)

Host: Windows 10.0.19044 x64; process token `NT AUTHORITY\SYSTEM` (hence the live DACL
shows the SYSTEM-only single-ACE branch). Rust 1.99.1.

Captured evidence (outside the repo):
`C:\Users\USER\.dsh\obs-local\evidence\rust-mtls-acl-20261213`

| Check | Command | Result |
|---|---|---|
| Rust unit/integration tests | `CARGO_INCREMENTAL=0 cargo test --offline` | **70 passed, 0 failed** (`cargo-test.log`) |
| Release build | `CARGO_INCREMENTAL=0 cargo build --release --offline` | **0 errors, 0 warnings** (`cargo-build-release.log`) |
| End-to-end (real binary) | `node packages/core/impl/rust/tests/mtls-e2e.mjs --out …` | **12 passed, 0 failed, 0 NOT_RUN** on Windows (`mtls-e2e.json`, commit `ac03228`, binary SHA256 `66b794a5…c15284`) |
| Live pipe DACL | `cargo test transport::pipe` | protected DACL, entries `[{S-1-5-18, 0x1F01FF}]`, loopback round-trip PASS |
| mTLS matrix | `cargo test transport::tls` | valid accepted; no-cert, unknown-CA, expired, self-signed all rejected `E_TLS`; server without `--tls-client-ca` does not request a cert; half pair / empty client CA are `E_TLS_CONFIG` |

End-to-end cases (`tests/mtls-e2e.mjs`, Node client and Rust CLI against the real
`mf-broker`):

1. `ready` reports `client_cert_required=true`, `client_ca_count=1`.
2. Node client with a valid client cert sends an envelope; server hello reports
   `authorized=true`, `peer_subject_cn=mf-e2e-client`.
3. Rust CLI handshake-only and full `transport-send` with the certificate pair both succeed.
4. `no-cert`, `unknown-ca`, `expired`, `self-signed` are rejected with `E_TLS` (Node).
5. Rust CLI without a certificate is rejected with `E_TLS`.
6. The same valid/no-cert pair over `wss://` behaves identically.
7. Windows `pipe://` envelope round-trip succeeds with the new DACL.

The mTLS test certificates are generated at test runtime by a small DER/X.509 encoder in
the `tls.rs` test module (Ed25519 via the already-present `ed25519-dalek`); no private key
or fixture is written into the repository.

## 4. NOT_RUN / limits

- **Normal-user two-ACE live DACL**: this agent session's token is LOCAL SYSTEM, so the
  live read-back exercised the SYSTEM-only branch. The two-ACE `SYSTEM + current user`
  branch is covered by the SDDL unit test and by the same code path; it must be run in the
  desktop user session (5656) to get a live two-ACE reading.
- **WSL/unix runtime**: not run on this Windows host. `scripts/rust-hardening-wsl.sh` is
  ready for desktop 5656; it runs `cargo test` (including the new POSIX AF_UNIX
  round-trip test), a release build and `tests/mtls-e2e.mjs`, and prints explicit
  `NOT_RUN` lines for the Windows-only pipe DACL / Everyone-ANONYMOUS / SYSTEM-token
  checks. Requested command:

  ```bash
  bash scripts/rust-hardening-wsl.sh
  ```

- **L3 conformance harness**: not extended; the Rust slice uses its own end-to-end script.
  Cross-implementation mTLS was exercised Node client → Rust server; Rust client → Node/Go
  server mTLS is **NOT_RUN**.
- **QUIC**: mTLS over QUIC is out of scope and fails closed (see above).
- No push, no production/mailbox/DSH reads, no protocol/spec change.

## 5. Rollback

The slice is local commits on `feat/rust-mtls-pipe-acl` based on `29cf70e`; nothing was
pushed. To drop it: `git checkout master` and delete the worktree/branch
(`git worktree remove C:\Users\USER\source\repos\mail-fabric-rust-hardening`,
`git branch -D feat/rust-mtls-pipe-acl`). `spec/` and the Node/Go trees are untouched.
