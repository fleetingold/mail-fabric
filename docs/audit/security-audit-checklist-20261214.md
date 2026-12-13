# Security audit checklist — M4.2 pre-public-beta

> **M4.5 note (2026-12-14):** this checklist was prepared at base `0c904df`. The current audit base is
> `2566dbe`; read
> [third-party-audit-package-20261214.md](./third-party-audit-package-20261214.md) §5 and §8 first.
> Rows affected by later code: ENV size admission (partly fixed), ACL Rust pipe (fixed), REL release
> key (provisioned), SUP settings (owner-verified only).

Date: 2026-12-14. Base: `0c904df0e687c584c8ad52d74d2cbbec9d3b7707`.
Status: **self-assessment input**, not an audit result. The third-party auditor must verify each row.

Public-repository state at preparation time (2026-12-14): the repository is public; branch protection
(7 required checks), secret scanning/push protection and Dependabot are enabled per owner remote verify;
the unauthenticated API cannot read those three settings (401). The beta.1 release workflow ran
successfully (run `49119908882`) but predates the M4.1 provenance steps. See
[audit-scope-20261214.md](./audit-scope-20261214.md) §2.1.

## Status legend

| Status | Meaning |
|---|---|
| `SELF-MET` | implementation and/or test anchor exists and was self-checked; auditor must reproduce |
| `PARTIAL` | control exists but has a documented gap or only one direction/platform is covered |
| `GAP` | control is missing, or the claim is not enforced by code |
| `DOC-GAP` | code exists but a security document is stale or contradicts it |
| `NOT_VERIFIED` | not run/checked during this preparation |
| `OOS` | out of scope for this engagement |

The auditor should treat `SELF-MET` as "a claim with anchors", never as a pass.

## 1. Protocol envelope (ENV)

| ID | Requirement | Evidence anchor | Status | Auditor action |
|---|---|---|---|---|
| ENV-01 | Strict JSON: no duplicate keys, depth ≤32, UTF-8, no non-finite numbers, no trailing data | `spec/protocol-v0.md:127-146`; `node/src/transport/strict-json.mjs`; `go/internal/transport/strictjson.go`; `rust/src/transport/json.rs` | SELF-MET | fuzz each parser with duplicate-key/depth/UTF-8/surrogate corpora; compare three implementations |
| ENV-02 | JCS canonicalization is deterministic and matches frozen vectors | `spec/vectors/canonical-json.v0.json`; `node/src/jcs.mjs`; `go/internal/transport/jcs.go`; `rust/src/transport/json.rs` | SELF-MET | cross-language vector + differential fuzz |
| ENV-03 | Ed25519 signature covers exactly `v,id,issued_at,expires_at,from,to,topic,body,body_type,reply_to,expect,seq,nonce,headers,ext,policy`; unknown top-level fields must not authorize | `spec/protocol-v0.md:200-208`; `node/src/transport/trust.mjs:296-323`; `go/internal/transport/trust.go:562`; Rust `canonical_signed_set` | PARTIAL | check `policy` is covered by all three; check unknown fields cannot change routing; add mutation matrix |
| ENV-04 | SAK certificate chain: realm RIK pin, subject match, validity, `send`/`import` capability, sig key id, no self-signed SAK | `node/src/transport/trust.mjs:341-490`; `go/internal/transport/trust.go:367`; `rust/src/transport/trust.rs:444` | SELF-MET | negative matrix: wrong RIK, wrong subject, expired, revoked, self-signed, wrong capability |
| ENV-05 | Envelope schema/size rules are enforced **before** admission: envelope ≤262 144 B, body ≤65 536 B (lab 1 MiB opt-in), headers ≤4 KiB, ext ≤1 KiB, whitelisted headers only, `to`/`topic`/`body_type`/`seq` valid | `spec/protocol-v0.md:210-270` | **GAP** | see F-01: none of the three admission paths checks these; the 1 MiB frame bound is the only limit |
| ENV-06 | Address grammar/normalization fail-closed (no `..`, slash, NUL, overlong, NFC ambiguity) | `spec/protocol-v0.md:92-126`; `spec/vectors/address.v0.json` | PARTIAL | check whether transport admission validates `from.id`/`to` at all; conformance may only cover L1/L2 |
| ENV-07 | Replay cache: `(realm,key_id,nonce)` 24 h, capacity-bounded; dedup `(origin_realm,msg_id)` atomic with spool | `spec/protocol-v0.md:350-378`; `node/src/transport/journal.mjs`; Go/Rust journal | SELF-MET | concurrency test (same nonce/msg id in parallel), restart, retention shrink, capacity eviction |
| ENV-08 | Rejected envelope never spooled/delivered; ack state matches error code; malformed frame gets no fake ack | `node/src/transport/server.mjs:339-347`; `spec/protocol-v0.md:272-349` | SELF-MET | inspect all reject branches; test code/ack mismatch |
| ENV-09 | Unknown algorithm (`alg:none`, RSA, HMAC) is rejected; no downgrade | `node/src/transport/trust.mjs:286-294`; Go/Rust equivalents | SELF-MET | mutation tests |
| ENV-10 | `legacy` envelopes cannot cross realm and carry `import` capability | `node/src/transport/trust.mjs:397-411`; Go/Rust equivalents | SELF-MET | cross-realm legacy negative test |

## 2. TLS / QUIC mTLS (TLS)

| ID | Requirement | Evidence anchor | Status | Auditor action |
|---|---|---|---|---|
| TLS-01 | Client pins one CA file; system trust store is never used; missing/empty CA fails | `docs/transport-v0.md:500-510`; `node/src/transport/tls.mjs:147-177`; Go `loadCAPool`; Rust `tls.rs` | SELF-MET | wrong CA, empty CA, CA with extra roots, hostname mismatch |
| TLS-02 | Server certificate hostname/IP SAN verified; `--tls-server-name` explicit only | `docs/transport-v0.md:504-510`; Node `verifyHost`; Go `ServerName`; Rust `ServerName` | SELF-MET | IP SAN, DNS SAN, CN-only, expired, not-yet-valid |
| TLS-03 | mTLS is mandatory when `--tls-client-ca` is set; half pair fails; no silent fallback | `docs/transport-v0.md:513-522`; `node/src/transport/tls.mjs:119-142`; Go `RequireAndVerifyClientCert`; Rust `WebPkiClientVerifier` | SELF-MET | no cert, unknown CA, expired, self-signed, half pair |
| TLS-04 | QUIC mTLS is equivalent (TLS 1.3, ALPN `mf/0`, pinned CA) and rejected handshakes do not stop the listener | `docs/quic-mtls-20261214.md`; `go/internal/transport/quic.go`; Rust `quic.rs` | SELF-MET | re-run 23-case interop; add malformed ALPN and repeated-reject listener liveness |
| TLS-05 | TLS floor is 1.2 and reported, not assumed; QUIC is 1.3 only | `docs/transport-v0.md:503-504`; `node/src/transport/tls.mjs:100`; Go `minTLSVersion`; Rust | SELF-MET | force 1.1/1.0 and confirm reject; record negotiated cipher |
| TLS-06 | TLS failure maps to `E_TLS`/`E_TLS_CONFIG`, never to a usable plaintext/hello fallback | `docs/transport-v0.md:510-520`; CLI error paths | PARTIAL | check every bind/connect branch; attempt downgrade by omission |
| TLS-07 | Rust platform parity: TLS/WSS/pipe/Unix and mTLS facts are as documented | `docs/rust-mtls-pipe-acl-20261213.md`, `docs/transport-v0.md:424-492` | PARTIAL | Unix runtime is NOT_RUN on the Windows host; Windows Rust pipe DACL uses process default |
| TLS-08 | Connection/stream/frame resource limits prevent memory/connection exhaustion | `docs/quic-mtls-20261214.md` §5; `go/internal/transport/quic_bench_test.go`; Rust 256 KiB stack/thread | PARTIAL | 1/100/1000 connections, slow reads, half-open; 1 MiB lab body; RSS/CPU; no OOM claim |

## 3. ACL / local IPC (ACL)

| ID | Requirement | Evidence anchor | Status | Auditor action |
|---|---|---|---|---|
| ACL-01 | Windows named pipe DACL is protected and grants full control only to current user + LOCAL SYSTEM; no Everyone/Anonymous/remote | `docs/pipe-acl-20261213.md`; `node/src/transport/pipe-acl.mjs`; `go/internal/transport/pipe_windows.go` | SELF-MET | read live SDDL; try access as another local user; check `PIPE_REJECT_REMOTE_CLIENTS` |
| ACL-02 | No pre-DACL window on Node; Go creates each instance with the descriptor | `docs/transport-v0.md:426-432`; `node/src/transport/server.mjs` (listen then harden) | PARTIAL | race a second local process against `listen()`; quantify window; decide accept/fix |
| ACL-03 | Rust named pipe does not claim hardened DACL | `docs/transport-v0.md:427-429`; `rust/src/transport/pipe_acl_windows.rs` | **GAP** (documented) | check default DACL on the target token; decide whether public beta requires parity |
| ACL-04 | Unix socket path is owner-only and stale-path handling is safe (no symlink/clobber) | `docs/transport-v0.md:432-435`; `node/src/transport/server.mjs` `prepareUnixSocketPath`; Rust `unix.rs` | PARTIAL | symlink race, existing non-socket file, mode check |
| ACL-05 | State directory/journal/quota/registry files are 0700/0600-equivalent; no world-writable default | `docs/threat-model` TM-I7; `journal.mjs` mkdir 0700; Go/Rust stores | PARTIAL | enumerate every state file; check Windows ACL inheritance; umask edge cases |
| ACL-06 | Local admin API/control is loopback/socket-only and requires an explicit token or peer credential | `docs/transport-v0.md:377-424`; `node/src/control.mjs` | NOT_VERIFIED | map every CLI/control entry; test remote bind refusal |

## 4. Policy / RIK (POL)

| ID | Requirement | Evidence anchor | Status | Auditor action |
|---|---|---|---|---|
| POL-01 | `policy` is part of the signed set and cannot be rewritten on-path | `node/src/transport/trust.mjs:296-323`; Go `canonicalSignedSet`; Rust | SELF-MET | mutate policy fields; confirm signature failure |
| POL-02 | `off`/`observe`/`enforce` semantics are explicit; observe never blocks, enforce never silently allows | `node/src/transport/policy-gate.mjs`; `docs/policy-design-20261213.md:117-136` | SELF-MET | differential oracle: same envelope in observe/enforce; assert audit and ack |
| POL-03 | Cross-realm default deny; grant must be verified against pinned peer RIK; missing verifier fails closed | `node/src/transport/policy-gate.mjs:61-112`; `peer-grants.mjs` | SELF-MET | forged/missing/expired/wrong-realm/wrong-topic grant matrix |
| POL-04 | Capability downgrade is rejected: a peer that did not advertise `policy/1` cannot have policy honored | `node/src/transport/server.mjs:198-210`, `:410-427`; `docs/policy-design` §2.3 | SELF-MET | peer omits capability, sends policy envelope; assert reject |
| POL-05 | Role/lease/epoch is single-writer/fenced; stale holder cannot send as role | `packages/core/impl/node/src/registry.mjs`; `docs/registry-grant-lease-20261213.md` | PARTIAL | concurrent claim/transfer, expired lease, stale epoch, clock skew |
| POL-06 | RIK wire `observe` verifies and audits but never writes confirmed grants; `enforce` is separate | `node/src/rik/wire.mjs`; `docs/rik-wire-observe-20261214.md` | SELF-MET | inspect state diff in observe; replay/out-of-order/fragment convergence |
| POL-07 | Revocation is checked before admission; revoked key/SAK cannot be resurrected by a stale bundle | `node/src/transport/trust.mjs:389-396`; peer-grants sticky revoke | SELF-MET | revoked-then-reissued, stale epoch, same id different body |
| POL-08 | Online revocation/KMS/rotation runbook exists | `SECURITY.md:114-137`; `docs/max-hardening-roadmap` M1.1 | **GAP** (documented) | treat as public-beta residual, not a hidden control |

## 5. Quota (QUOTA)

| ID | Requirement | Evidence anchor | Status | Auditor action |
|---|---|---|---|---|
| QUOTA-01 | One local store, five dimensions, token-bucket/fixed-window rules; one unit consumed from all matching buckets atomically | `node/src/quota.mjs`; `docs/quota-rate-limit-20261213.md` §2-3 | SELF-MET | concurrency race; partial-deny must consume nothing |
| QUOTA-02 | Missing/corrupt/locked state in `enforce` is `E_UNAVAILABLE`, never allow | `node/src/transport/quota-gate.mjs:141-184` | SELF-MET | delete/corrupt/lock state; assert no message persisted |
| QUOTA-03 | `E_RATE_LIMIT` carries `retry_after_ms`; rejection is observable and retryable | `node/src/transport/quota-gate.mjs:96-125`; `spec/errors.v0.json` | SELF-MET | inspect ack/error mapping for send/accept/outbox |
| QUOTA-04 | Lock uses O_EXCL + stale takeover; live holder timeout is explicit | `node/src/quota.mjs` lock section; Go/Rust equivalents | SELF-MET | kill holder, stale lock, clock jump, NFS/shared-dir semantics |
| QUOTA-05 | Fixed-window boundary and clock behavior are defined and tested | `docs/quota-rate-limit-20261213.md` §3 | PARTIAL | boundary at window edge, backward clock |
| QUOTA-06 | Distributed/shared quota is not silently enabled; capability probe is required | `docs/quota-distributed-design-20261213.md` §5 | OOS / design | confirm no runtime path enables it at base |
| QUOTA-07 | Hard queue/byte cap (`E_QUOTA`) with non-retryable semantics | `docs/max-hardening-roadmap` M2.4 | **GAP** (designed, not implemented) | public-beta residual; do not claim |

## 6. Journal / state (JOURNAL)

| ID | Requirement | Evidence anchor | Status | Auditor action |
|---|---|---|---|---|
| JOURNAL-01 | One fsynced append carries dedup key + envelope; ack only after fsync | `node/src/transport/journal.mjs` `accept`; Go/Rust equivalents | SELF-MET | crash injection before/after append; count duplicates |
| JOURNAL-02 | Incomplete active tail is truncated; malformed sealed segment fails closed | `journal.mjs` `readSegment`/`truncateIncompleteTail`; Go/Rust | SELF-MET | power-cut simulation; corrupt byte in sealed segment; duplicate line |
| JOURNAL-03 | Rotation is atomic; a failed rotation does not lose the accepted record | `journal.mjs` `rotate`; `docs/journal-retention` | SELF-MET | force rename failure; verify active file still durable |
| JOURNAL-04 | Retention/compaction is dry-run by default; apply is explicit; never touches active tail | `journal.mjs` `maintain`; `journal-policy.mjs` | SELF-MET | inspect plan/apply; interrupted compaction; total-byte cap |
| JOURNAL-05 | Shrinking the replay window is documented; removed records can be accepted again | `docs/transport-v0.md:445-455`; `docs/journal-retention` §Safety | PARTIAL | test replay after retention; decide public-beta impact |
| JOURNAL-06 | At-rest confidentiality/integrity is **not** claimed; local same-user read is a residual | `SECURITY.md:114-137`; `docs/transport-v0.md:424-492` | **GAP** (documented) | verify no encryption claim; check 0700/ACL; assess beta disclosure |
| JOURNAL-07 | Backup/restore/DR runbook exists and is exercised | `docs/max-hardening-roadmap` M5.2 | **GAP** (not implemented) | public-beta residual |

## 7. Release artifacts (REL)

| ID | Requirement | Evidence anchor | Status | Auditor action |
|---|---|---|---|---|
| REL-01 | 12 version surfaces agree; tag is annotated and points at HEAD | `scripts/release/verify-version.mjs`; `docs/versioning-policy.md` | SELF-MET | run `--tag --require-head` on a synthetic tag |
| REL-02 | SBOM is deterministic and covers npm/Go/Rust; licenses are explicitly NOASSERTION | `scripts/release/sbom.mjs`; `docs/release-engineering` | SELF-MET | rebuild twice, diff; inspect scope gaps |
| REL-03 | SHA256SUMS covers every artifact and verifies before publish | `scripts/release/checksums.mjs`; `.github/workflows/release.yml:247-250` | SELF-MET | add/remove/modify artifact; verify failure |
| REL-04 | in-toto/SLSA v1 statement + DSSE Ed25519 verification; digests independent of signature | `scripts/release/provenance.mjs`; `docs/m4.1-release-security` §2 | SELF-MET | tamper subject, wrong key, missing signature, unlisted file |
| REL-05 | A public release cannot be produced unsigned | `03daf60`; `scripts/release/policies/artifact-provenance.json`; `.github/workflows/release.yml:105-135,237-290`; `docs/m4.4-signed-release-20261214.md` | **SELF-MET (code)** | unsigned/missing-key/key-id-mismatch tests; owner key provisioning + signed tag run pending |
| REL-06 | Release build is reproducible and clean-clone tested | `docs/release-engineering`; `docs/max-hardening-roadmap` M4.1 | NOT_VERIFIED | clean clone `npm ci`, build, compare SBOM/checksums |
| REL-07 | No private paths, credentials, hostnames or production state in repo/artifacts | `scripts/check-oss-hygiene.mjs`; `docs/m4-oss-hygiene-20261212.md` | SELF-MET | broaden scanner; inspect git history, dist and SBOM |
| REL-08 | Release workflow actually executed on GitHub and artifacts retained | `.github/workflows/release.yml`; run `49119908882` (success, `workflow_dispatch`, head `542204b`) | **PARTIAL** | the run predates the M4.1/M4.4 provenance/signing steps; re-run the current workflow on a tag before public release |
| REL-09 | Tag-push path resolves the annotated tag ref correctly | `.github/workflows/release.yml:65-92`; PR #2 (`f9cffa5`) | SELF-MET | simulate tag push + workflow_dispatch; the lightweight-ref defect is fixed |

## 8. Supply chain (SUP)

| ID | Requirement | Evidence anchor | Status | Auditor action |
|---|---|---|---|---|
| SUP-01 | npm runtime dependency set is zero; lockfile is consistent | `package.json`, `package-lock.json` | SELF-MET | `npm ci --omit=optional`; inspect `@matrixai/quic` absence |
| SUP-02 | Go module is pinned, go.sum complete, `go vet/test/build` clean | `go.mod`, `go.sum`, `ci.yml:102-125` | SELF-MET | `go mod verify`, `govulncheck`, `-mod=readonly` |
| SUP-03 | Rust lock is authoritative; `--locked` default and QUIC feature builds; no path/git deps except the reviewed `paste` shim | `Cargo.lock`, `Cargo.toml`, `rust/Cargo.toml` | PARTIAL | `cargo metadata`/`cargo tree`; verify shim checksum/provenance; audit feature isolation |
| SUP-04 | OSV/govulncheck/npm audit run under an expiry-bound allowlist policy; stale/expired entries fail | `scripts/release/policies/dependency-audit.json`; `audit-policy.mjs`; `osv-scan.mjs` | SELF-MET | inject a finding, an expired entry, a stale entry; confirm block |
| SUP-05 | GitHub Actions are pinned to immutable commit SHAs | `.github/workflows/*.yml` | **GAP** | all `uses:` are tags (`@v4`, `@stable`, `@v2`); mutable tag compromise is a release risk. See F-02 |
| SUP-06 | Secret scanning + push protection enabled on the public repo | owner remote verify 2026-12-14 02:35; API 401 unauthenticated | **SELF-MET** (owner evidence) | re-verify with an authenticated token; record the API response |
| SUP-07 | Branch protection + 7 required checks enabled on `master` | owner remote verify 2026-12-14 02:35; `docs/branch-protection.md`; API 401 unauthenticated | **SELF-MET** (owner evidence) | re-verify payload; test that a failing check blocks merge |
| SUP-08 | CI permissions are least-privilege; no untrusted code gets write tokens | `.github/workflows/*.yml` (`permissions: contents: read`) | PARTIAL | check `pull_request_target`, cache poisoning, artifact upload paths |
| SUP-09 | Toolchains (Node/Go/Rust) are pinned or documented; no floating `stable` on release path | `ci.yml`, `release.yml`, `Cargo.toml`, `go.mod` | **GAP** | `dtolnay/rust-toolchain@stable`, `go-version: stable` in dependency gate; document/roll policy |
| SUP-10 | Dependency review is part of PR flow | `docs/branch-protection`; `.github/workflows/dependency-scan.yml`; Dependabot enabled per owner | PARTIAL | confirm required status; inspect report-only Go path |
| SUP-11 | Release environment has a reviewer and a tag/branch policy | `environments` API (`release`: branch_policy + required_reviewers; `can_admins_bypass:true`, `prevent_self_review:false`) | PARTIAL | solo owner can self-review/bypass; decide whether that is acceptable for public releases |

## 9. Auditor exit checklist

- [ ] every `GAP` row is confirmed or refuted with a reproduction
- [ ] every `PARTIAL` row is narrowed to a concrete residual
- [ ] all three implementations were exercised, not just Node
- [ ] Windows and Linux/POSIX behavior is separated where it differs
- [ ] no claim relies on an unexecuted CI workflow
- [ ] P0/P1 findings have a fix or an explicit owner acceptance
- [ ] the final report names the exact commit and scope; it is not a blanket "audited" statement
