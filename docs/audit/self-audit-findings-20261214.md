# Self-audit findings and negative checklist — M4.2 pre-public-beta

> **M4.5 note (2026-12-14):** this file was prepared at base `0c904df`. The current audit base is
> `2566dbe`; read
> [third-party-audit-package-20261214.md](./third-party-audit-package-20261214.md) §5 and §8 for
> superseded findings. In particular: F-01 size admission is fixed (schema half remains open),
> F-03's release key/public key is provisioned, and F-07 is narrowed (Rust Windows pipe DACL fixed).

Date: 2026-12-14. Base: `0c904df0e687c584c8ad52d74d2cbbec9d3b7707`.
Status: **self-assessment**, not an independent audit. Findings are inputs to the audit, not audit conclusions.

## 0. Correction log (2026-12-14 03:21 +08:00)

The owner corrected the public-repository facts after the first WIP commit. The following claims were
removed or re-scoped; the rest of this file uses the current public state.

| Superseded claim | Current fact | Evidence |
|---|---|---|
| F-04 "public settings not enabled" | repository is public; branch protection (7 required checks), secret scanning + push protection, release environment reviewer and Dependabot are enabled per owner remote verify PASS | owner mail 2026-12-14 03:21; API `environments/release`; unauthenticated protection/secret APIs return 401 |
| F-05 "release workflow never ran" | beta.1 release workflow ran: run `49119908882` success (`workflow_dispatch --ref tag`, head `542204b`, 2026-12-13 14:12Z); the tag-push defect was fixed by PR #2 (`f9cffa5`) | GitHub API run/jobs/pull/2 |
| "remote missing" / "master absent" | local `master` is 16 commits ahead; `origin/master` is intact at `e32479a`; `0c904df` is simply unpushed | refs API + local `rev-list` |

The current workflow (with M4.1 provenance/signing) has **not** been run on GitHub; the beta.1 run
predates those steps. F-05 is therefore narrowed to the audit-base/public-HEAD mismatch, not "no run".

## 1. Method and limits

- Read the frozen protocol, transport profile, policy/RIK/quota/journal/release design docs and the
  security policy at the base commit.
- Inspected the Node/Go/Rust admission, TLS, ACL, policy, quota, journal and release code paths.
- Re-ran the local gates on 2026-12-14 03:20-03:24 +08:00 at worktree HEAD `a2d3d1d` (docs-only on top
  of `0c904df`; code tree identical): `npm run check` PASS (274 tests: 273 pass / 1 skip), release
  tests 26/26, Go vet/test/build exit 0, Rust 162 tests passed / 0 failed, Rust release build exit 0.
  Evidence: `$HOME/obs/evidence/m42-audit-20261214/`. L3 and QUIC interop were not re-run.
- Did not access production, DSH, live mailboxes, private keys, npm or any public setting.
- Severity is the owner's ranking for **public-beta readiness**, not a CVSS score:
  `P0` = must close before any public release/artifact publication (the repository is public, but no
  signed public release has been produced); `P1` = must fix or explicitly accept before the audit;
  `P2` = hardening/assurance; `P3` = documentation/nice-to-have.

## 2. Negative checklist

Each row asks "what could go wrong, and what did the code actually do?".

| # | Negative question | Observation at base | Result |
|---|---|---|---|
| N-01 | Can an unauthenticated peer send a message? | frame → hello → envelope chain; no signature = `E_SIGNATURE`; no trusted realm = `E_REALM_UNKNOWN` | no |
| N-02 | Can an authenticated peer exceed the 64 KiB body / 256 KiB envelope limit? | admission checks chain/signature only; the frame cap is 1 MiB; no body/envelope size check | **yes → F-01** |
| N-03 | Can a peer send malformed `to`/`topic`/`headers`/`body_type` and still be acked? | `to`, `topic`, `body_type`, `headers` are not validated at admission | **yes → F-01** |
| N-04 | Can a replayed envelope be consumed twice after restart? | dedup key + replay cache rebuilt from journal; one fsync append | no (tested by existing crash tests per docs) |
| N-05 | Can a replayed envelope be accepted after retention deletes its segment? | yes, if the record is older than retention and the envelope is still within TTL; documented | **yes, documented → F-06/JOURNAL-05** |
| N-06 | Can a forged SAK certificate be accepted? | RIK signature, subject, realm, validity, capability, self-signed check | no (per code inspection) |
| N-07 | Can `alg:none`/RSA/HMAC be accepted? | `Ed25519` enforced in cert and envelope sig | no |
| N-08 | Can TLS fall back to the system trust store or plaintext? | pinned `--tls-ca` required; empty/wrong CA fails; no plaintext fallback | no (per docs/tests) |
| N-09 | Can a client connect without a certificate when `--tls-client-ca` is set? | `RequireAndVerifyClientCert` / `requestCert+rejectUnauthorized` | no (per code/docs) |
| N-10 | Can QUIC skip mTLS when configured? | Go `RequireAndVerifyClientCert`, Rust `WebPkiClientVerifier`; 23/23 interop per doc | no (per doc; re-run required) |
| N-11 | Can another local Windows user connect to the named pipe? | Node/Go protected DACL (user + SYSTEM); Rust keeps process default | **Node/Go no; Rust gap → F-07** |
| N-12 | Is there a race between `listen()` and the Node DACL? | yes, documented short window; Go creates each instance with the descriptor | **yes, documented → F-07** |
| N-13 | Can a stale role holder send as the role? | registry/lease/epoch/CAS; transport policy gate partial | likely no locally; needs concurrency tests |
| N-14 | Can a policy-denied envelope be spooled? | policy gate runs before journal append; deny sends rejected ack and returns | no |
| N-15 | Can `observe` silently act like `enforce` or vice versa? | mode persisted in `policy-mode.json`; capability `policy/1` only advertised when enabled | no (per code/docs) |
| N-16 | Can a cross-realm grant be forged or replayed? | peer-grant verifier against pinned RIK; sticky revoke; three-layer dedupe in RIK wire | no (observe only at base) |
| N-17 | Can quota state corruption turn into allow? | `E_UNAVAILABLE` fail-closed; lock timeout explicit | no (per code) |
| N-18 | Can a quota rejection be silently dropped? | explicit `E_RATE_LIMIT`/`E_UNAVAILABLE`; retry_after_ms | no (per code) |
| N-19 | Can a journal corruption be silently truncated? | incomplete active tail truncated; malformed sealed segment fails closed | no (per doc/code) |
| N-20 | Can a release artifact be modified after signing? | subject digests recomputed; checksums cover statement/signature | no (per code) |
| N-21 | Can a public release be produced unsigned? | workflow now requires `RELEASE_PROVENANCE_KEY` and a committed public key; missing secret/key/signature fails the job | **no (fixed in code 2026-12-14; key provisioning + signed tag run pending)** |
| N-22 | Can a compromised action tag inject into the release? | all actions use mutable tags; read-only token limits impact but not build tampering | **yes → F-02 (P1)** |
| N-23 | Can a force-push/secret leak reach the public repo? | branch protection (7 checks), secret scanning + push protection, release reviewer and Dependabot enabled per owner remote verify; unauthenticated API cannot read them | no (owner evidence; auth-only re-verify) |
| N-24 | Does the reviewed local commit equal the public remote? | public `master` is `e32479a`; local `master` is 16 commits ahead; `0c904df` is unpushed (not a remote defect) | **no → F-05 (P1)** |
| N-25 | Is at-rest data encrypted? | plaintext journal/registry/quota under 0700/ACL only | **no, documented → F-06** |
| N-26 | Is there online revocation/KMS? | static trust file + offline bundles; rotation runbook missing | **no → F-08** |
| N-27 | Can a malicious task body trigger automatic action? | protocol treats body as data; no auto-exec in this repo | no (adapter layer outside scope) |
| N-28 | Is there fuzzing/differential testing for the three parsers? | no fuzz target found; conformance vectors are finite | **gap → F-11** |

## 3. Findings

### F-01 — P1 — envelope schema/size validation is missing at transport admission

**Evidence**

- Normative requirement: `spec/protocol-v0.md:210-215` (validation order step 2: schema, address,
  timestamps, sizes, whitelist) and `:264-270` (envelope ≤262 144 B, body ≤65 536 B default,
  headers ≤4 KiB, ext ≤1 KiB).
- Node: `packages/core/impl/node/src/transport/trust.mjs:341` validates `from`, `id`, cert, times,
  nonce, sig — not `to`, `topic`, `body_type`, `headers`, `ext`, `body` or total size.
  `packages/core/impl/node/src/transport/envelope.mjs:17` only checks object/`id`/`v`/`from`/cert/sig.
- Go: `packages/core/impl/go/internal/transport/trust.go:367` — same omission.
- Rust: `packages/core/impl/rust/src/transport/trust.rs:444` — same omission.
- The only bound is the frame limit: 1 MiB in Node `frame.mjs:11`, Go `frame.go:19`,
  Rust `protocol.rs:12`.

**Impact.** A peer holding a valid SAK (any session the realm authority issued a `send` capability to)
can submit an envelope with a body up to ~1 MiB, unknown headers, a malformed `to`/`topic`, or a
`body_type` outside the enum, and receive an `accepted` ack. That violates the frozen protocol, can
amplify memory/queue use, and may misroute in consumers that trust `to` without re-validating.
It is **not** an unauthenticated remote exploit; it requires a trusted SAK.

**Recommendation.** Add one strict envelope schema/size validator used by all three admission paths,
before signature verification (or at least before journal append), with negative tests for each limit.
Decide whether the 1 MiB "lab profile" is opt-in; if so, make it an explicit flag and default to
64 KiB body / 256 KiB envelope.

### F-02 — P1 — GitHub Actions are pinned to mutable tags

**Evidence.** `.github/workflows/ci.yml`, `release.yml`, `dependency-scan.yml`, `quic-optional.yml`:
all `uses:` are `@v4`, `@v5`, `@stable`, `@v2` (e.g. `release.yml:60,95,100,106,273,286,289,294,353`).
`dtolnay/rust-toolchain@stable` is a moving ref. `release.yml` also requires the
`RELEASE_PROVENANCE_KEY` secret for a signed release.

**Impact.** A compromised/moved action tag executes in the release job with read token and, if
configured, the signing key. This is the highest-leverage supply-chain path because it can produce
a correctly checksummed, signed artifact from unmodified repository source.

**Recommendation.** Pin every action to a full commit SHA (keep the version in a comment), enable
Dependabot for GitHub Actions, and add a policy check that rejects non-SHA `uses:` on the release
workflow. Prefer a hardened runner/attestation only after the basics.

### F-03 — CLOSED IN CODE (2026-12-14) — a public release can no longer be produced unsigned

**Status.** The fail-open workflow branch is removed on branch
`release/m4.4-signed-release-20261214` (implementation commit `03daf60`). The
remaining operational owner actions are key provisioning and the first signed
tag run; see
[`docs/m4.4-signed-release-20261214.md`](../m4.4-signed-release-20261214.md).

**Evidence (code).**

- `.github/workflows/release.yml:105` preflight rejects an empty
  `RELEASE_PROVENANCE_KEY`, a missing committed public key, or
  `MF_REQUIRE_SIGNED_RELEASE` other than unset/`true`;
- `.github/workflows/release.yml:237` writes the secret with `umask 077`, signs,
  verifies with `--public-release`, and removes the key by trap;
- `.github/workflows/release.yml:284` asserts
  `dist/provenance.verify.json` has `result: pass` and
  `signature.verified: true` before checksums/upload;
- the `UNSIGNED: internal candidate only` branch and its
  `rm -f dist/provenance.dsse.json` fallback are gone;
- `scripts/release/policies/artifact-provenance.json` sets
  `requiredForPublicRelease`, `requiredForInternalCandidate` and
  `verification.requireSignatureForPublicRelease` to true; the script rejects a
  policy that disables them;
- `scripts/release/test/signed-release.test.mjs` covers unsigned, missing
  public key, key-id mismatch and the workflow-text regression guard. Local
  `npm run release:test` and `npm run check` pass.

**Residual owner action.** Commit only the production public key at
`scripts/release/keys/provenance-release.pub.pem`, set
`RELEASE_PROVENANCE_KEY` in the `release` environment, and run the workflow on a
real tag before the public release. Until then the workflow fails closed; that
absence is not an unsigned release path.

### F-04 — CLOSED (2026-12-14) — public-repository security settings are enabled

**Status.** Closed by the owner's public switch; retained here so the audit trail shows the correction.

**Evidence.** Owner remote verify PASS at 2026-12-14 02:35 +08:00: branch protection with 7 required
checks, secret scanning + push protection, release environment reviewer, Dependabot. Independent
checks: the repository API reports `private:false`, `visibility:"public"`; the `release` environment
API reports `branch_policy` + `required_reviewers`; `environments/release` was created 2026-12-13
13:06Z. The unauthenticated branch-protection/secret-scanning/Dependabot endpoints return 401, so those
three remain **owner-verified only** until the auditor uses an authenticated token. Evidence:
`$HOME/obs/evidence/m42-audit-20261214/public-state/`.

**Residual.** The previous P0 is removed. The audit checklist keeps SUP-06/SUP-07 as `SELF-MET (owner
evidence)` with an explicit "re-verify with auth" action; this is a verification gap, not a missing
control.

### F-05 — P1 — the audit base is local-only; public HEAD is older

**Evidence.** At 2026-12-14 03:18 +08:00, `git rev-list --left-right --count origin/master...master`
= `0 16`: local `master` is 16 commits ahead of `origin/master` (`e32479a`). The public refs API
confirms `master` = `e32479a`; the commits API returns `422 No commit found` for `0c904df`. This is
**not** a remote defect: the owner says the 16 commits are intentionally unpushed.

The release workflow has run: run `49119908882` succeeded via `workflow_dispatch --ref v0.1.0-beta.1`
(head `542204b`, 2026-12-13 14:12Z). The tag-push defect is fixed by PR #2 (`f9cffa5`). However, that
run predates the M4.1 provenance/signing steps, so the current signed-release path has not executed
on GitHub.

**Impact.** A public consumer cloning `master` today gets `e32479a`, not the audit base `0c904df`.
An audit report against `0c904df` would not be reproducible from the public repository until that
commit (or a successor) is published. Conversely, auditing only `e32479a` would miss the M4.1
provenance work.

**Recommendation.** The engagement letter must name the audit SHA. Either (a) audit `0c904df` now and
publish it as part of the beta.2 milestone after the audit, or (b) audit a later public commit and
re-scope M4.1. In either case: run the current release workflow on a real tag once, record the run URL
and artifacts, and keep the evidence directory keyed by the exact SHA.

### F-06 — P1 — no at-rest encryption; retention can re-open the replay window

**Evidence.** `packages/core/impl/node/src/transport/journal.mjs:330` creates the state dir 0700 and
`:481` opens the journal 0600, but the record contains the full envelope in plaintext. There is no
encryption layer. `docs/transport-v0.md:445-455` documents that retention can shrink the dedup/replay
window and a removed record can be accepted again.

**Impact.** Same-user/admin can read message bodies; a stolen disk/backup exposes content. Retention
shorter than the maximum envelope TTL can allow a replay that the 24 h cache would otherwise catch.

**Recommendation.** State the residual explicitly in the public-beta security notes; require
`retention.max_age_days * 86400 >= max envelope TTL` (or document the exception) and add a startup
warning/test. Do not claim at-rest confidentiality.

### F-07 — P1/P2 — local IPC ACL parity is incomplete

**Evidence.** `docs/transport-v0.md:426-432`: Node and Go enforce a protected DACL; Node applies it
after `listen()` (short pre-DACL window); Rust keeps the process default DACL (`NOT_IMPLEMENTED` for
ACL hardening). `SECURITY.md:127-131` says the same for Node/Go but not Rust.

**Impact.** On Windows, a local user who can connect to the Rust pipe may read/inject messages if the
process default DACL grants access. Node's post-listen window is a narrow race. Both are local-only.

**Recommendation.** Either implement the Rust pipe DACL before public beta, or mark the Rust Windows
pipe as test-only and refuse it in a hardened profile. For Node, document the window and consider a
create-time helper or a "pipe not ready until hardened" gate.

### F-08 — P1 — no online revocation, KMS or rotation runbook

**Evidence.** `SECURITY.md:114-137`; `docs/max-hardening-roadmap` M1.1 (SAK authority) is not merged.
Trust is a static JSON file with `revoked_key_ids`/`revoked_sak_pubs`; RIK wire is observe-only at base.

**Impact.** A stolen SAK/RIK stays valid until every peer's trust file is updated out of band. There is
no automated revocation distribution, no KMS/HSM, and no rotation drill.

**Recommendation.** For public beta, document the manual revocation procedure and its latency; add a
rotation/revocation tabletop test. Do not claim online revocation.

### F-09 — P2 — security documentation drift

**Evidence.** `SECURITY.md:118-122` says "Rust TLS is server-authenticated only", while
`docs/transport-v0.md:497-540` documents Rust opt-in mTLS. `docs/transport-v0.md:482` says
"Peer/topic/principal/role policy is not implemented", while `policy/1` enforce exists (Node/Go;
Rust partial). `packages/core/impl/node/src/transport/server.mjs:19-22` still says "no peer/topic/
principal policy or role checks" although a policy gate is wired at `:410`.

**Impact.** An auditor using the stale document may mis-scope the review or miss a control; a reader
may believe a control is absent when it exists, or vice versa. This is an evidence-integrity issue.

**Recommendation.** Update `SECURITY.md`, `transport-v0.md` and the server comment before the audit;
add a doc-consistency check for the security claims (at least a manual checklist).

### F-10 — P2 — no fuzzing or differential testing for the three implementations

**Evidence.** No fuzz targets/property tests found under `packages/core/impl/*/test` or
`packages/core/conformance`; the strict JSON, JCS, cert, bundle, quota and journal parsers are
hand-written in three languages. Conformance uses fixed vectors.

**Impact.** A parser differential (e.g. duplicate keys, surrogate handling, number normalization)
could let one implementation accept what another rejects, or crash a process. The 3× surface is a
known residual (RR6), but the assurance gap is concrete.

**Recommendation.** Add fuzz targets (libFuzzer/AFL or Node `fast-check`) for strict JSON, JCS,
SAK cert, RIK bundle, quota/journal lines; run a cross-language differential corpus in CI.

### F-11 — P2 — dependency/toolchain and SBOM limits

**Evidence.** `release.yml:294-296` uses `go-version: "stable"` in the dependency gate;
`dtolnay/rust-toolchain@stable` floats; `sbom.mjs` sets all licenses to `NOASSERTION` and Go
checksums are comments; `rust/vendor/paste` is a local shim re-exporting `pastey`.

**Impact.** A floating toolchain can change the build without a repository change. The SBOM is an
inventory, not a license/provenance proof; the vendored shim is not independently reviewed.

**Recommendation.** Pin the Go/Rust toolchains by version/digest on the release path; document the
SBOM limits; add a review note/checksum for the vendored shim.

### F-12 — P2 — QUIC resource limits are not measured

**Evidence.** `docs/quic-mtls-20261214.md` §5: one stream per connection, no 0-RTT/migration/datagram,
no 1/100/1000-connection or RSS/CPU measurement; Go bench is single-stream loopback only.
`docs/transport-v0.md:424-492` lists no connection cap.

**Impact.** Slow-read/half-open/many-connection behavior is unmeasured; a local peer could exhaust
memory. QUIC is opt-in and loopback-only, so the public-beta exposure is limited.

**Recommendation.** Either keep QUIC out of the public-beta support matrix or run the M3.2 limit
matrix and document the numbers before claiming support.

## 4. P0/P1 ranking

| Rank | ID | Risk | Why it is ranked here | Owner action |
|---|---|---|---|---|
| **CLOSED (code)** | F-03 | unsigned public release | release provenance is the trust root for consumers; the workflow no longer has an unsigned success path | provision key + committed public key; test tag run |
| **P1** | F-01 | envelope schema/size gap | authenticated peer can violate frozen limits; memory/misroute; not unauthenticated | implement strict validator + negative tests before audit |
| **P1** | F-02 | mutable action tags | release job is the highest-leverage supply-chain target | SHA-pin all actions; Dependabot |
| **P1** | F-05 | audit base is local-only | evidence not reproducible from public `master`; current M4.1 workflow not run | name the audit SHA; publish after audit; run current workflow once |
| **P1** | F-06 | plaintext at rest / retention replay | confidentiality and replay residuals must be explicit | disclose; retention/TTL invariant test |
| **P1** | F-07 | local IPC ACL parity | local privilege boundary on Windows; Rust gap | fix Rust or refuse hardened pipe; document Node window |
| **P1** | F-08 | no online revocation/KMS | key compromise persists | document procedure + drill; no false claim |
| P2 | F-09 | doc drift | audit evidence reliability | update docs/comments before audit |
| P2 | F-10 | no fuzzing | assurance gap | add fuzz/differential corpus |
| P2 | F-11 | toolchain/SBOM limits | reproducibility/provenance quality | pin toolchains; document SBOM limits |
| P2 | F-12 | QUIC limits unmeasured | DoS exposure if QUIC is claimed | matrix or de-scope QUIC |

> F-04 (public repository settings) is **closed**; it is not a P0 and not an owner action. The only
> remaining verification gap is that the unauthenticated API cannot read branch protection/secret
> scanning/Dependabot; re-verify with an authenticated token.

## 5. Known limitations (must appear in beta notes)

1. TLS is server-authenticated by default; mTLS is opt-in. Rust TLS/WSS/pipe has platform-specific
   ACL gaps; Rust Unix runtime is not verified on this host.
2. TLS 1.2 floor; QUIC is TLS 1.3, opt-in, one stream, loopback only; no 0-RTT/migration/datagram.
3. No at-rest encryption; same-user/admin can read journal/quota/registry state.
4. No online revocation, KMS/HSM, rotation drill or production key custody.
5. No distributed quota, no hard `E_QUOTA` queue/byte cap; local quota is opt-in (`off` default).
6. Retention can shrink the replay window; a record removed with its segment can be accepted again.
7. Release signing is mandatory at the workflow level (M4.4, 2026-12-14); owner key
   provisioning and the committed public key are required, and the first signed tag
   run is still pending on GitHub.
8. Branch protection (7 checks), secret scanning/push protection and Dependabot are enabled per owner
   remote verify; an unauthenticated API cannot read them, so an authenticated re-verification is still
   required for audit evidence.
9. GitHub Actions are tag-pinned, not SHA-pinned; Go/Rust toolchains float on `stable` in places.
10. No independent audit has been performed; this package is preparation only.

## 6. What the owner must decide before the audit

- [x] close F-03 in code (signed release fail-closed; 2026-12-14) and schedule the owner key/tag run;
- [ ] confirm the F-03 owner actions (commit public key, set `release` secret) and record the first signed tag run;
- [ ] whether F-01 is fixed before the audit or explicitly scoped as a known gap;
- [ ] whether Rust Windows named pipe / Rust Unix are in the public-beta support matrix;
- [ ] whether QUIC is in the public-beta support matrix (if yes, F-12 must close);
- [ ] the exact audit SHA (local `0c904df` vs public `e32479a` or a later commit) and the publication plan;
- [ ] re-verify branch protection/secret scanning/Dependabot with an authenticated token and archive it;
- [ ] the residual-risk acceptance for RR1/RR2/RR11/RR12 in the updated threat model.

## 7. Reproduction notes for the auditor

```powershell
git rev-parse HEAD                     # audit worktree: a2d3d1d (docs-only on 0c904df)
npm run verify:freeze                  # 20 artifacts, manifest 2ee04aec...
npm run check                          # re-run 2026-12-14: PASS, 274 tests (273 pass / 1 skip)
git rev-list --left-right --count origin/master...master   # 0 16 at 2026-12-14 03:18 +08:00
```

Public state (2026-12-14): `master` = `e32479a`; `0c904df` is not on the public remote. Run the
commands on the exact SHA named in the engagement letter. The full re-run evidence is at
`$HOME/obs/evidence/m42-audit-20261214/` (`SUMMARY.md`, per-command logs, `public-state/`).

For F-01, a minimal reproduction can use the existing transport test harness to send a signed envelope
with a 128 KiB body and a `to` object missing `kind`; observe `accepted` instead of `E_TOO_LARGE`/`E_PROTO`.
Do not use a production key; generate a synthetic trust file and SAK.
