# M4.2 audit scope — pre-public-beta

> **M4.5 note (2026-12-14):** this scope was prepared at base `0c904df`. The current audit base is
> `2566dbe`; before using this file, read
> [third-party-audit-package-20261214.md](./third-party-audit-package-20261214.md) §5 for superseded
> facts (envelope size admission, Rust pipe DACL, release key, public HEAD).

Date: 2026-12-14. Status: **draft for auditor review**; not an audit result.

## 1. Purpose

Prepare an independent security audit of `mail-fabric` before any public beta, by defining:

1. what is in and out of scope;
2. the trust boundaries and assets;
3. the evidence an auditor can start from;
4. rules of engagement that keep the audit off production and live mailbox state;
5. the known limitations that must not be mistaken for vulnerabilities or for guarantees.

The audit itself is **not commissioned and not performed** by this package.

## 2. System under review

`mail-fabric` is a local-first message fabric for agents. It defines a frozen protocol (`mf/1.0.0`,
wire `mf/0`) and three reference implementations. The current distribution is local/loopback only;
there is no hosted service, no production deployment and no public release.

| Component | Path at base | Language/role |
|---|---|---|
| Frozen protocol | `spec/protocol-v0.md`, `spec/control-v0.md`, `spec/schemas/`, `spec/vectors/` | normative wire/control contract |
| Transport profile | `docs/transport-v0.md` | TLS/WSS/pipe/unix/QUIC bindings, not a `spec/` change |
| Node implementation | `packages/core/impl/node/src/` | reference broker/CLI, zero runtime npm dependencies |
| Go implementation | `packages/core/impl/go/` | broker/registry/quota/QUIC |
| Rust implementation | `packages/core/impl/rust/` | broker/registry/quota/RIK CLI, opt-in QUIC |
| Conformance | `packages/core/conformance/`, `packages/core/bin/` | L0/L1/L2/L3 harness |
| Release tooling | `scripts/release/`, `.github/workflows/` | SBOM, checksums, provenance, dependency policy |
| Adapters (out of scope) | `adapters/dsh-v1/` | DSH-specific, separate product boundary |

Base commit: `0c904df0e687c584c8ad52d74d2cbbec9d3b7707`.
Freeze check: `npm run verify:freeze` (20 artifacts, `spec/freeze-mf-1.0.0.json`).

### 2.1 Public repository state (verified 2026-12-14)

| Fact | State | Evidence |
|---|---|---|
| Visibility | **public** (since 2026-12-14 02:35 +08:00) | `api.github.com/repos/fleetingold/mail-fabric` → `private:false`, `visibility:"public"` |
| Default branch | `master`, remote HEAD `e32479a33ec624bbfe372badff5751bf11807c50` | `git/ref/heads/master` |
| Audit base | `0c904df...` is **not** on the public remote (`422 No commit found`); local `master` is 16 commits ahead of `origin/master` | local `git rev-list`; GitHub commits API |
| Branch protection | 7 required checks (owner remote verify PASS) | unauthenticated API `branches/master/protection` → 401; owner record |
| Secret scanning / push protection | enabled (owner remote verify PASS) | unauthenticated API → 401; owner record |
| Dependabot | enabled (owner remote verify PASS) | unauthenticated API → 401; owner record |
| Release environment | `release`: branch policy + required reviewer | `environments` API |
| Beta.1 release run | `49119908882` success, `workflow_dispatch --ref v0.1.0-beta.1`, head `542204b` | `actions/runs/49119908882` + jobs |
| Tag-push defect | fixed by PR #2 (`f9cffa5`, merged 2026-12-13 14:35Z) | `pulls/2` |

Captured JSON: `$HOME/obs/evidence/m42-audit-20261214/public-state/` (2026-12-14 03:22:57 +08:00).
Branch protection / secret scanning / Dependabot cannot be read without an authenticated token; the
owner's remote verification is the current evidence for those three. This is a **verification gap**,
not a claim that they are absent.

## 3. Audit scope

### 3.1 In scope

| Domain | Questions the auditor should answer |
|---|---|
| Protocol envelope | Is JCS canonicalization strict and interoperable? Is every authorization-relevant field signature-covered? Are schema, address, size, header and timestamp rules enforced before admission? Are replay/dedup and ack/receipt state machines sound? |
| TLS / QUIC mTLS | Is the pinned-CA model correct (no system-store fallback, hostname/IP SAN, expiry)? Is mTLS actually mandatory when configured? Are QUIC ALPN/certificate checks equivalent to TLS? Are downgrade and failure paths fail-closed? |
| ACL | Are Windows named-pipe DACLs, Unix-socket modes and state-directory permissions correct on the tested platforms? Is there a pre-DACL or TOCTOU window? Is remote pipe access denied? |
| Policy / RIK | Is the signed `policy` object enforced (not advisory)? Are cross-realm grants verified against the pinned peer RIK? Are role/lease/epoch and revocation semantics fail-closed? Does `observe` ever silently allow a policy that `enforce` would deny? |
| Quota | Are local token-bucket/fixed-window counters atomic under concurrency? Do missing/corrupt/locked state paths fail closed? Are `E_RATE_LIMIT`/`E_UNAVAILABLE` distinguishable and retryable? What is explicitly not covered (distributed quota, hard `E_QUOTA`)? |
| Journal | Is one fsync per accepted envelope actually sufficient for dedup+spool atomicity? Is crash-tail recovery safe? Does retention/compaction preserve the replay window or document its shrink? Is corruption fail-closed? Is at-rest confidentiality claimed (it is not)? |
| Release artifacts | Are SBOM, checksums and in-toto/DSSE provenance correct and mutually consistent? Can a public release be produced unsigned? Are private paths/secrets excluded? Has the current provenance workflow run on GitHub (the beta.1 run predates M4.1)? |
| Supply chain | Are npm/Go/Rust dependency sets pinned and scanned under an expiry-bound policy? Are GitHub Actions pinned immutably? Are branch protection, secret scanning and required checks enabled (owner remote verify says yes; the unauthenticated API cannot confirm)? Is the vendored `paste` shim justified and reviewed? |

### 3.2 Out of scope

- DSH product, `dsh-session-mail` internals, the DSH adapter, DSH profiles and live mailbox/role state.
- Production deployment, service units, firewalls, host hardening, databases, backups.
- Email/SMTP/IMAP/MTAs; this project is not a mail service.
- OS kernel, administrator/SYSTEM compromise, physical access, side channels.
- Mobile clients (P1 design only; no implementation at base).
- Third-party dependency internals; their advisories are handled as dependency updates, though reachability
  in this codebase is in scope.
- Social engineering, spam and denial-of-service against third-party systems.

### 3.3 Test boundary

```text
loopback only (127.0.0.1, named pipe, Unix socket)
synthetic RIK/SAK/X.509 fixtures and test keys only
temporary state directories supplied by the auditor
no live mailbox, no DSH, no production credentials, no public network targets
no volumetric or destructive DoS
```

## 4. Trust boundaries and assets

### 4.1 Boundaries

| ID | Boundary | Trust assumption at base |
|---|---|---|
| TB1 | local process ↔ broker | same OS user is cooperative; a hostile same-user process is a documented residual |
| TB2 | broker ↔ broker over TLS/WSS | peer may be compromised; pinned CA + Ed25519 envelope chain |
| TB3 | realm ↔ realm | default deny; explicit RIK-signed grant |
| TB4 | broker ↔ local state/journal | same user/admin can read; 0700/ACL is the only at-rest control |
| TB5 | release workflow ↔ artifact | GitHub runner and action tags are part of the supply chain |
| TB6 | named pipe / Unix socket ↔ local clients | DACL/mode + local peer credentials; remote pipe clients rejected |

### 4.2 Assets

- A1 envelope body/metadata; A2 RIK/SAK private keys; A3 role/lease/epoch; A4 presence/online state;
  A5 journal/audit/receipts; A6 quota/queue availability; A7 model/session credentials outside the system;
  A8 release artifacts and provenance; A9 dependency/toolchain integrity.

## 5. Audit questions by phase

1. **Design review**: does the frozen spec define unambiguous validation order, sizes, canonicalization,
   signature coverage and error mapping? Are the documented residuals acceptable for public beta?
2. **Implementation review**: do Node/Go/Rust implement the same admission order and fail-closed rules?
   Where they diverge, is the divergence a bug or a documented limit?
3. **Cryptography review**: Ed25519 usage, JCS, SAK certificate signing, TLS 1.2 floor, TLS 1.3 QUIC,
   pinned CA, no algorithm downgrade, key handling and test-key policy.
4. **Process review**: release signing, dependency policy, GitHub settings, action pinning, secret scanning,
   incident/disclosure path.
5. **Verification**: run the negative cases and reproduce the evidence; do not accept document claims.

## 6. Evidence index

All paths are relative to the base commit. `E:` rows are existing local evidence outside the repository,
recorded in the source document; they were not regenerated for this package unless stated.

### 6.1 Protocol / envelope

| Evidence | Anchor |
|---|---|
| Normative envelope, signed set, validation order, sizes | `spec/protocol-v0.md:147-270` |
| Dedup/replay | `spec/protocol-v0.md:350-378` |
| Ack/receipt | `spec/protocol-v0.md:272-349` |
| JCS implementation | `packages/core/impl/node/src/jcs.mjs`, `packages/core/impl/go/internal/transport/jcs.go`, `packages/core/impl/rust/src/transport/json.rs` |
| Node admission | `packages/core/impl/node/src/transport/envelope.mjs:17`, `trust.mjs:341` |
| Go admission | `packages/core/impl/go/internal/transport/trust.go:367` |
| Rust admission | `packages/core/impl/rust/src/transport/trust.rs:444` |
| Negative vectors | `packages/core/impl/fixtures/`, `packages/core/conformance/l3/run-l3.mjs` |
| Existing test evidence | E: `docs/l3-close-20261211.md`, `docs/transport-l3-round2-20261211.md` |

### 6.2 TLS / QUIC mTLS

| Evidence | Anchor |
|---|---|
| TLS semantics and limits | `docs/transport-v0.md:493-541`, `:424-492` |
| Node TLS | `packages/core/impl/node/src/transport/tls.mjs` |
| Go TLS/mTLS | `packages/core/impl/go/internal/transport/tls.go` |
| Rust TLS/mTLS | `packages/core/impl/rust/src/transport/tls.rs` |
| Go QUIC mTLS | `packages/core/impl/go/internal/transport/quic.go`, `quic_mtls_test.go` |
| Rust QUIC mTLS | `packages/core/impl/rust/src/transport/quic.rs`, `tls.rs` |
| Interop evidence | `docs/quic-mtls-20261214.md` (23/23 cases); E: `$HOME/obs/evidence/m31-quic-mtls-20261214/interop.json` |
| mTLS first slice | `docs/mtls-first-slice-20261213.md`, `docs/rust-mtls-pipe-acl-20261213.md` |

### 6.3 ACL

| Evidence | Anchor |
|---|---|
| Named-pipe DACL design and limits | `docs/pipe-acl-20261213.md`, `docs/transport-v0.md:424-492` |
| Node ACL helper | `packages/core/impl/node/src/transport/pipe-acl.mjs`, `pipe-acl.ps1` |
| Go ACL | `packages/core/impl/go/internal/transport/pipe_windows.go`, `pipe_acl_windows_test.go` |
| Rust ACL/Unix | `packages/core/impl/rust/src/transport/pipe_acl_windows.rs`, `unix.rs` |
| Unix-socket behavior | `docs/wsl-unix-interop-20261211.md`, `docs/wsl-unix-bench-20261211.md` |

### 6.4 Policy / RIK

| Evidence | Anchor |
|---|---|
| Policy design and threat analysis | `docs/policy-design-20261213.md` |
| Policy enforcement slices | `docs/policy-enforce-go-20261213.md`, `docs/rust-policy-enforce-20261213.md`, `docs/policy-v1-observe-20261213.md` |
| Policy gate | `packages/core/impl/node/src/transport/policy-gate.mjs`, `packages/core/impl/go/internal/policy/gate.go`, `packages/core/impl/rust/src/transport/policy_gate.rs` |
| RIK wire design | `docs/rik-wire-design-20261213.md` |
| RIK wire implementation | `packages/core/impl/node/src/rik/wire.mjs`, `packages/core/impl/go/internal/transport/rik_wire.go`, `packages/core/impl/rust/src/rik_cli/` |
| Grant store | `packages/core/impl/node/src/transport/peer-grants.mjs`, `packages/core/impl/go/internal/transport/peer_grants.go`, `packages/core/impl/rust/src/transport/peer_grants.rs` |
| Existing evidence | `docs/rik-wire-observe-20261214.md`, `docs/rik-issuer-import-20261214.md` |

### 6.5 Quota

| Evidence | Anchor |
|---|---|
| Local quota model | `docs/quota-rate-limit-20261213.md` |
| Transport gate | `docs/quota-transport-20261213.md` |
| Node store/gate | `packages/core/impl/node/src/quota.mjs`, `packages/core/impl/node/src/transport/quota-gate.mjs` |
| Go store/gate | `packages/core/impl/go/internal/quota/quota.go`, `packages/core/impl/go/internal/transport/quota_gate.go` |
| Rust store | `packages/core/impl/rust/src/quota/` |
| Grant quota | `docs/grant-quota-20261214.md` |
| Distributed design (not enabled) | `docs/quota-distributed-design-20261213.md` |

### 6.6 Journal

| Evidence | Anchor |
|---|---|
| Retention/rotation/compaction | `docs/journal-retention-20261213.md` |
| Node journal | `packages/core/impl/node/src/transport/journal.mjs` |
| Go journal | `packages/core/impl/go/internal/transport/journal.go` |
| Rust journal | `packages/core/impl/rust/src/transport/journal.rs` |
| Crash-recovery tests | `packages/core/impl/node/test/journal-retention.test.mjs`, Go/Rust equivalents |

### 6.7 Release artifacts

| Evidence | Anchor |
|---|---|
| Release engineering | `docs/release-engineering-20261213.md` |
| Provenance/signing slice | `docs/m4.1-release-security-20261214.md` |
| Provenance tool | `scripts/release/provenance.mjs`, `scripts/release/policies/artifact-provenance.json` |
| SBOM | `scripts/release/sbom.mjs` |
| Checksums | `scripts/release/checksums.mjs` |
| Release workflow | `.github/workflows/release.yml` |
| CI tooling job | `.github/workflows/ci.yml:154-220` |
| Beta.1 run | GitHub Actions run `49119908882` (success, `workflow_dispatch`, head `542204b`, 2026-12-13 14:12Z); it predates the M4.1 provenance steps |
| Tag-push fix | PR #2 (`f9cffa5`, merged 2026-12-13 14:35Z) |
| Existing evidence | E: `$HOME/obs/evidence/m41-release-security-20261214/` (per doc §6) |

### 6.8 Supply chain

| Evidence | Anchor |
|---|---|
| Dependency triage | `docs/dependency-triage-20261213.md` |
| Dependency audit policy | `scripts/release/policies/dependency-audit.json` |
| OSV scanner | `scripts/release/osv-scan.mjs`, `scripts/release/audit-policy.mjs` |
| Node lock | `package-lock.json` (zero third-party runtime packages) |
| Go lock/module | `packages/core/impl/go/go.mod`, `go.sum` |
| Rust lock | `packages/core/impl/rust/Cargo.lock` |
| Vendored `paste` shim | `packages/core/impl/rust/vendor/paste/` |
| CI permissions | `.github/workflows/*.yml` (`permissions: contents: read`) |
| Branch-protection plan | `docs/branch-protection.md`, `docs/public-beta-gates-20261213.md` (historical; current remote state is in §2.1) |
| Public state evidence | E: `$HOME/obs/evidence/m42-audit-20261214/public-state/` (`PUBLIC-STATE.md`, `repo.json`, `ref-master.json`, `environments.json`, `run-49119908882.json`, `pulls/2`, 401/422 proofs) |

## 7. Reproducible commands

Run in a clean worktree; record the commit before starting.

```powershell
# freeze / lint / boundary / hygiene
npm run verify:freeze
npm run lint:spec
npm run boundary:check
npm run hygiene:check

# Node unit + L1 conformance
npm test
npm run conformance:node

# L3 (real processes; no network beyond loopback)
npm run conformance:l3

# Go
cd packages/core/impl/go
go vet ./...
go test ./...
go build -trimpath ./...

# Rust (default; no C toolchain, no QUIC)
cd packages/core/impl/rust
cargo test --locked
cargo build --release --locked

# Release tooling
npm run release:test
node scripts/release/verify-version.mjs
node scripts/release/required-checks.mjs
node scripts/release/sbom.mjs --out "$env:TEMP/sbom.spdx.json"
```

### 7.1 Re-run at preparation time (2026-12-14 03:20-03:24 +08:00)

Worktree HEAD `a2d3d1d` (docs-only on top of `0c904df`; code tree identical). Evidence:
`$HOME/obs/evidence/m42-audit-20261214/`, `SUMMARY.md`, `RESULTS.md` (commands, exit codes,
counts, log SHA256) and per-command logs. Public state JSON is under `public-state/`.

| Command | Result | Evidence |
|---|---|---|
| `npm run check` | **PASS** — freeze 20/20, L0 135/135, boundary PASS, hygiene PASS, **274 tests: 273 pass / 1 skip / 0 fail**, Node L1 161 pass / 9 skip | `npm-check.log` |
| `npm run release:test` | **26/26 pass** | `release-test.log` |
| `npm run hygiene:check` | **PASS** | `hygiene.log` |
| Go `vet` / `test` / `build` | **exit 0** (8 packages with tests) | `go-vet.log`, `go-test.log`, `go-build.log` |
| Rust `cargo test --locked` | **162 passed / 0 failed** across 11 test binaries | `rust-test.log` |
| Rust `cargo build --release --locked` | **exit 0** | `rust-build.log` |

The earlier M4.1 document's "226 tests" and "204 pass" counts are from earlier commits; they are
superseded by the re-run above. The L3 harness was **not** re-run in this preparation; the M4.1 and
L3 docs remain the source claims. The auditor must re-run L3 independently.

### 7.2 Source claims not re-run here

- L3 `162/162` / `228/228` (different documents, different dates) — `docs/l3-close-20261211.md`,
  `docs/transport-l3-round2-20261211.md`, `docs/public-beta-gates-20261213.md`.
- QUIC mTLS 23/23 and the single-stream bench — `docs/quic-mtls-20261214.md`; re-run requires Go/Rust
  binaries and the external evidence directory.
- The release workflow on GitHub — the beta.1 run exists, but it predates the M4.1 provenance steps.

## 8. Known limitations the auditor must read first

The consolidated list is [known-limitations-20261214.md](./known-limitations-20261214.md). The
short version:

- TLS is server-authenticated by default; mTLS is opt-in. Without mTLS the envelope chain is the identity proof.
- TLS 1.2 is the floor (QUIC is TLS 1.3). No FIPS claim.
- Rust named-pipe DACL keeps the process default; Node applies its DACL after `listen()`.
- No at-rest encryption, no online revocation, no KMS/HSM, no production deployment.
- Journal retention can shrink the replay window; a record removed with its segment can be accepted again.
- Distributed quota is designed, not enabled; `E_QUOTA` hard cap is not implemented.
- Release signing is mandatory at the workflow level (2026-12-14, M4.4); a missing
  signing secret, committed public key or valid signature fails closed. The owner
  must provision the key and commit the public key before the next release.
- GitHub Actions are referenced by mutable tags. Branch protection/secret scanning/Dependabot were
  enabled by the owner at the public switch, but the unauthenticated API cannot read them (401); treat
  the owner's remote verification as the current evidence and re-verify with an authenticated token.
- The beta.1 release workflow ran successfully (run 49119908882), but it predates the M4.1 provenance
  steps; the current signed-release path has not been executed on GitHub.
- The audit base `0c904df` is local-only; public `master` is `e32479a`. Reconcile the audit target and
  the public base before the engagement (F-05).

## 9. Audit logistics (proposed)

```text
repository:  https://github.com/fleetingold/mail-fabric (public since 2026-12-14 02:35 +08:00)
access:      read-only repository copy + this worktree; no remote write credentials
audit base:  0c904df (local-only) or a later published commit agreed in the engagement letter
environment: Windows 10/11 or Linux, Node 20/24, Go per go.mod, Rust stable
fixtures:    synthetic only; the owner supplies a clean trust file and test CA/keys
duration:    proposed 10-15 working days for design + code + process review
deliverable: findings (CVSS where applicable), reproduction, affected commits, residual-risk memo
disclosure:  private report first; no public issue; 90-day coordinated target
```

The owner must sign a separate engagement letter before any auditor starts. This file is not that letter.

## 10. Exit criteria for the audit

- Every checklist item has a conclusion or an explicit `NOT_VERIFIED`/`OOS` rationale.
- Every P0/P1 finding has reproduction steps and a fix/acceptance decision.
- No finding relies on a live system or production data.
- The final report states its own limits; it must not be quoted as "audited" beyond the reviewed commit and scope.
