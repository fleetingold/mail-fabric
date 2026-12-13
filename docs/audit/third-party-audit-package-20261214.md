# M4.5 third-party audit executable package — pre-public-beta

Date: 2026-12-14. Status: **WIP preparation package, not an audit report**.

```text
not audited by a third party
no auditor engaged, contacted or named
no claim of "secure", "audited", "certified" or "production ready"
no protocol, code or production change; no push; no publication
materials and SHA-256 evidence only
```

This file is the entry point for an independent auditor. It consolidates the M4.2 preparation
documents onto the M4.5 base commit, corrects facts that changed after M4.2, and turns the
material into an executable engagement kit: scope, trust boundaries, evidence index, known
limitations, negative checklist, P0/P1 gates, schedule and deliverables.

## 1. Package identity

| Fact | Value |
|---|---|
| Audit base | `2566dbe92337ee117a84bb41be0ae2837021606d` (`docs(ops): record clean-tree cold standby drill evidence`, 2026-12-14 06:40:36 +08:00) |
| Base tree | `88edda13ebdfd0d58c6d522889a4dab5b2897709` |
| Worktree | sibling `mail-fabric-m45-audit` |
| Branch | `audit/m4.5-third-party-20261214` |
| Public repository | `https://github.com/fleetingold/mail-fabric` (public since 2026-12-14 02:35 +08:00) |
| Public `master` at preparation | local remote-tracking `origin/master` = `2d0213cf97272f49b1a46cf605c90fe1a151a7bf` (2026-12-14 06:04:26 +08:00); base is **4 commits ahead** and is not public |
| Protocol freeze | `mf/1.0.0`, wire `mf/0`; this package does not edit `spec/` |
| Package owner | mail-fabric release owner |
| Intended consumer | an independent third-party security auditor, under a separate signed engagement |
| Evidence root | `$HOME/obs/evidence/m45-audit-package-20261214/` |
| Prior inputs | M4.2 documents in this directory, prepared at base `0c904df` (`a2d3d1d`); they remain inputs, not conclusions |

The M4.2 documents are retained for detail. **Where they disagree with this file about the current
code, this file wins at `2566dbe`.** Section 5 records every material delta so an auditor does not
have to reconstruct it.

## 2. How to use this package

Recommended order (about one working day for a first pass):

1. Verify the package hashes (§10) and read this file.
2. Read §3 (scope), §4 (trust boundaries), §5 (delta) — do not start from the older M4.2 base.
3. Read §6 (known limitations) before judging any checklist item. A documented limitation is not a
   finding unless the code or the beta notes contradict the document.
4. Walk §8 (P0/P1) and confirm severity with the owner in the kickoff.
5. Execute the negative checklist (§7) and the eight-domain checklist
   ([security-audit-checklist-20261214.md](./security-audit-checklist-20261214.md)), recording
   `SELF-MET`, `PARTIAL`, `GAP`, `DOC-GAP`, `NOT_VERIFIED` or `OOS` for every row.
6. Deliver findings in the format of §9.4. `NOT_VERIFIED` is acceptable; an unsupported pass is not.

The self-audit findings are **inputs to the engagement**, never audit conclusions. No item in this
package may be quoted as "audited" until a signed final report exists.

## 3. Scope

### 3.1 System under review

`mail-fabric` is a local-first message fabric for agents. It defines a frozen protocol and three
reference implementations. The supported distribution at this base is local/loopback only: no
hosted service, no production deployment, no public release artifact produced after the signing
gate landed.

| Component | Path at base | Role |
|---|---|---|
| Frozen protocol | `spec/protocol-v0.md`, `spec/control-v0.md`, `spec/schemas/`, `spec/vectors/` | normative wire/control contract |
| Transport profile | `docs/transport-v0.md` | TLS/WSS/pipe/Unix/QUIC bindings (not a `spec/` change) |
| Node implementation | `packages/core/impl/node/src/` | reference broker/CLI, zero third-party runtime npm dependencies |
| Go implementation | `packages/core/impl/go/` | broker/registry/quota/RIK/QUIC |
| Rust implementation | `packages/core/impl/rust/` | broker/registry/quota/RIK, opt-in QUIC |
| Conformance | `packages/core/conformance/`, `packages/core/bin/` | L0/L1/L2/L3 harness |
| Release tooling | `scripts/release/`, `.github/workflows/` | SBOM, checksums, provenance, signing, dependency policy |
| Operations | `scripts/ops/`, `docs/ops/` | journal maintenance, cold standby restore drill |
| Adapters (out of scope) | `adapters/dsh-v1/` | DSH product boundary; separate review |

### 3.2 In scope (eight domains)

| Domain | Questions the auditor must answer | Start here |
|---|---|---|
| Protocol envelope | Is JCS canonicalization strict and interoperable? Is every authorization-relevant field signature-covered? Are schema, address, size, header and timestamp rules enforced before admission? Are replay/dedup and ack/receipt state machines sound? | `spec/protocol-v0.md:147-378`; §5, §7 |
| TLS / QUIC mTLS | Is the pinned-CA model correct (no system-store fallback, hostname/IP SAN, expiry)? Is mTLS mandatory when configured? Are QUIC ALPN/certificate checks equivalent to TLS? Are downgrade and failure paths fail-closed? | `docs/transport-v0.md`; §7 |
| ACL / local IPC | Are Windows named-pipe DACLs, Unix-socket modes and state-directory permissions correct on the tested platforms? Is there a pre-DACL or TOCTOU window? Is remote pipe access denied? | §5.1, §6.3, §7 |
| Policy / RIK | Is the signed `policy` object enforced (not advisory)? Are cross-realm grants verified against the pinned peer RIK? Are role/lease/epoch and revocation semantics fail-closed? Does `observe` ever silently allow what `enforce` would deny? | `docs/policy-design-20261213.md`; `docs/rik-revoke-rotation-20261214.md` |
| Quota | Are local token-bucket/fixed-window counters atomic under concurrency? Do missing/corrupt/locked state paths fail closed? Are `E_RATE_LIMIT`/`E_UNAVAILABLE` distinguishable and retryable? What is explicitly not covered (distributed quota, hard `E_QUOTA`)? | `docs/quota-rate-limit-20261213.md`; `docs/grant-quota-20261214.md` |
| Journal / state | Is one fsync per accepted envelope sufficient for dedup+spool atomicity? Is crash-tail recovery safe? Does retention preserve the replay window or document its shrink? Is corruption fail-closed? Is at-rest confidentiality claimed (it is not)? | `docs/journal-retention-20261213.md`; `docs/transport-v0.md:444-450` |
| Release artifacts | Are SBOM, checksums and in-toto/DSSE provenance correct and mutually consistent? Can a public release be produced unsigned? Are private paths/secrets excluded? Has the current signed workflow run on GitHub? | `docs/m4.1-release-security-20261214.md`; `docs/m4.4-signed-release-20261214.md`; §5.3 |
| Supply chain | Are npm/Go/Rust dependency sets pinned and scanned under an expiry-bound policy? Are GitHub Actions pinned immutably? Are branch protection, secret scanning and required checks enabled (owner-verified only; authenticated snapshot needed)? Is the vendored `paste` shim justified and reviewed? | `docs/dependency-triage-20261213.md`; §5.4 |

### 3.3 Out of scope

- DSH product, `dsh-session-mail` internals, the DSH adapter, DSH profiles and live mailbox/role state.
- Production deployment, service units, firewalls, host hardening, databases, backups of real users.
- Email/SMTP/IMAP/MTAs; this project is not a mail service.
- OS kernel, administrator/SYSTEM compromise, physical access, side channels.
- Mobile clients (design only; no implementation at base).
- Third-party dependency internals; reachability in this codebase is in scope.
- Social engineering, spam and denial-of-service against third-party systems.
- The M5.1 HA design and M5.2 cold standby tooling are **reviewable as local code**, but their
  operational claims are out of scope until a deployment exists.

### 3.4 Test boundary

```text
loopback only (127.0.0.1, named pipe, Unix socket)
synthetic RIK/SAK/X.509 fixtures and test keys only
temporary state directories supplied by the auditor
no live mailbox, no DSH, no production credentials, no public network targets
no volumetric or destructive DoS
no testing of the public repository settings with write credentials
```

Any test that needs a live system, a production key or a public target is refused by this package.

## 4. Trust boundaries and assets

### 4.1 Boundaries at base

| ID | Boundary | Trust assumption at base | Residual |
|---|---|---|---|
| TB1 | local process ↔ broker | same OS user is cooperative; hostile same-user process is a documented residual | accepted (RR1) |
| TB2 | broker ↔ broker over TLS/WSS/QUIC | peer may be compromised; pinned CA + Ed25519 envelope chain | mTLS opt-in; TLS floor 1.2 |
| TB3 | realm ↔ realm | default deny; explicit RIK-signed grant | revocation is offline |
| TB4 | broker ↔ local state/journal | same user/admin can read; 0700/0600 + DACL is the only at-rest control | no encryption (RR11) |
| TB5 | release workflow ↔ artifact | GitHub runner and action refs are part of the supply chain | actions are tag-pinned (P1) |
| TB6 | named pipe / Unix socket ↔ local clients | DACL/mode + local peer credentials; remote pipe clients rejected | Node pre-DACL window |
| TB7 | release private key custody ↔ signer | owner-controlled file outside the repository, owner-only ACL; single copy | no KMS/HSM, no rotation drill |
| TB8 | backup media ↔ restore target | operator-controlled copy of plaintext state; restore assumes one writer | no encryption; drill is test/P2 |

### 4.2 Boundary sketch

```text
 agent / client A                                  peer realm B
  |  local IPC (TB1, TB6)                          |
  v                                                v
 +-----------------------------+   TLS/WSS/QUIC   +-----------------------------+
 | broker (Node / Go / Rust)   |<---------------->| broker (peer, pinned CA)     |
 |  - admission / policy gate  |   envelope chain |  - RIK grant / revoke check  |
 |  - journal / quota / state  |                  +-----------------------------+
 +-------------+---------------+
               | 0700/0600, plaintext (TB4)
               v
        journal / quota / registry / receipts
               |
               | operator copy (TB8, plaintext)
               v
        cold standby restore target

 GitHub Actions (TB5) --signed DSSE--> release artifacts
          ^
          | RELEASE_PROVENANCE_KEY (TB7, owner-only file outside repo)
```

### 4.3 Assets

- A1 envelope body and metadata.
- A2 RIK/SAK private keys; A3 role/lease/epoch; A4 presence/online state.
- A5 journal/audit/receipts; A6 quota/queue availability.
- A7 model/session credentials outside the system.
- A8 release artifacts and provenance; A9 dependency/toolchain integrity.
- A10 release signing private key and its custody chain (new at this base).
- A11 cold-standby backup media and restore target (new at this base).

## 5. Delta from the M4.2 package (read before the older documents)

The M4.2 documents were prepared at `0c904df`/`a2d3d1d`. The following facts changed by
`2566dbe`. This section is the audit trail; it is not a claim that the underlying risk is closed.

| # | M4.2 statement | State at `2566dbe` | Evidence |
|---|---|---|---|
| D-01 | Envelope/body size rules are not enforced at admission (F-01) | **Size admission landed in all three implementations**; schema/address fields (`to`, `topic`, `body_type`, `headers`, `ext`) are still not validated beyond the legacy path | `limits.mjs:10-38`; `envelope.mjs:23-37`; `trust.go:373-385`; `trust.rs:449-478`; tests `transport.test.mjs` over-limit, Go/Rust size tests |
| D-02 | Error for an oversized envelope is `E_TOO_LARGE` per `spec/protocol-v0.md:267` | All three implementations return **`E_PROTO`** for envelope/body size; only the 1 MiB frame codec returns `E_TOO_LARGE`. This is a frozen-contract drift, not a security downgrade | `spec/protocol-v0.md:264-270`; `limits.mjs:16`; `trust.go:379`; `trust.rs:458`; `transport.test.mjs` asserts `E_PROTO` |
| D-03 | Rust Windows named pipe keeps the process default DACL (`NOT_IMPLEMENTED`, F-07) | **Implemented and live-verified**: protected DACL `O:<user>G:<user>D:P(A;;GA;;;SY)(A;;GA;;;<user>)`, `GetSecurityInfo` read-back, Everyone/ANONYMOUS absent. Node still has the post-`listen()` window | `pipe_acl_windows.rs:1-30,202-207`; `docs/transport-v0.md:43-56`; tests in the Rust crate |
| D-04 | Release public key and key provisioning are pending (F-03 residual) | **Key pair provisioned and public key committed** (`fc4a603`); policy pins key id `sha256:0429...94b8d`. GitHub `release` secret and the first signed tag run are still pending | `scripts/release/keys/provenance-release.pub.pem`; `scripts/release/policies/artifact-provenance.json:38-39`; `docs/m4.4-release-key-20261214.md:3-14` |
| D-05 | Audit base `0c904df` is 16 commits ahead of public `e32479a` (F-05) | Audit base is `2566dbe`, **4 commits ahead** of public `2d0213c`; still not reproducible from the public repository | local `rev-list --left-right --count origin/master...HEAD` = `0 4`; §1 |
| D-06 | Revocation is offline-only; RIK wire is observe-only | Node and Go now implement revoke-online-effect + rotation receive/data path; **Rust is `NOT_IMPLEMENTED`**; no online revocation distribution, KMS or rotation drill | `docs/rik-revoke-rotation-20261214.md:3-4,212,269` |
| D-07 | No shared-shard quota / HA notes in the audit package | M2.3 shared shard and M5.1 HA boundary docs exist at base; leader election/quorum/Redis/DB remain explicit non-goals, single-writer assumption stands | `docs/m23-shared-shard-20261214.md`; `docs/m51-ops-ha-20261214.md:60` |
| D-08 | No restore drill | M5.2 cold-standby drill is a **local test/P2 slice**, no live run, no push; restore evidence is generated under the operator profile | `docs/m52b-cold-standby-drill-20261214.md:3-19`; `docs/ops/cold-standby-restore-runbook-20261214.md` |
| D-09 | Repository gate was reported PASS at M4.2 | At `2566dbe`, `npm run check` **fails at `hygiene:check`**: three user-profile-variable path findings in `docs/m52b-cold-standby-drill-20261214.md:63,64,118`. Freeze, spec lint and boundary guard pass; `npm test`, conformance, Go and Rust were run separately (§5.1) | `npm-check.log`, `hygiene` section; `docs/m52b...:63-64,118` |
| D-10 | Security prose matches code | **Documentation drift remains**: `SECURITY.md:120-121,130` says Rust TLS is server-authenticated only and Rust keeps the default DACL; both are stale at base. `docs/transport-v0.md:427-430` repeats the Rust DACL claim while `:43-56` documents the fix | F-09; §7 |

### 5.1 Gate results at the base (self-run, 2026-12-14)

This is a preparation-time self-check, not an audit result. Logs and their SHA-256 are in the
evidence root; the auditor must re-run every command on the exact SHA named in the engagement.

| Gate | Result | Note |
|---|---|---|
| `npm run verify:freeze` | PASS | 20 artifacts; manifest check |
| `npm run lint:spec` | PASS | L0 static 135/135 |
| `npm run boundary:check` | PASS | 361 files scanned; no forbidden import/reference |
| `npm run hygiene:check` | **FAIL** | 3 private-path findings in `docs/m52b-cold-standby-drill-20261214.md:63,64,118`; report-only name section is not a failure |
| `npm test` | **PASS** — 334 tests: 333 pass / 1 skip / 0 fail | run separately because `npm run check` stops at hygiene; 33.0 s |
| `npm run conformance:node` | **PASS** — 161 passed / 9 skipped / 0 failed | Node L1 conformance |
| `go vet` / `go test` / `go build` | **exit 0** / **exit 0** / **exit 0** | Go 1.27.5; 8 packages with tests, all `ok` |
| `cargo test --locked` / `cargo build --release --locked` | **PASS** — 174 passed / 0 failed across 14 test binaries / **exit 0** | Rust 1.99.1; release build 1m 04s |
| `node --test scripts/release/test/*.test.mjs` | **PASS** — 37/37 | includes the signed-release fail-closed tests |

The hygiene failure is a **repository gate defect**, not a protocol or runtime defect. It is listed
as G-03 in §8 because it blocks a clean `npm run check` at the base and therefore blocks a clean
release-candidate walk.

The M4.2 evidence (`$HOME/obs/evidence/m42-audit-20261214/`) was generated at `a2d3d1d` on the
`0c904df` code tree. It is historical: do not use its test counts for `2566dbe`.

## 6. Known limitations at this base

Each row is a documented limitation, not a vulnerability by itself. An auditor should check that
the code and the public-beta notes say the same thing. Rows marked **changed** supersede the M4.2
limitation list.

### 6.1 Cryptography and identity

| ID | Limitation | Anchor |
|---|---|---|
| KL-01 | TLS is server-authenticated by default; mTLS is opt-in. Without mTLS the Ed25519 envelope chain is the identity proof. | `SECURITY.md:118-121` |
| KL-02 | TLS floor is 1.2 (QUIC is TLS 1.3). No FIPS/audited-crypto claim. | `docs/transport-v0.md:493-541` |
| KL-03 | Rust TLS uses rustls + RustCrypto, test/P2 grade; QUIC uses ring only under `--features quic`. | `SECURITY.md:132-134` |
| KL-04 | No online revocation distribution; trust is a static JSON file with revoked key/SAK lists. Node/Go revoke-rotation slices do not change the distribution model. | `SECURITY.md:114-137`; `docs/rik-revoke-rotation-20261214.md:262-273` |
| KL-05 | No KMS/HSM, no production key custody, no rotation drill. The release private key is a single owner-controlled file. | `docs/m4.4-release-key-20261214.md:3-14`; `docs/m4.1-release-security-20261214.md` §2.3 |
| KL-06 | Release signatures are DSSE Ed25519, not Sigstore/cosign, not SLSA Build L3, no transparency log/TSA. | `docs/m4.1-release-security-20261214.md` §7 |
| KL-07 | Rust QUIC is experimental, one stream, loopback only; no 0-RTT/migration/datagram; no cross-implementation throughput claim. | `docs/quic-mtls-20261214.md` §5 |

### 6.2 Protocol and admission

| ID | Limitation | Anchor |
|---|---|---|
| KL-08 | **Changed.** Envelope ≤256 KiB and body ≤64 KiB are now enforced before journal/spool. The 1 MiB lab/opt-in profile in `spec:266` is **not implemented**; the default hard cap is the only profile. | `limits.mjs`; `trust.go:373-385`; `trust.rs:449-478`; `spec/protocol-v0.md:264-270` |
| KL-09 | Address/field grammar (`to`, `topic`, `body_type`, `headers`, `ext`) is still not re-validated at transport admission beyond the legacy path; malformed values can be acked. | F-01b; `trust.mjs:342`; §7 N-03 |
| KL-10 | **New/contract drift.** Oversized envelope/body returns `E_PROTO`, while `spec/protocol-v0.md:267` requires `E_TOO_LARGE`. Clients must not key retry policy on the spec text until this is reconciled. | `limits.mjs:16`; `trust.go:379`; `trust.rs:458` |
| KL-11 | Replay cache is 24 h and capacity-bounded (10 000); eviction is lossy under sustained unique traffic. | `spec/protocol-v0.md:350-378`; `journal.mjs` |
| KL-12 | Retention/compaction can shrink the replay window; a record removed with its segment can be accepted again. | `docs/transport-v0.md:444-450`; `docs/journal-retention-20261213.md` |
| KL-13 | Dedup is `(origin_realm, msg_id)`, not per-sender; a same-realm actor that reuses an id is rejected as duplicate. | `journal.mjs`; `spec/protocol-v0.md:350-368` |
| KL-14 | Revocation/role/lease behavior is local; no distributed broker or split-brain test at base. | `docs/registry-grant-lease-20261213.md` |
| KL-15 | **Changed.** Rust has no revoke-rotation/receive parity; Node/Go implement it. A Rust peer in a mixed deployment can diverge on revocation timing. | `docs/rik-revoke-rotation-20261214.md:3-4,212,269` |

### 6.3 Local security / ACL

| ID | Limitation | Anchor |
|---|---|---|
| KL-16 | Node creates the Windows named pipe, then hardens it after `listen()`; a short pre-DACL window remains. | `docs/transport-v0.md:43-56`; `docs/pipe-acl-20261213.md` |
| KL-17 | **Changed.** Rust Windows named pipe now builds a protected, non-inherited DACL and verifies it live; the older "process default DACL" claims in `SECURITY.md:130` and `docs/transport-v0.md:427-430` are stale. The two-ACE desktop-user branch awaits a desktop session. | `pipe_acl_windows.rs`; `docs/transport-v0.md:43-56` |
| KL-18 | No at-rest encryption for journal/quota/registry/outbox; 0700/0600 + DACL is the only control. | `journal.mjs:330,481`; `SECURITY.md` |
| KL-19 | Existing state-directory permissions are not re-verified at startup; `mkdir` mode applies only on creation. | `journal.mjs:330`; ACL-05 |
| KL-20 | Unix-socket cleanup is best-effort; permissions are filesystem permissions. Rust Unix runtime is not verified on this host. | `docs/transport-v0.md:435-437,470-471` |
| KL-21 | Same OS user is inside the trust boundary; a hostile same-user process can read state/tokens. | P0 threat model RR1; `SECURITY.md` |

### 6.4 Availability / state / operations

| ID | Limitation | Anchor |
|---|---|---|
| KL-22 | Local quota is opt-in (`off` default); no distributed quota, no hard `E_QUOTA` queue/byte cap. | `docs/quota-rate-limit-20261213.md` |
| KL-23 | Quota lock is local `O_EXCL` + stale takeover; shared-volume semantics are not probed. Do not enable on SMB/NFS. | `quota.mjs`; `docs/quota-distributed-design-20261213.md` §5 |
| KL-24 | Journal retention is explicit; no background scheduler; maintenance assumes an exclusive writer. | `docs/journal-retention-20261213.md` |
| KL-25 | No backup/restore/DR service, no health/metrics endpoint, no disk watermark. The M5.2 drill is a local test/P2 tool, not a production DR claim. | `docs/m52b-cold-standby-drill-20261214.md:3-19`; `docs/m51-ops-ha-20261214.md` |
| KL-26 | No connection cap for TLS/WSS; QUIC resource limits are unmeasured (1/100/1000-connection matrix NOT_RUN). | `docs/quic-mtls-20261214.md` §5; F-12 |
| KL-27 | Rust server uses one thread per connection (256 KiB stack); 1000 connections reached about 1.0 GiB peak in the transport bench. | `docs/transport-v0.md:481-483` |
| KL-28 | Leader election/quorum/Redis/DB are explicit P0 non-goals for the HA slice; a second writer can corrupt state or replay. | `docs/m51-ops-ha-20261214.md:60` |
| KL-29 | Cold-standby restore is manual and single-host; RTO is a measurement, not an SLO; backup media is plaintext. | `docs/ops/cold-standby-restore-runbook-20261214.md` |

### 6.5 Release / supply chain

| ID | Limitation | Anchor |
|---|---|---|
| KL-30 | **Changed.** The release workflow no longer has an unsigned success path: missing secret, missing committed public key or invalid signature fails closed. Public key is committed; the GitHub `release` secret and the first signed tag run are pending. | `release.yml:105-135,237-290`; `scripts/release/policies/artifact-provenance.json:38-39,51`; `docs/m4.4-release-key-20261214.md` |
| KL-31 | The beta.1 release workflow ran successfully (run `49119908882`), but that run predates the M4.1/M4.4 provenance/signing steps; the current signed-release path has not executed on GitHub. | run `49119908882`; `docs/m4.4-signed-release-20261214.md:214` |
| KL-32 | The audit base `2566dbe` is local-only; public `master` is `2d0213c` (4 commits behind at preparation time). | §1; F-05 |
| KL-33 | GitHub Actions are pinned to mutable tags (`@v4`, `@v5`, `@stable`); no SHA pinning. | F-02 |
| KL-34 | Branch protection (7 required checks), secret scanning/push protection and Dependabot are enabled per owner remote verify; the unauthenticated API returns 401 for them. | owner remote verify 2026-12-14 02:35; `environments/release` API; F-04 (closed) |
| KL-35 | Go/Rust toolchains float on `stable` in parts of CI/release; no digest pinning. | `release.yml`; F-11 |
| KL-36 | SBOM is an inventory: licenses are `NOASSERTION`, Go checksums are comments, Rust relationships are lockfile-based. | `scripts/release/sbom.mjs`; F-11 |
| KL-37 | `rust/vendor/paste` is a local compatibility shim re-exporting `pastey`; provenance/review is documented but not independently attested. | `rust/vendor/paste/src/lib.rs`; `Cargo.lock` |
| KL-38 | No fuzzing/differential testing for the three parsers; conformance vectors are finite. | F-10 |
| KL-39 | The `release` environment reviewer is solo-owner self-review/bypassable (`can_admins_bypass:true`, `prevent_self_review:false`). | `environments` API; SUP-11 |
| KL-40 | The repository's own `npm run check` is red at base because `hygiene:check` finds user-profile-variable paths in a docs file. | D-09; `npm-check.log` |

## 7. Negative checklist

The question is always "what could go wrong, and what does the code actually do at `2566dbe`?".
`Observed` is a preparation-time reading, not an audit pass. `Open` marks a case the auditor must
reproduce independently.

| # | Negative question | Observed at base | Auditor action |
|---|---|---|---|
| N-01 | Can an unauthenticated peer send a message? | No: frame → hello → envelope chain; missing signature is `E_SIGNATURE`, unknown realm is `E_REALM_UNKNOWN`. | Reproduce with a synthetic trust store |
| N-02 | Can a valid SAK exceed the body/envelope limit? | No for size: `E_PROTO` at 65 537 B body / 262 145 B envelope, before journal/spool; **yes** for `to`/`topic`/`body_type` schema. | Boundary ±1, multibyte UTF-8, verify error code vs spec (D-02) |
| N-03 | Can malformed `to`/`topic`/`headers`/`body_type` be acked? | Attested gap: values are not schema-validated at admission. | Send each malformed field with a valid SAK; record ack state |
| N-04 | Can a replayed envelope be consumed twice after restart? | No per existing crash tests; dedup cache rebuilt from journal. | Restart between two sends; inspect journal |
| N-05 | Can a replayed envelope be accepted after retention deletes its segment? | Yes, documented when retention < TTL. | Delete a segment, replay an in-TTL envelope |
| N-06 | Can a forged SAK certificate be accepted? | No: RIK signature, subject, realm, validity, capability, self-signed check. | Forge each field; expect `E_SIGNATURE` |
| N-07 | Can `alg:none`/RSA/HMAC be accepted? | No: Ed25519 is enforced for cert and envelope signatures. | Substitute algorithm/key type |
| N-08 | Can TLS fall back to the system store or plaintext? | No per code/docs: pinned `--tls-ca`, no plaintext fallback. | Empty/wrong CA, wrong hostname, expired cert |
| N-09 | Can a client omit its certificate when `--tls-client-ca` is set? | No: `RequireAndVerifyClientCert` / `requestCert+rejectUnauthorized`. | Connect without a client cert to Node and Go |
| N-10 | Can QUIC skip mTLS when configured? | No per code/doc; 23/23 interop was not re-run at this base. | Re-run the QUIC mTLS matrix, both directions |
| N-11 | Can another local Windows user connect to the named pipe? | Node/Go protected DACL; Rust now protected and live-verified. Node has a short post-listen window; Rust two-ACE branch awaits desktop. | Read the live DACL as a second local user; race Node listen |
| N-12 | Is there a race between `listen()` and the Node DACL? | Yes, documented short window. | Instrument the window; verify fail-closed behavior |
| N-13 | Can a stale role holder send as the role? | Registry/lease/epoch/CAS + partial transport gate; concurrency not fully tested. | Two-writer/lease-expiry scenarios |
| N-14 | Can a policy-denied envelope be spooled? | No: policy gate runs before journal append; deny returns a rejected ack. | Deny with policy enforce, inspect journal |
| N-15 | Can `observe` silently act like `enforce` or vice versa? | Mode persisted in `policy-mode.json`; capability advertised only when enabled. | Toggle modes; compare decisions |
| N-16 | Can a cross-realm grant be forged or replayed? | Peer-grant verifier against pinned RIK; sticky revoke; dedupe in RIK wire. | Forge/replay signed bundle; expect reject |
| N-17 | Can quota state corruption turn into allow? | `E_UNAVAILABLE` fail-closed; lock timeout explicit. | Corrupt/truncate/lock the state; expect reject |
| N-18 | Can a quota rejection be silently dropped? | Explicit `E_RATE_LIMIT`/`E_UNAVAILABLE`; `retry_after_ms`. | Overrun; assert client sees the code |
| N-19 | Can a journal corruption be silently truncated? | Incomplete active tail truncated; malformed sealed segment fails closed. | Truncate tail / corrupt a sealed segment |
| N-20 | Can a release artifact be modified after signing? | Subject digests recomputed; checksums cover statement/signature. | Tamper subject, signature, checksum |
| N-21 | Can a public release be produced unsigned? | No success path in the workflow; missing secret/key/signature fails. | Run `release:test`; inspect `release.yml` |
| N-22 | Can a compromised action tag inject into the release? | Yes, tags are mutable; read-only token limits but does not prevent build tampering. | Confirm `uses:` inventory; decide risk |
| N-23 | Can a force-push/secret leak reach the public repo? | Owner-verified branch protection/secret scanning; unauthenticated API 401. | Authenticated settings snapshot |
| N-24 | Does the reviewed commit equal the public remote? | No: base is 4 commits ahead of `origin/master`; not public. | Decide the audit SHA in the engagement |
| N-25 | Is at-rest data encrypted? | No; plaintext under 0700/0600 + DACL. | Inspect a state dir and a backup copy |
| N-26 | Is there online revocation/KMS? | No; static trust + offline bundles; Rust lacks revoke rotation. | Revoke a SAK/RIK; measure propagation |
| N-27 | Can a malicious body trigger automatic action? | No auto-exec in this repository; protocol treats body as data. | Confirm no consumer acts on body |
| N-28 | Is there fuzzing/differential testing for the three parsers? | No fuzz target; finite conformance vectors. | Run a cross-language differential corpus |
| N-29 | Does the size rejection leak body content or create a journal entry? | Error carries lengths only; journal size unchanged per tests. | Inspect error text and state dir |
| N-30 | Does the size rejection return the frozen `E_TOO_LARGE`? | No: `E_PROTO` in all three implementations. | Record as conformance finding (D-02) |
| N-31 | Is the Rust named-pipe DACL protected and non-inherited at runtime? | Yes per code and live read-back; desktop two-ACE branch not exercised here. | Inspect the live DACL from a desktop session |
| N-32 | Does a signed release fail closed locally with a missing/wrong key? | Yes: `release:test` 37/37 at base. | Re-run; then require the first GitHub signed tag run |
| N-33 | Does the signed release path work end-to-end on GitHub? | **Not executed**; secret and tag run pending. | Owner runs it before the engagement or explicitly defers |
| N-34 | Can a cold-standby restore accept a corrupted/inconsistent backup? | Drill is test/P2; negative cases are documented, not live-proven. | Run the drill's negative matrix |
| N-35 | Do the three implementations agree on admission order and error codes? | Mostly, but size error code and Rust revoke parity diverge. | Differential tests across Node/Go/Rust |
| N-36 | Does the repository's own gate pass at the audit base? | No: `hygiene:check` fails on `docs/m52b...` paths. | Record as G-03; do not treat as a code pass |

## 8. P0 / P1 gates

Severity here is the owner's **public-beta readiness** ranking, not a CVSS score:

- **P0** — blocks any public release/artifact publication or blocks a reproducible engagement.
- **P1** — must be fixed, or explicitly accepted in writing, before the audit starts.
- **P2** — hardening/assurance/documentation; can be deferred with a rationale.

| Rank | ID | Status at base | Risk | Evidence | Owner action |
|---|---|---|---|---|---|
| **P0** | G-01 | OPEN | The current signed-release path has never executed on GitHub; the `release` secret is not confirmed set. A public artifact gate that has never run is not demonstrated. | `docs/m4.4-signed-release-20261214.md:214`; `release.yml`; §5 D-04 | Set `RELEASE_PROVENANCE_KEY`, run the workflow on a real tag, record run URL/artifacts |
| **P0** | G-02 | OPEN | The audit base is local-only (4 commits ahead of public `2d0213c`); a report against `2566dbe` is not reproducible from the public repository. | §1; local `rev-list` = `0 4`; F-05 | Name the audit SHA; publish after the audit, or audit `2d0213c` and re-scope |
| **P1** | F-01b | OPEN | `to`/`topic`/`body_type`/`headers`/`ext` are not schema-validated at admission; a valid SAK can get malformed envelopes acked. | §5 D-01; N-03 | Fix before audit or accept as a scoped known gap |
| **P1** | F-02 | OPEN | Actions are tag-pinned; a moved tag can tamper the signed release. | `uses:` inventory; SUP-05 | SHA-pin all actions; enable Dependabot for actions |
| **P1** | F-06 | OPEN | Plaintext at rest; retention can re-open the replay window. | `journal.mjs`; `docs/transport-v0.md:444-450` | Disclose; enforce retention ≥ max TTL or document the exception |
| **P1** | F-07 | **NARROWED** | Node pre-DACL window remains; Rust Windows pipe is fixed; Rust Unix not verified. | §5 D-03; `SECURITY.md:130` stale | Document the Node window; decide the Rust Unix support matrix |
| **P1** | F-08 | OPEN | No online revocation/KMS/rotation drill; Rust lacks revoke rotation. | `docs/rik-revoke-rotation-20261214.md:262-273` | Document manual procedure + latency; tabletop drill |
| **P1** | G-03 | OPEN | `npm run check` is red at base due to `hygiene:check` on `docs/m52b...:63,64,118`. | D-09; `npm-check.log` | Fix the doc paths or the gate policy before a release-candidate walk |
| **P2** | F-01c | OPEN | Size rejection code is `E_PROTO`, spec says `E_TOO_LARGE`. | §5 D-02 | Align spec or implementations; add a conformance test |
| **P2** | F-09 | OPEN | Security prose drift: Rust TLS/DACL claims in `SECURITY.md` and `transport-v0.md` §12 contradict the code and §0 of the same file. | D-10 | Update docs before the audit; add a doc-consistency check |
| **P2** | F-10 | OPEN | No fuzzing/differential testing for three parsers. | `packages/core/conformance/` | Add fuzz targets and a differential corpus |
| **P2** | F-11 | OPEN | Toolchains/SBOM limits. | `release.yml`; `sbom.mjs` | Pin release-path toolchains; document SBOM limits |
| **P2** | F-12 | OPEN | QUIC resource limits unmeasured. | `docs/quic-mtls-20261214.md` §5 | Matrix or de-scope QUIC |
| **P2** | G-04 | OPEN | Cold standby/HA are local P2 slices; no live DR/HA claim; backup is plaintext. | D-08; `docs/m51-ops-ha-20261214.md:60` | Keep out of the beta support matrix; disclose |
| **P2** | G-05 | OPEN | Rust revoke-rotation parity. | D-06 | Declare the Rust support matrix or implement |

Closed at base: F-03 (unsigned release path removed; key committed), F-04 (repository settings
owner-verified). F-05 is **not** closed; it is G-02. F-01's size half is closed; its schema half is
F-01b.

**No open code P0 is claimed.** The two P0s are a release/process gate and an engagement/reproducibility
gate. The owner must either close them or record a written, time-boxed acceptance before kickoff.

## 9. Schedule, deliverables and rules of engagement

### 9.1 Assumptions

- One lead auditor plus one crypto/transport reviewer for the deep week; 15-20 person-days total.
- Four calendar weeks from kickoff to final report, with a draft at the end of week 3.
- Read-only repository access, a clean worktree at the agreed SHA, synthetic fixtures only.
- The owner answers scope questions within one business day; no production access is provided.

### 9.2 Proposed schedule

| Phase | When | Activities | Output |
|---|---|---|---|
| P0 Kickoff | Day 0 (0.5 d) | Confirm SHA, scope, rules, contacts, evidence hashes; re-run the gate matrix; authenticated GitHub snapshot | Kickoff note, confirmed scope |
| P1 Design review | Week 1 (3 d) | Protocol/JCS/signature coverage/validation order; threat model; known-limitation reconciliation | Design findings, updated threat notes |
| P2 Implementation | Weeks 2-3 (7 d) | Node/Go/Rust admission, TLS/QUIC, ACL, policy/RIK, quota, journal; negative checklist; differential tests | Finding log with reproductions |
| P3 Release/supply chain | Week 3 (2 d) | SBOM/checksums/provenance/signing, action pinning, settings evidence, dependency policy | Release/supply-chain findings |
| P4 Report | Week 4 (3 d) | Draft, owner response, retest of fixes, final report, evidence bundle | Final report + retest memo |

The schedule is a proposal, not a commitment; the engagement letter sets the dates.

### 9.3 Deliverables

| ID | Deliverable | Acceptance |
|---|---|---|
| D0 | Kickoff note: SHA, scope, access, contacts, evidence root, hash manifest | Signed/acknowledged by owner |
| D1 | Design-review memo | Every §3.2 domain has an initial conclusion or a question |
| D2 | Finding log (daily/weekly) | Each finding has ID, severity, affected SHA, reproduction, impact, fix/accept proposal |
| D3 | Draft report | All checklist rows concluded or `NOT_VERIFIED`/`OOS` with rationale |
| D4 | Final report | P0/P1 findings have reproductions and fix/accept decisions; no live-system dependency |
| D5 | Retest memo | Each fixed finding retested at the named commit; residual risks listed |
| D6 | Evidence bundle | Logs, fixtures, hashes and `SHA256SUMS`; reproducible from the named SHA |

### 9.4 Report format

Per finding: `ID | severity (P0/P1/P2 or CVSS) | affected commit/component | preconditions |
reproduction | observed vs expected | impact | fix/accept recommendation | retest status`.
Also deliver: scope/limitations of the audit, a non-findings list for checklist rows that passed,
and a statement that the report covers only the named SHA and scope.

### 9.5 Rules of engagement

```text
access:      read-only repository copy / clean worktree; no write credentials
environment: loopback only; synthetic keys and fixtures; temporary state dirs
prohibited:  production, live mailbox/DSH state, real credentials, public targets,
             volumetric/destructive DoS, social engineering, push/tag/publish
data:        no exfiltration of owner data; evidence stays in the agreed root;
             secrets are never pasted into reports or chat
disclosure:  private report first; no public issue; 90-day coordinated target
contact:     owner only through the engagement channel; no third-party outreach
```

`SECURITY.md` provides the good-faith research boundary; this package does not authorize testing
against any live system.

### 9.6 Owner decisions required before kickoff

1. **Audit SHA**: `2566dbe` (current local base) vs public `2d0213c` vs a later published commit.
2. Fix F-01b before the audit, or scope it as an accepted known gap.
3. Fix F-02 (SHA-pin actions) before the audit, or accept the supply-chain risk in writing.
4. Rust support matrix: Windows pipe (now implemented), Unix runtime, QUIC, revoke-rotation parity.
5. QUIC in the public-beta support matrix? If yes, close F-12 first.
6. Signed release: set the `release` secret and run the first signed tag workflow (G-01).
7. Provide an authenticated GitHub settings snapshot for branch protection, secret scanning,
   Dependabot and the release environment (SUP-06/07/11).
8. Accept or reject residuals RR1, RR2, RR11, RR12, RR13, RR14, RR15 in the threat model.
9. Engagement letter, NDA (if any), point of contact, evidence retention period.
10. Decide whether G-03 (hygiene gate) is fixed before the engagement or recorded as a known gate
    defect.

### 9.7 Exit criteria

- Every checklist row has a conclusion or an explicit `NOT_VERIFIED`/`OOS` rationale.
- Every P0/P1 finding has reproduction steps and a fix/acceptance decision.
- No finding relies on a live system or production data.
- The final report states its own limits and the exact reviewed SHA.
- The evidence bundle verifies against its `SHA256SUMS` and the named commit.

## 10. Package manifest and verification

The repository files in this package are:

| File | Role |
|---|---|
| `docs/audit/third-party-audit-package-20261214.md` | this executable entry point |
| `docs/audit/audit-scope-20261214.md` | detailed scope/evidence/logistics (base `0c904df`) |
| `docs/audit/threat-model-update-20261214.md` | STRIDE delta and residual register (base `0c904df`) |
| `docs/audit/security-audit-checklist-20261214.md` | eight-domain checklist (base `0c904df`) |
| `docs/audit/self-audit-findings-20261214.md` | negative checklist and findings (base `0c904df`) |
| `docs/audit/known-limitations-20261214.md` | consolidated limitations (base `0c904df`) |
| `docs/m4.4-signed-release-20261214.md` | signing gate design and residual |
| `docs/m4.4-release-key-20261214.md` | key provisioning and custody |
| `docs/rik-revoke-rotation-20261214.md` | revocation/rotation slice |
| `docs/m52b-cold-standby-drill-20261214.md` | cold standby drill (also the source of G-03) |
| `docs/ops/cold-standby-restore-runbook-20261214.md` | restore runbook |

The evidence root contains `SHA256SUMS`, `MANIFEST.md`, `VERIFY.ps1`, the gate logs, the exit-code
record and the public-state/evidence inventory. The manifest records the repository commit that
contains this file; the `SHA256SUMS` file is authoritative for file integrity.

Verification (PowerShell 7):

```powershell
$pkg = "$HOME/obs/evidence/m45-audit-package-20261214"
Get-Content "$pkg\MANIFEST.md"
Get-Content "$pkg\SHA256SUMS"
& "$pkg\VERIFY.ps1"            # exits 0 only if every hash matches
git -C <worktree> rev-parse HEAD
git -C <worktree> status --short
```

A hash mismatch, a dirty worktree or a commit other than the one in `MANIFEST.md` invalidates the
package for engagement use; regenerate the evidence from the correct commit instead of editing the
hashes.

## 11. Explicit non-claims

- No third party has audited this project; this package is preparation only.
- No auditor has been engaged or contacted; no NDA, SOW or engagement letter exists as of this file.
- No public release, npm publish, tag, push or public-setting change was made by this package.
- The package does not assert SLSA Build L3, FIPS, production cryptography, online revocation,
  KMS/HSM, at-rest encryption, HA or DR readiness.
- It does not assert that the three implementations are behaviorally identical beyond the
  conformance suite.
- It does not authorize testing against any live system, mailbox, DSH state or production data.
- It does not replace the owner's residual-risk acceptance or the signed engagement letter.
