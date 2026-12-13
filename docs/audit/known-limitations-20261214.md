# Known limitations — M4.2 pre-public-beta

> **M4.5 note (2026-12-14):** this list was prepared at base `0c904df`. The current audit base is
> `2566dbe`; read
> [third-party-audit-package-20261214.md](./third-party-audit-package-20261214.md) §5 and §6 for the
> current limitation list. KL-08 (size admission), KL-15/17 (Rust pipe DACL), KL-26/KL-30 (release
> key) and KL-28 (audit base) changed.

Date: 2026-12-14. Base: `0c904df0e687c584c8ad52d74d2cbbec9d3b7707`.
Status: **disclosure input**, not an audit result and not a vulnerability list. Each item is a documented
limitation of the current implementation or release process; an auditor should confirm that the code
and the public-beta notes state the same thing.

## 1. Cryptography and identity

| ID | Limitation | Anchor | Public-beta position |
|---|---|---|---|
| KL-01 | TLS is server-authenticated by default; mTLS is opt-in. Without mTLS the envelope Ed25519 chain is the client identity proof. | `SECURITY.md:118-122`; `docs/transport-v0.md:493-522` | disclose; recommend mTLS for cross-host |
| KL-02 | TLS floor is 1.2; only QUIC is TLS 1.3. No FIPS/audited-crypto claim. | `docs/transport-v0.md:503-504`; Rust rustls docs | disclose; no FIPS claim |
| KL-03 | Rust TLS/WSS uses rustls + RustCrypto in test/P2 grade; QUIC uses ring only under `--features quic`. | `SECURITY.md:127-133`; `docs/rust-quic-supply-chain-review-20261213.md` | disclose; QUIC opt-in |
| KL-04 | No online revocation distribution; trust is a static JSON file with revoked key/SAK lists. | `SECURITY.md:114-137`; `docs/transport-v0.md:424-492` | disclose; manual revocation latency |
| KL-05 | No KMS/HSM, no production key custody, no rotation drill. Test keys only. | `docs/m4.1-release-security` §2.3, §7 | owner action before public release signing |
| KL-06 | Release signatures are DSSE Ed25519, not Sigstore/cosign, not SLSA Build L3, no transparency log/TSA. | `docs/m4.1-release-security` §7 | disclose; do not claim L3 |
| KL-07 | Rust QUIC is experimental, one stream, loopback only; no 0-RTT/migration/datagram; no Rust/cross-impl throughput claim. | `docs/quic-mtls-20261214.md` §5 | keep out of support matrix or label experimental |

## 2. Protocol and admission

| ID | Limitation | Anchor | Public-beta position |
|---|---|---|---|
| KL-08 | Envelope schema/size rules (envelope ≤256 KiB, body ≤64 KiB, headers ≤4 KiB, ext ≤1 KiB, `to`/`topic`/`headers`/`body_type`) are not enforced at transport admission in any implementation. | `spec/protocol-v0.md:210-270`; F-01 in [self-audit-findings](./self-audit-findings-20261214.md) | **fix before audit or declare a known gap** |
| KL-09 | Address grammar/normalization is tested at L1/L2; transport admission does not re-validate `from.id`/`to` beyond non-empty fields. | `spec/protocol-v0.md:92-126`; F-01 | fix with KL-08 |
| KL-10 | Replay cache is 24 h and capacity-bounded (10 000); eviction is lossy under sustained unique traffic. | `spec/protocol-v0.md:350-378`; `journal.mjs` | disclose; monitor capacity |
| KL-11 | Retention/compaction can shrink the replay window; a record removed with its segment can be accepted again. | `docs/transport-v0.md:445-455`; `docs/journal-retention-20261213.md` | operator invariant: retention ≥ max envelope TTL, or disclose |
| KL-12 | Dedup is `(origin_realm, msg_id)`, not per-sender; a same-realm actor that reuses an id is rejected as duplicate. | `journal.mjs`; `spec/protocol-v0.md:350-368` | realm-internal cooperation assumption |
| KL-13 | Revocation/role/lease behavior is local; no distributed broker or split-brain test at base. | `docs/registry-grant-lease-20261213.md` | local-only support claim |

## 3. Local security / ACL

| ID | Limitation | Anchor | Public-beta position |
|---|---|---|---|
| KL-14 | Node creates the Windows named pipe with the process default DACL, then hardens it after `listen()`; a short pre-DACL window remains. | `docs/transport-v0.md:426-432`; `pipe-acl.mjs` | disclose; test/local transport |
| KL-15 | Rust Windows named pipe keeps the process default DACL; ACL hardening is `NOT_IMPLEMENTED`. | `docs/transport-v0.md:427-429`; `SECURITY.md:127-131` | refuse Rust pipe in hardened profile or implement |
| KL-16 | No at-rest encryption for journal/quota/registry/outbox; 0700/0600 + DACL is the only control. | `journal.mjs:330,481`; `SECURITY.md` | disclose; same-user/admin residual |
| KL-17 | Existing state-directory permissions are not verified at startup; `mkdir` mode applies only on creation. | `journal.mjs:330`; ACL-05 | add a startup mode check or document operator duty |
| KL-18 | Unix-socket cleanup is best-effort; permissions are filesystem permissions. | `docs/transport-v0.md:432-435` | disclose |
| KL-19 | Same OS user is inside the trust boundary; a hostile same-user process can read state/tokens. | P0 threat model RR1; `SECURITY.md` | accepted residual for public beta |

## 4. Availability / state

| ID | Limitation | Anchor | Public-beta position |
|---|---|---|---|
| KL-20 | Local quota is opt-in (`off` default); no distributed quota, no hard `E_QUOTA` queue/byte cap. | `docs/quota-rate-limit-20261213.md`; `docs/max-hardening-roadmap` M2.4 | disclose; no DoS guarantee |
| KL-21 | Quota lock is local O_EXCL + stale takeover; shared-volume semantics are not probed. | `quota.mjs`; `docs/quota-distributed-design` §5 | do not enable on SMB/NFS |
| KL-22 | Journal retention is explicit; no background scheduler; maintenance assumes an exclusive writer. | `docs/journal-retention-20261213.md` | operator runbook required |
| KL-23 | No backup/restore/DR drill, no health/metrics endpoint, no disk watermark. | `docs/max-hardening-roadmap` M5 | disclose; not production-ready |
| KL-24 | No connection cap for TLS/WSS; QUIC resource limits are unmeasured (1/100/1000 connections NOT_RUN). | `docs/quic-mtls-20261214.md` §5; F-12 | local-only; no DoS claim |
| KL-25 | Rust server uses one thread per connection (256 KiB stack); 1000 connections reached ~1.0 GiB peak in the transport bench. | `docs/transport-v0.md:470-480` | disclose; local-only |

## 5. Release / supply chain

| ID | Limitation | Anchor | Public-beta position |
|---|---|---|---|
| KL-26 | **CLOSED IN CODE (2026-12-14):** the release workflow no longer has an unsigned success path. It requires `RELEASE_PROVENANCE_KEY`, a committed public key and a valid signature; missing/unsigned fails closed. | `03daf60`; `release.yml:105-135,237-290`; `docs/m4.4-signed-release-20261214.md`; F-03 | owner must commit the public key and set the `release` secret; first signed tag run pending |
| KL-27 | The beta.1 release workflow ran successfully, but that run predates the M4.1/M4.4 provenance/signing steps; the current signed-release path has not executed on GitHub. | run `49119908882`; `docs/m4.4-signed-release` §6 | run the current workflow on a real tag before public release |
| KL-28 | The audit base `0c904df` is local-only; public `master` is `e32479a` (16 local commits ahead, intentionally unpushed at preparation time). | F-05; public refs API | name the audit SHA and publish it after the audit |
| KL-29 | GitHub Actions are pinned to mutable tags (`@v4`, `@v5`, `@stable`); no SHA pinning. | F-02 | P1 fix before public |
| KL-30 | Branch protection (7 required checks), secret scanning/push protection and Dependabot are enabled per owner remote verify; the unauthenticated API returns 401 for them. | owner remote verify 2026-12-14 02:35; `environments/release` API; F-04 (closed) | re-verify with an authenticated token and archive |
| KL-31 | Go/Rust toolchains float on `stable` in parts of CI/release; no digest pinning. | `release.yml:294-296`; F-11 | pin on release path |
| KL-32 | SBOM is an inventory: licenses are `NOASSERTION`, Go checksums are comments, Rust relationships are lockfile-based. | `scripts/release/sbom.mjs` header; F-11 | disclose; not a legal review |
| KL-33 | `rust/vendor/paste` is a local compatibility shim re-exporting `pastey`; provenance/review is documented but not independently attested. | `rust/vendor/paste/src/lib.rs`; `Cargo.lock` | include in audit scope |
| KL-34 | No fuzzing/differential testing for the three parsers; conformance vectors are finite. | F-10 | assurance gap; add fuzz corpus |
| KL-35 | Public repository settings (branch protection, secret scanning, Dependabot) are owner-verified only because the unauthenticated API is 401; the audit needs an authenticated snapshot. | `$HOME/obs/evidence/m42-audit-20261214/public-state/` | capture authenticated API JSON in the engagement |
| KL-36 | The `release` environment reviewer is solo-owner self-review/bypassable (`can_admins_bypass:true`, `prevent_self_review:false`). | `environments` API; SUP-11 | acceptable only if the owner explicitly accepts it for the solo phase |

## 6. What is explicitly not claimed

- No production deployment, hosted service, SLA, multi-tenant isolation or public network exposure.
- No audit, certification, FIPS validation or "secure by design" claim.
- No E2E encryption, no at-rest encryption, no online revocation, no KMS/HSM.
- No mobile client, no relay/hub, no federation beyond the local RIK/grant path at base.
- No DSH product security, no live mailbox/role state, no `owner.json`/DPAPI/credentials access.
- No claim that the three implementations are behaviorally identical beyond the conformance suite.

## 7. Review cadence

These limitations must be re-checked when any of the following changes:

1. a new release tag or public visibility change;
2. `spec/` or transport admission code;
3. TLS/mTLS/QUIC configuration or dependency versions;
4. policy/RIK/quota/journal state formats;
5. GitHub Actions, release workflow, branch protection or secret scanning;
6. any new platform in the support matrix (Rust Windows pipe, QUIC, Unix runtime).

Owner: mail-fabric release owner. Last reviewed: 2026-12-14. Next review: before public beta.
