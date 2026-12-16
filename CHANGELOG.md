# Changelog

All notable changes to `mail-fabric` are recorded here. The package/release
version is independent of the frozen protocol version (`mf/1.0.0`, wire
`mf/0`); see [`docs/versioning-policy.md`](docs/versioning-policy.md).

## [0.1.0-beta.2] — 2026-12-16 (release candidate; not tagged, pushed or published)

Prepared from `master` `e4076292601f64d1ccc9cacb7e4fe9ea8ef7033a` in the
independent worktree `release/beta-2-20261216` (branch `release/beta-2-20261216`).
The frozen `spec/` tree and protocol/wire versions are unchanged. The tag and
release publication are deliberately **not** performed by this candidate; see
[`docs/releases/v0.1.0-beta.2.md`](docs/releases/v0.1.0-beta.2.md) and
[`docs/releases/v0.1.0-beta.2-tag-signing-plan.md`](docs/releases/v0.1.0-beta.2-tag-signing-plan.md).

### Added

- **Client inbound API v0 (Node, additive local slice).** `mf-broker client-*`
  and `src/transport/client-inbound.mjs` provide `peers`, `receive-claim`,
  `ack-complete`/`ack`, `release` and lease expiry/redelivery handling under an
  explicit local state directory, with explicit peer/role mapping and no
  presence or session fabrication. The API is local and additive: it does not
  change the frozen wire protocol or open a network socket. Go/Rust are
  `NOT_IMPLEMENTED`; the DSH seam alignment/fixtures remain pending (slice
  `d5fd717`, seam alignment `e407629`; `docs/client-inbound-api-20261216.md`).
- **RIK issuer/import and wire slices.** Node/Rust issuer signing plus offline
  `mf-rik-bundle/1` import (Node/Rust parity), and Node/Go wire observe
  receiver with announce sidecar, strict dedup and sync-sidecar handling,
  Node/Go online revoke propagation and RIK rotation/keyring
  (`docs/rik-issuer-import-20261214.md`, `docs/rik-wire-observe-20261214.md`,
  `docs/rik-revoke-rotation-20261214.md`).
- **RIK key-provider / Windows DPAPI.** Node key-provider seam with
  `plaintext` (default) and Windows DPAPI CurrentUser read path; Rust and Go
  parity with real Windows CurrentUser tests and Node/Rust/Go blob interop
  (`docs/m14-key-provider-dpapi-20261214.md`,
  `docs/m14-key-provider-dpapi-parity-20261215.md`; `5d28adf`).
- **Quota and grant quota.** Rust local five-dimension `mf-quota` parity
  (`docs/quota-rust-20261214.md`); per-grant Shape A quota bound to the local
  role lease/fence in Node/Go/Rust; same-host Shape B shared shards in
  Node/Go; shared-volume capability probe, owner-ruled deployment-scope gate,
  static partition fallback (Shape D) and a second-host VM probe path
  (`docs/grant-quota-20261214.md`, `docs/m23-shared-shard-20261214.md`,
  `docs/m24-volume-probe-partition-20261214.md`; `7791354`, `1596c3b`,
  `0978999`).
- **M2.4 VM probe tooling.** QEMU TCG + Alpine Linux lightweight second-host
  probe plan/scripts and the VM runner/runbook; the real probe executed on
  2026-12-15 with verdict `PASS` (`scripts/ops/m24-qemu-vm.mjs`,
  `scripts/ops/m24-vm-probe.mjs`, `docs/ops/m24-qemu-alpine-vm-probe-20261215.md`;
  `e907455`, `5e7ff44`).
- **Release security tooling.** Mandatory fail-closed signed provenance
  (DSSE Ed25519) for release artifacts, committed release public key and
  pinned key id, release key generator, expiry-bound dependency audit policy,
  OSV/govulncheck dependency gates, and the signed-release dry-run record
  (`docs/m4.1-release-security-20261214.md`,
  `docs/m4.4-signed-release-20261214.md`,
  `docs/m4.4-release-key-20261214.md`,
  `docs/m4.6-signed-release-dryrun-20261214.md`).
- **Operations and HA documentation/tooling.** Journal-retention read-only
  dry-run preflight (`scripts/ops/journal-retention-dryrun.mjs`), cold-standby
  restore drill (`scripts/ops/cold-standby-drill.mjs`), HA boundary and
  metrics/SLO/capacity documents (`docs/m51-ops-ha-20261214.md`,
  `docs/m52b-cold-standby-drill-20261214.md`, `docs/ops/*`).
- **Audit and integration documentation.** DSH × Mail-Fabric boundary ADR and
  integration decisions, max-hardening roadmap, third-party audit package,
  threat-model update, self-audit findings and consolidated known limitations
  (`docs/integration-boundary-20261213.md`,
  `docs/integration-decisions-20261213.md`,
  `docs/max-hardening-roadmap-20261213.md`, `docs/audit/*`).
- **Win-A isolated test harness and QUIC bench tooling.** Isolated broker and
  signer harness (`scripts/win-a-test/*`), Go/Rust QUIC bench clients and the
  4-sample matrix record (`docs/quic-bench-20261214.md`).

### Changed

- **Version surfaces.** All package/implementation version surfaces moved to
  `0.1.0-beta.2`; `verify-version.mjs` now also checks the Node `mf-rik` CLI
  version (13 surfaces total).
- **QUIC mTLS.** Go `quic-go` and Rust `quinn` QUIC servers now verify
  client certificates against a caller-pinned client CA, with Go↔Rust
  valid/no-cert/unknown-CA/expired/self-signed coverage
  (`docs/quic-mtls-20261214.md`).
- **Transport admission limits.** Node, Go and Rust reject envelopes over
  262144 transmitted bytes and bodies over 65536 UTF-8 bytes before signature
  checks or journal/spool writes; frame codec limits are unchanged.
- **mTLS client configuration ordering.** A half client certificate/key pair is
  rejected with `E_TLS_CONFIG` before dialing, preventing spurious handshake
  EOF attribution (`docs/mtls-flake-20261214.md`).
- **Release tag resolution.** The release workflow rebuilds the tag ref from
  `origin` before verification on both tag-push and `workflow_dispatch` paths
  (`docs/release-tag-resolve-fix-20261213.md`; `f9cffa5`).
- **Docs hygiene.** Private paths sanitized in tracked docs/tests; the hygiene
  check keeps its allow/deny rules (`scripts/check-oss-hygiene.mjs`).

### Fixed

- Shared grant-quota lock timeout honors the configured shared timeout unless
  a flag overrides it; journal-retention fixture anchored inside the replay
  TTL; DPAPI interop test skipped on non-Windows hosts; freeze/dependency
  hygiene follow-ups.
- Version gate no longer misses the Node RIK CLI version string.

### Security

- Signed artifact provenance is mandatory and fail-closed: a missing
  `RELEASE_PROVENANCE_KEY`, missing committed public key, key-id mismatch or
  invalid DSSE signature fails the release workflow; the private key is never
  stored in the repository or an artifact.
- Dependency audit policy requires expiry-bound allowlist entries; npm has
  zero tolerance; unknown-severity advisories block unless explicitly
  allowlisted. The release workflow remains record-only for publication (no
  push/tag/publish/visibility change).
- Envelope/body admission limits are enforced at transport admission in all
  three implementations.

### Not released

- `0.1.0-beta.2` is a **release candidate** only. No `v0.1.0-beta.2` tag was
  created, nothing was pushed or published, and `v0.1.0-beta.1` was not
  modified. Tag/signing/publication remain owner actions after the release
  gate and remote CI are green.

## [0.1.0-beta.1] — 2026-12-13

First public beta, tag `v0.1.0-beta.1` (published to the public repository).

- Node, Go and Rust implementations of the frozen protocol.
- Journal retention/rotation/compaction, mTLS, Windows named-pipe ACL,
  policy/1, registry/grant/lease, cross-realm RIK verification, quota, and
  Go/Rust QUIC (optional). Node QUIC deliberately absent.
- Local quota rate limiting wired into Node/Go transport seams; offline RIK
  import/export via `mf-rik`.
- Public repository CI, branch protection, secret scanning, Dependabot and a
  tag-driven release workflow.
- See [`docs/releases/v0.1.0-beta.1.md`](docs/releases/v0.1.0-beta.1.md).

## [0.1.0-alpha.2] — 2026-12-13

Internal alpha (local tag only, not pushed or published).

- Journal retention/rotation/compaction, mTLS, Windows named-pipe DACL
  hardening, Go/Rust QUIC (opt-in), Node QUIC removed after supply-chain review.
- Policy/1 observe/enforce, registry/grant/lease, cross-realm RIK verification,
  Rust offline `mf-rik` bundle CLI, local quota/rate limiting in Node/Go.
- Default CI without optional native QUIC dependencies; optional QUIC workflow.
- See [`docs/releases/v0.1.0-alpha.2.md`](docs/releases/v0.1.0-alpha.2.md).

## [0.1.0-alpha.1] — 2026-12-12

Initial internal alpha (local tag only, not pushed or published): frozen
`mf/1.0.0` protocol, language-neutral conformance harness, Node/Go/Rust
implementations, loopback/TLS/WSS/named-pipe transports, durable delivery
state, and the read-only DSH v1 migration adapter. See
[`docs/releases/v0.1.0-alpha.1.md`](docs/releases/v0.1.0-alpha.1.md).
