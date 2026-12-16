# Docs index

This is a navigation index only. Files are **not moved** here, because some
frozen P0/P1 paths and scripts still reference their current locations.

## Current architecture & strategy

| Document | Purpose |
|---|---|
| [architecture-boundary-20261211.md](./architecture-boundary-20261211.md) | Core vs DSH adapter boundary and hard rules |
| [integration-boundary-20261213.md](./integration-boundary-20261213.md) | DSH × Mail-Fabric integration ADR (A/B/C, truth sources, identity, phases, failure modes) |
| [integration-decisions-20261213.md](./integration-decisions-20261213.md) | Accepted Q1–Q6 addendum: realm/SAK/direction/inbound/role/state decisions and bridge defaults |
| [scenario-dsh-opencode-canary-20261214.md](./scenario-dsh-opencode-canary-20261214.md) | Scenario: DSH x OpenCode cross-runtime dispatch as a Mail-Fabric case; dry-run PoC steps and acceptance criteria (design only) |
| [max-hardening-roadmap-20261213.md](./max-hardening-roadmap-20261213.md) | M1–M5 maximal hardening roadmap: worktrees, dependencies, risks, acceptance, rollback |
| [repository-strategy-20261211.md](./repository-strategy-20261211.md) | Independent monorepo target and layout |
| [open-source-plan-20261211.md](./open-source-plan-20261211.md) | M0–M5 open-source readiness plan |
| [roadmap-20261212.md](./roadmap-20261212.md) | Current roadmap and next slices |
| [versioning-policy.md](./versioning-policy.md) | Package vs protocol versioning, tags and release gate |
| [release-engineering-20261213.md](./release-engineering-20261213.md) | Release workflow, SBOM, checksums, dependency/secret scanning, evidence |
| [m4.1-release-security-20261214.md](./m4.1-release-security-20261214.md) | M4.1 release/security slice: in-toto/SLSA provenance + DSSE signing policy, expiry-bound dependency audit policy, negative tests |
| [dependency-triage-20261213.md](./dependency-triage-20261213.md) | Go/Rust/npm advisory triage: upgrades, reachability, residual rationale |
| [branch-protection.md](./branch-protection.md) | Required checks and GitHub branch-protection plan (owner-applied) |
| [naming-decision-20261211.md](./naming-decision-20261211.md) | Naming policy and not-selected candidates |
| [m4-name-availability-20261212.md](./m4-name-availability-20261212.md) | Report-only name availability checks |

## Audit preparation (M4.2 → M4.5, pre-public-beta)

| Document | Purpose |
|---|---|
| [audit/third-party-audit-package-20261214.md](./audit/third-party-audit-package-20261214.md) | **M4.5 executable package** (base `2566dbe`): scope, trust boundaries, evidence index, limitations, negative checklist, P0/P1, schedule/deliverables |
| [audit/README.md](./audit/README.md) | Audit package status, base commit, evidence rules, non-claims |
| [audit/audit-scope-20261214.md](./audit/audit-scope-20261214.md) | Third-party scope, trust boundaries, evidence index, logistics |
| [audit/threat-model-update-20261214.md](./audit/threat-model-update-20261214.md) | STRIDE delta against the P0 model for the current code |
| [audit/security-audit-checklist-20261214.md](./audit/security-audit-checklist-20261214.md) | 8-domain auditor checklist with code/spec/test anchors |
| [audit/self-audit-findings-20261214.md](./audit/self-audit-findings-20261214.md) | Negative checklist, findings, P0/P1 ranking, known limitations |
| [audit/known-limitations-20261214.md](./audit/known-limitations-20261214.md) | Consolidated known limitations and explicit non-claims for beta disclosure |

## Releases

| Document | Purpose |
|---|---|
| [releases/v0.1.0-alpha.1.md](./releases/v0.1.0-alpha.1.md) | Internal alpha release notes: protocol, transports, gaps, verification |
| [releases/v0.1.0-alpha.2.md](./releases/v0.1.0-alpha.2.md) | Internal alpha.2 release notes: security/transport/policy/identity slices |
| [releases/v0.1.0-beta.1.md](./releases/v0.1.0-beta.1.md) | First public beta release notes (tag pushed, public repository) |
| [releases/v0.1.0-beta.2.md](./releases/v0.1.0-beta.2.md) | `0.1.0-beta.2` release candidate notes (local candidate; not tagged/pushed/published) |
| [releases/v0.1.0-beta.2-tag-signing-plan.md](./releases/v0.1.0-beta.2-tag-signing-plan.md) | Owner tag, signing, workflow and rollback plan for `v0.1.0-beta.2` |

## Delivery status

| Document | Purpose |
|---|---|
| [engineering-status-20261212.md](./engineering-status-20261212.md) | Consolidated engineering status |
| [p1-status.md](./p1-status.md) | P1 status, verification and limits |
| [m1-dogfood-boundary-20261211.md](./m1-dogfood-boundary-20261211.md) | Core dogfood + boundary guard |
| [m2-adapter-boundary-20261211.md](./m2-adapter-boundary-20261211.md) | DSH v1 adapter boundary |
| [m3-monorepo-layout-20261212.md](./m3-monorepo-layout-20261212.md) | Monorepo layout slice |
| [m4-oss-hygiene-20261212.md](./m4-oss-hygiene-20261212.md) | Open-source hygiene slice |
| [m24-volume-probe-partition-20261214.md](./m24-volume-probe-partition-20261214.md) | M2.4 shared-volume capability probe (scope-aware gate by `shared.deployment`: same-host PASS vs multi-host PASS with visible NOT_RUN) + explicit static partition fallback (`ceil(limit/N)` bound, exact split) + explicit second-host peer probe (`--peer-cmd`; NOT_RUN without a peer) |
| [ops/m24-vm-second-host-probe-20261215.md](./ops/m24-vm-second-host-probe-20261215.md) | M2.4 VM second-host probe runbook (VM resources/network/SMB-NFS share/peer-cmd/cleanup/owner actions); current host availability NOT_RUN |
| [ops/m24-qemu-alpine-vm-probe-20261215.md](./ops/m24-qemu-alpine-vm-probe-20261215.md) | M2.4 lightweight QEMU TCG + Alpine VM probe runbook/execution (real VM multi-host PASS 2026-12-15; disk/TCG argv/hostname/SMB-CIFS/static Go peer/cleanup/rollback; assets cleaned) |
| [worktrees.md](./worktrees.md) | Worktree ownership and merge gates |

## Protocol, transport and conformance

| Document | Purpose |
|---|---|
| [freeze-mf-1.0.0.md](./freeze-mf-1.0.0.md) | Frozen protocol decisions |
| [realm-boundary-v0.md](./realm-boundary-v0.md) | Realm boundary configuration guard |
| [transport-v0.md](./transport-v0.md) | Transport binding profile |
| [client-inbound-api-20261216.md](./client-inbound-api-20261216.md) | Additive local client inbound API draft/implementation: peers, receive-claim, ack-complete, lease/redelivery/cleanup, DSH seam gap |
| [journal-retention-20261213.md](./journal-retention-20261213.md) | Journal rotation/retention/compaction slice (Node/Go/Rust) |
| [policy-v1-observe-20261213.md](./policy-v1-observe-20261213.md) | policy/1 observe layer (Node/Go enforce; Rust observe; R1-R4, no grant/lease/transport) |
| [rust-policy-v1-observe-20261213.md](./rust-policy-v1-observe-20261213.md) | Rust policy/1 observe slice (strict v1 parse, R1-R4, Node↔Rust vectors; no enforce/transport) |
| [rust-policy-enforce-20261213.md](./rust-policy-enforce-20261213.md) | Rust policy/1 enforce wiring (off/observe/enforce, realm-authority mode file + audit, serve/send/outbox gates, registry fail-closed, R1-R4; inbound RIK deferred) |
| [registry-grant-lease-20261213.md](./registry-grant-lease-20261213.md) | Local grant/lease/registry store + CLI (Node/Go; Rust parity) |
| [rust-registry-grant-lease-20261213.md](./rust-registry-grant-lease-20261213.md) | Rust registry/grant/lease slice (store, CLI, Node↔Rust fixture parity; no transport enforce/RIK) |
| [rust-rik-cli-20261213.md](./rust-rik-cli-20261213.md) | Rust offline RIK grant/revoke bundle CLI (JCS+Ed25519 bundle, strict import, dedupe/idempotency/epoch fence/sticky revoke, dry-run, atomic write + audit; no wire/protocol change) |
| [rik-wire-design-20261213.md](./rik-wire-design-20261213.md) | RIK wire first-slice design: bundle-carried grant/revoke announcements, auto-import, dedup/replay/sync, off→observe→enforce migration (design only) |
| [rik-revoke-rotation-20261214.md](./rik-revoke-rotation-20261214.md) | RIK M1.3: online revoke (`enforce-revoke`, local store + sidecar + verifier) and RIK rotation (`mf-rik-rotation/1` dual signature + `mf-rik-keyring/1` chain, overlap/rollback; Node/Go; Rust NOT_IMPLEMENTED) |
| [m14-key-provider-dpapi-20261214.md](./m14-key-provider-dpapi-20261214.md) | RIK M1.4 first slice: Node RIK seed key-provider seam (`plaintext` default + Windows DPAPI CurrentUser read path), fail-closed error map, no seed in logs/evidence, CLI provider flags |
| [m14-key-provider-dpapi-parity-20261215.md](./m14-key-provider-dpapi-parity-20261215.md) | RIK M1.4 follow-up: Rust key-provider/DPAPI parity + Go `internal/rik` key-provider seam, real Windows CurrentUser tests and Node/Rust/Go blob interop |
| [toolchain-conformance-20261211.md](./toolchain-conformance-20261211.md) | Post-freeze toolchain conformance |
| [l2-conformance-20261211.md](./l2-conformance-20261211.md) | L2 behavior slice |
| [l3-close-20261211.md](./l3-close-20261211.md) | L3 security/state-machine close-out |
| [wss-tls-round3-20261211.md](./wss-tls-round3-20261211.md) | WSS/TLS slice |
| [mtls-first-slice-20261213.md](./mtls-first-slice-20261213.md) | Node/Go mTLS first slice (client certificates, 5-case matrix) |
| [pipe-acl-20261213.md](./pipe-acl-20261213.md) | Windows named-pipe DACL hardening (Node/Go, live-DACL enforcement tests) |
| [rust-mtls-pipe-acl-20261213.md](./rust-mtls-pipe-acl-20261213.md) | Rust mTLS client certificates + named-pipe DACL parity (tests, limits, WSL script) |
| [wsl-unix-interop-20261211.md](./wsl-unix-interop-20261211.md) | WSL unix interop |
| [wsl-unix-bench-20261211.md](./wsl-unix-bench-20261211.md) | WSL unix bench |
| [rust-transport-20261211.md](./rust-transport-20261211.md) | Rust transport slice |
| [rust-transport-parity-20261213.md](./rust-transport-parity-20261213.md) | Rust named-pipe/unix/outbox/receipt parity slice |
| [quic-spike-20261213.md](./quic-spike-20261213.md) | Rust QUIC spike (quinn/rustls, pinned CA, acceptance and limits); historical, superseded by the Go slice for Go interop |
| [rust-quic-supply-chain-review-20261213.md](./rust-quic-supply-chain-review-20261213.md) | Rust QUIC supply-chain review (keep opt-in; versions/licences/OSV, feature isolation, patch policy) |
| [go-quic-20261213.md](./go-quic-20261213.md) | Go QUIC first slice (quic-go, ALPN mf/0, pinned CA, Go↔Rust accepted/duplicate/replay, tests and limits) |
| [quic-bench-20261214.md](./quic-bench-20261214.md) | M3.2 QUIC single-stream bench matrix (Go/Go, Go↔Rust, Rust/Rust; 1 KB/64 KB × 1/100 conns; mTLS, throughput/ack p50/p95/p99/RSS, 1000 NOT_RUN) |
| [transport-l3-20261211.md](./transport-l3-20261211.md) | Transport L3 result |
| [transport-l3-round2-20261211.md](./transport-l3-round2-20261211.md) | Transport L3 round 2 |

## Migration and compatibility

| Document | Purpose |
|---|---|
| [migration-import-20261211.md](./migration-import-20261211.md) | v1 importer design |
| [dogfood-plan-20261211.md](./dogfood-plan-20261211.md) | Core-only dogfood plan |
| [quickstart-standalone-20261212.md](./quickstart-standalone-20261212.md) | Standalone quickstart without DSH |
| [m4.2-security-regression-20261212.md](./m4.2-security-regression-20261212.md) | M4.2 security regression slice |
| [documentation-gap-audit-20261211.md](./documentation-gap-audit-20261211.md) | Documentation gap audit |

## P0 design and ADRs

The original P0 package is under [`v2-p0/`](./v2-p0/).

Main entry:

- [DSH-Mail-Fabric-v2-P0-设计-20261211.md](./v2-p0/DSH-Mail-Fabric-v2-P0-设计-20261211.md)
- [Mail-Fabric-v2-P0-Protocol-v0-20261211.md](./v2-p0/Mail-Fabric-v2-P0-Protocol-v0-20261211.md)
- [Mail-Fabric-v2-P1-输入冻结-20261211.md](./v2-p0/Mail-Fabric-v2-P1-输入冻结-20261211.md)

ADRs:

- [ADR-001 Realm与身份边界](./v2-p0/ADR/ADR-001-Realm与身份边界-20261211.md)
- [ADR-002 Broker技术栈](./v2-p0/ADR/ADR-002-Broker技术栈-20261211.md)
- [ADR-003 跨网络传输](./v2-p0/ADR/ADR-003-跨网络传输-20261211.md)
- [ADR-004 身份与信封签名](./v2-p0/ADR/ADR-004-身份与信封签名-20261211.md)
- [ADR-005 Role注册与租约](./v2-p0/ADR/ADR-005-Role注册与租约-20261211.md)
- [ADR-006 投递语义与去重回执](./v2-p0/ADR/ADR-006-投递语义与去重回执-20261211.md)
- [ADR-007 移动端范围](./v2-p0/ADR/ADR-007-移动端范围-20261211.md)
