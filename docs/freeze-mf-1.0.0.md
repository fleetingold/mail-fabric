# Protocol v0 freeze — release `mf/1.0.0`

- **Status**: **FROZEN** on 2026-12-11 (Asia/Shanghai).
- **Release identity**: **`mf/1.0.0`** — spec/release version.
- **Wire protocol**: **`mf/0`**, JSON `v = 0`. The release identity does not change the wire
  major version; a `mf/1.0.0` tag is not a Broker release and does not select a default
  implementation.
- **Tag**: `mf/1.0.0` (annotated). The tag resolves to the freeze commit
  (`git rev-parse mf/1.0.0^{commit}`).
- **Release manifest**: `spec/freeze-mf-1.0.0.json` — binds every spec artifact by SHA256.
  Verify with `npm run verify:freeze`.
- **Normative text**: `spec/protocol-v0.md`, `spec/conformance-v0.md`,
  `spec/control-v0.md`, `spec/errors.v0.json`, `spec/schemas/*`, `spec/vectors/*`.
  Release history: `spec/CHANGELOG-v0.md`.

## 1. Authority

| Fact | Anchor |
|---|---|
| Owner decision D1–D18 = all A | owner mail `20261211-145228-d2d9e43c` |
| Execution order for this freeze | main mail `20261211-145317-db9b1ddf`, `20261211-145535-e7b25e08` |
| Committed P1 input freeze | `mingyee_framework@c807ec59a` `docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md` |
| P1 input SHA256 | `f3e0dbf1ce898ecb04714d6dbc9d9a4b44cac7e4130a248da5a29713d498f1c1` |
| P0 design baseline | `mingyee_framework@cfa1868eb79aa992c05ad2ba888122d6caf2f972` |
| P0 ADR status | ADR-001..007 **Accepted** (2026-12-11) |

The main mail names the input file with a `DSH-` prefix; the file actually committed in
`c807ec59a` is `Mail-Fabric-v2-P1-输入冻结-20261211.md` (no prefix). The content hash above
is the authoritative binding.

## 2. D1–D18 decision table (all A)

Source: P1 input freeze §2. "A" is frozen; the P1/P2 binding is what an implementation must
follow. Any different choice is a **new owner decision**, not an implementation detail.

| # | Decision | Adopted | Binding at freeze (P1/P2) | ADR |
|---|---|---|---|---|
| D1 | Realm granularity | **A** | One realm per DSH home/OS instance; P1 Windows `win-a` only; WSL is a separate `wsl-b`; one process does not join multiple realms | ADR-001 |
| D2 | Default deployment implementation | **A** | No Go/Rust/Node winner now; recommend per environment after the bench report and owner sign-off; P1 exit includes the report | ADR-002 |
| D3 | Conformance harness language | **A** | Standalone Go or Python black-box CLI; no Node implementation self-certifying the protocol; Go/Python choice is a technical refinement | ADR-002 |
| D4 | Key custody P0 | **A** | OS keystore/DPAPI/0600; no passphrase; recovery = re-enrol; the Broker may hold the SAK in P0 | ADR-004 |
| D5 | E2E body encryption | **A** | Optional in P1; default TLS + at-rest ACL; E2E is not a mandatory exit; keep the capability/design hook | ADR-004/006 |
| D6 | Cross-realm wake default | **A** | Deny by default (deliver only, no turn); no cross-realm wake in P1 | ADR-006 |
| D7 | Role lease TTL | **A** | 60 s TTL / 20 s renew / 5 s grace; configurable, but 300 s must not become the default | ADR-005 |
| D8 | Cross-realm role federation | **A** | Explicit grant + expiry + topic allowlist; no shared Windows roster; implementation in P3 | ADR-005 |
| D9 | v1 dual-run window | **A** | 14-day dual-run + one switch window; P2/P4 | migration plan |
| D10 | First WSL peering | **A** | Only `win-a/role/main` ↔ `wsl-b/role/ops` text/task; wake deny; P3 | P0 §13.5 |
| D11 | Mobile platform order | **A** | One platform first (Android or iOS), no parallel dual-platform; owner names the platform before P5 | ADR-007 |
| D12 | Mobile host | **A** | Evaluate in P2; no phone Broker/host in P1; mobile is a control client only | ADR-007 |
| D13 | Attachment policy | **A** | References only (URI + SHA256 + size), no inline data, ≤8 items; protocol support in P1 | ADR-006/Protocol |
| D14 | Retention | **A** | Messages 30 d, receipts 90 d, audit 180 d; P1 records the default config | ADR-006 |
| D15 | Broker HA | **A** | One Broker per realm; restart-safe; no Raft/quorum; revisit in P5 | ADR-002/005 |
| D16 | v1 legacy cross-realm | **A** | Never crosses a realm; legacy is local only; strict P1/P2 migration limits | migration plan/Protocol |
| D17 | 1 MB production limit | **A** | 64 KiB default; 1 MB lab/opt-in only; P1 bench may measure 1 MB but must not change the production default | ADR-002/Protocol |
| D18 | Bench acceptance/resources | **A** | Default implementation and resource limits are frozen only after the P1 report + owner review; no report = no freeze | ADR-002 |

> Technical refinements allowed inside A: D3 (Go vs Python), D7 (config range), D13
> (reference field details), D18 (report format/threshold presentation). They may not change
> the A conclusion.

## 3. Freeze clarifications (D-01..D-10)

These were the implementation-grade readings in `mf/0-draft.1`; the freeze adopts them as
normative for v0. They do not change the wire major version.

| ID | Frozen reading |
|---|---|
| D-01 | `seq` is `0 .. 2^53-1` (JSON safe integer), not `<2^63`. |
| D-02 | `headers.classification` includes `legacy` in addition to `public/internal/secret`. |
| D-03 | `session-<uuid>` is the canonical DSH session reference in `from.id`, `to.id` and `session:` addresses. |
| D-04 | Boundary violations reuse `E_POLICY` with `detail.boundary_rule`; no new `E_BOUNDARY` code. |
| D-05 | `E_DUPLICATE` is informational; dedup is expressed by `ack.state=duplicate`. |
| D-06 | JCS profile: RFC 8785 with duplicate keys, lone surrogates, max depth 32, and non-finite numbers rejected. |
| D-07 | Timestamps are UTC with exactly three fractional digits and `Z`. |
| D-08 | Duplicate JSON keys are rejected (`E_PROTO`). |
| D-09 | `ext` is part of the signed field set. |
| D-10 | `from.kind=legacy` is bridge-import only and never crosses a realm. |

## 4. Normative changes carried by the freeze

The wire format is unchanged from `mf/0-draft.1`; the freeze adds/records these decisions in
the normative text:

- **D5-A**: `e2e` is optional in v0 and is not a conformance gate (protocol §1.7).
- **D6-A**: cross-realm wake defaults to deny; delivery/receipt does not imply a model turn
  (protocol §7.8).
- **D14-A**: retention defaults 30 d / 90 d / 180 d (protocol §8.1.6).
- **D17-A**: 64 KiB default, 1 MiB lab/opt-in only (protocol §5.7, unchanged from draft).

No vector payload was rewritten by the freeze. Regenerating vectors is deterministic:
`node scripts/gen-p1-vectors.mjs` followed by `git diff --exit-code -- spec/vectors` is
clean. Schemas are hand-authored (there is no schema generator); L0 loads all 7 and
validates the vectors against them, and the release manifest hashes both schemas and
vectors.

## 5. Verification at freeze (2026-12-11)

Commands were run from the repository root on the freeze tree; evidence is outside the repo.

| Check | Result |
|---|---|
| `node conformance/bin/mf-conformance.mjs lint` | **135/135 pass, 0 fail** |
| `node --test` (5 files) | **16/16 pass, 0 fail** |
| `mf-conformance run --impl node` | **161 pass, 0 fail, 9 skipped, 0 unavailable** |
| `mf-conformance run --impl all --allow-unavailable` | **161 pass, 0 fail, 11 skipped, 2 unavailable** |
| `node scripts/gen-p1-vectors.mjs` + `git diff --exit-code -- spec/vectors` | no diff |
| `npm run verify:freeze` | manifest matches the spec tree |
| Negative tamper check (mutate a copy) | exits non-zero as expected |

**Toolchain status**: Node 24.14.0 and npm 11.9.0 available. `go` and `rustc`/`cargo` are
**not on PATH**; Go and Rust remain **UNAVAILABLE** and are never reported as PASS. Their
sources have not been compiled on this host.

**Evidence**: `%USERPROFILE%\.dsh\obs-local\evidence\mail-fabric-p1-20261211\freeze-mf-1.0.0\`
(`MANIFEST.md`, L0 JUnit/JSON, unit log, Node/all run JSON + JUnit + transcript, freeze
manifest check, tamper check, git/tag facts). The old P1 evidence in the parent directory is
preserved; this freeze run writes to its own subdirectory.

**Not claimed**: L2 behavior, L3 interop, local realm, benchmark numbers, Windows client, or
Go/Rust build success at freeze time. The spec freeze is not a P1 exit certificate.

### Post-freeze update (2026-12-11)

The Go 1.27.5 and Rust 1.99.1 toolchains were provided after the tag. A post-freeze run at
`6baab9e` builds and tests both, and all three implementations pass the same frozen L1
suite: Node/Go/Rust **161 pass / 0 fail / 9 skipped / 0 unavailable** each; strict all
**213 pass / 0 fail / 9 skipped / 0 unavailable**. The release manifest is unchanged
(`2ee04aec…`), so the spec did not drift. Details and the control-path bench round 1 are in
`docs/toolchain-conformance-20261211.md` and
`bench/reports/20261211-round1.md`. The §5 statements above remain the freeze-time
snapshot; they are not the current toolchain status.

A further P2 slice at `f7ffa8b` adds shared Ed25519 envelope verification, durable dedup and
a durable spool: **33/33 L2 cases pass** across Node/Go/Rust, with L1 still 213/0/9/0.
Transport/local IPC remains **NOT_IMPLEMENTED** and is the L3 blocker. See
`docs/l2-conformance-20261211.md` and `bench/reports/20261211-l2-round1.md`.

## 6. P2 split (summary)

Full plan and commands: `docs/worktrees.md`.

| Worktree | Branch | Scope | Priority |
|---|---|---|---|
| `mail-fabric-node` | `impl/node` | Full L2 behavior: envelope verification, ack/receipt state machine, dedup persistence; reference behavior | **first** |
| `mail-fabric-go` | `impl/go` | Build skeleton C0–C3; compile/test/L1 with the installed Go 1.27.5 | after Node behavior |
| `mail-fabric-rust` | `impl/rust` | Build skeleton C0–C3; compile/test/L1 with the installed Rust 1.99.1/crates | after Node behavior |

All three start from tag `mf/1.0.0`, validate `npm run verify:freeze`, and treat `spec/` +
`conformance/` as read-only. Node-first is an implementation priority, not protocol
ownership: the conformance vectors remain normative and language-neutral, and D3-A still
requires the independent Go/Python harness before a broader compliance claim.

## 7. Boundaries and rollback

- No Windows mailbox/role, `.credentials.yaml`, DPAPI, key store or production access.
- No service installation, no network listener, no push. This repo has no remote.
- Rollback: delete the local tag (`git tag -d mf/1.0.0`) and revert the freeze commit
  (`git revert <commit>`); the evidence tree is outside the repo and must not be deleted.
- Re-verify: `npm run verify:freeze && npm run check` and
  `pwsh -NoProfile -File scripts/freeze-evidence.ps1`.
