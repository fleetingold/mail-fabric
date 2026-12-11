# P1 status — Mail Fabric v2 internal implementation

- **Status**: P1 skeleton delivered; **Protocol v0 NOT frozen**; owner D1–D18 hold respected.
- **Code commit**: `384e1e69ea9d8329ac0f0992f3364e78b2e0c911`; **evidence-capture commit**: `a47c97bb841f441e7b59f775dff426affcb78f49`; **status commit** (this file): see `git log`.
- **P0 baseline**: `mingyee_framework@cfa1868eb` (docs-only; owner review pending).
- **Repository**: `C:\Users\USER\source\repos\mail-fabric` (independent repo, no remote).
- **Evidence**: `C:\Users\USER\.dsh\obs-local\evidence\mail-fabric-p1-20261211\`
  (`MANIFEST.md`, logs, JUnit XML, transcripts, report JSON).

## One-line

`mf/0-draft.1` + language-neutral L0/L1 conformance + three skeletons are in place; Node
skeleton passes L1; Go/Rust are source/build skeletons but **UNAVAILABLE** (no toolchains);
live WSL checks are blocked (SYSTEM); no freeze, no production, no push.

## P0 status read

- P0 delivered as commit `cfa1868eb` with the design, 7 ADRs, STRIDE threat model, Protocol
  v0 draft, migration plan and test matrix.
- P0 is docs-only; D1–D18 still need owner decisions. I did **not** freeze the protocol and
  did **not** implement D1 (realm granularity), D4 (key custody), D5 (E2E), D6 (cross-realm
  wake), D8 (role federation) or D10 (WSL peering).
- The P1 draft records deviations/clarifications D-01..D-10 in `spec/protocol-v0.md` §0;
  these need P0/owner confirmation at freeze, not now.

## Delivered

| Area | Artifact | State |
|---|---|---|
| Draft protocol | `spec/protocol-v0.md` (`mf/0-draft.1`) | envelope/ack/receipt/dedup/replay/errors/address/canonical JSON; not frozen |
| Schemas | `spec/schemas/*.schema.json` (7) | envelope, receipt, ack, error, manifest, SAK cert, boundary config |
| Vectors | `spec/vectors/*.v0.json` (8) | synthetic; no real keys/bodies |
| Error table | `spec/errors.v0.json` | 32 codes, nums, retryable/terminal |
| Harness | `conformance/` (Node, zero deps) | L0 static + L1 control; JUnit/JSON/evidence; `PENDING` for L2+ |
| Node impl | `impl/node/` | **runnable skeleton**; manifest/control/boundary guard |
| Go impl | `impl/go/` | source + `go.mod` + tests + build skeleton; **not built** |
| Rust impl | `impl/rust/` | source + `Cargo.toml` + tests + build skeleton; **not built** |
| Boundary | `docs/realm-boundary-v0.md`, `spec/vectors/boundary.v0.json` | pure W1–W7/P1/P2 config guard; negative vectors |
| Bench | `bench/README.md`, `bench/matrix.v0.json` | matrix skeleton only; **no numbers** |
| Worktrees | `docs/worktrees.md` | three-worktree plan for P2; external agents only isolated P2 shards |

## Verification (exact commands and results)

Commands run from the repo root; evidence captured at commit `a47c97b`:

| Command | Result |
|---|---|
| `node conformance/bin/mf-conformance.mjs lint` | **135/135 pass, 0 fail** (`10-lint.json`, `10-lint-junit.xml`) |
| `node --test ...` (5 test files) | **16/16 pass, 0 fail** (`11-unit-tests.log`) |
| `mf-conformance run --impl node` | **161 pass, 0 fail, 9 skipped, 0 unavailable** (`20-conformance-node/run.json`) |
| `mf-conformance run --impl all --allow-unavailable` | **161 pass, 0 fail, 11 skipped, 2 unavailable** (`21-conformance-all/run.json`) |

The 9 skips are L2 behavior + bench scenarios, explicitly `PENDING`; they are not green
claims. The 2 unavailable are Go and Rust binaries not built. `--allow-unavailable` does
not convert them to PASS; the report lists each reason.

Key evidence hashes (full table in the evidence `MANIFEST.md`):

| Artifact | SHA256 |
|---|---|
| `20-conformance-node/run.json` | `cdd45da48cd0daa2a541219ae207cf95130221696ff31edffd84d3ce3084395a` |
| `21-conformance-all/run.json` | `4c8d96a4163a2afc678e13cf2d75bfe2b88ca64aec6539ec730da664cb139b1a` |
| `10-lint.json` | `5a4b7e1c8b3dff6037ba2076e977aa06f52e54db3777c123fb230376e69d44c1` |
| `11-unit-tests.log` | `826364df47783ebc1b6549a52915d0a1f9902a6ec0fbfbbddd84df25d450c004` |

## Boundary compliance

- The P1 implementation/guard and evidence capture read **no** mailbox message bodies,
  `.credentials.yaml`, DPAPI or key material. The guard only validates path/mode/source
  strings. For coordination only, this session read `.session-mailbox/owner.json`
  `roleOwners.main` once to address the status receipt (main session id); that data was
  not copied into this repo or the evidence, and the guard never reads it.
- **No** network listener, no store, no keys, no system service, no production action.
- **No push**: the repo has no remote; `git remote -v` is empty.
- WSL live verification is **blocked** in this environment: the DSH process runs as
  `nt authority\system`, and WSL returns `WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`. The P1 guard
  is static/negative only; live `statfs`/ACL/socket checks are P3.
- The evidence tree is outside the repo; no bulk data or secrets were added.

## Not done / limits (not hidden as PASS)

| Item | State | Why |
|---|---|---|
| Protocol freeze | **not done** | owner D1–D18 review pending; explicit hold |
| D1/D4/D5/D6/D8/D10 behavior | **not implemented** | depends on owner decisions |
| Go build/run | **not built** | Go toolchain absent on this host |
| Rust build/run | **not built** | Rust/cargo + crates absent on this host |
| WSL live isolation test | **blocked** | DSH runs as SYSTEM; WSL unsupported there |
| Signature/Ed25519 verification | **pending (L2)** | crypto is P2 behavior, not P1 skeleton |
| QUIC/WSS transport | **pending (L2)** | out of P1 skeleton scope |
| Store/dedup persistence, ack/receipt state machine | **pending (L2)** | out of P1 skeleton scope |
| Role/federation/mobile | **pending** | P0 ADR-005/007; depends on D8/D10 |
| Bench numbers | **none** | only the matrix skeleton; no measurements |
| Go/Rust source compilation | **unverified** | toolchains absent; do not claim a build |

The racy Git stat entry for `scripts/p1-evidence.ps1` in `30-git-status.txt` is annotated:
`git diff` is empty (`diff_exit=0`); it is a Windows stat-cache artifact, not content.

## Division and next steps

- **P1 ownership**: this session owns the language-neutral spec/conformance and the three
  skeletons. The three implementations were kept in one independent repo; P2 splits them
  into three worktrees (`docs/worktrees.md`).
- **External agents**: only isolated P2 shards (tests, bench harness, docs) after the
  protocol is frozen and owner gives GO; they do not get the full Broker, mailbox/role or
  credentials.
- **After owner D1–D18 review**: freeze `mf/0`; provision Go/Rust toolchains; run all
  three L1 green; then L2 behavior/interop and the bench harness.

## Verification and rollback

- Re-run: `npm run lint:spec && npm test && npm run conformance:node` and
  `npm run conformance:all`.
- Re-capture evidence: `pwsh -NoProfile -File scripts/p1-evidence.ps1`.
- Rollback: this is a local, unpushed commit; revert with `git revert <commit>` or delete
  the repository after owner review. Do not delete the external evidence; it records the
  P1 run.
