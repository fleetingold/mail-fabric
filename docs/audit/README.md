# M4.2 independent audit preparation (pre-public-beta)

Status: **WIP — preparation package, not an audit report**.

```text
not audited by a third party
no auditor engaged
no claim of "secure", "audited" or "production ready"
no protocol change, no production access, no npm publish, no public setting change, no push
```

| Fact | Value |
|---|---|
| Base | local `master` `0c904df0e687c584c8ad52d74d2cbbec9d3b7707` (`docs(release): record M4.1 provenance and audit policy`, 2026-12-14 03:14:18 +08:00); **not on the public remote** (public HEAD `e32479a`) |
| Worktree | sibling `mail-fabric-m42-audit` |
| Branch | `audit/m4.2-public-beta-20261214` |
| Package owner | mail-fabric release owner |
| Intended consumer | an independent third-party security auditor, under a separate engagement |
| Freeze | `mf/1.0.0` (`wire mf/0`); this package does not edit `spec/` |

## Correction log (facts superseded during preparation)

A 2026-12-14 03:21 +08:00 owner correction changed the public-repository facts. The stale claims were
removed from the findings; this log keeps the audit trail.

| Fact | Old (stale) claim | Current state | Independent check |
|---|---|---|---|
| Repository visibility | private; public switch pending | **public** since 2026-12-14 02:35 +08:00 | GitHub API `private:false`, `visibility:"public"`, default `master` |
| Branch protection | blocked by private plan | **7 required checks enabled** (owner remote verify PASS) | unauthenticated API returns 401; owner verification recorded |
| Secret scanning / push protection | blocked | **enabled** (owner remote verify PASS) | API 401 unauthenticated; owner verification recorded |
| Release environment | reviewer blocked | **`release` environment has branch policy + required reviewer** | GitHub API `environments/release` |
| Dependabot | alerts enabled, updates? | **enabled** (owner remote verify PASS) | API 401 unauthenticated; owner verification recorded |
| Beta.1 release workflow | never executed | **run 49119908882 success** via `workflow_dispatch --ref tag` | GitHub API run + jobs |
| Tag-push defect | open | **fixed by PR #2** (`f9cffa5`), merged 2026-12-13 14:35Z | GitHub API pull/2 |
| Local `master` ahead 16 | "remote missing" | **local-only commits; remote HEAD `e32479a` is intact** | refs API + local `rev-list` |

Current public state is recorded outside the repository at
`$HOME/obs/evidence/m42-audit-20261214/public-state/` (API JSON captured 2026-12-14 03:22:57 +08:00).
The audit code base is still `0c904df`; that commit is **not** on the public remote. The audit target
and the public base must be reconciled before the engagement starts (see F-05).

Outcome of the correction: **F-04 closed** (settings enabled; owner evidence), **F-05 narrowed** to
the local-only audit base / unexecuted current workflow, and **F-03 closed in code** on
2026-12-14 (signed release is fail-closed; owner key provisioning and the first signed tag
run remain the operational follow-up, see
[`docs/m4.4-signed-release-20261214.md`](../m4.4-signed-release-20261214.md)).

## Deliverables

| File | Purpose | State |
|---|---|---|
| [audit-scope-20261214.md](./audit-scope-20261214.md) | engagement scope, system boundary, assets, rules of engagement, evidence index | draft |
| [threat-model-update-20261214.md](./threat-model-update-20261214.md) | delta against the 2026-12-11 P0 STRIDE model, current controls/residuals | draft |
| [security-audit-checklist-20261214.md](./security-audit-checklist-20261214.md) | auditor checklist across 8 domains, with code/spec/test anchors | draft |
| [self-audit-findings-20261214.md](./self-audit-findings-20261214.md) | negative checklist, known limitations, P0/P1 ranking, owner actions | draft |
| [known-limitations-20261214.md](./known-limitations-20261214.md) | consolidated disclosure list: crypto, protocol, ACL, availability, release/supply chain | draft |

## Evidence rules

1. Repository anchors are `path:line` at the base commit; every claim should be reproducible from a clean worktree.
2. Test logs, TLS fixtures, keys, binary hashes and raw JSON are kept **outside the repository** under
   `$HOME/obs/evidence/m42-audit-20261214/` (`SUMMARY.md`, `RESULTS.md`, `SHA256SUMS`, `public-state/`);
   the repository holds only the index and the commands.
3. A control is not "MET" merely because a document says so. The checklist distinguishes:
   `SELF-MET` (implementation + test anchor, self-verified), `PARTIAL`, `GAP`, `DOC-GAP`,
   `NOT_VERIFIED` and `OOS`.
4. No live mailbox, DSH state, production credentials or private keys are in scope or in this package.

## How to use this package

- An auditor should start with `audit-scope-20261214.md` §3 (scope), then §6 (evidence index),
  then the checklist. The self-audit findings are **inputs to the engagement**, not audit conclusions.
- The owner should treat P0 items in `self-audit-findings-20261214.md` as public-beta gates.
- If a later change lands, re-run the evidence commands and update the base commit; do not silently
  reuse old evidence.

## Explicit non-claims

- This package does not assert that any implementation is free of vulnerabilities.
- It does not assert SLSA Build L3, FIPS, production cryptography, online revocation or KMS.
- It does not authorize testing against any live system.
