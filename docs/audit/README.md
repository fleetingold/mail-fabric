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
| Base | `master` `0c904df0e687c584c8ad52d74d2cbbec9d3b7707` (`docs(release): record M4.1 provenance and audit policy`, 2026-12-14 03:14:18 +08:00) |
| Worktree | sibling `mail-fabric-m42-audit` |
| Branch | `audit/m4.2-public-beta-20261214` |
| Package owner | mail-fabric release owner |
| Intended consumer | an independent third-party security auditor, under a separate engagement |
| Freeze | `mf/1.0.0` (`wire mf/0`); this package does not edit `spec/` |

## Deliverables

| File | Purpose | State |
|---|---|---|
| [audit-scope-20261214.md](./audit-scope-20261214.md) | engagement scope, system boundary, assets, rules of engagement, evidence index | draft |
| [threat-model-update-20261214.md](./threat-model-update-20261214.md) | delta against the 2026-12-11 P0 STRIDE model, current controls/residuals | draft |
| [security-audit-checklist-20261214.md](./security-audit-checklist-20261214.md) | auditor checklist across 8 domains, with code/spec/test anchors | draft |
| [self-audit-findings-20261214.md](./self-audit-findings-20261214.md) | negative checklist, known limitations, P0/P1 ranking, owner actions | draft |

## Evidence rules

1. Repository anchors are `path:line` at the base commit; every claim should be reproducible from a clean worktree.
2. Test logs, TLS fixtures, keys, binary hashes and raw JSON are kept **outside the repository** under
   `$HOME/obs/evidence/m42-audit-20261214/`; the repository holds only the index and the commands.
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
