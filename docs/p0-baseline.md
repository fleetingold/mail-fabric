# P0 baseline (committed design input)

- **P0 design commit**: `mingyee_framework@cfa1868eb`
  `docs(mail-fabric): add v2 P0 design, ADRs, threat model, protocol and migration plan`
- **P0 decision freeze**: `mingyee_framework@c807ec59a`
  `docs(mail-fabric): freeze P1 input after owner accepts D1-D18` (owner D1–D18 all A,
  ADR-001..007 Accepted, P1 input freeze added).
- **P0 status**: docs-only delivery; D1–D18 are now **all A** and the P1 input freeze is
  committed at `c807ec59a`. The frozen protocol release is `mf/1.0.0` (wire `mf/0`); see
  `docs/freeze-mf-1.0.0.md`. The hash table below is the **`cfa1868eb` design baseline**,
  not the later decision update.
- **Read-only**: P0 documents are in the `mingyee_framework` repository, not in this
  repository. This file records the exact baseline used by the P1 draft.

## Committed files and SHA256 (working tree at P0 commit)

| File | SHA256 |
|---|---|
| `docs/计划/DSH-Mail-Fabric-v2-P0-设计-20261211.md` | `aaaf326b39cef520aa34c5c4b42443af95caed76c24e22e98e8c6b83f38c68c0` |
| `docs/计划/Mail-Fabric-v2-P0-Protocol-v0-20261211.md` | `71e7e72576611479720aa889febe3b5e3da4aa1322f617d253656392d1c60e84` |
| `docs/计划/Mail-Fabric-v2-P0-威胁模型-STRIDE-20261211.md` | `8ea32d1e6947745c8f188159b98c6ce13afa336899562a38cf8f91286baffe2e` |
| `docs/计划/Mail-Fabric-v2-P0-迁移与切换-20261211.md` | `acbc2fe0fdbaacf7b25aebda222720afcd634fde7d022c94f32b1e5e4d69af31` |
| `docs/计划/Mail-Fabric-v2-P0-测试矩阵-20261211.md` | `0173a7c37c5693e5f82147940f8b321e099c3e2e95940db18748482a6fd26477` |
| `docs/计划/Mail-Fabric-v2-P0-ADR/ADR-001-*.md` | `9f77869d47bcb06d5a2262f0e642cc8d506a113834fe4e782f79a5821d0aa3a0` |
| `docs/计划/Mail-Fabric-v2-P0-ADR/ADR-002-*.md` | `8e1b069e7987ebdf2b337b66c085683ff3c7bb87b11e2a7a809f5f8c054d168d` |
| `docs/计划/Mail-Fabric-v2-P0-ADR/ADR-003-*.md` | `ec5018e8cb71c793bb4013cd1f4868729024efcbc7a7acc0f23041aa870889e2` |
| `docs/计划/Mail-Fabric-v2-P0-ADR/ADR-004-*.md` | `759a2aaae1de52d0ab2c46d6887dd1e19a57b0d4a0cfc7a427bc4a2914ce4e8f` |
| `docs/计划/Mail-Fabric-v2-P0-ADR/ADR-005-*.md` | `dec8c67df1019c27e1fd699ef2501dfc2cf2c4d14290a539e66fbf80891c9470` |
| `docs/计划/Mail-Fabric-v2-P0-ADR/ADR-006-*.md` | `aaad9901bc477c06e76c22b683691e33d7a7caf8d6f94f8e987362419919063f` |
| `docs/计划/Mail-Fabric-v2-P0-ADR/ADR-007-*.md` | `85ee0b18fadcd2302acbc503806b86cacfa4b94eaeaf0e2110f983a52c6a0082` |

## P1 draft clarifications (now frozen)

`spec/protocol-v0.md` §0 records the implementation-grade clarifications (D-01..D-10) that
were adopted by the `mf/1.0.0` freeze. The most material ones are:

- `seq` restricted to the JSON safe-integer range (D-01), instead of `<2^63`.
- `headers.classification` adds `legacy` (D-02).
- Session references use the real DSH `session-<uuid>` form (D-03).
- Boundary violations reuse `E_POLICY` with `detail.boundary_rule` (D-04).

These are part of the frozen v0 reading. A different reading is a new owner decision and a
new release, not a draft edit.
