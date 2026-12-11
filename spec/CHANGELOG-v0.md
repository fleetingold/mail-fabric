# Mail Fabric Protocol v0 — changelog

## `mf/1.0.0` — 2026-12-11 — frozen

- **Release identity**: `mf/1.0.0` (spec/release version). **Wire protocol**: `mf/0`, JSON
  `v = 0`. The release version does not change the wire major version.
- **Owner decision**: D1–D18 all A (owner mail `20261211-145228-d2d9e43c`), frozen input in
  `mingyee_framework@c807ec59a` `docs/计划/Mail-Fabric-v2-P1-输入冻结-20261211.md`.
- **Wire compatibility**: no wire change from `mf/0-draft.1`; the freeze adds release
  metadata, records the D1–D18 decisions and adopts the D-01..D-10 clarifications as the
  frozen implementation-grade reading.
- **Normative additions carried by the freeze**:
  - D5-A: `e2e` is an optional capability; it is not required for v0 conformance.
  - D6-A: cross-realm wake defaults to deny; delivery does not imply a model turn.
  - D14-A: retention defaults are 30 d (messages), 90 d (receipts), 180 d (audit).
  - D17-A: 64 KiB body default; 1 MiB only in the lab/opt-in profile.
- **Artefacts**: protocol, 7 schemas, 8 vector sets, error table, conformance and control
  contracts. Hashes are in `spec/freeze-mf-1.0.0.json`.
- **Not in this release**: normative transport binding, role lease/federation, mobile,
  HA/Raft, E2E enforcement. These remain referenced designs for later slices.
- **Implementation status at freeze**: Node skeleton passes L0/L1; Go/Rust sources are
  skeletons and are `UNAVAILABLE` until their toolchains exist. L2/L3 are pending; this is
  a spec freeze, not a P1 exit or a Broker-compliance certificate.

## `mf/0-draft.1` — 2026-12-11 — P1 working draft

- First implementation-grade draft derived from P0
  `mingyee_framework@cfa1868eb`: addresses, canonical JSON, envelope, ack, receipt,
  dedup/replay, error model, boundary guard contract, L0/L1 conformance surface.
- Deliberately not frozen; D1/D4/D5/D6/D8/D10 behavior was out of scope.
