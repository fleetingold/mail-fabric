# Rust policy/1 enforce wiring — 2026-12-13 (WIP)

Status: **WIP**. Base `b8412d4` (`master`), worktree
`..\mail-fabric-rust-policy-enforce`, branch `feat/rust-policy-enforce`.

Planned slice (aligning Rust with the merged Node/Go enforce wiring):

- `off` / `observe` / `enforce` mode resolution from the persisted
  `policy-mode.json` (realm authority + audit), `--policy-mode` flag only as a
  fallback when no audited switch exists.
- Transport gate on `serve` accept (after trust admission, before journal
  append), `transport-send` and outbox delivery (after hello, before the wire).
- Registry-backed same-realm authorization: role/holder, `role_epoch`,
  `registry_epoch`, lease binding/expiry, topic scope; missing/corrupt registry
  is `E_UNAVAILABLE` fail-closed.
- R1–R4 hard gates and Node/Go deny codes in every mode.
- Cross-realm RIK verification is explicitly deferred; inbound cross-realm stays
  fail-closed with an explicit reason.
- Hello advertises `policy/1` only when the mode is not `off`; a policy-enabled
  sender declares it too.
- Tests: observe/enforce, forged role, topic enumeration, lease expiry/revoke,
  registry unavailable; Node/Go shared vectors where the shape matches.

Not done yet: implementation and tests (subsequent commits).
