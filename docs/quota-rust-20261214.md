# Rust local quota slice (M2 Q1) — WIP (2026-12-14)

Status: **WIP, local only, not pushed**. Base `9e6df5f` (local master); worktree
`..\mail-fabric-m2-rust-quota`, branch `feat/m2-rust-quota`.

Scope matches the M2 Q1 dispatch and `docs/quota-distributed-design-20261213.md`
§8: the existing local five-dimension quota (`quota.json` / `quota-config.json`)
plus the `mf-quota` CLI in Rust. **No** wire/transport gate, no protocol/spec
change, no DSH/mailbox/registry read, no production state.

## 1. Contract to mirror

Node is the reference implementation
(`packages/core/impl/node/src/quota.mjs`, `quota-cli.mjs`); Go mirrors it
(`packages/core/impl/go/internal/quota`, `cmd/mf-quota`).

- Formats: `mf-quota/1`, `mf-quota-config/1`, files `quota.json`,
  `quota-config.json`, lock `quota.lock`.
- Dimensions and fixed order: `peer`, `realm`, `role`, `topic`, `principal`.
- Algorithms: `token_bucket` (integer milli-token arithmetic, `burst` capacity,
  `limit` per `window_ms`) and `fixed_window` (epoch-aligned, `limit` per
  window).
- All-or-nothing: every present dimension evaluates; one deny returns the first
  deny in fixed order and consumes nothing.
- Codes: exhaustion `E_RATE_LIMIT/rate_limit_exceeded` (retryable +
  `retry_after_ms`); unavailable state/config/lock `E_UNAVAILABLE` with the
  quota-specific reasons; invalid config `E_POLICY/quota_config_invalid`;
  invalid request `E_PROTO`; CLI usage exit 3.
- Persistence: state loaded/evaluated/written under an exclusive lock
  (`create_new`, 2 s timeout, 30 s stale takeover, token-checked release);
  temp + fsync + rename writes; bounded 1000-entry rejection audit; counters
  accepted/rejected by dimension, rule and code.
- CLI ops: `init`, `check`, `report`, `show`, `verify`; compact JSON on stdout;
  exit 0 for a computed decision (including a clean reject), 2 for
  unavailable/invalid store, 3 for usage.

The Rust slice keeps Node's JSON field order and Node's exact messages so the
committed fixture (`tests/fixtures/quota/commands.json`) can be compared byte
for byte, and a live Node/Go/Rust parity script compares parsed JSON plus
`quota.json` semantics.

## 2. Planned files

```text
packages/core/impl/rust/src/quota/{mod,config,state,store,check,cli}.rs
packages/core/impl/rust/src/bin/mf-quota.rs
packages/core/impl/rust/tests/quota_cli.rs
packages/core/impl/rust/tests/quota-parity.mjs
packages/core/impl/rust/tests/fixtures/quota/{generate.mjs,commands.json,...}
```

No new crate dependencies (serde_json/getrandom already in `Cargo.toml`), so
`Cargo.lock` stays unchanged and `cargo test --locked` / `build --release
--locked` remain valid.

## 3. Test matrix

- token bucket: burst, exhaustion, `retry_after_ms`, half-token retry, refill;
- fixed window: epoch alignment, reset, window-end retry;
- 5 dimensions individually and combined; all-or-nothing;
- per-value override and dimension `off`;
- dry-run: no bucket/counter/audit mutation;
- conservative defaults and refusal to clobber;
- missing/corrupt config/state fail closed with quota-specific reasons;
- restart recovery (new process sees exhausted buckets and counters);
- live-lock timeout and stale-lock takeover;
- 8 concurrent processes serialized (exactly burst allowed);
- config edits adapt token capacity and fixed-window alignment;
- report/show/verify shape and exit codes;
- Node/Go/Rust three-way parity on the same deterministic command sequence.

## 4. Limits

- Local file authority only: no cross-process/cross-host counter sharing beyond
  the state-dir lock.
- No transport gate and no `E_QUOTA` hard/queue limit; this slice is the same
  rate/window policy as Node/Go, not the M2.3 distributed design.
- Not wired into `mf-broker` accept/send/outbox; callers use the CLI/library
  directly.
- Rollback: revert this branch's commits; no spec, transport, or production
  state was touched. Test state lives only in temporary directories.
