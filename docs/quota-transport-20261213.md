# Quota / rate-limit transport wiring (2026-12-13)

Status: **implemented locally, not pushed**. Base `5bf2ef9` (master); branch
`feat/quota-transport` in the `mail-fabric-quota-transport` worktree. Rust is
explicitly **NOT_IMPLEMENTED**. No `spec/`, wire, registry, DSH, mailbox or
production change.

This slice connects the existing local quota/rate-limit policy
(`docs/quota-rate-limit-20261213.md`, `quota.json` + `quota-config.json`,
`mf-quota`/`quota-cli`) to the transport. The quota library is unchanged; the
transport only calls it at defined seams.

## 1. Wiring surface

| Seam | Node | Go | Position |
| --- | --- | --- | --- |
| accept | `server.mjs` | `server.go` | after signature/trust admission and the policy gate, **before the journal append** |
| one-shot send | `cli.mjs` (`transport-send`) | `cmd/mf-broker` (`transport-send`) | after hello, **before the envelope is written** |
| outbox | `outbox.mjs` (`deliver`) | `outbox.go` (`Deliver`) | same gate instance, after hello, before each wire write |

One shared gate per process: `src/transport/quota-gate.mjs` (`createQuotaGate`)
and `internal/transport/quota_gate.go` (`NewQuotaGate`). The accept path and the
sender path use the same extraction and the same store; the outbox reuses the
caller's gate, so a retry cannot bypass the local limit.

Behaviour:

- `enforce` and over limit → `E_RATE_LIMIT` (num 3002, retryable) with the
  computed `retry_after_ms`.
- `enforce` and missing/corrupt state, missing config, or a live/unavailable
  lock → `E_UNAVAILABLE` (num 5001) **fail-closed**. Never "allow".
- `off` (default) is inert; existing v0 behaviour is unchanged.
- The decision is never dropped silently: the peer receives the frozen §9 error
  frame (Node/Go) and the sender CLI/outbox records the code and retry hint.
- **No wire change**: `retry_after_ms` already belongs to the frozen §9 error
  frame; the ack schema is untouched and no new frame field/capability was
  added. A quota rejection is an error frame, not `ack.state=rejected`, because
  §6 requires a rejected ack to carry a non-retryable code and
  `retry_after_ms` has no place in the ack payload.
- The connection stays open after a quota rejection so the sender can retry
  after the hint without reconnecting.
- A rate-limited inbound envelope is not journaled (checked before the append).
  Already accepted records/entries are untouched: the send gate never clears an
  outbox record that is already terminal, and a denied inbound envelope only
  skips its own append.

## 2. Dimensions and extraction

The five existing dimensions keep their fixed order (`peer`, `realm`, `role`,
`topic`, `principal`). Values are taken from the admitted envelope, with the
negotiated hello as a realm fallback for the send direction:

| dimension | receive | send |
| --- | --- | --- |
| `peer` | `from.id` | `to.id` |
| `realm` | `from.realm` | `to.realm` (fallback `hello.realm`) |
| `role` | `to.id` when `to.kind=="role"`, else `policy.role` | same resolution |
| `topic` | `topic` | `topic` |
| `principal` | `from.id` (the issuer) | `from.id` (the issuer) |

Only values matching the existing quota identifier grammar
(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,255}$`) are used. An unaddressable value is
skipped, not turned into a protocol rejection: the envelope was already
admitted, and the quota gate is a rate limit, not an identity checker. If a
check carries no dimension at all, it is allowed with reason `no_dimensions`
instead of inventing a global bucket.

The configuration stays **per realm**: one quota store directory with the
`schema`/`realm`/`dimensions`/`overrides` of `mf-quota-config/1` and the
`mf-quota/1` state. The same directory can be produced by the existing CLIs:

```powershell
node packages/core/impl/node/src/quota-cli.mjs init --state-dir <dir> --realm <realm>
go run ./cmd/mf-quota init --state-dir <dir> --realm <realm>   # from packages/core/impl/go
```

## 3. CLI

Node (`packages/core/impl/node/src/main.mjs`) and Go (`mf-broker`) gained the
same flags on `transport-serve`, `transport-send` and `transport-deliver`:

```text
--quota-mode <off|enforce>        default off
--quota-state-dir <dir>           default: --state-dir
--quota-lock-timeout-ms <n>       optional, quota library default 2000
--quota-lock-stale-ms <n>         optional, quota library default 30000
```

`transport-serve`'s `MF_TRANSPORT_READY` line now carries
`quota: {mode, state_dir}`. `transport-send` returns exit 2 with

```json
{"ok":false,"quota":{"mode":"enforce","decision":"reject","code":"E_RATE_LIMIT","reason":"rate_limit_exceeded","retry_after_ms":60000},"error":{"code":"E_RATE_LIMIT","message":"rate limited: rate_limit_exceeded"}}
```

`transport-deliver` returns exit 2 with the outbox record: a retryable quota
decision leaves `state=pending` and records `last_error.code` /
`last_error.retry_after_ms`; a non-retryable quota config error (`E_POLICY`)
moves the record to `rejected`.

Node's `transport-send` also accepts `--quota-state-dir` without `--state-dir`
because the quota store is independent of the policy/outbox directory.

## 4. Tests

Node (`packages/core/impl/node/test/quota-transport.test.mjs`), 8 tests:

1. accept path: burst allows two, third is `E_RATE_LIMIT` with
   `retry_after_ms`, num 3002, retryable, **not journaled**; another peer still
   passes;
2. token-bucket burst exhaustion then refill, and fixed-window epoch reset;
3. state persists across a gate restart (same store, new process object) and
   counters show one accepted + one rejected before the restart;
4. a held lock and an uninitialized store both fail closed as
   `E_UNAVAILABLE` (`quota_lock_timeout` / `quota_not_initialized`) and the
   journal stays empty;
5. dimension combination is all-or-nothing: `topic` denies, `peer` is not
   consumed (`by_dimension.peer.rejected == 0`);
6. extraction mapping for receive/send and invalid-value skipping;
7. outbox shares the gate: over-limit delivery stays `pending` with
   `E_RATE_LIMIT`, the wire is untouched, and an already accepted record is
   terminal and never re-gated;
8. `transport-send` over the limit exits 2 with the quota block and does not
   reach the journal.

Go (`packages/core/impl/go/internal/transport/quota_transport_test.go`), 7
tests covering the same matrix on the real Go seams: accept-path rejection
before the journal, burst/window/restart, held lock + missing state fail
closed, accept path unavailable never journals, outbox pending/accepted,
dimension extraction, and the `transport-send` CLI exit path.

```powershell
node --test packages/core/impl/node/test/quota-transport.test.mjs
npm run quota:test
cd packages/core/impl/go
go test ./internal/transport -run Quota -count=1
go test ./...
go vet ./...
```

## 5. Limits / not done

- **Rust is NOT_IMPLEMENTED** (`packages/core/impl/rust/src/transport/mod.rs`,
  `QUOTA_GATE_STATUS`): no Rust accept/send/outbox quota gate and no Rust
  `E_RATE_LIMIT` path in this slice.
- The store is local and single-directory; there is no cross-process,
  cross-realm or cross-host counter sharing (same limits as the quota slice).
- The lock is a local file lock. The Node accept path does the check
  synchronously on the connection handler, so a slow/contended lock (default
  2 s timeout) can briefly stall that process's event loop; the Go path blocks
  only its goroutine. Tests cover the lock-timeout fail-closed path, not a
  throughput/benchmark profile.
- No per-grant `max_msgs_per_min` accounting and no per-message byte/size
  quota; the unit is one message per present dimension, as in the quota slice.
- `E_QUOTA` (hard quota/queue bound) is still unimplemented; this slice only
  emits `E_RATE_LIMIT` / `E_UNAVAILABLE` / `E_POLICY`.
- A resend of an already accepted message while over the limit is rejected by
  the gate before dedup and therefore returns `E_RATE_LIMIT` instead of
  `ack.state=duplicate`; the original accepted entry is not modified and the
  sender may retry after the hint.
- No quota announcement/capability in hello; peers are not told the limit.
  This is deliberate: an older v0 peer already treats a §9 error frame
  correctly, so no wire change is needed.

## 6. Rollback

Revert the branch commits (on top of `5bf2ef9`). Files touched:
`packages/core/impl/node/src/transport/{quota-gate.mjs,errors.mjs,server.mjs,outbox.mjs,cli.mjs}`,
`packages/core/impl/node/test/quota-transport.test.mjs`,
`packages/core/impl/go/internal/transport/{quota_gate.go,wire.go,server.go,outbox.go,quota_transport_test.go}`,
`packages/core/impl/go/cmd/mf-broker/main.go`,
`packages/core/impl/rust/src/transport/mod.rs`, `package.json`, this doc.
No `spec/` change; test stores live in temporary directories. Do not push.
