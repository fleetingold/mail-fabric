# RIK wire fixtures

Shared, committed replay material for the Node and Go RIK wire observe slice.
Every envelope and bundle/sync document here is real signed test data; no
mailbox, DSH state, credential or production key is involved.

- Realms: `win-a` (issuer) → `win-b` (receiver).
- Seeds: `rik-seed-a.hex` (0x11 repeated) and `rik-seed-b.hex` (0x22), the same
  synthetic test RIKs pinned by `../cross-realm-rik/trust.json`.
- Fixed clock: `2026-12-13T04:00:00.000Z`; tests start the receiver with that
  clock so the envelope/signature windows are deterministic.
- `cases.json` is the source of truth for both implementations. Each case has a
  mode, optional store/sidecar seed, ordered steps and expected side effects.

Regenerate only when intentionally changing the fixtures:

```powershell
node packages/core/impl/fixtures/rik-wire/generate.mjs
```

`manifest.json` records the SHA-256 of every generated file (except itself).

Case generation covers valid grant/revoke, envelope replay, bundle replay,
forged bundle/record signatures, relay, corrupt body, bundle-id conflict, epoch
rollback, offline bundle, out-of-order revoke-before-grant, digest match/mismatch,
manifest incomplete/complete, request/complete, announce-off, corrupt sidecar and
corrupt store.

The payload files are JSON text; the wire body is that text with the file's
trailing newline removed. Hashes in `sync-manifest.json` are over the same bytes
the receiver hashes.
