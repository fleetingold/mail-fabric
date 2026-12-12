# Standalone quickstart (no DSH)

Date: 2026-12-12.
Scope: M4.2 first slice.

This quickstart runs the core broker and two generic agents without DSH, a live
mailbox, credentials, or a public listener.

## Requirements

- Node.js 24+
- repository checkout at the alpha tag or later
- no DSH profile, mailbox, or role registry is used

## Run

From the repository root:

```text
node scripts/quickstart/standalone-demo.mjs --json
```

The demo:

1. starts a local loopback broker;
2. generates synthetic Ed25519 RIK/SAK keys in a temporary runtime directory;
3. sends `agent-a -> agent-b` and `agent-b -> agent-a`;
4. verifies accepted / duplicate / replay handling;
5. prints the runtime directory and broker endpoint;
6. removes the temporary runtime unless `--keep` is passed.

## Expected result

```json
{
  "ok": true,
  "messages": [
    { "state": "accepted" },
    { "state": "accepted" }
  ],
  "duplicate": "duplicate",
  "replay": { "state": "rejected", "code": "E_REPLAY" }
}
```

## Boundaries

```text
no DSH
no .session-mailbox / owner.json
no credentials or production keys
loopback TCP only
synthetic data only
```

## Options

```text
--json                 machine-readable output
--keep                 keep the temporary runtime directory
--runtime-dir <dir>    use an explicit empty runtime directory
```
