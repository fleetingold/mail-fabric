# win-a-test broker + signer (test-only)

**Status: WIP** — worktree `mail-fabric-win-a-test`, branch `feat/win-a-test-env`,
base `mail-fabric` `master` @ `724bc27`. Local only; **not pushed**, not connected
to a live mailbox, DSH state, production broker, or production keys.

This directory will hold a self-contained, loopback-only test realm:

| Piece | Purpose |
|---|---|
| `win-a-test.mjs` | `setup` / `start` / `health` / `test` / `status` / `stop` / `clean` manager |
| `signer.mjs` | long-running loopback signer service (test SAK; `/health`, `/sign`, `/send`, `/probe`) |
| `lib.mjs` | test CA + RIK/SAK + bridge device identity, trust/policy/quota state, UUIDv5 |
| `test.mjs` | synthetic envelope / duplicate / replay / quota / RIK-deny probes |

Runtime material is created **outside the repository** under
`%LOCALAPPDATA%\mf-win-a-test\`; no private key, trust store, journal, quota store
or log is written into the checkout. Evidence (JSON/logs, no private keys) is
kept under the same root in `evidence\<run-id>\`.

Planned acceptance:

1. test CA (mTLS server + bridge client), Ed25519 RIK, bridge SAK, device
   `dev-<uuid5>`; trust/policy/quota fixtures;
2. `start` binds `tls://127.0.0.1:0` with an independent state dir and starts the
   signer; `stop` / `clean` are idempotent;
3. health + hello, synthetic envelope accepted/duplicate/replay, quota deny and
   RIK deny paths;
4. scripts/logs/JSON evidence; no `spec/` change, no protocol change.

Until the implementation lands this is a WIP marker only.
