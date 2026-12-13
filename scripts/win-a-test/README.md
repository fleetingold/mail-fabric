# win-a-test broker + signer (test-only)

**Status: implemented and locally verified.** Worktree `mail-fabric-win-a-test`, branch
`feat/win-a-test-env`, base `mail-fabric` `master` @ `724bc27`. Local only; **not pushed**,
not connected to a live mailbox, DSH state, production broker, or production key. No
`spec/` file, protocol semantics, or wire shape was changed.

This directory is a self-contained, loopback-only test realm for exercising the existing
`mf/0` transport with a signed bridge device identity.

## What it creates (all outside the repository)

Default runtime root: `<user-profile>\AppData\Local\mf-win-a-test\` (the harness prefers
`USERPROFILE` over `LOCALAPPDATA`, because an elevated/service host can inherit a
`systemprofile` `LOCALAPPDATA`). Each run gets a timestamped `runs\<run-id>\` directory
and a separate `evidence\<run-id>\` directory.

| Material | Purpose |
|---|---|
| ECDSA P-256 test CA + server leaf (IP SAN 127.0.0.1) + bridge client leaf | mTLS between the signer and broker |
| Ed25519 RIK (`rik-win-a-test-1`) | realm root; pins the SAK certificate |
| Ed25519 bridge SAK (`sak-win-a-test-bridge-1`) | signs synthetic `mf/0` envelopes |
| bridge device id `dev-<uuid5>` | stable UUIDv5 of `dsh-bridge:win-a-test:dsh-bridge` in namespace `6f1e2d3c-4b5a-5978-8695-a4b3c2d1e0f9` |
| untrusted rogue RIK/SAK (`win-a-rogue`) | negative trust-path test only; never in the trust file |
| `trust.json` / `trust-revoked.json` | pinned RIK; the revoked copy denies the bridge SAK key id |
| `registry.json` + persisted `policy-mode.json` (`enforce`) | policy/1 state; session traffic admitted, role addressing denied |
| `quota.json` + `quota-config.json` (3/burst 3, 60 s) | deliberately low local rate limit to exercise the deny path |
| broker journal / logs / signer config | run-local test state |

Private keys (`keys\rik.json`, `keys\identities.json`, `keys\signer-config.json`, TLS
`*.key.pem`) are mode 0600 under the run directory. The evidence directory contains only
public facts, checks, logs, and hashes; it never contains a private key.

## Commands

From the repository root:

```powershell
node scripts/win-a-test/win-a-test.mjs setup  # identities + trust/policy/quota only
node scripts/win-a-test/win-a-test.mjs start  # broker + signer, random loopback ports
node scripts/win-a-test/win-a-test.mjs health # ready line + hello + signer/mTLS checks
node scripts/win-a-test/win-a-test.mjs test   # synthetic accepted/duplicate/replay/quota/RIK-deny
node scripts/win-a-test/win-a-test.mjs status
node scripts/win-a-test/win-a-test.mjs stop
node scripts/win-a-test/win-a-test.mjs clean  # stop + remove run state, keep evidence
```

`scripts/win-a-test/win-a-test.ps1` is a thin PowerShell wrapper for the same commands.
`all` runs `start -> health -> test -> stop` and keeps the evidence.

Options: `--root <dir>` overrides the runtime root; `start --restart` stops a running
instance first; `clean --purge` also removes evidence; `clean --all` removes all runs and
evidence. `stop` and `clean` are idempotent.

## Test matrix (12/12 in the recorded run)

| Case | Expected |
|---|---|
| `broker.health` | broker/signer alive, `tls://127.0.0.1:<port>`, ready line policy/quota enforce |
| `broker.hello` | hello realm `win-a-test`, `policy/1`, mTLS client certificate seen as `dev-<uuid5>` |
| `envelope.accepted` | signed synthetic envelope → `ack.state=accepted` |
| `envelope.duplicate` | same signed envelope → `ack.state=duplicate`, no second journal record |
| `envelope.replay` | same nonce + new envelope id → `ack.state=rejected`, `E_REPLAY` |
| `policy.role_addressing_denied` | role-addressed envelope without a policy claim → `E_ROLE_FORBIDDEN` |
| `quota.rate_limit_denied` | fourth allowed-path send → `E_RATE_LIMIT` with `retry_after_ms` |
| `signature.tampered_denied` | flipped signature byte → `E_SIGNATURE` |
| `realm.untrusted_rik_denied` | envelope from an unpinned rogue RIK → `E_REALM_UNKNOWN` |
| `mtls.no_client_cert_denied` | TLS client without a certificate → `E_TLS` |
| `rik.revoked_key_denied` | valid bridge SAK against `trust-revoked.json` → `E_KEY_REVOKED` |
| `broker.spool_exactly_one` | exactly one accepted journal record; duplicate/replay/deny not persisted |

The quota sequence is intentional: accepted, duplicate, and replay each consume one unit
before dedup/replay detection, so the fourth send is the rate-limit probe. The quota
store starts at zero in a fresh run; re-running `test` against the same running broker
reuses the consumed quota and is not a clean re-run.

## Evidence

Each run writes to `<root>\evidence\<run-id>\`:

- `setup.json` — public identities, fingerprints, trust/registry/policy/quota hashes
- `broker-ready.json`, `signer-ready.json`, `health.json`
- `test-report.json` — every case with its observed acknowledgement/error code
- `events.jsonl` — per-case request/ack/error summary
- `broker.log`, `signer.log`, `deny-broker.log`, `deny-broker-stopped.json`
- `MANIFEST.md` — every evidence file with its SHA256

The scripts are in this directory; the evidence is outside the repository.

## Boundaries and limits

- Loopback (`tls://127.0.0.1:0`) only; no public interface, no live mailbox, no DSH state,
  no production broker, no production keys or credentials.
- Node transport broker + Node test signer. Go/Rust brokers and the production deployment
  path are not exercised by this harness.
- The signer is a test service, not a bridge and not a protocol component. It holds only
  synthetic keys and exposes `/health`, `/probe`, `/sign`, `/send` on a random loopback
  port.
- No `spec/`, `mf/1.0.0` wire, policy, quota, or transport code was changed by this
  harness.
- The mTLS certificate and RIK/SAK lifetimes are test values (30 days); this is not a
  production key-management procedure.

## Cleanup / rollback

```powershell
# stop the current instance; evidence is kept
node scripts/win-a-test/win-a-test.mjs stop --root "$env:USERPROFILE\AppData\Local\mf-win-a-test"

# remove run state (keys, journal, quota, logs) and keep evidence
node scripts/win-a-test/win-a-test.mjs clean --root "$env:USERPROFILE\AppData\Local\mf-win-a-test"

# remove run state and evidence
node scripts/win-a-test/win-a-test.mjs clean --purge --root "$env:USERPROFILE\AppData\Local\mf-win-a-test"

# remove every run and all evidence
node scripts/win-a-test/win-a-test.mjs clean --all --root "$env:USERPROFILE\AppData\Local\mf-win-a-test"
```

Rollback of the repository change is deleting the local branch/worktree
`feat/win-a-test-env` / `mail-fabric-win-a-test`; there is no production state to restore.
