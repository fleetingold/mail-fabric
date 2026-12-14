# Cold standby / restore drill — operator runbook

Date: 2026-12-14.
Status: **test/P2 drill and runbook; loopback synthetic realm only; no production, live mailbox,
protocol change or push.** Base `mail-fabric` `master` @ `2d0213c`; worktree
`..\mail-fabric-m52b-standby`; branch `feat/m52b-standby-drill-20261214`.

This runbook is the executable companion to
[`docs/ops/ha-boundary-20261214.md`](./ha-boundary-20261214.md), topology class **C**
(cold standby with a copied state directory) and class **B** (same-volume restart). It does
not add automatic failover, a second writer, a shared-volume claim or a quorum.

## 0. One-screen summary

```powershell
# from the repository checkout (or the drill worktree)
node scripts/ops/cold-standby-drill.mjs --messages 7

# focused test (runs a 2-message drill, including the fail-closed mutations)
npm run standby:drill:test
```

The drill creates a synthetic mTLS/RIK/SAK realm, starts one source broker on
`tls://127.0.0.1:<ephemeral>`, sends 7 accepted envelopes plus duplicate/replay/RIK probes,
stops the broker, copies the stopped state, starts a standby broker on the copy, and verifies:

- the same journal prefix (messages, segment inventory, spool digest);
- an already-accepted retry returns `duplicate` and adds no record (cursor/replay position);
- two new post-restore sends append exactly two records (cursor advances by exactly 2);
- the RIK trust pin, RIK keyring active key, rogue-realm denial and revoked-SAK denial survive;
- the quota store hash and counters survive, and the fixed-window limit still rejects at the
  same boundary after the restore.

It then mutates throw-away copies to prove the restore/start/admit path fails closed on
truncation, missing files, an exclusive open (permission) denial and version/format mismatch.

Exit codes: `0` every gate passed, `1` a drill gate failed, `2` usage/configuration error.
Runtime state stays under `--root`; evidence is written outside the repository. The report is
one JSON object on stdout; every check is in `report.checks`.

## 1. Scope and topology

| Item | Value |
|---|---|
| Source of truth | one state directory, exactly one writer |
| Source broker | test realm, loopback mTLS, ephemeral port |
| Standby broker | same binary/version, copied state directory, loopback mTLS, ephemeral port |
| Copy point | **after** the source broker is stopped and its endpoint is closed |
| Failover | manual; the broker has no health-based promotion |
| Network | `tls://127.0.0.1:<port>` only |
| Production | not touched: no live mailbox, DSH state, 3080/3081/3090 or credentials |

The broker has **no cross-process lock**. The source must be stopped before the copy and the
standby must not start until the stop is verified. A second broker on one state directory is
undefined behavior, not a warm standby.

## 2. What is copied

The restore kit contains the durable broker state, the local quota state and the external
startup configuration needed to reproduce the same admission behavior:

| Part | Files (expected) | Why |
|---|---|---|
| Broker state | `transport-journal.jsonl`, `transport-journal.<seq>.jsonl`, `policy-mode.json`, `policy-audit.jsonl`, `registry.json`, optional `peer-grants.json` / `peer-grants-audit.jsonl`, optional `receipts/` and `outbox/` if those paths are used | journal/dedup/spool, persisted policy mode and audit, registry, peer grants |
| Quota state | `quota.json`, `quota-config.json` | counters, buckets and the enforced limit |
| External meta | `trust.json`, `rik-keyring.json`, `journal-policy.json` | same RIK pin/rotation chain, same retention/rotation policy |
| TLS material | CA, server cert/key, client CA/cert/key | deployment configuration; keep it outside the state backup and verify fingerprints |
| Binary/version | the broker checkout/binaries | a different version is a different change |

The drill copies the first three groups into a **restore kit**; TLS material is referenced
from the run directory and its certificate fingerprint is checked on the ready line. A real
restore must carry the TLS material separately and verify it before routing traffic.

A cold copy is taken only while stopped. `quota.lock` is not expected after a clean stop; if a
lock file is present, treat the copy as suspect and inspect it rather than copying it blindly.

## 3. Prerequisites

- Node.js 24+ and a checkout at the intended version.
- PowerShell 7 (`pwsh`) on Windows for the exclusive-open negative case; the POSIX path uses
  `chmod 000` and is skipped when running as root.
- A test root and evidence directory outside the repository. The script refuses:
  - a root inside (or an ancestor of) the repository checkout;
  - an evidence directory or `--out` inside the repository;
  - a filesystem root or an existing run directory.
- No production path, service, port or credential is read. Only loopback ephemeral ports are
  opened; 3080/3081/3090 are never used.
- The same trust file, RIK keyring, journal policy, TLS material and binary version on the
  standby. A changed trust root or version requires its own change and verification.

## 4. Reusable drill

```text
node scripts/ops/cold-standby-drill.mjs [options]

  --root <dir>             runtime root outside the repository
                           (default: <profile>/AppData/Local/mf-cold-standby-drill)
  --run-id <id>            run id; default timestamp + random suffix
  --evidence-dir <dir>     evidence directory outside the repository; must be empty
                           (default: <profile>/obs/evidence/m52b-cold-standby-<run-id>)
  --messages <n>           unique accepted envelopes (2..200, default 7)
  --skip-negatives         skip the fail-closed mutation cases
  --out <json-file>        also write the report outside the repository
  --help
```

`npm run standby:drill` runs the defaults. A focused run with explicit paths:

```powershell
$run = "m52b-20261214-070000"
node scripts/ops/cold-standby-drill.mjs `
  --root "$env:USERPROFILE\AppData\Local\mf-cold-standby-drill" `
  --evidence-dir "$env:USERPROFILE\obs\evidence\m52b-cold-standby-drill-20261214\$run" `
  --run-id $run `
  --messages 7
```

The run directory (`<root>\runs\<run-id>`) is kept for inspection after a failure; it contains
the source state, `backup/` kit with `manifest.json`, `standby/` restored copy, `negatives/`
mutated copies and the test TLS material. The evidence directory contains only public facts,
spool/quota JSON, broker logs, the report and a SHA-256 `MANIFEST.md`; it contains no private
key material.

## 5. Manual procedure (what the script automates)

Use this when performing a real class-B/C restore rather than the synthetic drill. Every step
is a gate: do not proceed to the next one on a failure.

### Step 1 — preflight

1. Record the binary/version, the state-directory path, the trust/RIK/TLS/policy hashes, the
   journal record/segment counts and the quota counters.
2. Confirm the state directory is not on a network filesystem and is not mounted by another
   writer. Class D/E remain unsupported.
3. Confirm no maintenance/retention apply is running. Retention is not part of this drill.

### Step 2 — stop the source writer

```powershell
# use the deployment's own stop mechanism; then verify:
Get-Process -Id <pid> -ErrorAction SilentlyContinue   # no process
Test-NetConnection 127.0.0.1 -Port <port>             # no listener
```

Do not copy while the old process can still write. A graceful stop and a crash both leave a
consistent journal prefix; an incomplete **active** tail is truncated at the next open, and
that recovery is reported as `truncated_bytes`.

### Step 3 — cold copy and manifest

Copy the whole broker state directory, the quota directory and the external meta files to a
new kit directory. Compute a manifest of every file:

```text
relative path | bytes | SHA-256
```

The drill writes `backup/manifest.json` with a `files_sha256` over that file list. The
manifest is the restore gate: a truncated, resized, missing or extra file is refused before a
broker starts. The manifest is **not signed** in this slice; store it separately from the copy
or record its hash in the change/incident record.

### Step 4 — restore into a clean directory

Copy `broker/`, `quota/` and `meta/` from the kit into a **new, empty** standby root and verify
the copy against the same manifest. Do not merge two journals and do not “repair” a damaged
segment. A failed verify stops the procedure; keep the copy for evidence.

### Step 5 — start the standby

Start with the **same** binary version, trust file, RIK keyring, journal policy and TLS
material, on a fresh loopback or deployment endpoint:

```text
transport-serve --listen tls://127.0.0.1:0 --trust <trust.json> \
  --state-dir <standby/broker> --realm <realm> \
  --tls-cert <server.pem> --tls-key <server.key.pem> --tls-client-ca <ca.pem> \
  --policy-mode enforce --quota-mode enforce --quota-state-dir <standby/quota> \
  --rik-keyring <standby/meta/rik-keyring.json> \
  --journal-policy <standby/meta/journal-policy.json>
```

Wait for exactly one `MF_TRANSPORT_READY` line. The required ready-line facts:

- `journal.records` equals the source count (or the verified backup count);
- the segment inventory matches the source (names, bytes, records, active flag);
- `journal.truncated_bytes == 0` outside a declared crash-recovery check;
- `journal.rotation_error == null`;
- `trust.realms` contains the expected realm;
- `announce.keyring.active` names the expected active RIK;
- `policy.mode` and `policy.source` match the persisted state;
- `tls.cert_fingerprint` matches the expected server certificate.

### Step 6 — verify messages and the cursor/replay position

The broker has no separate consumer-cursor file. In this drill **cursor** means the durable
spool prefix plus the dedup/replay position:

1. `transport-spool` must list the same ordered prefix (same `msg_id`, realm and received
   time) and the same digest as the stopped source.
2. Resend one already-accepted envelope. It must return `duplicate` and must not add a record.
3. Send a new envelope. It must be `accepted` and appear after the prefix.
4. Send a second new envelope; the record count advances by exactly two and the prefix digest
   is unchanged.
5. A third new envelope beyond the fixed-window quota must be rejected with `E_RATE_LIMIT` and
   must add no record.

A retry through a different broker or a different state directory is not covered here: it has
no global dedup and may be accepted again.

### Step 7 — verify RIK and quota

- RIK: compare the trust-file hash, the keyring hash and the ready-line keyring active id with
  the source facts. An envelope from an untrusted realm must be `E_REALM_UNKNOWN`; an envelope
  from a SAK in the trust file's `revoked_key_ids` must be `E_KEY_REVOKED`.
- Quota: compare the `quota.json` SHA-256 and the report counters before and after the standby
  start. They must be identical before any new send. After the post-restore sends, the
  accepted/rejected counters and `by_code.E_RATE_LIMIT` must match the expected sequence.

If either check fails, stop the standby, preserve the state and restore from a verified copy.

### Step 8 — cut over manually

Only after steps 5–7 pass, route traffic with the deployment's own mechanism (service manager,
load balancer, DNS, client list). The broker has no service discovery and no automatic
failover. Record detect/stop/copy/restore/start/verify timestamps and the state source.

### Step 9 — rollback

See §8. Retention deletions are irreversible; this drill does not apply retention.

## 6. Verification matrix

| Check (report id) | Expected |
|---|---|
| `source.accepted_all` | 7/7 unique sends `accepted` |
| `source.duplicate` | resend of the last accepted envelope is `duplicate` |
| `source.replay_denied` | same nonce, new id is `E_REPLAY` |
| `source.rik.rogue_denied` | untrusted realm is `E_REALM_UNKNOWN` |
| `source.rik.revoked_denied` | revoked SAK is `E_KEY_REVOKED` |
| `source.stopped`, `source.endpoint_closed` | PID gone and port closed before the copy |
| `source.journal_records` / `source.journal_clean` | 7 records, `truncated_bytes=0`, no rotation error |
| `copy.exact_*` | source and kit tree digests match for broker/quota/meta |
| `copy.manifest_verified`, `restore.manifest_verified` | every file byte matches |
| `standby.journal_records` / `segments_match` | same count and segment inventory |
| `standby.spool_prefix_match` | same ordered spool digest |
| `standby.quota_state_match` / `counters_match` | same quota hash and counters |
| `standby.rik_keyring` / `trust_pin` / `keyring_hash` | same active key, trust realm and hashes |
| `standby.policy_mode` / `registry_hash` | same persisted mode and registry |
| `standby.tls_identity` | same server certificate fingerprint |
| `standby.dedup_retry` | retry returns `duplicate` |
| `standby.records_after` | exactly `source + 2` |
| `standby.prefix_intact` | first `source` items are byte-identical |
| `standby.no_duplicate_consumption` | the retry/denial add no record |
| `standby.quota_continued` | 12 accepted checks and 1 `E_RATE_LIMIT` for the default run |
| `rto.under_30_min` | recorded detect→verified time below 30 min |
| `rpo.zero_lost` / `rpo.zero_duplicate_consumption` | 0 / 0 |
| `cursor.*` | prefix preserved, advanced by exactly 2, retry `duplicate` |
| `no_writer_overlap` | source PID gone while standby is the only live broker |
| `negative.*` / `negatives.all_pass` | all fail-closed cases below pass |

## 7. Fail-closed negative cases

The drill copies the verified kit, mutates one copy per case, and records the restore verify
and broker-start/ack result. Run them on test copies only; never on a production state.

| Case | Mutation | Expected fail-closed result |
|---|---|---|
| `truncated_sealed` | remove 5 bytes from a sealed journal segment | restore manifest size mismatch; broker exit non-zero with “incomplete trailing line” |
| `missing_sealed` | delete a sealed journal segment | restore manifest `missing_file`; the broker has no segment index, so the manifest is the gate |
| `permission_open_denied` | hold a sealed journal segment with an exclusive OS handle (no ACL change) | restore read `read_failed:EBUSY`; broker exit non-zero on the locked file |
| `version_journal` | set a journal record `v` to `1` | broker exit non-zero, “unsupported record type” |
| `version_policy` | set `policy-mode.json.format` to an unknown version | serve exits 2 with `E_POLICY` before listening |
| `version_quota` | set `quota.json.format` to an unknown version | broker may start, first admit is `E_UNAVAILABLE`; zero records appended |
| `missing_quota` | delete `quota.json` | broker may start, first admit is `E_UNAVAILABLE`; zero records appended |

The exclusive-handle case is a non-destructive open/permission probe. An ACL-specific test can
be run separately on the target OS; do not leave deny ACEs on a directory you cannot repair.

## 8. Rollback

### Drill rollback (test state only)

1. Stop any drill broker (the script's cleanup already does this on exit/failure). Confirm no
   drill PID is alive.
2. Remove the drill worktree/branch if the code is being reverted:
   ```powershell
   git worktree remove ..\mail-fabric-m52b-standby
   git branch -D feat/m52b-standby-drill-20261214
   ```
3. Remove the test run root and, after review, the evidence directory:
   ```powershell
   Remove-Item -Recurse -Force "$env:USERPROFILE\AppData\Local\mf-cold-standby-drill"
   Remove-Item -Recurse -Force "$env:USERPROFILE\obs\evidence\m52b-cold-standby-drill-20261214"
   ```
   Do not delete anything outside these test paths. Evidence should be retained until the
   change is accepted; the command is listed for a completed test cycle, not as the first
   remediation.

### Real restore rollback

- Stop the standby; keep its state directory.
- If cutover has not happened, restore the last verified backup into a clean directory and
  start again with the same version/trust/policy.
- If cutover happened, do not start two writers. Stop both, preserve both state directories,
  and restore a verified copy; reconcile records accepted after the backup point explicitly.
- Retention deletions cannot be undone by a rollback; use the retention runbook's backup
  restore path.

## 9. Known limitations and non-claims

1. **No broker lock.** One state directory has exactly one writer. The drill enforces a stop
   before the copy, but it is not a fence against an operator starting a second broker.
2. **Active-tail truncation.** Startup recovers an incomplete active trailing line, which is
   the documented crash case. Removing a complete line from the active file (or a sealed
   segment) at a line boundary is not detectable by the broker itself; the restore manifest
   is the compensating gate. The manifest is not signed in this slice.
3. **Missing sealed segment.** The broker has no sealed-segment index; the manifest is the
   only automated detector. Keep the manifest with the copy.
4. **External material.** Trust, RIK keyring, journal policy and TLS are not inside the state
   kit by default. Carry them separately and verify hashes/fingerprints.
5. **Quota boundary.** The quota store is local or same-host shared-directory only. The
   drill does not claim multi-host quota coordination.
6. **RTO is a measurement, not an SLO.** The drill records one host's detect→verified time;
   it is not a capacity or availability guarantee.
7. **No automatic failover, no shared-volume support, no multi-broker global dedup.**
8. **No production/live path.** The synthetic realm uses test keys and loopback only.

## 10. Evidence

Every run writes, outside the repository:

```text
drill.json                 full report: checks, source/standby facts, RTO/RPO, cursor, negatives
setup.json                 public realm facts, hashes, fingerprints (no private keys)
source-ready.json          source ready line
source-spool.json          source journal/spool (stopped)
source-quota-report.json   source quota counters
backup-manifest.json       restore-kit file list and files_sha256
standby-ready.json         standby ready line
standby-spool-before.json  restored prefix before new sends
standby-quota-before.json  restored quota before new sends
standby-spool-after.json   prefix + two new records
standby-quota-after.json   final quota counters
negatives.json             mutation cases, verify/start/ack outcomes
timeline.json              phase durations and RTO/RPO
logs/*.log                 source/standby/negative broker stdout+stderr
MANIFEST.md                SHA-256 of every evidence file
```

The drill's own `standby:drill:test` asserts the report shape, the RPO/cursor invariants and
every negative case, and verifies the `drill.json` hash in `MANIFEST.md`.

## 11. Follow-ups

1. Sign or attest the restore manifest and store the signature/hash outside the copy.
2. Add a directory-fsync/Windows durability note to the copy procedure; `fs.cpSync` is not a
   filesystem snapshot.
3. Exercise this runbook in M5.3 with an operator other than the author.
4. Keep the shared-volume/probe class explicitly unsupported until a single-writer fence
   exists.
