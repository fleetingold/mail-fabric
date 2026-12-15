# M2.4: shared-volume capability probe + static partition fallback

Status: **implemented locally, not pushed.** The original M2.4 local slice is in
public-beta `master` via `5215745`; the cross-host follow-up is commit `7791354`
on branch `feat/m24-cross-host-probe` (based on `master` @ `a301b81`); the
owner-ruled deployment-scope gate is commit `1596c3b` on branch
`feat/m24-scope-gate`; the VM second-host probe runbook/runner is on branch
`feat/m24-vm-probe` (based on `1596c3b`); the QEMU TCG + Alpine lightweight VM
plan/scripts are on branch `feat/m24-qemu-vm-probe` (based on `0978999`) for
2026-12-15. No `spec/`, wire-frame, transport or mailbox change; no
production/WSL/3090 data access. **Real QEMU TCG + Alpine VM second-host probe
executed 2026-12-15: `PASS`** (guest hostname `m24-vm-b`, temporary SMB share +
guest CIFS, static Go peer; evidence in
`obs/evidence/mail-fabric-m24-qemu-vm-probe-real-20261215/`; assets/SMB
share/user/VM cleaned after capture). Initial pre-authorization availability
check was `NOT_RUN`; runbooks remain in
`docs/ops/m24-vm-second-host-probe-20261215.md` and
`docs/ops/m24-qemu-alpine-vm-probe-20261215.md`.

This slice builds on M2.3 Shape B (same-host shared shards). It adds the
conditional Shape C gate, the explicit Shape D fallback and the real second-host
probe path:

1. a structured capability probe that must be `PASS` before shared mode starts;
2. an explicit static partition store (`ceil(limit/N)` upper bound, exact split)
   for deployments without a trusted shared volume;
3. an explicit cross-host peer probe for `cross_host_visibility` and
   `cross_host_clock_offset`.

Multi-machine active/active is **not assumed**. Cross-host checks require an
explicit peer command that runs the probe worker on a second host against the
same shared directory; without a peer command they are `NOT_RUN`. A local
process reporting the parent's hostname is rejected `FAIL`. Single-host
multi-process is tested with real child processes.

## 1. Capability probe

### 1.1 Checks

The probe runs against the actual `<grant-state-dir>/shared` directory:

| Check | Required | What it proves |
| --- | --- | --- |
| `store_dir` | yes | the state directory can be created/written |
| `exclusive_create` | yes | `O_CREATE\|O_EXCL` is exclusive |
| `atomic_replace` | yes | `temp + fsync + rename` preserves complete bytes across two replacements |
| `file_fsync` | yes | file data is fsync-able |
| `dir_fsync` | no | directory fsync where supported; `UNSUPPORTED` on Windows (`EPERM`) |
| `multi_process_visibility` | yes | a real child process observes the parent's renamed value 64 times, never a partial JSON file, and publishes its own value the parent can read |
| `exclusive_lock` | yes | the child's second exclusive create fails `EEXIST` while the parent's lock is live |
| `lock_timeout` | yes | a live parent lock blocks the child within the timeout window |
| `stale_takeover` | yes | a lock backdated past the stale window is taken over by the child |
| `monotonic_clock` | yes | a monotonic clock advances for lease deadlines |
| `wall_clock_consistency` | yes | wall time and monotonic time do not diverge > 10 s during the probe |
| `cross_process_clock_offset` | yes | child and parent wall clocks agree within 10 s (same host) |
| `cross_host_visibility` | multi-host | the peer command ran on a different host against the same shared directory; the peer passed `store_dir`, `exclusive_create`, `atomic_replace`, `file_fsync`, live-lock exclusivity and stale-lock takeover, read the parent value 64 times without partial/mismatched JSON, and its own value is visible to the parent |
| `cross_host_clock_offset` | multi-host | the peer's monotonic clock advanced, its wall/monotonic clocks stayed consistent, and the measured cross-host wall-clock offset and measurement uncertainty are both within 5 s (design §5.3) |
| `evidence_persist` | yes | the result file itself can be atomically written |

Per-check status: `PASS`, `FAIL`, `NOT_RUN`, `UNSUPPORTED` (`UNSUPPORTED` is
non-fatal for `dir_fsync`). Overall status:

- `FAIL` if any required check fails or is missing;
- `NOT_RUN` if a required check could not run (e.g. multi-host scope without a
  configured peer command, or `same-host` scope);
- `PASS` otherwise.

Cross-host status rules (`scope=multi-host`):

- no peer command (`--peer-cmd` absent): both cross-host checks are `NOT_RUN`;
  `--peer` alone records the requested peer and does not run anything;
- peer command configured but spawn/exit/JSON/host-identity failure, same-host
  peer, peer capability/visibility failure, or clock failure: `FAIL` (fail
  closed, never silently downgraded to `NOT_RUN`);
- distinct peer and every check passes: cross-host checks are `PASS`, and the
  overall multi-host result can be `PASS`.

The parent sends an explicit argv array to the peer (no shell) and appends
`<peer-dir> <token>`; the worker runs on the peer host and writes its result and
probe files only inside the shared directory.

### 1.2 Evidence and gate

- `PASS` evidence for same-host scope is stored in `<stateDir>/shared/probe.json`
  (`mf-grant-quota-probe/1`); multi-host scope uses `probe.multi-host.json`, so
  a `NOT_RUN`/`FAIL` multi-host probe never overwrites a same-host `PASS`.
  Multi-host check details record `peer_host`, `peer_platform`, `peer_impl`,
  `peer_pid`, `peer_dir`, peer capability outcomes and the clock detail.
- The shared-store gate is selected by `config.shared.deployment`:
  - `same-host` (the default when `deployment` is omitted for legacy M2.3
    configs): `grant-init` runs the same-host probe on the actual shared
    directory and requires `PASS` + persisted evidence; every shared-store read
    path (`grant-check`, `grant-report`, `grant-show`, `grant-verify`) requires
    `probe.json` `PASS` for the required same-host checks. A multi-host PASS
    file is never accepted as same-host evidence.
  - `multi-host`: shared deployment requires a persisted `PASS` in
    `probe.multi-host.json` for the required multi-host checks (created by
    `grant-probe --scope multi-host --peer-cmd ...`). `grant-init` does not
    treat a same-host probe as multi-host evidence and refuses init unless the
    multi-host PASS already exists; every shared-store read path gates on the
    multi-host file. A same-host `PASS` in `probe.json` never satisfies a
    multi-host deployment.
- Any missing, corrupt, failed, incomplete or `NOT_RUN` evidence file fails
  closed with `E_POLICY/quota_store_unsupported`; there is no silent fallback
  and no cross-scope fallback. The error detail exposes `scope`, `reason`,
  `probe_status` and `detail`: a missing file is `reason=probe_missing`,
  `probe_status=null`; a non-PASS file (including multi-host without a second
  host) is `reason=probe_not_pass`, `probe_status=NOT_RUN` (or `FAIL`). Shared
  `grant-init` success includes `probe_scope`.
- `grant-probe` can preflight a volume before init; it exits `0` only for
  `PASS`, `2` for `FAIL`/`NOT_RUN`.

Result shape (abridged):

```json
{
  "format": "mf-grant-quota-probe/1",
  "status": "PASS",
  "scope": "same-host",
  "host": "...",
  "platform": "win32/x64",
  "impl": "node",
  "started_at": "2026-12-14T06:50:00.000Z",
  "checks": [
    { "id": "exclusive_create", "status": "PASS", "detail": null },
    { "id": "dir_fsync", "status": "UNSUPPORTED", "detail": { "error": "EPERM" } }
  ]
}
```

## 2. Static partition (Shape D)

### 2.1 Config

```json
{
  "format": "mf-grant-quota-config/1",
  "mode": "enforce",
  "window_ms": 60000,
  "absent": "unlimited",
  "default_limit": null,
  "store": { "kind": "partitioned" },
  "partition": { "broker_count": 4, "broker_index": 1 },
  "metrics": { "enabled": true }
}
```

- `store.kind` is now `local` (M2.2), `shared` (M2.3) or `partitioned` (M2.4).
- Shared config carries an explicit deployment shape:

```json
"shared": {
  "deployment": "same-host",
  "shard_count": 16,
  "lease_ttl_ms": 5000,
  "renew_ms": 1000,
  "reserve_block": 0,
  "lock_timeout_ms": 2000
}
```

  `shared.deployment` is `same-host` or `multi-host`; omitted legacy M2.3
  configs normalize to `same-host` (Shape B only), while a multi-host shared
  deployment must set `"deployment": "multi-host"` explicitly. Invalid values
  reject with `E_POLICY/grant_quota_config_invalid`. `report`/`show` and saved
  configs include `shared.deployment`.
- `partition` is required for `partitioned` and forbidden for `local`/`shared`;
  strict keys (`broker_count`, `broker_index`), `broker_count` 1..256,
  `broker_index` in `[0, broker_count)`. An M2.2/M2.3 config remains valid and
  is not rewritten (legacy shared configs are treated as `same-host`).

### 2.2 Split semantics

`share(limit, N, i) = floor(limit/N) + (i < limit % N ? 1 : 0)`.

- Each broker share is `<= ceil(limit/N)`.
- The `N` shares sum to exactly `limit`, so a misconfigured/double-counted
  broker cannot push the aggregate above the grant limit. This is the strict
  variant of the design's `ceil(limit/N)` wording, which would otherwise allow
  up to `N-1` overshoot.
- `limit < N` yields zero shares for the tail brokers; a zero-share broker
  denies every check with `E_RATE_LIMIT` and writes no bucket.
- An unlimited grant (`limit = null`) stays unlimited in every broker.

### 2.3 State and identity

```text
<grant-state-dir>/
  grant-quota-config.json          root config (unchanged name)
  partitioned/
    partition.json                 mf-grant-quota-partition/1
    grant-quota.json               local per-broker state (mf-grant-quota/1)
    grant-quota.lock               local lock
```

- The root `grant-quota.json` is not used in partitioned mode; no `shared/`
  directory or probe is required.
- `partition.json` pins `broker_count`, `broker_index`, `realm`, timestamps.
  A config/manifest mismatch fails closed with
  `E_POLICY/quota_partition_mismatch`; rebasing to a new count/index requires a
  new state directory, never an in-place edit.
- The role-lease/fence, fixed window, observe/dry-run, audit and error
  semantics are the same as the local Shape A store; only the effective limit
  is the partition share.

## 3. Surfaces

| Implementation | Probe | Partition | Notes |
| --- | --- | --- | --- |
| Node | `src/grant-quota-probe.mjs` + `src/grant-quota-probe-child.mjs` + `src/grant-quota-probe-peer.mjs` | `src/grant-quota.mjs` (`store.kind=partitioned`) | child spawned via `node`; second-host worker is the standalone `grant-quota-probe-peer.mjs`; no new dependency |
| Go | `internal/grantquota/probe.go` + `internal/grantquota/probe_peer.go` | `internal/grantquota/partition.go` | probe child is the `mf-quota` binary in hidden `__probe-child` argv mode; peer worker is the same binary in hidden `__probe-peer` argv mode; Go tests intercept both modes in `TestMain` |
| Rust | — | explicit rejection | `E_POLICY/grant_quota_partitioned_not_implemented`; `shared` remains `E_POLICY/grant_quota_shared_not_implemented` |

CLI additions (Node and Go):

```text
grant-probe --grant-state-dir <dir> [--scope same-host|multi-host] [--peer <host>]
            [--peer-dir <path-on-peer>] [--peer-cmd <json-argv-array>] [--now]
```

- `--peer` records the requested peer name; it does not enable execution.
- `--peer-cmd` is a JSON array of strings (no shell) that launches the peer
  worker on the second host; the parent appends `<peer-dir> <token>`. A
  Node-to-Node example:

```text
grant-probe --grant-state-dir D:\mf-shared --scope multi-host --peer host-b ^
  --peer-dir /mnt/mf-shared ^
  --peer-cmd "[\"ssh\",\"host-b\",\"node\",\"/opt/mail-fabric/grant-quota-probe-peer.mjs\"]"
```

- `--peer-dir` defaults to the local shared directory path when omitted; set it
  explicitly (prefer an absolute path visible on the peer host) when the shared
  directory has a different path there.
- Go peers can use the same binary: use `--peer-cmd` with the Go `mf-quota`
  executable plus `"__probe-peer"`; the peer worker protocol and JSON result are
  shared between Node and Go.
- Without `--peer-cmd`, multi-host checks are `NOT_RUN` and the overall
  multi-host result cannot reach `PASS`.
- `grant-init` chooses the shared-store gate from `shared.deployment`; its
  success output includes `probe_scope` (`same-host` or `multi-host`).

## 4. Multi-machine stance

- No reachable/configured second host existed before the owner-authorized
  QEMU route; actual `scope=multi-host` runs without a configured peer command
  are `NOT_RUN`. On 2026-12-15 a real QEMU TCG Alpine guest (`m24-vm-b`) with
  temporary Windows SMB share + guest CIFS and a static Go peer achieved
  multi-host `PASS` (see §6.4); this is QEMU user-net/loopback CIFS, not a
  physical-LAN/NFS/multi-host active-active claim. Tests also cover synthetic
  distinct-peer and same-host rejection paths.
- Cross-host `PASS` requires a peer command on a distinct host against the same
  shared directory, with second-host capability checks, bidirectional
  visibility, wall-clock offset/uncertainty within 5 s and peer monotonic/wall
  consistency. The probe is fail closed: same-host or invocation failure is
  `FAIL`, not `NOT_RUN`.
- Deployment shape is explicit: `shared.deployment=same-host` gates on
  `probe.json`; `shared.deployment=multi-host` gates on
  `probe.multi-host.json` only. A same-host `PASS` never authorizes a
  multi-host deployment, and a multi-host `PASS` never substitutes for the
  same-host gate. Legacy configs without the field default to `same-host`;
  there is no automatic topology detection.
- With `shared.deployment=multi-host` and no second host, the probe stays
  `NOT_RUN`, and init/read paths refuse with `E_POLICY/quota_store_unsupported`
  exposing `scope=multi-host` and `probe_status=NOT_RUN`.
- A multi-host deployment without a trusted shared volume uses the explicit
  partitioned store; a failed probe is never silently converted into
  partitioned mode. The operator changes the config (and starts a new state
  directory), which is a visible, reversible action.

## 5. Tests

| Suite | Cases | Result |
| --- | --- | --- |
| Node probe/gate (`grant-quota-probe.test.mjs`) | 17 | pass |
| Node partition (`grant-quota-partitioned.test.mjs`) | 9 | pass |
| Node↔Go probe/partition parity (`grant-quota-partition-parity.test.mjs`) | 1 (probe PASS/FAIL/same-host/CLI-error parity) | pass |
| Node↔Go shared parity (`grant-quota-shared-parity.test.mjs`) | 1 (incl. multi-host gate/NOT_RUN parity) | pass |
| Existing Node shared suite (`grant-quota-shared.test.mjs`) | 14 | pass |
| Existing Node local/parity suites | included in `npm test` | pass |
| Go package (`go test ./internal/grantquota`) | existing + 4 probe + 3 gate tests (7 peer-fault subtests) | pass |
| VM probe tool (`scripts/ops/m24-vm-probe.test.mjs`) | 7 | pass |
| QEMU plan/args tool (`scripts/ops/m24-qemu-vm.test.mjs`) | 4 | pass |
| Rust explicit partitioned rejection | 10 total in `grant_cli` | pass |
| Full `npm test` | 388 tests, 387 pass, 1 Windows-only skip, 0 fail | pass |
| Full `go test ./...` | all packages | pass |

Probe/gate tests include: real PASS on a temp directory; a real child process
for visibility/lock/stale takeover; failed `mkdir`; fake child visibility/clock/
crash failures; real peer worker capability/visibility/clock checks; synthetic
distinct-peer multi-host PASS; same-host peer rejection; peer visibility,
capability, stale-lock, clock, wall/monotonic and crash faults; multi-host
`NOT_RUN` without peer command and without overwriting same-host evidence;
deployment config default/validation; multi-host gate rejecting same-host PASS
and `NOT_RUN` evidence across init/check/report/show/verify; same-host gate
ignoring multi-host evidence; CLI gate/NOT_RUN detail; missing/corrupt/FAIL
evidence gate; CLI PASS/FAIL/NOT_RUN exit codes; evidence bounds. Partition
tests include: split math (`limit<N`, 60k/256); strict config;
init/report/show/verify; four real processes admitting exactly the limit;
manifest mismatch; zero share; observe/dry-run; role-lease fence.

## 6. Verification

### 6.1 Original M2.4 slice (2026-12-14)

Commands run in the original worktree on 2026-12-14 (evidence kept outside the
repo in an owner-local `obs/evidence/mail-fabric-m24-20261214/` directory):

```powershell
npm run grant-quota:probe                 # 9 pass
npm run grant-quota:partitioned           # 9 pass
npm run grant-quota:partition-parity      # Node<->Go pass
npm run grant-quota:shared                # 14 pass
npm run grant-quota:shared-parity         # Node<->Go pass
npm test                                  # 353 tests, 352 pass, 1 skip, 0 fail
cd packages/core/impl/go; go test ./...   # all packages pass
cd packages/core/impl/rust; cargo test --locked --test grant_cli   # 10 pass
npm run verify:freeze                     # PASS mf/1.0.0, 20 artifacts
npm run lint:spec                         # L0 135/135 PASS
npm run boundary:check                    # PASS
npm run conformance:node                  # 161 passed, 9 skipped, 0 failed
git diff 2566dbe -- spec packages/core/impl/node/src/transport packages/core/impl/go/internal/transport packages/core/impl/rust/src/transport
```

Result:

- Wire/transport/`spec/` diff is empty (exit 0, no output).
- On the original `2566dbe` base, `npm run hygiene:check` failed with 3
  pre-existing user-profile-variable findings in
  `docs/m52b-cold-standby-drill-20261214.md`; `master` later sanitized that
  file. No M2.4 change introduced a finding.
- No production/WSL/3090 command was executed; no push.

### 6.2 Cross-host follow-up (2026-12-15)

Commands run in the independent worktree on base `master` @ `a301b81`
(evidence kept outside the repo in an owner-local
`obs/evidence/mail-fabric-m24-cross-host-20261215/` directory):

```powershell
node --test packages/core/impl/node/test/grant-quota-probe.test.mjs        # 13 pass
node --test packages/core/impl/node/test/grant-quota-shared.test.mjs       # 14 pass
node --test packages/core/impl/node/test/grant-quota-shared-parity.test.mjs # pass
node --test packages/core/impl/node/test/grant-quota-partitioned.test.mjs  # 9 pass
node --test packages/core/impl/node/test/grant-quota-partition-parity.test.mjs # pass
npm test                                  # 373 tests, 372 pass, 1 Windows-only skip, 0 fail
cd packages/core/impl/go; go test ./...   # all packages pass
cd packages/core/impl/rust; cargo test --locked --test grant_cli   # 10 pass
npm run verify:freeze                     # PASS mf/1.0.0, 20 artifacts
npm run lint:spec                         # L0 135/135 PASS
npm run boundary:check                    # PASS
npm run hygiene:check                     # PASS
npm run conformance:node                  # 161 passed, 9 skipped, 0 failed
git diff a301b81 -- spec packages/core/impl/node/src/transport packages/core/impl/go/internal/transport packages/core/impl/rust/src/transport adapters migrate
```

Result:

- Wire/transport/`spec/`/adapter/migrate diff is empty (exit 0, no output).
- Isolated-DIR CLI evidence: same-host `PASS`; `scope=multi-host --peer host-b`
  without `--peer-cmd` is `NOT_RUN` (exit 2); a local Node peer worker is
  rejected `FAIL` (`peer is the same host`, exit 2); the synthetic distinct
  fixture peer exercises the `PASS` path only in tests/evidence labelled
  synthetic, never as a real-host claim.
- No configured second host was available (no SSH target, only local addresses);
  no production/WSL/3090 data was read or written. No push.

### 6.3 Deployment-scope gate follow-up (2026-12-15, owner ruling)

Commands run in the independent worktree on branch `feat/m24-scope-gate`
(contains `7791354` on top of `master` @ `a301b81`; evidence kept outside the
repo in an owner-local `obs/evidence/mail-fabric-m24-scope-gate-20261215/`
directory):

```powershell
node --test packages/core/impl/node/test/grant-quota-probe.test.mjs        # 17 pass
node --test packages/core/impl/node/test/grant-quota-shared.test.mjs       # 14 pass
node --test packages/core/impl/node/test/grant-quota-shared-parity.test.mjs # pass
node --test packages/core/impl/node/test/grant-quota-partitioned.test.mjs  # 9 pass
node --test packages/core/impl/node/test/grant-quota-partition-parity.test.mjs # pass
npm test                                  # 377 tests, 376 pass, 1 Windows-only skip, 0 fail
cd packages/core/impl/go; go test ./...   # all packages pass
cd packages/core/impl/rust; cargo test --locked --test grant_cli   # 10 pass
npm run verify:freeze                     # PASS mf/1.0.0, 20 artifacts
npm run lint:spec                         # L0 135/135 PASS
npm run boundary:check                    # PASS
npm run hygiene:check                     # PASS
npm run conformance:node                  # 161 passed, 9 skipped, 0 failed
git diff a301b81 -- spec packages/core/impl/node/src/transport packages/core/impl/go/internal/transport packages/core/impl/rust/src/transport adapters migrate
```

Result:

- Wire/transport/`spec/`/adapter/migrate diff is empty (exit 0, no output).
- Gate CLI evidence (isolated temp dirs): same-host config init `PASS`;
  multi-host config with no evidence fails `probe_missing` (`scope=multi-host`);
  same-host probe `PASS` does not authorize multi-host init; multi-host probe
  without second host is `NOT_RUN` and init/read fail with
  `probe_not_pass` + `probe_status=NOT_RUN`; synthetic distinct peer `PASS`
  authorizes multi-host init; same-host config fails when `probe.json` is
  removed even if multi-host `PASS` exists.
- No configured second host was available; no production/WSL/3090 data was
  read or written. No push.

### 6.4 VM second-host probe (2026-12-15): real VM PASS

Runbook, VM resource/network/share/cleanup plan and owner action checklist:
`docs/ops/m24-vm-second-host-probe-20261215.md`. Runner:
`scripts/ops/m24-vm-probe.mjs` (`check` and `probe` commands; uses existing
`grant-probe --scope multi-host --peer-cmd ... --peer-dir ...`); tests:
`scripts/ops/m24-vm-probe.test.mjs` (7 pass, synthetic fixture only).

Lightweight no-reboot route: `docs/ops/m24-qemu-alpine-vm-probe-20261215.md`
(QEMU TCG portable + Alpine virt ISO; 2 vCPU/2 GB/20 GB; independent hostname
`m24-vm-b`; Windows temporary SMB share + guest CIFS; Go static peer or Alpine
Node; no Hyper-V/reboot). Scripts: `scripts/ops/m24-qemu-vm.mjs plan|args`
(read-only; prints exact downloads/disk/launch/SMB/CIFS/peer/cleanup commands;
QEMU firmware passed via `-L`), and `m24-vm-probe.mjs check --qemu-dir ...
--asset-dir ...` detects portable QEMU/ISO/qcow2; tests:
`scripts/ops/m24-qemu-vm.test.mjs` (4 pass).

Historical initial availability check (before owner authorization) was
`NOT_RUN` with blockers `no_existing_vm_candidate`,
`no_vm_backend_or_management_tool`, `hyperv_feature_disabled`, and
`virtualization_firmware_or_slat_unavailable`; Hyper-V features disabled; only
VirtualMachinePlatform enabled (WSL2, not used); no VMware/VirtualBox/QEMU; no
VM disk/ISO assets. `probe` without `--peer-cmd` in an isolated temp share root
returns `NOT_RUN` (exit 2), cleans the isolated dir (`cleanup.removed=true`).

**Real execution result (owner-authorized, 2026-12-15 18:10 local / 10:10 UTC):
`PASS`.** QEMU portable `qemu-portable-win32-x64@0.2.1` (QEMU 11.0.2; npm
SHA512 integrity verified) + Alpine virt 3.25.0 ISO (SHA256 verified) were
extracted/downloaded to an isolated work directory; 20 GiB qcow2 created and
attached; VM launched with TCG (`-accel tcg,thread=multi -cpu max -smp 2 -m
2048 -machine q35`, firmware via `-L`), guest hostname `m24-vm-b` (distinct
from host); temporary SMB share + guest CIFS (`vers=3.0,cache=none,actimeo=0`)
with round-trip file visibility verified; Go static ELF peer built from repo
`cmd/mf-quota` and invoked via `--peer-cmd`/`--peer-dir` SSH argv with hidden
`__probe-peer`. Probe result: `PASS` (exit 0); all checks PASS including
`cross_host_visibility` (64 reads, 0 mismatches/partial, child value visible,
live parent lock preserved, stale-lock takeover owner token matched, all peer
capabilities true, `dir_fsync` PASS) and `cross_host_clock_offset` (offset
-210 ms, uncertainty 552 ms, tolerance 5000 ms, monotonic/wall OK). Runner
verification: `vm_host_distinct=true`, `vm_host_matches=true`,
lock/stale/visibility/clock all OK, isolated temp dir cleaned
(`cleanup.removed=true`). Evidence retained outside repo under
`obs/evidence/mail-fabric-m24-qemu-vm-probe-real-20261215/`
(`pass/vm-probe-result.json`, `pass/probe-result.json`,
`probe-pass.console.txt`, `vm-download-and-runtime-info.json`, `cleanup.txt`).
Cleanup: guest CIFS unmounted/poweroff, QEMU stopped, temp SMB share
`M24VmProbe` and local user `m24vmprobe` removed, share root/ACL, SSH
key/known_hosts/credentials and isolated work directory (QEMU/ISO/qcow2/static
binary) removed; ports 2222/4444 closed; no scheduled task/service/Hyper-V
change; no production/WSL/3090/3109 data touched; no push. Existing
owner-provided VM still takes priority for future runs.

## 7. Rollback

- Probe only: remove `shared/probe.json` (and `probe.multi-host.json`); shared
  mode then fails closed. Re-run `grant-probe` to restore evidence. No counter
  or shard is reset.
- Gate selection: set `shared.deployment` to the actual deployment shape (or
  remove it for legacy `same-host`); the corresponding evidence file is then
  required. Changing the deployment gate never rewrites shards; restore the
  prior config and evidence to roll back.
- Shared mode: switch the config to `local` or `partitioned`; do not delete the
  `shared/` directory.
- Partitioned mode: switch the config back to `local`/`shared`. The
  `partitioned/` directory stays read-only; a count/index change must use a new
  state directory.
- Full slice: revert the M2.4 commits. M2.2 local and M2.3 shared configs remain
  readable; the new fields are optional. A failed probe never mutates an
  initialized store.
- VM probe tool: it only creates/removes an isolated temp directory under
  `--share-root` (unless `--keep`); VM/share/SSH cleanup and rollback steps are
  in `docs/ops/m24-vm-second-host-probe-20261215.md` §5. No production/WSL/3090
  state is modified.
- QEMU plan tool: `m24-qemu-vm.mjs plan|args` is read-only (no downloads,
  installs, VM launch, share/firewall changes); QEMU/Alpine/disk/ISO/SMB/SSH
  cleanup and rollback steps are in
  `docs/ops/m24-qemu-alpine-vm-probe-20261215.md` §7. If an owner-provided VM
  exists, use it first instead of QEMU.

## 8. Known limitations / non-claims

- A real second-host PASS was obtained on 2026-12-15 with QEMU TCG + Alpine
  Linux (guest hostname `m24-vm-b`) over a Windows temporary SMB share mounted
  as CIFS and a static Go peer: `cross_host_visibility` and
  `cross_host_clock_offset` PASS; see §6.4. This is a single Linux guest on
  QEMU user-net/loopback CIFS, not a claim about physical-LAN SMB/NFS, multiple
  concurrent hosts, or active/active overshoot; no NFS evidence. Assets were
  cleaned after evidence capture. Without a configured peer command, multi-host
  probe still stays `NOT_RUN`; tests cover synthetic/negative paths.
- `--peer-cmd` must be supplied explicitly; no host discovery or built-in SSH
  transport. Peer identity is the worker's self-reported hostname (same-host
  hostname is rejected, not cryptographically attested).
- The deployment gate is selected by explicit `shared.deployment`; there is no
  automatic topology detection. Legacy configs without the field default to
  `same-host`, so a multi-host deployment must declare `"multi-host"`; a
  misdeclared same-host config is an operator/config error, not detected by the
  store. With no second host, multi-host deployment remains `NOT_RUN` and fails
  closed.
- No dynamic membership, no leader election, no cross-host RPC/Redis/DB.
- The probe runs at init/explicit preflight, not periodically; a volume that
  degrades after init is not re-probed automatically. Existing evidence
  continues to authorize the store until an operator re-runs `grant-probe` or
  the I/O fails closed.
- A same-host shared store is still Shape B: one shard lease owner at a time;
  this is fail-closed serialization, not active/active overshoot.
- Static partition loses a dead broker's share (safe, not overshoot) and the
  per-broker state counts only that broker's share.
- Rust implements local Shape A only; both shared and partitioned configs are
  rejected explicitly.
- No `spec/`, wire, transport, DSH/mailbox or production change; no push.
