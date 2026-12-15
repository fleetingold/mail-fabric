# M2.4 VM second-host probe runbook (2026-12-15)

Status: **prepared; real QEMU TCG + Alpine VM probe executed 2026-12-15 with
verdict `PASS` (see `docs/ops/m24-qemu-alpine-vm-probe-20261215.md` §9 and
`obs/evidence/mail-fabric-m24-qemu-vm-probe-real-20261215/`); assets cleaned.**
This runbook defines how to run a real independent VM as the second host for
the existing M2.4 `grant-probe --scope multi-host` path using `--peer-cmd` and
`--peer-dir`. No `spec/`, wire, transport, production, WSL or 3090 data is
touched. The runner is `scripts/ops/m24-vm-probe.mjs`; tests are in
`scripts/ops/m24-vm-probe.test.mjs`.

**Lightweight no-reboot option (preferred when no Hyper-V/VMware/VirtualBox):**
use QEMU TCG + Alpine Linux without enabling Hyper-V or rebooting; the concrete
runbook/scripts are in `docs/ops/m24-qemu-alpine-vm-probe-20261215.md`
(`scripts/ops/m24-qemu-vm.mjs plan|args`). If an owner-provided independent VM
already exists, use it first with the runner below.

## 1. Current host availability (2026-12-15)

`node scripts/ops/m24-vm-probe.mjs check` reports `probe_status=NOT_RUN` with
these blockers:

- no existing VM candidate and no ready VM management backend (`Get-VM`/vmms,
  `vmrun`, `VBoxManage`, `qemu-system-*` absent);
- Hyper-V optional features (`Microsoft-Hyper-V-All`, `Hyper-V-Hypervisor`,
  `Hyper-V-Management-PowerShell`) disabled; only `VirtualMachinePlatform` is
  enabled (WSL2-related and not used as a second host);
- CPU/firmware reports virtualization firmware or SLAT unavailable while a
  hypervisor is already present (nested-virtualization boundary);
- no VM disk/ISO assets (WSL `ext4.vhdx` is intentionally ignored/untouched);
- SMB cmdlet/share support and the OpenSSH client exist on the host, but there
  is no guest or shared export configured.

Evidence is kept outside the repo under
`obs/evidence/mail-fabric-m24-vm-probe-20261215/` (`vm-check.json`,
`probe-notrun.json`, synthetic fixture PASS/FAIL files, test logs).

### 1.1 Owner actions needed to run the real VM probe

1. Provide a reachable independent VM (an existing owner VM takes priority; no
   reboot needed for QEMU TCG portable). Preferred fallback when no backend is
   installed: QEMU TCG + Alpine virt ISO (portable, no Hyper-V/reboot; see
   `docs/ops/m24-qemu-alpine-vm-probe-20261215.md` and
   `scripts/ops/m24-qemu-vm.mjs plan|args`). Alternatives:
   - For Hyper-V: enable `Microsoft-Hyper-V-All`,
     `Microsoft-Hyper-V-Hypervisor`, `Microsoft-Hyper-V-Management-PowerShell`,
     confirm nested virtualization is exposed by the parent hypervisor/firmware
     (the current host reports firmware/SLAT unavailable), and schedule an
     authorized reboot. Do not reboot without owner approval.
   - For VMware/VirtualBox: install the backend and provide a guest OS
     image/ISO; schedule creation in a non-production window.
2. Ensure the guest hostname is different from the host hostname, e.g.
   `m24-vm-b`.
3. Create a dedicated SMB share (Windows host) or NFS export (Linux guest
   preferred) over an isolated directory `<host-share-root>`. Do not use
   production, WSL, 3090, `.dsh`, `.session-mailbox` or live mailbox paths; the
   runner also refuses those path patterns.
4. Mount the same share in the guest at `<guest-share-root>` and confirm both
   sides can create/rename/fsync files and take `O_EXCL` locks.
5. Provide network reachability between host and guest for SMB (445) or NFS
   (2049) and an execution channel for `--peer-cmd` (SSH port 22, WinRM, or a
   guest agent); install Node >=20 or Go on the guest and copy the peer worker.
6. Re-run `check`, then `probe` with the guest hostname, share roots and peer
   command below.

## 2. VM resources, network and shared volume

### 2.1 VM

| Resource | Minimum | Notes |
| --- | --- | --- |
| vCPU | 2 | isolated guest; no host production roles |
| RAM | 2 GB | Node peer worker is small |
| Disk | 20 GB | OS + Node/Go; clean snapshot before probe |
| Hostname | distinct from host | required; runner rejects `--vm-host` equal to local host and verifies peer-reported host |
| OS | Windows 10/11 or Linux | Node >=20 or Go matching repo toolchain |
| Snapshot | clean baseline | revert/remove after probe (rollback) |

Only synthetic/temporary probe files belong on the shared volume; do not install
or mount host production/DSH/WSL/3090 paths.

### 2.2 Network

- Use bridged or host-only networking with a route between host and guest (NAT
  plus SSH/SMB port forwarding is also acceptable if both directions work).
- Placeholders: `<host-ip>`, `<vm-ip>`, `<vm-user>`, `<guest-hostname>`.
- Open only temporary rules for the probe: SMB 445 (or NFS 2049) and the
  `--peer-cmd` transport (SSH 22 / WinRM). Remove temporary rules during
  cleanup.

### 2.3 Shared volume (SMB example; NFS optional)

Host (PowerShell, owner-approved; no credentials in repo/chat):

```powershell
New-Item -ItemType Directory -Path <host-share-root>
New-SmbShare -Name M24VmProbe -Path <host-share-root> -FullAccess <guest-account>
```

Guest (Windows):

```cmd
net use Z: \\<host-ip>\M24VmProbe /user:<guest-account> *
```

Guest (Linux; NFS alternative: export from host with `exportfs` and mount with
`nfs`; for CIFS use `mount -t cifs`):

```sh
sudo mkdir -p <guest-share-root>
sudo mount -t cifs //<host-ip>/M24VmProbe <guest-share-root> -o username=<guest-account>
```

Verify the same directory is visible on both sides before probing. The runner
creates an isolated subdirectory
`<host-share-root>/m24-vm-probe-<timestamp>-<nonce>/shared`, maps it to the
guest as `<guest-share-root>/m24-vm-probe-<timestamp>-<nonce>/shared`, passes
that path as the exact `--peer-dir` argument to existing `grant-probe`, and
removes the isolated subdirectory at the end (unless `--keep`).

Permissions must allow create/write/rename/fsync and exclusive create/lock and
stale-mtime takeover, which is what the probe checks.

## 3. Guest peer worker

Node worker (copy `packages/core/impl/node/src/grant-quota-probe-peer.mjs` to
the guest):

```text
C:\m24\grant-quota-probe-peer.mjs        (Windows guest)
/opt/mf/grant-quota-probe-peer.mjs       (Linux guest)
```

Go alternative: build/copy `mf-quota` for the guest OS/arch and use the hidden
`__probe-peer` argv mode (`mf-quota __probe-peer <dir> <token>`).

The probe invokes the configured peer command with two trailing arguments
`<peer-dir> <token>`; SSH forwards them to the remote worker. Examples of
`--peer-cmd` JSON arrays (do not put passwords or private keys in the argv):

```text
Windows guest:
["ssh","<vm-user>@<vm-ip>","node","C:\\\\m24\\\\grant-quota-probe-peer.mjs"]
Linux guest:
["ssh","<vm-user>@<vm-ip>","node","/opt/mf/grant-quota-probe-peer.mjs"]
Go binary:
["ssh","<vm-user>@<vm-ip>","C:\\\\m24\\\\mf-quota.exe","__probe-peer"]
```

Host-side SSH authentication/key setup is an operator step; do not store keys
or credentials in the repo or evidence logs.

## 4. Commands

### 4.1 Availability check (read-only, current host returns NOT_RUN)

```powershell
node scripts/ops/m24-vm-probe.mjs check --asset-dir <vm-asset-dir>
# or: npm run m24:vm-check
```

Exit code `0` means the check completed; JSON `probe_status=NOT_RUN` means the
probe itself has not run (no VM/probe). `available`, `blockers` and
`owner_actions` show why and what the owner must provide.

### 4.2 Real VM probe (after owner provides VM + shared volume + peer command)

```powershell
node scripts/ops/m24-vm-probe.mjs probe `
  --share-root <host-share-root> `
  --vm-host <guest-hostname> `
  --peer-share-root <guest-share-root> `
  --peer-cmd '<json-argv-array>' `
  --evidence-dir <evidence-dir>
# or: npm run m24:vm-probe -- --share-root ... --vm-host ... ...
```

`--peer-share-root` is the guest path corresponding to `--share-root`; the
runner derives the exact guest shared directory and passes both `--peer-cmd`
and `--peer-dir` to `packages/core/impl/node/src/quota-cli.mjs grant-probe
--scope multi-host`. An explicit `--peer-dir` can be supplied for a fixed
guest path layout, but it must match the isolated directory the runner creates.

The runner's own safety guard rejects share roots under WSL, `.dsh`,
`.session-mailbox`, `dsh-docker`, `3090` or `production` segments, refuses
`--vm-host` equal to the local hostname, creates only the isolated temp
subdirectory, and removes it unless `--keep` is given.

### 4.3 Result semantics

- `PASS` (exit 0): `grant-probe --scope multi-host` returned `PASS`; peer
  reported hostname equals `--vm-host` and differs from host; `cross_host_visibility`
  and `cross_host_clock_offset` are PASS; verification confirms peer host
  distinct, bidirectional visibility/capability (`child_value_seen`, reads 64,
  no mismatches/partial reads), live parent lock preserved, peer stale-lock
  takeover visible, peer monotonic/wall clock consistency and offset within
  tolerance. Evidence `vm-probe-result.json` and `probe-result.json` written
  when `--evidence-dir` is given.
- `FAIL` (exit 2): probe invocation/JSON failure, same-host peer/hostname
  mismatch, cross-host capability/visibility/lock/stale/clock failure,
  forbidden share root, or argument error. The isolated directory is cleaned
  unless `--keep`.
- `NOT_RUN` (exit 2): no peer command configured (or probe itself returned
  `NOT_RUN`), including the current host with no VM. `check` also always
  reports `probe_status=NOT_RUN` because it is an availability check.

Synthetic fixture PASS/FAIL tests prove runner verification/cleanup without a
real VM; they are never a real second-host claim. Current real evidence is
`NOT_RUN` (see EVIDENCE.md and `vm-check.json`).

## 5. Cleanup and rollback

Runner cleanup (automatic unless `--keep`):

1. Remove the isolated `<host-share-root>/m24-vm-probe-*` directory after the
   probe; summary `cleanup.removed` records the result. If `--keep` was used,
   remove it manually after inspection.
2. Evidence outside the repo is retained for audit.

Operator cleanup after the probe:

1. Unmount the share in the guest; remove credentials.
2. Remove the temporary SMB share (`Remove-SmbShare -Name M24VmProbe -Force`)
   or NFS export (`exportfs -u ...`), then remove the empty host share root if
   it was created only for this probe.
3. Remove temporary firewall rules and any host/guest port forwards.
4. Stop/revert/remove the VM (or restore the pre-probe snapshot); remove the
   staged Node peer worker/Go binary from the guest and any temporary SSH key
   or `known_hosts` entry.
5. Never delete or modify production, WSL, 3090, `.dsh`, mailbox or live state.

Rollback of this repository slice: `git revert <vm-probe-commit>` (restores the
previous M2.4 gate/probe behavior; no shared state directory was ever mutated
outside the runner's isolated temp directory). Full M2.4 rollback remains:
remove the corresponding `probe*.json`, switch `shared.deployment` back to the
actual deployment shape, or revert the M2.4 commits.

## 6. Non-claims / limits

- No real VM was available on 2026-12-15; the real VM probe is `NOT_RUN`, no
  SMB/NFS or independent-host PASS is claimed.
- The runner verifies the peer-reported hostname against `--vm-host` and the
  local hostname; hostname identity is self-reported by the guest worker, not
  cryptographically attested.
- The runner does not create/configure VMs, shares or SSH credentials; those
  are owner/operator actions listed above.
- No production, WSL, 3090, `spec/`, wire or transport change; no push.
