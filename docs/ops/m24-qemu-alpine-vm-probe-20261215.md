# M2.4 lightweight VM probe: QEMU TCG + Alpine Linux (2026-12-15)

Status: **executed real VM probe: `PASS` (2026-12-15 18:10 local / 10:10 UTC).**
Initial plan/scripts were prepared first, then owner-authorized QEMU portable +
Alpine ISO were downloaded to an isolated directory, verified, and used for a
real multi-host probe. The VM was stopped and the temporary SMB share/user/ACL,
guest mounts, qcow2/ISO/QEMU assets and isolated work directory were removed
after evidence capture; evidence is retained outside the repo under
`obs/evidence/mail-fabric-m24-qemu-vm-probe-real-20261215/` (see §9). No
Hyper-V enablement, reboot, system service installation, production/WSL/3090
access or push. If the owner already has a ready independent VM, it still takes
priority over QEMU for future runs.

Tooling:

- `scripts/ops/m24-qemu-vm.mjs plan`: read-only JSON plan with resource,
  download, disk/ISO, QEMU launch, hostname, SMB/CIFS, peer, probe, cleanup
  and rollback details.
- `scripts/ops/m24-qemu-vm.mjs args --qemu-dir <dir> --disk <file> --iso <file>`:
  generates exact QEMU TCG install/run argv (`-accel tcg,thread=multi`,
  `-cpu max`, 2 vCPU/2 GB/20 GB, q35, virtio, user-net SSH hostfwd, RTC).
- `scripts/ops/m24-vm-probe.mjs check --qemu-dir <dir> --asset-dir <dir>`:
  detects portable QEMU (`qemu-system-x86_64.exe`, `qemu-img.exe`) and
  ISO/qcow2 assets; `probe` runs the existing `grant-probe --scope multi-host`
  with `--peer-cmd`/`--peer-dir` once the VM is ready.
- Tests: `scripts/ops/m24-qemu-vm.test.mjs` (plan/args/check, no downloads) and
  `scripts/ops/m24-vm-probe.test.mjs` (NOT_RUN/synthetic PASS/FAIL/cleanup).
  No production, WSL or 3090 data; do not place assets or share roots under
  WSL, `.dsh`, `.session-mailbox`, `dsh-docker`, `3090` or `production` paths.

## 1. VM resource and hostname

| Item | Value |
| --- | --- |
| Guest | Alpine Linux `alpine-virt-*-x86_64.iso` (Linux guest; no Hyper-V) |
| vCPU / RAM | 2 vCPU / 2048 MB (`-smp 2 -m 2048`) |
| Disk | 20 GB qcow2 (`qemu-img create -f qcow2 ... 20G`) |
| Accel | QEMU TCG (`-accel tcg,thread=multi`); no WHPX/KVM, no host reboot |
| Hostname | `m24-vm-b` (must differ from the Windows host; verify `hostname`) |
| Network | QEMU user-net + loopback SSH forward `127.0.0.1:2222->22` |
| Existing VM | If owner already has an independent VM, prefer it and skip §2/§3 |

## 2. Download and verify (owner action; not performed by scripts)

1. Obtain portable QEMU for Windows x64 from the official download page
   `https://www.qemu.org/download/#windows` (Windows build index
   `https://qemu.weilnetz.de/w64/`), or the verified npm portable package
   `qemu-portable-win32-x64@0.2.1` (QEMU 11.0.2, tarball at
   `https://registry.npmjs.org/qemu-portable-win32-x64/-/qemu-portable-win32-x64-0.2.1.tgz`,
   verify npm integrity `sha512-d/jNLNfjuD8VMq+oLk0Ad+5WFYyT9PJx/mBd5bxm+yCCNZ+NJfyF8c8DcGNrjY3QcFzlYQ7uEiOGqKQ3aniqkg==`).
   Extract to `<work-root>\qemu`; this package layout has binaries under
   `package\bin` (`qemu-system-x86_64.exe`, `qemu-img.exe`) and firmware/BIOS
   under `package\share\qemu`. Verify integrity/checksum and run
   `& "<work-root>\qemu\package\bin\qemu-system-x86_64.exe" --version`.
   QEMU needs `-L "<work-root>\qemu\package\share\qemu"` (the script
   `m24-qemu-vm.mjs args` auto-detects this or accepts `--qemu-share`).
2. Download the Alpine virt ISO from
   `https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/`
   (`alpine-virt-<version>-x86_64.iso`), verify its published `.sha256`, and
   save it as `<work-root>\alpine-virt.iso`.
3. Do not commit QEMU/ISO/disk assets or install system services; keep all
   assets under `<work-root>` outside the repository and outside production/
   WSL/3090 paths.

Placeholders: `<work-root>` (e.g. a dedicated directory on a non-production
drive), `<host-share-root>` (dir exported temporarily over SMB), `<evidence-dir>`
(outside the repo).

## 3. Disk, launch parameters and Alpine install

```powershell
New-Item -ItemType Directory -Force -Path "<work-root>","<work-root>\qemu"
& "<work-root>\qemu\package\bin\qemu-img.exe" create -f qcow2 "<work-root>\m24-vm-b.qcow2" 20G
```

Get the exact argv from the script (no launch by the script):

```powershell
node scripts/ops/m24-qemu-vm.mjs args `
  --qemu-dir "<work-root>\qemu\package\bin" `
  --qemu-share "<work-root>\qemu\package\share\qemu" `
  --disk "<work-root>\m24-vm-b.qcow2" `
  --iso "<work-root>\alpine-virt.iso"
```

The generated install argv is equivalent to:

```text
qemu-system-x86_64.exe -L "<work-root>/qemu/package/share/qemu"
  -accel tcg,thread=multi -cpu max -smp 2 -m 2048
  -machine q35 -drive "file=<work-root>/m24-vm-b.qcow2,if=virtio,format=qcow2"
  -cdrom "<work-root>/alpine-virt.iso" -boot d
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22
  -rtc base=utc,clock=host -nographic
```

Run argv is identical without `-cdrom ... -boot d` and with `-boot c`.
For an ephemeral probe the Alpine live ISO can be used directly with the
20 GiB qcow2 attached (no install-to-disk/reboot); the executed run used this
ephemeral mode. Installing to `vda` with `setup-alpine` is optional for a
persistent guest.

Install (serial console, `-nographic`):

1. Log in as `root` on the live ISO; run `setup-alpine`:
   hostname `m24-vm-b`, configure `eth0` DHCP, install to virtio disk `vda`
   (`sys` mode), set a root password or SSH key; reboot without the ISO using
   the run argv.
2. In the installed guest verify hostname and time, install required guest
   packages (needs guest outbound network via QEMU user-net):

```sh
hostname                       # must print m24-vm-b, different from host
date -u                        # enable chrony/NTP; probe rejects offset > 5 s
apk update && apk add openssh cifs-utils chrony
rc-update add sshd && rc-service sshd start
rc-update add chronyd && rc-service chronyd start
mkdir -p /root/.ssh && chmod 700 /root/.ssh
# append the host public key generated below to /root/.ssh/authorized_keys
```

Host temporary SSH key (no secret committed; delete on cleanup):

```powershell
ssh-keygen -t ed25519 -C m24-vm-probe -f "<work-root>\m24-vm-key"
# copy "<work-root>\m24-vm-key.pub" into guest /root/.ssh/authorized_keys
ssh -p 2222 -i "<work-root>\m24-vm-key" -o StrictHostKeyChecking=accept-new `
  -o UserKnownHostsFile="<work-root>\known_hosts" root@127.0.0.1 true
```

## 4. Temporary SMB share and guest CIFS mount

Host (PowerShell; owner-approved change on host, temporary user/share only;
never put the password in repo/chat):

```powershell
$ShareRoot = "<host-share-root>"
New-Item -ItemType Directory -Force -Path $ShareRoot
$pw = Read-Host -AsSecureString "Temp probe SMB password"
New-LocalUser -Name m24vmprobe -Password $pw -AccountNeverExpires -PasswordNeverExpires
icacls $ShareRoot /grant "m24vmprobe:(OI)(CI)M"
New-SmbShare -Name M24VmProbe -Path $ShareRoot -FullAccess m24vmprobe
Get-Service LanmanServer          # SMB server must be running
Test-NetConnection 127.0.0.1 -Port 445
```

QEMU user-net exposes the host loopback through its default user-network
gateway; `node scripts/ops/m24-qemu-vm.mjs plan` prints the exact address
(placeholder `<qemu-host-gateway>` below). SSH hostfwd binds only
`127.0.0.1:2222`. If host firewall blocks SMB from the QEMU process, add a
temporary rule scoped to the probe (owner approval) and remove it in cleanup;
do not open production services.

Guest CIFS mount (credentials file mode 600; remove in cleanup):

```sh
mkdir -p /mnt/m24vmprobe
cat >/root/.smbcred <<'EOF'
username=m24vmprobe
password=<temp-password>
domain=
EOF
chmod 600 /root/.smbcred
mount -t cifs //<qemu-host-gateway>/M24VmProbe /mnt/m24vmprobe \
  -o vers=3.0,credentials=/root/.smbcred,cache=none,actimeo=0,iocharset=utf8
echo probe >/mnt/m24vmprobe/smoke.txt
cat /mnt/m24vmprobe/smoke.txt
rm -f /mnt/m24vmprobe/smoke.txt
```

Confirm the same file is visible on the host under `<host-share-root>`. The
mount must allow create/rename/fsync, exclusive create (`O_EXCL`) and stale-mtime
takeover; the probe checks these from the guest.

## 5. Guest peer worker and `--peer-cmd`

Prefer the Go static binary (musl-compatible, no Node/glibc dependency); Node on
Alpine is an alternative only if the owner installs Alpine's `nodejs` package.

Go static (build on host from repo root; copy via SSH; no guest internet
needed after copy):

```powershell
cd <mail-fabric-repo>
$env:GOOS = "linux"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
go build -trimpath -ldflags="-s -w" -o "<work-root>\mf-quota-linux-amd64" ./cmd/mf-quota
ssh -p 2222 -i "<work-root>\m24-vm-key" -o UserKnownHostsFile="<work-root>\known_hosts" `
  root@127.0.0.1 "mkdir -p /opt/mf"
scp -P 2222 -i "<work-root>\m24-vm-key" -o UserKnownHostsFile="<work-root>\known_hosts" `
  "<work-root>\mf-quota-linux-amd64" root@127.0.0.1:/opt/mf/mf-quota
ssh -p 2222 -i "<work-root>\m24-vm-key" -o UserKnownHostsFile="<work-root>\known_hosts" `
  root@127.0.0.1 "chmod +x /opt/mf/mf-quota"
```

Peer command JSON array (pass to existing `m24-vm-probe.mjs` / `grant-probe`):

```json
["ssh","-p","2222","-i","<work-root>/m24-vm-key","-o","UserKnownHostsFile=<work-root>/known_hosts","-o","StrictHostKeyChecking=accept-new","root@127.0.0.1","/opt/mf/mf-quota","__probe-peer"]
```

Node alternative (Alpine `apk add nodejs`; copy `grant-quota-probe-peer.mjs` to
`/opt/mf/grant-quota-probe-peer.mjs`):

```json
["ssh","-p","2222","-i","<work-root>/m24-vm-key","-o","UserKnownHostsFile=<work-root>/known_hosts","-o","StrictHostKeyChecking=accept-new","root@127.0.0.1","node","/opt/mf/grant-quota-probe-peer.mjs"]
```

The existing probe appends `<peer-dir> <token>` to the peer command; SSH
forwards both to the guest worker.

## 6. Probe commands and PASS/FAIL/NOT_RUN

Availability (read-only; detects portable QEMU/ISO/qcow2 if present; current
host without assets returns `NOT_RUN`):

```powershell
node scripts/ops/m24-vm-probe.mjs check `
  --qemu-dir "<work-root>\qemu" --asset-dir "<work-root>"
```

Launch the VM with the generated run argv in a separate terminal, then run:

```powershell
node scripts/ops/m24-vm-probe.mjs probe `
  --share-root "<host-share-root>" `
  --vm-host m24-vm-b `
  --peer-share-root /mnt/m24vmprobe `
  --peer-cmd '<json-array-above>' `
  --evidence-dir "<evidence-dir>"
```

The runner creates `<host-share-root>\m24-vm-probe-*`, maps it to
`/mnt/m24vmprobe/m24-vm-probe-*`, invokes existing
`grant-probe --scope multi-host --peer-cmd ... --peer-dir ...`, verifies the
peer-reported hostname equals `m24-vm-b` and differs from the host, and checks
bidirectional visibility/capability, exclusive lock, stale takeover, monotonic/
wall clock and 5 s offset. It removes the isolated temp directory unless
`--keep`.

- `PASS` (exit 0): the above checks and `cross_host_visibility` /
  `cross_host_clock_offset` all PASS; evidence written.
- `FAIL` (exit 2): probe/SSH/CIFS/visibility/lock/stale/clock failure, same
  host, hostname mismatch, forbidden path or argument error.
- `NOT_RUN` (exit 2): no VM/peer configured or probe returned `NOT_RUN`;
  `plan`/`check` are `NOT_RUN` until a real VM is provided and probed.

Initial plan/check evidence (before owner authorization) was `NOT_RUN` (no
QEMU/ISO/VM assets; see
`obs/evidence/mail-fabric-m24-qemu-vm-probe-20261215/`). After the authorized
downloads and VM run on 2026-12-15, the real probe result is `PASS` — see §9 and
`obs/evidence/mail-fabric-m24-qemu-vm-probe-real-20261215/`. Synthetic fixture
PASS/FAIL remains test-only.

## 7. Cleanup and rollback

Runner cleanup: deletes only its isolated temp subdirectory under
`<host-share-root>` unless `--keep`; evidence outside the repo is retained.

Guest cleanup (after probe):

```sh
umount /mnt/m24vmprobe
rm -f /root/.smbcred /opt/mf/mf-quota /opt/mf/grant-quota-probe-peer.mjs
rm -rf /root/.ssh/authorized_keys /root/.ssh  # only if created for this probe
```

Host cleanup (PowerShell; exact names used in §4):

```powershell
# stop only the probe QEMU process (or close its console)
Stop-Process -Name qemu-system-x86_64 -ErrorAction SilentlyContinue
Remove-SmbShare -Name M24VmProbe -Force
Remove-LocalUser -Name m24vmprobe -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force "<host-share-root>"   # only if created for probe
Remove-Item -Recurse -Force "<work-root>"         # qemu/ISO/qcow2/key/known_hosts/artifact
```

Remove any temporary firewall rule created for the probe and any temporary
SSH key/`known_hosts` entry. Never delete production, WSL, 3090, `.dsh`,
`.session-mailbox` or live mailbox data.

Repository rollback: `git revert <qemu-plan-commit>` (restores the prior VM
runner/docs; no shared state outside the isolated temp dir was touched). The
existing M2.4 gate rollback remains: revert the gate/probe commits or restore
the prior config/evidence; remove `probe*.json` to fail closed.

## 8. Owner actions / blockers (pre-execution checklist)

Before owner authorization the `check` result was `NOT_RUN` (`available=false`):
no QEMU/VMware/VirtualBox/Hyper-V VM candidate; Hyper-V features disabled;
firmware/SLAT virtualization unavailable; no QEMU binaries or Alpine ISO/qcow2
assets.

Required owner actions (now completed for the 2026-12-15 run):

1. Download/extract portable QEMU and Alpine virt ISO into `<work-root>` (or
   provide an existing independent VM, which takes precedence).
2. Approve creating the temporary Windows SMB user/share/ACL on
   `<host-share-root>` (and any temporary firewall rule if loopback SMB is
   blocked), then remove them after the probe.
3. Allow the host to run the local QEMU process and SSH loopback forward
   `127.0.0.1:2222`; no Hyper-V installation or reboot is needed.
4. Run `check` with `--qemu-dir`/`--asset-dir`, create the Alpine disk, build
   the static Go peer (or install Alpine Node), mount CIFS, then run `probe`
   with `--peer-cmd`/`--peer-share-root`.

## 9. Actual execution result (2026-12-15 18:10 local / 10:10 UTC)

- QEMU portable: npm package `qemu-portable-win32-x64@0.2.1`, tarball 90,162,384
  bytes, SHA512 integrity matched npm metadata
  (`sha512-d/jNLNfjuD8VMq+oLk0Ad+5WFYyT9PJx/mBd5bxm+yCCNZ+NJfyF8c8DcGNrjY3QcFzlYQ7uEiOGqKQ3aniqkg==`);
  `qemu-system-x86_64.exe` / `qemu-img.exe` version **11.0.2**. Extracted to
  isolated `<work-root>\qemu\package`; firmware loaded via
  `-L <work-root>\qemu\package\share\qemu`.
- Alpine ISO: `alpine-virt-3.25.0-x86_64.iso` (71,303,168 bytes), SHA256
  `185c413aa9120a3a44caa6a63f8591fd4780f20a551fd3f9a7c96851f3c83360` matched
  published `.sha256`. Guest kernel `7.3.7-1-virt`, Alpine 3.25.0.
- Disk: 20 GiB qcow2 (`virtual size: 20 GiB`, attached via virtio).
- VM: QEMU TCG (`-accel tcg,thread=multi -cpu max -smp 2 -m 2048 -machine q35`),
  hostname `m24-vm-b` (verified via guest `hostname`, distinct from host),
  QEMU user-net with loopback SSH forward `127.0.0.1:2222->22`, `-rtc
  base=utc,clock=host`. No Hyper-V/WHPX, no reboot, no system service install.
- Shared volume: temporary Windows local user `m24vmprobe` + SMB share
  `M24VmProbe` over isolated `<work-root>\share`; guest mounted CIFS with
  `vers=3.0,credentials=...,cache=none,actimeo=0,iocharset=utf8`; round-trip
  file visibility verified in both directions before the probe.
- Peer: Go static ELF built on host with `GOOS=linux GOARCH=amd64 CGO_ENABLED=0`
  from repo `cmd/mf-quota`, copied to guest `/opt/mf/mf-quota`, invoked via
  `--peer-cmd` SSH argv with hidden `__probe-peer` and `--peer-dir
  /mnt/m24vmprobe/<isolated>/shared`.
- Probe result: **PASS** (exit 0). All probe checks PASS (including optional
  `dir_fsync` PASS on this CIFS mount); `cross_host_visibility` PASS
  (reads=64, mismatches=0, partial_reads=0, child_value_seen=true,
  parent_lock_preserved=true, stale_lock_owner=true, all peer capabilities
  true); `cross_host_clock_offset` PASS (offset -210 ms, uncertainty 552 ms,
  tolerance 5000 ms, peer monotonic/wall OK). Runner verification confirmed
  `vm_host_distinct=true`, `vm_host_matches=true`, lock/stale/visibility/clock
  all OK, isolated temp dir cleaned (`cleanup.removed=true`).
- Evidence retained outside repo:
  `obs/evidence/mail-fabric-m24-qemu-vm-probe-real-20261215/`
  (`pass/vm-probe-result.json`, `pass/probe-result.json`,
  `probe-pass.console.txt`, `vm-download-and-runtime-info.json`, `cleanup.txt`).
- Cleanup performed: guest unmounted CIFS and powered off; QEMU process
  stopped; temporary SMB share `M24VmProbe` removed; local user `m24vmprobe`
  removed; share root/ACL, SSH key/known_hosts/credentials and entire isolated
  `<work-root>` (QEMU/ISO/qcow2/static binary/logs) deleted; ports 2222/4444
  closed; no scheduled task/service/Hyper-V change; evidence directory kept.
  No production/WSL/3090/3109 touched; no push.
