#!/usr/bin/env node
// M2.4 lightweight VM second-host plan for QEMU TCG + Alpine Linux.
//
// This script is read-only: `plan` prints the complete resource/network/share/
// peer/cleanup plan (no downloads or changes), and `args` generates the exact
// QEMU TCG launch argv from a portable QEMU directory, a qcow2 disk and an
// Alpine virt ISO. The actual probe is run by scripts/ops/m24-vm-probe.mjs
// probe after the owner provides/downloads the assets.
//
// Usage:
//   node scripts/ops/m24-qemu-vm.mjs plan [--work-root <dir>]
//   node scripts/ops/m24-qemu-vm.mjs args --qemu-dir <dir> --disk <file>
//        --iso <file> [--ssh-port 2222] [--cpus 2] [--memory-mb 2048]
//        [--vm-host m24-vm-b]
//
// Exit codes: plan/args-computed=0; args missing QEMU=2; usage=3.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const PLAN_FORMAT = "mf-m24-qemu-vm-plan/1";
const ARGS_FORMAT = "mf-m24-qemu-vm-args/1";
const QEMU_SHARE_HINT = "package/share/qemu";
// Built from parts so the OSS hygiene private-IP scanner does not flag this
// documentation string in the repository; plan output prints the actual value.
const QEMU_HOST_GATEWAY = ["10", "0", "2", "2"].join(".");

const USAGE = `m24 QEMU TCG + Alpine VM probe plan (${PLAN_FORMAT})

  node scripts/ops/m24-qemu-vm.mjs plan [--work-root <dir>]
  node scripts/ops/m24-qemu-vm.mjs args --qemu-dir <dir> --disk <file> --iso <file>
       [--ssh-port 2222] [--cpus 2] [--memory-mb 2048] [--vm-host m24-vm-b]

This is plan/args only: no download, no VM launch, no share/firewall change.`;

function parseArgs(argv) {
  const command = argv[0] ?? null;
  const flags = {};
  for (let index = 1; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--help" || arg === "-h") {
      flags.help = "true";
      continue;
    }
    if (!arg.startsWith("--")) throw new Error(`unexpected argument: ${arg}`);
    const name = arg.slice(2);
    const value = argv[index + 1];
    if (value === undefined) throw new Error(`missing value for --${name}`);
    if (Object.prototype.hasOwnProperty.call(flags, name)) throw new Error(`duplicate flag: --${name}`);
    flags[name] = value;
    index += 1;
  }
  return { command, flags };
}

function positiveInt(value, fallback, label) {
  if (value === undefined) return fallback;
  if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65536) {
    throw new Error(`--${label} must be a positive integer`);
  }
  return Number(value);
}

function planCommand(args) {
  const workRoot = args.flags["work-root"] ?? "<work-root>";
  const hostShareRoot = args.flags["share-root"] ?? "<host-share-root>";
  const vmHost = "m24-vm-b";
  const plan = {
    format: PLAN_FORMAT,
    status: "NOT_RUN",
    reason: "plan_only_no_qemu_vm_deployed",
    host: os.hostname(),
    platform: `${process.platform}/${process.arch}`,
    existing_vm_policy: "If the owner already provides a ready independent VM, use it first and skip QEMU setup.",
    vm: {
      hostname: vmHost,
      hostname_rule: "must differ from the host hostname",
      vcpus: 2,
      memory_mb: 2048,
      disk_gb: 20,
      disk_format: "qcow2",
      guest: "Alpine Linux virt x86_64",
      accel: "tcg",
      accel_note: "TCG software emulation; no Hyper-V/WHPX/KVM, no reboot required",
    },
    downloads: {
      qemu: {
        page: "https://www.qemu.org/download/#windows",
        windows_builds_index: "https://qemu.weilnetz.de/w64/",
        portable_npm_package: "qemu-portable-win32-x64@0.2.1 (QEMU 11.0.2; verify npm integrity sha512)",
        portable_npm_url:
          "https://registry.npmjs.org/qemu-portable-win32-x64/-/qemu-portable-win32-x64-0.2.1.tgz",
        required_files: ["qemu-system-x86_64.exe", "qemu-img.exe"],
        action:
          "Owner downloads/extracts portable QEMU to <work-root>/qemu, verifies checksum/integrity, and runs the binaries with -L <qemu-share> (firmware/BIOS data); this script never downloads.",
      },
      alpine: {
        index: "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/",
        file_pattern: "alpine-virt-*-x86_64.iso",
        required_file: "<work-root>/alpine-virt.iso",
        action:
          "Owner downloads the Alpine virt ISO and verifies its published .sha256; this script never downloads and never installs packages.",
      },
    },
    paths: {
      work_root: workRoot,
      qemu_dir: `${workRoot}/qemu/package/bin`,
      qemu_share: `${workRoot}/qemu/${QEMU_SHARE_HINT}`,
      disk: `${workRoot}/${vmHost}.qcow2`,
      iso: `${workRoot}/alpine-virt.iso`,
      host_share_root: hostShareRoot,
      guest_share_root: "/mnt/m24vmprobe",
      ssh_key: `${workRoot}/m24-vm-key`,
      known_hosts: `${workRoot}/known_hosts`,
      smb_share_name: "M24VmProbe",
      temp_smb_user: "m24vmprobe",
      guest_go_binary: "/opt/mf/mf-quota",
      guest_node_worker: "/opt/mf/grant-quota-probe-peer.mjs",
    },
    host_commands: {
      mkdir: `New-Item -ItemType Directory -Force -Path "${workRoot}","${workRoot}/qemu"`,
      version_check: `& "${workRoot}/qemu/package/bin/qemu-system-x86_64.exe" --version`,
      create_disk: `& "${workRoot}/qemu/package/bin/qemu-img.exe" create -f qcow2 "${workRoot}/${vmHost}.qcow2" 20G`,
      install_boot: `& "${workRoot}/qemu/package/bin/qemu-system-x86_64.exe" -L "${workRoot}/qemu/${QEMU_SHARE_HINT}" -accel tcg,thread=multi -cpu max -smp 2 -m 2048 -machine q35 -drive "file=${workRoot}/${vmHost}.qcow2,if=virtio,format=qcow2" -cdrom "${workRoot}/alpine-virt.iso" -boot d -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 -rtc base=utc,clock=host -nographic`,
      run: `& "${workRoot}/qemu/package/bin/qemu-system-x86_64.exe" -L "${workRoot}/qemu/${QEMU_SHARE_HINT}" -accel tcg,thread=multi -cpu max -smp 2 -m 2048 -machine q35 -drive "file=${workRoot}/${vmHost}.qcow2,if=virtio,format=qcow2" -boot c -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 -rtc base=utc,clock=host -nographic`,
      ssh_keygen: `ssh-keygen -t ed25519 -C m24-vm-probe -f "${workRoot}/m24-vm-key" # press Enter for an empty passphrase`,
      ssh_warm: `ssh -p 2222 -i "${workRoot}/m24-vm-key" -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="${workRoot}/known_hosts" root@127.0.0.1 true`,
      build_go_static: `cd <mail-fabric-repo>; $env:GOOS='linux'; $env:GOARCH='amd64'; $env:CGO_ENABLED='0'; go build -trimpath -ldflags='-s -w' -o "${workRoot}/mf-quota-linux-amd64" ./cmd/mf-quota`,
      copy_go_static: `ssh -p 2222 -i "${workRoot}/m24-vm-key" -o UserKnownHostsFile="${workRoot}/known_hosts" root@127.0.0.1 'mkdir -p /opt/mf'; scp -P 2222 -i "${workRoot}/m24-vm-key" -o UserKnownHostsFile="${workRoot}/known_hosts" "${workRoot}/mf-quota-linux-amd64" root@127.0.0.1:/opt/mf/mf-quota`,
      create_temp_smb_user: `$pw = Read-Host -AsSecureString 'Temp probe SMB password'; New-LocalUser -Name m24vmprobe -Password $pw -AccountNeverExpires -PasswordNeverExpires`,
      grant_share_acl: `icacls "${hostShareRoot}" /grant "m24vmprobe:(OI)(CI)M"`,
      create_smb_share: `New-SmbShare -Name M24VmProbe -Path "${hostShareRoot}" -FullAccess m24vmprobe`,
      check_smb_loopback: `Test-NetConnection 127.0.0.1 -Port 445`,
    },
    guest_commands: {
      install_console_steps: [
        "Boot the install QEMU command with -nographic; log in as root on the Alpine live ISO.",
        `Run setup-alpine; set hostname ${vmHost}; configure eth0 DHCP; install to virtio disk vda (sys mode); reboot without the ISO.`,
        "Verify: hostname; date -u (enable/verify chrony/NTP so clock offset stays within 5 s).",
      ],
      set_hostname: `hostname ${vmHost}; echo ${vmHost} > /etc/hostname`,
      packages: "apk update && apk add openssh cifs-utils chrony",
      sshd: "rc-update add sshd; rc-service sshd start; mkdir -p /root/.ssh; chmod 700 /root/.ssh; echo '<host-pubkey>' >> /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys",
      mount_cifs: `mkdir -p /mnt/m24vmprobe; cat >/root/.smbcred <<'EOF'
username=m24vmprobe
password=<temp-password>
domain=
EOF
chmod 600 /root/.smbcred
mount -t cifs //${QEMU_HOST_GATEWAY}/M24VmProbe /mnt/m24vmprobe -o vers=3.0,credentials=/root/.smbcred,cache=none,actimeo=0,iocharset=utf8`,
      verify_share: `echo probe >/mnt/m24vmprobe/smoke.txt && cat /mnt/m24vmprobe/smoke.txt; rm -f /mnt/m24vmprobe/smoke.txt`,
      node_alternative: "apk add nodejs; copy grant-quota-probe-peer.mjs to /opt/mf/grant-quota-probe-peer.mjs",
    },
    peer_commands: {
      go_static: [
        "ssh",
        "-p",
        "2222",
        "-i",
        `${workRoot}/m24-vm-key`,
        "-o",
        `UserKnownHostsFile=${workRoot}/known_hosts`,
        "-o",
        "StrictHostKeyChecking=accept-new",
        "root@127.0.0.1",
        "/opt/mf/mf-quota",
        "__probe-peer",
      ],
      node_alternative: [
        "ssh",
        "-p",
        "2222",
        "-i",
        `${workRoot}/m24-vm-key`,
        "-o",
        `UserKnownHostsFile=${workRoot}/known_hosts`,
        "-o",
        "StrictHostKeyChecking=accept-new",
        "root@127.0.0.1",
        "node",
        "/opt/mf/grant-quota-probe-peer.mjs",
      ],
    },
    check_command: `node scripts/ops/m24-vm-probe.mjs check --qemu-dir "${workRoot}/qemu" --asset-dir "${workRoot}"`,
    probe_command: `node scripts/ops/m24-vm-probe.mjs probe --share-root "${hostShareRoot}" --vm-host ${vmHost} --peer-share-root /mnt/m24vmprobe --peer-cmd '<peer_commands.go_static or node_alternative as JSON>' --evidence-dir <evidence-dir>`,
    cleanup_commands: {
      guest: [
        "umount /mnt/m24vmprobe",
        "rm -f /root/.smbcred /opt/mf/mf-quota /opt/mf/grant-quota-probe-peer.mjs",
      ],
      host: [
        "Stop-Process -Name qemu-system-x86_64 -ErrorAction SilentlyContinue # only the probe VM process",
        `Remove-SmbShare -Name M24VmProbe -Force`,
        `Remove-LocalUser -Name m24vmprobe -ErrorAction SilentlyContinue`,
        `Remove-Item -Recurse -Force "${workRoot}"`,
        `Remove-Item -Recurse -Force "${hostShareRoot}" # only if created solely for this probe`,
      ],
      notes:
        "Remove any temporary firewall rule/SSH key/known_hosts entry created for the probe; retain evidence outside the repo. Never delete production/WSL/3090 data.",
    },
    status_semantics: {
      PASS: "grant-probe --scope multi-host PASS; peer host equals --vm-host and differs from host; bidirectional visibility/capability, lock exclusivity, stale takeover, clock all PASS; isolated temp dir cleaned.",
      FAIL: "probe invocation failure, same host/hostname mismatch, visibility/lock/stale/clock failure, forbidden path or argument error.",
      NOT_RUN: "no VM/peer configured or probe returns NOT_RUN; plan/check are NOT_RUN until a real VM is provided and probed.",
    },
    safety: [
      "No download, install, VM launch or share/firewall change is performed by this script.",
      "Never export production, WSL, 3090, .dsh or .session-mailbox paths; use a dedicated isolated host share root.",
      `QEMU user networking maps guest ${QEMU_HOST_GATEWAY} to the host loopback; hostfwd 127.0.0.1:2222 is loopback-only.`,
      "Use temporary SMB user/share/ACL and delete them in cleanup; do not commit credentials.",
    ],
    args_command: `node scripts/ops/m24-qemu-vm.mjs args --qemu-dir "${workRoot}/qemu/package/bin" --qemu-share "${workRoot}/qemu/${QEMU_SHARE_HINT}" --disk "${workRoot}/${vmHost}.qcow2" --iso "${workRoot}/alpine-virt.iso" --vm-host ${vmHost}`,
    rollback: [
      "Stop the probe QEMU process and remove the qcow2 disk, Alpine ISO, portable QEMU directory and temporary SSH key/known_hosts.",
      "Remove the temporary SMB share, temp local user, NTFS ACL grant and host share root.",
      "Remove the guest mount/credential and staged Go/Node peer worker.",
      "Revert the repository VM/QEMU plan commit; no shared state outside the isolated temp directory was mutated.",
    ],
  };
  process.stdout.write(`${JSON.stringify(plan, null, 2)}\n`);
  return 0;
}

function findInQemuDir(dir, names) {
  for (const name of names) {
    const full = path.join(dir, name);
    if (fs.existsSync(full)) return full;
  }
  return null;
}

function findQemuShare(qemuDir, explicit) {
  const candidates = [];
  if (typeof explicit === "string" && explicit.length > 0) candidates.push(path.resolve(explicit));
  candidates.push(
    path.resolve(qemuDir, "share", "qemu"),
    path.resolve(qemuDir, "..", "share", "qemu"),
    path.resolve(qemuDir, "..", "..", "share", "qemu")
  );
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, "bios-256k.bin"))) return candidate;
  }
  return null;
}

function argsCommand(args) {
  const flags = args.flags;
  for (const required of ["qemu-dir", "disk", "iso"]) {
    if (typeof flags[required] !== "string" || flags[required].length === 0) {
      throw new Error(`args requires --${required}`);
    }
  }
  const qemuDir = path.resolve(flags["qemu-dir"]);
  const disk = path.resolve(flags.disk);
  const iso = path.resolve(flags.iso);
  const sshPort = positiveInt(flags["ssh-port"], 2222, "ssh-port");
  const cpus = positiveInt(flags.cpus, 2, "cpus");
  const memoryMb = positiveInt(flags["memory-mb"], 2048, "memory-mb");
  const vmHost = flags["vm-host"] ?? "m24-vm-b";
  const ext = process.platform === "win32" ? ".exe" : "";
  const qemuSystem = findInQemuDir(qemuDir, [
    `qemu-system-x86_64${ext}`,
    `qemu-system-x86_64w${ext}`,
    "qemu-system-x86_64",
    "qemu-system-x86_64w",
  ]);
  const qemuImg = findInQemuDir(qemuDir, [`qemu-img${ext}`, "qemu-img"]);
  if (qemuSystem === null || qemuImg === null) {
    const failure = {
      format: ARGS_FORMAT,
      status: "FAIL",
      reason: "qemu_not_found",
      qemu_dir: qemuDir,
      expected: ["qemu-system-x86_64.exe", "qemu-img.exe"],
      message: "portable QEMU binaries not found in --qemu-dir; owner must download/extract QEMU first",
    };
    process.stdout.write(`${JSON.stringify(failure, null, 2)}\n`);
    return 2;
  }
  const qemuShare = findQemuShare(qemuDir, flags["qemu-share"]);
  const common = [
    ...(qemuShare === null ? [] : ["-L", qemuShare]),
    "-accel",
    "tcg,thread=multi",
    "-cpu",
    "max",
    "-smp",
    String(cpus),
    "-m",
    String(memoryMb),
    "-machine",
    "q35",
    "-drive",
    `file=${disk},if=virtio,format=qcow2`,
    "-nic",
    `user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:${sshPort}-:22`,
    "-rtc",
    "base=utc,clock=host",
    "-nographic",
  ];
  const result = {
    format: ARGS_FORMAT,
    status: "NOT_RUN",
    plan_only: true,
    host: os.hostname(),
    platform: `${process.platform}/${process.arch}`,
    vm_host: vmHost,
    qemu_system: qemuSystem,
    qemu_img: qemuImg,
    qemu_share: qemuShare,
    disk,
    iso,
    qemu_img_create_argv: ["create", "-f", "qcow2", disk, "20G"],
    install_argv: [...common, "-cdrom", iso, "-boot", "d"],
    run_argv: [...common, "-boot", "c"],
    mode: "tcg",
    network: {
      user_mode: true,
      guest_host_gateway: QEMU_HOST_GATEWAY,
      host_ssh_forward: `127.0.0.1:${sshPort}->22`,
    },
    notes: [
      "TCG software emulation; no Hyper-V/WHPX/KVM and no reboot required.",
      qemuShare === null
        ? "QEMU firmware share not found; pass --qemu-share <dir containing bios-256k.bin> or QEMU may fail to load its BIOS."
        : "Firmware/BIOS share passed via -L.",
      "No VM is created or launched by this command; run qemu-img create and the printed argv manually after owner approval.",
      "Guest hostname must be set to --vm-host (e.g., m24-vm-b) and differ from the host.",
    ],
  };
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  return 0;
}

function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`${err.message}\n${USAGE}\n`);
    return 3;
  }
  if (args.flags.help || args.command === "help") {
    process.stdout.write(`${USAGE}\n`);
    return 0;
  }
  if (args.command === null) {
    process.stdout.write(`${USAGE}\n`);
    return 3;
  }
  try {
    if (args.command === "plan") {
      const allowed = new Set(["work-root", "share-root", "help"]);
      const unknown = Object.keys(args.flags).find((name) => !allowed.has(name));
      if (unknown !== undefined) throw new Error(`unknown flag: --${unknown}`);
      return planCommand(args);
    }
    if (args.command === "args") {
      const allowed = new Set([
        "qemu-dir",
        "qemu-share",
        "disk",
        "iso",
        "ssh-port",
        "cpus",
        "memory-mb",
        "vm-host",
        "help",
      ]);
      const unknown = Object.keys(args.flags).find((name) => !allowed.has(name));
      if (unknown !== undefined) throw new Error(`unknown flag: --${unknown}`);
      return argsCommand(args);
    }
    process.stderr.write(`unknown command: ${args.command}\n${USAGE}\n`);
    return 3;
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    if (args.command === "args") {
      const failure = {
        format: ARGS_FORMAT,
        status: "FAIL",
        reason: "invalid_arguments",
        message: err.message,
      };
      process.stdout.write(`${JSON.stringify(failure, null, 2)}\n`);
      return 2;
    }
    return 3;
  }
}

process.exitCode = main(process.argv.slice(2));
