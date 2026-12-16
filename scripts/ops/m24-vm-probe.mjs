#!/usr/bin/env node
// M2.4 VM second-host probe runner and host availability check.
//
// Commands:
//   node scripts/ops/m24-vm-probe.mjs check [--asset-dir <dir> ...]
//   node scripts/ops/m24-vm-probe.mjs probe --share-root <host-dir>
//        [--vm-host <guest-hostname>] [--peer-cmd <json-argv-array>]
//        [--peer-share-root <guest-share-root>] [--peer-dir <guest-shared-dir>]
//        [--evidence-dir <dir>] [--now <RFC3339>] [--keep]
//
// `check` is read-only and reports the VM/network/backend availability checklist;
// it always reports probe_status=NOT_RUN (the probe itself has not run).
// `probe` creates an isolated temporary state directory under --share-root,
// invokes the existing Node `grant-probe --scope multi-host` with the existing
// --peer-cmd/--peer-dir flags, verifies the returned cross-host checks and
// cleans the isolated directory up (unless --keep). It never touches
// production, WSL or 3090 paths.
//
// Exit codes: 0 = PASS (probe) or check completed; 2 = FAIL/NOT_RUN (probe) or
// usage/config error; 3 = CLI usage error.

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const TOOL_CHECK = "mf-m24-vm-probe-check/1";
const TOOL_PROBE = "mf-m24-vm-probe/1";
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const NODE_CLI = path.join(ROOT, "packages", "core", "impl", "node", "src", "quota-cli.mjs");
const VM_ASSET_EXTENSIONS = new Set([".vhdx", ".vhd", ".vmdk", ".vdi", ".ova", ".ovf", ".iso", ".qcow2"]);
const FORBIDDEN_SHARE_PATTERNS = [
  { id: "wsl", test: (value) => /(^|\/)wsl(\$)?(\/|$)/i.test(value) || /^\/mnt\/[a-z]\//i.test(value) },
  { id: "dsh", test: (value) => /(^|\/)\.dsh(\/|$)/i.test(value) || /(^|\/)\.session-mailbox(\/|$)/i.test(value) },
  {
    id: "production",
    test: (value) =>
      /dsh-docker/i.test(value) || /(^|[\s/_.-])(3090|production)([\s/_.-]|$)/i.test(value),
  },
];

const USAGE = `m24 VM second-host probe (${TOOL_PROBE})

  node scripts/ops/m24-vm-probe.mjs check [--asset-dir <dir> ...] [--qemu-dir <dir>]
  node scripts/ops/m24-vm-probe.mjs probe --share-root <host-dir> [options]

Probe options:
  --share-root <host-dir>       host path of the SMB/NFS shared volume root (required)
  --vm-host <guest-hostname>    expected guest hostname; must differ from this host
  --peer-cmd <json-argv-array>  peer command (existing grant-probe --peer-cmd format)
  --peer-share-root <guest-dir> guest path corresponding to --share-root
  --peer-dir <guest-dir>        explicit guest shared directory (overrides --peer-share-root)
  --evidence-dir <dir>          write vm-probe-result.json and probe-result.json
  --now <RFC3339>               probe timestamp
  --keep                        keep the isolated temporary directory
  --help

Safety: paths under WSL, .dsh/.session-mailbox, dsh-docker, 3090 or production
segments are refused. Only the isolated temp subdir created by this script is
removed; VM/SMB/NFS cleanup remains an operator step (see rollback output).`;

function truncate(value, limit = 300) {
  const text = String(value ?? "");
  return text.length > limit ? `${text.slice(0, limit)}...` : text;
}

function spawnCheck(command, args, options = {}) {
  try {
    return spawnSync(command, args, {
      encoding: "utf8",
      windowsHide: true,
      timeout: options.timeout ?? 15_000,
      ...options,
    });
  } catch (err) {
    return { status: null, stdout: "", stderr: err.message, error: err };
  }
}

function whichCommand(name) {
  if (process.platform === "win32") {
    const result = spawnCheck("where.exe", [name]);
    if (result.status !== 0) return null;
    const first = (result.stdout ?? "").split(/\r?\n/).map((line) => line.trim()).find(Boolean);
    return first ?? null;
  }
  const result = spawnCheck("which", [name]);
  if (result.status !== 0) return null;
  const first = (result.stdout ?? "").split(/\r?\n/).map((line) => line.trim()).find(Boolean);
  return first ?? null;
}

function powershellJson(script) {
  if (process.platform !== "win32") return { ok: false, error: "not windows" };
  const wrapped = `$ErrorActionPreference='SilentlyContinue'; [Console]::OutputEncoding=[Text.Encoding]::UTF8; ${script}`;
  const result = spawnCheck("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", wrapped], {
    timeout: 20_000,
  });
  if (result.status !== 0) {
    return { ok: false, error: truncate(result.stderr || result.stdout || "powershell failed") };
  }
  const raw = (result.stdout ?? "").replace(/^\uFEFF/, "").trim();
  if (raw.length === 0) return { ok: false, error: "empty powershell output" };
  try {
    return { ok: true, value: JSON.parse(raw) };
  } catch (err) {
    return { ok: false, error: `cannot parse powershell json: ${err.message}` };
  }
}

function scanVmAssets(dirs) {
  const found = [];
  const walk = (dir, depth) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.isFile() && VM_ASSET_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
        let size = null;
        try {
          size = fs.statSync(full).size;
        } catch {
          size = null;
        }
        found.push({ path: full, size });
      } else if (entry.isDirectory() && depth > 0) {
        // Never descend into WSL assets.
        if (/(^|[\\/])wsl([\\/]|$)/i.test(full)) continue;
        walk(full, depth - 1);
      }
    }
  };
  for (const dir of dirs) {
    let resolved;
    try {
      resolved = path.resolve(dir);
    } catch {
      continue;
    }
    if (/(^|[\\/])wsl(\$)?([\\/]|$)/i.test(resolved.replace(/\\/g, "/"))) continue;
    if (!fs.existsSync(resolved)) continue;
    walk(resolved, 2);
  }
  return found;
}

function asArray(value) {
  if (Array.isArray(value)) return value;
  return value === null || value === undefined ? [] : [value];
}

function listCommand(command, args) {
  const result = spawnCheck(command, args, { timeout: 10_000 });
  if (result.status !== 0) return [];
  return (result.stdout ?? "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

function detectBackends(qemuDir = null) {
  const ps = powershellJson(`
    $features = @(Get-CimInstance Win32_OptionalFeature -Filter "Name='Microsoft-Hyper-V-All' OR Name='Microsoft-Hyper-V-Hypervisor' OR Name='Microsoft-Hyper-V-Management-PowerShell' OR Name='VirtualMachinePlatform'" | Select-Object Name,InstallState);
    $services = @(Get-Service vmms,vmcompute,hvhost -ErrorAction SilentlyContinue | Select-Object Name,@{N='Status';E={$_.Status.ToString()}},@{N='StartType';E={$_.StartType.ToString()}});
    $cpu = @(Get-CimInstance Win32_Processor | Select-Object -First 1 Name,VirtualizationFirmwareEnabled,SecondLevelAddressTranslationExtensions);
    $shares = @(Get-SmbShare -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name);
    $smb = [bool](Get-Command New-SmbShare -ErrorAction SilentlyContinue);
    $nfs = @(Get-WindowsFeature NFS-Server -ErrorAction SilentlyContinue | Select-Object Name,@{N='InstallState';E={$_.InstallState.ToString()}});
    @{features=$features;services=$services;cpu=$cpu;shares=$shares;smb=$smb;nfs=$nfs} | ConvertTo-Json -Depth 6 -Compress
  `);
  const psValue = ps.ok && ps.value && typeof ps.value === "object" ? ps.value : {};
  const featureStates = { 1: "Enabled", 2: "Disabled", 3: "Absent", 4: "Unknown" };
  const features = {};
  for (const entry of asArray(psValue.features)) {
    if (entry && typeof entry.Name === "string") {
      features[entry.Name] = featureStates[entry.InstallState] ?? entry.InstallState;
    }
  }
  const services = {};
  for (const entry of asArray(psValue.services)) {
    if (entry && typeof entry.Name === "string") services[entry.Name] = entry.Status;
  }
  const cpu = asArray(psValue.cpu)[0] ?? null;
  const hypervModule = fs.existsSync(
    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules\\Hyper-V\\Hyper-V.psd1"
  );
  const hyperv = {
    features,
    services,
    module_present: hypervModule,
    cmdlet_available: hypervModule || whichCommand("Get-VM") !== null,
    vmms_running: services.vmms === "Running",
    enabled:
      features["Microsoft-Hyper-V-All"] === "Enabled" ||
      features["Microsoft-Hyper-V-Hypervisor"] === "Enabled",
  };

  const vmwarePaths = ["C:\\Program Files\\VMware", "C:\\Program Files (x86)\\VMware"].filter((entry) =>
    fs.existsSync(entry)
  );
  const vmrun = whichCommand("vmrun");
  const vmware = {
    command: vmrun,
    install_paths: vmwarePaths,
    service: services.VMwareHostd ?? null,
  };

  const vboxPaths = [
    "C:\\Program Files\\Oracle\\VirtualBox",
    path.join(os.homedir(), "AppData", "Local", "Programs", "VirtualBox"),
  ].filter((entry) => fs.existsSync(entry));
  const vboxManage = whichCommand("VBoxManage");
  const virtualbox = {
    command: vboxManage,
    install_paths: vboxPaths,
  };

  const qemuCandidates = ["qemu-system-x86_64", "qemu-system-x86_64w", "qemu-img"];
  const qemuCommands = {};
  const qemuDirResolved = qemuDir === null ? null : path.resolve(qemuDir);
  const qemuDirExists =
    qemuDirResolved !== null &&
    fs.existsSync(qemuDirResolved) &&
    fs.statSync(qemuDirResolved).isDirectory();
  const resolveQemu = (name) => {
    if (qemuDirExists) {
      const exe = process.platform === "win32" ? `${name}.exe` : name;
      for (const candidate of [exe, name]) {
        const full = path.join(qemuDirResolved, candidate);
        if (fs.existsSync(full)) return full;
      }
    }
    return whichCommand(name);
  };
  for (const candidate of qemuCandidates) {
    const found = resolveQemu(candidate);
    if (found) qemuCommands[candidate] = found;
  }
  const qemu = {
    commands: qemuCommands,
    portable_dir: qemuDirResolved,
    portable_dir_exists: qemuDirResolved === null ? null : qemuDirExists,
    system_available: Boolean(
      qemuCommands["qemu-system-x86_64"] ?? qemuCommands["qemu-system-x86_64w"]
    ),
    img_available: Boolean(qemuCommands["qemu-img"]),
    accel_plan: "tcg",
  };

  const candidates = [];
  if (hyperv.cmdlet_available && hyperv.vmms_running) {
    const result = powershellJson(`@(Get-VM | Select-Object Name,State | ConvertTo-Json -Compress)`);
    if (result.ok) {
      const raw = result.value;
      for (const entry of Array.isArray(raw) ? raw : raw ? [raw] : []) {
        if (entry && typeof entry.Name === "string") {
          candidates.push({ backend: "hyperv", name: entry.Name, state: entry.State ?? null });
        }
      }
    }
  }
  if (vboxManage) {
    for (const line of listCommand(vboxManage, ["list", "vms"])) {
      const match = /^"([^"]+)"\s+\{/.exec(line);
      if (match) candidates.push({ backend: "virtualbox", name: match[1], state: null });
    }
  }
  if (vmrun) {
    for (const line of listCommand(vmrun, ["list"])) {
      if (!/^Total running VMs:/i.test(line)) {
        candidates.push({ backend: "vmware", name: path.basename(line), path: line, state: null });
      }
    }
  }

  return {
    platform: `${process.platform}/${process.arch}`,
    powershell: ps.ok ? "ok" : ps.error,
    cpu: cpu
      ? {
          name: cpu.Name ?? null,
          virtualization_firmware_enabled: cpu.VirtualizationFirmwareEnabled ?? null,
          slat: cpu.SecondLevelAddressTranslationExtensions ?? null,
        }
      : null,
    hyperv,
    vmware,
    virtualbox,
    qemu,
    smb: {
      available: ps.ok ? psValue.smb === true : false,
      share_count: asArray(psValue.shares).length,
    },
    nfs: asArray(psValue.nfs),
    ssh: {
      client: whichCommand("ssh"),
    },
    candidates,
  };
}

function ownerActions(backends) {
  const actions = [];
  if (backends.candidates.length === 0) {
    actions.push(
      "Provide an independent VM (existing VM, or install/enable Hyper-V, VMware, VirtualBox or QEMU); ensure the guest hostname differs from the host."
    );
  }
  if (backends.hyperv.features["Microsoft-Hyper-V-All"] !== "Enabled") {
    actions.push(
      "If using Hyper-V: enable Microsoft-Hyper-V-All/Hypervisor/Management-PowerShell with owner approval, confirm nested virtualization/firmware virtualization support, and schedule an authorized reboot."
    );
  }
  if (
    backends.cpu &&
    (backends.cpu.virtualization_firmware_enabled === false || backends.cpu.slat === false)
  ) {
    actions.push(
      "Host CPU/firmware reports virtualization or SLAT unavailable (likely nested virtualization boundary); provide an external VM or another virtualization backend instead of creating a local Hyper-V VM."
    );
  }
  if (!backends.ssh.client) {
    actions.push("Enable an SSH/WinRM/guest-agent path so --peer-cmd can launch the peer worker on the VM.");
  }
  actions.push(
    "Create a dedicated host share root (SMB share or NFS export) with read/write/rename/fsync/locking semantics, mount it in the VM, and record both host and guest paths; never export production/WSL/3090 data."
  );
  actions.push(
    "Install Node >=20 or Go on the guest, copy grant-quota-probe-peer.mjs (or the mf-quota Go binary), and verify the guest hostname differs from the host."
  );
  if (!backends.qemu.system_available) {
    actions.push(
      "Lightweight no-reboot option: obtain portable QEMU for Windows and an Alpine virt ISO, unzip under an isolated work root, then run check with --qemu-dir <qemu-portable-dir>; see docs/ops/m24-qemu-alpine-vm-probe-20261215.md."
    );
  }
  actions.push(
    "Run: node scripts/ops/m24-vm-probe.mjs probe --share-root <host-share-root> --vm-host <guest-hostname> --peer-share-root <guest-share-root> --peer-cmd <json-argv-array> --evidence-dir <dir>"
  );
  return actions;
}

function checkCommand(args) {
  const assetDirs = args.flags["asset-dir"] ?? [];
  const qemuDir = args.flags["qemu-dir"] ?? null;
  if (qemuDir !== null && (typeof qemuDir !== "string" || qemuDir.length === 0 || qemuDir.length > 4096)) {
    throw new Error("--qemu-dir must be a non-empty path string");
  }
  const backends = detectBackends(qemuDir);
  const assets = scanVmAssets(Array.isArray(assetDirs) ? assetDirs : [assetDirs]);
  const blockers = [];
  if (backends.candidates.length === 0) blockers.push("no_existing_vm_candidate");
  const anyBackendCommand =
    backends.hyperv.cmdlet_available ||
    backends.vmware.command !== null ||
    backends.virtualbox.command !== null ||
    Object.keys(backends.qemu.commands).length > 0;
  if (!anyBackendCommand) blockers.push("no_vm_backend_or_management_tool");
  if (!backends.hyperv.enabled) blockers.push("hyperv_feature_disabled");
  if (
    backends.cpu &&
    (backends.cpu.virtualization_firmware_enabled === false || backends.cpu.slat === false)
  ) {
    blockers.push("virtualization_firmware_or_slat_unavailable");
  }
  if (!backends.ssh.client) blockers.push("ssh_client_unavailable");
  const result = {
    format: TOOL_CHECK,
    probe_status: "NOT_RUN",
    available: backends.candidates.length > 0 && anyBackendCommand,
    host: os.hostname(),
    platform: `${process.platform}/${process.arch}`,
    checked_at: new Date().toISOString(),
    backends,
    vm_assets: assets,
    blockers,
    owner_actions: ownerActions(backends),
  };
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  return 0;
}

function parseProbeArgs(args) {
  const flags = args.flags;
  const shareRoot = flags["share-root"];
  if (typeof shareRoot !== "string" || shareRoot.length === 0) {
    throw new Error("probe requires --share-root <host-dir>");
  }
  const keep = args.bools.has("keep");
  let peerCmd = null;
  if (flags["peer-cmd"] !== undefined) {
    try {
      peerCmd = JSON.parse(flags["peer-cmd"]);
    } catch {
      throw new Error("--peer-cmd must be a JSON array of strings");
    }
    if (
      !Array.isArray(peerCmd) ||
      peerCmd.length === 0 ||
      peerCmd.length > 64 ||
      !peerCmd.every(
        (part) =>
          typeof part === "string" && part.length > 0 && part.length <= 4096 && !part.includes("\u0000")
      )
    ) {
      throw new Error("--peer-cmd must be a JSON array of strings");
    }
  }
  const vmHost = typeof flags["vm-host"] === "string" && flags["vm-host"].length > 0 ? flags["vm-host"] : null;
  if (peerCmd !== null && vmHost === null) {
    throw new Error("--peer-cmd requires --vm-host <guest-hostname>");
  }
  if (vmHost !== null && vmHost.length > 255) throw new Error("--vm-host is too long");
  for (const name of ["peer-share-root", "peer-dir", "evidence-dir"]) {
    const value = flags[name];
    if (value !== undefined && (typeof value !== "string" || value.length === 0 || value.length > 4096)) {
      throw new Error(`--${name} must be a non-empty path string`);
    }
  }
  return {
    shareRoot,
    keep,
    peerCmd,
    vmHost,
    peerShareRoot: flags["peer-share-root"] ?? null,
    peerDir: flags["peer-dir"] ?? null,
    evidenceDir: flags["evidence-dir"] ?? null,
    now: flags.now ?? new Date().toISOString(),
  };
}

function forbiddenShareRoot(value) {
  const normalized = value.replace(/\\/g, "/");
  for (const rule of FORBIDDEN_SHARE_PATTERNS) {
    if (rule.test(normalized)) return rule.id;
  }
  return null;
}

function joinPeerPath(root, ...parts) {
  const separator = root.includes("\\") && !root.includes("/") ? "\\" : "/";
  let base = root.replace(/[\\/]+$/, "");
  for (const part of parts) base += `${separator}${part}`;
  return base;
}

function verificationFromProbeResult(result, localHost, expectedVmHost) {
  const checks = new Map((result.checks ?? []).map((entry) => [entry.id, entry]));
  const visibility = checks.get("cross_host_visibility");
  const clock = checks.get("cross_host_clock_offset");
  const visibilityDetail = visibility?.detail && typeof visibility.detail === "object" ? visibility.detail : {};
  const clockDetail = clock?.detail && typeof clock.detail === "object" ? clock.detail : {};
  const peerHost = typeof visibilityDetail.peer_host === "string" ? visibilityDetail.peer_host : null;
  const failures = [];
  const vmHostDistinct =
    peerHost !== null && peerHost.length > 0 && peerHost.toLowerCase() !== localHost.toLowerCase();
  const vmHostMatches =
    expectedVmHost === null
      ? vmHostDistinct
      : vmHostDistinct && peerHost !== null && peerHost.toLowerCase() === expectedVmHost.toLowerCase();
  if (!vmHostDistinct) failures.push("peer host is not distinct from local host");
  if (!vmHostMatches) {
    failures.push(`peer host ${peerHost ?? "<missing>"} does not match expected vm host ${expectedVmHost ?? "<missing>"}`);
  }
  if (!visibility || visibility.status !== "PASS") failures.push("cross_host_visibility is not PASS");
  if (!clock || clock.status !== "PASS") failures.push("cross_host_clock_offset is not PASS");
  const caps = visibilityDetail.capabilities ?? {};
  const requiredCaps = [
    "store_dir",
    "exclusive_create",
    "atomic_replace",
    "file_fsync",
    "exclusive_lock",
    "stale_takeover",
  ];
  const capabilitiesOk = requiredCaps.every((id) => caps[id] === true);
  const bidirectional = {
    ok:
      visibilityDetail.child_value_seen === true &&
      Number.isSafeInteger(visibilityDetail.reads) &&
      visibilityDetail.reads > 0 &&
      visibilityDetail.mismatches === 0 &&
      visibilityDetail.partial_reads === 0 &&
      capabilitiesOk,
    child_value_seen: visibilityDetail.child_value_seen === true,
    reads: visibilityDetail.reads ?? null,
    mismatches: visibilityDetail.mismatches ?? null,
    partial_reads: visibilityDetail.partial_reads ?? null,
    capabilities: caps,
  };
  const lock = {
    ok: visibilityDetail.parent_lock_preserved === true && caps.exclusive_lock === true,
    parent_lock_preserved: visibilityDetail.parent_lock_preserved === true,
    exclusive_lock: caps.exclusive_lock === true,
  };
  const stale = {
    ok: visibilityDetail.stale_lock_owner === true && caps.stale_takeover === true,
    stale_lock_owner: visibilityDetail.stale_lock_owner === true,
    stale_takeover: caps.stale_takeover === true,
  };
  const clockOk =
    clockDetail.peer_monotonic_ok === true &&
    clockDetail.peer_wall_monotonic_ok === true &&
    typeof clockDetail.absolute_offset_ms === "number" &&
    typeof clockDetail.tolerance_ms === "number" &&
    clockDetail.absolute_offset_ms <= clockDetail.tolerance_ms;
  if (!bidirectional.ok) failures.push("cross-host visibility/capability checks are incomplete");
  if (!lock.ok) failures.push("cross-host lock check is incomplete");
  if (!stale.ok) failures.push("cross-host stale takeover check is incomplete");
  if (!clockOk) failures.push("cross-host clock check is incomplete");
  return {
    ok: failures.length === 0,
    failures,
    peer_host: peerHost,
    local_host: localHost,
    expected_vm_host: expectedVmHost,
    vm_host_distinct: vmHostDistinct,
    vm_host_matches: vmHostMatches,
    visibility: {
      ok: visibilityDetail.reads > 0 && visibilityDetail.mismatches === 0 && visibilityDetail.partial_reads === 0,
      reads: visibilityDetail.reads ?? null,
      mismatches: visibilityDetail.mismatches ?? null,
      partial_reads: visibilityDetail.partial_reads ?? null,
      child_value_seen: visibilityDetail.child_value_seen === true,
    },
    bidirectional,
    lock,
    stale_takeover: stale,
    clock: {
      ok: clockOk,
      offset_ms: clockDetail.offset_ms ?? null,
      absolute_offset_ms: clockDetail.absolute_offset_ms ?? null,
      tolerance_ms: clockDetail.tolerance_ms ?? null,
      uncertainty_ms: clockDetail.uncertainty_ms ?? null,
      peer_monotonic_ok: clockDetail.peer_monotonic_ok === true,
      peer_wall_monotonic_ok: clockDetail.peer_wall_monotonic_ok === true,
    },
  };
}

function probeFailureReason(result) {
  const checks = result?.checks ?? [];
  const visibility = checks.find((entry) => entry.id === "cross_host_visibility");
  const clock = checks.find((entry) => entry.id === "cross_host_clock_offset");
  return (
    visibility?.detail?.error ??
    clock?.detail?.error ??
    `probe status is ${result?.status ?? "unknown"}`
  );
}

function rollbackSteps() {
  return [
    "Remove the isolated temporary directory under --share-root (the probe removes it unless --keep was used).",
    "Remove the dedicated SMB share or NFS export and the guest mount/credential created for the probe.",
    "Stop/remove the VM or revert its snapshot, and remove any staged Node peer worker/Go binary from the guest.",
    "Remove any temporary SSH config/known_hosts entries created for the VM.",
    "Never touch production, WSL or 3090 data; investigate if any path guard was bypassed.",
  ];
}

function executeProbeSteps(summary, config, state) {
  const shareRootAbs = path.resolve(config.shareRoot);
  summary.share_root = shareRootAbs;
  const forbidden = forbiddenShareRoot(shareRootAbs);
  if (forbidden !== null) {
    summary.reason = `forbidden_share_root:${forbidden}`;
    summary.failures.push(`share root is refused (${forbidden})`);
    return 2;
  }
  let rootStat;
  try {
    rootStat = fs.statSync(shareRootAbs);
  } catch {
    rootStat = null;
  }
  if (!rootStat || !rootStat.isDirectory()) {
    summary.reason = "share_root_unavailable";
    summary.failures.push("share root does not exist or is not a directory");
    return 2;
  }
  if (config.peerCmd !== null && config.vmHost.toLowerCase() === summary.host.toLowerCase()) {
    summary.reason = "same_host";
    summary.failures.push("--vm-host matches the local hostname");
    return 2;
  }
  let peerDir = config.peerDir;
  const isolatedName = `m24-vm-probe-${new Date().toISOString().replace(/[-:.TZ]/g, "")}-${crypto.randomUUID().slice(0, 8)}`;
  const isolatedDir = path.join(shareRootAbs, isolatedName);
  fs.mkdirSync(isolatedDir, { recursive: false });
  state.isolatedDir = isolatedDir;
  state.created = true;
  summary.isolated_dir = isolatedDir;
  summary.isolated_dir_created = true;
  if (config.peerCmd !== null && config.peerDir === null && config.peerShareRoot !== null) {
    peerDir = joinPeerPath(config.peerShareRoot, isolatedName, "shared");
  }
  summary.peer_dir = peerDir;

  const cliArgs = [
    NODE_CLI,
    "grant-probe",
    "--grant-state-dir",
    isolatedDir,
    "--scope",
    "multi-host",
    "--now",
    config.now,
  ];
  if (config.peerCmd !== null) {
    cliArgs.push("--peer", config.vmHost, "--peer-cmd", JSON.stringify(config.peerCmd));
    if (peerDir !== null) cliArgs.push("--peer-dir", peerDir);
  }
  const spawned = spawnSync(process.execPath, cliArgs, {
    encoding: "utf8",
    timeout: 25_000,
    windowsHide: true,
  });
  summary.probe_exit_code = spawned.status;
  const line = (spawned.stdout ?? "").trim().split(/\r?\n/).filter(Boolean).pop() ?? "";
  let probeResult = null;
  if (line.length > 0) {
    try {
      probeResult = JSON.parse(line);
    } catch {
      probeResult = null;
    }
  }
  summary.probe = probeResult;
  if (probeResult === null) {
    summary.status = "FAIL";
    summary.reason = "probe_invocation_failed";
    summary.failures.push(
      `probe produced no JSON result (exit ${spawned.status}): ${truncate(spawned.stderr || spawned.stdout)}`
    );
    return 2;
  }
  if (probeResult.status === "NOT_RUN") {
    summary.status = "NOT_RUN";
    summary.reason = probeFailureReason(probeResult);
    summary.verification = null;
    return 2;
  }
  if (probeResult.status !== "PASS" || spawned.status !== 0) {
    summary.status = "FAIL";
    summary.reason = probeFailureReason(probeResult);
    summary.failures.push(`probe status ${probeResult.status} (exit ${spawned.status})`);
    return 2;
  }
  const verification = verificationFromProbeResult(probeResult, summary.host, config.vmHost);
  summary.verification = verification;
  summary.peer_host = verification.peer_host;
  if (!verification.ok) {
    summary.status = "FAIL";
    summary.reason = "verification_failed";
    summary.failures.push(...verification.failures);
    return 2;
  }
  summary.status = "PASS";
  summary.reason = null;
  return 0;
}

function writeProbeEvidence(summary, config) {
  if (config === null || config.evidenceDir === null) return;
  try {
    fs.mkdirSync(config.evidenceDir, { recursive: true });
    fs.writeFileSync(
      path.join(config.evidenceDir, "vm-probe-result.json"),
      `${JSON.stringify(summary, null, 2)}\n`,
      "utf8"
    );
    if (summary.probe !== null) {
      fs.writeFileSync(
        path.join(config.evidenceDir, "probe-result.json"),
        `${JSON.stringify(summary.probe, null, 2)}\n`,
        "utf8"
      );
    }
  } catch {
    // stdout still carries the summary
  }
}

function probeCommand(args) {
  const startedAt = new Date().toISOString();
  const localHost = os.hostname();
  const summary = {
    format: TOOL_PROBE,
    status: "FAIL",
    reason: null,
    failures: [],
    host: localHost,
    platform: `${process.platform}/${process.arch}`,
    vm_host: null,
    peer_host: null,
    share_root: null,
    isolated_dir: null,
    isolated_dir_created: false,
    peer_cmd_configured: false,
    peer_share_root: null,
    peer_dir: null,
    evidence_dir: typeof args.flags["evidence-dir"] === "string" ? args.flags["evidence-dir"] : null,
    probe_exit_code: null,
    probe: null,
    verification: null,
    cleanup: { kept: args.bools.has("keep"), removed: false, error: null },
    rollback: rollbackSteps(),
    started_at: startedAt,
    finished_at: null,
  };
  const state = { isolatedDir: null, created: false };
  let config = null;
  let exitCode = 2;
  try {
    config = parseProbeArgs(args);
    summary.vm_host = config.vmHost;
    summary.peer_cmd_configured = config.peerCmd !== null;
    summary.peer_share_root = config.peerShareRoot;
    summary.evidence_dir = config.evidenceDir;
    summary.cleanup.kept = config.keep;
    exitCode = executeProbeSteps(summary, config, state);
  } catch (err) {
    summary.status = "FAIL";
    summary.reason = config === null ? "invalid_arguments" : "probe_error";
    summary.failures.push(truncate(err && err.message ? err.message : String(err)));
    exitCode = 2;
  } finally {
    if (state.isolatedDir !== null && state.created) {
      if (config !== null && config.keep) {
        summary.cleanup.kept = true;
        summary.cleanup.removed = false;
      } else {
        try {
          fs.rmSync(state.isolatedDir, { recursive: true, force: true });
          summary.cleanup.removed = !fs.existsSync(state.isolatedDir);
          if (!summary.cleanup.removed) summary.cleanup.error = "isolated directory still exists";
        } catch (err) {
          summary.cleanup.error = truncate(err && err.message ? err.message : String(err));
        }
      }
    }
  }
  summary.finished_at = new Date().toISOString();
  writeProbeEvidence(summary, config);
  process.stdout.write(`${JSON.stringify(summary, null, 2)}\n`);
  return exitCode;
}

function parseArgs(argv) {
  const command = argv[0] ?? null;
  const flags = {};
  const bools = new Set();
  for (let index = 1; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--help" || arg === "-h") {
      flags.help = "true";
      continue;
    }
    if (!arg.startsWith("--")) throw new Error(`unexpected argument: ${arg}`);
    const name = arg.slice(2);
    if (name === "keep") {
      bools.add(name);
      continue;
    }
    const value = argv[index + 1];
    if (value === undefined) throw new Error(`missing value for --${name}`);
    if (name === "asset-dir") {
      if (!Array.isArray(flags[name])) flags[name] = [];
      flags[name].push(value);
    } else {
      if (Object.prototype.hasOwnProperty.call(flags, name)) throw new Error(`duplicate flag: --${name}`);
      flags[name] = value;
    }
    index += 1;
  }
  return { command, flags, bools };
}

function main(argv) {
  let args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    process.stderr.write(`${err.message}\n${USAGE}\n`);
    return 3;
  }
  if (args.flags.help || args.command === "help" || args.command === null) {
    process.stdout.write(`${USAGE}\n`);
    return args.flags.help || args.command === "help" ? 0 : 3;
  }
  const allowed = {
    check: new Set(["asset-dir", "qemu-dir", "help"]),
    probe: new Set([
      "share-root",
      "vm-host",
      "peer-cmd",
      "peer-share-root",
      "peer-dir",
      "evidence-dir",
      "now",
      "help",
    ]),
  };
  if (allowed[args.command]) {
    const unknown = Object.keys(args.flags).find((name) => !allowed[args.command].has(name));
    if (unknown !== undefined) {
      process.stderr.write(`unknown flag: --${unknown}\n${USAGE}\n`);
      return 3;
    }
  }
  try {
    if (args.command === "check") return checkCommand(args);
    if (args.command === "probe") return probeCommand(args);
    process.stderr.write(`unknown command: ${args.command}\n${USAGE}\n`);
    return 3;
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    if (args.command === "probe" && /requires|must|too long|unexpected|duplicate|missing/.test(err.message)) {
      return 2;
    }
    return args.command === "probe" ? 2 : 3;
  }
}

process.exitCode = main(process.argv.slice(2));
