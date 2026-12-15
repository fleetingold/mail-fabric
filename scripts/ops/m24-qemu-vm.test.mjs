// M2.4 QEMU TCG + Alpine VM probe plan/args tests. Read-only: no downloads,
// no VM launch and no share/firewall changes.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../..", import.meta.url)));
const QEMU_SCRIPT = path.join(REPO_ROOT, "scripts", "ops", "m24-qemu-vm.mjs");
const VM_CHECK_SCRIPT = path.join(REPO_ROOT, "scripts", "ops", "m24-vm-probe.mjs");

function tempDir(t, prefix = "mf-qemu-plan-test-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function run(script, args) {
  const result = spawnSync(process.execPath, [script, ...args], {
    encoding: "utf8",
    timeout: 30_000,
    windowsHide: true,
  });
  let json = null;
  try {
    json = JSON.parse(result.stdout);
  } catch {
    json = null;
  }
  return { status: result.status, json, stdout: result.stdout, stderr: result.stderr };
}

function exeName(name) {
  return process.platform === "win32" ? `${name}.exe` : name;
}

function fakeQemuDir(t) {
  const root = tempDir(t, "mf-qemu-fake-");
  const bin = path.join(root, "bin");
  const share = path.join(root, "share", "qemu");
  fs.mkdirSync(bin, { recursive: true });
  fs.mkdirSync(share, { recursive: true });
  fs.writeFileSync(path.join(bin, exeName("qemu-system-x86_64")), "fake", "utf8");
  fs.writeFileSync(path.join(bin, exeName("qemu-img")), "fake", "utf8");
  fs.writeFileSync(path.join(share, "bios-256k.bin"), "fake", "utf8");
  return bin;
}

test("qemu plan is read-only NOT_RUN and includes TCG/Alpine/SMB/CIFS/peer/cleanup details", (t) => {
  const base = tempDir(t);
  const workRoot = path.join(base, "work");
  const shareRoot = path.join(base, "share");
  const result = run(QEMU_SCRIPT, ["plan", "--work-root", workRoot, "--share-root", shareRoot]);
  assert.equal(result.status, 0, result.stderr);
  const plan = result.json;
  assert.equal(plan.format, "mf-m24-qemu-vm-plan/1");
  assert.equal(plan.status, "NOT_RUN");
  assert.equal(plan.vm.hostname, "m24-vm-b");
  assert.notEqual(plan.vm.hostname, os.hostname());
  assert.equal(plan.vm.vcpus, 2);
  assert.equal(plan.vm.memory_mb, 2048);
  assert.equal(plan.vm.disk_gb, 20);
  assert.equal(plan.vm.accel, "tcg");
  assert.match(plan.downloads.qemu.page, /qemu\.org\/download/);
  assert.match(plan.downloads.alpine.index, /alpinelinux\.org/);
  assert.match(plan.host_commands.install_boot, /-L .*share\/qemu/);
  assert.match(plan.host_commands.install_boot, /-accel tcg,thread=multi/);
  assert.match(plan.host_commands.install_boot, /-cpu max/);
  assert.match(plan.host_commands.install_boot, /-smp 2/);
  assert.match(plan.host_commands.install_boot, /-m 2048/);
  assert.match(plan.host_commands.install_boot, /hostfwd=tcp:127\.0\.0\.1:2222-:22/);
  assert.match(plan.host_commands.install_boot, /-rtc base=utc,clock=host/);
  assert.match(plan.host_commands.run, /-boot c/);
  const qemuHostGateway = ["10", "0", "2", "2"].join(".");
  assert.ok(plan.guest_commands.mount_cifs.includes(`//${qemuHostGateway}/M24VmProbe`));
  assert.match(plan.guest_commands.mount_cifs, /vers=3\.0/);
  assert.match(plan.guest_commands.mount_cifs, /cache=none/);
  assert.match(plan.peer_commands.go_static.join(" "), /\/opt\/mf\/mf-quota/);
  assert.match(plan.peer_commands.go_static.join(" "), /__probe-peer/);
  assert.deepEqual(Object.keys(plan.status_semantics).sort(), ["FAIL", "NOT_RUN", "PASS"]);
  assert.ok(plan.cleanup_commands.host.some((line) => line.includes("Remove-SmbShare")));
  assert.ok(plan.cleanup_commands.guest.some((line) => line.includes("umount /mnt/m24vmprobe")));
  assert.equal(fs.existsSync(workRoot), false);
  assert.equal(fs.existsSync(shareRoot), false);
});

test("qemu args generates TCG install/run argv for a portable QEMU directory", (t) => {
  const base = tempDir(t);
  const qemuDir = fakeQemuDir(t);
  const disk = path.join(base, "m24-vm-b.qcow2");
  const iso = path.join(base, "alpine-virt.iso");
  const result = run(QEMU_SCRIPT, [
    "args",
    "--qemu-dir",
    qemuDir,
    "--disk",
    disk,
    "--iso",
    iso,
    "--ssh-port",
    "2222",
  ]);
  assert.equal(result.status, 0, result.stderr);
  const args = result.json;
  assert.equal(args.format, "mf-m24-qemu-vm-args/1");
  assert.equal(args.status, "NOT_RUN");
  assert.equal(args.plan_only, true);
  assert.equal(args.mode, "tcg");
  assert.equal(args.qemu_system, path.join(qemuDir, exeName("qemu-system-x86_64")));
  assert.equal(args.qemu_img, path.join(qemuDir, exeName("qemu-img")));
  assert.equal(args.qemu_share, path.resolve(qemuDir, "..", "share", "qemu"));
  const install = args.install_argv;
  assert.ok(install.includes("-L"));
  assert.ok(install.includes(args.qemu_share));
  assert.ok(install.includes("tcg,thread=multi"));
  assert.equal(install[install.indexOf("-cpu") + 1], "max");
  assert.equal(install[install.indexOf("-smp") + 1], "2");
  assert.equal(install[install.indexOf("-m") + 1], "2048");
  assert.ok(install.includes(`file=${disk},if=virtio,format=qcow2`));
  assert.ok(install.includes("user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22"));
  assert.equal(install[install.indexOf("-rtc") + 1], "base=utc,clock=host");
  assert.equal(install[install.indexOf("-cdrom") + 1], iso);
  assert.equal(install[install.indexOf("-boot") + 1], "d");
  const runArgv = args.run_argv;
  assert.equal(runArgv.includes("-cdrom"), false);
  assert.equal(runArgv[runArgv.indexOf("-boot") + 1], "c");
  assert.deepEqual(args.qemu_img_create_argv, ["create", "-f", "qcow2", disk, "20G"]);
  assert.equal(fs.existsSync(qemuDir), true);
});

test("qemu args fails cleanly when the portable QEMU binaries are missing", (t) => {
  const base = tempDir(t);
  const emptyQemu = tempDir(t, "mf-qemu-empty-");
  const result = run(QEMU_SCRIPT, [
    "args",
    "--qemu-dir",
    emptyQemu,
    "--disk",
    path.join(base, "disk.qcow2"),
    "--iso",
    path.join(base, "alpine.iso"),
  ]);
  assert.equal(result.status, 2);
  assert.equal(result.json.format, "mf-m24-qemu-vm-args/1");
  assert.equal(result.json.status, "FAIL");
  assert.equal(result.json.reason, "qemu_not_found");
});

test("vm check detects portable QEMU and VM assets without changing state", (t) => {
  const qemuDir = fakeQemuDir(t);
  const assetDir = tempDir(t, "mf-qemu-assets-");
  fs.writeFileSync(path.join(assetDir, "alpine-virt-3.22.0-x86_64.iso"), "fake", "utf8");
  fs.writeFileSync(path.join(assetDir, "m24-vm-b.qcow2"), "fake", "utf8");
  const result = run(VM_CHECK_SCRIPT, ["check", "--qemu-dir", qemuDir, "--asset-dir", assetDir]);
  assert.equal(result.status, 0, result.stderr);
  const check = result.json;
  assert.equal(check.probe_status, "NOT_RUN");
  assert.equal(check.backends.qemu.portable_dir, qemuDir);
  assert.equal(check.backends.qemu.system_available, true);
  assert.equal(check.backends.qemu.img_available, true);
  assert.equal(check.backends.qemu.accel_plan, "tcg");
  assert.ok(check.vm_assets.some((entry) => entry.path.endsWith(".iso")));
  assert.ok(check.vm_assets.some((entry) => entry.path.endsWith(".qcow2")));
  assert.equal(check.blockers.includes("no_vm_backend_or_management_tool"), false);
  assert.equal(check.blockers.includes("no_existing_vm_candidate"), true);
  assert.ok(check.owner_actions.some((line) => line.includes("SMB")));
});
