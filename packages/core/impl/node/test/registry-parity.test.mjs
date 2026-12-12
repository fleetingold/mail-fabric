// Node <-> Go parity for the registry management CLI. Both implementations are
// driven with the same deterministic command sequence; every JSON result must be
// deeply equal and the resulting registry.json files must be byte-identical.
//
// The Go binary is built into a temporary directory. If the Go toolchain is not
// available this test is skipped with an explicit reason (no silent pass).
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const REPO_ROOT = path.resolve(fileURLToPath(new URL("../../../../..", import.meta.url)));
const NODE_CLI = fileURLToPath(new URL("../src/registry-cli.mjs", import.meta.url));
const GO_DIR = path.join(REPO_ROOT, "packages/core/impl/go");

const HOLDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const HOLDER2 = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const T0 = "2026-12-13T04:00:00.000Z";
const T1 = "2026-12-13T04:00:10.000Z";
const T2 = "2026-12-13T04:00:20.000Z";
const T3 = "2026-12-13T04:00:30.000Z";

const COMMANDS = [
  ["init", "--realm", "win-a", "--now", T0],
  ["show", "--now", T0],
  ["lease-claim", "--role", "main", "--holder", HOLDER, "--expected-epoch", "0",
    "--topics", "task,info", "--lease-id", LEASE, "--now", T0],
  ["lease-renew", "--role", "main", "--lease-id", LEASE, "--role-epoch", "1",
    "--ttl-ms", "120000", "--now", T1],
  ["lease-claim", "--role", "main", "--holder", HOLDER2, "--expected-epoch", "1", "--now", T1],
  ["lease-renew", "--role", "main", "--lease-id", LEASE, "--role-epoch", "0", "--now", T1],
  ["grant-create", "--from-realm", "win-a", "--to-realm", "wsl-b", "--from-role", "main",
    "--to-role", "ops", "--topics", "task", "--valid-from", T0, "--valid-until", "2026-12-20T04:00:00.000Z",
    "--grant-id", GRANT, "--now", T2],
  ["grant-check", "--grant-id", GRANT, "--to-realm", "wsl-b", "--to-role", "ops",
    "--topic", "task", "--now", T2],
  ["grant-check", "--grant-id", GRANT, "--to-realm", "wsl-b", "--to-role", "ops",
    "--topic", "info", "--now", T2],
  ["grant-list", "--now", T2],
  ["report", "--now", T2],
  ["audit", "--now", T2],
  ["lease-revoke", "--role", "main", "--lease-id", LEASE, "--role-epoch", "1", "--now", T3],
  ["grant-revoke", "--grant-id", GRANT, "--now", T3],
  ["report", "--now", T3],
  ["maintain", "--now", T3],
];

function run(command, args, stateDir, binary) {
  const result = binary
    ? spawnSync(binary, [command, ...args, "--state-dir", stateDir], { encoding: "utf8" })
    : spawnSync(process.execPath, [NODE_CLI, command, ...args, "--state-dir", stateDir], { encoding: "utf8" });
  return result;
}

test("Node and Go registry CLIs are semantically and byte identical", (t) => {
  const goProbe = spawnSync("go", ["version"], { encoding: "utf8" });
  if (goProbe.status !== 0) {
    t.skip("Go toolchain is unavailable; CLI parity was not verified on this host");
    return;
  }
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-registry-parity-"));
  t.after(() => fs.rmSync(work, { recursive: true, force: true }));
  const binary = path.join(work, process.platform === "win32" ? "mf-registry.exe" : "mf-registry");
  const build = spawnSync("go", ["build", "-trimpath", "-o", binary, "./cmd/mf-registry"], {
    cwd: GO_DIR,
    encoding: "utf8",
  });
  assert.equal(build.status, 0, `go build failed: ${build.stderr}`);
  const nodeDir = path.join(work, "node-store");
  const goDir = path.join(work, "go-store");

  for (const [command, ...args] of COMMANDS) {
    const nodeRun = run(command, args, nodeDir, null);
    const goRun = run(command, args, goDir, binary);
    assert.equal(nodeRun.status, goRun.status, `${command}: exit status differs: ${nodeRun.status} vs ${goRun.status}`);
    const nodeResult = JSON.parse(nodeRun.stdout);
    const goResult = JSON.parse(goRun.stdout);
    if (command === "report") {
      // Problem list order follows map iteration in Go; compare the set.
      nodeResult.problems = nodeResult.problems.map((item) => JSON.stringify(item)).sort();
      goResult.problems = goResult.problems.map((item) => JSON.stringify(item)).sort();
    }
    assert.deepEqual(goResult, nodeResult, `${command}: JSON result differs`);
  }

  const nodeBytes = fs.readFileSync(path.join(nodeDir, "registry.json"));
  const goBytes = fs.readFileSync(path.join(goDir, "registry.json"));
  assert.equal(nodeBytes.length, goBytes.length, "snapshot sizes differ");
  assert.deepEqual(goBytes, nodeBytes, "registry.json snapshots are not byte-identical");
});
