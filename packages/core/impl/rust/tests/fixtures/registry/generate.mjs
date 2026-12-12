// Generate the fixed Node fixture used by the Rust registry integration test.
//
// The command sequence is deterministic: every lease/grant id and timestamp is
// supplied explicitly, so stdout and `registry.json` bytes are stable. Run:
//   node tests/fixtures/registry/generate.mjs
// from packages/core/impl/rust.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const IMPL_ROOT = path.resolve(HERE, "../../../..");
const NODE_CLI = path.join(IMPL_ROOT, "node/src/registry-cli.mjs");

const HOLDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const HOLDER2 = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE2 = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const T0 = "2026-12-13T04:00:00.000Z";
const T1 = "2026-12-13T04:00:10.000Z";
const T2 = "2026-12-13T04:00:20.000Z";
const T3 = "2026-12-13T04:00:30.000Z";
const T4 = "2027-06-15T04:00:00.000Z";

const COMMANDS = [
  ["init", "--realm", "win-a", "--now", T0],
  ["show", "--now", T0],
  ["role-list", "--now", T0],
  [
    "lease-claim", "--role", "main", "--holder", HOLDER, "--expected-epoch", "0",
    "--topics", "task,info", "--lease-id", LEASE, "--now", T0,
  ],
  [
    "lease-renew", "--role", "main", "--lease-id", LEASE, "--role-epoch", "1",
    "--ttl-ms", "120000", "--now", T1,
  ],
  ["role-get", "--role", "main", "--now", T1],
  [
    "lease-claim", "--role", "main", "--holder", HOLDER2, "--expected-epoch", "1",
    "--now", T1,
  ],
  [
    "lease-renew", "--role", "main", "--lease-id", LEASE, "--role-epoch", "0",
    "--now", T1,
  ],
  [
    "grant-create", "--from-realm", "win-a", "--to-realm", "wsl-b", "--from-role",
    "main", "--to-role", "ops", "--topics", "task", "--valid-from", T0,
    "--valid-until", "2026-12-20T04:00:00.000Z", "--grant-id", GRANT, "--now", T2,
  ],
  [
    "grant-check", "--grant-id", GRANT, "--to-realm", "wsl-b", "--to-role", "ops",
    "--topic", "task", "--now", T2,
  ],
  [
    "grant-check", "--grant-id", GRANT, "--to-realm", "wsl-b", "--to-role", "ops",
    "--topic", "info", "--now", T2,
  ],
  ["grant-list", "--now", T2],
  ["report", "--now", T2],
  ["audit", "--now", T2],
  [
    "lease-revoke", "--role", "main", "--lease-id", LEASE, "--role-epoch", "1",
    "--now", T3,
  ],
  ["grant-revoke", "--grant-id", GRANT, "--now", T3],
  ["grant-list", "--all", "--now", T3],
  [
    "lease-claim", "--role", "main", "--holder", HOLDER, "--expected-epoch", "2",
    "--lease-id", LEASE2, "--topics", "task", "--now", T3,
  ],
  [
    "lease-release", "--role", "main", "--lease-id", LEASE2, "--role-epoch", "3",
    "--now", T3,
  ],
  [
    "grant-check", "--grant-id", GRANT, "--to-realm", "wsl-b", "--to-role", "ops",
    "--topic", "task", "--now", T3,
  ],
  ["verify", "--now", T3],
  ["maintain", "--now", T3],
  ["audit", "--limit", "5", "--now", T3],
  ["report", "--now", T3],
  ["maintain", "--now", T4, "--apply"],
  ["verify", "--now", T4],
  ["report", "--now", T4],
];

const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-registry-rust-fixture-"));
const stateDir = path.join(work, "store");
const snapshots = path.join(HERE, "snapshots");
fs.rmSync(snapshots, { recursive: true, force: true });
fs.mkdirSync(snapshots, { recursive: true });

const commands = [];
for (let index = 0; index < COMMANDS.length; index += 1) {
  const args = COMMANDS[index];
  const result = spawnSync(process.execPath, [NODE_CLI, ...args, "--state-dir", stateDir], {
    encoding: "utf8",
  });
  if (result.status !== 0 && result.status !== 2) {
    throw new Error(`fixture command ${index} failed to run: ${result.stderr}`);
  }
  const file = path.join(stateDir, "registry.json");
  let snapshot = null;
  if (fs.existsSync(file)) {
    snapshot = `step-${String(index).padStart(2, "0")}.json`;
    fs.copyFileSync(file, path.join(snapshots, snapshot));
  }
  commands.push({ args, status: result.status, stdout: result.stdout, snapshot });
}

fs.writeFileSync(
  path.join(HERE, "commands.json"),
  `${JSON.stringify({ generator: "node", note: "Fixed Node CLI parity fixture", commands }, null, 2)}\n`,
  "utf8"
);
fs.rmSync(work, { recursive: true, force: true });
console.log(`wrote ${commands.length} commands and ${fs.readdirSync(snapshots).length} snapshots`);
