// Regenerate the deterministic Node fixture consumed by the Rust quota CLI
// test. The sequence uses fixed timestamps only, so stdout is byte-stable.
//
//   node packages/core/impl/rust/tests/fixtures/quota/generate.mjs
//
// The Rust test replays `commands.json` into its own temporary state directory
// and requires every exit status and stdout byte to match.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(HERE, "../../../../../../..");
const NODE_CLI = path.join(REPO_ROOT, "packages/core/impl/node/src/quota-cli.mjs");

const T0 = "2026-12-13T04:00:00.000Z";
const T60 = "2026-12-13T04:01:00.000Z";

const COMMANDS = [
  ["init", "--realm", "win-a", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--principal", "alice", "--now", T0],
  ["check", "--peer", "node-a", "--role", "main", "--now", T0],
  ["check", "--topic", "task", "--now", T0, "--dry-run"],
  ["check", "--principal", "alice", "--now", T60],
  ["report", "--now", T60],
  ["show", "--now", T60],
  ["verify"],
];

const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-quota-fixture-"));
const stateDir = path.join(work, "store");
const commands = [];
let failures = 0;
try {
  for (const args of COMMANDS) {
    const run = spawnSync(process.execPath, [NODE_CLI, ...args, "--state-dir", stateDir], {
      encoding: "utf8",
    });
    if (run.status !== 0) {
      failures += 1;
      console.error(`Node step failed (${run.status}): ${args.join(" ")}\n${run.stderr}`);
    }
    commands.push({ args, status: run.status, stdout: run.stdout });
  }
} finally {
  fs.rmSync(work, { recursive: true, force: true });
}

if (failures !== 0) process.exit(1);

const fixture = {
  generated_by: "packages/core/impl/node/src/quota-cli.mjs",
  note: "deterministic quota CLI sequence; stdout is compared byte for byte",
  commands,
};
fs.writeFileSync(path.join(HERE, "commands.json"), `${JSON.stringify(fixture, null, 2)}\n`, "utf8");
console.log(`wrote ${commands.length} commands to ${path.join(HERE, "commands.json")}`);
