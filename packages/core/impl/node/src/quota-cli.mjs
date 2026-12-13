#!/usr/bin/env node
// Local quota/rate-limit CLI (Node implementation). Mirrors
// packages/core/impl/go/cmd/mf-quota. It operates only on a local --state-dir
// and never reads mailbox, DSH, credential, registry or production state.
//
// Exit codes:
//   0  the operation completed; `check` also returns 0 for a clean reject
//      (inspect `allowed` and `code` in the JSON line);
//   2  quota state/config was unavailable or invalid (fail-closed);
//   3  CLI usage error.

import fs from "node:fs";
import {
  DIMENSIONS,
  LIMITS,
  QuotaError,
  initQuota,
  runQuotaOp,
} from "./quota.mjs";

const COMMANDS = {
  init: {
    required: ["state-dir"],
    allowed: ["state-dir", "realm", "now", "config"],
  },
  check: {
    required: ["state-dir"],
    allowed: ["state-dir", "now", "dry-run", ...DIMENSIONS],
  },
  report: { required: ["state-dir"], allowed: ["state-dir", "now"] },
  show: { required: ["state-dir"], allowed: ["state-dir", "now"] },
  verify: { required: ["state-dir"], allowed: ["state-dir"] },
};

const BOOL_FLAGS = new Set(["dry-run"]);
const KEY_MAP = {
  "state-dir": "state_dir",
  "dry-run": "dry_run",
  lock_timeout_ms: "lock_timeout_ms",
  lock_stale_ms: "lock_stale_ms",
};

function usage() {
  const lines = [
    "mf-quota (node)",
    "  init --state-dir <dir> [--realm <realm>] [--now <RFC3339>] [--config <file>]",
    "  check --state-dir <dir> [--peer <v>] [--realm <v>] [--role <v>] [--topic <v>]",
    "        [--principal <v>] [--now <RFC3339>] [--dry-run]",
    "  report|show --state-dir <dir> [--now <RFC3339>]",
    "  verify --state-dir <dir>",
    "  --version",
    "",
    `  dimensions: ${DIMENSIONS.join(", ")}`,
    `  default lock timeout: ${LIMITS.default_lock_timeout_ms} ms`,
  ];
  console.error(lines.join("\n"));
}

function parseArgs(argv) {
  const flags = {};
  const positional = [];
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--help" || arg === "-h") return { help: true };
    if (arg === "--version") return { version: true };
    if (!arg.startsWith("--")) {
      positional.push(arg);
      if (positional.length > 1) return { error: `unexpected argument: ${arg}` };
      continue;
    }
    const name = arg.slice(2);
    if (name.length === 0) return { error: "empty flag name" };
    if (Object.prototype.hasOwnProperty.call(flags, name)) return { error: `duplicate flag: --${name}` };
    if (BOOL_FLAGS.has(name)) {
      flags[name] = true;
      continue;
    }
    const value = argv[index + 1];
    if (value === undefined || (value.startsWith("--") && value.length > 2)) {
      return { error: `missing value for --${name}` };
    }
    flags[name] = value;
    index += 1;
  }
  return { flags, command: positional[0] ?? null };
}

function loadConfigFile(file) {
  let raw;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw new QuotaError("E_POLICY", "quota_config_invalid", `cannot read --config file: ${err.message}`);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw new QuotaError("E_POLICY", "quota_config_invalid", `cannot parse --config file: ${err.message}`);
  }
}

function main(argv) {
  const parsed = parseArgs(argv);
  if (parsed.help) {
    usage();
    return 0;
  }
  if (parsed.version) {
    console.log("mf-quota 0.1.0");
    return 0;
  }
  if (parsed.error) {
    console.error(parsed.error);
    usage();
    return 3;
  }
  const command = parsed.command;
  const spec = COMMANDS[command];
  if (!spec) {
    console.error(`unknown command: ${String(command)}`);
    usage();
    return 3;
  }
  const flags = parsed.flags;
  for (const name of Object.keys(flags)) {
    if (!spec.allowed.includes(name)) {
      console.error(`unknown flag for ${command}: --${name}`);
      usage();
      return 3;
    }
  }
  for (const name of spec.required) {
    if (typeof flags[name] !== "string" || flags[name].length === 0) {
      console.error(`${command} requires --${name}`);
      usage();
      return 3;
    }
  }
  const stateDir = flags["state-dir"];
  try {
    let result;
    if (command === "init") {
      const config = flags.config !== undefined ? loadConfigFile(flags.config) : null;
      result = initQuota(stateDir, {
        realm: flags.realm ?? null,
        now: flags.now ?? new Date().toISOString(),
        config,
      });
    } else {
      const params = {};
      for (const [name, value] of Object.entries(flags)) {
        if (name === "state-dir") continue;
        params[KEY_MAP[name] ?? name.replaceAll("-", "_")] = BOOL_FLAGS.has(name) ? true : value;
      }
      result = runQuotaOp(stateDir, command, params);
    }
    console.log(JSON.stringify(result));
    return 0;
  } catch (err) {
    if (err instanceof QuotaError) {
      console.log(JSON.stringify({ ok: false, error: err.toJSON() }));
      return 2;
    }
    console.log(
      JSON.stringify({
        ok: false,
        error: {
          code: "E_INTERNAL",
          reason: "quota_internal",
          message: err && err.message ? err.message : String(err),
          retryable: true,
          detail: null,
        },
      })
    );
    return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
