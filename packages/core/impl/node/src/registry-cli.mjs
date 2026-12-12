#!/usr/bin/env node
// Registry management CLI (Node implementation). Mirrors
// packages/core/impl/go/cmd/mf-registry. It operates only on a local
// --state-dir and never reads mailbox, DSH, credential or production state.

import {
  RegistryError,
  initRegistry,
  runRegistryOp,
  normalizeTimestamp,
  isValidTopic,
} from "./registry.mjs";

const COMMANDS = {
  init: {
    required: ["state-dir", "realm"],
    allowed: ["state-dir", "realm", "now"],
  },
  show: { required: ["state-dir"], allowed: ["state-dir", "now"] },
  verify: { required: ["state-dir"], allowed: ["state-dir", "now"] },
  "role-list": { required: ["state-dir"], allowed: ["state-dir", "now"] },
  "role-get": { required: ["state-dir", "role"], allowed: ["state-dir", "role", "now"] },
  "lease-claim": {
    required: ["state-dir", "role", "holder", "expected-epoch"],
    allowed: [
      "state-dir",
      "role",
      "holder",
      "expected-epoch",
      "ttl-ms",
      "topics",
      "handover",
      "lease-id",
      "now",
      "dry-run",
    ],
  },
  "lease-renew": {
    required: ["state-dir", "role", "lease-id", "role-epoch"],
    allowed: ["state-dir", "role", "lease-id", "role-epoch", "ttl-ms", "now", "dry-run"],
  },
  "lease-release": {
    required: ["state-dir", "role", "lease-id", "role-epoch"],
    allowed: ["state-dir", "role", "lease-id", "role-epoch", "now", "dry-run"],
  },
  "lease-transfer": {
    required: ["state-dir", "role", "lease-id", "role-epoch", "holder"],
    allowed: ["state-dir", "role", "lease-id", "role-epoch", "holder", "ttl-ms", "now", "dry-run"],
  },
  "lease-revoke": {
    required: ["state-dir", "role", "lease-id"],
    allowed: ["state-dir", "role", "lease-id", "role-epoch", "now", "dry-run"],
  },
  "grant-create": {
    required: ["state-dir", "from-realm", "to-realm", "from-role", "to-role", "topics", "valid-from", "valid-until"],
    allowed: [
      "state-dir",
      "from-realm",
      "to-realm",
      "from-role",
      "to-role",
      "topics",
      "valid-from",
      "valid-until",
      "grant-id",
      "now",
      "dry-run",
    ],
  },
  "grant-revoke": {
    required: ["state-dir", "grant-id"],
    allowed: ["state-dir", "grant-id", "now", "dry-run"],
  },
  "grant-list": { required: ["state-dir"], allowed: ["state-dir", "now", "all"] },
  "grant-check": {
    required: ["state-dir", "grant-id", "to-realm", "to-role", "topic"],
    allowed: ["state-dir", "grant-id", "to-realm", "to-role", "topic", "now"],
  },
  report: { required: ["state-dir"], allowed: ["state-dir", "now"] },
  maintain: { required: ["state-dir"], allowed: ["state-dir", "now", "apply", "dry-run"] },
  audit: { required: ["state-dir"], allowed: ["state-dir", "now", "limit"] },
};

const OPS = {
  show: "show",
  verify: "verify",
  "role-list": "role-list",
  "role-get": "role-get",
  "lease-claim": "lease-claim",
  "lease-renew": "lease-renew",
  "lease-release": "lease-release",
  "lease-transfer": "lease-transfer",
  "lease-revoke": "lease-revoke",
  "grant-create": "grant-create",
  "grant-revoke": "grant-revoke",
  "grant-list": "grant-list",
  "grant-check": "grant-check",
  report: "report",
  maintain: "maintain",
  audit: "audit",
};

const INT_FLAGS = new Set(["expected-epoch", "role-epoch", "ttl-ms", "limit"]);
const BOOL_FLAGS = new Set(["dry-run", "apply", "all"]);
const KEY_MAP = {
  "state-dir": "state_dir",
  "expected-epoch": "expected_epoch",
  "ttl-ms": "ttl_ms",
  "lease-id": "lease_id",
  "role-epoch": "role_epoch",
  "from-realm": "from_realm",
  "to-realm": "to_realm",
  "from-role": "from_role",
  "to-role": "to_role",
  "valid-from": "valid_from",
  "valid-until": "valid_until",
  "grant-id": "grant_id",
  "dry-run": "dry_run",
};

function usage() {
  const lines = [
    "mf-registry (node)",
    "  init --state-dir <dir> --realm <realm> [--now <RFC3339>]",
    "  show|verify|role-list|grant-list|report|audit --state-dir <dir> [--now] [--all] [--limit N]",
    "  role-get --state-dir <dir> --role <role> [--now]",
    "  lease-claim --state-dir <dir> --role <role> --holder <principal> --expected-epoch <n>",
    "              [--ttl-ms <ms>] [--topics a,b] [--handover pending|drop] [--lease-id <id>] [--now] [--dry-run]",
    "  lease-renew --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> [--ttl-ms <ms>] [--now] [--dry-run]",
    "  lease-release --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> [--now] [--dry-run]",
    "  lease-transfer --state-dir <dir> --role <role> --lease-id <id> --holder <principal> [--role-epoch <n>]",
    "              [--ttl-ms <ms>] [--now] [--dry-run]",
    "  lease-revoke --state-dir <dir> --role <role> --lease-id <id> [--role-epoch <n>] [--now] [--dry-run]",
    "  grant-create --state-dir <dir> --from-realm <realm> --to-realm <realm> --from-role <role>",
    "              --to-role <role> --topics a,b --valid-from <ts> --valid-until <ts> [--grant-id <id>] [--now] [--dry-run]",
    "  grant-revoke --state-dir <dir> --grant-id <id> [--now] [--dry-run]",
    "  grant-check --state-dir <dir> --grant-id <id> --to-realm <realm> --to-role <role> --topic <topic> [--now]",
    "  maintain --state-dir <dir> [--now] [--apply] [--dry-run]",
    "  --version",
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

function toParams(command, flags) {
  const spec = COMMANDS[command];
  for (const name of Object.keys(flags)) {
    if (!spec.allowed.includes(name)) {
      throw new RegistryError("E_PROTO", `unknown flag for ${command}: --${name}`, { reason: "unknown_flag" });
    }
  }
  for (const name of spec.required) {
    if (!Object.prototype.hasOwnProperty.call(flags, name) || flags[name] === "") {
      throw new RegistryError("E_PROTO", `${command} requires --${name}`, { reason: "missing_flag" });
    }
  }
  const params = {};
  for (const [rawName, rawValue] of Object.entries(flags)) {
    if (rawName === "state-dir" || rawName === "realm") continue;
    const key = KEY_MAP[rawName] ?? rawName.replaceAll("-", "_");
    if (INT_FLAGS.has(rawName)) {
      if (typeof rawValue !== "string" || !/^-?\d+$/.test(rawValue)) {
        throw new RegistryError("E_PROTO", `--${rawName} must be an integer`, { reason: "invalid_integer" });
      }
      params[key] = Number(rawValue);
      continue;
    }
    if (BOOL_FLAGS.has(rawName)) {
      params[key] = true;
      continue;
    }
    if (rawName === "topics") {
      const topics = rawValue.split(",").map((item) => item.trim()).filter((item) => item.length > 0);
      if (topics.length === 0) {
        throw new RegistryError("E_PROTO", "--topics requires at least one topic", { reason: "invalid_topics" });
      }
      for (const topic of topics) {
        if (!isValidTopic(topic)) {
          throw new RegistryError("E_PROTO", "--topics contains an invalid topic", { reason: "invalid_topic" });
        }
      }
      params.topics = topics;
      continue;
    }
    if (rawName === "now") {
      params.now = normalizeTimestamp(rawValue, "now");
      continue;
    }
    if (rawName === "valid-from" || rawName === "valid-until") {
      params[key] = normalizeTimestamp(rawValue, rawName);
      continue;
    }
    params[key] = rawValue;
  }
  return params;
}

function main(argv) {
  const parsed = parseArgs(argv);
  if (parsed.help) {
    usage();
    return 0;
  }
  if (parsed.version) {
    console.log("0.1.0-alpha.1");
    return 0;
  }
  if (parsed.error) {
    console.error(parsed.error);
    usage();
    return 3;
  }
  const command = parsed.command;
  if (!command || !COMMANDS[command]) {
    console.error(command ? `unknown command: ${command}` : "missing command");
    usage();
    return 3;
  }
  const flags = parsed.flags;
  const stateDir = flags["state-dir"];
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    console.error("--state-dir is required");
    usage();
    return 3;
  }
  if (command === "init") {
    for (const name of Object.keys(flags)) {
      if (!COMMANDS.init.allowed.includes(name)) {
        console.error(`unknown flag for init: --${name}`);
        usage();
        return 3;
      }
    }
    for (const name of COMMANDS.init.required) {
      if (typeof flags[name] !== "string" || flags[name].length === 0) {
        console.error(`init requires --${name}`);
        usage();
        return 3;
      }
    }
  }
  try {
    let result;
    if (command === "init") {
      result = initRegistry(stateDir, { realm: flags.realm, now: flags.now ?? new Date().toISOString() });
    } else {
      let params;
      try {
        params = toParams(command, flags);
      } catch (err) {
        if (err instanceof RegistryError) {
          console.error(`${err.message} (${err.reason ?? err.code})`);
          usage();
          return 3;
        }
        throw err;
      }
      result = runRegistryOp(stateDir, OPS[command], params);
    }
    console.log(JSON.stringify(result));
    return 0;
  } catch (err) {
    if (err instanceof RegistryError) {
      console.log(JSON.stringify({ ok: false, error: err.toJSON() }));
      return 2;
    }
    console.log(
      JSON.stringify({
        ok: false,
        error: { code: "E_INTERNAL", message: err && err.message ? err.message : String(err), retryable: true },
      })
    );
    return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
