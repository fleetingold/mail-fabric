#!/usr/bin/env node
// Local quota/rate-limit CLI (Node implementation). Mirrors
// packages/core/impl/go/cmd/mf-quota. It operates only on a local --state-dir
// (the grant layer reads a local registry passed explicitly for role-lease
// exclusivity) and never reads a mailbox, DSH credential or production path.
//
// Exit codes:
//   0  the operation completed; `check`/`grant-check` also return 0 for a clean
//      reject (inspect `allowed` and `code` in the JSON line);
//   2  state/config was unavailable or invalid (fail-closed);
//   3  CLI usage error.

import fs from "node:fs";
import {
  DIMENSIONS,
  LIMITS,
  QuotaError,
  initQuota,
  runQuotaOp,
} from "./quota.mjs";
import {
  GRANT_LIMITS,
  GRANT_MODES,
  GRANT_WINDOW_MS,
  GrantQuotaError,
  checkCombined,
  checkGrantQuota,
  runGrantQuotaOp,
} from "./grant-quota.mjs";
import { closeSharedRuntime } from "./grant-quota-shared.mjs";
import { loadRegistry, roleState } from "./registry.mjs";

const GRANT_FLAGS = new Set([
  "grant-state-dir",
  "grant-id",
  "grant-limit",
  "grant-role",
  "registry-state-dir",
  "broker-id",
]);

const COMMANDS = {
  init: {
    required: ["state-dir"],
    allowed: ["state-dir", "realm", "now", "config"],
  },
  check: {
    required: ["state-dir"],
    allowed: [
      "state-dir",
      "now",
      "dry-run",
      ...DIMENSIONS,
      "grant-state-dir",
      "grant-id",
      "grant-limit",
      "grant-role",
      "registry-state-dir",
      "broker-id",
      "lock-timeout-ms",
      "lock-stale-ms",
    ],
  },
  report: { required: ["state-dir"], allowed: ["state-dir", "now"] },
  show: { required: ["state-dir"], allowed: ["state-dir", "now"] },
  verify: { required: ["state-dir"], allowed: ["state-dir"] },
  "grant-init": {
    required: ["grant-state-dir"],
    allowed: ["grant-state-dir", "realm", "now", "config", "mode"],
  },
  "grant-check": {
    required: ["grant-state-dir"],
    allowed: [
      "grant-state-dir",
      "grant-id",
      "grant-limit",
      "grant-role",
      "registry-state-dir",
      "broker-id",
      "now",
      "dry-run",
      "lock-timeout-ms",
      "lock-stale-ms",
    ],
  },
  "grant-report": { required: ["grant-state-dir"], allowed: ["grant-state-dir", "now"] },
  "grant-show": { required: ["grant-state-dir"], allowed: ["grant-state-dir", "now"] },
  "grant-verify": { required: ["grant-state-dir"], allowed: ["grant-state-dir"] },
  "grant-probe": {
    required: ["grant-state-dir"],
    allowed: ["grant-state-dir", "scope", "peer", "peer-dir", "peer-cmd", "now"],
  },
};

const BOOL_FLAGS = new Set(["dry-run"]);

function usage() {
  const lines = [
    "mf-quota (node)",
    "  init --state-dir <dir> [--realm <realm>] [--now <RFC3339>] [--config <file>]",
    "  check --state-dir <dir> [--peer <v>] [--realm <v>] [--role <v>] [--topic <v>]",
    "        [--principal <v>] [--now <RFC3339>] [--dry-run]",
    "  report|show --state-dir <dir> [--now <RFC3339>]",
    "  verify --state-dir <dir>",
    "  grant-init --grant-state-dir <dir> [--realm <realm>] [--now] [--config <file>]",
    "             [--mode off|observe|enforce]",
    "  grant-check --grant-state-dir <dir> [--grant-id <id>] [--grant-limit <n>]",
    "              [--grant-role <role>] [--registry-state-dir <dir>] [--broker-id <id>]",
    "              [--now] [--dry-run]",
    "  grant-report|grant-show --grant-state-dir <dir> [--now <RFC3339>]",
    "  grant-verify --grant-state-dir <dir>",
    "  grant-probe --grant-state-dir <dir> [--scope same-host|multi-host] [--peer <host>]",
    "              [--peer-dir <path-on-peer>] [--peer-cmd <json-argv-array>] [--now]",
    "  --version",
    "",
    `  dimensions: ${DIMENSIONS.join(", ")}`,
    `  grant window: ${GRANT_WINDOW_MS} ms fixed; modes: ${GRANT_MODES.join(", ")}`,
    `  default lock timeout: ${LIMITS.default_lock_timeout_ms} ms (v1) / ${GRANT_LIMITS.default_lock_timeout_ms} ms (grant)`,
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

function loadConfigFile(file, readError, parseError) {
  let raw;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw readError(err.message);
  }
  try {
    return JSON.parse(raw);
  } catch (err) {
    throw parseError(err.message);
  }
}

function parseMaxFlag(name, value) {
  if (value === undefined) return undefined;
  if (!/^\d+$/.test(value)) {
    throw new GrantQuotaError("E_PROTO", "invalid_grant_quota_request", `--${name} must be a non-negative integer`);
  }
  return Number(value);
}

function parseGrantLimit(value) {
  if (value === undefined) return null;
  if (!/^-?\d+$/.test(value)) {
    throw new GrantQuotaError(
      "E_POLICY",
      "grant_quota_invalid",
      "grant quota limit must be an integer in [1, 60000]"
    );
  }
  return Number(value);
}

function roleLeaseFromRegistry(registryStateDir, role, nowIso) {
  if (!registryStateDir || !role) return null;
  if (!/^[a-z][a-z0-9-]{1,31}$/.test(role)) {
    throw new GrantQuotaError("E_PROTO", "invalid_role_lease", "role lease role is invalid");
  }
  let store;
  try {
    store = loadRegistry(registryStateDir);
  } catch (err) {
    throw new GrantQuotaError(
      "E_UNAVAILABLE",
      "grant_role_registry_unavailable",
      `role lease registry is unavailable: ${err && err.message ? err.message : String(err)}`,
      { retryable: true }
    );
  }
  const record = store.roles[role];
  if (!record) return null;
  const state = roleState(record, Date.parse(nowIso));
  if (state.holder === null || state.lease_id === null || state.expires_at === null) return null;
  return {
    role: state.role,
    role_epoch: state.role_epoch,
    fence: state.fence,
    lease_id: state.lease_id,
    expires_at: state.expires_at,
  };
}

function resolveLease(flags, nowIso) {
  const role = flags["grant-role"] ?? null;
  const registryStateDir = flags["registry-state-dir"] ?? null;
  if ((role === null) !== (registryStateDir === null)) {
    throw new GrantQuotaError(
      "E_PROTO",
      "invalid_grant_quota_request",
      "--grant-role and --registry-state-dir must be supplied together"
    );
  }
  if (role === null) return null;
  return roleLeaseFromRegistry(registryStateDir, role, nowIso);
}

function runCheck(flags, nowIso) {
  const dimensions = {};
  for (const dimension of DIMENSIONS) {
    if (flags[dimension] !== undefined) dimensions[dimension] = flags[dimension];
  }
  if (Object.keys(dimensions).length === 0) {
    throw new QuotaError("E_PROTO", "invalid_quota_request", "quota request must carry at least one dimension");
  }
  const timeout = parseMaxFlag("lock-timeout-ms", flags["lock-timeout-ms"]);
  const stale = parseMaxFlag("lock-stale-ms", flags["lock-stale-ms"]);
  if (flags["grant-state-dir"] === undefined) {
    const params = { ...dimensions, now: nowIso, dry_run: flags["dry-run"] === true };
    if (timeout !== undefined) params.lock_timeout_ms = timeout;
    if (stale !== undefined) params.lock_stale_ms = stale;
    return runQuotaOp(flags["state-dir"], "check", params);
  }
  try {
    const grantOptions = {
      now: nowIso,
      dryRun: flags["dry-run"] === true,
      brokerId: flags["broker-id"] ?? null,
    };
    if (timeout !== undefined) grantOptions.lockTimeoutMs = timeout;
    if (stale !== undefined) grantOptions.lockStaleMs = stale;
    return checkCombined(
      flags["state-dir"],
      flags["grant-state-dir"],
      {
        ...dimensions,
        grant_id: flags["grant-id"] ?? null,
        limit: parseGrantLimit(flags["grant-limit"]),
        role_lease: resolveLease(flags, nowIso),
      },
      grantOptions
    );
  } finally {
    closeSharedRuntime(flags["grant-state-dir"], { now: nowIso, brokerId: flags["broker-id"] ?? null });
  }
}

function runGrantCheck(flags, nowIso) {
  const timeout = parseMaxFlag("lock-timeout-ms", flags["lock-timeout-ms"]);
  const stale = parseMaxFlag("lock-stale-ms", flags["lock-stale-ms"]);
  try {
    const options = {
      now: nowIso,
      dryRun: flags["dry-run"] === true,
      brokerId: flags["broker-id"] ?? null,
    };
    if (timeout !== undefined) options.lockTimeoutMs = timeout;
    if (stale !== undefined) options.lockStaleMs = stale;
    return checkGrantQuota(
      flags["grant-state-dir"],
      {
        grant_id: flags["grant-id"] ?? null,
        limit: parseGrantLimit(flags["grant-limit"]),
        role_lease: resolveLease(flags, nowIso),
      },
      options
    );
  } finally {
    closeSharedRuntime(flags["grant-state-dir"], { now: nowIso, brokerId: flags["broker-id"] ?? null });
  }
}

function validateGrantFlagUse(command, flags) {
  if (command !== "check") return null;
  const hasGrantFlag = Object.keys(flags).some((name) => GRANT_FLAGS.has(name));
  if (hasGrantFlag && flags["grant-state-dir"] === undefined) {
    return "--grant-* flags require --grant-state-dir";
  }
  return null;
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
  const flagError = validateGrantFlagUse(command, flags);
  if (flagError) {
    console.error(flagError);
    usage();
    return 3;
  }
  for (const name of spec.required) {
    if (typeof flags[name] !== "string" || flags[name].length === 0) {
      console.error(`${command} requires --${name}`);
      usage();
      return 3;
    }
  }
  const nowIso = flags.now ?? new Date().toISOString();
  try {
    let result;
    if (command === "init") {
      const config =
        flags.config !== undefined
          ? loadConfigFile(
              flags.config,
              (message) => new QuotaError("E_POLICY", "quota_config_invalid", `cannot read --config file: ${message}`),
              (message) => new QuotaError("E_POLICY", "quota_config_invalid", `cannot parse --config file: ${message}`)
            )
          : null;
      result = initQuota(flags["state-dir"], {
        realm: flags.realm ?? null,
        now: nowIso,
        config,
      });
    } else if (command === "check") {
      result = runCheck(flags, nowIso);
    } else if (command === "grant-init") {
      const config =
        flags.config !== undefined
          ? loadConfigFile(
              flags.config,
              (message) =>
                new GrantQuotaError("E_POLICY", "grant_quota_config_invalid", `cannot read --config file: ${message}`),
              (message) =>
                new GrantQuotaError("E_POLICY", "grant_quota_config_invalid", `cannot parse --config file: ${message}`)
            )
          : null;
      result = runGrantQuotaOp(flags["grant-state-dir"], "init", {
        realm: flags.realm ?? null,
        now: nowIso,
        config,
        mode: flags.mode ?? null,
      });
    } else if (command === "grant-check") {
      result = runGrantCheck(flags, nowIso);
    } else if (command === "grant-probe") {
      let peerCmd = null;
      if (flags["peer-cmd"] !== undefined) {
        try {
          peerCmd = JSON.parse(flags["peer-cmd"]);
        } catch {
          throw new GrantQuotaError(
            "E_PROTO",
            "invalid_probe_peer_command",
            "probe peer command must be a non-empty JSON array of strings"
          );
        }
      }
      result = runGrantQuotaOp(flags["grant-state-dir"], "probe", {
        scope: flags.scope ?? "same-host",
        peer: flags.peer ?? null,
        peerDir: flags["peer-dir"] ?? null,
        peerCmd,
        now: nowIso,
      });
    } else if (command.startsWith("grant-")) {
      result = runGrantQuotaOp(flags["grant-state-dir"], command.slice("grant-".length), {
        now: nowIso,
      });
    } else {
      result = runQuotaOp(flags["state-dir"], command, { now: nowIso });
    }
    console.log(JSON.stringify(result));
    if (command === "grant-probe" && result.ok !== true) return 2;
    return 0;
  } catch (err) {
    if (err instanceof QuotaError || err instanceof GrantQuotaError) {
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
