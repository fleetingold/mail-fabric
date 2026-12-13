#!/usr/bin/env node
// Node `mf-rik` offline bundle CLI.
//
// Commands:
//   grant-sign | revoke-sign      issuer side: registry -> signed bundle file
//   grant-import | revoke-import  receiver side: signed bundle file -> store
//
// It reads/writes only `--state-dir`, `--trust`, an explicit RIK seed file and
// the bundle/output path. No wire, mailbox, DSH state, credential or production
// path is touched. Output is one line of JSON; exit codes: 0 ok, 2 domain
// rejection, 3 usage error. Mirrors the Rust `mf-rik` CLI.

import fs from "node:fs";

import { importBundle, MAX_BUNDLE_BYTES, RikError, sortValue } from "./rik/announce.mjs";
import {
  buildSelector,
  canonicalTime,
  loadRikKey,
  signGrant,
  signRevoke,
} from "./rik/issuer.mjs";
import { loadTrustFile } from "./transport/trust.mjs";

const VERSION = "0.1.0-beta.1";

const COMMON_SIGN = [
  "state-dir",
  "realm",
  "trust",
  "rik-key",
  "rik-key-id",
  "out",
  "now",
  "expires-at",
  "bundle-id",
  "grant-id",
  "from-principal",
  "dry-run",
];
const SELECTOR_FLAGS = ["from-role", "to-realm", "to-role", "topics", "valid-from", "valid-until"];
const SIGN_GRANT_FLAGS = [...COMMON_SIGN, ...SELECTOR_FLAGS];
const SIGN_REVOKE_FLAGS = [...COMMON_SIGN];
const IMPORT_FLAGS = ["state-dir", "realm", "trust", "bundle", "now", "dry-run"];

const BOOL_FLAGS = new Set(["dry-run"]);
const COMMON_REQUIRED = ["state-dir", "realm", "trust", "rik-key", "rik-key-id", "out"];
const IMPORT_REQUIRED = ["state-dir", "realm", "trust", "bundle"];

function usage() {
  const lines = [
    "mf-rik (node) offline RIK grant/revoke bundle CLI",
    "  grant-sign --state-dir <registry-dir> --realm <issuer> --trust <file>",
    "             --rik-key <seed-file> --rik-key-id <id> --out <bundle>",
    "             (--grant-id <id> | --from-role <role> --to-realm <realm>",
    "              --to-role <role> --topics a,b --valid-from <ts> --valid-until <ts>)",
    "             [--from-principal <p>] [--now <RFC3339>] [--expires-at <RFC3339>]",
    "             [--bundle-id bundle-<uuidv7>] [--dry-run]",
    "  revoke-sign --state-dir <registry-dir> --realm <issuer> --trust <file>",
    "              --rik-key <seed-file> --rik-key-id <id> --grant-id <id> --out <bundle>",
    "              [--now <RFC3339>] [--expires-at <RFC3339>] [--bundle-id bundle-<uuidv7>] [--dry-run]",
    "  grant-import --state-dir <dir> --realm <receiver> --trust <file> --bundle <file>",
    "               [--now <RFC3339>] [--dry-run]",
    "  revoke-import ... (same as grant-import; revoke records)",
    "  --version",
  ];
  process.stderr.write(`${lines.join("\n")}\n`);
}

function parseArgs(argv, allowed) {
  const values = {};
  const bools = new Set();
  const allowedSet = new Set(allowed);
  let index = 0;
  while (index < argv.length) {
    const arg = argv[index];
    if (!arg.startsWith("--")) return { error: `unexpected argument: ${arg}` };
    const name = arg.slice(2);
    if (name.length === 0) return { error: "empty flag name" };
    if (!allowedSet.has(name)) return { error: `unknown flag: --${name}` };
    if (BOOL_FLAGS.has(name)) {
      if (bools.has(name) || Object.prototype.hasOwnProperty.call(values, name)) {
        return { error: `duplicate flag: --${name}` };
      }
      bools.add(name);
      index += 1;
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(values, name) || bools.has(name)) {
      return { error: `duplicate flag: --${name}` };
    }
    const value = argv[index + 1];
    if (value === undefined || (value.startsWith("--") && value.length > 2)) {
      return { error: `missing value for --${name}` };
    }
    values[name] = value;
    index += 2;
  }
  return { values, bools };
}

function requireFlag(parsed, name) {
  const value = parsed.values[name];
  if (typeof value !== "string" || value.length === 0) {
    return { error: `--${name} is required` };
  }
  return { value };
}

function errorJson(error) {
  const payload = { code: error.code ?? "E_INTERNAL", message: error.message };
  if (typeof error.reason === "string" && error.reason.length > 0) payload.reason = error.reason;
  return { ok: false, error: payload };
}

function printJson(value) {
  process.stdout.write(`${JSON.stringify(sortValue(value))}\n`);
}

function readBundle(file) {
  try {
    const stat = fs.statSync(file);
    if (stat.size > MAX_BUNDLE_BYTES) {
      throw new RikError("E_PROTO", "bundle_too_large", `bundle is larger than ${MAX_BUNDLE_BYTES} bytes`);
    }
    return fs.readFileSync(file);
  } catch (err) {
    if (err instanceof RikError) throw err;
    throw new RikError("E_PROTO", "bundle_unreadable", `cannot read bundle file: ${err.message}`);
  }
}

function runSign(command, argv) {
  const parsed = parseArgs(argv, command === "grant-sign" ? SIGN_GRANT_FLAGS : SIGN_REVOKE_FLAGS);
  if (parsed.error) return { usage: parsed.error };
  for (const name of COMMON_REQUIRED) {
    const required = requireFlag(parsed, name);
    if (required.error) return { usage: required.error };
  }
  const grantId = parsed.values["grant-id"];
  const selectorPresent = SELECTOR_FLAGS.some(
    (name) => parsed.values[name] !== undefined
  );
  if (command === "grant-sign" && grantId !== undefined && selectorPresent) {
    return { usage: "--grant-id and the grant selector are mutually exclusive" };
  }
  const selector = command === "grant-sign"
    ? buildSelector({
        fromRole: parsed.values["from-role"],
        toRealm: parsed.values["to-realm"],
        toRole: parsed.values["to-role"],
        topics: parsed.values.topics,
        validFrom: parsed.values["valid-from"],
        validUntil: parsed.values["valid-until"],
      })
    : null;
  if (command === "revoke-sign" && grantId === undefined) {
    return { usage: "--grant-id is required" };
  }
  if (command === "grant-sign" && grantId === undefined && selector === null) {
    return { usage: "grant-sign requires --grant-id or the full grant selector" };
  }
  const now = canonicalTime(parsed.values.now ?? new Date().toISOString(), "now");
  const trust = loadTrustFile(parsed.values.trust);
  const key = loadRikKey(parsed.values["rik-key"], parsed.values["rik-key-id"]);
  const options = {
    stateDir: parsed.values["state-dir"],
    realm: parsed.values.realm,
    trust,
    key,
    now,
    expiresAt: parsed.values["expires-at"],
    bundleId: parsed.values["bundle-id"],
    out: parsed.values.out,
    dryRun: parsed.bools.has("dry-run"),
    grantId,
    selector,
    fromPrincipal: parsed.values["from-principal"],
  };
  return { value: command === "grant-sign" ? signGrant(options) : signRevoke(options) };
}

function runImport(command, argv) {
  const parsed = parseArgs(argv, IMPORT_FLAGS);
  if (parsed.error) return { usage: parsed.error };
  for (const name of IMPORT_REQUIRED) {
    const required = requireFlag(parsed, name);
    if (required.error) return { usage: required.error };
  }
  const now = canonicalTime(parsed.values.now ?? new Date().toISOString(), "now");
  const trust = loadTrustFile(parsed.values.trust);
  const raw = readBundle(parsed.values.bundle);
  return {
    value: importBundle({
      stateDir: parsed.values["state-dir"],
      realm: parsed.values.realm,
      trust,
      kind: command === "grant-import" ? "grant" : "revoke",
      raw,
      now,
      dryRun: parsed.bools.has("dry-run"),
    }),
  };
}

function main(argv) {
  if (argv.length === 0) {
    usage();
    return 3;
  }
  if (argv.includes("--help") || argv.includes("-h")) {
    usage();
    return 0;
  }
  if (argv.includes("--version")) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }
  const [command, ...rest] = argv;
  let result;
  try {
    if (command === "grant-sign" || command === "revoke-sign") {
      result = runSign(command, rest);
    } else if (command === "grant-import" || command === "revoke-import") {
      result = runImport(command, rest);
    } else {
      process.stderr.write(`unknown command: ${command}\n`);
      usage();
      return 3;
    }
  } catch (err) {
    printJson(errorJson(err));
    return 2;
  }
  if (result.usage) {
    process.stderr.write(`${result.usage}\n`);
    usage();
    return 3;
  }
  printJson(result.value);
  return 0;
}

process.exit(main(process.argv.slice(2)));
