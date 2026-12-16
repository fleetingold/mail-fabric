#!/usr/bin/env node
// Node `mf-rik` offline bundle CLI.
//
// Commands:
//   grant-sign | revoke-sign      issuer side: registry -> signed bundle file
//   grant-import | revoke-import  receiver side: signed bundle file -> store
//   rotate | rollback             RIK key rotation record + keyring sidecar
//
// It reads/writes only `--state-dir`, `--trust`, an explicit RIK seed (plain
// file or Windows DPAPI blob) and the bundle/output path. No wire, mailbox, DSH
// state, credential or production path is touched. Output is one line of JSON;
// exit codes: 0 ok, 2 domain rejection, 3 usage error. Mirrors the Rust
// `mf-rik` CLI.

import fs from "node:fs";
import path from "node:path";

import { importBundle, MAX_BUNDLE_BYTES, RikError, sortValue } from "./rik/announce.mjs";
import {
  buildSelector,
  canonicalTime,
  loadRikKey,
  signGrant,
  signRevoke,
} from "./rik/issuer.mjs";
import {
  DEFAULT_OVERLAP_MS,
  KEYRING_FILE,
  loadKeyringFile,
  loadKeyringIfExists,
  keyringSha256,
  rollbackKeyring,
  rotateKeyring,
  saveKeyring,
} from "./rik/keyring.mjs";
import { loadTrustFile } from "./transport/trust.mjs";

const VERSION = "0.1.0-beta.2";

const COMMON_SIGN = [
  "state-dir",
  "realm",
  "trust",
  "rik-key",
  "rik-key-id",
  "rik-key-provider",
  "out",
  "now",
  "expires-at",
  "bundle-id",
  "grant-id",
  "from-principal",
  "rik-keyring",
  "dry-run",
];
const SELECTOR_FLAGS = ["from-role", "to-realm", "to-role", "topics", "valid-from", "valid-until"];
const SIGN_GRANT_FLAGS = [...COMMON_SIGN, ...SELECTOR_FLAGS];
const SIGN_REVOKE_FLAGS = [...COMMON_SIGN];
const IMPORT_FLAGS = ["state-dir", "realm", "trust", "bundle", "now", "dry-run", "rik-keyring"];
const ROTATE_FLAGS = [
  "state-dir",
  "realm",
  "trust",
  "keyring",
  "old-key",
  "old-key-id",
  "old-key-provider",
  "new-key",
  "new-key-id",
  "new-key-provider",
  "now",
  "overlap-seconds",
  "dry-run",
];
const ROLLBACK_FLAGS = [
  "state-dir",
  "realm",
  "trust",
  "keyring",
  "key",
  "key-id",
  "key-provider",
  "to-key",
  "to-key-id",
  "to-key-provider",
  "now",
  "overlap-seconds",
  "dry-run",
];

const BOOL_FLAGS = new Set(["dry-run"]);
const COMMON_REQUIRED = ["state-dir", "realm", "trust", "rik-key", "rik-key-id", "out"];
const IMPORT_REQUIRED = ["state-dir", "realm", "trust", "bundle"];
const ROTATE_REQUIRED = [
  "state-dir",
  "realm",
  "trust",
  "old-key",
  "old-key-id",
  "new-key",
  "new-key-id",
];
const ROLLBACK_REQUIRED = [
  "state-dir",
  "realm",
  "trust",
  "key",
  "key-id",
  "to-key",
  "to-key-id",
];

function usage() {
  const lines = [
    "mf-rik (node) offline RIK grant/revoke bundle CLI",
    "  grant-sign --state-dir <registry-dir> --realm <issuer> --trust <file>",
    "             --rik-key <seed-file> --rik-key-id <id> --out <bundle>",
    "             [--rik-key-provider plaintext|dpapi]",
    "             (--grant-id <id> | --from-role <role> --to-realm <realm>",
    "              --to-role <role> --topics a,b --valid-from <ts> --valid-until <ts>)",
    "             [--from-principal <p>] [--now <RFC3339>] [--expires-at <RFC3339>]",
    "             [--bundle-id bundle-<uuidv7>] [--rik-keyring <file>] [--dry-run]",
    "  revoke-sign --state-dir <registry-dir> --realm <issuer> --trust <file>",
    "              --rik-key <seed-file> --rik-key-id <id> --grant-id <id> --out <bundle>",
    "              [--rik-key-provider plaintext|dpapi]",
    "              [--now <RFC3339>] [--expires-at <RFC3339>] [--bundle-id bundle-<uuidv7>]",
    "              [--rik-keyring <file>] [--dry-run]",
    "  grant-import --state-dir <dir> --realm <receiver> --trust <file> --bundle <file>",
    "               [--now <RFC3339>] [--rik-keyring <file>] [--dry-run]",
    "  revoke-import ... (same as grant-import; revoke records)",
    "  rotate --state-dir <dir> --realm <issuer> --trust <file>",
    "         --old-key <seed> --old-key-id <id> --new-key <seed> --new-key-id <id>",
    "         [--old-key-provider plaintext|dpapi] [--new-key-provider plaintext|dpapi]",
    "         [--keyring <file>] [--now <RFC3339>] [--overlap-seconds N] [--dry-run]",
    "  rollback --state-dir <dir> --realm <issuer> --trust <file>",
    "           --key <seed> --key-id <current> --to-key <seed> --to-key-id <prior>",
    "           [--key-provider plaintext|dpapi] [--to-key-provider plaintext|dpapi]",
    "           [--keyring <file>] [--now <RFC3339>] [--overlap-seconds N] [--dry-run]",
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
  const rikKeyring =
    parsed.values["rik-keyring"] === undefined
      ? null
      : loadKeyringFile(parsed.values["rik-keyring"], { trust, now });
  const key = loadRikKey(
    parsed.values["rik-key"],
    parsed.values["rik-key-id"],
    parsed.values["rik-key-provider"]
  );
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
    rikKeyring,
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
  const keyring =
    parsed.values["rik-keyring"] === undefined
      ? null
      : loadKeyringFile(parsed.values["rik-keyring"], { trust, now });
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
      rikKeyring: keyring,
    }),
  };
}

function keyringFile(parsed) {
  return parsed.values.keyring ?? path.join(parsed.values["state-dir"], KEYRING_FILE);
}

function overlapSeconds(parsed) {
  const raw = parsed.values["overlap-seconds"];
  if (raw === undefined) return DEFAULT_OVERLAP_MS / 1000;
  if (!/^[0-9]+$/.test(raw)) {
    throw new RikError("E_PROTO", "overlap_invalid", "--overlap-seconds must be a positive integer");
  }
  const seconds = Number(raw);
  if (!Number.isSafeInteger(seconds) || seconds < 1) {
    throw new RikError("E_PROTO", "overlap_invalid", "--overlap-seconds must be a positive integer");
  }
  return seconds;
}

function rotationOutput({ parsed, now, document, rotation, dryRun }) {
  return {
    ok: true,
    dry_run: dryRun,
    written: !dryRun,
    realm: parsed.values.realm,
    keyring: keyringFile(parsed),
    active_key_id: document.realms[parsed.values.realm].active_key_id,
    rotated_at: now,
    overlap_until: rotation.overlap_until,
    rotation,
    keyring_sha256: keyringSha256(document),
  };
}

function runRotate(argv) {
  const parsed = parseArgs(argv, ROTATE_FLAGS);
  if (parsed.error) return { usage: parsed.error };
  for (const name of ROTATE_REQUIRED) {
    const required = requireFlag(parsed, name);
    if (required.error) return { usage: required.error };
  }
  const now = canonicalTime(parsed.values.now ?? new Date().toISOString(), "now");
  const trust = loadTrustFile(parsed.values.trust);
  const file = keyringFile(parsed);
  const document = loadKeyringIfExists(file, { trust, now });
  const oldKey = loadRikKey(
    parsed.values["old-key"],
    parsed.values["old-key-id"],
    parsed.values["old-key-provider"]
  );
  const newKey = loadRikKey(
    parsed.values["new-key"],
    parsed.values["new-key-id"],
    parsed.values["new-key-provider"]
  );
  const overlapUntil = new Date(Date.parse(now) + overlapSeconds(parsed) * 1000).toISOString();
  const { document: next, rotation } = rotateKeyring({
    document,
    trust,
    realm: parsed.values.realm,
    oldKey,
    newKey,
    now,
    overlapUntil,
  });
  const dryRun = parsed.bools.has("dry-run");
  if (!dryRun) saveKeyring(file, next);
  return { value: rotationOutput({ parsed, now, document: next, rotation, dryRun }) };
}

function runRollback(argv) {
  const parsed = parseArgs(argv, ROLLBACK_FLAGS);
  if (parsed.error) return { usage: parsed.error };
  for (const name of ROLLBACK_REQUIRED) {
    const required = requireFlag(parsed, name);
    if (required.error) return { usage: required.error };
  }
  const now = canonicalTime(parsed.values.now ?? new Date().toISOString(), "now");
  const trust = loadTrustFile(parsed.values.trust);
  const file = keyringFile(parsed);
  const document = loadKeyringIfExists(file, { trust, now });
  if (document === null) {
    throw new RikError("E_POLICY", "keyring_missing", "rollback requires an existing keyring");
  }
  const currentKey = loadRikKey(
    parsed.values.key,
    parsed.values["key-id"],
    parsed.values["key-provider"]
  );
  const targetKey = loadRikKey(
    parsed.values["to-key"],
    parsed.values["to-key-id"],
    parsed.values["to-key-provider"]
  );
  const overlapUntil = new Date(Date.parse(now) + overlapSeconds(parsed) * 1000).toISOString();
  const { document: next, rotation } = rollbackKeyring({
    document,
    trust,
    realm: parsed.values.realm,
    currentKey,
    targetKey,
    now,
    overlapUntil,
  });
  const dryRun = parsed.bools.has("dry-run");
  if (!dryRun) saveKeyring(file, next);
  return { value: rotationOutput({ parsed, now, document: next, rotation, dryRun }) };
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
    } else if (command === "rotate") {
      result = runRotate(rest);
    } else if (command === "rollback") {
      result = runRollback(rest);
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
