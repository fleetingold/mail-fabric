#!/usr/bin/env node
// CLI wrapper for the DSH v1 read-only adapter.
//
// It reads only the explicit synthetic `--input` JSONL file and writes only
// into the explicit `--out` staging directory (`--dry-run` writes nothing).
// It never reads the live DSH mailbox, owner/role files, credential stores,
// Windows credential protection or any production state, never uses the
// network, and never signs or transmits a record.
//
// Canonical location: adapters/dsh-v1/v1-import.mjs.
// The old `migrate/v1-import.mjs` path is a deprecated compatibility shim that
// delegates here, so existing commands and tests keep working.
//
// Usage:
//   node adapters/dsh-v1/v1-import.mjs --input <v1.jsonl> --out <dir> [--dry-run]
//
// Exit codes: 0 = clean, 2 = some input lines rejected, 3 = usage/read/write error.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { sha256, stageLines } from "./adapter.mjs";

const USAGE = `v1-import skeleton
  --input <v1.jsonl>  synthetic v1 JSONL only
  --out <dir>         staging output directory
  --dry-run           parse and report without writing
  --help`;

export function usage(stream = console.error) {
  stream(USAGE);
}

function option(args, name) {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : null;
}

export function runCli(argv = process.argv.slice(2), io = {}) {
  const out = io.out ?? ((line) => console.log(line));
  const err = io.err ?? ((line) => console.error(line));
  try {
    const input = option(argv, "--input");
    const outDir = option(argv, "--out");
    const dryRun = argv.includes("--dry-run");
    if (!input || (!outDir && !dryRun)) {
      usage(err);
      return 3;
    }

    const raw = fs.readFileSync(input, "utf8");
    const { records, errors } = stageLines(raw);

    const manifest = {
      version: 0,
      kind: "v1-import-staging",
      source: path.basename(input),
      input_sha256: sha256(raw),
      records: records.length,
      rejected: errors.length,
      signed: false,
      dry_run: dryRun,
      warnings: [
        "synthetic/skeleton import only; not a migration cutover",
        "output is unsigned staging, not a wire-valid v2 envelope",
        "never reads the Windows mailbox, role roster or credentials",
      ],
      errors,
    };

    if (dryRun) {
      out(JSON.stringify(manifest, null, 2));
      return errors.length === 0 ? 0 : 2;
    }

    fs.mkdirSync(outDir, { recursive: true });
    const envelopes = records.map((r) => JSON.stringify(r)).join("\n");
    fs.writeFileSync(path.join(outDir, "staging.jsonl"), envelopes.length ? `${envelopes}\n` : "", "utf8");
    fs.writeFileSync(path.join(outDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
    out(`staged ${records.length} record(s), rejected ${errors.length}; output=${outDir}`);
    return errors.length === 0 ? 0 : 2;
  } catch (error) {
    err(`v1-import: ${error.message}`);
    return 3;
  }
}

export function main(argv = process.argv.slice(2)) {
  return runCli(argv);
}

const invokedDirectly = (() => {
  if (!process.argv[1]) return false;
  try {
    return path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (invokedDirectly) {
  process.exitCode = main();
}
