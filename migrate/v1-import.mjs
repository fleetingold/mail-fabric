#!/usr/bin/env node
// v1 -> v2 importer skeleton. Reads a SYNTHETIC v1 JSONL fixture only; it never reads the
// Windows mailbox, role roster, credentials or any production data. Output is an unsigned
// staging form, not a wire-valid v2 envelope and not a compliance claim.
//
// Usage:
//   node migrate/v1-import.mjs --input <v1.jsonl> --out <dir> [--dry-run]
//
// Input line (synthetic contract):
//   {"v1_id":"msg-001","from":"owner","to":"main","subject":"hello",
//    "body":"anchor: docs/a.md","ts":"2026-12-01T10:00:00.000Z","realm":"win-a"}

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const MAX_LINE = 1024 * 1024;
const RETENTION_DAYS = 30;

function usage(code = 3) {
  console.error(`v1-import skeleton
  --input <v1.jsonl>  synthetic v1 JSONL only
  --out <dir>         staging output directory
  --dry-run           parse and report without writing
  --help`);
  process.exit(code);
}

function option(name) {
  const i = process.argv.indexOf(name);
  return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : null;
}

const input = option("--input");
const outDir = option("--out");
const dryRun = process.argv.includes("--dry-run");
if (!input || (!outDir && !dryRun)) usage(3);

function sha256(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

function nonceFor(v1Id) {
  return crypto.createHash("sha256").update(`nonce:${v1Id}`).digest("base64url").slice(0, 22);
}

function stageRecord(record, seq) {
  const realm = record.realm;
  if (typeof realm !== "string" || !/^[a-z][a-z0-9-]{2,31}$/.test(realm)) {
    throw new Error("realm is not a valid v2 realm id");
  }
  if (typeof record.v1_id !== "string" || record.v1_id.length === 0) throw new Error("v1_id is required");
  if (typeof record.from !== "string" || record.from.length === 0) throw new Error("from is required");
  if (typeof record.to !== "string" || record.to.length === 0) throw new Error("to is required");
  if (typeof record.body !== "string") throw new Error("body must be a string");
  const issued = new Date(record.ts);
  if (Number.isNaN(issued.getTime())) throw new Error("ts is not a valid timestamp");
  const expires = new Date(issued.getTime() + RETENTION_DAYS * 24 * 3600 * 1000);

  return {
    stage: "v1-import",
    signed: false,
    target: {
      v: 0,
      id: `legacy-${sha256(record.v1_id).slice(0, 32)}`,
      issued_at: issued.toISOString(),
      expires_at: expires.toISOString(),
      from: {
        realm,
        kind: "legacy",
        id: `legacy:v1:${record.v1_id}`,
        key_id: "legacy-import",
      },
      to: { realm, kind: "role", id: record.to },
      topic: "task",
      body: record.body,
      body_type: "text/plain",
      reply_to: null,
      expect: "none",
      seq,
      nonce: nonceFor(record.v1_id),
      headers: { classification: "legacy" },
      ext: {
        v1_id: record.v1_id,
        v1_from: record.from,
        v1_subject: record.subject ?? null,
      },
    },
    warnings: [
      "unsigned staging record: no SAK signature or certificate",
      "legacy import is local-only and never crosses a realm (D16-A)",
    ],
  };
}

function main() {
  const raw = fs.readFileSync(input, "utf8");
  const lines = raw.split("\n");
  const records = [];
  const errors = [];
  let lineNo = 0;
  for (const line of lines) {
    lineNo++;
    if (line.trim() === "") continue;
    if (Buffer.byteLength(line, "utf8") > MAX_LINE) {
      errors.push({ line: lineNo, error: "line exceeds 1 MiB" });
      continue;
    }
    let record;
    try {
      record = JSON.parse(line);
    } catch (err) {
      errors.push({ line: lineNo, error: `invalid JSON: ${err.message}` });
      continue;
    }
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      errors.push({ line: lineNo, error: "record must be an object" });
      continue;
    }
    try {
      records.push(stageRecord(record, records.length));
    } catch (err) {
      errors.push({ line: lineNo, error: err.message });
    }
  }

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
    console.log(JSON.stringify(manifest, null, 2));
    process.exitCode = errors.length === 0 ? 0 : 2;
    return;
  }

  fs.mkdirSync(outDir, { recursive: true });
  const envelopes = records.map((r) => JSON.stringify(r)).join("\n");
  fs.writeFileSync(path.join(outDir, "staging.jsonl"), envelopes.length ? `${envelopes}\n` : "", "utf8");
  fs.writeFileSync(path.join(outDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  console.log(`staged ${records.length} record(s), rejected ${errors.length}; output=${outDir}`);
  process.exitCode = errors.length === 0 ? 0 : 2;
}

try {
  main();
} catch (err) {
  console.error(`v1-import: ${err.message}`);
  process.exitCode = 3;
}
