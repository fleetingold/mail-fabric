// DSH v1 -> Mail-Fabric staging adapter (read-only, synthetic fixtures only).
//
// This module is deliberately inert. It imports only `node:crypto`, and never
// reads the filesystem, environment variables, the network, the live DSH
// mailbox, owner/role files, credentials or any production state. Callers hand
// it already-read JSONL text; the CLI wrapper (v1-import.mjs) is the only file
// in this adapter with filesystem access, and it opens only the explicit
// `--input` file and the explicit `--out` staging directory.
//
// The output is unsigned staging, not a wire-valid mf/0 envelope, and this
// adapter is not a migration cutover. v1 is a migration source, never the core
// model; core and impl code must not import this adapter.

import crypto from "node:crypto";

// Adapter metadata used by docs/tests. `protocol` and `wire` name the frozen
// release this staging shape is aligned with; the output itself is not a
// protocol-conforming signed envelope.
export const ADAPTER = Object.freeze({
  id: "dsh-v1",
  direction: "read-only",
  input: "synthetic-v1-jsonl",
  protocol: "mf/1.0.0",
  wire: "mf/0",
  stage: "v1-import",
});

export const MAX_LINE = 1024 * 1024;
export const RETENTION_DAYS = 30;

export function sha256(text) {
  return crypto.createHash("sha256").update(text).digest("hex");
}

export function stagingId(v1Id) {
  return `legacy-${sha256(v1Id).slice(0, 32)}`;
}

export function nonceFor(v1Id) {
  return crypto.createHash("sha256").update(`nonce:${v1Id}`).digest("base64url").slice(0, 22);
}

// Pure record mapping. Throws a descriptive Error on invalid synthetic input;
// the caller (stageLines / the CLI) turns that into a per-line rejection.
export function stageRecord(record, seq) {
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
      id: stagingId(record.v1_id),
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

// Parse one synthetic JSONL line without touching the filesystem.
export function parseLine(line) {
  if (Buffer.byteLength(line, "utf8") > MAX_LINE) {
    return { error: "line exceeds 1 MiB" };
  }
  let record;
  try {
    record = JSON.parse(line);
  } catch (err) {
    return { error: `invalid JSON: ${err.message}` };
  }
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    return { error: "record must be an object" };
  }
  return { record };
}

// Map a whole synthetic JSONL text to staging records plus per-line errors.
// Deterministic: identical input yields identical records, ids and nonces.
export function stageLines(raw) {
  const records = [];
  const errors = [];
  let lineNo = 0;
  for (const line of raw.split("\n")) {
    lineNo++;
    if (line.trim() === "") continue;
    const parsed = parseLine(line);
    if (parsed.error) {
      errors.push({ line: lineNo, error: parsed.error });
      continue;
    }
    try {
      records.push(stageRecord(parsed.record, records.length));
    } catch (err) {
      errors.push({ line: lineNo, error: err.message });
    }
  }
  return { records, errors };
}
