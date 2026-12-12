// Journal retention/rotation policy for the P2 transport state directory.
//
// The policy is storage policy, not trust policy: it lives in its own strict
// JSON file (`--journal-policy <file>`) instead of the trust document. Every
// limit has an explicit accepted range; the defaults are conservative:
//
//   - rotation is bounded (64 MiB per segment by default);
//   - retention deletes nothing by default (`max_age_days`/`max_total_bytes` 0);
//   - an operator opts in to deletion by setting a limit, and maintenance is
//     still dry-run unless it is explicitly applied (`--apply` or
//     `retention.apply_on_open = true`).
//
// The journal format is internal state, not the frozen mf/1.0.0 protocol.

import fs from "node:fs";
import { parseStrictJson } from "./strict-json.mjs";

export const JOURNAL_POLICY_VERSION = 0;
export const MIN_SEGMENT_MAX_BYTES = 1024; // 1 KiB (test/P2-grade layout)
export const MAX_SEGMENT_MAX_BYTES = 1024 * 1024 * 1024; // 1 GiB
export const MIN_TOTAL_BYTES = 1024; // 1 KiB
export const MAX_TOTAL_BYTES = 1024 * 1024 * 1024 * 1024; // 1 TiB
export const MAX_AGE_DAYS = 3650; // 10 years
export const DEFAULT_SEGMENT_MAX_BYTES = 64 * 1024 * 1024; // 64 MiB

const TOP_LEVEL_KEYS = new Set(["v", "segment_max_bytes", "retention"]);
const RETENTION_KEYS = new Set(["max_age_days", "max_total_bytes", "apply_on_open"]);

export class JournalPolicyError extends Error {
  constructor(message, code = "E_CONFIG") {
    super(message);
    this.name = "JournalPolicyError";
    this.code = code;
  }
}

function plainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function integerInRange(value, label, { min, max, zeroAllowed = false }) {
  if (!Number.isSafeInteger(value)) {
    throw new JournalPolicyError(`${label} must be a safe integer`);
  }
  if (value === 0 && zeroAllowed) return 0;
  if (value < min || value > max) {
    const range = zeroAllowed ? `0 or ${min}..${max}` : `${min}..${max}`;
    throw new JournalPolicyError(`${label} must be ${range}, got ${value}`);
  }
  return value;
}

function rejectUnknownKeys(object, allowed, label) {
  for (const key of Object.keys(object)) {
    if (!allowed.has(key)) throw new JournalPolicyError(`${label}.${key} is unknown`);
  }
}

// Resolves a full, frozen policy from a partial document. The result is the
// only shape the journal consumes; callers cannot widen a limit by omitting it.
export function normalizeJournalPolicy(document = {}) {
  if (!plainObject(document)) throw new JournalPolicyError("journal policy must be a JSON object");
  rejectUnknownKeys(document, TOP_LEVEL_KEYS, "journal-policy");

  const version = document.v ?? JOURNAL_POLICY_VERSION;
  if (version !== JOURNAL_POLICY_VERSION) {
    throw new JournalPolicyError(`journal-policy.v must be ${JOURNAL_POLICY_VERSION}`);
  }

  const segmentMaxBytes = integerInRange(document.segment_max_bytes ?? DEFAULT_SEGMENT_MAX_BYTES, "segment_max_bytes", {
    min: MIN_SEGMENT_MAX_BYTES,
    max: MAX_SEGMENT_MAX_BYTES,
  });

  const retentionDocument = document.retention ?? {};
  if (!plainObject(retentionDocument)) throw new JournalPolicyError("journal-policy.retention must be an object");
  rejectUnknownKeys(retentionDocument, RETENTION_KEYS, "journal-policy.retention");

  const maxAgeDays = integerInRange(retentionDocument.max_age_days ?? 0, "retention.max_age_days", {
    min: 1,
    max: MAX_AGE_DAYS,
    zeroAllowed: true,
  });
  const maxTotalBytes = integerInRange(retentionDocument.max_total_bytes ?? 0, "retention.max_total_bytes", {
    min: MIN_TOTAL_BYTES,
    max: MAX_TOTAL_BYTES,
    zeroAllowed: true,
  });
  const applyOnOpen = retentionDocument.apply_on_open ?? false;
  if (typeof applyOnOpen !== "boolean") {
    throw new JournalPolicyError("retention.apply_on_open must be a boolean");
  }
  if (maxTotalBytes !== 0 && maxTotalBytes < segmentMaxBytes) {
    throw new JournalPolicyError(
      `retention.max_total_bytes (${maxTotalBytes}) must be 0 or at least segment_max_bytes (${segmentMaxBytes})`
    );
  }

  return Object.freeze({
    v: JOURNAL_POLICY_VERSION,
    segment_max_bytes: segmentMaxBytes,
    retention: Object.freeze({
      max_age_days: maxAgeDays,
      max_total_bytes: maxTotalBytes,
      apply_on_open: applyOnOpen,
    }),
  });
}

export function defaultJournalPolicy() {
  return normalizeJournalPolicy({});
}

export function journalPolicyHasRetention(policy) {
  return policy.retention.max_age_days > 0 || policy.retention.max_total_bytes > 0;
}

export function loadJournalPolicy(file) {
  if (typeof file !== "string" || file.length === 0) {
    throw new JournalPolicyError("journal policy file path is required");
  }
  let document;
  try {
    document = parseStrictJson(fs.readFileSync(file), { requireObject: true });
  } catch (err) {
    throw new JournalPolicyError(`cannot read journal policy: ${err.message}`);
  }
  return normalizeJournalPolicy(document);
}
