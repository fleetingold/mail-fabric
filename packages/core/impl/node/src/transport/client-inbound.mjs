// Client inbound API (local, additive, P2 test slice).
//
// Three operations: peers, receive-claim, ack-complete (plus maintenance).
// This is NOT a wire-protocol change and NOT the production local IPC binding:
// it never opens a network socket, never imports a DSH/session-mail module and
// never reads or writes mailbox/role/presence/wake/ledger state.
//
// Sources and state:
//   - `peers` reads an explicit trust store (pinned peer realm identities); it
//     reports no online/liveness state and never probes a peer.
//   - `receive-claim` scans the broker's accepted journal READ-ONLY
//     (`transport-journal.jsonl` + sealed segments), never truncates or
//     rewrites it, and materializes accepted messages into its own state dir
//     (`<state-dir>/client-inbound/state.json`).
//   - Claim state is a consumer lease projection over the frozen MF dedup key
//     `(origin_realm, msg_id)`; it is not a second dedup table and is separate
//     from any external client claim domain.
//
// Semantics:
//   available -> leased (lease_id + lease_expires_at + attempt) -> completed
//   leased past expiry -> available (redelivered on a later claim)
//   ack-complete is idempotent for the same (lease_id, consumer, outcome);
//   stale/expired/foreign leases fail closed as E_LEASE_EXPIRED.
//
// Crash recovery: state is written with temp file + fsync + rename under an
// O_EXCL lock; a claim that crashed before its state write never existed, a
// claim that crashed after it is redelivered after lease expiry, and a
// completion that crashed after its state write is acknowledged idempotently
// on retry. Corrupt state or a corrupt complete journal line fails closed.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { canonicalizeBytes } from "../jcs.mjs";
import { parseStrictJson } from "./strict-json.mjs";
import { isRealm, loadTrustFile, TrustStore, TrustError } from "./trust.mjs";
import { uuidv7 } from "./uuid.mjs";
import { JOURNAL_FILE } from "./journal.mjs";

export const CLIENT_INBOUND_DIR = "client-inbound";
export const CLIENT_INBOUND_STATE_FILE = "state.json";
export const CLIENT_INBOUND_LOCK_FILE = "state.lock";

export const DEFAULT_CLAIM_LEASE_TTL_MS = 60_000;
export const MIN_CLAIM_LEASE_TTL_MS = 1;
export const MAX_CLAIM_LEASE_TTL_MS = 60 * 60 * 1000;
export const DEFAULT_CLAIM_LIMIT = 10;
export const MIN_CLAIM_LIMIT = 1;
export const MAX_CLAIM_LIMIT = 1000;
export const DEFAULT_COMPLETED_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
export const DEFAULT_LOCK_TIMEOUT_MS = 5_000;
export const DEFAULT_LOCK_STALE_MS = 30_000;

const SEGMENT_PATTERN = /^transport-journal\.([0-9]+)\.jsonl$/;
const CONSUMER_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$/;
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const LEASE_ID = /^lease-[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SHA256_DIGEST = /^sha256:[0-9a-f]{64}$/;
const RECORD_STATES = new Set(["available", "leased", "completed"]);
const ALLOWED_OUTCOMES = new Set(["completed"]);
const RECORD_KEYS = Object.freeze([
  "msg_id",
  "origin_realm",
  "dedup_key",
  "envelope",
  "envelope_sha256",
  "received_at",
  "state",
  "attempt",
  "consumer",
  "lease_id",
  "claimed_at",
  "lease_expires_at",
  "completed_at",
  "completed_lease_id",
  "completed_consumer",
]);

const sleepBuffer = new Int32Array(new SharedArrayBuffer(4));

export class InboundError extends Error {
  constructor(message, code = "E_INTERNAL", detail = null) {
    super(message);
    this.name = "InboundError";
    this.code = code;
    this.detail = detail;
  }
}

function fail(message, code = "E_INTERNAL", detail = null) {
  throw new InboundError(message, code, detail);
}

function sleepSync(ms) {
  if (ms > 0) Atomics.wait(sleepBuffer, 0, 0, ms);
}

function fsyncDirectory(dir) {
  if (process.platform === "win32") return;
  let fd = null;
  try {
    fd = fs.openSync(dir, "r");
    fs.fsyncSync(fd);
  } catch {
    // Directory fsync is best effort on platforms that do not support it.
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

function parseTimestamp(value, label, code = "E_INTERNAL") {
  if (typeof value !== "string" || !TIMESTAMP.test(value)) {
    fail(`${label} must be a UTC timestamp with milliseconds`, code);
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime()) || date.toISOString() !== value) {
    fail(`${label} is not a valid UTC timestamp`, code);
  }
  return date;
}

function normalizeNow(now) {
  if (now === undefined) return new Date();
  if (now instanceof Date) {
    if (Number.isNaN(now.getTime())) fail("now is not a valid date", "E_PROTO");
    return new Date(now.getTime());
  }
  if (typeof now === "string") {
    return parseTimestamp(now, "now", "E_PROTO");
  }
  fail("now must be a Date or a UTC timestamp string", "E_PROTO");
}

function normalizeConsumer(consumer) {
  if (typeof consumer !== "string" || !CONSUMER_PATTERN.test(consumer)) {
    fail("consumer must match ^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,127}$", "E_PROTO");
  }
  return consumer;
}

function normalizeLeaseId(leaseId) {
  if (typeof leaseId !== "string" || !LEASE_ID.test(leaseId)) {
    fail("lease_id must be a lease-<uuidv7> string", "E_PROTO");
  }
  return leaseId;
}

function normalizeTtlMs(ttlMs) {
  if (!Number.isSafeInteger(ttlMs) || ttlMs < MIN_CLAIM_LEASE_TTL_MS || ttlMs > MAX_CLAIM_LEASE_TTL_MS) {
    fail(`ttl_ms must be an integer in [${MIN_CLAIM_LEASE_TTL_MS}, ${MAX_CLAIM_LEASE_TTL_MS}]`, "E_PROTO");
  }
  return ttlMs;
}

function normalizeLimit(limit) {
  if (!Number.isSafeInteger(limit) || limit < MIN_CLAIM_LIMIT || limit > MAX_CLAIM_LIMIT) {
    fail(`limit must be an integer in [${MIN_CLAIM_LIMIT}, ${MAX_CLAIM_LIMIT}]`, "E_PROTO");
  }
  return limit;
}

function normalizeRetentionMs(value) {
  if (!Number.isSafeInteger(value) || value < 0) {
    fail("completed_retention_ms must be a non-negative integer", "E_PROTO");
  }
  return value;
}

function normalizeLockOptions(lockTimeoutMs, lockStaleMs) {
  const timeoutMs = lockTimeoutMs === undefined ? DEFAULT_LOCK_TIMEOUT_MS : lockTimeoutMs;
  const staleMs = lockStaleMs === undefined ? DEFAULT_LOCK_STALE_MS : lockStaleMs;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 0) {
    fail("lock_timeout_ms must be a non-negative integer", "E_PROTO");
  }
  if (!Number.isSafeInteger(staleMs) || staleMs < 1) {
    fail("lock_stale_ms must be a positive integer", "E_PROTO");
  }
  return { timeoutMs, staleMs };
}

function stateDirOf(stateDir) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    fail("state directory is required", "E_PROTO");
  }
  return stateDir;
}

function ensureInboundDir(stateDir) {
  const dir = path.join(stateDirOf(stateDir), CLIENT_INBOUND_DIR);
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (err) {
    fail(`cannot create client inbound state directory: ${err.message}`, "E_UNAVAILABLE");
  }
  return dir;
}

function envelopeDigest(envelope) {
  try {
    return `sha256:${crypto.createHash("sha256").update(canonicalizeBytes(envelope)).digest("hex")}`;
  } catch (err) {
    fail(`envelope cannot be canonicalized: ${err.message}`, "E_INTERNAL");
  }
}

function validateJournalRecord(record, source) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    fail(`journal ${source} has a non-object record`, "E_INTERNAL");
  }
  if (record.v !== 0 || record.type !== "accepted") {
    fail(`journal ${source} has an unsupported record type`, "E_INTERNAL");
  }
  if (
    typeof record.key !== "string" ||
    typeof record.msg_id !== "string" ||
    typeof record.origin_realm !== "string"
  ) {
    fail(`journal ${source} is missing dedup fields`, "E_INTERNAL");
  }
  if (!isRealm(record.origin_realm) || !UUID_V7.test(record.msg_id)) {
    fail(`journal ${source} has invalid dedup identity fields`, "E_INTERNAL");
  }
  if (record.key !== `${record.origin_realm}:${record.msg_id}`) {
    fail(`journal ${source} has a mismatched dedup key`, "E_INTERNAL");
  }
  if (!record.envelope || typeof record.envelope !== "object" || Array.isArray(record.envelope)) {
    fail(`journal ${source} is missing the envelope`, "E_INTERNAL");
  }
  const envelope = record.envelope;
  if (envelope.id !== record.msg_id) {
    fail(`journal ${source} has an envelope id that does not match msg_id`, "E_INTERNAL");
  }
  if (!envelope.from || typeof envelope.from !== "object" || envelope.from.realm !== record.origin_realm) {
    fail(`journal ${source} has an envelope realm that does not match origin_realm`, "E_INTERNAL");
  }
  if (typeof envelope.from.key_id !== "string" || typeof envelope.nonce !== "string") {
    fail(`journal ${source} is missing replay fields`, "E_INTERNAL");
  }
  parseTimestamp(record.received_at, `journal ${source} received_at`);
  return record;
}

// Read-only journal scan. Unlike Journal.open(), this NEVER truncates an
// incomplete active tail and NEVER writes; a complete malformed line still
// fails closed. The broker remains the only writer of its journal.
function readBrokerJournal(stateDir) {
  let entries;
  try {
    entries = fs.readdirSync(stateDir, { withFileTypes: true });
  } catch (err) {
    if (err.code === "ENOENT") return [];
    fail(`cannot list broker state directory: ${err.message}`, "E_INTERNAL");
  }
  const sealed = [];
  let active = null;
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    if (entry.name === JOURNAL_FILE) {
      active = { name: entry.name, sequence: Number.MAX_SAFE_INTEGER, active: true };
      continue;
    }
    const match = SEGMENT_PATTERN.exec(entry.name);
    if (!match) continue;
    const sequence = Number(match[1]);
    if (!Number.isSafeInteger(sequence) || sequence < 1) continue;
    sealed.push({ name: entry.name, sequence, active: false });
  }
  sealed.sort((left, right) => left.sequence - right.sequence);
  const discovered = [...sealed, ...(active === null ? [] : [active])];

  const records = [];
  const keys = new Set();
  for (const meta of discovered) {
    const file = path.join(stateDir, meta.name);
    let data;
    try {
      data = fs.readFileSync(file);
    } catch (err) {
      if (err.code === "ENOENT") continue; // rotation raced the scan; next call sees it
      fail(`cannot read broker journal ${meta.name}: ${err.message}`, "E_INTERNAL");
    }
    if (data.length > 0 && data[data.length - 1] !== 0x0a) {
      if (!meta.active) {
        fail(`sealed journal segment ${meta.name} has an incomplete trailing line`, "E_INTERNAL");
      }
      const cut = data.lastIndexOf(0x0a) + 1;
      data = data.subarray(0, cut);
    }
    if (data.length === 0) continue;
    const lines = data.toString("utf8").split("\n");
    if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
    for (let index = 0; index < lines.length; index++) {
      const line = lines[index];
      if (line === "") fail(`journal ${meta.name} line ${index + 1} is empty`, "E_INTERNAL");
      let record;
      try {
        record = parseStrictJson(Buffer.from(line, "utf8"), { requireObject: true });
      } catch (err) {
        fail(`journal ${meta.name} line ${index + 1} is corrupt: ${err.message}`, "E_INTERNAL");
      }
      validateJournalRecord(record, `${meta.name} line ${index + 1}`);
      if (keys.has(record.key)) {
        fail(`journal contains duplicate dedup key ${record.key}`, "E_INTERNAL");
      }
      keys.add(record.key);
      records.push(record);
    }
  }
  return records;
}

function emptyState() {
  return { v: 0, type: "mf-client-inbound-state", messages: {} };
}

function clearLease(record) {
  record.consumer = null;
  record.lease_id = null;
  record.claimed_at = null;
  record.lease_expires_at = null;
}

function clearCompletion(record) {
  record.completed_at = null;
  record.completed_lease_id = null;
  record.completed_consumer = null;
}

function validateStateRecord(record, key) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    fail(`client inbound state record ${key} is not an object`, "E_INTERNAL");
  }
  for (const field of RECORD_KEYS) {
    if (!Object.prototype.hasOwnProperty.call(record, field)) {
      fail(`client inbound state record ${key} is missing ${field}`, "E_INTERNAL");
    }
  }
  for (const field of Object.keys(record)) {
    if (!RECORD_KEYS.includes(field)) {
      fail(`client inbound state record ${key} has unknown field ${field}`, "E_INTERNAL");
    }
  }
  if (typeof record.msg_id !== "string" || !UUID_V7.test(record.msg_id)) {
    fail(`client inbound state record ${key} has an invalid msg_id`, "E_INTERNAL");
  }
  if (!isRealm(record.origin_realm)) {
    fail(`client inbound state record ${key} has an invalid origin_realm`, "E_INTERNAL");
  }
  if (record.dedup_key !== `${record.origin_realm}:${record.msg_id}` || record.dedup_key !== key) {
    fail(`client inbound state record ${key} has a mismatched dedup_key`, "E_INTERNAL");
  }
  if (!record.envelope || typeof record.envelope !== "object" || Array.isArray(record.envelope)) {
    fail(`client inbound state record ${key} is missing the envelope`, "E_INTERNAL");
  }
  if (record.envelope.id !== record.msg_id || record.envelope.from?.realm !== record.origin_realm) {
    fail(`client inbound state record ${key} envelope identity does not match`, "E_INTERNAL");
  }
  if (typeof record.envelope_sha256 !== "string" || !SHA256_DIGEST.test(record.envelope_sha256)) {
    fail(`client inbound state record ${key} has an invalid envelope digest`, "E_INTERNAL");
  }
  if (envelopeDigest(record.envelope) !== record.envelope_sha256) {
    fail(`client inbound state record ${key} envelope digest mismatch`, "E_INTERNAL");
  }
  parseTimestamp(record.received_at, `client inbound state record ${key} received_at`);
  if (!RECORD_STATES.has(record.state)) {
    fail(`client inbound state record ${key} has an invalid state`, "E_INTERNAL");
  }
  if (!Number.isSafeInteger(record.attempt) || record.attempt < 0) {
    fail(`client inbound state record ${key} has an invalid attempt`, "E_INTERNAL");
  }
  if (record.state === "leased") {
    if (typeof record.consumer !== "string" || !CONSUMER_PATTERN.test(record.consumer)) {
      fail(`client inbound state record ${key} has an invalid lease consumer`, "E_INTERNAL");
    }
    if (typeof record.lease_id !== "string" || !LEASE_ID.test(record.lease_id)) {
      fail(`client inbound state record ${key} has an invalid lease_id`, "E_INTERNAL");
    }
    if (typeof record.claimed_at !== "string") {
      fail(`client inbound state record ${key} is missing claimed_at`, "E_INTERNAL");
    }
    const claimedAt = parseTimestamp(record.claimed_at, `client inbound state record ${key} claimed_at`);
    const expiresAt = parseTimestamp(record.lease_expires_at, `client inbound state record ${key} lease_expires_at`);
    if (expiresAt.getTime() <= claimedAt.getTime()) {
      fail(`client inbound state record ${key} has a non-positive lease interval`, "E_INTERNAL");
    }
    if (
      record.completed_at !== null ||
      record.completed_lease_id !== null ||
      record.completed_consumer !== null
    ) {
      fail(`client inbound state record ${key} has completion fields while leased`, "E_INTERNAL");
    }
  } else if (record.state === "completed") {
    if (
      record.consumer !== null ||
      record.lease_id !== null ||
      record.claimed_at !== null ||
      record.lease_expires_at !== null
    ) {
      fail(`client inbound state record ${key} has lease fields while completed`, "E_INTERNAL");
    }
    parseTimestamp(record.completed_at, `client inbound state record ${key} completed_at`);
    if (typeof record.completed_lease_id !== "string" || !LEASE_ID.test(record.completed_lease_id)) {
      fail(`client inbound state record ${key} has an invalid completed_lease_id`, "E_INTERNAL");
    }
    if (
      typeof record.completed_consumer !== "string" ||
      !CONSUMER_PATTERN.test(record.completed_consumer)
    ) {
      fail(`client inbound state record ${key} has an invalid completed_consumer`, "E_INTERNAL");
    }
  } else {
    if (
      record.consumer !== null ||
      record.lease_id !== null ||
      record.claimed_at !== null ||
      record.lease_expires_at !== null
    ) {
      fail(`client inbound state record ${key} has lease fields while available`, "E_INTERNAL");
    }
    if (
      record.completed_at !== null ||
      record.completed_lease_id !== null ||
      record.completed_consumer !== null
    ) {
      fail(`client inbound state record ${key} has completion fields while available`, "E_INTERNAL");
    }
  }
  return record;
}

function validateStateDocument(document) {
  if (!document || typeof document !== "object" || Array.isArray(document)) {
    fail("client inbound state must be an object", "E_INTERNAL");
  }
  for (const field of ["v", "type", "messages"]) {
    if (!Object.prototype.hasOwnProperty.call(document, field)) {
      fail(`client inbound state is missing ${field}`, "E_INTERNAL");
    }
  }
  for (const field of Object.keys(document)) {
    if (!["v", "type", "messages"].includes(field)) {
      fail(`client inbound state has unknown field ${field}`, "E_INTERNAL");
    }
  }
  if (document.v !== 0 || document.type !== "mf-client-inbound-state") {
    fail("unsupported client inbound state document", "E_INTERNAL");
  }
  if (!document.messages || typeof document.messages !== "object" || Array.isArray(document.messages)) {
    fail("client inbound state messages must be an object", "E_INTERNAL");
  }
  for (const [key, record] of Object.entries(document.messages)) {
    validateStateRecord(record, key);
  }
  return document;
}

function loadState(dir) {
  const file = path.join(dir, CLIENT_INBOUND_STATE_FILE);
  let data;
  try {
    data = fs.readFileSync(file);
  } catch (err) {
    if (err.code === "ENOENT") return emptyState();
    fail(`cannot read client inbound state: ${err.message}`, "E_INTERNAL");
  }
  let document;
  try {
    document = parseStrictJson(data, { requireObject: true });
  } catch (err) {
    fail(`client inbound state is corrupt: ${err.message}`, "E_INTERNAL");
  }
  return validateStateDocument(document);
}

function writeState(dir, state) {
  const file = path.join(dir, CLIENT_INBOUND_STATE_FILE);
  const tmp = path.join(
    dir,
    `${CLIENT_INBOUND_STATE_FILE}.${process.pid}.${crypto.randomBytes(6).toString("hex")}.tmp`
  );
  try {
    const fd = fs.openSync(tmp, "wx", 0o600);
    try {
      fs.writeFileSync(fd, `${JSON.stringify(state)}\n`, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(tmp, file);
    fsyncDirectory(dir);
  } catch (err) {
    try {
      fs.rmSync(tmp, { force: true });
    } catch {
      // ignore cleanup failure
    }
    if (err instanceof InboundError) throw err;
    fail(`cannot write client inbound state: ${err.message}`, "E_INTERNAL");
  }
}

function acquireLock(dir, { timeoutMs, staleMs }) {
  const file = path.join(dir, CLIENT_INBOUND_LOCK_FILE);
  const token = crypto.randomUUID();
  const started = Date.now();
  for (;;) {
    let fd = null;
    try {
      fd = fs.openSync(file, "wx", 0o600);
      fs.writeFileSync(
        fd,
        `${JSON.stringify({ v: 0, pid: process.pid, token, at: new Date().toISOString() })}\n`,
        "utf8"
      );
      fs.closeSync(fd);
      return {
        release() {
          try {
            const parsed = parseStrictJson(fs.readFileSync(file), { requireObject: true });
            if (parsed && parsed.token === token) fs.unlinkSync(file);
          } catch {
            // A missing/replaced lock is not ours to delete.
          }
        },
      };
    } catch (err) {
      if (fd !== null) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore
        }
      }
      if (err.code !== "EEXIST") {
        fail(`cannot create client inbound state lock: ${err.message}`, "E_UNAVAILABLE");
      }
      let stat = null;
      try {
        stat = fs.statSync(file);
      } catch (statErr) {
        if (statErr.code === "ENOENT") continue;
        fail(`cannot inspect client inbound state lock: ${statErr.message}`, "E_UNAVAILABLE");
      }
      if (Date.now() - stat.mtimeMs > staleMs) {
        try {
          fs.unlinkSync(file);
        } catch {
          // Another process may have taken it over; retry either way.
        }
        continue;
      }
      if (Date.now() - started >= timeoutMs) {
        fail("client inbound state lock is held by another process", "E_UNAVAILABLE", {
          retry_after_ms: 50,
        });
      }
      sleepSync(20);
    }
  }
}

function withLock(dir, lockOptions, fn) {
  const lock = acquireLock(dir, lockOptions);
  try {
    return fn();
  } finally {
    lock.release();
  }
}

function syncJournalRecords(state, records) {
  let synced = 0;
  for (const record of records) {
    const existing = state.messages[record.key];
    const digest = envelopeDigest(record.envelope);
    if (existing) {
      if (existing.envelope_sha256 !== digest) {
        fail(`client inbound state envelope digest mismatch for ${record.key}`, "E_INTERNAL");
      }
      continue;
    }
    state.messages[record.key] = {
      msg_id: record.msg_id,
      origin_realm: record.origin_realm,
      dedup_key: record.key,
      envelope: record.envelope,
      envelope_sha256: digest,
      received_at: record.received_at,
      state: "available",
      attempt: 0,
      consumer: null,
      lease_id: null,
      claimed_at: null,
      lease_expires_at: null,
      completed_at: null,
      completed_lease_id: null,
      completed_consumer: null,
    };
    synced += 1;
  }
  return synced;
}

function expireLeases(state, nowMs) {
  let expired = 0;
  for (const record of Object.values(state.messages)) {
    if (record.state !== "leased") continue;
    if (Date.parse(record.lease_expires_at) <= nowMs) {
      record.state = "available";
      clearLease(record);
      expired += 1;
    }
  }
  return expired;
}

function countStates(state) {
  let available = 0;
  let leased = 0;
  let completed = 0;
  for (const record of Object.values(state.messages)) {
    if (record.state === "available") available += 1;
    else if (record.state === "leased") leased += 1;
    else if (record.state === "completed") completed += 1;
  }
  return { available, leased, completed };
}

function compareAvailable(left, right) {
  const leftMs = Date.parse(left.received_at);
  const rightMs = Date.parse(right.received_at);
  if (leftMs !== rightMs) return leftMs - rightMs;
  return left.dedup_key < right.dedup_key ? -1 : left.dedup_key > right.dedup_key ? 1 : 0;
}

export function listPeers(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    fail("listPeers options must be an object", "E_PROTO");
  }
  const { realm, trust = null, trustFile = null } = options;
  if (!isRealm(realm)) {
    fail("realm must match ^[a-z][a-z0-9-]{2,31}$", "E_PROTO");
  }
  let store = trust;
  if (store === null) {
    if (typeof trustFile !== "string" || trustFile.length === 0) {
      fail("trust or trustFile is required", "E_PROTO");
    }
    try {
      store = loadTrustFile(trustFile);
    } catch (err) {
      if (err instanceof TrustError) {
        throw new InboundError(`cannot load trust store: ${err.message}`, err.code);
      }
      throw err;
    }
  }
  if (!(store instanceof TrustStore)) {
    fail("trust must be a TrustStore", "E_PROTO");
  }
  const rowOf = (entry) => ({
    realm: entry.realm,
    rik_key_id: entry.rikKeyId,
    rik_fingerprint: entry.rikFingerprint,
    revoked_key_ids: [...entry.revokedKeyIds].sort(),
  });
  let self = null;
  const peers = [];
  for (const name of [...store.realms.keys()].sort()) {
    const row = rowOf(store.realms.get(name));
    if (name === realm) self = row;
    else peers.push(row);
  }
  return {
    ok: true,
    v: 0,
    type: "mf-client-peers",
    self,
    peers,
    count: peers.length,
    source: "trust_store",
    online_inferred: false,
    liveness: "not_reported",
  };
}

export function receiveClaim(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    fail("receiveClaim options must be an object", "E_PROTO");
  }
  const {
    stateDir,
    consumer,
    ttlMs = DEFAULT_CLAIM_LEASE_TTL_MS,
    limit = DEFAULT_CLAIM_LIMIT,
    now = new Date(),
    lockTimeoutMs,
    lockStaleMs,
  } = options;
  const consumerValue = normalizeConsumer(consumer);
  const ttl = normalizeTtlMs(ttlMs);
  const lim = normalizeLimit(limit);
  const nowDate = normalizeNow(now);
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const dir = ensureInboundDir(stateDir);
  const lockOptions = normalizeLockOptions(lockTimeoutMs, lockStaleMs);
  return withLock(dir, lockOptions, () => {
    const state = loadState(dir);
    const journalRecords = readBrokerJournal(stateDirOf(stateDir));
    const synced = syncJournalRecords(state, journalRecords);
    const expired = expireLeases(state, nowMs);
    const available = Object.values(state.messages)
      .filter((record) => record.state === "available")
      .sort(compareAvailable);
    const selected = available.slice(0, lim);
    const items = selected.map((record) => {
      const leaseId = `lease-${uuidv7(nowMs)}`;
      record.state = "leased";
      record.attempt += 1;
      record.consumer = consumerValue;
      record.lease_id = leaseId;
      record.claimed_at = nowIso;
      record.lease_expires_at = new Date(nowMs + ttl).toISOString();
      clearCompletion(record);
      return {
        msg_id: record.msg_id,
        origin_realm: record.origin_realm,
        dedup_key: record.dedup_key,
        envelope: record.envelope,
        receipt: {
          v: 0,
          type: "mf-client-claim-receipt",
          msg_id: record.msg_id,
          origin_realm: record.origin_realm,
          dedup_key: record.dedup_key,
          consumer: consumerValue,
          lease_id: leaseId,
          lease_expires_at: record.lease_expires_at,
          attempt: record.attempt,
          state: "claimed",
        },
      };
    });
    if (synced > 0 || expired > 0 || items.length > 0) {
      writeState(dir, state);
    }
    const counts = countStates(state);
    return {
      ok: true,
      v: 0,
      type: "mf-client-receive-claim",
      consumer: consumerValue,
      claimed_at: nowIso,
      lease_ttl_ms: ttl,
      count: items.length,
      items,
      stats: {
        available_remaining: counts.available,
        leased: counts.leased,
        completed: counts.completed,
        expired_reclaimed: expired,
        synced_from_journal: synced,
      },
    };
  });
}

export function ackComplete(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    fail("ackComplete options must be an object", "E_PROTO");
  }
  const {
    stateDir,
    consumer,
    leaseId,
    msgId = null,
    outcome = "completed",
    now = new Date(),
    lockTimeoutMs,
    lockStaleMs,
  } = options;
  const consumerValue = normalizeConsumer(consumer);
  const leaseValue = normalizeLeaseId(leaseId);
  if (!ALLOWED_OUTCOMES.has(outcome)) {
    fail(`unsupported ack outcome: ${String(outcome)}`, "E_UNSUPPORTED");
  }
  if (msgId !== null && (typeof msgId !== "string" || !UUID_V7.test(msgId))) {
    fail("msg_id must be a UUIDv7 when supplied", "E_PROTO");
  }
  const nowDate = normalizeNow(now);
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const dir = ensureInboundDir(stateDir);
  const lockOptions = normalizeLockOptions(lockTimeoutMs, lockStaleMs);
  return withLock(dir, lockOptions, () => {
    const state = loadState(dir);
    const expired = expireLeases(state, nowMs);
    let dirty = expired > 0;
    let completed = null;
    let leased = null;
    for (const record of Object.values(state.messages)) {
      if (record.state === "completed" && record.completed_lease_id === leaseValue) {
        completed = record;
      }
      if (record.state === "leased" && record.lease_id === leaseValue) {
        leased = record;
      }
    }
    if (completed) {
      if (completed.completed_consumer !== consumerValue) {
        if (dirty) writeState(dir, state);
        fail("lease does not belong to this consumer", "E_LEASE_EXPIRED", {
          reason: "consumer_mismatch",
        });
      }
      if (msgId !== null && completed.msg_id !== msgId) {
        if (dirty) writeState(dir, state);
        fail("lease does not belong to this message", "E_LEASE_EXPIRED", {
          reason: "msg_id_mismatch",
        });
      }
      if (dirty) writeState(dir, state);
      return {
        ok: true,
        v: 0,
        type: "mf-client-ack-complete",
        msg_id: completed.msg_id,
        origin_realm: completed.origin_realm,
        dedup_key: completed.dedup_key,
        lease_id: leaseValue,
        consumer: consumerValue,
        outcome: "completed",
        state: "completed",
        duplicate: true,
        completed_at: completed.completed_at,
      };
    }
    if (!leased) {
      if (dirty) writeState(dir, state);
      fail("lease is not active (expired, completed or superseded)", "E_LEASE_EXPIRED", {
        reason: "lease_not_active",
      });
    }
    if (leased.consumer !== consumerValue) {
      if (dirty) writeState(dir, state);
      fail("lease does not belong to this consumer", "E_LEASE_EXPIRED", {
        reason: "consumer_mismatch",
      });
    }
    if (msgId !== null && leased.msg_id !== msgId) {
      if (dirty) writeState(dir, state);
      fail("lease does not belong to this message", "E_LEASE_EXPIRED", {
        reason: "msg_id_mismatch",
      });
    }
    leased.state = "completed";
    clearLease(leased);
    leased.completed_at = nowIso;
    leased.completed_lease_id = leaseValue;
    leased.completed_consumer = consumerValue;
    writeState(dir, state);
    return {
      ok: true,
      v: 0,
      type: "mf-client-ack-complete",
      msg_id: leased.msg_id,
      origin_realm: leased.origin_realm,
      dedup_key: leased.dedup_key,
      lease_id: leaseValue,
      consumer: consumerValue,
      outcome: "completed",
      state: "completed",
      duplicate: false,
      completed_at: leased.completed_at,
    };
  });
}

export function maintainInbound(options = {}) {
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    fail("maintainInbound options must be an object", "E_PROTO");
  }
  const {
    stateDir,
    now = new Date(),
    apply = false,
    completedRetentionMs = DEFAULT_COMPLETED_RETENTION_MS,
    lockTimeoutMs,
    lockStaleMs,
  } = options;
  const retention = normalizeRetentionMs(completedRetentionMs);
  const nowDate = normalizeNow(now);
  const nowMs = nowDate.getTime();
  const nowIso = nowDate.toISOString();
  const dir = ensureInboundDir(stateDir);
  const lockOptions = normalizeLockOptions(lockTimeoutMs, lockStaleMs);
  return withLock(dir, lockOptions, () => {
    const state = loadState(dir);
    const journalRecords = readBrokerJournal(stateDirOf(stateDir));
    const journalKeys = new Set(journalRecords.map((record) => record.key));
    const cutoffMs = retention > 0 ? nowMs - retention : null;
    const expiredLeases = [];
    const pruneCompleted = [];
    for (const record of Object.values(state.messages)) {
      if (record.state === "leased" && Date.parse(record.lease_expires_at) <= nowMs) {
        expiredLeases.push({
          dedup_key: record.dedup_key,
          msg_id: record.msg_id,
          origin_realm: record.origin_realm,
          consumer: record.consumer,
          lease_id: record.lease_id,
          lease_expires_at: record.lease_expires_at,
          attempt: record.attempt,
        });
      }
      if (
        record.state === "completed" &&
        cutoffMs !== null &&
        Date.parse(record.completed_at) < cutoffMs &&
        !journalKeys.has(record.dedup_key)
      ) {
        pruneCompleted.push({
          dedup_key: record.dedup_key,
          msg_id: record.msg_id,
          origin_realm: record.origin_realm,
          completed_at: record.completed_at,
          completed_lease_id: record.completed_lease_id,
          completed_consumer: record.completed_consumer,
        });
      }
    }
    let staleTmp = [];
    try {
      staleTmp = fs
        .readdirSync(dir)
        .filter(
          (name) => name.startsWith(`${CLIENT_INBOUND_STATE_FILE}.`) && name.endsWith(".tmp")
        )
        .sort();
    } catch (err) {
      fail(`cannot list client inbound state directory: ${err.message}`, "E_INTERNAL");
    }
    const report = {
      ok: true,
      v: 0,
      type: "mf-client-inbound-maintain",
      dry_run: !apply,
      now: nowIso,
      completed_retention_ms: retention,
      counts: countStates(state),
      journal_records: journalRecords.length,
      expired_leases: expiredLeases,
      prune_completed: pruneCompleted,
      stale_tmp: staleTmp,
      applied: { expired_leases: 0, pruned_completed: 0, removed_tmp: 0 },
    };
    if (!apply) return report;
    let dirty = false;
    for (const info of expiredLeases) {
      const record = state.messages[info.dedup_key];
      if (record && record.state === "leased" && record.lease_id === info.lease_id) {
        record.state = "available";
        clearLease(record);
        dirty = true;
        report.applied.expired_leases += 1;
      }
    }
    for (const info of pruneCompleted) {
      if (state.messages[info.dedup_key]) {
        delete state.messages[info.dedup_key];
        dirty = true;
        report.applied.pruned_completed += 1;
      }
    }
    if (dirty) writeState(dir, state);
    for (const name of staleTmp) {
      try {
        fs.rmSync(path.join(dir, name), { force: true });
        report.applied.removed_tmp += 1;
      } catch (err) {
        report.ok = false;
        if (!Array.isArray(report.errors)) report.errors = [];
        report.errors.push({ operation: "remove_tmp", name, message: err.message });
      }
    }
    report.counts_after = countStates(state);
    return report;
  });
}
