// Sender-side ack state machine (outbox) for the P2 L3 slice.
//
// One durable JSON document per envelope id under `<state-dir>/outbox/`.
// Transitions are written with tmp-file + fsync + atomic rename before the
// side effect they describe, so a crash can only leave a message in a
// retryable state, never lose an accepted one. Retries reuse the exact same
// envelope id (and therefore the server's dedup key), which is what makes the
// resend idempotent: a retry after a lost ack returns ack.state=duplicate.
//
// States:
//   pending   -> sending -> accepted | duplicate | rejected
//                        -> pending (retryable transport/timeout error)
//                        -> timeout (deadline) | expired (envelope TTL) | failed
// accepted/duplicate are terminal success; rejected/timeout/expired/failed are
// terminal non-success. accepted and duplicate are both "persisted" outcomes.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { canonicalizeBytes } from "../jcs.mjs";
import { TransportClient, TransportError } from "./client.mjs";
import { RETRYABLE_CODES } from "./errors.mjs";
import { parseStrictJson } from "./strict-json.mjs";

export const OUTBOX_DIR = "outbox";
const TERMINAL_OK = new Set(["accepted", "duplicate"]);
const TERMINAL_FAIL = new Set(["rejected", "timeout", "expired", "failed"]);
export const TERMINAL_STATES = new Set([...TERMINAL_OK, ...TERMINAL_FAIL]);

const LEGAL = {
  pending: new Set(["sending", "expired", "timeout", "failed"]),
  sending: new Set(["pending", "accepted", "duplicate", "rejected", "expired", "timeout", "failed"]),
  accepted: new Set(),
  duplicate: new Set(),
  rejected: new Set(),
  timeout: new Set(),
  expired: new Set(),
  failed: new Set(),
};

const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

export class OutboxError extends Error {
  constructor(message, code = "E_INTERNAL") {
    super(message);
    this.name = "OutboxError";
    this.code = code;
  }
}

function nowIso(date) {
  return date.toISOString();
}

function parseTimestamp(value, label) {
  if (typeof value !== "string" || !TIMESTAMP.test(value)) {
    throw new OutboxError(`${label} must be a UTC timestamp with milliseconds`, "E_PROTO");
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime()) || date.toISOString() !== value) {
    throw new OutboxError(`${label} is not a valid UTC timestamp`, "E_PROTO");
  }
  return date;
}

function envelopeDigest(envelope) {
  try {
    return `sha256:${crypto.createHash("sha256").update(canonicalizeBytes(envelope)).digest("hex")}`;
  } catch (err) {
    throw new OutboxError(`envelope cannot be canonicalized: ${err.message}`, "E_PROTO");
  }
}

function fsyncDirectory(dir) {
  if (process.platform === "win32") return;
  let fd = null;
  try {
    fd = fs.openSync(dir, "r");
    fs.fsyncSync(fd);
  } catch {
    // best effort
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

function atomicWriteJson(file, value) {
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${Math.random().toString(16).slice(2)}.tmp`;
  const fd = fs.openSync(tmp, "w", 0o600);
  try {
    fs.writeFileSync(fd, `${JSON.stringify(value, null, 2)}\n`, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
  fsyncDirectory(dir);
}

function validateEnvelope(envelope) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw new OutboxError("envelope must be a JSON object", "E_PROTO");
  }
  if (typeof envelope.id !== "string" || !UUID_V7.test(envelope.id)) {
    throw new OutboxError("envelope.id must be a UUIDv7", "E_PROTO");
  }
  if (!envelope.from || typeof envelope.from !== "object") {
    throw new OutboxError("envelope.from is required", "E_PROTO");
  }
  parseTimestamp(envelope.expires_at, "envelope.expires_at");
  return envelope;
}

function validateRecord(record) {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    throw new OutboxError("outbox record must be an object");
  }
  if (record.v !== 0 || record.type !== "outbox") throw new OutboxError("unsupported outbox record");
  if (typeof record.envelope_id !== "string" || !UUID_V7.test(record.envelope_id)) {
    throw new OutboxError("outbox record has an invalid envelope_id");
  }
  if (typeof record.state !== "string" || !(record.state in LEGAL)) {
    throw new OutboxError(`outbox record has an invalid state ${String(record.state)}`);
  }
  if (!Number.isSafeInteger(record.attempts) || record.attempts < 0) {
    throw new OutboxError("outbox record has an invalid attempts count");
  }
  validateEnvelope(record.envelope);
  if (record.envelope.id !== record.envelope_id) {
    throw new OutboxError("outbox record envelope_id does not match envelope.id");
  }
  if (typeof record.envelope_sha256 !== "string" || !/^sha256:[0-9a-f]{64}$/.test(record.envelope_sha256)) {
    throw new OutboxError("outbox record has an invalid envelope digest");
  }
  if (envelopeDigest(record.envelope) !== record.envelope_sha256) {
    throw new OutboxError(
      `outbox record envelope digest does not match its content (${envelopeDigest(record.envelope)} != ${record.envelope_sha256})`
    );
  }
  parseTimestamp(record.created_at, "outbox.created_at");
  parseTimestamp(record.updated_at, "outbox.updated_at");
  parseTimestamp(record.deadline_at, "outbox.deadline_at");
  return record;
}

export class Outbox {
  constructor(stateDir) {
    if (typeof stateDir !== "string" || stateDir.length === 0) {
      throw new OutboxError("outbox state directory is required", "E_PROTO");
    }
    this.stateDir = stateDir;
    this.dir = path.join(stateDir, OUTBOX_DIR);
  }

  fileFor(envelopeId) {
    if (typeof envelopeId !== "string" || !UUID_V7.test(envelopeId)) {
      throw new OutboxError("invalid envelope id", "E_PROTO");
    }
    return path.join(this.dir, `${envelopeId}.json`);
  }

  get(envelopeId) {
    const file = this.fileFor(envelopeId);
    if (!fs.existsSync(file)) return null;
    let record;
    try {
      record = parseStrictJson(fs.readFileSync(file), { requireObject: true });
    } catch (err) {
      throw new OutboxError(`outbox record is corrupt: ${err.message}`);
    }
    return validateRecord(record);
  }

  list() {
    fs.mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const records = [];
    for (const name of fs.readdirSync(this.dir)) {
      if (!name.endsWith(".json")) continue;
      const envelopeId = name.slice(0, -".json".length);
      if (!UUID_V7.test(envelopeId)) continue;
      const record = this.get(envelopeId);
      if (record) records.push(record);
    }
    records.sort((a, b) => a.created_at.localeCompare(b.created_at));
    return records;
  }

  save(record) {
    const saved = validateRecord({ ...record, updated_at: nowIso(new Date()) });
    atomicWriteJson(this.fileFor(saved.envelope_id), saved);
    return saved;
  }

  transition(record, state, { now = new Date(), patch = {} } = {}) {
    if (!(state in LEGAL)) throw new OutboxError(`unknown outbox state ${state}`);
    if (!LEGAL[record.state].has(state)) {
      throw new OutboxError(`illegal outbox transition ${record.state} -> ${state}`, "E_PROTO");
    }
    return this.save({ ...record, ...patch, state, updated_at: nowIso(now) });
  }

  prepare(envelope, { now = new Date(), retryWindowMs = 3600000 } = {}) {
    validateEnvelope(envelope);
    const existing = this.get(envelope.id);
    if (existing) {
      const digest = envelopeDigest(envelope);
      if (existing.envelope_sha256 !== digest) {
        throw new OutboxError("envelope id was reused with different content", "E_PROTO");
      }
      return existing;
    }
    const expiresAt = parseTimestamp(envelope.expires_at, "envelope.expires_at");
    const deadlineAt = new Date(Math.min(expiresAt.getTime() - 1, now.getTime() + retryWindowMs));
    if (deadlineAt.getTime() <= now.getTime()) {
      throw new OutboxError("envelope is already expired", "E_TTL_EXPIRED");
    }
    const record = {
      v: 0,
      type: "outbox",
      envelope_id: envelope.id,
      envelope_sha256: envelopeDigest(envelope),
      state: "pending",
      attempts: 0,
      created_at: nowIso(now),
      updated_at: nowIso(now),
      deadline_at: nowIso(deadlineAt),
      next_attempt_at: nowIso(now),
      last_attempt_at: null,
      last_ack_id: null,
      last_ack_state: null,
      last_ack_code: null,
      last_error: null,
      envelope,
    };
    return this.save(record);
  }
}

function classifyAck(ack, envelopeId) {
  if (!ack || ack.type !== "ack") throw new OutboxError("response is not an ack frame", "E_PROTO");
  const payload = ack.payload;
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new OutboxError("ack.payload must be an object", "E_PROTO");
  }
  if (payload.ack_for !== envelopeId) throw new OutboxError("ack_for does not match envelope.id", "E_PROTO");
  if (!["accepted", "duplicate", "rejected"].includes(payload.state)) {
    throw new OutboxError(`unknown ack.state ${String(payload.state)}`, "E_PROTO");
  }
  if (payload.state === "accepted" || payload.state === "duplicate") {
    if (payload.code !== null) throw new OutboxError("accepted/duplicate ack must carry code=null", "E_PROTO");
  } else if (typeof payload.code !== "string" || payload.code.length === 0) {
    throw new OutboxError("rejected ack must carry a non-null code", "E_PROTO");
  }
  return payload;
}

function classifyError(err) {
  if (err instanceof TransportError) {
    return {
      code: err.code ?? "E_INTERNAL",
      message: err.message,
      retryable: !err.code || RETRYABLE_CODES.has(err.code) || err.code === "E_INTERNAL",
    };
  }
  return { code: "E_INTERNAL", message: err?.message ?? String(err), retryable: true };
}

const defaultSleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function deliver(
  outbox,
  envelope,
  {
    endpoint,
    timeoutMs = 10000,
    maxAttempts = 8,
    retryWindowMs = 3600000,
    backoffMs = [1000, 2000, 5000, 15000, 60000],
    clock = () => new Date(),
    sleep = defaultSleep,
    connect = TransportClient.connect,
    policyGate = null,
    // Shared local quota gate (the same instance/state the accept path and the
    // one-shot send use). It runs after hello and before the wire write, so a
    // retry cannot bypass the local limit and a denied envelope is never lost:
    // the record stays `pending` with the quota error, or becomes terminal only
    // for a non-retryable quota config error.
    quotaGate = null,
  } = {}
) {
  if (!endpoint) throw new OutboxError("deliver requires an endpoint", "E_PROTO");
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts <= 0) {
    throw new OutboxError("maxAttempts must be a positive integer", "E_PROTO");
  }
  let record = outbox.prepare(envelope, { now: clock(), retryWindowMs });
  if (TERMINAL_STATES.has(record.state)) return record;
  if (record.state === "sending") {
    record = outbox.transition(record, "pending", { now: clock() });
  }

  for (let runAttempt = 0; runAttempt < maxAttempts; runAttempt++) {
    const at = clock();
    const deadline = new Date(record.deadline_at);
    if (deadline.getTime() <= at.getTime()) {
      return outbox.transition(record, "timeout", {
        now: at,
        patch: { last_error: { code: "E_TTL_EXPIRED", message: "outbox retry deadline elapsed" } },
      });
    }
    const expiresAt = new Date(record.envelope.expires_at);
    if (expiresAt.getTime() <= at.getTime()) {
      return outbox.transition(record, "expired", {
        now: at,
        patch: { last_error: { code: "E_TTL_EXPIRED", message: "envelope TTL elapsed" } },
      });
    }

    record = outbox.transition(record, "sending", {
      now: at,
      patch: {
        attempts: record.attempts + 1,
        last_attempt_at: nowIso(at),
        next_attempt_at: null,
      },
    });

    try {
      const client = await connect({ endpoint, timeoutMs });
      let ack;
      try {
        // R4 send door: the target's capabilities are only known after its hello,
        // so the check runs locally between hello and the envelope. A v0-only
        // target is refused here instead of being handed a policy envelope it
        // would silently ignore.
        if (policyGate !== null && policyGate.mode !== "off") {
          const peerCapabilities =
            client.hello && Array.isArray(client.hello.capabilities) ? client.hello.capabilities : [];
          const decision = policyGate.evaluate({
            envelope: record.envelope,
            direction: "send",
            peerCapabilities,
          });
          if (!decision.allowed) {
            return outbox.transition(record, "rejected", {
              now: at,
              patch: {
                last_ack_state: "rejected",
                last_ack_code: decision.code,
                last_error: {
                  code: decision.code,
                  message: `policy denied at send: ${decision.detail ? decision.detail.reason : "policy"}`,
                },
              },
            });
          }
        }
        if (quotaGate !== null && quotaGate.mode !== "off") {
          const decision = quotaGate.evaluate({
            envelope: record.envelope,
            direction: "send",
            hello: client.hello,
          });
          if (!decision.allowed) {
            const lastError = {
              code: decision.code,
              message: `quota denied at send: ${decision.reason ?? decision.code}`,
            };
            if (decision.retry_after_ms !== null) lastError.retry_after_ms = decision.retry_after_ms;
            if (decision.retryable) {
              // Not silently dropped: the record stays retryable with the quota
              // decision recorded, then the normal backoff below applies.
              record = outbox.transition(record, "pending", {
                now: at,
                patch: { last_ack_state: null, last_ack_code: null, last_error: lastError, next_attempt_at: null },
              });
              if (runAttempt + 1 < maxAttempts) {
                await sleep(backoffMs[Math.min(runAttempt, backoffMs.length - 1)]);
              }
              continue;
            }
            return outbox.transition(record, "rejected", {
              now: at,
              patch: {
                last_ack_state: "rejected",
                last_ack_code: decision.code,
                last_error: lastError,
              },
            });
          }
        }
        ack = await client.sendEnvelope(record.envelope, { timeoutMs });
      } finally {
        client.close();
      }
      const payload = classifyAck(ack, record.envelope_id);
      if (payload.state === "accepted" || payload.state === "duplicate") {
        return outbox.transition(record, payload.state, {
          now: at,
          patch: {
            last_ack_id: ack.id ?? null,
            last_ack_state: payload.state,
            last_ack_code: null,
            last_error: null,
          },
        });
      }
      return outbox.transition(record, "rejected", {
        now: at,
        patch: {
          last_ack_id: ack.id ?? null,
          last_ack_state: "rejected",
          last_ack_code: payload.code,
          last_error: { code: payload.code, message: `ack rejected: ${payload.code}` },
        },
      });
    } catch (err) {
      const failure = classifyError(err);
      if (!failure.retryable) {
        return outbox.transition(record, "rejected", {
          now: clock(),
          patch: {
            last_ack_state: "rejected",
            last_ack_code: failure.code,
            last_error: { code: failure.code, message: failure.message },
          },
        });
      }
      record = outbox.transition(record, "pending", {
        now: clock(),
        patch: {
          last_error: { code: failure.code, message: failure.message },
          next_attempt_at: null,
        },
      });
      if (runAttempt + 1 < maxAttempts) {
        const wait = backoffMs[Math.min(runAttempt, backoffMs.length - 1)];
        await sleep(wait);
      }
    }
  }
  return record;
}

export function summarize(record) {
  return {
    envelope_id: record.envelope_id,
    state: record.state,
    attempts: record.attempts,
    terminal: TERMINAL_STATES.has(record.state),
    success: TERMINAL_OK.has(record.state),
    last_ack_state: record.last_ack_state,
    last_ack_code: record.last_ack_code,
    last_error: record.last_error,
    deadline_at: record.deadline_at,
    created_at: record.created_at,
    updated_at: record.updated_at,
  };
}
