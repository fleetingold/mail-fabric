// End-to-end receipt state machine for the P2 L3 slice.
//
// A receipt is a signed envelope with topic=receipt (frozen protocol §7). This
// module validates the receipt through the same certificate/SAK chain as any
// other envelope, then applies a monotonic per-message state transition:
//
//   accepted -> delivered -> consumed
//   accepted/delivered -> failed | expired | rejected | revoked
//
// Terminal states never transition again. The same receipt id is idempotent
// (no second update); an illegal/backwards transition is rejected without
// touching the persisted state. A signature/chain failure never updates state.
//
// State lives under `<state-dir>/receipts/<msg_id>.json` and is written with
// tmp-file + fsync + atomic rename.

import fs from "node:fs";
import path from "node:path";
import { ERROR_TABLE } from "./errors.mjs";
import { validateEnvelopeChain, isUuidV7 } from "./trust.mjs";
import { Outbox } from "./outbox.mjs";
import { parseStrictJson } from "./strict-json.mjs";

export const RECEIPTS_DIR = "receipts";
export const RECEIPT_STATES = [
  "accepted",
  "delivered",
  "consumed",
  "failed",
  "expired",
  "rejected",
  "revoked",
];
const TERMINAL = new Set(["consumed", "failed", "expired", "rejected", "revoked"]);
const LEGAL = {
  accepted: new Set(["delivered", "failed", "expired", "rejected", "revoked"]),
  delivered: new Set(["consumed", "failed", "expired", "revoked"]),
  consumed: new Set(),
  failed: new Set(),
  expired: new Set(),
  rejected: new Set(),
  revoked: new Set(),
};
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export class ReceiptError extends Error {
  constructor(message, code = "E_POLICY") {
    super(message);
    this.name = "ReceiptError";
    this.code = code;
  }
}

function nowIso(date) {
  return date.toISOString();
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

function validateStateDocument(document) {
  if (!document || typeof document !== "object" || Array.isArray(document)) {
    throw new ReceiptError("receipt state must be an object", "E_INTERNAL");
  }
  if (document.v !== 0 || document.type !== "receipt-state") {
    throw new ReceiptError("unsupported receipt state document", "E_INTERNAL");
  }
  if (typeof document.msg_id !== "string" || !UUID_V7.test(document.msg_id)) {
    throw new ReceiptError("receipt state has an invalid msg_id", "E_INTERNAL");
  }
  if (!RECEIPT_STATES.includes(document.state)) {
    throw new ReceiptError("receipt state has an invalid state", "E_INTERNAL");
  }
  if (!Array.isArray(document.history) || !Array.isArray(document.seen_receipts)) {
    throw new ReceiptError("receipt state is missing history/seen_receipts", "E_INTERNAL");
  }
  return document;
}

function sameAddress(left, right) {
  return (
    left &&
    right &&
    typeof left === "object" &&
    typeof right === "object" &&
    left.realm === right.realm &&
    left.kind === right.kind &&
    left.id === right.id
  );
}

export class ReceiptStore {
  constructor(stateDir) {
    if (typeof stateDir !== "string" || stateDir.length === 0) {
      throw new ReceiptError("receipt state directory is required", "E_PROTO");
    }
    this.stateDir = stateDir;
    this.dir = path.join(stateDir, RECEIPTS_DIR);
    this.outbox = new Outbox(stateDir);
  }

  fileFor(msgId) {
    if (typeof msgId !== "string" || !UUID_V7.test(msgId)) {
      throw new ReceiptError("invalid message id", "E_PROTO");
    }
    return path.join(this.dir, `${msgId}.json`);
  }

  get(msgId) {
    const file = this.fileFor(msgId);
    if (!fs.existsSync(file)) return null;
    let document;
    try {
      document = parseStrictJson(fs.readFileSync(file), { requireObject: true });
    } catch (err) {
      throw new ReceiptError(`receipt state is corrupt: ${err.message}`, "E_INTERNAL");
    }
    return validateStateDocument(document);
  }

  save(document) {
    atomicWriteJson(this.fileFor(document.msg_id), document);
    return document;
  }

  ensureAccepted(msgId, { now = new Date() } = {}) {
    const existing = this.get(msgId);
    if (existing) return existing;
    const document = {
      v: 0,
      type: "receipt-state",
      msg_id: msgId,
      state: "accepted",
      updated_at: nowIso(now),
      history: [{ state: "accepted", at: nowIso(now), receipt_id: null, code: null }],
      seen_receipts: [],
    };
    return this.save(document);
  }

  apply(receipt, trust, { now = new Date() } = {}) {
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
      throw new ReceiptError("receipt must be an object", "E_PROTO");
    }
    const chain = validateEnvelopeChain(receipt, trust, { now });
    if (!chain.ok) throw new ReceiptError(`receipt rejected: ${chain.code} ${chain.message}`, chain.code);
    if (receipt.topic !== "receipt") throw new ReceiptError("receipt topic must be receipt", "E_PROTO");

    const headers = receipt.headers;
    if (!headers || typeof headers !== "object" || Array.isArray(headers)) {
      throw new ReceiptError("receipt headers are required", "E_PROTO");
    }
    const receiptFor = headers.receipt_for;
    if (typeof receiptFor !== "string" || !UUID_V7.test(receiptFor)) {
      throw new ReceiptError("receipt_for must be a UUIDv7", "E_PROTO");
    }
    if (receipt.reply_to !== receiptFor) {
      throw new ReceiptError("receipt reply_to must equal receipt_for", "E_PROTO");
    }
    if (!RECEIPT_STATES.includes(headers.receipt_state)) {
      throw new ReceiptError("receipt_state is invalid", "E_PROTO");
    }
    const receiptCode = headers.receipt_code ?? null;
    if (receiptCode !== null && (typeof receiptCode !== "string" || !(receiptCode in ERROR_TABLE))) {
      throw new ReceiptError("receipt_code must be null or a frozen error code", "E_PROTO");
    }
    if (["failed", "rejected", "expired", "revoked"].includes(headers.receipt_state) && receiptCode === null) {
      throw new ReceiptError("terminal receipt states require receipt_code", "E_PROTO");
    }
    if ("wake" in headers && typeof headers.wake !== "boolean") {
      throw new ReceiptError("headers.wake must be a boolean", "E_PROTO");
    }
    if (receipt.expect !== "none") throw new ReceiptError("a receipt must not request a receipt", "E_PROTO");

    const original = this.outbox.get(receiptFor);
    if (!original) throw new ReceiptError("no outbox record for receipt_for", "E_POLICY");
    if (!["accepted", "duplicate"].includes(original.state)) {
      throw new ReceiptError("receipt_for is not an accepted message", "E_POLICY");
    }
    if (original.envelope.topic === "receipt") {
      return { ok: true, ignored: true, reason: "receipt-for-a-receipt is ignored", state: null };
    }
    if (!sameAddress(receipt.to, original.envelope.from)) {
      throw new ReceiptError("receipt.to must be the original envelope.from", "E_POLICY");
    }

    const current = this.ensureAccepted(receiptFor, { now });
    const dedupKey = `${chain.originRealm}:${receipt.id}`;
    if (current.seen_receipts.some((entry) => entry.key === dedupKey)) {
      return { ok: true, duplicate: true, state: current.state, previous: current.state, ignored: false };
    }

    const nextState = headers.receipt_state;
    const previous = current.state;
    if (TERMINAL.has(previous) && nextState !== previous) {
      throw new ReceiptError(`receipt state ${previous} is terminal`, "E_POLICY");
    }
    if (nextState !== previous && !LEGAL[previous].has(nextState)) {
      throw new ReceiptError(`illegal receipt transition ${previous} -> ${nextState}`, "E_POLICY");
    }

    const at = nowIso(now);
    const updated = {
      ...current,
      state: nextState === previous ? previous : nextState,
      updated_at: at,
      history:
        nextState === previous
          ? current.history
          : [...current.history, { state: nextState, at, receipt_id: receipt.id, code: receiptCode }],
      seen_receipts: [...current.seen_receipts, { key: dedupKey, realm: chain.originRealm, id: receipt.id, at }],
    };
    this.save(updated);
    return {
      ok: true,
      duplicate: false,
      state: updated.state,
      previous,
      changed: nextState !== previous,
      terminal: TERMINAL.has(updated.state),
      ignored: false,
    };
  }
}
