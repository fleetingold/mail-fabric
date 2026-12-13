// Error and ack frame builders for the transport profile.
// The code/num/retryable triples are the subset of spec/errors.v0.json that the
// transport slice can emit; the frozen table remains normative.

import { uuidv7 } from "./uuid.mjs";

export const ERROR_TABLE = {
  E_PROTO: { num: 1000, retryable: false },
  E_VERSION: { num: 1001, retryable: false },
  E_UNSUPPORTED: { num: 1002, retryable: false },
  E_TOO_LARGE: { num: 1003, retryable: false },
  E_REALM_UNKNOWN: { num: 2001, retryable: false },
  E_SIGNATURE: { num: 2004, retryable: false },
  E_KEY_EXPIRED: { num: 2005, retryable: false },
  E_KEY_REVOKED: { num: 2006, retryable: false },
  E_REPLAY: { num: 2007, retryable: false },
  E_CLOCK: { num: 2008, retryable: false },
  E_POLICY: { num: 3000, retryable: false },
  E_RATE_LIMIT: { num: 3002, retryable: true },
  E_TTL_EXPIRED: { num: 3003, retryable: false },
  E_DELIVERY_FAILED: { num: 4002, retryable: false },
  E_INTERNAL: { num: 5000, retryable: true },
  E_UNAVAILABLE: { num: 5001, retryable: true },
  E_SHUTDOWN: { num: 5002, retryable: true },
};

export const RETRYABLE_CODES = new Set(
  Object.entries(ERROR_TABLE)
    .filter(([, meta]) => meta.retryable)
    .map(([code]) => code)
);

export function timestamp(now = new Date()) {
  return now.toISOString();
}

export function errorFrame(
  code,
  message,
  { detail = null, connectionId = null, retryAfterMs = null, now = new Date() } = {}
) {
  const meta = ERROR_TABLE[code] ?? ERROR_TABLE.E_INTERNAL;
  const actualCode = ERROR_TABLE[code] ? code : "E_INTERNAL";
  // §9: retry_after_ms is only valid for retryable errors.
  const retryAfter = meta.retryable && Number.isSafeInteger(retryAfterMs) && retryAfterMs >= 0 ? retryAfterMs : null;
  return {
    type: "error",
    v: 0,
    ts: timestamp(now),
    payload: {
      code: actualCode,
      num: meta.num,
      message,
      retryable: meta.retryable,
      retry_after_ms: retryAfter,
      detail,
      connection_id: connectionId,
    },
  };
}

// Ack frame per frozen protocol §6 / spec/schemas/ack.v0.schema.json.
// `ack_for` must be a UUIDv7; callers only build an ack after checking that.
// `detail` is the optional §6 object (never carries the body or key material).
export function ackFrame(
  envelopeId,
  state,
  code,
  { realm, broker, streamId = 0, now = new Date(), detail = null } = {}
) {
  const at = timestamp(now);
  return {
    type: "ack",
    v: 0,
    id: `ack-${uuidv7(now.getTime())}`,
    ts: at,
    stream_id: Number.isInteger(streamId) && streamId >= 0 ? streamId : 0,
    payload: {
      ack_for: envelopeId,
      state,
      code: code ?? null,
      detail: detail ?? null,
      at,
      by: { realm, broker },
    },
  };
}
