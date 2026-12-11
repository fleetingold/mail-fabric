// Envelope admission for the transport slice. Timestamps, certificate/SAK chain
// and peer policy are deliberately NOT enforced here (later L2/L3 slices); this
// module proves the frozen signed field set and the dedup identity.

import { verifyEnvelope } from "../l2.mjs";

const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const REALM = /^[a-z][a-z0-9-]{2,31}$/;

function fail(kind, code, message) {
  return { ok: false, kind, code, message };
}

// Returns one of:
//   {ok:true, msgId, originRealm}
//   {ok:false, kind:"frame", code, message}  -> send an error frame (not ackable)
//   {ok:false, kind:"ack", code, message}    -> send ack.state=rejected
// `kind:"frame"` is used when the frame has no usable envelope id (an ack could
// not satisfy the frozen ack schema), or when the envelope shape is malformed.
export function admitEnvelope(envelope, publicKeyB64) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return fail("frame", "E_PROTO", "envelope must be a JSON object");
  }
  if (typeof envelope.id !== "string" || !UUID_V7.test(envelope.id)) {
    return fail("frame", "E_PROTO", "envelope.id must be a UUIDv7");
  }
  if (envelope.v !== 0) {
    return fail("ack", "E_VERSION", "unsupported envelope version");
  }
  const from = envelope.from;
  if (!from || typeof from !== "object" || Array.isArray(from)) {
    return fail("frame", "E_PROTO", "envelope.from must be an object");
  }
  if (typeof from.realm !== "string" || !REALM.test(from.realm)) {
    return fail("frame", "E_PROTO", "envelope.from.realm must be a valid realm");
  }
  if (typeof from.id !== "string" || from.id.length === 0) {
    return fail("frame", "E_PROTO", "envelope.from.id is required");
  }

  let result;
  try {
    result = verifyEnvelope(envelope, publicKeyB64);
  } catch (err) {
    return fail("frame", err.code === "E_PROTO" ? "E_PROTO" : "E_INTERNAL", err.message);
  }
  if (!result.valid) {
    return fail("ack", result.code ?? "E_SIGNATURE", result.message ?? "signature verification failed");
  }
  return { ok: true, msgId: envelope.id, originRealm: from.realm };
}

export function isValidRealm(value) {
  return typeof value === "string" && REALM.test(value);
}

export function isUuidV7(value) {
  return typeof value === "string" && UUID_V7.test(value);
}
