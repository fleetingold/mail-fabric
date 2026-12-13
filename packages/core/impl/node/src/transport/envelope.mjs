// Envelope admission for the transport slice. Structural checks run first; the
// trust module then validates the SAK certificate chain, the timestamp window,
// revocation and the Ed25519 signature over the frozen signed field set. Replay
// and dedup are enforced atomically by the journal after admission.

import { validateEnvelopeChain, isRealm, isUuidV7 } from "./trust.mjs";
import {
  checkEnvelopeLimits,
  MAX_BODY_BYTES,
  MAX_ENVELOPE_BYTES,
} from "./limits.mjs";

function fail(kind, code, message) {
  return { ok: false, kind, code, message };
}

// Returns one of:
//   {ok:true, msgId, originRealm, keyId, nonce}
//   {ok:false, kind:"frame", code, message}  -> send an error frame (not ackable)
//   {ok:false, kind:"ack", code, message}    -> send ack.state=rejected
// `kind:"frame"` is used when the frame has no usable envelope id (an ack could
// not satisfy the frozen ack schema), or when the envelope shape is malformed.
export function admitEnvelope(
  envelope,
  trust,
  { now = new Date(), envelopeBytes = null } = {}
) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return fail("frame", "E_PROTO", "envelope must be a JSON object");
  }
  // Size admission runs before any schema/signature/trust work and before the
  // journal/spool. `envelopeBytes` is the exact transmitted length when the
  // frame codec supplies it; otherwise checkEnvelopeLimits uses a compact bound.
  const limit = checkEnvelopeLimits(envelope, { envelopeBytes });
  if (limit) return fail("frame", limit.code, limit.message);
  if (typeof envelope.id !== "string" || !isUuidV7(envelope.id)) {
    return fail("frame", "E_PROTO", "envelope.id must be a UUIDv7");
  }
  if (envelope.v !== 0) {
    return fail("ack", "E_VERSION", "unsupported envelope version");
  }
  const from = envelope.from;
  if (!from || typeof from !== "object" || Array.isArray(from)) {
    return fail("frame", "E_PROTO", "envelope.from must be an object");
  }
  if (typeof from.realm !== "string" || !isRealm(from.realm)) {
    return fail("frame", "E_PROTO", "envelope.from.realm must be a valid realm");
  }
  if (typeof from.id !== "string" || from.id.length === 0) {
    return fail("frame", "E_PROTO", "envelope.from.id is required");
  }
  if (typeof from.key_id !== "string" || from.key_id.length === 0) {
    return fail("frame", "E_PROTO", "envelope.from.key_id is required");
  }
  if (!envelope.cert || typeof envelope.cert !== "object" || Array.isArray(envelope.cert)) {
    return fail("ack", "E_SIGNATURE", "envelope.cert is required");
  }
  if (!envelope.sig || typeof envelope.sig !== "object" || Array.isArray(envelope.sig)) {
    return fail("ack", "E_SIGNATURE", "envelope.sig is required");
  }

  const chain = validateEnvelopeChain(envelope, trust, { now, envelopeBytes });
  if (!chain.ok) return fail("ack", chain.code, chain.message);
  return {
    ok: true,
    msgId: chain.msgId,
    originRealm: chain.originRealm,
    keyId: chain.keyId,
    nonce: chain.nonce,
  };
}

export { isRealm, isUuidV7, MAX_BODY_BYTES, MAX_ENVELOPE_BYTES };
