// Frozen admission size limits, protocol-v0.md §5.7:
//   envelope <= 262 144 UTF-8 bytes (including cert)
//   body     <=  65 536 UTF-8 bytes (default profile)
//
// These checks are deliberately independent of the signature/trust chain: an
// oversized envelope must fail closed before any journal/spool write and without
// the error text carrying body content. The frame codec's 1 MiB bound stays in
// frame.mjs; this module only adds the two envelope-level bounds.

export const MAX_ENVELOPE_BYTES = 262144;
export const MAX_BODY_BYTES = 65536;

function sizeError(label, actual, limit) {
  return { code: "E_PROTO", message: `${label} is ${actual} bytes, limit ${limit}` };
}

// `envelopeBytes` is the transmitted UTF-8 byte length of the envelope member
// when the frame codec can supply it. Without it, a compact serialization is
// used as the conservative early bound allowed by protocol §5.7. Either way the
// message reports byte counts only, never envelope/body content.
export function checkEnvelopeLimits(envelope, { envelopeBytes = null } = {}) {
  let bytes = envelopeBytes;
  if (bytes === null) {
    try {
      bytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");
    } catch {
      bytes = null;
    }
  }
  if (bytes !== null && bytes > MAX_ENVELOPE_BYTES) {
    return sizeError("envelope", bytes, MAX_ENVELOPE_BYTES);
  }
  if (envelope && typeof envelope.body === "string") {
    const bodyBytes = Buffer.byteLength(envelope.body, "utf8");
    if (bodyBytes > MAX_BODY_BYTES) {
      return sizeError("envelope.body", bodyBytes, MAX_BODY_BYTES);
    }
  }
  return null;
}
