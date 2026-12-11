// UUIDv7 (RFC 9562) generator. The frozen protocol requires UUIDv7 for envelope
// ids; Node's crypto.randomUUID() emits v4, so the transport cannot use it for
// ids that must validate against spec/schemas/ack.v0.schema.json.

import crypto from "node:crypto";

export function uuidv7(now = Date.now()) {
  const bytes = crypto.randomBytes(16);
  // 48-bit big-endian Unix milliseconds.
  let ms = BigInt(now);
  for (let i = 5; i >= 0; i--) {
    bytes[i] = Number(ms & 0xffn);
    ms >>= 8n;
  }
  bytes[6] = (bytes[6] & 0x0f) | 0x70; // version 7
  bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC 4122/9562 variant
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
