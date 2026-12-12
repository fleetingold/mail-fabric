// Test-only identity/trust/envelope fixtures for the L3 harness and bench.
// These helpers generate ephemeral Ed25519 RIK/SAK keys and sign synthetic
// envelopes. They never read a key store, mailbox, role or credential file.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { canonicalizeBytes } from "../lib/canonical-json.mjs";

export const SIGNED_FIELDS = [
  "v",
  "id",
  "issued_at",
  "expires_at",
  "from",
  "to",
  "topic",
  "body",
  "body_type",
  "reply_to",
  "expect",
  "seq",
  "nonce",
  "headers",
  "ext",
];

export const CERT_BODY_FIELDS = [
  "v",
  "type",
  "realm",
  "subject",
  "sak_pub",
  "capabilities",
  "valid_from",
  "valid_until",
  "rik_key_id",
];

export const SESSION_ID = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
export const RECEIVER_SESSION_ID = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72";

export function uuidv7Like() {
  const bytes = crypto.randomBytes(16);
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function generateKeyPair() {
  const pair = crypto.generateKeyPairSync("ed25519");
  const publicKeyB64 = pair.publicKey.export({ format: "jwk" }).x;
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeyB64,
    publicKeyBytes: Buffer.from(publicKeyB64, "base64url"),
  };
}

export function fingerprintOf(publicKeyBytes) {
  return `SHA256:${crypto.createHash("sha256").update(publicKeyBytes).digest("hex")}`;
}

export function makeRik(realm, keyId) {
  const pair = generateKeyPair();
  return {
    realm,
    keyId: keyId ?? `rik-${realm}-${Date.now().toString(36)}`,
    ...pair,
    fingerprint: fingerprintOf(pair.publicKeyBytes),
  };
}

function sign(key, value) {
  return crypto.sign(null, canonicalizeBytes(value), key).toString("base64url");
}

export function makeIdentity({
  rik,
  subject,
  capabilities = ["send"],
  validFrom = new Date(Date.now() - 60 * 60 * 1000),
  validUntil = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
  keyId = null,
  sak = null,
  signCertWithSak = false,
  certOverrides = null,
}) {
  const keys = sak ?? generateKeyPair();
  const body = {
    v: 0,
    type: "sak-cert",
    realm: rik.realm,
    subject: { kind: subject.kind, id: subject.id },
    sak_pub: keys.publicKeyB64,
    capabilities,
    valid_from: validFrom.toISOString(),
    valid_until: validUntil.toISOString(),
    rik_key_id: rik.keyId,
    ...(certOverrides ?? {}),
  };
  const signer = signCertWithSak ? keys.privateKey : rik.privateKey;
  const cert = {
    ...body,
    sig: {
      alg: "Ed25519",
      key_id: body.rik_key_id,
      value: sign(signer, body),
    },
  };
  return {
    realm: rik.realm,
    subject,
    sak: keys,
    rik,
    keyId: keyId ?? `sak-${rik.realm}-${subject.id}`,
    certB64: Buffer.from(JSON.stringify(cert), "utf8").toString("base64url"),
    cert,
    fingerprint: rik.fingerprint,
  };
}

export function trustDocument(riks) {
  const realms = {};
  for (const rik of riks) {
    realms[rik.realm] = {
      rik_key_id: rik.keyId,
      rik_pub: rik.publicKeyB64,
      rik_fingerprint: rik.fingerprint,
    };
  }
  return { v: 0, realms };
}

export function writeJsonFile(dir, name, value) {
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, name);
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, "utf8");
  return file;
}

export function writeTrustFile(dir, riks) {
  return writeJsonFile(dir, "trust.json", trustDocument(riks));
}

export function makeEnvelope(identity, overrides = {}) {
  const now = Date.now();
  const env = {
    v: 0,
    id: uuidv7Like(),
    issued_at: new Date(now - 1000).toISOString(),
    expires_at: new Date(now + 24 * 60 * 60 * 1000).toISOString(),
    from: {
      realm: identity.realm,
      kind: identity.subject.kind,
      id: identity.subject.id,
      key_id: identity.keyId,
    },
    to: { realm: "wsl-b", kind: "role", id: "ops" },
    topic: "task",
    body: "L3 fixture envelope",
    body_type: "text/plain",
    reply_to: null,
    expect: "ack",
    seq: 1,
    nonce: crypto.randomBytes(16).toString("base64url"),
    headers: { classification: "internal" },
    ext: {},
    ...overrides,
  };
  const signer = overrides.signer ?? identity;
  delete env.signer;
  const signed = {};
  for (const field of SIGNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(env, field)) signed[field] = env[field];
  }
  env.sig = {
    alg: "Ed25519",
    key_id: signer.keyId,
    value: sign(signer.sak.privateKey, signed),
  };
  env.cert = {
    sak_cert: identity.certB64,
    rik_fingerprint: identity.fingerprint,
    ...(overrides.certOverrides ?? {}),
  };
  delete env.certOverrides;
  return env;
}

export function makeReceipt({ identity, original, state, code = null, overrides = {} }) {
  const now = Date.now();
  const receipt = {
    v: 0,
    id: uuidv7Like(),
    issued_at: new Date(now - 1000).toISOString(),
    expires_at: new Date(now + 24 * 60 * 60 * 1000).toISOString(),
    from: {
      realm: identity.realm,
      kind: identity.subject.kind,
      id: identity.subject.id,
      key_id: identity.keyId,
    },
    to: { ...original.from },
    topic: "receipt",
    body: `receipt ${state} for ${original.id}`,
    body_type: "text/plain",
    reply_to: original.id,
    expect: "none",
    seq: 2,
    nonce: crypto.randomBytes(16).toString("base64url"),
    headers: {
      classification: "internal",
      receipt_for: original.id,
      receipt_state: state,
      receipt_code: code,
      wake: false,
    },
    ext: {},
    ...overrides,
  };
  const signer = overrides.signer ?? identity;
  delete receipt.signer;
  const signed = {};
  for (const field of SIGNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(receipt, field)) signed[field] = receipt[field];
  }
  receipt.sig = {
    alg: "Ed25519",
    key_id: signer.keyId,
    value: sign(signer.sak.privateKey, signed),
  };
  receipt.cert = { sak_cert: identity.certB64, rik_fingerprint: identity.fingerprint };
  return receipt;
}

export function tamperSignature(envelope) {
  const copy = structuredClone(envelope);
  const bytes = Buffer.from(copy.sig.value, "base64url");
  bytes[0] ^= 0x01;
  copy.sig.value = bytes.toString("base64url");
  return copy;
}

// Re-encode a signed certificate after changing one body field without
// re-signing it, so the certificate signature no longer covers the body.
export function tamperCertBody(identity, mutate) {
  const cert = structuredClone(identity.cert);
  mutate(cert);
  return {
    ...identity,
    cert,
    certB64: Buffer.from(JSON.stringify(cert), "utf8").toString("base64url"),
  };
}

// Change one signed envelope field after the signature was produced.
export function tamperEnvelopeBody(envelope, mutate) {
  const copy = structuredClone(envelope);
  mutate(copy);
  return copy;
}
