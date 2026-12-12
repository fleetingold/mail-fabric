// Synthetic identity, certificate and envelope helpers for the standalone
// quickstart. Everything here is generated at runtime in a temporary directory:
// there is no key store, no DSH state, no mailbox and no credential read.

import crypto from "node:crypto";
import fs from "node:fs";
import { canonicalizeBytes } from "../../packages/core/conformance/lib/canonical-json.mjs";

export const SIGNED_FIELDS = Object.freeze([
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
]);

const CERT_BODY_FIELDS = Object.freeze([
  "v",
  "type",
  "realm",
  "subject",
  "sak_pub",
  "capabilities",
  "valid_from",
  "valid_until",
  "rik_key_id",
]);

export function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function fingerprintOf(publicKeyBytes) {
  return `SHA256:${crypto.createHash("sha256").update(publicKeyBytes).digest("hex")}`;
}

export function makeRik(realm, keyId) {
  const pair = crypto.generateKeyPairSync("ed25519");
  const publicKeyB64 = pair.publicKey.export({ format: "jwk" }).x;
  const publicKeyBytes = Buffer.from(publicKeyB64, "base64url");
  return {
    realm,
    keyId,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeyB64,
    fingerprint: fingerprintOf(publicKeyBytes),
  };
}

function sign(privateKey, value) {
  return crypto.sign(null, canonicalizeBytes(value), privateKey).toString("base64url");
}

export function makeIdentity({ rik, label, subjectId, capabilities = ["send"] }) {
  const pair = crypto.generateKeyPairSync("ed25519");
  const sakPub = pair.publicKey.export({ format: "jwk" }).x;
  const now = Date.now();
  const body = {
    v: 0,
    type: "sak-cert",
    realm: rik.realm,
    subject: { kind: "session", id: subjectId },
    sak_pub: sakPub,
    capabilities: [...capabilities],
    valid_from: new Date(now - 60 * 60 * 1000).toISOString(),
    valid_until: new Date(now + 30 * 24 * 60 * 60 * 1000).toISOString(),
    rik_key_id: rik.keyId,
  };
  const cert = {
    ...body,
    sig: {
      alg: "Ed25519",
      key_id: rik.keyId,
      value: sign(rik.privateKey, body),
    },
  };
  return {
    v: 0,
    label,
    realm: rik.realm,
    subject: { kind: "session", id: subjectId },
    key_id: `sak-${label}`,
    sak_pub: sakPub,
    private_key_pkcs8_b64: pair.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
    cert_b64: Buffer.from(JSON.stringify(cert), "utf8").toString("base64url"),
    rik_fingerprint: rik.fingerprint,
    capabilities: [...capabilities],
  };
}

export function makeTrustDocument(rik) {
  return {
    v: 0,
    realms: {
      [rik.realm]: {
        rik_key_id: rik.keyId,
        rik_pub: rik.publicKeyB64,
        rik_fingerprint: rik.fingerprint,
      },
    },
  };
}

export function writeJsonFile(file, value, options = undefined) {
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, options);
}

export function readJsonFile(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function privateKeyOf(identity) {
  return crypto.createPrivateKey({
    key: Buffer.from(identity.private_key_pkcs8_b64, "base64"),
    format: "der",
    type: "pkcs8",
  });
}

export function makeEnvelope(identity, { id, nonce, to, body, now = Date.now() }) {
  if (!id) throw new Error("envelope id is required");
  if (!nonce) throw new Error("envelope nonce is required");
  if (!to?.realm || !to?.kind || !to?.id) throw new Error("envelope recipient is required");
  const envelope = {
    v: 0,
    id,
    issued_at: new Date(now - 1000).toISOString(),
    expires_at: new Date(now + 60 * 60 * 1000).toISOString(),
    from: {
      realm: identity.realm,
      kind: identity.subject.kind,
      id: identity.subject.id,
      key_id: identity.key_id,
    },
    to: { realm: to.realm, kind: to.kind, id: to.id },
    topic: "quickstart",
    body,
    body_type: "text/plain",
    reply_to: null,
    expect: "ack",
    seq: 1,
    nonce,
    headers: { classification: "internal" },
    ext: {},
  };
  const signed = {};
  for (const field of SIGNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(envelope, field)) signed[field] = envelope[field];
  }
  envelope.sig = {
    alg: "Ed25519",
    key_id: identity.key_id,
    value: sign(privateKeyOf(identity), signed),
  };
  envelope.cert = {
    sak_cert: identity.cert_b64,
    rik_fingerprint: identity.rik_fingerprint,
  };
  return envelope;
}

export function publicIdentity(identity) {
  return {
    v: 0,
    label: identity.label,
    realm: identity.realm,
    subject: identity.subject,
    key_id: identity.key_id,
    sak_pub: identity.sak_pub,
    cert_b64: identity.cert_b64,
    rik_fingerprint: identity.rik_fingerprint,
  };
}
