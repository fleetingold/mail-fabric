// Trust store and certificate/SAK chain validation for the P2 L3 slice.
//
// Trust is an out-of-band JSON file supplied by the caller (the harness). It
// pins each peer realm's RIK (realm identity key) public key and fingerprint.
// A SAK certificate must be signed by that pinned RIK; the envelope signature
// must then verify under the certificate's sak_pub. A raw public-key mode is
// deliberately not offered: the transport slice only admits chain-validated
// envelopes.
//
// Profile details are recorded in docs/transport-v0.md:
//   - cert signed body: v,type,realm,subject,sak_pub,capabilities,valid_from,
//     valid_until,rik_key_id (JCS); sig is outside the signed body.
//   - RIK fingerprint: "SHA256:" + SHA-256(raw 32-byte Ed25519 public key),
//     lower-case hex.
//
// This module never reads a Windows key store, DPAPI, mailbox or credentials.

import fs from "node:fs";
import crypto from "node:crypto";
import { canonicalizeBytes } from "../jcs.mjs";
import { parseStrictJson } from "./strict-json.mjs";
import { checkEnvelopeLimits } from "./limits.mjs";

const REALM = /^[a-z][a-z0-9-]{2,31}$/;
const UUID_V7 = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const FINGERPRINT = /^SHA256:[0-9a-f]{64}$/;
const TIMESTAMP = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const NONCE = /^[A-Za-z0-9_-]{22}$/;

const DEFAULT_OPTIONS = Object.freeze({
  clock_skew_seconds: 300,
  max_ttl_seconds: 30 * 24 * 60 * 60,
  replay_ttl_seconds: 24 * 60 * 60,
  replay_capacity: 10000,
});

const CERT_BODY_FIELDS = [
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
const CERT_FIELDS = new Set([...CERT_BODY_FIELDS, "sig"]);
const SUBJECT_FIELDS = new Set(["kind", "id"]);
const SIG_FIELDS = new Set(["alg", "key_id", "value"]);
const CAPABILITIES = new Set(["send", "receive", "role.claim", "role.transfer", "import"]);
const KINDS = new Set(["session", "device", "legacy"]);

export class TrustError extends Error {
  constructor(message, code = "E_SIGNATURE") {
    super(message);
    this.name = "TrustError";
    this.code = code;
  }
}

function fail(code, message) {
  return { ok: false, code, message };
}

function hasExactKeys(object, allowed) {
  for (const key of Object.keys(object)) {
    if (!allowed.has(key)) return false;
  }
  return true;
}

export function isRealm(value) {
  return typeof value === "string" && REALM.test(value);
}

export function isUuidV7(value) {
  return typeof value === "string" && UUID_V7.test(value);
}

export function decodeBase64Url(value, expectedBytes, label) {
  if (typeof value !== "string" || !B64URL.test(value)) {
    throw new TrustError(`${label} must be unpadded base64url`, "E_PROTO");
  }
  const bytes = Buffer.from(value, "base64url");
  if (expectedBytes !== null && bytes.length !== expectedBytes) {
    throw new TrustError(`${label} must decode to ${expectedBytes} bytes, got ${bytes.length}`, "E_PROTO");
  }
  return bytes;
}

export function fingerprintOfPublicKey(publicKeyBytes) {
  return `SHA256:${crypto.createHash("sha256").update(publicKeyBytes).digest("hex")}`;
}

export function parseTimestamp(value, label) {
  if (typeof value !== "string" || !TIMESTAMP.test(value)) {
    throw new TrustError(`${label} must be a UTC timestamp with milliseconds`, "E_PROTO");
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime()) || date.toISOString() !== value) {
    throw new TrustError(`${label} is not a valid UTC timestamp`, "E_PROTO");
  }
  return date;
}

function parseCert(certB64) {
  if (typeof certB64 !== "string" || certB64.length === 0) {
    throw new TrustError("cert.sak_cert is required", "E_SIGNATURE");
  }
  if (certB64.length > 65536) throw new TrustError("cert.sak_cert is too large", "E_SIGNATURE");
  let raw;
  try {
    raw = decodeBase64Url(certB64, null, "cert.sak_cert");
  } catch (err) {
    throw new TrustError(`cert.sak_cert: ${err.message}`, "E_SIGNATURE");
  }
  let cert;
  try {
    cert = parseStrictJson(raw, { requireObject: true });
  } catch (err) {
    throw new TrustError(`cert.sak_cert is not strict JSON: ${err.message}`, "E_SIGNATURE");
  }
  if (!hasExactKeys(cert, CERT_FIELDS)) {
    throw new TrustError("cert.sak_cert has unknown fields", "E_SIGNATURE");
  }
  for (const field of CERT_BODY_FIELDS) {
    if (!Object.prototype.hasOwnProperty.call(cert, field)) {
      throw new TrustError(`cert.sak_cert is missing ${field}`, "E_SIGNATURE");
    }
  }
  if (cert.v !== 0 || cert.type !== "sak-cert") {
    throw new TrustError("cert.sak_cert is not a v0 sak-cert", "E_SIGNATURE");
  }
  if (typeof cert.realm !== "string" || !REALM.test(cert.realm)) {
    throw new TrustError("cert.realm is invalid", "E_SIGNATURE");
  }
  if (!cert.subject || typeof cert.subject !== "object" || Array.isArray(cert.subject)) {
    throw new TrustError("cert.subject must be an object", "E_SIGNATURE");
  }
  if (!hasExactKeys(cert.subject, SUBJECT_FIELDS)) {
    throw new TrustError("cert.subject has unknown fields", "E_SIGNATURE");
  }
  if (!KINDS.has(cert.subject.kind) || typeof cert.subject.id !== "string" || cert.subject.id.length === 0) {
    throw new TrustError("cert.subject is invalid", "E_SIGNATURE");
  }
  const sakPub = decodeBase64Url(cert.sak_pub, 32, "cert.sak_pub");
  if (!Array.isArray(cert.capabilities) || cert.capabilities.length === 0) {
    throw new TrustError("cert.capabilities must be a non-empty array", "E_SIGNATURE");
  }
  const seenCapabilities = new Set();
  for (const capability of cert.capabilities) {
    if (typeof capability !== "string" || !CAPABILITIES.has(capability) || seenCapabilities.has(capability)) {
      throw new TrustError("cert.capabilities is invalid", "E_SIGNATURE");
    }
    seenCapabilities.add(capability);
  }
  const validFrom = parseTimestamp(cert.valid_from, "cert.valid_from");
  const validUntil = parseTimestamp(cert.valid_until, "cert.valid_until");
  if (validUntil.getTime() <= validFrom.getTime()) {
    throw new TrustError("cert.valid_until must be after cert.valid_from", "E_SIGNATURE");
  }
  if (typeof cert.rik_key_id !== "string" || cert.rik_key_id.length === 0 || cert.rik_key_id.length > 128) {
    throw new TrustError("cert.rik_key_id is invalid", "E_SIGNATURE");
  }
  if (!cert.sig || typeof cert.sig !== "object" || Array.isArray(cert.sig)) {
    throw new TrustError("cert.sig must be an object", "E_SIGNATURE");
  }
  if (!hasExactKeys(cert.sig, SIG_FIELDS)) {
    throw new TrustError("cert.sig has unknown fields", "E_SIGNATURE");
  }
  if (cert.sig.alg !== "Ed25519") throw new TrustError("cert.sig.alg must be Ed25519", "E_SIGNATURE");
  if (cert.sig.key_id !== cert.rik_key_id) {
    throw new TrustError("cert.sig.key_id must equal cert.rik_key_id", "E_SIGNATURE");
  }
  const certSignature = decodeBase64Url(cert.sig.value, 64, "cert.sig.value");
  return {
    cert,
    sakPub,
    certSignature,
    validFrom,
    validUntil,
    body: Object.fromEntries(CERT_BODY_FIELDS.map((field) => [field, cert[field]])),
  };
}

export class TrustStore {
  constructor(document, options = DEFAULT_OPTIONS) {
    this.document = document;
    this.defaults = { ...DEFAULT_OPTIONS, ...options };
    this.realms = new Map();
    if (!document || typeof document !== "object" || Array.isArray(document)) {
      throw new TrustError("trust file must be a JSON object", "E_PROTO");
    }
    if (document.v !== 0) throw new TrustError("trust.v must be 0", "E_PROTO");
    if ("defaults" in document) {
      const defaults = document.defaults;
      if (!defaults || typeof defaults !== "object" || Array.isArray(defaults)) {
        throw new TrustError("trust.defaults must be an object", "E_PROTO");
      }
      for (const [key, value] of Object.entries(defaults)) {
        if (!(key in DEFAULT_OPTIONS)) throw new TrustError(`trust.defaults.${key} is unknown`, "E_PROTO");
        if (!Number.isSafeInteger(value) || value <= 0) {
          throw new TrustError(`trust.defaults.${key} must be a positive integer`, "E_PROTO");
        }
        this.defaults[key] = value;
      }
    }
    const realms = document.realms;
    if (!realms || typeof realms !== "object" || Array.isArray(realms) || Object.keys(realms).length === 0) {
      throw new TrustError("trust.realms must be a non-empty object", "E_PROTO");
    }
    for (const [realm, entry] of Object.entries(realms)) {
      if (!isRealm(realm)) throw new TrustError(`invalid trusted realm ${JSON.stringify(realm)}`, "E_PROTO");
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        throw new TrustError(`trust.realms.${realm} must be an object`, "E_PROTO");
      }
      if (typeof entry.rik_key_id !== "string" || entry.rik_key_id.length === 0 || entry.rik_key_id.length > 128) {
        throw new TrustError(`trust.realms.${realm}.rik_key_id is invalid`, "E_PROTO");
      }
      const rikPub = decodeBase64Url(entry.rik_pub, 32, `trust.realms.${realm}.rik_pub`);
      const expected = entry.rik_fingerprint;
      if (typeof expected !== "string" || !FINGERPRINT.test(expected)) {
        throw new TrustError(`trust.realms.${realm}.rik_fingerprint is invalid`, "E_PROTO");
      }
      const actual = fingerprintOfPublicKey(rikPub);
      if (actual !== expected) {
        throw new TrustError(
          `trust.realms.${realm}.rik_fingerprint does not match rik_pub (${actual})`,
          "E_PROTO"
        );
      }
      const revokedKeyIds = entry.revoked_key_ids ?? [];
      const revokedSakPubs = entry.revoked_sak_pubs ?? [];
      if (!Array.isArray(revokedKeyIds) || !revokedKeyIds.every((value) => typeof value === "string")) {
        throw new TrustError(`trust.realms.${realm}.revoked_key_ids must be a string array`, "E_PROTO");
      }
      if (!Array.isArray(revokedSakPubs) || !revokedSakPubs.every((value) => B64URL.test(value))) {
        throw new TrustError(`trust.realms.${realm}.revoked_sak_pubs must be a base64url array`, "E_PROTO");
      }
      this.realms.set(realm, {
        realm,
        rikKeyId: entry.rik_key_id,
        rikPub,
        rikFingerprint: expected,
        revokedKeyIds: new Set(revokedKeyIds),
        revokedSakPubs: new Set(revokedSakPubs),
      });
    }
  }

  static fromDocument(document) {
    return new TrustStore(document);
  }

  static fromFile(file) {
    let document;
    try {
      document = parseStrictJson(fs.readFileSync(file), { requireObject: true });
    } catch (err) {
      throw new TrustError(`cannot read trust file: ${err.message}`, "E_PROTO");
    }
    return new TrustStore(document);
  }

  realm(name) {
    return this.realms.get(name) ?? null;
  }

  optionsFor(name) {
    const entry = this.realm(name);
    const realmOptions = entry?.options ?? {};
    return { ...this.defaults, ...realmOptions };
  }

  status() {
    return { realms: [...this.realms.keys()].sort() };
  }
}

export function loadTrustFile(file) {
  return TrustStore.fromFile(file);
}

function decodeEnvelopeSignature(sig) {
  if (!sig || typeof sig !== "object" || Array.isArray(sig)) {
    throw new TrustError("envelope.sig must be an object", "E_SIGNATURE");
  }
  if (sig.alg !== "Ed25519") throw new TrustError("envelope sig.alg must be Ed25519", "E_SIGNATURE");
  if (typeof sig.key_id !== "string" || sig.key_id.length === 0) {
    throw new TrustError("envelope sig.key_id is required", "E_SIGNATURE");
  }
  return decodeBase64Url(sig.value, 64, "envelope sig.value");
}

function signedFields(envelope) {
  const ordered = [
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
    // policy/1 additive field: authorization material MUST be signature-covered,
    // or an on-path party could rewrite role/lease/epoch/topic_scope after the
    // sender signed it. Envelopes without `policy` canonicalize unchanged, so
    // frozen mf/0 vectors keep verifying.
    "policy",
  ];
  const signed = {};
  for (const field of ordered) {
    if (Object.prototype.hasOwnProperty.call(envelope, field)) signed[field] = envelope[field];
  }
  return signed;
}

function verifyEd25519(publicKeyBytes, message, signature) {
  try {
    const key = crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: publicKeyBytes.toString("base64url") },
      format: "jwk",
    });
    return crypto.verify(null, message, key, signature);
  } catch {
    return false;
  }
}

// Validates one envelope against the trust store. Returns:
//   {ok:true, msgId, originRealm, keyId, nonce, cert}
//   {ok:false, code, message}  -> the caller sends ack.state=rejected
export function validateEnvelopeChain(
  envelope,
  trust,
  { now = new Date(), envelopeBytes = null } = {}
) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    return fail("E_PROTO", "envelope must be an object");
  }
  // Same admission bound for direct callers (receipt verification) that do not
  // pass through admitEnvelope. This still runs before trust/signature checks.
  const limit = checkEnvelopeLimits(envelope, { envelopeBytes });
  if (limit) return fail(limit.code, limit.message);
  const from = envelope.from;
  if (!from || typeof from !== "object" || Array.isArray(from)) {
    return fail("E_PROTO", "envelope.from must be an object");
  }
  if (!isRealm(from.realm)) return fail("E_PROTO", "envelope.from.realm must be a valid realm");
  if (typeof from.id !== "string" || from.id.length === 0) return fail("E_PROTO", "envelope.from.id is required");
  if (typeof from.key_id !== "string" || from.key_id.length === 0) {
    return fail("E_PROTO", "envelope.from.key_id is required");
  }
  if (!KINDS.has(from.kind)) return fail("E_PROTO", "envelope.from.kind is invalid");

  const trusted = trust.realm(from.realm);
  if (!trusted) return fail("E_REALM_UNKNOWN", `realm ${from.realm} is not trusted`);

  if (!envelope.cert || typeof envelope.cert !== "object" || Array.isArray(envelope.cert)) {
    return fail("E_SIGNATURE", "envelope.cert is required");
  }
  if (envelope.cert.rik_fingerprint !== trusted.rikFingerprint) {
    return fail("E_SIGNATURE", "cert.rik_fingerprint does not match the pinned RIK");
  }

  let parsed;
  try {
    parsed = parseCert(envelope.cert.sak_cert);
  } catch (err) {
    return fail(err.code ?? "E_SIGNATURE", err.message);
  }

  // Reject a self-signed certificate explicitly: the SAK key must never be the
  // RIK key, and the certificate signature must verify under the pinned RIK.
  if (parsed.sakPub.equals(trusted.rikPub)) {
    return fail("E_SIGNATURE", "self-signed SAK certificate (sak_pub equals RIK key)");
  }
  if (parsed.cert.rik_key_id !== trusted.rikKeyId || parsed.cert.sig.key_id !== trusted.rikKeyId) {
    return fail("E_SIGNATURE", "SAK certificate is not signed by the pinned RIK key id");
  }
  let certMessage;
  try {
    certMessage = canonicalizeBytes(parsed.body);
  } catch (err) {
    return fail("E_SIGNATURE", `SAK certificate canonicalization failed: ${err.message}`);
  }
  if (!verifyEd25519(trusted.rikPub, certMessage, parsed.certSignature)) {
    return fail("E_SIGNATURE", "SAK certificate signature verification failed");
  }

  if (trusted.revokedKeyIds.has(from.key_id) || trusted.revokedKeyIds.has(trusted.rikKeyId)) {
    return fail("E_KEY_REVOKED", `key ${from.key_id} is revoked`);
  }
  if (trusted.revokedSakPubs.has(parsed.cert.sak_pub)) {
    return fail("E_KEY_REVOKED", "SAK public key is revoked");
  }

  if (parsed.cert.realm !== from.realm) return fail("E_SIGNATURE", "cert.realm does not match envelope.from.realm");
  if (parsed.cert.subject.kind !== from.kind || parsed.cert.subject.id !== from.id) {
    return fail("E_SIGNATURE", "certificate subject does not match envelope.from");
  }

  if (from.kind === "legacy") {
    if (from.key_id !== "legacy-import") return fail("E_SIGNATURE", "legacy envelopes require key_id legacy-import");
    if (envelope.to?.realm !== from.realm) return fail("E_POLICY", "legacy envelopes must stay inside one realm");
    if (envelope.headers?.classification !== "legacy") {
      return fail("E_POLICY", "legacy envelopes require headers.classification=legacy");
    }
    if (!parsed.cert.capabilities.includes("import")) {
      return fail("E_POLICY", "legacy SAK certificate lacks the import capability");
    }
  } else if (!parsed.cert.capabilities.includes("send")) {
    return fail("E_POLICY", "SAK certificate lacks the send capability");
  }

  let issuedAt;
  let expiresAt;
  try {
    issuedAt = parseTimestamp(envelope.issued_at, "envelope.issued_at");
    expiresAt = parseTimestamp(envelope.expires_at, "envelope.expires_at");
  } catch (err) {
    return fail(err.code ?? "E_PROTO", err.message);
  }
  const options = trust.optionsFor(from.realm);
  const skewMs = options.clock_skew_seconds * 1000;
  const maxTtlMs = options.max_ttl_seconds * 1000;
  if (expiresAt.getTime() <= issuedAt.getTime()) {
    return fail("E_PROTO", "envelope.expires_at must be after issued_at");
  }
  if (expiresAt.getTime() - issuedAt.getTime() > maxTtlMs) {
    return fail("E_PROTO", "envelope TTL exceeds the configured maximum");
  }
  if (Math.abs(now.getTime() - issuedAt.getTime()) > skewMs) {
    return fail("E_CLOCK", "envelope issued_at is outside the clock-skew window");
  }
  if (expiresAt.getTime() <= now.getTime()) {
    return fail("E_TTL_EXPIRED", "envelope has expired");
  }
  if (issuedAt.getTime() < parsed.validFrom.getTime() || issuedAt.getTime() > parsed.validUntil.getTime()) {
    return fail("E_KEY_EXPIRED", "SAK certificate validity does not cover issued_at");
  }
  if (now.getTime() < parsed.validFrom.getTime() || now.getTime() >= parsed.validUntil.getTime()) {
    return fail("E_KEY_EXPIRED", "SAK certificate is not valid now");
  }

  if (typeof envelope.nonce !== "string" || !NONCE.test(envelope.nonce)) {
    return fail("E_PROTO", "envelope.nonce must be 22 base64url characters");
  }
  if (!isUuidV7(envelope.id)) return fail("E_PROTO", "envelope.id must be a UUIDv7");
  if (!envelope.sig || envelope.sig.key_id !== from.key_id) {
    return fail("E_SIGNATURE", "envelope sig.key_id must equal from.key_id");
  }
  let signature;
  try {
    signature = decodeEnvelopeSignature(envelope.sig);
  } catch (err) {
    return fail(err.code ?? "E_SIGNATURE", err.message);
  }
  let message;
  try {
    message = canonicalizeBytes(signedFields(envelope));
  } catch (err) {
    return fail("E_SIGNATURE", `envelope canonicalization failed: ${err.message}`);
  }
  if (!verifyEd25519(parsed.sakPub, message, signature)) {
    return fail("E_SIGNATURE", "envelope signature verification failed");
  }

  return {
    ok: true,
    msgId: envelope.id,
    originRealm: from.realm,
    keyId: from.key_id,
    nonce: envelope.nonce,
    issuedAt,
    expiresAt,
  };
}
