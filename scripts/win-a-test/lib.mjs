// Shared helpers for the loopback-only win-a-test realm.
//
// Everything here is synthetic test material: an Ed25519 RIK, a bridge SAK,
// an ECDSA test CA plus mTLS leaves, a fixed UUIDv5 bridge device id, trust /
// policy / quota fixtures and envelope signing. No production key, mailbox,
// DSH state or credential file is read. Callers pass explicit paths; this
// module never discovers a store.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { canonicalizeBytes } from "../../packages/core/conformance/lib/canonical-json.mjs";
import { makeTestCa, issueServerCert, issueClientCert } from "../../packages/core/conformance/l3/tls-fixtures.mjs";
import { uuidv7 } from "../../packages/core/impl/node/src/transport/uuid.mjs";

export { uuidv7 };

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const NODE_MAIN = path.join(ROOT, "packages", "core", "impl", "node", "src", "main.mjs");
export const QUOTA_CLI = path.join(ROOT, "packages", "core", "impl", "node", "src", "quota-cli.mjs");
export const REGISTRY_CLI = path.join(ROOT, "packages", "core", "impl", "node", "src", "registry-cli.mjs");
export const SIGNER = path.join(ROOT, "scripts", "win-a-test", "signer.mjs");
export const REALM = "win-a-test";
export const ROGUE_REALM = "win-a-rogue";
export const RIK_KEY_ID = "rik-win-a-test-1";
export const SAK_KEY_ID = "sak-win-a-test-bridge-1";
export const ROGUE_RIK_KEY_ID = "rik-win-a-rogue-1";
export const ROGUE_SAK_KEY_ID = "sak-win-a-rogue-1";
export const DEVICE_NAMESPACE = "6f1e2d3c-4b5a-5978-8695-a4b3c2d1e0f9";
export const DEVICE_NAME = "dsh-bridge:win-a-test:dsh-bridge";
export const ROGUE_DEVICE_NAME = "dsh-bridge:win-a-rogue:synthetic-rogue";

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
  "policy",
]);

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function nowIso(now = Date.now()) {
  return new Date(now).toISOString();
}

export function stamp() {
  const d = new Date();
  const pad = (value) => String(value).padStart(2, "0");
  return (
    `${d.getFullYear()}${pad(d.getMonth() + 1)}${pad(d.getDate())}-` +
    `${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`
  );
}

export function ensureDir(dir, mode = 0o700) {
  fs.mkdirSync(dir, { recursive: true, mode });
  return dir;
}

export function writeJson(file, value, mode = 0o600) {
  ensureDir(path.dirname(file));
  fs.writeFileSync(file, `${JSON.stringify(value, null, 2)}\n`, { mode });
  return file;
}

export function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

export function writeText(file, value, mode = 0o600) {
  ensureDir(path.dirname(file));
  fs.writeFileSync(file, value, { mode });
  return file;
}

export function sha256File(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

export function publicKeyBytes(publicKey) {
  return Buffer.from(publicKey.export({ format: "jwk" }).x, "base64url");
}

export function fingerprintOf(publicKeyBytes) {
  return `SHA256:${crypto.createHash("sha256").update(publicKeyBytes).digest("hex")}`;
}

export function certFingerprint(certPem) {
  const parsed = new crypto.X509Certificate(certPem);
  return `SHA256:${crypto.createHash("sha256").update(parsed.raw).digest("hex")}`;
}

// RFC 9562 UUIDv5. The device id is stable and derived only from public text.
export function uuidv5(name, namespace = DEVICE_NAMESPACE) {
  const ns = Buffer.from(namespace.replace(/-/g, ""), "hex");
  const digest = crypto.createHash("sha1").update(ns).update(String(name), "utf8").digest();
  const bytes = Buffer.from(digest.subarray(0, 16));
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export function deviceIdFor(name = DEVICE_NAME) {
  return `dev-${uuidv5(name)}`;
}

export function randomNonce() {
  return crypto.randomBytes(16).toString("base64url");
}

export function signCanonical(privateKey, value) {
  return crypto.sign(null, canonicalizeBytes(value), privateKey).toString("base64url");
}

export function makeRik(realm, keyId) {
  const pair = crypto.generateKeyPairSync("ed25519");
  const pub = publicKeyBytes(pair.publicKey);
  return {
    realm,
    keyId,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeyB64: pub.toString("base64url"),
    fingerprint: fingerprintOf(pub),
  };
}

export function rikForSigner(rik) {
  return {
    realm: rik.realm,
    key_id: rik.keyId,
    private_key_pkcs8_b64: rik.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
    public_key_b64: rik.publicKeyB64,
    fingerprint: rik.fingerprint,
  };
}

export function loadRikFromSigner(raw) {
  return {
    realm: raw.realm,
    keyId: raw.key_id,
    privateKey: crypto.createPrivateKey({
      key: Buffer.from(raw.private_key_pkcs8_b64, "base64"),
      format: "der",
      type: "pkcs8",
    }),
    publicKeyB64: raw.public_key_b64,
    fingerprint: raw.fingerprint,
  };
}

export function makeSakIdentity({
  rik,
  subject,
  keyId,
  capabilities = ["send"],
  validFrom = new Date(Date.now() - 60 * 60 * 1000),
  validUntil = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
}) {
  const pair = crypto.generateKeyPairSync("ed25519");
  const sakPub = publicKeyBytes(pair.publicKey).toString("base64url");
  const body = {
    v: 0,
    type: "sak-cert",
    realm: rik.realm,
    subject: { kind: subject.kind, id: subject.id },
    sak_pub: sakPub,
    capabilities: [...capabilities],
    valid_from: validFrom.toISOString(),
    valid_until: validUntil.toISOString(),
    rik_key_id: rik.keyId,
  };
  const cert = {
    ...body,
    sig: { alg: "Ed25519", key_id: rik.keyId, value: signCanonical(rik.privateKey, body) },
  };
  return {
    realm: rik.realm,
    subject: { kind: subject.kind, id: subject.id },
    keyId,
    sakPub,
    sakPrivateKey: pair.privateKey,
    sakPrivateKeyPkcs8B64: pair.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
    sakCertB64: Buffer.from(JSON.stringify(cert), "utf8").toString("base64url"),
    cert,
    rikFingerprint: rik.fingerprint,
  };
}

export function identityForSigner(identity) {
  return {
    realm: identity.realm,
    subject: { kind: identity.subject.kind, id: identity.subject.id },
    key_id: identity.keyId,
    sak_private_key_pkcs8_b64: identity.sakPrivateKeyPkcs8B64,
    sak_cert_b64: identity.sakCertB64,
    rik_fingerprint: identity.rikFingerprint,
  };
}

export function loadIdentityForSigner(raw) {
  return {
    realm: raw.realm,
    subject: { kind: raw.subject.kind, id: raw.subject.id },
    keyId: raw.key_id,
    sakPrivateKey: crypto.createPrivateKey({
      key: Buffer.from(raw.sak_private_key_pkcs8_b64, "base64"),
      format: "der",
      type: "pkcs8",
    }),
    sakCertB64: raw.sak_cert_b64,
    rikFingerprint: raw.rik_fingerprint,
  };
}

export function makeEnvelope(identity, fields = {}) {
  const now = fields.now ?? Date.now();
  const envelope = {
    v: 0,
    id: fields.id ?? uuidv7(now),
    issued_at: fields.issued_at ?? new Date(now - 1000).toISOString(),
    expires_at: fields.expires_at ?? new Date(now + 60 * 60 * 1000).toISOString(),
    from: {
      realm: identity.realm,
      kind: identity.subject.kind,
      id: identity.subject.id,
      key_id: identity.keyId,
    },
    to: fields.to ?? { realm: identity.realm, kind: "session", id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70" },
    topic: fields.topic ?? "info",
    body: fields.body ?? "win-a-test synthetic envelope",
    body_type: fields.body_type ?? "text/plain",
    reply_to: fields.reply_to ?? null,
    expect: fields.expect ?? "ack",
    seq: fields.seq ?? 1,
    nonce: fields.nonce ?? randomNonce(),
    headers: fields.headers ?? { classification: "internal" },
    ext: fields.ext ?? { synthetic: true, win_a_test: true },
  };
  if (fields.policy !== undefined) envelope.policy = fields.policy;
  const signed = {};
  for (const field of SIGNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(envelope, field)) signed[field] = envelope[field];
  }
  envelope.sig = {
    alg: "Ed25519",
    key_id: identity.keyId,
    value: signCanonical(identity.sakPrivateKey, signed),
  };
  envelope.cert = {
    sak_cert: identity.sakCertB64,
    rik_fingerprint: identity.rikFingerprint,
  };
  return envelope;
}

export function makeTrustDocument(entries) {
  const realms = {};
  for (const entry of entries) {
    realms[entry.realm] = {
      rik_key_id: entry.rikKeyId,
      rik_pub: entry.rikPub,
      rik_fingerprint: entry.rikFingerprint,
      ...(entry.revokedKeyIds ? { revoked_key_ids: entry.revokedKeyIds } : {}),
      ...(entry.revokedSakPubs ? { revoked_sak_pubs: entry.revokedSakPubs } : {}),
    };
  }
  return { v: 0, realms };
}

export function makeQuotaConfig(realm, { limit = 3, burst = 3, windowMs = 60000 } = {}) {
  const dimension = {
    algorithm: "token_bucket",
    limit,
    burst,
    window_ms: windowMs,
    mode: "enforce",
  };
  return {
    quota: "mf-quota-config/1",
    realm,
    dimensions: {
      peer: { ...dimension },
      realm: { ...dimension },
      role: { ...dimension },
      topic: { ...dimension },
      principal: { ...dimension },
    },
    overrides: [],
  };
}

export function createTlsMaterial(dir) {
  ensureDir(dir);
  const ca = makeTestCa({ commonName: "mf-win-a-test-ca" });
  const server = issueServerCert(ca, {
    commonName: "127.0.0.1",
    san: ["IP:127.0.0.1", "DNS:localhost"],
  });
  const deviceId = deviceIdFor();
  const client = issueClientCert(ca, { commonName: deviceId });
  const files = {
    caFile: path.join(dir, "ca.pem"),
    serverCertFile: path.join(dir, "broker-server.pem"),
    serverKeyFile: path.join(dir, "broker-server.key.pem"),
    clientCertFile: path.join(dir, "bridge-device.pem"),
    clientKeyFile: path.join(dir, "bridge-device.key.pem"),
  };
  writeText(files.caFile, ca.certPem, 0o644);
  writeText(files.serverCertFile, server.certPem, 0o644);
  writeText(files.serverKeyFile, server.keyPem, 0o600);
  writeText(files.clientCertFile, client.certPem, 0o644);
  writeText(files.clientKeyFile, client.keyPem, 0o600);
  return {
    ca,
    server,
    client,
    files,
    caFingerprint: certFingerprint(ca.certPem),
    serverFingerprint: certFingerprint(server.certPem),
    clientFingerprint: certFingerprint(client.certPem),
  };
}

export function defaultRoot() {
  // Prefer USERPROFILE over LOCALAPPDATA: an elevated/service host can inherit a
  // systemprofile LOCALAPPDATA while the interactive user profile is USERPROFILE.
  // The runtime root must be a real user-visible directory, never the repo.
  const profile = process.env.USERPROFILE || process.env.HOME;
  if (profile) {
    return process.platform === "win32"
      ? path.join(profile, "AppData", "Local", "mf-win-a-test")
      : path.join(profile, ".local", "share", "mf-win-a-test");
  }
  return path.join(process.cwd(), ".mf-win-a-test");
}

export function formatTree(run) {
  return {
    run_id: run.run_id,
    run_dir: run.run_dir,
    evidence_dir: run.evidence_dir,
    broker_endpoint: run.broker?.endpoint ?? null,
    signer_url: run.signer?.url ?? null,
  };
}
