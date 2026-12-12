// L2 behavior slice: Ed25519 envelope signature verification, durable dedup and a
// durable spool. This is a P2 conformance extension, not the production local API.
// It never reads mailbox/role/credential data; the state directory comes from
// MF_L2_STATE_DIR and is test-only.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { canonicalizeBytes } from "./jcs.mjs";
import { l2TransportInfo } from "./transport/status.mjs";

const SIGNED_FIELDS = [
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
  // policy/1 additive capability: the declared top-level policy is inside the
  // signed set when present. An envelope without `policy` canonicalizes exactly
  // as before, so frozen v0 vectors are unchanged.
  "policy",
];

function proto(message) {
  const err = new Error(message);
  err.code = "E_PROTO";
  return err;
}

function internal(message) {
  const err = new Error(message);
  err.code = "E_INTERNAL";
  return err;
}

function stateDir() {
  const dir = process.env.MF_L2_STATE_DIR;
  if (!dir || typeof dir !== "string") throw proto("MF_L2_STATE_DIR is required for L2 state");
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

function writeJsonAtomic(file, value) {
  const tmp = `${file}.${process.pid}.tmp`;
  const fd = fs.openSync(tmp, "w");
  try {
    fs.writeFileSync(fd, JSON.stringify(value), "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.renameSync(tmp, file);
}

function decodeBase64Url(value, expectedBytes, label) {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw proto(`${label} must be unpadded base64url`);
  }
  const bytes = Buffer.from(value, "base64url");
  if (bytes.length !== expectedBytes) {
    throw proto(`${label} must decode to ${expectedBytes} bytes, got ${bytes.length}`);
  }
  return bytes;
}

export function verifyEnvelope(envelope, publicKeyB64) {
  if (!envelope || typeof envelope !== "object" || Array.isArray(envelope)) {
    throw proto("payload.envelope must be an object");
  }
  const sig = envelope.sig;
  if (!sig || typeof sig !== "object" || Array.isArray(sig)) {
    throw proto("payload.envelope.sig must be an object");
  }
  if (sig.alg !== "Ed25519") throw proto("sig.alg must be Ed25519");
  const signature = decodeBase64Url(sig.value, 64, "sig.value");
  const publicKey = decodeBase64Url(publicKeyB64, 32, "public_key");

  const signed = {};
  for (const field of SIGNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(envelope, field)) signed[field] = envelope[field];
  }
  let message;
  try {
    message = canonicalizeBytes(signed);
  } catch (err) {
    return { valid: false, code: "E_SIGNATURE", message: `canonicalization failed: ${err.message}` };
  }

  let key;
  try {
    key = crypto.createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: publicKey.toString("base64url") },
      format: "jwk",
    });
  } catch {
    throw proto("public_key is not a valid Ed25519 key");
  }
  let ok = false;
  try {
    ok = crypto.verify(null, message, key, signature);
  } catch {
    ok = false;
  }
  return ok
    ? { valid: true }
    : { valid: false, code: "E_SIGNATURE", message: "signature verification failed" };
}

export function dedupCheck(originRealm, msgId) {
  if (typeof originRealm !== "string" || originRealm.length === 0) {
    throw proto("payload.origin_realm must be a non-empty string");
  }
  if (typeof msgId !== "string" || msgId.length === 0) {
    throw proto("payload.msg_id must be a non-empty string");
  }
  const dir = stateDir();
  const file = path.join(dir, "dedup.json");
  let keys = [];
  if (fs.existsSync(file)) {
    try {
      const doc = JSON.parse(fs.readFileSync(file, "utf8"));
      if (!Array.isArray(doc.keys) || !doc.keys.every((k) => typeof k === "string")) {
        throw new Error("invalid dedup state");
      }
      keys = doc.keys;
    } catch (err) {
      throw internal(`dedup state is corrupt: ${err.message}`);
    }
  }
  const key = `${originRealm}:${msgId}`;
  if (keys.includes(key)) return { duplicate: true };
  keys.push(key);
  writeJsonAtomic(file, { keys });
  return { duplicate: false };
}

export function spoolAppend(item) {
  if (!item || typeof item !== "object" || Array.isArray(item)) {
    throw proto("payload.item must be an object");
  }
  const dir = stateDir();
  const file = path.join(dir, "spool.jsonl");
  const line = `${JSON.stringify(item)}\n`;
  const fd = fs.openSync(file, "a");
  try {
    fs.writeFileSync(fd, line, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  return { ok: true, bytes: Buffer.byteLength(line, "utf8") };
}

export function spoolList() {
  const dir = stateDir();
  const file = path.join(dir, "spool.jsonl");
  if (!fs.existsSync(file)) return { items: [] };
  const text = fs.readFileSync(file, "utf8");
  const lines = text.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const items = [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i] === "") continue;
    try {
      items.push(JSON.parse(lines[i]));
    } catch (err) {
      throw internal(`spool line ${i + 1} is corrupt: ${err.message}`);
    }
  }
  return { items };
}

export function transportInfo() {
  return l2TransportInfo();
}
