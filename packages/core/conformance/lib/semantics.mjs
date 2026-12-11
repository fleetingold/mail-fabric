// mf/0 semantic validation used by the P1 conformance harness. This validates
// structure and cross-field consistency; it does NOT perform Ed25519 signature
// verification (P2 behavior tier) and must not be used as a runtime guard.

import { SchemaValidator } from "./schema-validator.mjs";

const REALM_RE = /^[a-z][a-z0-9-]{2,31}$/;
const ROLE_RE = /^[a-z][a-z0-9-]{1,31}$/;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const UUID7_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SESSION_RE = /^session-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const DEVICE_RE = /^dev-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{22}$/;
const SIG_RE = /^[A-Za-z0-9_-]{86}$/;
const SAK_PUB_RE = /^[A-Za-z0-9_-]{43}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const CONTROL_RE = /[\u0000-\u001f\u007f]/;

const BODY_MAX = 65536;
const BODY_MAX_LAB = 1048576;
const HEADERS_MAX = 4096;
const EXT_MAX = 1024;
const ENVELOPE_MAX = 262144;

function fail(code, path, message) {
  return { valid: false, code, path, message };
}

function ok(extra = {}) {
  return { valid: true, ...extra };
}

function byteLength(value) {
  return Buffer.byteLength(JSON.stringify(value), "utf8");
}

function validateTimestampOrder(value) {
  const issued = Date.parse(value.issued_at);
  const expires = Date.parse(value.expires_at);
  if (!Number.isFinite(issued) || !Number.isFinite(expires)) {
    return fail("E_PROTO", "/issued_at", "invalid timestamp");
  }
  if (expires <= issued) {
    return fail("E_PROTO", "/expires_at", "expires_at must be after issued_at");
  }
  return null;
}

function decodeB64UrlJson(s) {
  if (!B64URL_RE.test(s)) return null;
  let buf;
  try {
    buf = Buffer.from(s, "base64url");
  } catch {
    return null;
  }
  if (buf.toString("base64url") !== s) return null;
  try {
    return JSON.parse(buf.toString("utf8"));
  } catch {
    return null;
  }
}

function b64UrlIsCanonical(s) {
  if (s.length === 0 || !B64URL_RE.test(s)) return false;
  try {
    const buf = Buffer.from(s, "base64url");
    return buf.toString("base64url") === s;
  } catch {
    return false;
  }
}

export function parseAddress(input) {
  if (typeof input !== "string" || input.length === 0 || input.length > 255) {
    return fail("E_PROTO", "", "address must be a non-empty string <=255 chars");
  }
  if (input !== input.normalize("NFC")) {
    return fail("E_PROTO", "", "address is not NFC-normalized");
  }
  if (CONTROL_RE.test(input) || /\s/.test(input)) {
    return fail("E_PROTO", "", "address contains whitespace or control characters");
  }
  if (input.includes("\\") || input.includes("%") || input.includes("?") || input.includes("#")) {
    return fail("E_PROTO", "", "address contains a forbidden character");
  }
  if (input.startsWith("mf://")) {
    const rest = input.slice(5);
    const parts = rest.split("/");
    if (parts.length !== 3) {
      return fail("E_PROTO", "", "realm address must have exactly realm/kind/name");
    }
    const [realm, kind, name] = parts;
    if (!REALM_RE.test(realm)) return fail("E_PROTO", "", "invalid realm");
    if (!["session", "role", "device"].includes(kind)) {
      return fail("E_PROTO", "", "invalid kind");
    }
    const nameCheck = validateName(kind, name);
    if (nameCheck) return nameCheck;
    return ok({ scope: "realm", realm, kind, name });
  }
  const m = /^(session|role|device):(.*)$/.exec(input);
  if (!m) return fail("E_PROTO", "", "unknown address form");
  const [, kind, name] = m;
  const nameCheck = validateName(kind, name);
  if (nameCheck) return nameCheck;
  return ok({ scope: "local", realm: null, kind, name });
}

function validateName(kind, name) {
  if (!name || name.length > 128) return fail("E_PROTO", "", "invalid name length");
  if (name.includes("..") || name.includes("/") || name.includes("\\")) {
    return fail("E_PROTO", "", "path traversal is not allowed");
  }
  if (kind === "role") {
    if (!ROLE_RE.test(name)) return fail("E_PROTO", "", "invalid role name");
  } else if (kind === "session") {
    if (!SESSION_RE.test(name)) return fail("E_PROTO", "", "invalid session reference");
  } else if (kind === "device") {
    if (!DEVICE_RE.test(name)) return fail("E_PROTO", "", "invalid device reference");
  } else {
    return fail("E_PROTO", "", "invalid kind");
  }
  return null;
}

export class SpecSemantics {
  constructor({ schemaDir, errors }) {
    this.schemaDir = schemaDir;
    this.validator = new SchemaValidator(schemaDir);
    this.errorCodes = new Map(errors.codes.map((e) => [e.code, e]));
    this.errorNums = new Map(errors.codes.map((e) => [e.num, e]));
  }

  #schemaFirst(schemaFile, value) {
    const result = this.validator.validate(schemaFile, value);
    if (!result.valid) {
      const first = result.errors[0];
      return fail("E_PROTO", first.path, `${first.keyword}: ${first.message}`);
    }
    return null;
  }

  validateEnvelope(value, options = {}) {
    const isReceipt = value && value.topic === "receipt";
    const schemaFile = isReceipt ? "receipt.v0.schema.json" : "envelope.v0.schema.json";
    const schemaFail = this.#schemaFirst(schemaFile, value);
    if (schemaFail) return schemaFail;

    const timeFail = validateTimestampOrder(value);
    if (timeFail) return timeFail;

    const from = value.from;
    const to = value.to;
    if (!REALM_RE.test(from.realm) || !REALM_RE.test(to.realm)) {
      return fail("E_PROTO", "/from/realm", "invalid realm");
    }

    if (from.kind === "session") {
      if (!SESSION_RE.test(from.id)) return fail("E_PROTO", "/from/id", "invalid session reference");
    } else if (from.kind === "device") {
      if (!DEVICE_RE.test(from.id)) return fail("E_PROTO", "/from/id", "invalid device reference");
    } else if (from.kind === "legacy") {
      if (!/^legacy:.+/.test(from.id) || CONTROL_RE.test(from.id)) {
        return fail("E_PROTO", "/from/id", "invalid legacy reference");
      }
      if (from.key_id !== "legacy-import") {
        return fail("E_PROTO", "/from/key_id", "legacy key_id must be legacy-import");
      }
    } else {
      return fail("E_PROTO", "/from/kind", "invalid from.kind");
    }

    if (to.kind === "session") {
      if (!SESSION_RE.test(to.id)) return fail("E_PROTO", "/to/id", "invalid session reference");
    } else if (to.kind === "device") {
      if (!DEVICE_RE.test(to.id)) return fail("E_PROTO", "/to/id", "invalid device reference");
    } else if (to.kind === "role") {
      if (!ROLE_RE.test(to.id)) return fail("E_PROTO", "/to/id", "invalid role reference");
    } else {
      return fail("E_PROTO", "/to/kind", "invalid to.kind");
    }

    if (value.sig.key_id !== from.key_id) {
      return fail("E_SIGNATURE", "/sig/key_id", "sig.key_id must equal from.key_id");
    }
    if (!SIG_RE.test(value.sig.value)) {
      return fail("E_PROTO", "/sig/value", "invalid signature encoding");
    }

    const cert = decodeB64UrlJson(value.cert.sak_cert);
    if (!cert) {
      return fail("E_SIGNATURE", "/cert/sak_cert", "SAK certificate is not base64url JSON");
    }
    const certSchema = this.validator.validate("sak-cert.v0.schema.json", cert);
    if (!certSchema.valid) {
      return fail("E_SIGNATURE", "/cert/sak_cert", "SAK certificate schema invalid");
    }
    if (cert.realm !== from.realm) {
      return fail("E_SIGNATURE", "/cert/sak_cert", "certificate realm does not match from.realm");
    }
    if (cert.subject.kind !== from.kind || cert.subject.id !== from.id) {
      return fail("E_SIGNATURE", "/cert/sak_cert", "certificate subject does not match from");
    }
    const issued = Date.parse(value.issued_at);
    if (issued < Date.parse(cert.valid_from) || issued > Date.parse(cert.valid_until)) {
      return fail("E_KEY_EXPIRED", "/cert/sak_cert", "certificate validity does not cover issued_at");
    }
    if (from.kind === "legacy") {
      if (!cert.capabilities.includes("import")) {
        return fail("E_SIGNATURE", "/cert/sak_cert", "legacy certificate lacks import capability");
      }
      if (value.headers?.classification !== "legacy") {
        return fail("E_PROTO", "/headers/classification", "legacy messages must be classified legacy");
      }
      if (to.realm !== from.realm) {
        return fail("E_POLICY", "/to/realm", "legacy messages must not cross realms");
      }
    } else {
      if (!cert.capabilities.includes("send")) {
        return fail("E_SIGNATURE", "/cert/sak_cert", "certificate lacks send capability");
      }
      if (value.headers?.classification === "legacy") {
        return fail("E_POLICY", "/headers/classification", "legacy classification is only for imported messages");
      }
    }

    if (isReceipt) {
      if (value.expect !== "none") {
        return fail("E_PROTO", "/expect", "receipts must not request an ack");
      }
      if (!UUID7_RE.test(value.reply_to ?? "")) {
        return fail("E_PROTO", "/reply_to", "receipt reply_to must be a UUIDv7");
      }
      if (value.headers.receipt_for !== value.reply_to) {
        return fail("E_PROTO", "/reply_to", "reply_to must equal headers.receipt_for");
      }
      if (!["session", "device"].includes(to.kind)) {
        return fail("E_PROTO", "/to/kind", "receipt target must be the original session or device");
      }
      if (value.headers.receipt_code !== null && value.headers.receipt_code !== undefined) {
        if (!this.errorCodes.has(value.headers.receipt_code)) {
          return fail("E_PROTO", "/headers/receipt_code", "unknown receipt_code");
        }
      }
      if (value.headers.wake === true && !["delivered", "failed"].includes(value.headers.receipt_state)) {
        return fail("E_PROTO", "/headers/wake", "wake is only valid on delivered/failed receipts");
      }
    }

    if (value.reply_to !== null && value.reply_to !== undefined && !UUID7_RE.test(value.reply_to)) {
      return fail("E_PROTO", "/reply_to", "reply_to must be a UUIDv7");
    }

    if (value.nonce.length !== 22 || !NONCE_RE.test(value.nonce)) {
      return fail("E_PROTO", "/nonce", "nonce must be 22 base64url chars");
    }
    if (!b64UrlIsCanonical(value.nonce)) {
      return fail("E_PROTO", "/nonce", "nonce is not canonical base64url");
    }

    const bodyMax = options.lab ? BODY_MAX_LAB : BODY_MAX;
    if (Buffer.byteLength(value.body, "utf8") > bodyMax) {
      return fail("E_TOO_LARGE", "/body", `body exceeds ${bodyMax} bytes`);
    }
    if (value.headers && byteLength(value.headers) > HEADERS_MAX) {
      return fail("E_TOO_LARGE", "/headers", `headers exceed ${HEADERS_MAX} bytes`);
    }
    if (value.ext && byteLength(value.ext) > EXT_MAX) {
      return fail("E_TOO_LARGE", "/ext", `ext exceeds ${EXT_MAX} bytes`);
    }
    if (byteLength(value) > ENVELOPE_MAX) {
      return fail("E_TOO_LARGE", "", `envelope exceeds ${ENVELOPE_MAX} bytes`);
    }

    return ok();
  }

  validateAck(value) {
    const schemaFail = this.#schemaFirst("ack.v0.schema.json", value);
    if (schemaFail) return schemaFail;

    const p = value.payload;
    if (p.state === "accepted" || p.state === "duplicate") {
      if (p.code !== null) {
        return fail("E_PROTO", "/payload/code", `${p.state} ack must have code=null`);
      }
    }
    if (p.state === "rejected") {
      if (p.code === null) {
        return fail("E_PROTO", "/payload/code", "rejected ack must carry an error code");
      }
      const entry = this.errorCodes.get(p.code);
      if (!entry) return fail("E_PROTO", "/payload/code", "unknown error code");
      if (entry.retryable) {
        return fail("E_PROTO", "/payload/code", "rejected ack must use a non-retryable code");
      }
    }
    if (p.code !== null && !this.errorCodes.has(p.code)) {
      return fail("E_PROTO", "/payload/code", "unknown error code");
    }
    return ok();
  }

  validateError(value) {
    const schemaFail = this.#schemaFirst("error.v0.schema.json", value);
    if (schemaFail) return schemaFail;

    const p = value.payload;
    const entry = this.errorCodes.get(p.code);
    if (!entry) return fail("E_PROTO", "/payload/code", "unknown error code");
    if (p.num !== entry.num) {
      return fail("E_PROTO", "/payload/num", `num must be ${entry.num} for ${entry.code}`);
    }
    if (p.retryable !== entry.retryable) {
      return fail("E_PROTO", "/payload/retryable", `retryable must be ${entry.retryable} for ${entry.code}`);
    }
    if (p.retry_after_ms !== null && p.retry_after_ms !== undefined && !entry.retryable) {
      return fail("E_PROTO", "/payload/retry_after_ms", "retry_after_ms is only valid for retryable errors");
    }
    return ok();
  }

  validateSakCert(value) {
    const schemaFail = this.#schemaFirst("sak-cert.v0.schema.json", value);
    if (schemaFail) return schemaFail;

    if (Date.parse(value.valid_until) <= Date.parse(value.valid_from)) {
      return fail("E_PROTO", "/valid_until", "valid_until must be after valid_from");
    }
    if (value.capabilities.length === 0) {
      return fail("E_PROTO", "/capabilities", "certificate must grant at least one capability");
    }
    if (value.subject.kind === "session" && !SESSION_RE.test(value.subject.id)) {
      return fail("E_PROTO", "/subject/id", "invalid session subject");
    }
    if (value.subject.kind === "device" && !DEVICE_RE.test(value.subject.id)) {
      return fail("E_PROTO", "/subject/id", "invalid device subject");
    }
    if (value.subject.kind === "legacy") {
      if (!/^legacy:.+/.test(value.subject.id)) {
        return fail("E_PROTO", "/subject/id", "invalid legacy subject");
      }
      if (!value.capabilities.includes("import")) {
        return fail("E_PROTO", "/capabilities", "legacy certificate requires import capability");
      }
    }
    if (value.subject.kind !== "legacy" && !value.capabilities.includes("send")) {
      return fail("E_PROTO", "/capabilities", "native certificate requires send capability");
    }
    return ok();
  }

  dedupKey(originRealm, msgId) {
    if (!REALM_RE.test(originRealm ?? "")) {
      return fail("E_PROTO", "", "invalid origin_realm");
    }
    if (!UUID7_RE.test(msgId ?? "")) {
      return fail("E_PROTO", "", "invalid msg_id");
    }
    return ok({ key: `${originRealm}:${msgId}` });
  }

  decideDuplicate(first, second) {
    const a = this.dedupKey(first.origin_realm, first.msg_id);
    if (!a.valid) return a;
    const b = this.dedupKey(second.origin_realm, second.msg_id);
    if (!b.valid) return b;
    return ok({ decision: a.key === b.key ? "duplicate" : "distinct", key: a.key });
  }
}
