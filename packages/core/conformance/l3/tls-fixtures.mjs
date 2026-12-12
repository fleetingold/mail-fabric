// Test-only X.509 fixtures for the WSS/TLS transport slice.
//
// A real CA certificate plus a leaf certificate is generated in memory with
// Node's crypto module (no openssl, no private key written to the repository).
// The CA PEM doubles as the client trust anchor (`--tls-ca`); the leaf PEM/key
// pair is supplied to the server (`--tls-cert` / `--tls-key`). Certificates are
// valid for 127.0.0.1 (IP SAN) and localhost (DNS SAN) by default.
//
// This module is deliberately self-contained ENCODER code, not a crypto
// provider: ECDSA P-256 keys and signatures come from node:crypto.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const OID = {
  commonName: "2.5.4.3",
  organization: "2.5.4.10",
  ecPublicKey: "1.2.840.10045.2.1",
  prime256v1: "1.2.840.10045.3.1.7",
  ecdsaWithSha256: "1.2.840.10045.4.3.2",
  basicConstraints: "2.5.29.19",
  keyUsage: "2.5.29.15",
  extKeyUsage: "2.5.29.37",
  subjectAltName: "2.5.29.17",
  serverAuth: "1.3.6.1.5.5.7.3.1",
  clientAuth: "1.3.6.1.5.5.7.3.2",
};

function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const bytes = [];
  for (let value = length; value > 0; value >>= 8) bytes.unshift(value & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, content) {
  const body = Buffer.isBuffer(content) ? content : Buffer.from(content);
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

function seq(...items) {
  return tlv(0x30, Buffer.concat(items.map((item) => (Buffer.isBuffer(item) ? item : Buffer.from(item)))));
}

function setOf(...items) {
  return tlv(0x31, Buffer.concat(items));
}

function integer(value) {
  let bytes = Buffer.isBuffer(value) ? value : Buffer.from([value]);
  while (bytes.length > 1 && bytes[0] === 0x00) bytes = bytes.subarray(1);
  if (bytes[0] & 0x80) bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
  return tlv(0x02, bytes);
}

function encodeOid(value) {
  const parts = value.split(".").map(Number);
  const bytes = [40 * parts[0] + parts[1]];
  for (const part of parts.slice(2)) {
    const encoded = [];
    let current = part;
    do {
      encoded.unshift(current & 0x7f);
      current >>= 7;
    } while (current > 0);
    for (let i = 0; i < encoded.length - 1; i++) encoded[i] |= 0x80;
    bytes.push(...encoded);
  }
  return tlv(0x06, Buffer.from(bytes));
}

function utf8(value) {
  return tlv(0x0c, Buffer.from(value, "utf8"));
}

function boolean(value) {
  return tlv(0x01, Buffer.from([value ? 0xff : 0x00]));
}

function bitString(value) {
  return tlv(0x03, Buffer.concat([Buffer.from([0x00]), value]));
}

function octetString(value) {
  return tlv(0x04, value);
}

function explicit(tag, content) {
  return tlv(0xa0 + tag, content);
}

function utcTime(date) {
  const pad = (value) => String(value).padStart(2, "0");
  const year = date.getUTCFullYear();
  if (year >= 1950 && year < 2050) {
    return tlv(
      0x17,
      Buffer.from(
        `${pad(year % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
          `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`,
        "ascii"
      )
    );
  }
  return tlv(
    0x18,
    Buffer.from(
      `${year}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}` +
        `${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`,
      "ascii"
    )
  );
}

function name(commonName, organization = "mail-fabric test") {
  return seq(
    setOf(seq(encodeOid(OID.organization), utf8(organization))),
    setOf(seq(encodeOid(OID.commonName), utf8(commonName)))
  );
}

function publicKeyDer(keyObject) {
  return keyObject.export({ type: "spki", format: "der" });
}

function signatureAlgorithm() {
  return seq(encodeOid(OID.ecdsaWithSha256));
}

function subjectAltName(entries) {
  const names = [];
  for (const entry of entries) {
    const [kind, value] = entry.split(":", 2);
    if (kind.toUpperCase() === "DNS") names.push(tlv(0x82, Buffer.from(value, "ascii")));
    else if (kind.toUpperCase() === "IP") {
      const parts = value.split(".").map(Number);
      if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
        throw new Error(`invalid IP SAN: ${value}`);
      }
      names.push(tlv(0x87, Buffer.from(parts)));
    } else {
      throw new Error(`unsupported SAN kind: ${entry}`);
    }
  }
  return seq(...names);
}

function extension(oid, critical, value) {
  return critical ? seq(encodeOid(oid), boolean(true), octetString(value)) : seq(encodeOid(oid), octetString(value));
}

function buildCertificate({
  subjectCn,
  issuerCn,
  subjectKey,
  signerKey,
  isCa,
  san = null,
  notBefore,
  notAfter,
  serial = null,
  extKeyUsage = ["serverAuth"],
}) {
  const serialBytes = serial ?? crypto.randomBytes(16);
  const serialValue = Buffer.from(serialBytes);
  serialValue[0] &= 0x7f;
  if (serialValue.every((byte) => byte === 0)) serialValue[0] = 1;

  const extensions = [];
  if (isCa) {
    extensions.push(extension(OID.basicConstraints, true, seq(boolean(true))));
    extensions.push(extension(OID.keyUsage, true, tlv(0x03, Buffer.from([0x01, 0x06]))));
  } else {
    extensions.push(extension(OID.basicConstraints, true, seq()));
    extensions.push(extension(OID.keyUsage, true, tlv(0x03, Buffer.from([0x07, 0x80]))));
    extensions.push(extension(OID.extKeyUsage, false, seq(...extKeyUsage.map((usage) => encodeOid(OID[usage])))));
    if (san && san.length > 0) extensions.push(extension(OID.subjectAltName, false, subjectAltName(san)));
  }

  const tbs = seq(
    explicit(0, integer(Buffer.from([2]))),
    integer(serialValue),
    signatureAlgorithm(),
    name(issuerCn),
    seq(utcTime(notBefore), utcTime(notAfter)),
    name(subjectCn),
    publicKeyDer(subjectKey),
    explicit(3, seq(...extensions))
  );
  const signature = crypto.sign("sha256", tbs, signerKey);
  return seq(tbs, signatureAlgorithm(), bitString(signature));
}

function pemOf(der, label) {
  const body = der
    .toString("base64")
    .match(/.{1,64}/g)
    .join("\n");
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

function keyPem(privateKey) {
  return privateKey.export({ type: "pkcs8", format: "pem" });
}

export function makeTestCa({ commonName = "mf-test-ca", notBefore, notAfter } = {}) {
  const now = Date.now();
  const from = notBefore ?? new Date(now - 60 * 60 * 1000);
  const until = notAfter ?? new Date(now + 30 * 24 * 60 * 60 * 1000);
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const der = buildCertificate({
    subjectCn: commonName,
    issuerCn: commonName,
    subjectKey: pair.publicKey,
    signerKey: pair.privateKey,
    isCa: true,
    notBefore: from,
    notAfter: until,
  });
  return {
    commonName,
    key: pair.privateKey,
    keyPem: keyPem(pair.privateKey),
    certDer: der,
    certPem: pemOf(der, "CERTIFICATE"),
    notBefore: from,
    notAfter: until,
  };
}

function issueLeaf(ca, { commonName, extKeyUsage, san = null, notBefore, notAfter, serial = null }) {
  const now = Date.now();
  const pair = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
  const selfSigned = ca === null;
  const der = buildCertificate({
    subjectCn: commonName,
    issuerCn: selfSigned ? commonName : ca.commonName,
    subjectKey: pair.publicKey,
    signerKey: selfSigned ? pair.privateKey : ca.key,
    isCa: false,
    san,
    serial,
    extKeyUsage,
    notBefore: notBefore ?? new Date(now - 60 * 60 * 1000),
    notAfter: notAfter ?? new Date(now + 30 * 24 * 60 * 60 * 1000),
  });
  return {
    commonName,
    key: pair.privateKey,
    keyPem: keyPem(pair.privateKey),
    certDer: der,
    certPem: pemOf(der, "CERTIFICATE"),
    san,
    selfSigned,
  };
}

export function issueServerCert(
  ca,
  {
    commonName = "127.0.0.1",
    san = ["IP:127.0.0.1", "DNS:localhost"],
    notBefore,
    notAfter,
    serial = null,
  } = {}
) {
  return issueLeaf(ca, { commonName, extKeyUsage: ["serverAuth"], san, notBefore, notAfter, serial });
}

// A client certificate for mTLS, signed by the given client CA. Pass
// `ca: null` to issue a self-signed client certificate (an untrusted identity).
export function issueClientCert(
  ca,
  { commonName = "mf-test-client", notBefore, notAfter, serial = null } = {}
) {
  return issueLeaf(ca, { commonName, extKeyUsage: ["clientAuth"], notBefore, notAfter, serial });
}

// Write a client certificate/key pair into dir. `ca` selects the issuer; a null
// CA creates a self-signed client certificate.
export function writeClientMaterial(dir, { ca, client = null, prefix = "client" } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const leaf = client ?? issueClientCert(ca);
  const files = {
    certFile: path.join(dir, `${prefix}.pem`),
    keyFile: path.join(dir, `${prefix}.key.pem`),
  };
  fs.writeFileSync(files.certFile, leaf.certPem, "utf8");
  fs.writeFileSync(files.keyFile, leaf.keyPem, "utf8");
  return { ...files, leaf };
}

// Write a CA and leaf pair into dir. Returns file paths plus parsed facts.
export function writeTlsMaterial(dir, { ca = makeTestCa(), server = null, prefix = "tls" } = {}) {
  fs.mkdirSync(dir, { recursive: true });
  const leaf = server ?? issueServerCert(ca);
  const files = {
    caFile: path.join(dir, `${prefix}-ca.pem`),
    certFile: path.join(dir, `${prefix}-server.pem`),
    keyFile: path.join(dir, `${prefix}-server.key.pem`),
  };
  fs.writeFileSync(files.caFile, ca.certPem, "utf8");
  fs.writeFileSync(files.certFile, leaf.certPem, "utf8");
  fs.writeFileSync(files.keyFile, leaf.keyPem, "utf8");
  const parsed = new crypto.X509Certificate(leaf.certPem);
  return {
    ...files,
    ca,
    leaf,
    fingerprint: `SHA256:${crypto.createHash("sha256").update(leaf.certDer).digest("hex")}`,
    subject: parsed.subject,
    issuer: parsed.issuer,
    validFrom: parsed.validFrom,
    validTo: parsed.validTo,
  };
}
