// TLS material and trust helpers for the WSS/TLS transport slice.
//
// Semantics shared with the Go implementation (docs/transport-v0.md §13):
//   - the server presents a leaf certificate; the client verifies it against a
//     caller-pinned CA file (`--tls-ca`), never the system trust store;
//   - the certificate host must match the endpoint host (127.0.0.1, IP SAN) or
//     an explicit `--tls-server-name`;
//   - mTLS is opt-in: `--tls-client-ca` makes a verified client certificate
//     mandatory (chain pinned to that CA, currently valid), and a client
//     presents `--tls-client-cert`/`--tls-client-key`; without a client CA the
//     envelope certificate/SAK chain remains the only client identity proof;
//   - TLS 1.2 is the floor; negotiated protocol and cipher are reported, not
//     assumed.

import crypto from "node:crypto";
import fs from "node:fs";
import tls from "node:tls";

export class TlsMaterialError extends Error {
  constructor(message, code = "E_TLS") {
    super(message);
    this.name = "TlsMaterialError";
    this.code = code;
  }
}

function readPem(file, label) {
  if (typeof file !== "string" || file.length === 0) {
    throw new TlsMaterialError(`${label} file is required`, "E_TLS_CONFIG");
  }
  let text;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw new TlsMaterialError(`cannot read ${label} file ${file}: ${err.message}`, "E_TLS_CONFIG");
  }
  if (!/-----BEGIN [A-Z ]+-----/.test(text)) {
    throw new TlsMaterialError(`${label} file does not contain PEM data: ${file}`, "E_TLS_CONFIG");
  }
  return text;
}

// The certificate/key pair. `tls.createSecureContext` accepts both, but a
// mismatched pair can fail only at the first handshake; compare the SPKI up
// front so a broken configuration is rejected at startup.
function loadKeyMaterial({ certFile, keyFile, label }) {
  const certPem = readPem(certFile, `${label} certificate`);
  const keyPem = readPem(keyFile, `${label} private key`);
  let parsed;
  let keyObject;
  try {
    parsed = new crypto.X509Certificate(certPem);
  } catch (err) {
    throw new TlsMaterialError(`${label} certificate is not a valid X.509 certificate: ${err.message}`, "E_TLS_CONFIG");
  }
  try {
    keyObject = crypto.createPrivateKey(keyPem);
  } catch (err) {
    throw new TlsMaterialError(`${label} private key is not a valid PEM private key: ${err.message}`, "E_TLS_CONFIG");
  }
  let derivedPublic;
  try {
    derivedPublic = crypto.createPublicKey(keyObject).export({ type: "spki", format: "der" });
  } catch (err) {
    throw new TlsMaterialError(`${label} private key cannot be used: ${err.message}`, "E_TLS_CONFIG");
  }
  const certPublic = parsed.publicKey.export({ type: "spki", format: "der" });
  if (!derivedPublic.equals(certPublic)) {
    throw new TlsMaterialError(`${label} private key does not match the certificate public key`, "E_TLS_CONFIG");
  }
  const fingerprint = `SHA256:${crypto.createHash("sha256").update(parsed.raw).digest("hex")}`;
  const commonNameOf = (subject) => subject.match(/(?:^|\n)CN=([^\n]+)/)?.[1] ?? null;
  const san = (parsed.subjectAltName ?? "")
    .split(/,\s*/)
    .filter(Boolean)
    .map((entry) => entry.replace(/^IP Address:/, "IP:").replace(/^IP:/, "IP:"))
    .map((entry) => entry.replace(/^DNS:/, "DNS:"));
  return {
    key: keyPem,
    cert: certPem,
    fingerprint,
    subject: parsed.subject,
    issuer: parsed.issuer,
    subjectCn: commonNameOf(parsed.subject),
    issuerCn: commonNameOf(parsed.issuer),
    san,
    validFrom: parsed.validFrom,
    validTo: parsed.validTo,
    validFromIso: new Date(parsed.validFrom).toISOString(),
    validToIso: new Date(parsed.validTo).toISOString(),
    minVersion: "TLSv1.2",
  };
}

export function loadServerMaterial({ certFile, keyFile } = {}) {
  return loadKeyMaterial({ certFile, keyFile, label: "TLS" });
}

// A client certificate pair for mTLS. Both files are required together; a
// single missing half is a configuration error, never a silent downgrade.
export function loadClientMaterial({ certFile, keyFile } = {}) {
  if ((certFile === null || certFile === undefined) !== (keyFile === null || keyFile === undefined)) {
    throw new TlsMaterialError(
      "mTLS requires both --tls-client-cert <pem> and --tls-client-key <pem>",
      "E_TLS_CONFIG"
    );
  }
  return loadKeyMaterial({ certFile, keyFile, label: "TLS client" });
}

export function serverTlsOptions(material, { clientCa = null } = {}) {
  const options = {
    key: material.key,
    cert: material.cert,
    minVersion: material.minVersion,
  };
  if (clientCa === null) {
    // No mTLS: the envelope certificate/SAK chain remains the identity proof.
    options.requestCert = false;
    options.rejectUnauthorized = false;
    return options;
  }
  // mTLS: a client certificate is mandatory and must chain to the pinned
  // client CA. Node/OpenSSL verifies it during the handshake, before any mf
  // frame is admitted.
  options.ca = clientCa.pem;
  options.requestCert = true;
  options.rejectUnauthorized = true;
  return options;
}

// A pinned trust anchor. Only the supplied CA is trusted; `ca` replaces, never
// augments, Node's default root store.
export function loadCaFile(caFile, label = "TLS CA") {
  const pem = readPem(caFile, label);
  const certs = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) ?? [];
  if (certs.length === 0) {
    throw new TlsMaterialError(`${label} file has no CERTIFICATE block: ${caFile}`, "E_TLS_CONFIG");
  }
  for (const cert of certs) {
    try {
      // eslint-disable-next-line no-new
      new crypto.X509Certificate(cert);
    } catch (err) {
      throw new TlsMaterialError(`${label} file contains an invalid certificate: ${err.message}`, "E_TLS_CONFIG");
    }
  }
  return { pem, count: certs.length };
}

export function clientTlsOptions({ caFile, serverName = null, host = "127.0.0.1", clientCertFile = null, clientKeyFile = null } = {}) {
  const ca = loadCaFile(caFile);
  const options = {
    ca: ca.pem,
    minVersion: "TLSv1.2",
    rejectUnauthorized: true,
    // Node checks the identity of `servername` when present, otherwise `host`.
    // Do not set `servername` to an IP for SNI (RFC 6066): the IP SAN check uses
    // `host` and works without an SNI override.
    ...(serverName ? { servername: serverName } : {}),
  };
  let clientIdentity = null;
  if (clientCertFile !== null || clientKeyFile !== null) {
    const material = loadClientMaterial({ certFile: clientCertFile, keyFile: clientKeyFile });
    options.cert = material.cert;
    options.key = material.key;
    clientIdentity = {
      client_cert_subject_cn: material.subjectCn,
      client_cert_issuer_cn: material.issuerCn,
      client_cert_fingerprint: material.fingerprint,
    };
  }
  return { options, caCount: ca.count, verifyHost: serverName ?? host, clientIdentity };
}

export function tlsInfoOf(socket) {
  if (!socket || socket.encrypted !== true) return { active: false };
  const cipher = typeof socket.getCipher === "function" ? socket.getCipher() : null;
  const peer = typeof socket.getPeerCertificate === "function" ? socket.getPeerCertificate() : null;
  return {
    active: true,
    protocol: typeof socket.getProtocol === "function" ? socket.getProtocol() : null,
    cipher: cipher?.name ?? null,
    authorized: socket.authorized === true,
    peer_cert_present: Boolean(peer && peer.raw),
    peer_fingerprint:
      peer && peer.raw ? `SHA256:${crypto.createHash("sha256").update(peer.raw).digest("hex")}` : null,
    peer_subject_cn: peer?.subject?.CN ?? null,
  };
}

export function serverTlsInfo(material, { clientCaCount = 0 } = {}) {
  return {
    active: true,
    min_version: material.minVersion,
    cert_fingerprint: material.fingerprint,
    cert_subject_cn: material.subjectCn,
    cert_issuer_cn: material.issuerCn,
    cert_san: material.san,
    cert_valid_from: material.validFromIso,
    cert_valid_to: material.validToIso,
    client_cert_required: clientCaCount > 0,
    client_ca_count: clientCaCount,
  };
}

// Used by endpoint parsing to fail closed on unknown schemes without importing
// the tls module at parser level.
export const MIN_TLS_VERSION = "TLSv1.2";
export { tls };
