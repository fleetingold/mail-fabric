#!/usr/bin/env node
// Generate the deterministic P1 conformance vectors. All values are synthetic:
// no real keys, no real message bodies, no mailbox or credential data.
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const vectorDir = path.join(root, "spec", "vectors");
fs.mkdirSync(vectorDir, { recursive: true });

const b64u = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
const pad = (ch, n) => ch.repeat(n);
const UUID7 = "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const UUID7B = "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const SESSION_A = `session-${UUID7}`;
const SESSION_B = `session-${UUID7B}`;
const DEVICE_A = `dev-${UUID7}`;
const NONCE_A = "A".repeat(22);
const NONCE_B = "B".repeat(21) + "Q";
const SIG_A = "B".repeat(86);
const SIG_B = "C".repeat(86);
const PUB_A = "A".repeat(43);
const FINGERPRINT_A = `SHA256:${"c".repeat(64)}`;

function cert(realm, subject, capabilities) {
  return {
    v: 0,
    type: "sak-cert",
    realm,
    subject,
    sak_pub: PUB_A,
    capabilities,
    valid_from: "2026-12-01T00:00:00.000Z",
    valid_until: "2027-03-01T00:00:00.000Z",
    rik_key_id: `rik-${realm}-20261211`,
    sig: { alg: "Ed25519", key_id: `rik-${realm}-20261211`, value: pad("B", 86) },
  };
}

const winCert = cert("win-a", { kind: "session", id: SESSION_A }, ["send", "receive"]);
const wslCert = cert("wsl-b", { kind: "session", id: SESSION_B }, ["send", "receive"]);
const legacyCert = cert("win-a", { kind: "legacy", id: "legacy:v1-session-abc" }, ["import"]);
const winCertB64 = b64u(winCert);
const wslCertB64 = b64u(wslCert);
const legacyCertB64 = b64u(legacyCert);

function envelopeBase() {
  return {
    v: 0,
    id: UUID7,
    issued_at: "2026-12-11T04:00:00.000Z",
    expires_at: "2026-12-18T04:00:00.000Z",
    from: {
      realm: "win-a",
      kind: "session",
      id: SESSION_A,
      key_id: "sak-win-a-session-0193f1a2-20261211",
    },
    to: { realm: "wsl-b", kind: "role", id: "ops" },
    topic: "task",
    body: "anchor: docs/plan/x.md; commit abc1234",
    body_type: "text/markdown",
    reply_to: null,
    expect: "ack",
    seq: 1,
    nonce: NONCE_A,
    headers: { classification: "internal" },
    ext: {},
    sig: {
      alg: "Ed25519",
      key_id: "sak-win-a-session-0193f1a2-20261211",
      value: SIG_A,
    },
    cert: { sak_cert: winCertB64, rik_fingerprint: FINGERPRINT_A },
  };
}

function receiptBase() {
  return {
    ...envelopeBase(),
    id: UUID7B,
    issued_at: "2026-12-11T04:05:00.000Z",
    expires_at: "2026-12-12T04:05:00.000Z",
    from: {
      realm: "wsl-b",
      kind: "session",
      id: SESSION_B,
      key_id: "sak-wsl-b-session-0193f1a2-20261211",
    },
    to: { realm: "win-a", kind: "session", id: SESSION_A },
    topic: "receipt",
    body: "",
    body_type: "text/plain",
    reply_to: UUID7,
    expect: "none",
    seq: 2,
    nonce: NONCE_B,
    headers: {
      receipt_for: UUID7,
      receipt_state: "consumed",
      receipt_code: null,
      wake: false,
    },
    sig: {
      alg: "Ed25519",
      key_id: "sak-wsl-b-session-0193f1a2-20261211",
      value: SIG_B,
    },
    cert: { sak_cert: wslCertB64, rik_fingerprint: FINGERPRINT_A },
  };
}

function legacyBase() {
  return {
    ...envelopeBase(),
    from: {
      realm: "win-a",
      kind: "legacy",
      id: "legacy:v1-session-abc",
      key_id: "legacy-import",
    },
    to: { realm: "win-a", kind: "role", id: "main" },
    topic: "info",
    body: "legacy v1 body (synthetic)",
    body_type: "text/plain",
    expect: "none",
    nonce: NONCE_B,
    headers: { classification: "legacy" },
    sig: { alg: "Ed25519", key_id: "legacy-import", value: SIG_A },
    cert: { sak_cert: legacyCertB64, rik_fingerprint: FINGERPRINT_A },
  };
}

const clone = (v) => structuredClone(v);

const envelopeCases = [];
const valid = (name, value) => envelopeCases.push({ name, expect: { valid: true }, value });
const invalid = (name, value, code = "E_PROTO", atPath = null) =>
  envelopeCases.push({ name, expect: { valid: false, code, path: atPath }, value });

valid("valid-minimal", envelopeBase());
valid("valid-receipt-consumed", receiptBase());
valid("valid-legacy-import", legacyBase());

{
  const v = envelopeBase();
  v.unknown_top_level = { forward: true };
  valid("valid-unknown-top-level-ignored", v);
}
{
  const v = envelopeBase();
  v.headers["x-trace"] = "abc";
  valid("valid-x-header", v);
}
{
  const v = envelopeBase();
  v.headers.attachments = [
    { name: "report.md", uri: "https://example.invalid/report.md", sha256: "d".repeat(64), size: 1234 },
  ];
  valid("valid-attachment-reference", v);
}

{
  const v = envelopeBase();
  delete v.sig;
  invalid("invalid-missing-sig", v, "E_PROTO", "/sig");
}
{
  const v = envelopeBase();
  v.sig.alg = "none";
  invalid("invalid-sig-alg-none", v, "E_PROTO", "/sig/alg");
}
{
  const v = envelopeBase();
  v.sig.key_id = "sak-other";
  invalid("invalid-sig-key-id-mismatch", v, "E_SIGNATURE", "/sig/key_id");
}
{
  const v = envelopeBase();
  v.from.kind = "broker";
  invalid("invalid-from-kind", v, "E_PROTO", "/from/kind");
}
{
  const v = envelopeBase();
  v.to.id = "Ops";
  invalid("invalid-to-role-uppercase", v, "E_PROTO", "/to/id");
}
{
  const v = envelopeBase();
  v.topic = "custom";
  invalid("invalid-topic", v, "E_PROTO", "/topic");
}
{
  const v = envelopeBase();
  v.body_type = "text/html";
  invalid("invalid-body-type", v, "E_PROTO", "/body_type");
}
{
  const v = envelopeBase();
  v.headers.foo = "bar";
  invalid("invalid-unknown-header", v, "E_PROTO", "/headers/foo");
}
{
  const v = envelopeBase();
  v.expires_at = "2026-12-10T04:00:00.000Z";
  invalid("invalid-expires-before-issued", v, "E_PROTO", "/expires_at");
}
{
  const v = envelopeBase();
  v.nonce = "AAAA";
  invalid("invalid-nonce-length", v, "E_PROTO", "/nonce");
}
{
  const v = envelopeBase();
  v.seq = -1;
  invalid("invalid-seq-negative", v, "E_PROTO", "/seq");
}
{
  const v = envelopeBase();
  v.id = "0193f1a2-7c4d-4e8f-9a01-2b3c4d5e6f70";
  invalid("invalid-id-not-uuidv7", v, "E_PROTO", "/id");
}
{
  const v = envelopeBase();
  delete v.cert;
  invalid("invalid-missing-cert", v, "E_PROTO", "/cert");
}
{
  const v = envelopeBase();
  v.from.id = "session-not-a-uuid";
  invalid("invalid-from-id", v, "E_PROTO", "/from/id");
}
{
  const v = envelopeBase();
  v.to.kind = "legacy";
  invalid("invalid-to-kind-legacy", v, "E_PROTO", "/to/kind");
}
{
  const v = legacyBase();
  v.to.realm = "wsl-b";
  invalid("invalid-legacy-cross-realm", v, "E_POLICY", "/to/realm");
}
{
  const v = legacyBase();
  v.headers.classification = "internal";
  invalid("invalid-legacy-classification", v, "E_PROTO", "/headers/classification");
}
{
  const v = envelopeBase();
  v.headers.classification = "legacy";
  invalid("invalid-legacy-trust-on-native", v, "E_POLICY", "/headers/classification");
}
{
  const v = envelopeBase();
  v.headers.attachments = [
    { name: "x", uri: "file:///etc/passwd", sha256: "d".repeat(64), size: 1 },
  ];
  invalid("invalid-attachment-uri", v, "E_PROTO", "/headers/attachments/0/uri");
}
{
  const v = receiptBase();
  delete v.headers.receipt_state;
  invalid("invalid-receipt-missing-state", v, "E_PROTO", "/headers/receipt_state");
}
{
  const v = receiptBase();
  v.headers.wake = true;
  invalid("invalid-receipt-wake-on-consumed", v, "E_PROTO", "/headers/wake");
}
{
  const v = receiptBase();
  v.reply_to = UUID7B;
  invalid("invalid-receipt-reply-to-mismatch", v, "E_PROTO", "/reply_to");
}
{
  const v = receiptBase();
  v.headers.receipt_state = "delivered";
  v.headers.wake = true;
  valid("valid-receipt-delivered-woke-false-value-ignored", v);
}

const ackBase = (state = "accepted", code = null) => ({
  type: "ack",
  v: 0,
  id: `frame-${UUID7}`,
  ts: "2026-12-11T04:00:02.000Z",
  stream_id: 0,
  payload: {
    ack_for: UUID7,
    state,
    code,
    detail: null,
    at: "2026-12-11T04:00:02.000Z",
    by: { realm: "wsl-b", broker: "broker-wsl-b" },
  },
});

const ackCases = [
  { name: "valid-accepted", expect: { valid: true }, value: ackBase() },
  { name: "valid-duplicate", expect: { valid: true }, value: ackBase("duplicate") },
  { name: "valid-rejected", expect: { valid: true }, value: ackBase("rejected", "E_POLICY") },
];
{
  const v = ackBase();
  v.payload.state = "ok";
  ackCases.push({ name: "invalid-state", expect: { valid: false, code: "E_PROTO", path: "/payload/state" }, value: v });
}
{
  const v = ackBase();
  v.payload.code = "E_POLICY";
  ackCases.push({
    name: "invalid-accepted-with-code",
    expect: { valid: false, code: "E_PROTO", path: "/payload/code" },
    value: v,
  });
}
{
  const v = ackBase("rejected", null);
  ackCases.push({
    name: "invalid-rejected-without-code",
    expect: { valid: false, code: "E_PROTO", path: "/payload/code" },
    value: v,
  });
}
{
  const v = ackBase();
  v.payload.ack_for = "0193f1a2-7c4d-4e8f-9a01-2b3c4d5e6f70";
  ackCases.push({
    name: "invalid-ack-for-not-uuidv7",
    expect: { valid: false, code: "E_PROTO", path: "/payload/ack_for" },
    value: v,
  });
}
{
  const v = ackBase();
  v.payload.by.realm = "WSL-B";
  ackCases.push({
    name: "invalid-by-realm",
    expect: { valid: false, code: "E_PROTO", path: "/payload/by/realm" },
    value: v,
  });
}
{
  const v = ackBase();
  delete v.payload;
  ackCases.push({
    name: "invalid-missing-payload",
    expect: { valid: false, code: "E_PROTO", path: "/payload" },
    value: v,
  });
}

const errorBase = (code, num, retryable) => ({
  type: "error",
  v: 0,
  ts: "2026-12-11T04:00:03.000Z",
  payload: {
    code,
    num,
    message: "synthetic error",
    retryable,
    retry_after_ms: null,
    detail: null,
    connection_id: null,
  },
});

const errorCases = [
  { name: "valid-realm-denied", expect: { valid: true }, value: errorBase("E_REALM_DENIED", 2002, false) },
  {
    name: "valid-rate-limit",
    expect: { valid: true },
    value: { ...errorBase("E_RATE_LIMIT", 3002, true), payload: { ...errorBase("E_RATE_LIMIT", 3002, true).payload, retry_after_ms: 1000 } },
  },
  {
    name: "valid-duplicate-informational",
    expect: { valid: true },
    value: errorBase("E_DUPLICATE", 4003, false),
  },
];
{
  const v = errorBase("E_NOT_A_CODE", 1999, false);
  errorCases.push({ name: "invalid-unknown-code", expect: { valid: false, code: "E_PROTO", path: "/payload/code" }, value: v });
}
{
  const v = errorBase("E_REALM_DENIED", 9999, false);
  errorCases.push({ name: "invalid-num-mismatch", expect: { valid: false, code: "E_PROTO", path: "/payload/num" }, value: v });
}
{
  const v = errorBase("E_POLICY", 3000, true);
  errorCases.push({ name: "invalid-retryable-mismatch", expect: { valid: false, code: "E_PROTO", path: "/payload/retryable" }, value: v });
}
{
  const v = errorBase("E_POLICY", 3000, false);
  v.payload.retry_after_ms = 500;
  errorCases.push({ name: "invalid-retry-after-on-terminal", expect: { valid: false, code: "E_PROTO", path: "/payload/retry_after_ms" }, value: v });
}

const canonicalCases = [
  { name: "empty-object", value: {}, canonical: "{}" },
  { name: "empty-array", value: [], canonical: "[]" },
  { name: "keys-sorted", value: { b: 1, a: 2 }, canonical: '{"a":2,"b":1}' },
  { name: "array-order-preserved", value: [3, 2, 1], canonical: "[3,2,1]" },
  { name: "literals", value: { a: true, b: false, c: null }, canonical: '{"a":true,"b":false,"c":null}' },
  { name: "negative-zero", value: { n: -0 }, canonical: '{"n":0}' },
  { name: "large-exponent", value: { n: 1e30 }, canonical: '{"n":1e+30}' },
  { name: "small-exponent", value: { n: 1e-27 }, canonical: '{"n":1e-27}' },
  { name: "decimal", value: { n: 4.5 }, canonical: '{"n":4.5}' },
  { name: "long-fraction", value: { n: 333333333.3333333 }, canonical: '{"n":333333333.3333333}' },
  { name: "unicode-key-order", value: { "é": 1, e: 2 }, canonical: '{"e":2,"é":1}' },
  { name: "emoji-key-order", value: { "😀": 1, a: 2 }, canonical: '{"a":2,"😀":1}' },
  { name: "nested", value: { z: [{ b: 2, a: 1 }], a: { d: 4, c: 3 } }, canonical: '{"a":{"c":3,"d":4},"z":[{"a":1,"b":2}]}' },
  { name: "string-newline", value: { s: "a\nb" }, canonical: '{"s":"a\\nb"}' },
  { name: "string-quote", value: { s: 'a"b' }, canonical: '{"s":"a\\"b"}' },
  { name: "string-backslash", value: { s: "a\\b" }, canonical: '{"s":"a\\\\b"}' },
  { name: "string-unicode", value: { s: "é" }, canonical: '{"s":"é"}' },
];
{
  // Ensure the hand-written canonical strings really are canonical for the
  // numbers used here; the harness independently recomputes them.
  const bad = canonicalCases.find((c) => c.name === "negative-zero" && typeof c.value.n !== "number");
  if (bad) throw new Error("negative-zero vector malformed");
}

const addressCases = [
  {
    name: "local-role",
    input: "role:main",
    expect: { valid: true, scope: "local", realm: null, kind: "role", name: "main" },
  },
  {
    name: "local-session",
    input: `session:${SESSION_A}`,
    expect: { valid: true, scope: "local", realm: null, kind: "session", name: SESSION_A },
  },
  {
    name: "local-device",
    input: `device:${DEVICE_A}`,
    expect: { valid: true, scope: "local", realm: null, kind: "device", name: DEVICE_A },
  },
  {
    name: "realm-role",
    input: "mf://wsl-b/role/ops",
    expect: { valid: true, scope: "realm", realm: "wsl-b", kind: "role", name: "ops" },
  },
  {
    name: "realm-session",
    input: `mf://win-a/session/${SESSION_A}`,
    expect: { valid: true, scope: "realm", realm: "win-a", kind: "session", name: SESSION_A },
  },
  {
    name: "realm-device",
    input: `mf://mob-d/device/${DEVICE_A}`,
    expect: { valid: true, scope: "realm", realm: "mob-d", kind: "device", name: DEVICE_A },
  },
  { name: "invalid-uppercase-role", input: "role:Main", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-short-role", input: "role:a", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-dotdot", input: "role:..", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-slash", input: "role:ma/in", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-backslash", input: "role:ma\\in", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-percent", input: "role:ma%2Fin", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-uppercase-realm", input: "mf://WSL-B/role/ops", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-uppercase-kind", input: "mf://wsl-b/ROLE/ops", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-extra-segment", input: "mf://wsl-b/role/ops/extra", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-empty-name", input: "mf://wsl-b/role/", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-session-uuid", input: "session:not-a-uuid", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-empty-local", input: "role:", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-leading-space", input: "role: main", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-query", input: "mf://wsl-b/role/ops?x=1", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-unicode-role", input: "role:ümlaut", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-realm-too-short", input: "mf://w/role/ops", expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-role-too-long", input: `role:${"a".repeat(33)}`, expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-nul", input: "role:ma\u0000in", expect: { valid: false, code: "E_PROTO" } },
];

const dedupCases = [
  { name: "key-basic", origin_realm: "win-a", msg_id: UUID7, expect: { valid: true, key: `win-a:${UUID7}` } },
  { name: "key-other-realm", origin_realm: "wsl-b", msg_id: UUID7, expect: { valid: true, key: `wsl-b:${UUID7}` } },
  { name: "invalid-uppercase-realm", origin_realm: "Win-A", msg_id: UUID7, expect: { valid: false, code: "E_PROTO" } },
  { name: "invalid-msg-id", origin_realm: "win-a", msg_id: "0193f1a2-7c4d-4e8f-9a01-2b3c4d5e6f71", expect: { valid: false, code: "E_PROTO" } },
];
const dedupDecisionCases = [
  {
    name: "same-key-different-body-is-duplicate",
    first: { origin_realm: "win-a", msg_id: UUID7, body: "a" },
    second: { origin_realm: "win-a", msg_id: UUID7, body: "b" },
    expect: "duplicate",
  },
  {
    name: "same-id-different-realm-is-distinct",
    first: { origin_realm: "win-a", msg_id: UUID7, body: "a" },
    second: { origin_realm: "wsl-b", msg_id: UUID7, body: "a" },
    expect: "distinct",
  },
  {
    name: "same-realm-different-id-is-distinct",
    first: { origin_realm: "win-a", msg_id: UUID7, body: "a" },
    second: { origin_realm: "win-a", msg_id: UUID7B, body: "a" },
    expect: "distinct",
  },
];

const sakCertCases = [
  { name: "valid-win-session-cert", expect: { valid: true }, value: winCert },
  { name: "valid-wsl-session-cert", expect: { valid: true }, value: wslCert },
  { name: "valid-legacy-cert", expect: { valid: true }, value: legacyCert },
];
{
  const v = clone(winCert);
  v.sak_pub = "A".repeat(42);
  sakCertCases.push({ name: "invalid-sak-pub-length", expect: { valid: false, code: "E_PROTO", path: "/sak_pub" }, value: v });
}
{
  const v = clone(winCert);
  v.sig.alg = "none";
  sakCertCases.push({ name: "invalid-cert-sig-alg", expect: { valid: false, code: "E_PROTO", path: "/sig/alg" }, value: v });
}
{
  const v = clone(winCert);
  v.capabilities = ["admin"];
  sakCertCases.push({ name: "invalid-capability", expect: { valid: false, code: "E_PROTO", path: "/capabilities/0" }, value: v });
}

const boundaryConfig = (overrides = {}) => ({
  realm_id: "wsl-b",
  platform: "wsl",
  store_path: "/home/agent/.local/share/mf/wsl-b",
  fs_type: "ext4",
  dir_mode: "0700",
  file_mode: "0600",
  shared_windows_mailbox: false,
  shared_role_registry: false,
  v1_mailbox_path: null,
  credential_source: "none",
  credential_path: null,
  listen: { kind: "unix", address: "/run/user/1000/mf/wsl-b.sock" },
  backup_path: "/home/agent/.local/state/mf/backup",
  cross_realm_presence: "coarse",
  ...overrides,
});

const windowsConfig = () => ({
  realm_id: "win-a",
  platform: "windows",
  store_path: "C:\\Users\\USER\\AppData\\Local\\mf\\win-a",
  fs_type: "ntfs",
  dir_mode: "0700",
  file_mode: "0600",
  shared_windows_mailbox: false,
  shared_role_registry: false,
  v1_mailbox_path: null,
  credential_source: "windows-dpapi",
  credential_path: null,
  listen: { kind: "pipe", address: "\\\\.\\pipe\\mf-win-a" },
  backup_path: "C:\\Users\\USER\\AppData\\Local\\mf\\backup",
  cross_realm_presence: "coarse",
});

const linuxConfig = () => ({
  realm_id: "linux-c",
  platform: "linux",
  store_path: "/var/lib/mf/linux-c",
  fs_type: "xfs",
  dir_mode: "0700",
  file_mode: "0600",
  shared_windows_mailbox: false,
  shared_role_registry: false,
  v1_mailbox_path: null,
  credential_source: "os-keystore",
  credential_path: null,
  listen: { kind: "unix", address: "/run/mf/linux-c.sock" },
  backup_path: "/var/backups/mf/linux-c",
  cross_realm_presence: "none",
});

const boundaryCases = [
  { name: "valid-wsl", expect: { ok: true, violations: [] }, config: boundaryConfig() },
  { name: "valid-windows", expect: { ok: true, violations: [] }, config: windowsConfig() },
  { name: "valid-linux", expect: { ok: true, violations: [] }, config: linuxConfig() },
  {
    name: "wsl-mnt-c-store",
    expect: { ok: false, rule: "W1", code: "E_POLICY" },
    config: boundaryConfig({ store_path: "/mnt/c/Users/USER/AppData/Local/mf/wsl-b" }),
  },
  {
    name: "wsl-wslshare-store",
    expect: { ok: false, rule: "W1", code: "E_POLICY" },
    config: boundaryConfig({ store_path: "//wsl$/Ubuntu/home/agent/mf" }),
  },
  {
    name: "wsl-9p-fs",
    expect: { ok: false, rule: "W1", code: "E_POLICY" },
    config: boundaryConfig({ fs_type: "9p" }),
  },
  {
    name: "wsl-shared-windows-mailbox",
    expect: { ok: false, rule: "W2", code: "E_POLICY" },
    config: boundaryConfig({ shared_windows_mailbox: true }),
  },
  {
    name: "wsl-v1-mailbox-path",
    expect: { ok: false, rule: "W2", code: "E_POLICY" },
    config: boundaryConfig({ v1_mailbox_path: "C:\\Users\\USER\\source\\repos\\.session-mailbox" }),
  },
  {
    name: "wsl-store-named-session-mailbox",
    expect: { ok: false, rule: "W2", code: "E_POLICY" },
    config: boundaryConfig({ store_path: "/home/agent/.session-mailbox" }),
  },
  {
    name: "wsl-windows-dpapi",
    expect: { ok: false, rule: "W3", code: "E_POLICY" },
    config: boundaryConfig({ credential_source: "windows-dpapi" }),
  },
  {
    name: "wsl-windows-credentials-yaml",
    expect: { ok: false, rule: "W3", code: "E_POLICY" },
    config: boundaryConfig({ credential_source: "windows-credentials-yaml" }),
  },
  {
    name: "shared-role-registry",
    expect: { ok: false, rule: "W4", code: "E_POLICY" },
    config: boundaryConfig({ shared_role_registry: true }),
  },
  {
    name: "wsl-public-listen",
    expect: { ok: false, rule: "W5", code: "E_POLICY" },
    config: boundaryConfig({ listen: { kind: "public", address: "0.0.0.0:7443" } }),
  },
  {
    name: "full-presence",
    expect: { ok: false, rule: "W6", code: "E_POLICY" },
    config: boundaryConfig({ cross_realm_presence: "full" }),
  },
  {
    name: "wsl-mnt-c-backup",
    expect: { ok: false, rule: "W7", code: "E_POLICY" },
    config: boundaryConfig({ backup_path: "/mnt/c/Users/USER/backup" }),
  },
  {
    name: "world-writable-dir-mode",
    expect: { ok: false, rule: "P1", code: "E_POLICY" },
    config: boundaryConfig({ dir_mode: "0777" }),
  },
  {
    name: "group-readable-file-mode",
    expect: { ok: false, rule: "P1", code: "E_POLICY" },
    config: boundaryConfig({ file_mode: "0644" }),
  },
];

const boundarySchemaCases = [
  {
    name: "invalid-realm-id",
    expect: { valid: false, code: "E_PROTO" },
    config: boundaryConfig({ realm_id: "WSL-B" }),
  },
  {
    name: "invalid-listen-kind",
    expect: { valid: false, code: "E_PROTO" },
    config: boundaryConfig({ listen: { kind: "carrier-pigeon", address: null } }),
  },
  {
    name: "invalid-platform",
    expect: { valid: false, code: "E_PROTO" },
    config: boundaryConfig({ platform: "solaris" }),
  },
];

function write(name, obj) {
  const file = path.join(vectorDir, name);
  fs.writeFileSync(file, `${JSON.stringify(obj, null, 2)}\n`, "utf8");
  console.log(`wrote ${path.relative(root, file)}`);
}

write("envelope.v0.json", { version: 0, kind: "envelope", cases: envelopeCases });
write("ack.v0.json", { version: 0, kind: "ack", cases: ackCases });
write("error.v0.json", { version: 0, kind: "error", cases: errorCases });
write("canonical-json.v0.json", { version: 0, kind: "canonical-json", cases: canonicalCases });
write("address.v0.json", { version: 0, kind: "address", cases: addressCases });
write("dedup.v0.json", {
  version: 0,
  kind: "dedup",
  cases: dedupCases,
  decision_cases: dedupDecisionCases,
});
write("sak-cert.v0.json", { version: 0, kind: "sak-cert", cases: sakCertCases });
write("boundary.v0.json", {
  version: 0,
  kind: "boundary",
  cases: boundaryCases,
  schema_cases: boundarySchemaCases,
});

