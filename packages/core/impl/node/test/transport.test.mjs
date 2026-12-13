// Transport / L3 security and state-machine tests (P2 profile).
// Synthetic Ed25519 RIK/SAK identities come from conformance/l3/fixtures.mjs;
// no mailbox, role, credential, DPAPI or key-store data is read.

import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { encodeFrame, FrameDecoder, MAX_FRAME_BYTES } from "../src/transport/frame.mjs";
import {
  admitEnvelope,
  MAX_BODY_BYTES,
  MAX_ENVELOPE_BYTES,
} from "../src/transport/envelope.mjs";
import { Journal, JournalError, JOURNAL_FILE } from "../src/transport/journal.mjs";
import { startServer } from "../src/transport/server.mjs";
import { createServer, TransportNotImplementedError } from "../src/transport/bindings.mjs";
import { parseEndpoint } from "../src/transport/endpoints.mjs";
import { TransportClient } from "../src/transport/client.mjs";
import { transportStatus } from "../src/transport/status.mjs";
import { canonicalize } from "../src/jcs.mjs";
import { parseStrictJson, StrictJsonError } from "../src/transport/strict-json.mjs";
import { TrustStore, validateEnvelopeChain } from "../src/transport/trust.mjs";
import { Outbox, deliver } from "../src/transport/outbox.mjs";
import { ReceiptStore } from "../src/transport/receipt.mjs";
import {
  assertHardenedAcl,
  namedPipeAclState,
} from "../src/transport/pipe-acl.mjs";
import {
  makeRik,
  makeIdentity,
  makeEnvelope,
  makeReceipt,
  trustDocument,
  SESSION_ID,
  RECEIVER_SESSION_ID,
  tamperSignature,
  tamperCertBody,
  tamperEnvelopeBody,
  uuidv7Like,
} from "../../../conformance/l3/fixtures.mjs";
import { issueClientCert, makeTestCa, writeClientMaterial, writeTlsMaterial } from "../../../conformance/l3/tls-fixtures.mjs";

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-node-${tag}-`));
}

const execFileAsync = promisify(execFile);
const aclProbeScript = path.join(path.dirname(fileURLToPath(import.meta.url)), "pipe-acl-probe.ps1");

async function runAclProbe(pipePath, restrictSid) {
  const { stdout } = await execFileAsync(
    "powershell.exe",
    [
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-File",
      aclProbeScript,
      "-PipePath",
      pipePath,
      "-RestrictSid",
      restrictSid,
    ],
    { encoding: "utf8", timeout: 30000 }
  );
  return JSON.parse(stdout.trim());
}

function makeTrust(riks) {
  return new TrustStore(trustDocument(riks));
}

// Builds a signed envelope whose transmitted JSON is exactly `targetBytes`.
// The pad lives in a whitelisted extension header so only the size changes.
function makeSizedEnvelope(identity, targetBytes) {
  const probe = makeEnvelope(identity, {
    headers: { classification: "internal", "x-pad": "" },
  });
  const overhead = Buffer.byteLength(JSON.stringify(probe), "utf8");
  const pad = targetBytes - overhead;
  assert.ok(pad >= 0, `target ${targetBytes} is smaller than the envelope (${overhead})`);
  const envelope = makeEnvelope(identity, {
    headers: { classification: "internal", "x-pad": "a".repeat(pad) },
  });
  const bytes = Buffer.byteLength(JSON.stringify(envelope), "utf8");
  assert.equal(bytes, targetBytes);
  return { envelope, bytes };
}

function rawExchange(endpoint, chunks) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port: Number(new URL(endpoint).port) });
    let settled = false;
    const timer = setTimeout(() => finish(new Error("raw exchange timeout")), 5000);
    const finish = (err, frame) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(frame);
    };
    socket.on("connect", () => {
      for (const chunk of chunks) socket.write(chunk);
    });
    const decoder = new FrameDecoder(
      (frame) => finish(null, frame),
      (err) => finish(err)
    );
    socket.on("data", (chunk) => decoder.push(chunk));
    socket.on("error", (err) => finish(err));
    socket.on("close", () => {
      if (!settled) finish(new Error("raw exchange closed without a frame"));
    });
  });
}

// Like rawExchange but collects `count` frames (hello then a rejection, etc.).
function rawExchangeFrames(endpoint, chunks, count) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port: Number(new URL(endpoint).port) });
    const frames = [];
    let settled = false;
    const timer = setTimeout(() => finish(new Error("raw exchange timeout")), 5000);
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      if (err) reject(err);
      else resolve(value);
    };
    socket.on("connect", () => {
      for (const chunk of chunks) socket.write(chunk);
    });
    const decoder = new FrameDecoder(
      (frame) => {
        frames.push(frame);
        if (frames.length >= count) finish(null, frames);
      },
      (err) => finish(err)
    );
    socket.on("data", (chunk) => decoder.push(chunk));
    socket.on("error", (err) => finish(err));
    socket.on("close", () => {
      if (!settled) finish(new Error(`raw exchange closed after ${frames.length}/${count} frames`));
    });
  });
}

test("frame decoder rejects duplicate keys, depth and non-finite numbers", () => {
  const errors = [];
  const accepted = [];
  const decoder = new FrameDecoder(
    (frame) => accepted.push(frame),
    (err) => errors.push(err)
  );
  decoder.push(encodeFrame({ a: 1 }));
  assert.deepEqual(accepted, [{ a: 1 }]);
  assert.equal(errors.length, 0);

  const duplicate = Buffer.from('{"a":1,"a":2}', "utf8");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(duplicate.length, 0);
  decoder.push(Buffer.concat([header, duplicate]));
  assert.equal(errors[0]?.code, "E_PROTO");
  assert.match(errors[0].message, /duplicate object key/);

  const nested = Buffer.from('{"a":{"b":1,"b":2}}', "utf8");
  const header2 = Buffer.alloc(4);
  header2.writeUInt32BE(nested.length, 0);
  const decoder2 = new FrameDecoder(
    () => assert.fail("nested duplicate must not be accepted"),
    (err) => errors.push(err)
  );
  decoder2.push(Buffer.concat([header2, nested]));
  assert.equal(errors[1]?.code, "E_PROTO");

  const nonFinite = Buffer.from('{"a":1e400}', "utf8");
  const header3 = Buffer.alloc(4);
  header3.writeUInt32BE(nonFinite.length, 0);
  const decoder3 = new FrameDecoder(
    () => assert.fail("1e400 must not be accepted"),
    (err) => errors.push(err)
  );
  decoder3.push(Buffer.concat([header3, nonFinite]));
  assert.equal(errors[2]?.code, "E_PROTO");

  let deep = "0";
  for (let i = 0; i < 33; i++) deep = `{"a":${deep}}`;
  assert.throws(() => parseStrictJson(Buffer.from(deep, "utf8")), StrictJsonError);
});

test("journal makes dedup, spool and replay one durable append", () => {
  const dir = tempDir("journal");
  try {
    const rik = makeRik("win-a", "rik-win-a-1");
    const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
    const envelope = makeEnvelope(identity);
    const journal = Journal.open(dir);
    const args = {
      originRealm: "win-a",
      msgId: envelope.id,
      keyId: envelope.from.key_id,
      nonce: envelope.nonce,
      envelope,
    };
    const appended = journal.accept(args);
    assert.equal(appended.duplicate, false);
    assert.equal(appended.bytes, fs.statSync(path.join(dir, JOURNAL_FILE)).size);
    const reopened = Journal.open(dir);
    assert.equal(reopened.size, 1);
    assert.equal(reopened.has("win-a", envelope.id), true);
    assert.deepEqual(reopened.accept(args), { duplicate: true });
    assert.equal(reopened.size, 1);

    const replayedId = uuidv7Like();
    const replayEnvelope = structuredClone(envelope);
    replayEnvelope.id = replayedId;
    const replay = reopened.accept({
      ...args,
      msgId: replayedId,
      envelope: replayEnvelope,
    });
    assert.equal(replay.replay, true);
    assert.equal(reopened.size, 1);

    fs.appendFileSync(path.join(dir, JOURNAL_FILE), '{"partial":');
    const recovered = Journal.open(dir);
    assert.equal(recovered.size, 1);
    assert.ok(recovered.recovery.truncated_bytes > 0);
    assert.equal(recovered.accept(args).duplicate, true);

    fs.appendFileSync(path.join(dir, JOURNAL_FILE), '{"v":0,"v":0}\n');
    assert.throws(() => Journal.open(dir), JournalError);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("certificate chain accepts a pinned RIK/SAK identity", () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);
  const envelope = makeEnvelope(identity);
  const result = validateEnvelopeChain(envelope, trust);
  assert.equal(result.ok, true);
  assert.equal(result.msgId, envelope.id);
});

test("self-signed, expired and key-swapped certificates are rejected", () => {
  const now = Date.now();
  const rik = makeRik("win-a", "rik-win-a-1");
  const trust = makeTrust([rik]);

  const selfSigned = makeIdentity({
    rik,
    subject: { kind: "session", id: SESSION_ID },
    signCertWithSak: true,
  });
  assert.equal(validateEnvelopeChain(makeEnvelope(selfSigned), trust).code, "E_SIGNATURE");

  const equalKeys = makeIdentity({
    rik,
    subject: { kind: "session", id: SESSION_ID },
    sak: { privateKey: rik.privateKey, publicKey: rik.publicKey, publicKeyB64: rik.publicKeyB64 },
  });
  assert.equal(validateEnvelopeChain(makeEnvelope(equalKeys), trust).code, "E_SIGNATURE");

  const expired = makeIdentity({
    rik,
    subject: { kind: "session", id: SESSION_ID },
    validFrom: new Date(now - 2 * 60 * 60 * 1000),
    validUntil: new Date(now - 60 * 60 * 1000),
  });
  assert.equal(validateEnvelopeChain(makeEnvelope(expired), trust).code, "E_KEY_EXPIRED");

  const other = makeIdentity({
    rik: makeRik("win-a", "rik-win-a-1"),
    subject: { kind: "session", id: SESSION_ID },
  });
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const swapped = makeEnvelope(identity, { signer: other });
  assert.equal(validateEnvelopeChain(swapped, trust).code, "E_SIGNATURE");
});

test("certificate chain rejects wrong issuer, realm mismatch, not-yet-valid and tampered bodies", () => {
  const now = Date.now();
  const rik = makeRik("win-a", "rik-win-a-1");
  const trust = makeTrust([rik]);
  const subject = { kind: "session", id: SESSION_ID };

  const notYetValid = makeIdentity({
    rik,
    subject,
    validFrom: new Date(now + 60 * 60 * 1000),
    validUntil: new Date(now + 2 * 60 * 60 * 1000),
  });
  assert.equal(validateEnvelopeChain(makeEnvelope(notYetValid), trust).code, "E_KEY_EXPIRED");

  const realmMismatch = makeIdentity({
    rik,
    subject,
    certOverrides: { realm: "win-other" },
  });
  assert.equal(validateEnvelopeChain(makeEnvelope(realmMismatch), trust).code, "E_SIGNATURE");

  // Claims the pinned RIK key id but is signed by a different, unpinned RIK.
  const unpinnedRik = makeRik("win-a", "rik-unpinned");
  const wrongIssuer = makeIdentity({
    rik: unpinnedRik,
    subject,
    certOverrides: { rik_key_id: rik.keyId },
  });
  const wrongIssuerEnvelope = makeEnvelope(wrongIssuer, {
    certOverrides: { rik_fingerprint: rik.fingerprint },
  });
  assert.equal(validateEnvelopeChain(wrongIssuerEnvelope, trust).code, "E_SIGNATURE");

  // The certificate body no longer matches its signature.
  const tamperedCert = tamperCertBody(
    makeIdentity({ rik, subject }),
    (cert) => {
      cert.capabilities = ["receive"];
    }
  );
  assert.equal(validateEnvelopeChain(makeEnvelope(tamperedCert), trust).code, "E_SIGNATURE");
});

test("time window and envelope body tampering are rejected", () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const trust = makeTrust([rik]);
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });

  const longTtl = makeEnvelope(identity, {
    expires_at: new Date(Date.now() + 31 * 24 * 60 * 60 * 1000).toISOString(),
  });
  assert.equal(validateEnvelopeChain(longTtl, trust).code, "E_PROTO");

  const reversed = makeEnvelope(identity, {
    issued_at: new Date(Date.now() - 1000).toISOString(),
    expires_at: new Date(Date.now() - 2000).toISOString(),
  });
  assert.equal(validateEnvelopeChain(reversed, trust).code, "E_PROTO");

  const tamperedBody = tamperEnvelopeBody(makeEnvelope(identity), (copy) => {
    copy.body = "changed after signing";
  });
  assert.equal(validateEnvelopeChain(tamperedBody, trust).code, "E_SIGNATURE");
});

test("revocation list rejects a revoked key id, RIK and SAK public key", () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const envelope = makeEnvelope(identity);

  const revokedKeyId = trustDocument([rik]);
  revokedKeyId.realms["win-a"].revoked_key_ids = [identity.keyId];
  assert.equal(validateEnvelopeChain(envelope, new TrustStore(revokedKeyId)).code, "E_KEY_REVOKED");

  const revokedRik = trustDocument([rik]);
  revokedRik.realms["win-a"].revoked_key_ids = [rik.keyId];
  assert.equal(validateEnvelopeChain(envelope, new TrustStore(revokedRik)).code, "E_KEY_REVOKED");

  const revokedSakPub = trustDocument([rik]);
  revokedSakPub.realms["win-a"].revoked_sak_pubs = [identity.sak.publicKeyB64];
  assert.equal(validateEnvelopeChain(envelope, new TrustStore(revokedSakPub)).code, "E_KEY_REVOKED");
});

test("admission enforces envelope/body byte limits before signature", () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);

  // Inclusive boundaries: exactly 64 KiB body / 256 KiB envelope are admitted.
  const bodyAtLimit = makeEnvelope(identity, { body: "a".repeat(MAX_BODY_BYTES) });
  assert.equal(admitEnvelope(bodyAtLimit, trust).ok, true);

  // One byte over the body limit. The signature is also tampered to prove the
  // size rejection happens before signature verification.
  const bodyOver = tamperSignature(
    makeEnvelope(identity, { body: `TOPSECRET${"b".repeat(MAX_BODY_BYTES)}` })
  );
  const bodyReject = admitEnvelope(bodyOver, trust);
  assert.equal(bodyReject.ok, false);
  assert.equal(bodyReject.kind, "frame");
  assert.equal(bodyReject.code, "E_PROTO");
  assert.match(bodyReject.message, /envelope\.body is 65545 bytes, limit 65536/);
  assert.ok(!bodyReject.message.includes("TOPSECRET"));

  const bodyPlusOne = makeEnvelope(identity, { body: "c".repeat(MAX_BODY_BYTES + 1) });
  assert.match(admitEnvelope(bodyPlusOne, trust).message, /envelope\.body is 65537 bytes/);

  const atLimit = makeSizedEnvelope(identity, MAX_ENVELOPE_BYTES);
  assert.equal(
    admitEnvelope(atLimit.envelope, trust, { envelopeBytes: atLimit.bytes }).ok,
    true
  );
  // The direct-chain caller falls back to the compact byte bound and still
  // admits the exact boundary.
  assert.equal(validateEnvelopeChain(atLimit.envelope, trust).ok, true);

  const overLimit = makeSizedEnvelope(identity, MAX_ENVELOPE_BYTES + 1);
  const envelopeReject = admitEnvelope(tamperSignature(overLimit.envelope), trust, {
    envelopeBytes: overLimit.bytes,
  });
  assert.equal(envelopeReject.ok, false);
  assert.equal(envelopeReject.kind, "frame");
  assert.equal(envelopeReject.code, "E_PROTO");
  assert.match(envelopeReject.message, /envelope is 262145 bytes, limit 262144/);
  assert.ok(!envelopeReject.message.includes("x-pad"));
});

test("frame decoder reports exact envelope bytes and keeps the 1 MiB frame bound", () => {
  let meta = null;
  const decoder = new FrameDecoder(
    (_frame, frameMeta) => {
      meta = frameMeta;
    },
    (err) => assert.fail(`unexpected frame error: ${err.message}`)
  );

  const rawBody = Buffer.from(
    '{"type":"envelope","v":0,"stream_id":3,"envelope":{ "body": "x" }}',
    "utf8"
  );
  const header = Buffer.alloc(4);
  header.writeUInt32BE(rawBody.length, 0);
  decoder.push(Buffer.concat([header, rawBody]));
  assert.equal(meta.capturedBytes.envelope, Buffer.byteLength('{ "body": "x" }', "utf8"));

  const oversizedHeader = Buffer.alloc(4);
  oversizedHeader.writeUInt32BE(MAX_FRAME_BYTES + 1, 0);
  let error = null;
  const oversized = new FrameDecoder(
    () => assert.fail("oversized frame must not be accepted"),
    (err) => {
      error = err;
    }
  );
  oversized.push(oversizedHeader);
  assert.equal(error?.code, "E_TOO_LARGE");
});

test("server rejects over-limit envelope/body before the journal", async () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);
  const dir = tempDir("admission");
  const hello = encodeFrame({
    type: "hello",
    v: 0,
    version: { min: 0, max: 0 },
    impl: "test-client",
    capabilities: [],
  });
  let server = null;
  try {
    server = await startServer({ stateDir: dir, trust, realm: "wsl-b" });
    const before = fs.readdirSync(dir).sort();

    const bodyOver = makeEnvelope(identity, {
      body: `TOPSECRET${"d".repeat(MAX_BODY_BYTES)}`,
    });
    const bodyFrames = await rawExchangeFrames(
      server.endpoint,
      [hello, encodeFrame({ type: "envelope", v: 0, stream_id: 0, envelope: bodyOver })],
      2
    );
    assert.equal(bodyFrames[0].type, "hello");
    assert.equal(bodyFrames[1].type, "error");
    assert.equal(bodyFrames[1].payload.code, "E_PROTO");
    assert.match(bodyFrames[1].payload.message, /envelope\.body is 65545 bytes/);
    assert.ok(!bodyFrames[1].payload.message.includes("TOPSECRET"));

    const envelopeOver = makeSizedEnvelope(identity, MAX_ENVELOPE_BYTES + 1).envelope;
    const envelopeFrames = await rawExchangeFrames(
      server.endpoint,
      [hello, encodeFrame({ type: "envelope", v: 0, stream_id: 0, envelope: envelopeOver })],
      2
    );
    assert.equal(envelopeFrames[1].type, "error");
    assert.equal(envelopeFrames[1].payload.code, "E_PROTO");
    assert.match(envelopeFrames[1].payload.message, /envelope is 262145 bytes/);

    assert.equal(server.journal.size, 0);
    assert.deepEqual(fs.readdirSync(dir).sort(), before);
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("server accepts, dedups and rejects a chain-invalid envelope", async () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);
  const dir = tempDir("server");
  let server = null;
  try {
    server = await startServer({ stateDir: dir, trust, realm: "wsl-b" });
    const envelope = makeEnvelope(identity);
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    assert.equal(client.hello.impl, "node");
    assert.equal((await client.sendEnvelope(envelope)).payload.state, "accepted");
    assert.equal((await client.sendEnvelope(envelope)).payload.state, "duplicate");
    const tampered = tamperSignature(envelope);
    const rejected = await client.sendEnvelope(tampered);
    assert.equal(rejected.payload.state, "rejected");
    assert.equal(rejected.payload.code, "E_SIGNATURE");
    assert.equal(rejected.payload.ack_for, tampered.id);

    const replayEnvelope = makeEnvelope(identity, { nonce: envelope.nonce });
    const replay = await client.sendEnvelope(replayEnvelope);
    assert.equal(replay.payload.state, "rejected");
    assert.equal(replay.payload.code, "E_REPLAY");
    client.close();
    await server.close();
    server = await startServer({ stateDir: dir, trust, realm: "wsl-b" });
    const client2 = await TransportClient.connect({ endpoint: server.endpoint });
    assert.equal((await client2.sendEnvelope(envelope)).payload.state, "duplicate");
    assert.equal(server.journal.size, 1);
    client2.close();
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("server returns E_PROTO for a duplicate-key frame", async () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const trust = makeTrust([rik]);
  const dir = tempDir("strict");
  let server = null;
  try {
    server = await startServer({ stateDir: dir, trust, realm: "wsl-b" });
    const body = Buffer.from(
      '{"type":"hello","v":0,"version":{"min":0,"max":0},"version":{"min":0,"max":0}}',
      "utf8"
    );
    const header = Buffer.alloc(4);
    header.writeUInt32BE(body.length, 0);
    const frame = await rawExchange(server.endpoint, [Buffer.concat([header, body])]);
    assert.equal(frame.type, "error");
    assert.equal(frame.payload.code, "E_PROTO");
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("outbox retries idempotently and receipt transitions are monotonic", async () => {
  const rikA = makeRik("win-a", "rik-win-a-1");
  const rikB = makeRik("wsl-b", "rik-wsl-b-1");
  const sender = makeIdentity({ rik: rikA, subject: { kind: "session", id: SESSION_ID } });
  const receiver = makeIdentity({ rik: rikB, subject: { kind: "session", id: RECEIVER_SESSION_ID } });
  const trust = makeTrust([rikA, rikB]);
  const dir = tempDir("state");
  let server = null;
  try {
    server = await startServer({ stateDir: dir, trust, realm: "wsl-b" });
    const envelope = makeEnvelope(sender);
    const outbox = new Outbox(dir);
    let record = await deliver(outbox, envelope, { endpoint: server.endpoint, maxAttempts: 2, backoffMs: [10] });
    assert.equal(record.state, "accepted");
    assert.equal(record.attempts, 1);
    record = await deliver(outbox, envelope, { endpoint: server.endpoint, maxAttempts: 2, backoffMs: [10] });
    assert.equal(record.state, "accepted");
    assert.equal(record.attempts, 1);

    const receipts = new ReceiptStore(dir);
    assert.equal(receipts.ensureAccepted(envelope.id).state, "accepted");
    const delivered = makeReceipt({ identity: receiver, original: envelope, state: "delivered" });
    const deliveredResult = receipts.apply(delivered, trust, { now: new Date() });
    assert.equal(deliveredResult.state, "delivered");
    const duplicateResult = receipts.apply(delivered, trust, { now: new Date() });
    assert.equal(duplicateResult.duplicate, true);
    assert.equal(duplicateResult.state, "delivered");
    const consumed = makeReceipt({ identity: receiver, original: envelope, state: "consumed" });
    assert.equal(receipts.apply(consumed, trust, { now: new Date() }).state, "consumed");
    const backwards = makeReceipt({ identity: receiver, original: envelope, state: "delivered" });
    assert.throws(() => receipts.apply(backwards, trust, { now: new Date() }), /terminal/);

    const tampered = tamperSignature(makeReceipt({ identity: receiver, original: envelope, state: "delivered" }));
    assert.throws(() => receipts.apply(tampered, trust, { now: new Date() }), /signature/);
    assert.equal(receipts.get(envelope.id).state, "consumed");
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("JCS float boundaries match ECMAScript shortest round-trip", () => {
  const vectors = [
    [333333333.33333329, "333333333.3333333"],
    [1e30, "1e+30"],
    [4.5, "4.5"],
    [0.002, "0.002"],
    [1e-27, "1e-27"],
    [-0, "0"],
    [1e-6, "0.000001"],
    [1e21, "1e+21"],
    [9007199254740992, "9007199254740992"],
    [5e-324, "5e-324"],
    [1.7976931348623157e308, "1.7976931348623157e+308"],
  ];
  for (const [value, expected] of vectors) {
    assert.equal(canonicalize(value), expected, `canonicalize(${value})`);
  }
  assert.equal(canonicalize({ b: 1, a: [true, null, "x"] }), '{"a":[true,null,"x"],"b":1}');
});

test("transport status is explicit and platform-aware", () => {
  const status = transportStatus();
  assert.equal(status.bindings["loopback-ipc"].status, "IMPLEMENTED");
  if (process.platform === "win32") {
    assert.equal(status.bindings["named-pipe"].status, "IMPLEMENTED");
    assert.equal(status.bindings["unix-socket"].status, "NOT_IMPLEMENTED");
  } else {
    assert.equal(status.bindings["unix-socket"].status, "IMPLEMENTED");
    assert.equal(status.bindings["named-pipe"].status, "NOT_IMPLEMENTED");
  }
  for (const binding of ["loopback-tls", "ws", "wss"]) {
    assert.equal(status.bindings[binding].status, "IMPLEMENTED");
    assert.equal(status.bindings[binding].skeleton, false);
  }
  assert.equal(status.bindings.quic.status, "NOT_IMPLEMENTED");
  assert.equal(status.bindings.quic.skeleton, true);
  assert.equal(status.tls.status, "IMPLEMENTED");
});

test("endpoint parser accepts local/TLS/WebSocket bindings and fails closed for QUIC", () => {
  assert.equal(parseEndpoint("tcp://127.0.0.1:0").binding, "loopback-ipc");
  assert.equal(parseEndpoint("tls://127.0.0.1:0").binding, "loopback-tls");
  assert.equal(parseEndpoint("ws://127.0.0.1:0/mf").binding, "ws");
  assert.equal(parseEndpoint("wss://127.0.0.1:0/mf").binding, "wss");
  assert.throws(() => parseEndpoint("tcp://0.0.0.0:1"), /127\.0\.0\.1/);
  assert.throws(
    () => parseEndpoint("quic://example"),
    (err) => err instanceof TransportNotImplementedError && err.binding === "quic"
  );
  assert.throws(() => parseEndpoint("wss://example/mf"), /127\.0\.0\.1/);
  assert.throws(() => parseEndpoint("wss://127.0.0.1:1/not-mf"), /\/mf/);
  if (process.platform === "win32") {
    assert.equal(parseEndpoint("pipe://mf-test").path, "\\\\.\\pipe\\mf-test");
    assert.throws(() => parseEndpoint("unix:///tmp/mf.sock"), TransportNotImplementedError);
  } else {
    assert.equal(parseEndpoint("unix:///tmp/mf.sock").path, "/tmp/mf.sock");
    assert.throws(() => parseEndpoint("pipe://mf-test"), TransportNotImplementedError);
  }
});

test("transport factory resolves implemented local bindings and fails closed for QUIC", async () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const trust = makeTrust([rik]);
  const dir = tempDir("factory");
  const material = writeTlsMaterial(tempDir("factory-tls"), { ca: makeTestCa() });
  let server = null;
  let pipeServer = null;
  let tlsServer = null;
  try {
    server = await createServer("loopback-ipc", { stateDir: dir, trust, realm: "wsl-b" });
    assert.match(server.endpoint, /^tcp:\/\/127\.0\.0\.1:\d+$/);
    if (process.platform === "win32") {
      pipeServer = await createServer("named-pipe", {
        listen: `pipe://mf-node-factory-${process.pid}`,
        stateDir: dir,
        trust,
        realm: "wsl-b",
      });
      assert.match(pipeServer.endpoint, /^pipe:\/\//);
    }
    tlsServer = await createServer("wss", {
      listen: "wss://127.0.0.1:0/mf",
      stateDir: dir,
      trust,
      realm: "wsl-b",
      tlsCert: material.certFile,
      tlsKey: material.keyFile,
    });
    assert.match(tlsServer.endpoint, /^wss:\/\/127\.0\.0\.1:\d+\/mf$/);
    await assert.rejects(
      createServer("quic", {}),
      (err) =>
        err instanceof TransportNotImplementedError &&
        err.status === "NOT_IMPLEMENTED" &&
        err.binding === "quic"
    );
  } finally {
    if (tlsServer) await tlsServer.close();
    if (pipeServer) await pipeServer.close();
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("TLS/WSS require material and verify the pinned CA", async () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);
  const stateDir = tempDir("tls");
  const material = writeTlsMaterial(tempDir("tls-material"), { ca: makeTestCa() });
  const other = writeTlsMaterial(tempDir("tls-other"), { ca: makeTestCa({ commonName: "other-ca" }) });
  await assert.rejects(
    startServer({ listen: "tls://127.0.0.1:0", trust, stateDir }),
    (err) => err.code === "E_TLS_CONFIG"
  );
  for (const [listen, binding, pattern] of [
    ["tls://127.0.0.1:0", "loopback-tls", /^tls:\/\/127\.0\.0\.1:\d+$/],
    ["wss://127.0.0.1:0/mf", "wss", /^wss:\/\/127\.0\.0\.1:\d+\/mf$/],
  ]) {
    const dir = tempDir(`${binding}-state`);
    const server = await startServer({
      listen,
      trust,
      stateDir: dir,
      tlsCert: material.certFile,
      tlsKey: material.keyFile,
    });
    try {
      assert.equal(server.binding, binding);
      assert.match(server.endpoint, pattern);
      assert.equal(server.tls.active, true);
      const client = await TransportClient.connect({ endpoint: server.endpoint, caFile: material.caFile });
      try {
        assert.equal(client.binding, binding);
        assert.equal(client.tlsInfo.active, true);
        assert.match(client.tlsInfo.protocol, /^TLSv1\.[23]$/);
        assert.equal(client.tlsInfo.authorized, true);
        const envelope = makeEnvelope(identity, { body: `over ${binding}` });
        const ack = await client.sendEnvelope(envelope);
        assert.equal(ack.payload.state, "accepted");
        const duplicate = await client.sendEnvelope(envelope);
        assert.equal(duplicate.payload.state, "duplicate");
      } finally {
        client.close();
      }
      await assert.rejects(
        TransportClient.connect({ endpoint: server.endpoint, caFile: other.caFile }),
        (err) => err.code === "E_TLS"
      );
      await assert.rejects(
        TransportClient.connect({ endpoint: server.endpoint, caFile: material.caFile, serverName: "wrong.example" }),
        (err) => err.code === "E_TLS"
      );
    } finally {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("mTLS requires a client certificate chained to --tls-client-ca", async () => {
  const rik = makeRik("win-a", "rik-win-a-mtls");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);
  const serverMaterial = writeTlsMaterial(tempDir("mtls-server"), { ca: makeTestCa({ commonName: "server-ca" }) });

  const clientCa = makeTestCa({ commonName: "client-ca" });
  const root = tempDir("mtls-clients");
  const clientCaFile = path.join(root, "client-ca.pem");
  fs.writeFileSync(clientCaFile, clientCa.certPem, "utf8");
  const valid = writeClientMaterial(root, {
    ca: clientCa,
    client: issueClientCert(clientCa, { commonName: "mf-valid-client" }),
    prefix: "valid",
  });
  const otherCa = makeTestCa({ commonName: "other-client-ca" });
  const unknown = writeClientMaterial(root, {
    ca: otherCa,
    client: issueClientCert(otherCa, { commonName: "mf-unknown-ca-client" }),
    prefix: "unknown",
  });
  const now = Date.now();
  const expired = writeClientMaterial(root, {
    ca: clientCa,
    client: issueClientCert(clientCa, {
      commonName: "mf-expired-client",
      notBefore: new Date(now - 48 * 60 * 60 * 1000),
      notAfter: new Date(now - 24 * 60 * 60 * 1000),
    }),
    prefix: "expired",
  });
  const selfSigned = writeClientMaterial(root, { ca: null, prefix: "self-signed" });

  await assert.rejects(
    startServer({ listen: "tcp://127.0.0.1:0", trust, stateDir: tempDir("mtls-plain"), tlsClientCa: clientCaFile }),
    (err) => err.code === "E_TLS_CONFIG"
  );
  await assert.rejects(
    TransportClient.connect({
      endpoint: "tls://127.0.0.1:1",
      caFile: serverMaterial.caFile,
      clientCertFile: valid.certFile,
    }),
    (err) => err.code === "E_TLS_CONFIG"
  );

  for (const [listen, binding] of [
    ["tls://127.0.0.1:0", "loopback-tls"],
    ["wss://127.0.0.1:0/mf", "wss"],
  ]) {
    const dir = tempDir(`${binding}-mtls-state`);
    const server = await startServer({
      listen,
      trust,
      stateDir: dir,
      tlsCert: serverMaterial.certFile,
      tlsKey: serverMaterial.keyFile,
      tlsClientCa: clientCaFile,
    });
    const handshakeErrors = [];
    server.server.on("tlsClientError", (err) => handshakeErrors.push(err));
    try {
      assert.equal(server.tls.active, true);
      assert.equal(server.tls.client_cert_required, true);
      assert.equal(server.tls.client_ca_count, 1);

      const client = await TransportClient.connect({
        endpoint: server.endpoint,
        caFile: serverMaterial.caFile,
        clientCertFile: valid.certFile,
        clientKeyFile: valid.keyFile,
      });
      try {
        assert.equal(client.tlsInfo.authorized, true);
        assert.equal(client.tlsInfo.client_cert_subject_cn, "mf-valid-client");
        assert.equal(client.hello.transport.tls.authorized, true);
        assert.equal(client.hello.transport.tls.peer_cert_present, true);
        assert.equal(client.hello.transport.tls.peer_subject_cn, "mf-valid-client");
        const envelope = makeEnvelope(identity, { body: `mTLS over ${binding}` });
        assert.equal((await client.sendEnvelope(envelope)).payload.state, "accepted");
        assert.equal((await client.sendEnvelope(envelope)).payload.state, "duplicate");
      } finally {
        client.close();
      }

      const rejectCase = async (label, certFile, keyFile) => {
        const before = handshakeErrors.length;
        let clientError = null;
        await assert.rejects(
          TransportClient.connect({
            endpoint: server.endpoint,
            caFile: serverMaterial.caFile,
            clientCertFile: certFile,
            clientKeyFile: keyFile,
          }),
          (err) => {
            clientError = err;
            return err.code === "E_TLS";
          }
        );
        assert.match(clientError.message, /TLS channel failed before hello/i, label);
        if (label === "no-cert") assert.match(clientError.message, /certificate required/i);
        // The server must also have recorded a TLS handshake failure. OpenSSL
        // does not expose the verification reason to `tlsClientError` for every
        // case (some surface only as ECONNRESET), so the rejection itself and
        // the accepted control case are the assertions here.
        const deadline = Date.now() + 2000;
        while (handshakeErrors.length <= before && Date.now() < deadline) {
          await new Promise((resolve) => setTimeout(resolve, 5));
        }
        assert.ok(handshakeErrors.length > before, `${label}: server did not record a TLS handshake failure`);
      };
      await rejectCase("no-cert", null, null);
      await rejectCase("unknown-ca", unknown.certFile, unknown.keyFile);
      await rejectCase("expired", expired.certFile, expired.keyFile);
      await rejectCase("self-signed", selfSigned.certFile, selfSigned.keyFile);
    } finally {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
  fs.rmSync(root, { recursive: true, force: true });
});

test("named pipe server accepts, dedups and stops cleanly", { skip: process.platform !== "win32" }, async () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);
  const dir = tempDir("pipe");
  const name = `mf-node-test-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  let server = null;
  try {
    server = await startServer({ listen: `pipe://${name}`, stateDir: dir, trust, realm: "wsl-b" });
    assert.equal(server.binding, "named-pipe");
    const envelope = makeEnvelope(identity, { body: "named pipe" });
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    try {
      assert.equal((await client.sendEnvelope(envelope)).payload.state, "accepted");
      assert.equal((await client.sendEnvelope(envelope)).payload.state, "duplicate");
    } finally {
      client.close();
    }
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("named pipe ACL verifier rejects broad or incomplete DACLs", () => {
  const userSid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
  const allow = (sid) => ({ type: "Allow", rights: 0x1f01ff, sid });
  assert.doesNotThrow(() =>
    assertHardenedAcl(
      { sddl: `D:PAI(A;;FA;;;SY)(A;;FA;;;${userSid})`, aces: [allow("S-1-5-18"), allow(userSid)] },
      userSid
    )
  );
  assert.throws(
    () =>
      assertHardenedAcl(
        { sddl: "D:PAI(A;;FA;;;SY)(A;;FR;;;WD)", aces: [allow("S-1-5-18"), allow("S-1-1-0")] },
        userSid
      ),
    /unexpected SID S-1-1-0/
  );
  assert.throws(
    () =>
      assertHardenedAcl(
        { sddl: "D:(A;;FA;;;SY)(A;;FA;;;" + userSid + ")", aces: [allow("S-1-5-18"), allow(userSid)] },
        userSid
      ),
    /not protected/
  );
  assert.throws(
    () => assertHardenedAcl({ sddl: "D:PAI(A;;FA;;;SY)", aces: [allow("S-1-5-18")] }, userSid),
    /does not grant|wrong ACE count/
  );
});

test("named pipe live DACL grants only the current user and SYSTEM", { skip: process.platform !== "win32" }, async () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);
  const dir = tempDir("pipe-acl");
  const name = `mf-node-acl-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
  let server = null;
  try {
    server = await startServer({ listen: `pipe://${name}`, stateDir: dir, trust, realm: "wsl-b" });
    const parsed = parseEndpoint(server.endpoint, { role: "connect" });
    const first = await namedPipeAclState(parsed.path);
    const userSid = first.userSid;
    const allowed = new Set([userSid, "S-1-5-18"]);
    const check = (state) => {
      assert.equal(state.userSid, userSid, "ACL helper reported a different user SID");
      assert.match(state.sddl, /D:P/, `pipe DACL is not protected: ${state.sddl}`);
      assert.equal(
        state.aces.length,
        allowed.size,
        `pipe DACL has the wrong ACE count: ${state.sddl} ${JSON.stringify(state.aces)}`
      );
      for (const ace of state.aces) {
        assert.equal(ace.type, "Allow", `unexpected ACE type in ${state.sddl}`);
        assert.ok(allowed.has(ace.sid), `unexpected SID ${ace.sid} in ${state.sddl}`);
        assert.equal((ace.rights & 0x1f01ff) >>> 0, 0x1f01ff, `ACE for ${ace.sid} is not full control`);
      }
      for (const sid of allowed) {
        assert.ok(state.aces.some((ace) => ace.sid === sid), `DACL does not grant ${sid}: ${state.sddl}`);
      }
    };

    check(first);

    // A same-user client must still be able to speak the protocol.
    const envelope = makeEnvelope(identity, { body: "named pipe ACL" });
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    try {
      assert.equal((await client.sendEnvelope(envelope)).payload.state, "accepted");
      assert.equal((await client.sendEnvelope(envelope)).payload.state, "duplicate");
    } finally {
      client.close();
    }

    // A client connection makes libuv create the next pipe instance; it must
    // carry the protected DACL too, not fall back to the process default.
    check(await namedPipeAclState(parsed.path));

    // Real client opens under restricted tokens: the authorized SID (SYSTEM)
    // still opens, while Everyone / ANONYMOUS LOGON / BUILTIN\Users are denied
    // by the live DACL with ERROR_ACCESS_DENIED. A non-SYSTEM test runner may
    // lack SeImpersonatePrivilege; MF_SKIP_ACL_PROBE=1 covers its apply/verify
    // path, while the denial half runs in the SYSTEM and Go test runs.
    if (process.env.MF_SKIP_ACL_PROBE !== "1") {
      const systemProbe = await runAclProbe(parsed.path, "S-1-5-18");
      assert.deepEqual(systemProbe, { opened: true }, `SYSTEM-restricted token probe: ${JSON.stringify(systemProbe)}`);
      for (const sid of ["S-1-1-0", "S-1-5-7", "S-1-5-32-545"]) {
        const denied = await runAclProbe(parsed.path, sid);
        assert.equal(denied.opened, false, `token restricted to ${sid} opened the pipe: ${JSON.stringify(denied)}`);
        assert.equal(denied.error, 5, `token restricted to ${sid} failed with ${JSON.stringify(denied)}, want ACCESS_DENIED`);
      }
    }
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("unix socket server accepts, dedups and stops cleanly", { skip: process.platform === "win32" }, async () => {
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = makeTrust([rik]);
  const dir = tempDir("unix");
  const socketPath = path.join(dir, "transport.sock");
  let server = null;
  try {
    server = await startServer({ listen: `unix://${socketPath}`, stateDir: dir, trust, realm: "wsl-b" });
    assert.equal(server.binding, "unix-socket");
    const envelope = makeEnvelope(identity, { body: "unix socket" });
    const client = await TransportClient.connect({ endpoint: server.endpoint });
    try {
      assert.equal((await client.sendEnvelope(envelope)).payload.state, "accepted");
      assert.equal((await client.sendEnvelope(envelope)).payload.state, "duplicate");
    } finally {
      client.close();
    }
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
