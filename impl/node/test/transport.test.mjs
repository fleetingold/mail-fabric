// Transport slice unit/integration tests (P2, docs/transport-v0.md).
// These use an in-process loopback server and test-only Ed25519 keys; they never
// read mailbox/role/credential data and never touch a production listener.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

import { encodeFrame, FrameDecoder, MAX_FRAME_BYTES } from "../src/transport/frame.mjs";
import { Journal, JournalError, JOURNAL_FILE } from "../src/transport/journal.mjs";
import { startServer } from "../src/transport/server.mjs";
import { createServer, TransportNotImplementedError } from "../src/transport/bindings.mjs";
import { TransportClient } from "../src/transport/client.mjs";
import { uuidv7 } from "../src/transport/uuid.mjs";
import { transportStatus } from "../src/transport/status.mjs";
import { canonicalizeBytes } from "../src/jcs.mjs";

const SIGNED_FIELDS = [
  "v", "id", "issued_at", "expires_at", "from", "to", "topic", "body", "body_type",
  "reply_to", "expect", "seq", "nonce", "headers", "ext",
];

function makeKeyPair() {
  const pair = crypto.generateKeyPairSync("ed25519");
  return {
    privateKey: pair.privateKey,
    publicKeyB64: pair.publicKey.export({ format: "jwk" }).x,
  };
}

function envelopeFor(keyPair, body = "transport test") {
  const env = {
    v: 0,
    id: uuidv7(),
    issued_at: "2026-12-11T04:00:00.000Z",
    expires_at: "2026-12-18T04:00:00.000Z",
    from: {
      realm: "win-a",
      kind: "session",
      id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      key_id: "sak-test",
    },
    to: { realm: "wsl-b", kind: "role", id: "ops" },
    topic: "task",
    body,
    body_type: "text/plain",
    reply_to: null,
    expect: "ack",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    headers: { classification: "internal" },
    ext: {},
  };
  const signed = {};
  for (const field of SIGNED_FIELDS) signed[field] = env[field];
  env.sig = {
    alg: "Ed25519",
    key_id: "sak-test",
    value: crypto.sign(null, canonicalizeBytes(signed), keyPair.privateKey).toString("base64url"),
  };
  env.cert = { sak_cert: "", rik_fingerprint: `SHA256:${"0".repeat(64)}` };
  return env;
}

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-node-${tag}-`));
}

test("frame codec round-trips and rejects invalid lengths", () => {
  const frame = encodeFrame({ type: "hello", v: 0 });
  const frames = [];
  const decoder = new FrameDecoder((value) => frames.push(value), (err) => assert.fail(err.message));
  decoder.push(frame.subarray(0, 2));
  decoder.push(frame.subarray(2));
  assert.deepEqual(frames, [{ type: "hello", v: 0 }]);

  assert.throws(() => encodeFrame({ body: "x".repeat(MAX_FRAME_BYTES) }), /limit/);

  const zero = Buffer.alloc(4);
  const errors = [];
  const bad = new FrameDecoder(() => {}, (err) => errors.push(err));
  bad.push(zero);
  assert.equal(errors[0]?.code, "E_PROTO");

  const huge = Buffer.alloc(4);
  huge.writeUInt32BE(MAX_FRAME_BYTES + 1, 0);
  const tooLarge = new FrameDecoder(() => {}, (err) => errors.push(err));
  tooLarge.push(huge);
  assert.equal(errors[1]?.code, "E_TOO_LARGE");

  const malformed = Buffer.alloc(4);
  malformed.writeUInt32BE(3, 0);
  const invalid = new FrameDecoder(() => {}, (err) => errors.push(err));
  invalid.push(Buffer.concat([malformed, Buffer.from("not")]));
  assert.equal(errors[2]?.code, "E_PROTO");
});

test("journal makes dedup and spool durability one record", () => {
  const dir = tempDir("journal");
  try {
    const journal = Journal.open(dir);
    const envelope = envelopeFor(makeKeyPair());
    const appended = journal.accept("win-a", envelope.id, envelope);
    assert.equal(appended.duplicate, false);
    assert.equal(appended.bytes, fs.statSync(path.join(dir, JOURNAL_FILE)).size);
    // Re-open through a fresh handle to prove durability.
    const reopened = Journal.open(dir);
    assert.equal(reopened.size, 1);
    assert.equal(reopened.has("win-a", envelope.id), true);
    assert.deepEqual(reopened.accept("win-a", envelope.id, envelope), { duplicate: true });
    assert.equal(reopened.size, 1);
    assert.equal(reopened.list()[0].envelope.id, envelope.id);

    fs.appendFileSync(path.join(dir, JOURNAL_FILE), "{\"partial\":");
    assert.throws(() => Journal.open(dir), JournalError);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("loopback server accepts, dedups and rejects a tampered envelope", async () => {
  const keyPair = makeKeyPair();
  const dir = tempDir("server");
  let server = null;
  try {
    server = await startServer({ stateDir: dir, publicKeyB64: keyPair.publicKeyB64, realm: "wsl-b" });
    const envelope = envelopeFor(keyPair);

    let client = await TransportClient.connect({ endpoint: server.endpoint });
    assert.equal(client.hello.impl, "node");
    assert.equal((await client.sendEnvelope(envelope)).payload.state, "accepted");
    assert.equal((await client.sendEnvelope(envelope)).payload.state, "duplicate");

    const tampered = structuredClone(envelopeFor(keyPair));
    tampered.body = `${tampered.body} tampered`;
    const rejected = await client.sendEnvelope(tampered);
    assert.equal(rejected.payload.state, "rejected");
    assert.equal(rejected.payload.code, "E_SIGNATURE");
    assert.equal(rejected.payload.ack_for, tampered.id);
    client.close();
    await server.close();
    server = null;

    server = await startServer({ stateDir: dir, publicKeyB64: keyPair.publicKeyB64, realm: "wsl-b" });
    client = await TransportClient.connect({ endpoint: server.endpoint });
    assert.equal((await client.sendEnvelope(envelope)).payload.state, "duplicate");
    assert.equal(server.journal.size, 1);
    client.close();
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("transport status is explicit about unimplemented bindings", () => {
  const status = transportStatus();
  assert.equal(status.bindings["loopback-ipc"].status, "IMPLEMENTED");
  for (const binding of ["unix-socket", "named-pipe", "quic", "wss", "tls"]) {
    assert.equal(status.bindings[binding].status, "NOT_IMPLEMENTED");
  }
});

test("transport factory resolves loopback and fails closed for QUIC/WSS", async () => {
  const keyPair = makeKeyPair();
  const dir = tempDir("factory");
  let server = null;
  try {
    server = await createServer("loopback-ipc", { stateDir: dir, publicKeyB64: keyPair.publicKeyB64, realm: "wsl-b" });
    assert.match(server.endpoint, /^tcp:\/\/127\.0\.0\.1:\d+$/);
    for (const binding of ["quic", "wss", "unix-socket", "named-pipe"]) {
      await assert.rejects(
        createServer(binding, {}),
        (err) => err instanceof TransportNotImplementedError && err.status === "NOT_IMPLEMENTED" && err.binding === binding
      );
    }
  } finally {
    if (server) await server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
