// Client inbound API tests (local P2 state, synthetic data).
// No mailbox, role, presence, wake or ledger file is read or written; every
// state directory is a fresh OS temp directory.

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { Journal } from "../src/transport/journal.mjs";
import { startServer } from "../src/transport/server.mjs";
import { TransportClient } from "../src/transport/client.mjs";
import { TrustStore } from "../src/transport/trust.mjs";
import {
  listPeers,
  projectPeers,
  receiveClaim,
  ackComplete,
  releaseClaim,
  maintainInbound,
  InboundError,
  INBOUND_ERROR_CODES,
  CLIENT_INBOUND_DIR,
  CLIENT_INBOUND_STATE_FILE,
} from "../src/transport/client-inbound.mjs";
import {
  makeRik,
  makeIdentity,
  makeEnvelope,
  trustDocument,
  writeTrustFile,
  SESSION_ID,
} from "../../../conformance/l3/fixtures.mjs";

const execFileAsync = promisify(execFile);
const MAIN = fileURLToPath(new URL("../src/main.mjs", import.meta.url));
const T0 = "2026-12-16T00:00:00.000Z";
const T0_MS = Date.parse(T0);
const DAY_MS = 24 * 60 * 60 * 1000;

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-client-inbound-${tag}-`));
}

function iso(offsetMs) {
  return new Date(T0_MS + offsetMs).toISOString();
}

function envelopeFor(index, { realm = "win-a", id = null, body = null } = {}) {
  const msgId = id ?? `0193f1a2-7c4d-7e8f-9a01-${String(index).padStart(12, "0")}`;
  return {
    v: 0,
    id: msgId,
    issued_at: T0,
    expires_at: iso(7 * DAY_MS),
    from: {
      realm,
      kind: "session",
      id: SESSION_ID,
      key_id: `sak-${realm}-1`,
    },
    to: { realm: "wsl-b", kind: "role", id: "ops" },
    topic: "task",
    body: body ?? `message-${index}`,
    body_type: "text/plain",
    reply_to: null,
    expect: "ack",
    seq: index,
    nonce: `N${String(index).padStart(21, "0")}`,
    headers: { classification: "internal" },
    ext: {},
  };
}

function seedEnvelopes(dir, specs) {
  const journal = Journal.open(dir, { now: new Date(T0_MS) });
  const results = [];
  for (let index = 0; index < specs.length; index++) {
    const spec = specs[index];
    const envelope =
      spec.envelope ??
      envelopeFor(spec.index ?? index + 1, { realm: spec.realm ?? "win-a", id: spec.id, body: spec.body });
    const atMs = spec.atMs ?? index * 1000;
    results.push(
      journal.accept({
        originRealm: envelope.from.realm,
        msgId: envelope.id,
        keyId: envelope.from.key_id,
        nonce: envelope.nonce,
        envelope,
        receivedAt: iso(atMs),
        now: new Date(T0_MS + atMs),
      })
    );
  }
  return results;
}

function seedMessages(dir, count, { realm = "win-a", startAtMs = 0 } = {}) {
  const journal = Journal.open(dir, { now: new Date(T0_MS) });
  const envelopes = [];
  for (let index = 1; index <= count; index++) {
    const envelope = envelopeFor(index, { realm });
    const atMs = startAtMs + (index - 1) * 1000;
    const result = journal.accept({
      originRealm: realm,
      msgId: envelope.id,
      keyId: envelope.from.key_id,
      nonce: envelope.nonce,
      envelope,
      receivedAt: iso(atMs),
      now: new Date(T0_MS + atMs),
    });
    assert.equal(result.duplicate, false);
    assert.equal(result.replay, undefined);
    envelopes.push(envelope);
  }
  return envelopes;
}

function statePath(dir) {
  return path.join(dir, CLIENT_INBOUND_DIR, CLIENT_INBOUND_STATE_FILE);
}

function readState(dir) {
  return JSON.parse(fs.readFileSync(statePath(dir), "utf8"));
}

test("peers reports trust-store realm identities without liveness", () => {
  const rikA = makeRik("win-a", "rik-win-a-1");
  const rikB = makeRik("wsl-b", "rik-wsl-b-1");
  const dir = tempDir("peers");
  const trustFile = writeTrustFile(dir, [rikA, rikB]);

  const result = listPeers({ realm: "win-a", trustFile });
  assert.equal(result.ok, true);
  assert.equal(result.type, "mf-client-peers");
  assert.equal(result.self.realm, "win-a");
  assert.equal(result.self.rik_key_id, "rik-win-a-1");
  assert.equal(result.peers.length, 1);
  assert.equal(result.peers[0].realm, "wsl-b");
  assert.equal(result.peers[0].rik_key_id, "rik-wsl-b-1");
  assert.match(result.peers[0].rik_fingerprint, /^SHA256:[0-9a-f]{64}$/);
  assert.equal(result.count, 1);
  assert.equal(result.online_inferred, false);
  assert.equal(result.liveness, "not_reported");
  assert.equal(result.mapped, false);
  assert.deepEqual(result.mapping.peers, []);
  assert.deepEqual(result.mapping.roles, []);
  assert.equal(result.mapping.mapped, false);
  assert.equal(result.mapping.principal, null);
  for (const peer of result.peers) {
    assert.equal("online" in peer, false);
    assert.equal("status" in peer, false);
    assert.equal("presence" in peer, false);
  }

  const noSelf = listPeers({ realm: "win-a", trust: new TrustStore(trustDocument([rikB])) });
  assert.equal(noSelf.self, null);
  assert.equal(noSelf.peers.length, 1);
  assert.equal(noSelf.peers[0].realm, "wsl-b");

  assert.throws(
    () => listPeers({ realm: "BAD", trustFile }),
    (err) => err instanceof InboundError && err.code === "E_PROTO"
  );
});

test("receive-claim returns stable msg_id/envelope/claim receipt and no duplicate while leased", () => {
  const dir = tempDir("claim");
  const envelopes = seedMessages(dir, 2);

  const first = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 60_000,
    limit: 10,
    now: iso(100),
  });
  assert.equal(first.ok, true);
  assert.equal(first.type, "mf-client-receive-claim");
  assert.equal(first.count, 2);
  for (const [index, item] of first.items.entries()) {
    assert.equal(item.msg_id, envelopes[index].id);
    assert.deepEqual(item.envelope, envelopes[index]);
    assert.equal(item.origin_realm, "win-a");
    assert.equal(item.dedup_key, `win-a:${envelopes[index].id}`);
    assert.equal(item.receipt.v, 0);
    assert.equal(item.receipt.type, "mf-client-claim-receipt");
    assert.equal(item.receipt.msg_id, item.msg_id);
    assert.equal(item.receipt.consumer, "consumer-a");
    assert.match(item.receipt.lease_id, /^lease-[0-9a-f-]+$/);
    assert.equal(item.receipt.lease_expires_at, iso(100 + 60_000));
    assert.equal(item.receipt.attempt, 1);
    assert.equal(item.receipt.state, "claimed");
  }

  assert.equal(first.envelopes.length, first.items.length);
  assert.equal(first.deliveries.length, first.items.length);
  for (const [index, delivery] of first.deliveries.entries()) {
    assert.deepEqual(first.envelopes[index], first.items[index].envelope);
    assert.equal(delivery.messageId, first.items[index].msg_id);
    assert.equal(delivery.deliveryToken, first.items[index].receipt.lease_id);
    assert.equal(delivery.leaseExpiresAt, first.items[index].receipt.lease_expires_at);
    assert.match(delivery.leaseExpiresAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/);
    assert.equal(delivery.attempt, 1);
  }

  const second = receiveClaim({
    stateDir: dir,
    consumer: "consumer-b",
    ttlMs: 60_000,
    limit: 10,
    now: iso(200),
  });
  assert.equal(second.count, 0);
  assert.equal(second.stats.leased, 2);
  assert.deepEqual(second.envelopes, []);
  assert.deepEqual(second.deliveries, []);

  const own = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 60_000,
    limit: 10,
    now: iso(300),
  });
  assert.equal(own.count, 0);

  assert.deepEqual(fs.readdirSync(dir).sort(), ["client-inbound", "transport-journal.jsonl"]);
  assert.deepEqual(fs.readdirSync(path.join(dir, CLIENT_INBOUND_DIR)).sort(), [CLIENT_INBOUND_STATE_FILE]);
});

test("lease expiry redelivers with a new lease and rejects the stale ack", () => {
  const dir = tempDir("expiry");
  const [envelope] = seedMessages(dir, 1);

  const first = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 1000,
    limit: 1,
    now: iso(0),
  });
  assert.equal(first.count, 1);
  const lease1 = first.items[0].receipt.lease_id;

  const early = receiveClaim({
    stateDir: dir,
    consumer: "consumer-b",
    ttlMs: 1000,
    limit: 1,
    now: iso(999),
  });
  assert.equal(early.count, 0);

  const expiredAck = ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId: lease1,
    now: iso(1000),
  });
  assert.equal(expiredAck.ok, false);
  assert.equal(expiredAck.status, "expired");
  assert.equal(expiredAck.code, "E_LEASE_EXPIRED");
  assert.equal(expiredAck.num, 3005);
  assert.equal(expiredAck.terminal, true);
  assert.equal(expiredAck.redeliver, true);
  assert.equal(expiredAck.retry, false);

  const redelivered = receiveClaim({
    stateDir: dir,
    consumer: "consumer-b",
    ttlMs: 1000,
    limit: 1,
    now: iso(1000),
  });
  assert.equal(redelivered.count, 1);
  assert.equal(redelivered.items[0].msg_id, envelope.id);
  const lease2 = redelivered.items[0].receipt.lease_id;
  assert.notEqual(lease2, lease1);
  assert.equal(redelivered.items[0].receipt.attempt, 2);
  assert.equal(redelivered.items[0].receipt.lease_expires_at, iso(2000));

  const staleAck = ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId: lease1,
    now: iso(1001),
  });
  assert.equal(staleAck.status, "expired");
  assert.equal(staleAck.code, "E_LEASE_EXPIRED");
  const stillLeased = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 1000,
    limit: 1,
    now: iso(1001),
  });
  assert.equal(stillLeased.count, 0);

  const ack = ackComplete({
    stateDir: dir,
    consumer: "consumer-b",
    leaseId: lease2,
    msgId: envelope.id,
    now: iso(1002),
  });
  assert.equal(ack.status, "acked");
  assert.equal(ack.duplicate, false);
  assert.equal(ack.state, "completed");
  assert.equal(ack.code, null);
  assert.equal(ack.num, null);

  const afterComplete = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 1000,
    limit: 1,
    now: iso(5000),
  });
  assert.equal(afterComplete.count, 0);
});

test("ack-complete retry is idempotent and duplicate ack returns the same completion", () => {
  const dir = tempDir("ack");
  const [envelope] = seedMessages(dir, 1);

  const claim = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 60_000,
    limit: 1,
    now: iso(0),
  });
  const leaseId = claim.items[0].receipt.lease_id;

  const first = ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId,
    msgId: envelope.id,
    now: iso(100),
  });
  assert.equal(first.ok, true);
  assert.equal(first.status, "acked");
  assert.equal(first.duplicate, false);
  assert.equal(first.state, "completed");
  assert.equal(first.completed_at, iso(100));
  assert.equal(first.code, null);

  const retry = ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId,
    now: iso(5000),
  });
  assert.equal(retry.ok, true);
  assert.equal(retry.status, "duplicate");
  assert.equal(retry.duplicate, true);
  assert.equal(retry.state, "completed");
  assert.equal(retry.completed_at, first.completed_at);
  assert.equal(retry.code, "E_DUPLICATE");
  assert.equal(retry.num, 4003);
  assert.equal(retry.informational, true);

  const wrongConsumer = ackComplete({
    stateDir: dir,
    consumer: "consumer-b",
    leaseId,
    now: iso(5100),
  });
  assert.equal(wrongConsumer.ok, false);
  assert.equal(wrongConsumer.status, "not_found");
  assert.equal(wrongConsumer.code, "E_DELIVERY_FAILED");
  assert.equal(wrongConsumer.num, 4002);
  assert.equal(wrongConsumer.retry, false);
  assert.equal(wrongConsumer.redeliver, false);

  assert.throws(
    () =>
      ackComplete({
        stateDir: dir,
        consumer: "consumer-a",
        leaseId,
        outcome: "failed",
        now: iso(5200),
      }),
    (err) => err instanceof InboundError && err.code === "E_UNSUPPORTED" && err.num === 1002
  );
  assert.throws(
    () =>
      ackComplete({
        stateDir: dir,
        consumer: "consumer-a",
        leaseId: "guard-token-not-a-delivery-lease",
        now: iso(5200),
      }),
    (err) => err instanceof InboundError && err.code === "E_PROTO" && err.num === 1000
  );

  const unknownLease = ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId: "lease-00000000-0000-7000-8000-000000000000",
    now: iso(5300),
  });
  assert.equal(unknownLease.ok, false);
  assert.equal(unknownLease.status, "not_found");
  assert.equal(unknownLease.code, "E_DELIVERY_FAILED");
  assert.equal(unknownLease.num, 4002);
  assert.equal(unknownLease.retry, false);
  assert.equal(unknownLease.redeliver, false);

  const later = receiveClaim({
    stateDir: dir,
    consumer: "consumer-b",
    ttlMs: 60_000,
    limit: 1,
    now: iso(60_000),
  });
  assert.equal(later.count, 0);
});

test("dedup boundary is (origin_realm,msg_id): duplicates collapse, same msg_id across realms are distinct", () => {
  const dir = tempDir("dedup");
  const msgId = "0193f1a2-7c4d-7e8f-9a01-000000000042";
  const envelopeA = envelopeFor(42, { realm: "win-a", id: msgId, body: "from win-a" });
  const envelopeB = envelopeFor(43, { realm: "wsl-b", id: msgId, body: "from wsl-b" });

  const results = seedEnvelopes(dir, [
    { envelope: envelopeA, atMs: 0 },
    { envelope: envelopeA, atMs: 1000 },
    { envelope: envelopeB, atMs: 2000 },
  ]);
  assert.equal(results[0].duplicate, false);
  assert.equal(results[1].duplicate, true);
  assert.equal(results[2].duplicate, false);

  const claim = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 60_000,
    limit: 10,
    now: iso(3000),
  });
  assert.equal(claim.count, 2);
  assert.deepEqual(
    claim.items.map((item) => item.dedup_key).sort(),
    [`win-a:${msgId}`, `wsl-b:${msgId}`].sort()
  );
  assert.deepEqual(claim.items.map((item) => item.msg_id), [msgId, msgId]);
  assert.equal(new Set(claim.items.map((item) => item.dedup_key)).size, 2);
});

test("read-only journal scan ignores an incomplete active tail and never truncates the journal", () => {
  const dir = tempDir("tail");
  const [envelope] = seedMessages(dir, 1);
  const journalFile = path.join(dir, "transport-journal.jsonl");
  const partial = '{"v":0,"type":"accepted","key":"win-a:';
  fs.appendFileSync(journalFile, partial, "utf8");
  const before = fs.readFileSync(journalFile);

  const claim = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 60_000,
    limit: 10,
    now: iso(100),
  });
  assert.equal(claim.count, 1);
  assert.equal(claim.items[0].msg_id, envelope.id);

  const after = fs.readFileSync(journalFile);
  assert.equal(after.equals(before), true);
});

test("two concurrent consumers never receive the same message", async () => {
  const dir = tempDir("double");
  seedMessages(dir, 6);

  const run = (consumer) =>
    execFileAsync(
      process.execPath,
      [
        MAIN,
        "client-receive-claim",
        "--state-dir",
        dir,
        "--consumer",
        consumer,
        "--limit",
        "3",
        "--ttl-ms",
        "60000",
        "--now",
        iso(1000),
      ],
      { encoding: "utf8", timeout: 30_000 }
    );
  const [outA, outB] = await Promise.all([run("consumer-a"), run("consumer-b")]);
  const resultA = JSON.parse(outA.stdout.trim());
  const resultB = JSON.parse(outB.stdout.trim());
  assert.equal(resultA.ok, true);
  assert.equal(resultB.ok, true);
  assert.equal(resultA.count, 3);
  assert.equal(resultB.count, 3);

  const ids = [...resultA.items, ...resultB.items].map((item) => item.msg_id);
  assert.equal(ids.length, 6);
  assert.equal(new Set(ids).size, 6);

  const state = readState(dir);
  const leases = Object.values(state.messages).map((record) => record.lease_id);
  assert.equal(leases.length, 6);
  assert.equal(new Set(leases).size, 6);
});

test("state survives a restart: an active lease is held and completed messages are not redelivered", () => {
  const dir = tempDir("restart");
  seedMessages(dir, 2);

  const first = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 1000,
    limit: 1,
    now: iso(0),
  });
  assert.equal(first.count, 1);
  const msgId = first.items[0].msg_id;
  const lease1 = first.items[0].receipt.lease_id;

  // Simulate a restart: a fresh call has no in-memory state and a leftover
  // atomic-write temp file from an interrupted writer must be ignored.
  fs.writeFileSync(
    path.join(dir, CLIENT_INBOUND_DIR, `${CLIENT_INBOUND_STATE_FILE}.999.dead.tmp`),
    "partial",
    "utf8"
  );
  const replay = receiveClaim({
    stateDir: dir,
    consumer: "consumer-b",
    ttlMs: 1000,
    limit: 10,
    now: iso(500),
  });
  assert.equal(replay.count, 1);
  assert.notEqual(replay.items[0].msg_id, msgId);
  const second = replay.items[0];
  const secondAck = ackComplete({
    stateDir: dir,
    consumer: "consumer-b",
    leaseId: second.receipt.lease_id,
    now: iso(600),
  });
  assert.equal(secondAck.duplicate, false);

  const redelivered = receiveClaim({
    stateDir: dir,
    consumer: "consumer-b",
    ttlMs: 1000,
    limit: 10,
    now: iso(1000),
  });
  assert.equal(redelivered.count, 1);
  assert.equal(redelivered.items[0].msg_id, msgId);
  const lease2 = redelivered.items[0].receipt.lease_id;
  assert.notEqual(lease2, lease1);
  assert.equal(redelivered.items[0].receipt.attempt, 2);

  const stale = ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId: lease1,
    now: iso(1001),
  });
  assert.equal(stale.status, "expired");
  assert.equal(stale.code, "E_LEASE_EXPIRED");
  const done = ackComplete({
    stateDir: dir,
    consumer: "consumer-b",
    leaseId: lease2,
    now: iso(1002),
  });
  assert.equal(done.status, "acked");
  assert.equal(done.duplicate, false);
  const retry = ackComplete({
    stateDir: dir,
    consumer: "consumer-b",
    leaseId: lease2,
    now: iso(1003),
  });
  assert.equal(retry.status, "duplicate");
  assert.equal(retry.duplicate, true);
  assert.equal(retry.completed_at, iso(1002));

  const settled = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 1000,
    limit: 10,
    now: iso(5000),
  });
  assert.equal(settled.count, 0);

  const dry = maintainInbound({ stateDir: dir, now: iso(5000) });
  assert.equal(dry.dry_run, true);
  assert.equal(dry.stale_tmp.length, 1);
  assert.equal(dry.prune_completed.length, 0); // the broker journal still holds both keys
  const applied = maintainInbound({ stateDir: dir, now: iso(5000), apply: true });
  assert.equal(applied.ok, true);
  assert.equal(applied.applied.removed_tmp, 1);
  assert.equal(
    fs.readdirSync(path.join(dir, CLIENT_INBOUND_DIR)).some((name) => name.endsWith(".tmp")),
    false
  );
});

test("maintenance dry-runs, reclaims expired leases, and only prunes completed records absent from the journal", () => {
  const dir = tempDir("maint");
  seedMessages(dir, 2);

  const claim = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 1000,
    limit: 2,
    now: iso(0),
  });
  assert.equal(claim.count, 2);
  const [item0, item1] = claim.items;
  ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId: item0.receipt.lease_id,
    now: iso(100),
  });

  const dry = maintainInbound({ stateDir: dir, now: iso(5000), completedRetentionMs: 1000 });
  assert.equal(dry.dry_run, true);
  assert.equal(dry.expired_leases.length, 1);
  assert.equal(dry.expired_leases[0].dedup_key, item1.dedup_key);
  assert.equal(dry.prune_completed.length, 0);
  const beforeState = readState(dir);
  assert.equal(beforeState.messages[item1.dedup_key].state, "leased");

  const applied = maintainInbound({
    stateDir: dir,
    now: iso(5000),
    completedRetentionMs: 1000,
    apply: true,
  });
  assert.equal(applied.ok, true);
  assert.equal(applied.applied.expired_leases, 1);
  assert.equal(applied.applied.pruned_completed, 0);
  const afterState = readState(dir);
  assert.equal(afterState.messages[item1.dedup_key].state, "available");
  assert.ok(afterState.messages[item0.dedup_key]);

  // Retention 0 disables completed pruning.
  fs.rmSync(path.join(dir, "transport-journal.jsonl"));
  const disabled = maintainInbound({
    stateDir: dir,
    now: iso(5000),
    completedRetentionMs: 0,
    apply: true,
  });
  assert.equal(disabled.prune_completed.length, 0);
  assert.ok(readState(dir).messages[item0.dedup_key]);

  const pruned = maintainInbound({
    stateDir: dir,
    now: iso(5000),
    completedRetentionMs: 1000,
    apply: true,
  });
  assert.equal(pruned.ok, true);
  assert.equal(pruned.prune_completed.length, 1);
  assert.equal(pruned.applied.pruned_completed, 1);
  const finalState = readState(dir);
  assert.equal(finalState.messages[item0.dedup_key], undefined);
  assert.ok(finalState.messages[item1.dedup_key]);
});

test("corrupt complete journal lines and corrupt/tampered state fail closed", () => {
  const dir = tempDir("bad");
  assert.throws(
    () => receiveClaim({ stateDir: dir, consumer: "bad consumer", now: iso(0) }),
    (err) => err instanceof InboundError && err.code === "E_PROTO"
  );
  assert.throws(
    () => receiveClaim({ stateDir: dir, consumer: "consumer-a", ttlMs: 0, now: iso(0) }),
    (err) => err instanceof InboundError && err.code === "E_PROTO"
  );
  assert.throws(
    () => receiveClaim({ stateDir: dir, consumer: "consumer-a", limit: 0, now: iso(0) }),
    (err) => err instanceof InboundError && err.code === "E_PROTO"
  );

  fs.writeFileSync(path.join(dir, "transport-journal.jsonl"), "{not-json}\n", "utf8");
  assert.throws(
    () => receiveClaim({ stateDir: dir, consumer: "consumer-a", now: iso(0) }),
    (err) => err instanceof InboundError && err.code === "E_INTERNAL"
  );

  const corruptDir = tempDir("badstate");
  fs.mkdirSync(path.join(corruptDir, CLIENT_INBOUND_DIR), { recursive: true });
  fs.writeFileSync(statePath(corruptDir), "{}\n", "utf8");
  assert.throws(
    () => receiveClaim({ stateDir: corruptDir, consumer: "consumer-a", now: iso(0) }),
    (err) => err instanceof InboundError && err.code === "E_INTERNAL"
  );

  const tamperDir = tempDir("tamper");
  seedMessages(tamperDir, 1);
  receiveClaim({ stateDir: tamperDir, consumer: "consumer-a", now: iso(0) });
  const state = readState(tamperDir);
  const key = Object.keys(state.messages)[0];
  state.messages[key].envelope.body = "tampered";
  fs.writeFileSync(statePath(tamperDir), `${JSON.stringify(state)}\n`, "utf8");
  assert.throws(
    () => receiveClaim({ stateDir: tamperDir, consumer: "consumer-b", now: iso(100) }),
    (err) => err instanceof InboundError && err.code === "E_INTERNAL"
  );
});

test("transport server accepted envelope is claimable through the client inbound API", async () => {
  const dir = tempDir("e2e");
  const rik = makeRik("win-a", "rik-win-a-1");
  const identity = makeIdentity({ rik, subject: { kind: "session", id: SESSION_ID } });
  const trust = new TrustStore(trustDocument([rik]));
  const envelope = makeEnvelope(identity, {
    body: "client inbound e2e",
    to: { realm: "wsl-b", kind: "role", id: "ops" },
  });
  let server = null;
  let client = null;
  try {
    server = await startServer({ stateDir: dir, trust, realm: "wsl-b" });
    client = await TransportClient.connect({ endpoint: server.endpoint });
    const ack = await client.sendEnvelope(envelope);
    assert.equal(ack.payload.state, "accepted");

    const claim = receiveClaim({
      stateDir: dir,
      consumer: "bridge-test",
      ttlMs: 60_000,
      limit: 10,
      now: new Date(),
    });
    assert.equal(claim.count, 1);
    assert.equal(claim.items[0].msg_id, envelope.id);
    assert.equal(claim.items[0].origin_realm, "win-a");
    assert.deepEqual(claim.items[0].envelope, envelope);

    const done = ackComplete({
      stateDir: dir,
      consumer: "bridge-test",
      leaseId: claim.items[0].receipt.lease_id,
      now: new Date(),
    });
    assert.equal(done.duplicate, false);

    const duplicate = await client.sendEnvelope(envelope);
    assert.equal(duplicate.payload.state, "duplicate");
    const empty = receiveClaim({
      stateDir: dir,
      consumer: "bridge-test",
      ttlMs: 60_000,
      limit: 10,
      now: new Date(),
    });
    assert.equal(empty.count, 0);
    assert.deepEqual(fs.readdirSync(dir).sort(), ["client-inbound", "transport-journal.jsonl"]);
  } finally {
    if (client) client.close();
    if (server) await server.close();
  }
});

test("inbound error codes match the frozen spec/errors.v0.json table", () => {
  const spec = JSON.parse(
    fs.readFileSync(new URL("../../../../../spec/errors.v0.json", import.meta.url), "utf8")
  );
  const byCode = new Map(spec.codes.map((entry) => [entry.code, entry]));
  const expected = [
    "E_PROTO",
    "E_UNSUPPORTED",
    "E_LEASE_EXPIRED",
    "E_DUPLICATE",
    "E_PRINCIPAL_UNKNOWN",
    "E_DELIVERY_FAILED",
    "E_RATE_LIMIT",
    "E_QUOTA",
    "E_TTL_EXPIRED",
    "E_UNAVAILABLE",
    "E_INTERNAL",
  ];
  assert.deepEqual(Object.keys(INBOUND_ERROR_CODES).sort(), expected.slice().sort());
  for (const code of expected) {
    const entry = byCode.get(code);
    assert.ok(entry, `spec/errors.v0.json is missing ${code}`);
    const meta = INBOUND_ERROR_CODES[code];
    assert.equal(meta.code, entry.code);
    assert.equal(meta.num, entry.num);
    assert.equal(meta.retryable, entry.retryable);
    assert.equal(meta.terminal, entry.terminal);
    assert.equal(meta.informational, entry.informational);
  }
});

test("release forfeits an active lease immediately and allows immediate redelivery", () => {
  const dir = tempDir("release");
  const [envelope] = seedMessages(dir, 1);
  const first = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 60_000,
    limit: 1,
    now: iso(0),
  });
  const lease1 = first.items[0].receipt.lease_id;

  const wrong = releaseClaim({
    stateDir: dir,
    consumer: "consumer-b",
    leaseId: lease1,
    msgId: envelope.id,
    now: iso(100),
  });
  assert.equal(wrong.status, "not_found");
  assert.equal(wrong.ok, false);
  assert.equal(wrong.code, "E_DELIVERY_FAILED");
  const still = receiveClaim({
    stateDir: dir,
    consumer: "consumer-b",
    ttlMs: 60_000,
    limit: 1,
    now: iso(200),
  });
  assert.equal(still.count, 0);

  const released = releaseClaim({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId: lease1,
    msgId: envelope.id,
    now: iso(300),
  });
  assert.equal(released.status, "released");
  assert.equal(released.ok, true);
  assert.equal(released.released, true);
  assert.equal(released.state, "available");
  assert.equal(released.redeliver, true);
  assert.equal(released.code, null);

  const redelivered = receiveClaim({
    stateDir: dir,
    consumer: "consumer-b",
    ttlMs: 60_000,
    limit: 1,
    now: iso(301),
  });
  assert.equal(redelivered.count, 1);
  assert.equal(redelivered.items[0].msg_id, envelope.id);
  assert.equal(redelivered.items[0].receipt.attempt, 2);
  const lease2 = redelivered.items[0].receipt.lease_id;
  assert.notEqual(lease2, lease1);

  const staleAck = ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId: lease1,
    now: iso(302),
  });
  assert.equal(staleAck.status, "expired");
  assert.equal(staleAck.code, "E_LEASE_EXPIRED");
  assert.equal(staleAck.num, 3005);
  assert.equal(staleAck.redeliver, true);

  const repeatedRelease = releaseClaim({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId: lease1,
    now: iso(303),
  });
  assert.equal(repeatedRelease.status, "expired");
  assert.equal(repeatedRelease.redeliver, true);

  const ack = ackComplete({
    stateDir: dir,
    consumer: "consumer-b",
    leaseId: lease2,
    now: iso(304),
  });
  assert.equal(ack.status, "acked");
  assert.equal(ack.code, null);

  const releaseCompleted = releaseClaim({
    stateDir: dir,
    consumer: "consumer-b",
    leaseId: lease2,
    now: iso(305),
  });
  assert.equal(releaseCompleted.status, "expired");
  assert.equal(releaseCompleted.redeliver, false);
  assert.equal(releaseCompleted.code, "E_LEASE_EXPIRED");
});

test("peer projection requires explicit principal + mappings and fabricates no session or presence", () => {
  const rikA = makeRik("win-a", "rik-win-a-1");
  const rikB = makeRik("wsl-b", "rik-wsl-b-1");
  const dir = tempDir("peers-map");
  const trustFile = writeTrustFile(dir, [rikA, rikB]);

  const unmapped = listPeers({ realm: "win-a", trustFile, mapping: {} });
  assert.equal(unmapped.mapped, false);
  assert.equal(unmapped.mapping.mapped, false);
  assert.equal(unmapped.mapping.principal, null);
  assert.deepEqual(unmapped.mapping.peers, []);
  assert.deepEqual(unmapped.mapping.roles, []);
  assert.deepEqual(unmapped.mapping.counts, { peers: 0, roles: 0 });
  assert.equal(unmapped.mapping.online_inferred, false);

  const principalWithoutBindings = listPeers({
    realm: "win-a",
    trustFile,
    mapping: { principal: "dsh-bridge" },
  });
  assert.equal(principalWithoutBindings.mapped, false);
  assert.deepEqual(principalWithoutBindings.mapping.peers, []);
  assert.deepEqual(principalWithoutBindings.mapping.roles, []);

  const mapping = {
    principal: "dsh-bridge",
    roleBindings: [{ role: "ops", sessionId: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70" }],
    peerBindings: [{ realm: "wsl-b", sessionId: "sess_0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71" }],
  };
  const mapped = listPeers({ realm: "win-a", trustFile, mapping });
  assert.equal(mapped.mapped, true);
  assert.equal(mapped.mapping.principal, "dsh-bridge");
  assert.deepEqual(mapped.mapping.peers, [
    { realm: "wsl-b", sessionId: "sess_0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71" },
  ]);
  assert.deepEqual(mapped.mapping.roles, [
    { role: "ops", sessionId: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70" },
  ]);
  assert.deepEqual(mapped.mapping.counts, { peers: 1, roles: 1 });
  for (const row of [...mapped.mapping.peers, ...mapped.mapping.roles]) {
    assert.equal("status" in row, false);
    assert.equal("online" in row, false);
    assert.equal("presence" in row, false);
  }
  assert.equal(mapped.mapping.online_inferred, false);
  assert.equal(mapped.mapping.liveness, "not_reported");

  assert.throws(
    () =>
      projectPeers({
        peers: [{ realm: "win-a" }, { realm: "wsl-b" }],
        mapping: {
          principal: "dsh-bridge",
          peerBindings: [{ realm: "unknown-realm", sessionId: "sess_x" }],
        },
      }),
    (err) => err instanceof InboundError && err.code === "E_PRINCIPAL_UNKNOWN" && err.num === 2003
  );
  assert.throws(
    () =>
      projectPeers({
        peers: [{ realm: "win-a" }],
        mapping: { principal: "BAD", roleBindings: [{ role: "ops", sessionId: "s1" }] },
      }),
    (err) => err instanceof InboundError && err.code === "E_PROTO" && err.num === 1000
  );
});

test("rejected/unsupported ack outcome does not ack, mutate or decide DSH dead-letter", () => {
  const dir = tempDir("rejected");
  seedMessages(dir, 1);
  const claim = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 60_000,
    limit: 1,
    now: iso(0),
  });
  const leaseId = claim.items[0].receipt.lease_id;

  assert.throws(
    () =>
      ackComplete({
        stateDir: dir,
        consumer: "consumer-a",
        leaseId,
        outcome: "rejected",
        now: iso(100),
      }),
    (err) =>
      err instanceof InboundError &&
      err.code === "E_UNSUPPORTED" &&
      err.num === 1002 &&
      err.terminal === true
  );

  const state = readState(dir);
  const record = Object.values(state.messages)[0];
  assert.equal(record.state, "leased");
  assert.equal(record.lease_id, leaseId);
  assert.equal("dead_letter" in record, false);
  assert.equal("dead_letter" in state, false);

  const ack = ackComplete({
    stateDir: dir,
    consumer: "consumer-a",
    leaseId,
    now: iso(101),
  });
  assert.equal(ack.status, "acked");
  assert.equal(ack.ok, true);
});

test("CLI returns status JSON for ack states and spec error JSON for invalid ack input", async () => {
  const dir = tempDir("cli");
  seedMessages(dir, 1);
  const claim = receiveClaim({
    stateDir: dir,
    consumer: "consumer-a",
    ttlMs: 1000,
    limit: 1,
    now: iso(0),
  });
  const leaseId = claim.items[0].receipt.lease_id;

  const expiredOut = await execFileAsync(
    process.execPath,
    [
      MAIN,
      "client-ack-complete",
      "--state-dir",
      dir,
      "--consumer",
      "consumer-a",
      "--lease-id",
      leaseId,
      "--now",
      iso(1001),
    ],
    { encoding: "utf8", timeout: 30_000 }
  );
  const expired = JSON.parse(expiredOut.stdout.trim());
  assert.equal(expired.status, "expired");
  assert.equal(expired.code, "E_LEASE_EXPIRED");
  assert.equal(expired.num, 3005);
  assert.equal(expired.redeliver, true);

  const claimOut = await execFileAsync(
    process.execPath,
    [
      MAIN,
      "client-receive-claim",
      "--state-dir",
      dir,
      "--consumer",
      "consumer-a",
      "--limit",
      "1",
      "--ttl-ms",
      "60000",
      "--now",
      iso(1001),
    ],
    { encoding: "utf8", timeout: 30_000 }
  );
  const claimed = JSON.parse(claimOut.stdout.trim());
  assert.equal(claimed.count, 1);
  assert.equal(claimed.deliveries.length, claimed.envelopes.length);
  const releaseOut = await execFileAsync(
    process.execPath,
    [
      MAIN,
      "client-release",
      "--state-dir",
      dir,
      "--consumer",
      "consumer-a",
      "--lease-id",
      claimed.deliveries[0].deliveryToken,
      "--msg-id",
      claimed.deliveries[0].messageId,
      "--now",
      iso(1002),
    ],
    { encoding: "utf8", timeout: 30_000 }
  );
  const released = JSON.parse(releaseOut.stdout.trim());
  assert.equal(released.status, "released");
  assert.equal(released.redeliver, true);

  await assert.rejects(
    execFileAsync(
      process.execPath,
      [
        MAIN,
        "client-ack-complete",
        "--state-dir",
        dir,
        "--consumer",
        "consumer-a",
        "--lease-id",
        "guard-token-not-a-delivery-lease",
        "--now",
        iso(1002),
      ],
      { encoding: "utf8", timeout: 30_000 }
    ),
    (err) => {
      assert.equal(err.code, 2);
      const parsed = JSON.parse(err.stdout.trim());
      assert.equal(parsed.ok, false);
      assert.equal(parsed.error.code, "E_PROTO");
      assert.equal(parsed.error.num, 1000);
      return true;
    }
  );

  const peersOut = await execFileAsync(
    process.execPath,
    [
      MAIN,
      "client-peers",
      "--realm",
      "win-a",
      "--trust",
      writeTrustFile(tempDir("cli-peers"), [makeRik("win-a", "rik-win-a-1")]),
    ],
    { encoding: "utf8", timeout: 30_000 }
  );
  const peers = JSON.parse(peersOut.stdout.trim());
  assert.equal(peers.ok, true);
  assert.equal(peers.self.realm, "win-a");
  assert.equal(peers.peers.length, 0);
  assert.equal(peers.mapped, false);
  assert.deepEqual(peers.mapping.peers, []);
  assert.deepEqual(peers.mapping.roles, []);
});
