// Quota/rate-limit wiring on the real transport seams: the accept path (after
// admission, before the journal), the one-shot send and the outbox retry loop.
// Every fixture and store lives in a temporary directory; no test reads DSH
// session state, the mailbox, credentials or a production directory.

import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

import { startServer } from "../src/transport/server.mjs";
import { TransportClient, TransportError } from "../src/transport/client.mjs";
import { Outbox, deliver } from "../src/transport/outbox.mjs";
import { createQuotaGate, extractQuotaRequest } from "../src/transport/quota-gate.mjs";
import { TrustStore } from "../src/transport/trust.mjs";
import {
  CONFIG_FORMAT,
  LOCK_FILE,
  initQuota,
  normalizeConfig,
  reportQuota,
  saveConfig,
} from "../src/quota.mjs";
import {
  makeRik,
  makeIdentity,
  makeEnvelope,
  trustDocument,
  SESSION_ID,
  RECEIVER_SESSION_ID,
} from "../../../conformance/l3/fixtures.mjs";

const MAIN = fileURLToPath(new URL("../src/main.mjs", import.meta.url));
const execFileAsync = promisify(execFile);
const REALM = "wsl-b";
const RIK_KEY_ID = "rik-win-a-1";
const T0 = "2026-12-13T04:00:00.000Z";

function tempDir(t, tag) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `mf-quota-transport-${tag}-`));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function dimension(rule = {}) {
  return {
    algorithm: "token_bucket",
    limit: 1000,
    burst: 1000,
    window_ms: 60_000,
    mode: "off",
    ...rule,
  };
}

function normalizeRules(rules = {}) {
  return normalizeConfig({
    quota: CONFIG_FORMAT,
    realm: REALM,
    dimensions: {
      peer: dimension(rules.peer),
      realm: dimension(rules.realm),
      role: dimension(rules.role),
      topic: dimension(rules.topic),
      principal: dimension(rules.principal),
    },
    overrides: rules.overrides ?? [],
  });
}

function seedQuota(dir, rules) {
  initQuota(dir, { realm: REALM, now: T0 });
  saveConfig(dir, normalizeRules(rules));
  return dir;
}

function makeTrust(rik) {
  return new TrustStore(trustDocument([rik]));
}

function makeIdentityFor(rik, sessionId) {
  return makeIdentity({ rik, subject: { kind: "session", id: sessionId } });
}

test("accept path rejects over the local rate with E_RATE_LIMIT and never journals it", async (t) => {
  const rik = makeRik("win-a", RIK_KEY_ID);
  const sender = makeIdentityFor(rik, SESSION_ID);
  const otherSender = makeIdentityFor(rik, RECEIVER_SESSION_ID);
  const stateDir = tempDir(t, "journal");
  const quotaDir = tempDir(t, "quota");
  seedQuota(quotaDir, {
    peer: { algorithm: "token_bucket", limit: 1, burst: 2, window_ms: 60_000, mode: "enforce" },
  });
  const server = await startServer({
    stateDir,
    trust: makeTrust(rik),
    realm: REALM,
    quotaMode: "enforce",
    quotaStateDir: quotaDir,
  });
  t.after(() => server.close());
  assert.deepEqual(server.quota, { mode: "enforce", state_dir: quotaDir });

  const client = await TransportClient.connect({ endpoint: server.endpoint });
  t.after(() => client.close());
  const first = makeEnvelope(sender);
  const second = makeEnvelope(sender);
  const deniedEnvelope = makeEnvelope(sender);
  assert.equal((await client.sendEnvelope(first)).payload.state, "accepted");
  assert.equal((await client.sendEnvelope(second)).payload.state, "accepted");

  let failure = null;
  try {
    await client.sendEnvelope(deniedEnvelope);
  } catch (err) {
    failure = err;
  }
  assert.ok(failure instanceof TransportError, "the third envelope must be rejected");
  assert.equal(failure.code, "E_RATE_LIMIT");
  assert.equal(failure.frame.type, "error");
  assert.equal(failure.frame.payload.num, 3002);
  assert.equal(failure.frame.payload.retryable, true);
  assert.ok(failure.frame.payload.retry_after_ms > 0, JSON.stringify(failure.frame));
  assert.equal(server.journal.size, 2, "a denied envelope is never persisted");
  assert.equal(server.journal.has("win-a", deniedEnvelope.id), false);

  // Another peer has its own bucket and is unaffected by the rejection above.
  const otherClient = await TransportClient.connect({ endpoint: server.endpoint });
  const otherAck = await otherClient.sendEnvelope(makeEnvelope(otherSender));
  otherClient.close();
  assert.equal(otherAck.payload.state, "accepted");
  assert.equal(server.journal.size, 3);
});

test("gate enforces token-bucket burst then refills; fixed window resets at the epoch", (t) => {
  const burstDir = seedQuota(tempDir(t, "burst"), {
    peer: { algorithm: "token_bucket", limit: 10, burst: 2, window_ms: 1000, mode: "enforce" },
  });
  let nowMs = Date.parse(T0);
  const burstGate = createQuotaGate({ mode: "enforce", stateDir: burstDir, now: () => new Date(nowMs) });
  const envelope = {
    from: { realm: "win-a", id: "peer-a" },
    to: { realm: REALM, kind: "session", id: "session-a" },
    topic: "info",
  };
  assert.equal(burstGate.evaluate({ envelope }).allowed, true);
  assert.equal(burstGate.evaluate({ envelope }).allowed, true);
  const burstDenied = burstGate.evaluate({ envelope });
  assert.equal(burstDenied.allowed, false);
  assert.equal(burstDenied.code, "E_RATE_LIMIT");
  assert.ok(burstDenied.retry_after_ms > 0);
  nowMs += 100; // limit=10/1000ms refills exactly one token
  assert.equal(burstGate.evaluate({ envelope }).allowed, true);

  const windowDir = seedQuota(tempDir(t, "window"), {
    topic: { algorithm: "fixed_window", limit: 2, burst: 0, window_ms: 1000, mode: "enforce" },
  });
  const windowGate = createQuotaGate({ mode: "enforce", stateDir: windowDir, now: () => new Date(nowMs) });
  const windowEnvelope = { ...envelope, topic: "task" };
  assert.equal(windowGate.evaluate({ envelope: windowEnvelope }).allowed, true);
  assert.equal(windowGate.evaluate({ envelope: windowEnvelope }).allowed, true);
  const windowDenied = windowGate.evaluate({ envelope: windowEnvelope });
  assert.equal(windowDenied.allowed, false);
  assert.equal(windowDenied.dimension, "topic");
  assert.ok(windowDenied.retry_after_ms > 0);
  nowMs += 1000;
  assert.equal(windowGate.evaluate({ envelope: windowEnvelope }).allowed, true);
});

test("quota state persists across a gate restart", (t) => {
  const dir = seedQuota(tempDir(t, "restart"), {
    peer: { algorithm: "fixed_window", limit: 1, burst: 0, window_ms: 60_000, mode: "enforce" },
  });
  const envelope = {
    from: { realm: "win-a", id: "peer-restart" },
    to: { realm: REALM, kind: "session", id: "session-a" },
    topic: "info",
  };
  const t0 = Date.parse(T0);
  const first = createQuotaGate({ mode: "enforce", stateDir: dir, now: () => new Date(t0) });
  assert.equal(first.evaluate({ envelope }).allowed, true);
  assert.equal(first.evaluate({ envelope }).allowed, false);

  // A new process/gate reads the same store; the consumed window survives.
  const restarted = createQuotaGate({ mode: "enforce", stateDir: dir, now: () => new Date(t0 + 500) });
  const afterRestart = restarted.evaluate({ envelope });
  assert.equal(afterRestart.allowed, false);
  assert.equal(afterRestart.code, "E_RATE_LIMIT");

  const report = reportQuota(dir, { now: new Date(t0 + 500).toISOString() });
  assert.equal(report.counters.accepted, 1);
  assert.equal(report.counters.rejected, 2, "the restarted gate counted its own rejection");
});

test("lock and missing state fail closed as E_UNAVAILABLE and leave the journal untouched", async (t) => {
  const rik = makeRik("win-a", RIK_KEY_ID);
  const identity = makeIdentityFor(rik, SESSION_ID);
  const stateDir = tempDir(t, "unavailable-journal");
  const quotaDir = seedQuota(tempDir(t, "unavailable-quota"), {
    peer: { algorithm: "fixed_window", limit: 5, burst: 0, window_ms: 60_000, mode: "enforce" },
  });
  fs.writeFileSync(
    path.join(quotaDir, LOCK_FILE),
    `${JSON.stringify({ pid: process.pid, token: "held-by-test", at: T0 })}\n`
  );
  const server = await startServer({
    stateDir,
    trust: makeTrust(rik),
    realm: REALM,
    quotaMode: "enforce",
    quotaStateDir: quotaDir,
    quotaLockTimeoutMs: 100,
  });
  t.after(() => server.close());
  const client = await TransportClient.connect({ endpoint: server.endpoint });
  t.after(() => client.close());
  let failure = null;
  try {
    await client.sendEnvelope(makeEnvelope(identity));
  } catch (err) {
    failure = err;
  }
  assert.ok(failure instanceof TransportError, "a locked quota store must not accept");
  assert.equal(failure.code, "E_UNAVAILABLE");
  assert.equal(failure.frame.payload.retryable, true);
  assert.ok(failure.frame.payload.retry_after_ms > 0);
  assert.equal(server.journal.size, 0);

  // A gate whose store was never initialized is E_UNAVAILABLE too, never allow.
  const missingDir = path.join(tempDir(t, "missing"), "absent");
  const empty = createQuotaGate({ mode: "enforce", stateDir: missingDir, now: () => new Date(T0) });
  const missing = empty.evaluate({ envelope: makeEnvelope(identity) });
  assert.equal(missing.allowed, false);
  assert.equal(missing.code, "E_UNAVAILABLE");
  assert.equal(missing.reason, "quota_not_initialized");
});

test("dimensions combine all-or-nothing and a deny consumes no bucket", async (t) => {
  const rik = makeRik("win-a", RIK_KEY_ID);
  const identity = makeIdentityFor(rik, SESSION_ID);
  const dir = seedQuota(tempDir(t, "combo"), {
    peer: { algorithm: "token_bucket", limit: 100, burst: 100, window_ms: 60_000, mode: "enforce" },
    topic: { algorithm: "fixed_window", limit: 1, burst: 0, window_ms: 60_000, mode: "enforce" },
  });
  const gate = createQuotaGate({ mode: "enforce", stateDir: dir, now: () => new Date(T0) });
  const first = gate.evaluate({ envelope: makeEnvelope(identity) });
  const second = gate.evaluate({ envelope: makeEnvelope(identity) });
  assert.equal(first.allowed, true);
  assert.equal(second.allowed, false);
  assert.equal(second.dimension, "topic");
  assert.deepEqual(second.request.peer, identity.subject.id);

  const report = reportQuota(dir, { now: T0 });
  assert.equal(report.counters.accepted, 1);
  assert.equal(report.counters.rejected, 1);
  assert.equal(report.counters.by_dimension.topic.accepted, 1);
  assert.equal(report.counters.by_dimension.topic.rejected, 1);
  assert.equal(report.counters.by_dimension.peer.accepted, 1);
  assert.equal(report.counters.by_dimension.peer.rejected, 0, "all-or-nothing: peer was not consumed");
});

test("extraction maps envelope from/to/role/topic/principal per direction", () => {
  const envelope = {
    from: { realm: "win-a", id: "peer-a", kind: "session" },
    to: { realm: REALM, kind: "role", id: "ops" },
    topic: "task",
    policy: { role: "main" },
  };
  const receive = extractQuotaRequest(envelope, { direction: "receive" });
  assert.deepEqual(
    { peer: receive.peer, realm: receive.realm, role: receive.role, topic: receive.topic, principal: receive.principal },
    { peer: "peer-a", realm: "win-a", role: "ops", topic: "task", principal: "peer-a" }
  );
  const send = extractQuotaRequest(envelope, { direction: "send", hello: { realm: REALM } });
  assert.equal(send.peer, "ops");
  assert.equal(send.realm, REALM);
  assert.equal(send.role, "ops");
  assert.equal(send.principal, "peer-a");

  // A value outside the quota identifier grammar is skipped, not turned into a
  // protocol rejection: the envelope was already admitted by the transport.
  const odd = extractQuotaRequest(
    { from: { realm: "win-a", id: "bad/value" }, to: { realm: REALM, kind: "session", id: "s" }, topic: "info" },
    { direction: "receive" }
  );
  assert.equal(odd.peer, undefined);
  assert.deepEqual(odd.skipped, ["peer", "principal"]);
});

test("outbox shares the gate: a rate-limited delivery stays pending and is not sent", async (t) => {
  const rik = makeRik("win-a", RIK_KEY_ID);
  const identity = makeIdentityFor(rik, SESSION_ID);
  const journalDir = tempDir(t, "outbox-journal");
  const quotaDir = seedQuota(tempDir(t, "outbox-quota"), {
    peer: { algorithm: "fixed_window", limit: 1, burst: 0, window_ms: 60_000, mode: "enforce" },
  });
  const target = await startServer({ stateDir: journalDir, trust: makeTrust(rik), realm: REALM });
  t.after(() => target.close());
  const gate = createQuotaGate({ mode: "enforce", stateDir: quotaDir, now: () => new Date(T0) });
  const envelope = makeEnvelope(identity);
  // Consume the single window token before the delivery attempt.
  assert.equal(gate.evaluate({ envelope, direction: "send" }).allowed, true);

  const outbox = new Outbox(tempDir(t, "outbox-state"));
  const pending = await deliver(outbox, envelope, {
    endpoint: target.endpoint,
    maxAttempts: 1,
    quotaGate: gate,
    connect: ({ endpoint, timeoutMs }) => TransportClient.connect({ endpoint, timeoutMs }),
  });
  assert.equal(pending.state, "pending", "a retryable quota denial is not terminal");
  assert.equal(pending.last_error.code, "E_RATE_LIMIT");
  assert.ok(pending.last_error.retry_after_ms > 0, JSON.stringify(pending.last_error));
  assert.equal(target.journal.size, 0, "a locally denied envelope never reaches the wire");

  // An already accepted record is terminal and is never re-gated.
  const acceptedEnvelope = makeEnvelope(identity);
  const accepted = await deliver(outbox, acceptedEnvelope, {
    endpoint: target.endpoint,
    maxAttempts: 1,
    connect: ({ endpoint, timeoutMs }) => TransportClient.connect({ endpoint, timeoutMs }),
  });
  assert.equal(accepted.state, "accepted");
  assert.equal(target.journal.size, 1);
  const replayed = await deliver(outbox, acceptedEnvelope, {
    endpoint: target.endpoint,
    maxAttempts: 1,
    quotaGate: gate, // over limit, but the record is already accepted
    connect: () => {
      throw new Error("an accepted record must not reconnect");
    },
  });
  assert.equal(replayed.state, "accepted");
  assert.equal(target.journal.size, 1);
});

test("transport-send applies the quota gate before the wire and returns E_RATE_LIMIT", async (t) => {
  const rik = makeRik("win-a", RIK_KEY_ID);
  const identity = makeIdentityFor(rik, SESSION_ID);
  const journalDir = tempDir(t, "cli-journal");
  const quotaDir = seedQuota(tempDir(t, "cli-quota"), {
    peer: { algorithm: "fixed_window", limit: 1, burst: 0, window_ms: 60_000, mode: "enforce" },
  });
  const server = await startServer({ stateDir: journalDir, trust: makeTrust(rik), realm: REALM });
  t.after(() => server.close());
  const envelopeFile = path.join(journalDir, "envelope.json");
  fs.writeFileSync(envelopeFile, `${JSON.stringify(makeEnvelope(identity))}\n`);
  const args = [
    "transport-send",
    "--endpoint",
    server.endpoint,
    "--envelope-file",
    envelopeFile,
    "--quota-mode",
    "enforce",
    "--quota-state-dir",
    quotaDir,
  ];
  const allowed = await execFileAsync(process.execPath, [MAIN, ...args], { encoding: "utf8", timeout: 20000 });
  assert.equal(JSON.parse(allowed.stdout).ok, true, allowed.stdout);
  assert.equal(server.journal.size, 1);

  fs.writeFileSync(envelopeFile, `${JSON.stringify(makeEnvelope(identity))}\n`);
  let denied = null;
  try {
    await execFileAsync(process.execPath, [MAIN, ...args], { encoding: "utf8", timeout: 20000 });
  } catch (err) {
    denied = err;
  }
  assert.ok(denied, "the over-limit send must exit non-zero");
  assert.equal(denied.code, 2, denied.stderr || denied.stdout);
  const result = JSON.parse(denied.stdout);
  assert.equal(result.ok, false);
  assert.equal(result.quota.code, "E_RATE_LIMIT");
  assert.ok(result.quota.retry_after_ms > 0);
  assert.equal(result.error.code, "E_RATE_LIMIT");
  assert.equal(server.journal.size, 1, "a locally denied send is never put on the wire");
});
