#!/usr/bin/env node
// Rust policy/1 enforce wiring — real transport accept path.
//
// Boots the release Rust broker with a registry-backed realm and drives it with
// the Node transport client over loopback TCP. Every fixture is ephemeral
// (conformance/l3 key fixtures + a temp registry); no DSH/mailbox/production
// state is read.
//
// Usage: node packages/core/impl/rust/tests/policy-enforce.mjs
//        (build first: cargo build --release)

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import assert from "node:assert/strict";

import { TransportClient } from "../../node/src/transport/client.mjs";
import {
  makeRik,
  makeIdentity,
  makeEnvelope,
  writeTrustFile,
  SIGNED_FIELDS,
  SESSION_ID,
} from "../../../conformance/l3/fixtures.mjs";
import { canonicalizeBytes } from "../../node/src/jcs.mjs";

const rustDir = path.resolve(import.meta.dirname, "..");
const bin = path.join(
  rustDir,
  "target",
  "release",
  process.platform === "win32" ? "mf-broker.exe" : "mf-broker",
);
const registryBin = path.join(
  rustDir,
  "target",
  "release",
  process.platform === "win32" ? "mf-registry.exe" : "mf-registry",
);

const REALM = "win-a";
const HOLDER = SESSION_ID;
const OTHER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const RIK_KEY_ID = "rik-win-a-1";

function tempDir(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-rust-policy-${tag}-`));
}

function cleanup(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {}
}

function seedRegistry(dir, { now = new Date().toISOString(), ttlMs = 60 * 60 * 1000 } = {}) {
  execFileSync(
    registryBin,
    ["init", "--state-dir", dir, "--realm", REALM, "--now", now],
    { cwd: rustDir, stdio: "ignore" },
  );
  execFileSync(
    registryBin,
    [
      "lease-claim",
      "--state-dir", dir,
      "--role", "main",
      "--holder", HOLDER,
      "--expected-epoch", "0",
      "--topics", "task,info",
      "--lease-id", LEASE,
      "--ttl-ms", String(ttlMs),
      "--now", now,
    ],
    { cwd: rustDir, stdio: "ignore" },
  );
}

function policy(overrides = {}) {
  return {
    v: 1,
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    registry_epoch: 1,
    topic_scope: ["task", "info"],
    grant_id: null,
    ...overrides,
  };
}

function signEnvelopeWithPolicy(env, identity) {
  const signed = {};
  for (const field of SIGNED_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(env, field)) signed[field] = env[field];
  }
  signed.policy = env.policy;
  env.sig = {
    alg: "Ed25519",
    key_id: identity.keyId,
    value: crypto.sign(null, canonicalizeBytes(signed), identity.sak.privateKey).toString("base64url"),
  };
  return env;
}

function policyEnvelope(identity, overrides = {}) {
  const env = makeEnvelope(identity, {
    to: { realm: REALM, kind: "role", id: "main" },
    topic: "task",
    ...overrides,
  });
  env.policy = policy(overrides.policy ?? {});
  return signEnvelopeWithPolicy(env, identity);
}

function startServer({ stateDir, trustFile, mode }) {
  const args = [
    "transport-serve",
    "--listen", "tcp://127.0.0.1:0",
    "--trust", trustFile,
    "--state-dir", stateDir,
    "--realm", REALM,
  ];
  if (mode) args.push("--policy-mode", mode);
  const proc = spawn(bin, args, {
    cwd: rustDir,
    windowsHide: true,
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (chunk) => (stderr += chunk));
  const exited = new Promise((resolve) => proc.once("exit", (code) => resolve(code)));
  const ready = new Promise((resolve, reject) => {
    let buffer = "";
    const timer = setTimeout(
      () => reject(new Error(`rust server ready timeout: ${stderr}`)),
      20000,
    );
    proc.stdout.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => {
      buffer += chunk;
      for (;;) {
        const index = buffer.indexOf("\n");
        if (index < 0) break;
        const line = buffer.slice(0, index).replace(/\r$/, "");
        buffer = buffer.slice(index + 1);
        if (line.startsWith("MF_TRANSPORT_READY ")) {
          clearTimeout(timer);
          resolve(JSON.parse(line.slice("MF_TRANSPORT_READY ".length)));
        }
      }
    });
    proc.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`rust server exited ${code} before ready: ${stderr}`));
    });
  });
  return { proc, ready, exited };
}

async function stopServer(server) {
  if (!server || server.proc.exitCode !== null) return;
  server.proc.kill();
  await Promise.race([server.exited, new Promise((resolve) => setTimeout(resolve, 5000))]);
}

async function send(endpoint, envelope, { capabilities } = {}) {
  const client = await TransportClient.connect({ endpoint, capabilities });
  try {
    const ack = await client.sendEnvelope(envelope);
    return { ack, hello: client.hello };
  } finally {
    client.close();
  }
}

const cases = [];
async function check(name, fn) {
  try {
    const detail = await fn();
    cases.push({ name, ok: true, detail: detail ?? "" });
    process.stderr.write(`policy-enforce: ok ${name}${detail ? ` (${detail})` : ""}\n`);
  } catch (err) {
    cases.push({ name, ok: false, detail: err?.stack ?? String(err) });
    process.stderr.write(`policy-enforce: FAIL ${name}: ${err?.message ?? err}\n`);
  }
}

assert(fs.existsSync(bin), `Rust binary not found: ${bin} (build with cargo build --release)`);
assert(fs.existsSync(registryBin), `Rust registry binary not found: ${registryBin}`);

const rik = makeRik(REALM, RIK_KEY_ID);
const identity = makeIdentity({ rik, subject: { kind: "session", id: HOLDER } });
const forgedIdentity = makeIdentity({ rik, subject: { kind: "session", id: OTHER } });
const trustDir = tempDir("trust");
const trustFile = writeTrustFile(trustDir, [rik]);

// The policy block carries the registry epoch issued by lease-claim (1) and a
// role epoch of 1; the server clock is live, so seed the lease in live time.
const seedTime = new Date().toISOString();

try {
  await check("hello advertises policy/1 only when the mode is not off", async () => {
    for (const [mode, expected] of [["off", false], ["observe", true], ["enforce", true]]) {
      const dir = tempDir(`hello-${mode}`);
      seedRegistry(dir, { now: seedTime });
      const server = await startServer({ stateDir: dir, trustFile, mode });
      try {
        const ready = await server.ready;
        const advertised = ready.policy.capabilities.includes("policy/1");
        assert.equal(advertised, expected, `${mode} advertised=${advertised}`);
        const { hello } = await send(ready.endpoint, makeEnvelope(identity), {
          capabilities: ["ack", "dedup"],
        });
        assert.equal(
          (hello.capabilities ?? []).includes("policy/1"),
          expected,
          `${mode} hello`,
        );
      } finally {
        await stopServer(server);
        cleanup(dir);
      }
    }
  });

  await check("observe accepts a forged role, enforce rejects it and never journals", async () => {
    const observedDir = tempDir("observe");
    seedRegistry(observedDir, { now: seedTime });
    const observedServer = await startServer({
      stateDir: observedDir,
      trustFile,
      mode: "observe",
    });
    let observed;
    try {
      const ready = await observedServer.ready;
      observed = await send(
        ready.endpoint,
        policyEnvelope(forgedIdentity, {
          policy: policy({ role_epoch: 1, registry_epoch: 1 }),
        }),
        { capabilities: ["ack", "dedup", "policy/1"] },
      );
    } finally {
      await stopServer(observedServer);
    }
    assert.equal(observed.ack.payload.state, "accepted", JSON.stringify(observed.ack));
    const audit = fs
      .readFileSync(path.join(observedDir, "policy-audit.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    assert.ok(
      audit.some((entry) => entry.decision === "would-deny" && entry.code === "E_ROLE_FORBIDDEN"),
      `observe must record the would-deny: ${JSON.stringify(audit)}`,
    );
    cleanup(observedDir);

    const enforcedDir = tempDir("enforce");
    seedRegistry(enforcedDir, { now: seedTime });
    const enforcedServer = await startServer({
      stateDir: enforcedDir,
      trustFile,
      mode: "enforce",
    });
    let enforced;
    try {
      const ready = await enforcedServer.ready;
      enforced = await send(ready.endpoint, policyEnvelope(forgedIdentity), {
        capabilities: ["ack", "dedup", "policy/1"],
      });
    } finally {
      await stopServer(enforcedServer);
    }
    assert.equal(enforced.ack.payload.state, "rejected", JSON.stringify(enforced.ack));
    assert.equal(enforced.ack.payload.code, "E_ROLE_FORBIDDEN");
    assert.equal(
      fs.existsSync(path.join(enforcedDir, "journal.log")),
      false,
      "a denied envelope must not be journaled",
    );
    cleanup(enforcedDir);
  });

  await check("enforce accepts the bound holder", async () => {
    const dir = tempDir("bound");
    seedRegistry(dir, { now: seedTime });
    const server = await startServer({ stateDir: dir, trustFile, mode: "enforce" });
    try {
      const ready = await server.ready;
      const { ack } = await send(ready.endpoint, policyEnvelope(identity), {
        capabilities: ["ack", "dedup", "policy/1"],
      });
      assert.equal(ack.payload.state, "accepted", JSON.stringify(ack));
    } finally {
      await stopServer(server);
      cleanup(dir);
    }
  });

  await check("R2 rejects a policy envelope from a peer that did not declare policy/1", async () => {
    const dir = tempDir("r2");
    seedRegistry(dir, { now: seedTime });
    const server = await startServer({ stateDir: dir, trustFile, mode: "enforce" });
    try {
      const ready = await server.ready;
      const { ack } = await send(ready.endpoint, policyEnvelope(identity), {
        capabilities: ["ack", "dedup"],
      });
      assert.equal(ack.payload.state, "rejected", JSON.stringify(ack));
      assert.equal(ack.payload.code, "E_UNSUPPORTED");
    } finally {
      await stopServer(server);
      cleanup(dir);
    }
  });

  await check("role traffic without a registry fails closed", async () => {
    const dir = tempDir("no-registry");
    const server = await startServer({ stateDir: dir, trustFile, mode: "enforce" });
    try {
      const ready = await server.ready;
      const v0 = makeEnvelope(identity, {
        to: { realm: REALM, kind: "role", id: "main" },
      });
      const { ack } = await send(ready.endpoint, v0, {
        capabilities: ["ack", "dedup", "policy/1"],
      });
      assert.equal(ack.payload.state, "rejected", JSON.stringify(ack));
      assert.equal(ack.payload.code, "E_UNAVAILABLE");
    } finally {
      await stopServer(server);
      cleanup(dir);
    }
  });

  await check("transport-send applies R4 after hello and never writes the envelope", async () => {
    const serverDir = tempDir("send-r4-server");
    const server = await startServer({ stateDir: serverDir, trustFile, mode: "off" });
    const sendDir = tempDir("send-r4");
    try {
      const ready = await server.ready;
      const envelopeFile = path.join(sendDir, "envelope.json");
      // A v0-only target: no policy block, so R4 must refuse the downgrade.
      fs.writeFileSync(
        envelopeFile,
        JSON.stringify(
          makeEnvelope(identity, { to: { realm: REALM, kind: "role", id: "main" } }),
        ),
      );
      const result = spawnSyncResult([
        "transport-send",
        "--endpoint", ready.endpoint,
        "--envelope-file", envelopeFile,
        "--state-dir", sendDir,
        "--realm", REALM,
        "--policy-mode", "observe",
      ]);
      assert.equal(result.code, 2, `${result.stdout}\n${result.stderr}`);
      assert.equal(result.json.ok, false, JSON.stringify(result.json));
      assert.equal(result.json.error.code, "E_UNSUPPORTED");
      assert.equal(
        result.json.error.message.includes("send_target_capability_missing"),
        true,
        result.json.error.message,
      );
      assert.equal(
        fs.existsSync(path.join(serverDir, "journal.log")),
        false,
        "R4 must stop the envelope before the wire",
      );
    } finally {
      await stopServer(server);
      cleanup(serverDir);
      cleanup(sendDir);
    }
  });

  await check("transport-send accepts the bound holder in enforce", async () => {
    const dir = tempDir("send-ok");
    seedRegistry(dir, { now: seedTime });
    const server = await startServer({ stateDir: dir, trustFile, mode: "enforce" });
    const sendDir = tempDir("send-ok-cli");
    try {
      const ready = await server.ready;
      const envelopeFile = path.join(sendDir, "envelope.json");
      fs.writeFileSync(envelopeFile, JSON.stringify(policyEnvelope(identity)));
      const result = spawnSyncResult([
        "transport-send",
        "--endpoint", ready.endpoint,
        "--envelope-file", envelopeFile,
        "--state-dir", dir,
        "--realm", REALM,
        "--policy-mode", "enforce",
      ]);
      assert.equal(result.code, 0, `${result.stdout}\n${result.stderr}`);
      assert.equal(result.json.ok, true, JSON.stringify(result.json));
      assert.equal(result.json.ack.payload.state, "accepted", JSON.stringify(result.json.ack));
    } finally {
      await stopServer(server);
      cleanup(dir);
      cleanup(sendDir);
    }
  });

  await check("transport-deliver records a policy denial as rejected before the wire", async () => {
    const serverDir = tempDir("deliver-server");
    const server = await startServer({ stateDir: serverDir, trustFile, mode: "off" });
    const outboxDir = tempDir("deliver-outbox");
    try {
      const ready = await server.ready;
      const envelopeFile = path.join(outboxDir, "envelope.json");
      fs.writeFileSync(
        envelopeFile,
        JSON.stringify(
          makeEnvelope(identity, { to: { realm: REALM, kind: "role", id: "main" } }),
        ),
      );
      const result = spawnSyncResult([
        "transport-deliver",
        "--endpoint", ready.endpoint,
        "--envelope-file", envelopeFile,
        "--state-dir", outboxDir,
        "--realm", REALM,
        "--policy-mode", "enforce",
      ]);
      assert.equal(result.code, 2, `${result.stdout}\n${result.stderr}`);
      assert.equal(result.json.state, "rejected", JSON.stringify(result.json));
      assert.equal(result.json.last_ack_code, "E_UNSUPPORTED");
      assert.equal(
        fs.existsSync(path.join(serverDir, "journal.log")),
        false,
        "the outbox must not hand the envelope to the wire",
      );
    } finally {
      await stopServer(server);
      cleanup(serverDir);
      cleanup(outboxDir);
    }
  });

  await check("transport-policy-mode is realm-authority gated and audited", () => {
    const dir = tempDir("mode");
    const run = (args) =>
      spawnSyncResult([
        "transport-policy-mode",
        "--state-dir", dir,
        "--realm", REALM,
        "--trust", trustFile,
        "--now", "2026-12-13T04:00:00.000Z",
        ...args,
      ]);
    const refused = run(["--mode", "enforce", "--actor", "someone", "--apply"]);
    assert.equal(refused.code, 2, refused.stderr);
    assert.equal(refused.json.error.code, "E_POLICY");
    assert.equal(refused.json.error.message.includes("not the realm authority"), true);
    assert.equal(fs.existsSync(path.join(dir, "policy-mode.json")), false);

    const applied = run(["--mode", "enforce", "--actor", RIK_KEY_ID, "--apply"]);
    assert.equal(applied.code, 0, applied.stderr);
    assert.equal(applied.json.to, "enforce");
    assert.equal(applied.json.revision, 1);
    const modeFile = JSON.parse(fs.readFileSync(path.join(dir, "policy-mode.json"), "utf8"));
    assert.equal(modeFile.mode, "enforce");
    assert.equal(modeFile.actor, RIK_KEY_ID);
    const audit = fs
      .readFileSync(path.join(dir, "policy-audit.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    assert.deepEqual(
      audit.filter((entry) => entry.op === "policy.set-mode").map((entry) => [entry.from, entry.to]),
      [["off", "enforce"]],
    );
    cleanup(dir);
  });

  await check("an audited mode wins and a conflicting flag is refused", async () => {
    const dir = tempDir("mode-wins");
    seedRegistry(dir, { now: seedTime });
    const apply = spawnSyncResult([
      "transport-policy-mode",
      "--state-dir", dir,
      "--realm", REALM,
      "--trust", trustFile,
      "--mode", "enforce",
      "--actor", RIK_KEY_ID,
      "--apply",
    ]);
    assert.equal(apply.code, 0, apply.stderr);
    const server = await startServer({ stateDir: dir, trustFile });
    try {
      const ready = await server.ready;
      assert.equal(ready.policy.mode, "enforce");
    } finally {
      await stopServer(server);
    }
    const conflict = spawnSyncResult([
      "transport-serve",
      "--listen", "tcp://127.0.0.1:0",
      "--trust", trustFile,
      "--state-dir", dir,
      "--realm", REALM,
      "--policy-mode", "observe",
    ]);
    assert.notEqual(conflict.code, 0, "a conflicting flag must not start");
    assert.equal(conflict.stdout.includes('"ok":false'), true, conflict.stdout);
    cleanup(dir);
  });
} finally {
  cleanup(trustDir);
}

function spawnSyncResult(args) {
  // Synchronous CLI invocation with the last JSON line parsed; mirrors the
  // interop runner's contract without pulling in its suite.
  const result = spawnSync(bin, args, {
    cwd: rustDir,
    encoding: "utf8",
    windowsHide: true,
    timeout: 15000,
  });
  const lines = (result.stdout ?? "").trim().split("\n").filter(Boolean);
  let json = null;
  try {
    json = lines.length > 0 ? JSON.parse(lines[lines.length - 1]) : null;
  } catch {
    json = null;
  }
  return { code: result.status, stdout: result.stdout ?? "", stderr: result.stderr ?? "", json };
}

const failed = cases.filter((item) => !item.ok);
if (failed.length > 0) {
  console.error(`policy-enforce: ${failed.length} failed, ${cases.length - failed.length} passed`);
  process.exit(1);
}
console.log(`policy-enforce: ${cases.length} cases passed`);
