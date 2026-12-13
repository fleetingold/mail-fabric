#!/usr/bin/env node
// Local-only manager for the win-a-test broker + signer environment.
//
// It creates synthetic CA/RIK/SAK material, a bridge device identity
// (`dev-<uuid5>`), trust/policy/quota state, starts the Node broker over
// loopback mTLS and the test signer, and runs the synthetic probe suite.
// All runtime material stays outside the repository; no live mailbox, DSH,
// production key or production broker is read or started.
//
// Commands:
//   setup  [--root <dir>]           prepare a run (identities + trust/policy/quota)
//   start  [--root <dir>] [--restart]
//   status [--root <dir>]
//   health [--root <dir>]
//   test   [--root <dir>]
//   stop   [--root <dir>]
//   clean  [--root <dir>] [--purge] [--all]
//   all    [--root <dir>]           start -> health -> test -> stop (keeps evidence)
//
// Exit codes: 0 success, 1 test failure, 2 configuration/start error.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawn, spawnSync } from "node:child_process";
import * as L from "./lib.mjs";

const READY_PREFIX = "MF_TRANSPORT_READY ";
const SIGNER_READY_PREFIX = "MF_SIGNER_READY ";
const DEFAULT_ROOT = L.defaultRoot();

function option(args, name, fallback = null) {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : fallback;
}

function hasFlag(args, name) {
  return args.includes(name);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function lastJsonLine(stdout) {
  const line = String(stdout ?? "")
    .trim()
    .split(/\r?\n/)
    .filter(Boolean)
    .pop();
  if (!line) throw new Error("command produced no JSON output");
  return JSON.parse(line);
}

function runNode(args, { timeoutMs = 30000 } = {}) {
  const result = spawnSync(process.execPath, args, {
    cwd: L.ROOT,
    encoding: "utf8",
    windowsHide: true,
    timeout: timeoutMs,
  });
  return {
    status: result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
    error: result.error ?? null,
  };
}

function currentFile(root) {
  return path.join(root, "current.json");
}

function readCurrent(root) {
  try {
    return L.readJson(currentFile(root));
  } catch (err) {
    if (err.code === "ENOENT") return null;
    throw err;
  }
}

function writeCurrent(root, run) {
  L.writeJson(currentFile(root), run);
}

function pidAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function anyAlive(run) {
  return pidAlive(run?.broker?.pid) || pidAlive(run?.signer?.pid) || pidAlive(run?.deny_broker?.pid);
}

async function stopPid(pid, { timeoutMs = 5000 } = {}) {
  if (!pidAlive(pid)) return { pid, stopped: true, already: true };
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    /* already gone */
  }
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (!pidAlive(pid)) return { pid, stopped: true, already: false };
    await sleep(100);
  }
  try {
    spawnSync("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true });
  } catch {
    /* best effort */
  }
  return { pid, stopped: !pidAlive(pid), already: false, forced: true };
}

function tail(file, lines = 20) {
  try {
    return fs.readFileSync(file, "utf8").trim().split(/\r?\n/).slice(-lines).join("\n");
  } catch {
    return "";
  }
}

async function waitForLine(file, prefix, { timeoutMs = 20000, startOffset = 0 } = {}) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    if (fs.existsSync(file)) {
      const bytes = fs.readFileSync(file);
      const text = (startOffset > 0 ? bytes.subarray(startOffset) : bytes).toString("utf8");
      const line = text.split(/\r?\n/).find((candidate) => candidate.startsWith(prefix));
      if (line) return JSON.parse(line.slice(prefix.length));
    }
    await sleep(100);
  }
  throw new Error(`timed out waiting for ${prefix.trim()} in ${file}\n${tail(file)}`);
}

function spawnDetached(args, logFile) {
  L.ensureDir(path.dirname(logFile));
  const offset = fs.existsSync(logFile) ? fs.statSync(logFile).size : 0;
  const fd = fs.openSync(logFile, "a");
  try {
    const child = spawn(process.execPath, args, {
      cwd: L.ROOT,
      detached: true,
      windowsHide: true,
      stdio: ["ignore", fd, fd],
    });
    child.unref();
    return { pid: child.pid, logFile, offset };
  } finally {
    fs.closeSync(fd);
  }
}

async function prepareRun(root) {
  const runId = `win-a-test-${L.stamp()}-${crypto.randomBytes(3).toString("hex")}`;
  const runDir = path.join(root, "runs", runId);
  const evidenceDir = path.join(root, "evidence", runId);
  const dirs = {
    run: runDir,
    keys: path.join(runDir, "keys"),
    tls: path.join(runDir, "tls"),
    broker: path.join(runDir, "broker"),
    denyBroker: path.join(runDir, "deny-broker"),
    quota: path.join(runDir, "quota"),
    logs: path.join(runDir, "logs"),
    evidence: evidenceDir,
  };
  for (const dir of Object.values(dirs)) L.ensureDir(dir);

  const paths = {
    rik: path.join(dirs.keys, "rik.json"),
    rogueRik: path.join(dirs.keys, "rogue-rik.json"),
    identities: path.join(dirs.keys, "identities.json"),
    signerConfig: path.join(dirs.keys, "signer-config.json"),
    trust: path.join(dirs.run, "trust.json"),
    trustRevoked: path.join(dirs.run, "trust-revoked.json"),
    registry: path.join(dirs.broker, "registry.json"),
    policyMode: path.join(dirs.broker, "policy-mode.json"),
    quotaConfigInput: path.join(dirs.run, "quota-config-input.json"),
    quotaConfig: path.join(dirs.quota, "quota-config.json"),
    quotaState: path.join(dirs.quota, "quota.json"),
    ca: path.join(dirs.tls, "ca.pem"),
    serverCert: path.join(dirs.tls, "broker-server.pem"),
    serverKey: path.join(dirs.tls, "broker-server.key.pem"),
    clientCert: path.join(dirs.tls, "bridge-device.pem"),
    clientKey: path.join(dirs.tls, "bridge-device.key.pem"),
    brokerLog: path.join(dirs.logs, "broker.log"),
    signerLog: path.join(dirs.logs, "signer.log"),
    denyBrokerLog: path.join(dirs.logs, "deny-broker.log"),
    env: path.join(dirs.run, "env.json"),
  };

  const rik = L.makeRik(L.REALM, L.RIK_KEY_ID);
  const rogueRik = L.makeRik(L.ROGUE_REALM, L.ROGUE_RIK_KEY_ID);
  const deviceId = L.deviceIdFor(L.DEVICE_NAME);
  const rogueDeviceId = L.deviceIdFor(L.ROGUE_DEVICE_NAME);
  const bridge = L.makeSakIdentity({
    rik,
    subject: { kind: "device", id: deviceId },
    keyId: L.SAK_KEY_ID,
    capabilities: ["send"],
  });
  const rogue = L.makeSakIdentity({
    rik: rogueRik,
    subject: { kind: "device", id: rogueDeviceId },
    keyId: L.ROGUE_SAK_KEY_ID,
    capabilities: ["send"],
  });

  L.writeJson(paths.rik, L.rikForSigner(rik));
  L.writeJson(paths.rogueRik, L.rikForSigner(rogueRik));
  L.writeJson(paths.identities, {
    bridge: L.identityForSigner(bridge),
    rogue: L.identityForSigner(rogue),
  });
  L.writeJson(
    paths.trust,
    L.makeTrustDocument([
      { realm: rik.realm, rikKeyId: rik.keyId, rikPub: rik.publicKeyB64, rikFingerprint: rik.fingerprint },
    ])
  );
  L.writeJson(
    paths.trustRevoked,
    L.makeTrustDocument([
      {
        realm: rik.realm,
        rikKeyId: rik.keyId,
        rikPub: rik.publicKeyB64,
        rikFingerprint: rik.fingerprint,
        revokedKeyIds: [bridge.keyId],
      },
    ])
  );

  const tls = L.createTlsMaterial(dirs.tls);
  L.writeJson(paths.quotaConfigInput, L.makeQuotaConfig(L.REALM, { limit: 3, burst: 3, windowMs: 60000 }));

  const registryInit = runNode([
    L.REGISTRY_CLI,
    "init",
    "--state-dir",
    dirs.broker,
    "--realm",
    L.REALM,
  ]);
  if (registryInit.status !== 0) {
    throw new Error(`registry init failed: ${registryInit.stderr || registryInit.stdout}`);
  }
  const registryOut = lastJsonLine(registryInit.stdout);

  const policySwitch = runNode([
    L.NODE_MAIN,
    "transport-policy-mode",
    "--state-dir",
    dirs.broker,
    "--realm",
    L.REALM,
    "--mode",
    "enforce",
    "--actor",
    rik.keyId,
    "--trust",
    paths.trust,
    "--apply",
  ]);
  if (policySwitch.status !== 0) {
    throw new Error(`policy-mode switch failed: ${policySwitch.stderr || policySwitch.stdout}`);
  }
  const policyOut = lastJsonLine(policySwitch.stdout);

  const quotaInit = runNode([
    L.QUOTA_CLI,
    "init",
    "--state-dir",
    dirs.quota,
    "--realm",
    L.REALM,
    "--config",
    paths.quotaConfigInput,
  ]);
  if (quotaInit.status !== 0) {
    throw new Error(`quota init failed: ${quotaInit.stderr || quotaInit.stdout}`);
  }
  const quotaOut = lastJsonLine(quotaInit.stdout);

  const env = {
    schema: "mf-win-a-test-env/1",
    run_id: runId,
    created_at: L.nowIso(),
    realm: L.REALM,
    test_only: true,
    production: false,
    loopback: true,
    device: {
      id: deviceId,
      kind: "device",
      key_id: bridge.keyId,
      uuid5_name: L.DEVICE_NAME,
      namespace: L.DEVICE_NAMESPACE,
    },
    rogue: {
      realm: L.ROGUE_REALM,
      device_id: rogueDeviceId,
      key_id: rogue.keyId,
    },
    rik: { key_id: rik.keyId, fingerprint: rik.fingerprint },
    rogue_rik: { key_id: rogueRik.keyId, fingerprint: rogueRik.fingerprint },
    tls: {
      ca_fingerprint: tls.caFingerprint,
      server_fingerprint: tls.serverFingerprint,
      client_fingerprint: tls.clientFingerprint,
      client_cert_subject_cn: deviceId,
    },
    paths,
    actions: {
      registry_init: registryOut,
      policy_mode: policyOut,
      quota_init: quotaOut,
    },
  };
  L.writeJson(paths.env, env);

  const setupEvidence = {
    schema: "mf-win-a-test-setup/1",
    at: L.nowIso(),
    run_id: runId,
    realm: L.REALM,
    device_id: deviceId,
    key_id: bridge.keyId,
    rik: { key_id: rik.keyId, fingerprint: rik.fingerprint },
    rogue: { realm: L.ROGUE_REALM, key_id: rogue.keyId, device_id: rogueDeviceId },
    tls: env.tls,
    trust: { file: "trust.json", sha256: L.sha256File(paths.trust) },
    trust_revoked: { file: "trust-revoked.json", sha256: L.sha256File(paths.trustRevoked) },
    registry: { file: "registry.json", sha256: L.sha256File(paths.registry) },
    policy_mode: { file: "policy-mode.json", sha256: L.sha256File(paths.policyMode) },
    quota_config: { file: "quota-config.json", sha256: L.sha256File(paths.quotaConfig) },
    quota_state: { file: "quota.json", sha256: L.sha256File(paths.quotaState) },
    note: "private keys and signer config are stored under keys/ and are not copied into evidence",
  };
  L.writeJson(path.join(dirs.evidence, "setup.json"), setupEvidence);

  const run = {
    schema: "mf-win-a-test-run/1",
    run_id: runId,
    state: "prepared",
    created_at: L.nowIso(),
    root,
    run_dir: runDir,
    evidence_dir: evidenceDir,
    realm: L.REALM,
    device_id: deviceId,
    key_id: bridge.keyId,
    rik: { key_id: rik.keyId, fingerprint: rik.fingerprint },
    tls: env.tls,
    paths: {
      trust: paths.trust,
      trust_revoked: paths.trustRevoked,
      broker_state: dirs.broker,
      deny_broker_state: dirs.denyBroker,
      quota_state: dirs.quota,
      signer_config: paths.signerConfig,
      identities: paths.identities,
      ca: paths.ca,
      server_cert: paths.serverCert,
      server_key: paths.serverKey,
      client_cert: paths.clientCert,
      client_key: paths.clientKey,
      broker_log: paths.brokerLog,
      signer_log: paths.signerLog,
      deny_broker_log: paths.denyBrokerLog,
      env: paths.env,
    },
    broker: null,
    signer: null,
    deny_broker: null,
  };
  L.writeJson(path.join(runDir, "run.json"), run);
  return run;
}

function brokerCommand(run, { trust, stateDir, logFile, policyMode, quotaMode, quotaDir }) {
  const args = [
    L.NODE_MAIN,
    "transport-serve",
    "--listen",
    "tls://127.0.0.1:0",
    "--trust",
    trust,
    "--state-dir",
    stateDir,
    "--realm",
    L.REALM,
    "--tls-cert",
    run.paths.server_cert,
    "--tls-key",
    run.paths.server_key,
    "--tls-client-ca",
    run.paths.ca,
    "--policy-mode",
    policyMode,
    "--quota-mode",
    quotaMode,
  ];
  if (quotaMode === "enforce") args.push("--quota-state-dir", quotaDir);
  return { args, logFile };
}

async function startBroker(run, options) {
  const { args, logFile } = brokerCommand(run, options);
  const child = spawnDetached(args, logFile);
  const ready = await waitForLine(logFile, READY_PREFIX, { startOffset: child.offset });
  return { pid: child.pid, log: logFile, ready };
}

async function startSigner(run) {
  const identities = L.readJson(run.paths.identities);
  const signerConfig = {
    schema: "mf-win-a-test-signer/1",
    realm: L.REALM,
    endpoint: run.broker.endpoint,
    device_id: run.device_id,
    tls: {
      ca_file: run.paths.ca,
      client_cert_file: run.paths.client_cert,
      client_key_file: run.paths.client_key,
    },
    identities,
  };
  L.writeJson(run.paths.signer_config, signerConfig);
  const child = spawnDetached([L.SIGNER, "--config", run.paths.signer_config], run.paths.signer_log);
  const ready = await waitForLine(run.paths.signer_log, SIGNER_READY_PREFIX, { startOffset: child.offset });
  return { pid: child.pid, log: run.paths.signer_log, ready, url: ready.url };
}

async function startServices(run) {
  run.state = "starting";
  run.broker = await startBroker(run, {
    trust: run.paths.trust,
    stateDir: run.paths.broker_state,
    logFile: run.paths.broker_log,
    policyMode: "enforce",
    quotaMode: "enforce",
    quotaDir: run.paths.quota_state,
  });
  run.broker.endpoint = run.broker.ready.endpoint;
  try {
    run.signer = await startSigner(run);
  } catch (err) {
    await stopPid(run.broker?.pid);
    run.state = "failed";
    throw err;
  }
  run.state = "running";
  run.started_at = L.nowIso();
  L.writeJson(path.join(run.run_dir, "run.json"), run);
  L.writeJson(path.join(run.evidence_dir, "broker-ready.json"), run.broker.ready);
  L.writeJson(path.join(run.evidence_dir, "signer-ready.json"), run.signer.ready);
  return run;
}

async function collectHealth(run) {
  const health = await getJson(run, "/health");
  const probe = await postJson(run, "/probe", {});
  const ready = run.broker?.ready ?? {};
  const hello = probe.hello ?? {};
  const tls = hello.transport?.tls ?? {};
  const checks = {
    broker_process_alive: pidAlive(run.broker?.pid),
    signer_process_alive: pidAlive(run.signer?.pid),
    broker_ready_impl_node: ready.impl === "node",
    broker_binding_tls: ready.binding === "loopback-tls",
    broker_endpoint_loopback_tls: typeof ready.endpoint === "string" && /^tls:\/\/127\.0\.0\.1:\d+$/.test(ready.endpoint),
    signer_health_ok: health.ok === true,
    signer_realm: health.realm === L.REALM,
    signer_key_id: health.key_id === run.key_id,
    signer_device_id: health.device_id === run.device_id,
    hello_ok: probe.ok === true && hello.v === 0 && hello.type === "hello",
    hello_realm: hello.realm === L.REALM,
    hello_policy_capability: Array.isArray(hello.capabilities) && hello.capabilities.includes("policy/1"),
    broker_ready_client_cert_required: ready.tls?.client_cert_required === true,
    broker_ready_client_ca_count: ready.tls?.client_ca_count === 1,
    hello_peer_client_cert_subject: tls.peer_subject_cn === run.device_id,
    signer_client_cert_subject: probe.tls?.client_cert_subject_cn === run.device_id,
    signer_client_cert_authorized: probe.tls?.authorized === true,
  };
  return {
    schema: "mf-win-a-test-health/1",
    at: L.nowIso(),
    run_id: run.run_id,
    realm: L.REALM,
    endpoint: ready.endpoint ?? null,
    broker: ready,
    signer: health,
    hello,
    tls: probe.tls ?? null,
    checks,
    ok: Object.values(checks).every(Boolean),
  };
}

async function postJson(run, pathname, body) {
  return requestJson(run, "POST", pathname, body);
}

async function getJson(run, pathname) {
  return requestJson(run, "GET", pathname, null);
}

async function requestJson(run, method, pathname, body) {
  if (!run.signer?.url) throw new Error("signer is not running");
  const response = await fetch(`${run.signer.url}${pathname}`, {
    method,
    headers: body === null ? undefined : { "content-type": "application/json" },
    body: body === null ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(20000),
  });
  const text = await response.text();
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new Error(`signer returned non-JSON (${response.status}): ${text.slice(0, 500)}`);
  }
  if (!response.ok) throw new Error(`signer ${pathname} returned ${response.status}: ${text.slice(0, 500)}`);
  return value;
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

function freshTarget() {
  return { realm: L.REALM, kind: "session", id: `session-${L.uuidv7()}` };
}

async function signFresh(
  run,
  { topic = "info", body = "win-a-test synthetic envelope", nonce = null, id = null, to = null } = {}
) {
  const result = await postJson(run, "/sign", {
    identity: "bridge",
    id: id ?? L.uuidv7(),
    nonce: nonce ?? L.randomNonce(),
    to: to ?? freshTarget(),
    topic,
    body,
    seq: 1,
  });
  assert(result.ok === true && result.envelope, "signer /sign did not return an envelope");
  return result.envelope;
}

async function sendEnvelope(run, envelope, extra = {}) {
  return postJson(run, "/send", { envelope, ...extra });
}

async function startDenyBroker(run) {
  const deny = await startBroker(run, {
    trust: run.paths.trust_revoked,
    stateDir: run.paths.deny_broker_state,
    logFile: run.paths.deny_broker_log,
    policyMode: "off",
    quotaMode: "off",
    quotaDir: null,
  });
  run.deny_broker = deny;
  L.writeJson(path.join(run.evidence_dir, "deny-broker-ready.json"), deny.ready);
  return deny;
}

async function runTests(run) {
  const cases = [];
  const events = [];
  const record = (id, ok, detail = null, error = null) => {
    const item = { id, ok, at: L.nowIso(), ...(detail === null ? {} : { detail }), ...(error === null ? {} : { error }) };
    cases.push(item);
    if (!ok) process.stderr.write(`FAIL ${id}: ${error}\n`);
    return item;
  };
  const step = async (id, fn) => {
    try {
      const detail = await fn();
      record(id, true, detail);
      return { ok: true, detail };
    } catch (err) {
      record(id, false, null, err.message);
      return { ok: false, error: err };
    }
  };

  const health = await step("broker.health", async () => {
    const result = await collectHealth(run);
    assert(result.ok, `health checks failed: ${JSON.stringify(result.checks)}`);
    return result;
  });
  if (health.ok) L.writeJson(path.join(run.evidence_dir, "health.json"), health.detail);

  await step("broker.hello", async () => {
    const probe = await postJson(run, "/probe", {});
    assert(probe.ok === true, `probe failed: ${JSON.stringify(probe.error ?? {})}`);
    assert(probe.hello?.realm === L.REALM, `hello realm ${probe.hello?.realm}`);
    assert(probe.hello?.capabilities?.includes("policy/1"), "hello lacks policy/1");
    assert(run.broker?.ready?.tls?.client_cert_required === true, "listener did not require a client certificate");
    assert(probe.hello?.transport?.tls?.peer_subject_cn === run.device_id, "broker did not see the bridge device client certificate");
    assert(probe.tls?.client_cert_subject_cn === run.device_id, "signer client certificate subject mismatch");
    events.push({ at: L.nowIso(), case: "broker.hello", hello: probe.hello, tls: probe.tls });
    return {
      impl: probe.hello.impl,
      realm: probe.hello.realm,
      binding: probe.hello.transport?.binding ?? null,
      capabilities: probe.hello.capabilities,
      client_cert_subject_cn: probe.tls?.client_cert_subject_cn ?? null,
    };
  });

  let acceptedEnvelope = null;
  const accepted = await step("envelope.accepted", async () => {
    acceptedEnvelope = await signFresh(run, { body: "win-a-test accepted probe" });
    const result = await sendEnvelope(run, acceptedEnvelope);
    assert(result.ok === true, `send failed: ${JSON.stringify(result.error ?? {})}`);
    assert(result.ack?.state === "accepted", `expected accepted, got ${JSON.stringify(result.ack)}`);
    events.push({ at: L.nowIso(), case: "envelope.accepted", envelope: result.envelope, ack: result.ack });
    return { id: acceptedEnvelope.id, ack: result.ack };
  });

  await step("envelope.duplicate", async () => {
    assert(acceptedEnvelope, "no accepted envelope to resend");
    const result = await sendEnvelope(run, acceptedEnvelope);
    assert(result.ok === true, `duplicate send failed: ${JSON.stringify(result.error ?? {})}`);
    assert(result.ack?.state === "duplicate", `expected duplicate, got ${JSON.stringify(result.ack)}`);
    events.push({ at: L.nowIso(), case: "envelope.duplicate", envelope: result.envelope, ack: result.ack });
    return { id: acceptedEnvelope.id, ack: result.ack };
  });

  await step("envelope.replay", async () => {
    assert(acceptedEnvelope, "no accepted envelope to replay");
    const replay = await signFresh(run, {
      nonce: acceptedEnvelope.nonce,
      body: "win-a-test replay probe with a new envelope id",
    });
    const result = await sendEnvelope(run, replay);
    assert(result.ok === true, `replay send failed: ${JSON.stringify(result.error ?? {})}`);
    assert(result.ack?.state === "rejected", `expected rejected, got ${JSON.stringify(result.ack)}`);
    assert(result.ack?.code === "E_REPLAY", `expected E_REPLAY, got ${JSON.stringify(result.ack)}`);
    events.push({ at: L.nowIso(), case: "envelope.replay", envelope: result.envelope, ack: result.ack });
    return { id: replay.id, nonce: replay.nonce, ack: result.ack };
  });

  await step("policy.role_addressing_denied", async () => {
    const envelope = await signFresh(run, {
      body: "win-a-test role-addressing policy probe",
      to: { realm: L.REALM, kind: "role", id: "main" },
    });
    const result = await sendEnvelope(run, envelope);
    const denied =
      (result.ok === true && result.ack?.state === "rejected" && result.ack?.code === "E_ROLE_FORBIDDEN") ||
      (result.ok === false && result.error?.code === "E_ROLE_FORBIDDEN");
    assert(denied, `role-addressed envelope without policy was not denied: ${JSON.stringify(result)}`);
    events.push({ at: L.nowIso(), case: "policy.role_addressing_denied", ack: result.ack ?? null, error: result.error ?? null });
    return { ack: result.ack ?? null, error: result.error ?? null };
  });

  await step("quota.rate_limit_denied", async () => {
    const envelope = await signFresh(run, { body: "win-a-test quota probe" });
    const result = await sendEnvelope(run, envelope);
    assert(result.ok === false, `expected a quota error, got ${JSON.stringify(result.ack ?? result)}`);
    assert(result.error?.code === "E_RATE_LIMIT", `expected E_RATE_LIMIT, got ${JSON.stringify(result.error)}`);
    assert(Number.isFinite(result.error?.retry_after_ms) && result.error.retry_after_ms > 0, "missing retry_after_ms");
    events.push({ at: L.nowIso(), case: "quota.rate_limit_denied", error: result.error });
    return { code: result.error.code, retry_after_ms: result.error.retry_after_ms };
  });

  await step("signature.tampered_denied", async () => {
    const envelope = await signFresh(run, { body: "win-a-test tampered signature probe" });
    const bytes = Buffer.from(envelope.sig.value, "base64url");
    bytes[0] ^= 0x01;
    envelope.sig.value = bytes.toString("base64url");
    const result = await sendEnvelope(run, envelope);
    assert(result.ok === true, `tampered send failed at transport: ${JSON.stringify(result.error ?? {})}`);
    assert(result.ack?.state === "rejected", `expected rejected, got ${JSON.stringify(result.ack)}`);
    assert(result.ack?.code === "E_SIGNATURE", `expected E_SIGNATURE, got ${JSON.stringify(result.ack)}`);
    events.push({ at: L.nowIso(), case: "signature.tampered_denied", ack: result.ack });
    return { ack: result.ack };
  });

  await step("realm.untrusted_rik_denied", async () => {
    const result = await postJson(run, "/send", {
      identity: "rogue",
      to: freshTarget(),
      topic: "info",
      body: "win-a-test untrusted RIK probe",
      id: L.uuidv7(),
      nonce: L.randomNonce(),
    });
    assert(result.ok === true, `untrusted send failed at transport: ${JSON.stringify(result.error ?? {})}`);
    assert(result.ack?.state === "rejected", `expected rejected, got ${JSON.stringify(result.ack)}`);
    assert(
      ["E_REALM_UNKNOWN", "E_SIGNATURE", "E_KEY_REVOKED"].includes(result.ack?.code),
      `expected trust denial, got ${JSON.stringify(result.ack)}`
    );
    events.push({ at: L.nowIso(), case: "realm.untrusted_rik_denied", ack: result.ack });
    return { ack: result.ack };
  });

  await step("mtls.no_client_cert_denied", async () => {
    const probe = await postJson(run, "/probe", { clientCert: false });
    assert(probe.ok === false, "a client without a certificate unexpectedly completed the hello");
    assert(probe.error?.code === "E_TLS", `expected E_TLS, got ${JSON.stringify(probe.error)}`);
    events.push({ at: L.nowIso(), case: "mtls.no_client_cert_denied", error: probe.error });
    return { code: probe.error.code };
  });

  let denyBroker = null;
  await step("rik.revoked_key_denied", async () => {
    try {
      denyBroker = await startDenyBroker(run);
      const envelope = await signFresh(run, { body: "win-a-test revoked key probe" });
      const result = await sendEnvelope(run, envelope, { endpoint: denyBroker.ready.endpoint });
      assert(result.ok === true, `revoked-key send failed at transport: ${JSON.stringify(result.error ?? {})}`);
      assert(result.ack?.state === "rejected", `expected rejected, got ${JSON.stringify(result.ack)}`);
      assert(result.ack?.code === "E_KEY_REVOKED", `expected E_KEY_REVOKED, got ${JSON.stringify(result.ack)}`);
      events.push({ at: L.nowIso(), case: "rik.revoked_key_denied", ack: result.ack, endpoint: denyBroker.ready.endpoint });
      return { endpoint: denyBroker.ready.endpoint, ack: result.ack };
    } finally {
      if (denyBroker) {
        await stopPid(denyBroker.pid);
        run.deny_broker = null;
        L.writeJson(path.join(run.evidence_dir, "deny-broker-stopped.json"), {
          at: L.nowIso(),
          pid: denyBroker.pid,
          log: denyBroker.log,
        });
      }
    }
  });

  await step("broker.spool_exactly_one", async () => {
    const result = runNode([L.NODE_MAIN, "transport-spool", "--state-dir", run.paths.broker_state]);
    assert(result.status === 0, `transport-spool failed: ${result.stderr || result.stdout}`);
    const spool = lastJsonLine(result.stdout);
    const ids = (spool.items ?? []).map((item) => item.msg_id ?? item.id ?? item.msgId);
    assert(spool.items?.length === 1, `expected exactly one accepted envelope, got ${spool.items?.length}`);
    if (acceptedEnvelope) assert(ids.includes(acceptedEnvelope.id), "spool does not contain the accepted envelope id");
    events.push({ at: L.nowIso(), case: "broker.spool_exactly_one", spool });
    return { records: spool.items.length, msg_ids: ids, journal: spool.journal ?? null };
  });

  const passed = cases.filter((item) => item.ok).length;
  const failed = cases.length - passed;
  const report = {
    schema: "mf-win-a-test-report/1",
    run_id: run.run_id,
    realm: L.REALM,
    started_at: run.started_at ?? null,
    finished_at: L.nowIso(),
    endpoint: run.broker?.endpoint ?? null,
    device_id: run.device_id,
    key_id: run.key_id,
    cases,
    summary: { total: cases.length, passed, failed, pass: failed === 0 },
    limits: [
      "loopback only (tls://127.0.0.1:<random port>)",
      "synthetic identities and envelopes only",
      "no live mailbox, DSH state, production broker or production key",
      "Node transport broker and test signer; Rust/Go brokers are not exercised by this harness",
      "quota limit is deliberately low (3/burst 3) to exercise the deny path",
    ],
  };
  L.writeJson(path.join(run.evidence_dir, "test-report.json"), report);
  fs.writeFileSync(
    path.join(run.evidence_dir, "events.jsonl"),
    `${events.map((event) => JSON.stringify(event)).join("\n")}\n`,
    { mode: 0o600 }
  );
  copyEvidenceLogs(run);
  writeManifest(run, report);
  return report;
}

function copyEvidenceLogs(run) {
  for (const [name, file] of [
    ["broker.log", run.paths.broker_log],
    ["signer.log", run.paths.signer_log],
    ["deny-broker.log", run.paths.deny_broker_log],
  ]) {
    if (fs.existsSync(file)) fs.copyFileSync(file, path.join(run.evidence_dir, name));
  }
}

function manifestFiles(dir) {
  const files = [];
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else files.push(full);
    }
  };
  walk(dir);
  return files.sort();
}

function writeManifest(run, report = null) {
  if (report === null) {
    try {
      report = L.readJson(path.join(run.evidence_dir, "test-report.json"));
    } catch {
      report = null;
    }
  }
  const files = manifestFiles(run.evidence_dir);
  const resultLine = report?.summary
    ? `- result: **${report.summary.pass ? "PASS" : "FAIL"}** (${report.summary.passed}/${report.summary.total})`
    : "- result: **(test report not present)**";
  const lines = [
    `# win-a-test evidence — ${run.run_id}`,
    "",
    `- realm: \`${L.REALM}\``,
    `- run dir: \`${run.run_dir}\``,
    `- evidence dir: \`${run.evidence_dir}\``,
    `- broker: \`${run.broker?.endpoint ?? "(not running)"}\``,
    `- signer: \`${run.signer?.url ?? "(not running)"}\``,
    resultLine,
    `- generated at: ${L.nowIso()}`,
    "",
    "Private keys and the signer config are under the run `keys/` directory and are",
    "not present in this evidence directory.",
    "",
    "| file | sha256 |",
    "| --- | --- |",
  ];
  for (const file of files) {
    if (path.basename(file) === "MANIFEST.md") continue;
    lines.push(`| ${path.relative(run.evidence_dir, file)} | ${L.sha256File(file)} |`);
  }
  fs.writeFileSync(path.join(run.evidence_dir, "MANIFEST.md"), `${lines.join("\n")}\n`);
}

function print(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

async function cmdSetup(root) {
  const run = await prepareRun(root);
  const current = { ...run };
  current.state = "prepared";
  writeCurrent(root, current);
  print({
    ok: true,
    command: "setup",
    run_id: run.run_id,
    run_dir: run.run_dir,
    evidence_dir: run.evidence_dir,
    realm: run.realm,
    device_id: run.device_id,
    key_id: run.key_id,
    note: "private keys are under run_dir/keys; state is outside the repository",
  });
  return 0;
}

async function cmdStart(root, options) {
  L.ensureDir(root);
  let current = readCurrent(root);
  if (current && anyAlive(current)) {
    if (!options.restart) {
      print({ ok: true, command: "start", already_running: true, ...current });
      return 0;
    }
    await stopRun(current, { quiet: true });
    current = readCurrent(root);
  }
  let run;
  if (current && current.state === "prepared" && fs.existsSync(path.join(current.run_dir, "run.json"))) {
    run = L.readJson(path.join(current.run_dir, "run.json"));
  } else {
    run = await prepareRun(root);
  }
  writeCurrent(root, run);
  try {
    await startServices(run);
    writeCurrent(root, run);
  } catch (err) {
    run.state = "failed";
    run.error = err.message;
    writeCurrent(root, run);
    throw err;
  }
  print({
    ok: true,
    command: "start",
    run_id: run.run_id,
    run_dir: run.run_dir,
    evidence_dir: run.evidence_dir,
    realm: run.realm,
    device_id: run.device_id,
    broker: { pid: run.broker.pid, endpoint: run.broker.endpoint, ready: run.broker.ready },
    signer: { pid: run.signer.pid, url: run.signer.url, ready: run.signer.ready },
    note: "loopback only; state/keys outside the repository",
  });
  return 0;
}

async function cmdStatus(root) {
  const run = readCurrent(root);
  if (!run) {
    print({ ok: true, running: false, root });
    return 0;
  }
  const status = {
    ok: true,
    run_id: run.run_id,
    state: run.state,
    root,
    run_dir: run.run_dir,
    evidence_dir: run.evidence_dir,
    realm: run.realm,
    broker: run.broker
      ? { pid: run.broker.pid, alive: pidAlive(run.broker.pid), endpoint: run.broker.endpoint, log: run.broker.log }
      : null,
    signer: run.signer
      ? { pid: run.signer.pid, alive: pidAlive(run.signer.pid), url: run.signer.url, log: run.signer.log }
      : null,
    deny_broker: run.deny_broker
      ? { pid: run.deny_broker.pid, alive: pidAlive(run.deny_broker.pid), endpoint: run.deny_broker.ready?.endpoint ?? null }
      : null,
    running: anyAlive(run),
  };
  print(status);
  return 0;
}

function requireRunning(run, root) {
  if (!run) throw new Error(`no current run under ${root}; run start first`);
  if (!pidAlive(run.broker?.pid) || !pidAlive(run.signer?.pid)) {
    throw new Error(`run ${run.run_id} is not fully running; run status for details`);
  }
}

async function cmdHealth(root) {
  const run = readCurrent(root);
  requireRunning(run, root);
  const health = await collectHealth(run);
  L.writeJson(path.join(run.evidence_dir, "health.json"), health);
  print(health);
  return health.ok ? 0 : 1;
}

async function cmdTest(root) {
  const run = readCurrent(root);
  requireRunning(run, root);
  const report = await runTests(run);
  print(report);
  return report.summary.pass ? 0 : 1;
}

async function stopRun(run, { quiet = false } = {}) {
  const result = { signer: null, broker: null, deny_broker: null };
  if (run.signer?.pid) result.signer = await stopPid(run.signer.pid);
  if (run.deny_broker?.pid) result.deny_broker = await stopPid(run.deny_broker.pid);
  if (run.broker?.pid) result.broker = await stopPid(run.broker.pid);
  run.state = "stopped";
  run.stopped_at = L.nowIso();
  run.deny_broker = null;
  if (fs.existsSync(run.run_dir)) {
    L.writeJson(path.join(run.run_dir, "run.json"), run);
    copyEvidenceLogs(run);
    L.writeJson(path.join(run.evidence_dir, "stop.json"), { at: L.nowIso(), ...result });
    writeManifest(run);
  }
  if (!quiet) print({ ok: true, command: "stop", run_id: run.run_id, ...result });
  return result;
}

async function cmdStop(root) {
  const run = readCurrent(root);
  if (!run) {
    print({ ok: true, command: "stop", already_stopped: true, root });
    return 0;
  }
  if (run.state === "cleaned" || !fs.existsSync(run.run_dir)) {
    print({ ok: true, command: "stop", already_stopped: true, run_id: run.run_id, root });
    return 0;
  }
  await stopRun(run);
  writeCurrent(root, run);
  return 0;
}

async function cmdClean(root, options) {
  L.ensureDir(root);
  if (options.all) {
    const runsDir = path.join(root, "runs");
    const evidenceRoot = path.join(root, "evidence");
    const current = readCurrent(root);
    if (current) await stopRun(current, { quiet: true });
    const removed = [];
    for (const dir of [runsDir, evidenceRoot]) {
      if (fs.existsSync(dir)) {
        removed.push(dir);
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
    if (fs.existsSync(currentFile(root))) fs.rmSync(currentFile(root), { force: true });
    print({ ok: true, command: "clean", all: true, removed });
    return 0;
  }
  const run = readCurrent(root);
  if (!run) {
    print({ ok: true, command: "clean", already_clean: true, root });
    return 0;
  }
  if (run.state === "cleaned" && !fs.existsSync(run.run_dir)) {
    const removed = [];
    if (options.purge && fs.existsSync(run.evidence_dir)) {
      fs.rmSync(run.evidence_dir, { recursive: true, force: true });
      removed.push(run.evidence_dir);
    }
    if (options.purge) fs.rmSync(currentFile(root), { force: true });
    print({ ok: true, command: "clean", already_clean: true, run_id: run.run_id, removed });
    return 0;
  }
  await stopRun(run, { quiet: true });
  const removed = [];
  if (fs.existsSync(run.run_dir)) {
    fs.rmSync(run.run_dir, { recursive: true, force: true });
    removed.push(run.run_dir);
  }
  if (options.purge && fs.existsSync(run.evidence_dir)) {
    fs.rmSync(run.evidence_dir, { recursive: true, force: true });
    removed.push(run.evidence_dir);
  }
  const cleaned = {
    ...run,
    state: "cleaned",
    cleaned_at: L.nowIso(),
    broker: null,
    signer: null,
    deny_broker: null,
  };
  if (options.purge) {
    fs.rmSync(currentFile(root), { force: true });
  } else {
    L.writeJson(currentFile(root), cleaned);
  }
  print({
    ok: true,
    command: "clean",
    run_id: run.run_id,
    removed,
    evidence_kept: options.purge ? null : run.evidence_dir,
    note: options.purge ? "evidence removed" : "evidence kept; private keys and run state removed",
  });
  return 0;
}

function usage() {
  process.stdout.write(
    [
      "win-a-test broker + signer (test-only, loopback)",
      "",
      "Usage: node scripts/win-a-test/win-a-test.mjs <command> [options]",
      "",
      "Commands:",
      "  setup                         prepare CA/RIK/SAK, bridge device, trust/policy/quota",
      "  start [--restart]             start the broker and signer on random loopback ports",
      "  status                        show pids, endpoint and state",
      "  health                        broker ready + hello + signer/mTLS checks",
      "  test                          synthetic accepted/duplicate/replay/quota/RIK-deny probes",
      "  stop                          stop the current broker and signer",
      "  clean [--purge] [--all]       stop + remove run state (evidence kept unless --purge)",
      "  all                           start -> health -> test -> stop",
      "",
      "Options:",
      `  --root <dir>                  runtime root (default ${DEFAULT_ROOT})`,
      "",
      "Runtime material (keys, journal, quota state, logs) stays outside the repository.",
    ].join("\n") + "\n"
  );
}

async function main(argv) {
  const command = argv[0];
  const args = argv.slice(1);
  const root = path.resolve(option(args, "--root", DEFAULT_ROOT));
  const options = { restart: hasFlag(args, "--restart"), purge: hasFlag(args, "--purge"), all: hasFlag(args, "--all") };
  try {
    if (!command || command === "--help" || command === "-h") {
      usage();
      return 0;
    }
    if (command === "setup") return cmdSetup(root);
    if (command === "start") return cmdStart(root, options);
    if (command === "status") return cmdStatus(root);
    if (command === "health") return cmdHealth(root);
    if (command === "test") return cmdTest(root);
    if (command === "stop") return cmdStop(root);
    if (command === "clean") return cmdClean(root, options);
    if (command === "all") {
      await cmdStart(root, options);
      const healthCode = await cmdHealth(root);
      if (healthCode !== 0) {
        await cmdStop(root);
        return 1;
      }
      const testCode = await cmdTest(root);
      await cmdStop(root);
      return testCode;
    }
    throw new Error(`unknown command ${JSON.stringify(command)}`);
  } catch (err) {
    process.stderr.write(`win-a-test: ${err.stack ?? err.message}\n`);
    try {
      const run = readCurrent(root);
      if (run) {
        run.state = run.state === "running" ? "running" : "failed";
        run.last_error = err.message;
        writeCurrent(root, run);
      }
    } catch {
      /* best effort */
    }
    return 2;
  }
}

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
