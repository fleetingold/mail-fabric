// CLI entry points for the transport profile. These commands are test/P2
// utilities, not a production local API. They never read mailbox, role or
// credential data; the only state directory is the one passed on the command
// line, and TLS material is read only from explicit file arguments.

import fs from "node:fs";
import { startServer } from "./server.mjs";
import { TransportClient, TransportError } from "./client.mjs";
import { transportStatus } from "./status.mjs";
import { Journal } from "./journal.mjs";
import { JournalPolicyError, loadJournalPolicy } from "./journal-policy.mjs";
import { TransportNotImplementedError, TransportConfigError } from "./bindings.mjs";
import { TlsMaterialError } from "./tls.mjs";
import { loadTrustFile, TrustError } from "./trust.mjs";
import { Outbox, OutboxError, deliver, summarize } from "./outbox.mjs";
import { ReceiptStore, ReceiptError } from "./receipt.mjs";
import { parseStrictJson } from "./strict-json.mjs";
import { createPolicyGate } from "./policy-gate.mjs";
import { createQuotaGate, quotaDecisionMessage, QUOTA_MODES } from "./quota-gate.mjs";
import { POLICY_MODES } from "../policy.mjs";
import { appendAudit, loadPolicyMode, setPolicyMode, PolicyStateError } from "../policy-state.mjs";
import { ANNOUNCE_MODES } from "../rik/wire.mjs";

// Resolve the effective realm mode.
//
// An audited switch (policy-mode.json) always wins: a command-line flag that
// disagrees with it is a start-time error rather than a silent downgrade. The
// flag only chooses the mode when no switch has ever been applied, where it is
// reported in the ready line so the run is still attributable.
function resolvePolicyMode(args, stateDir, defaultMode = "off") {
  const requested = option(args, "--policy-mode");
  if (requested !== null && !POLICY_MODES.includes(requested)) {
    throw new Error(`--policy-mode must be ${POLICY_MODES.join(", ")}`);
  }
  const persisted = loadPolicyMode(stateDir, { fallback: defaultMode });
  if (persisted.persisted) {
    if (requested !== null && requested !== persisted.mode) {
      throw new Error(
        `--policy-mode ${requested} conflicts with the audited mode ${persisted.mode}; ` +
          "switch it with transport-policy-mode instead of overriding the audited value"
      );
    }
    return { mode: persisted.mode, source: "policy-mode.json", revision: persisted.revision, actor: persisted.actor };
  }
  return { mode: requested === null ? defaultMode : requested, source: "flag", revision: 0, actor: null };
}

function option(args, name, fallback = null) {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : fallback;
}

function hasFlag(args, name) {
  return args.includes(name);
}

function integerOption(args, name, fallback) {
  const raw = option(args, name);
  if (raw === null) return fallback;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value <= 0) throw new Error(`${name} must be a positive integer`);
  return value;
}

function backoffOption(args) {
  const raw = option(args, "--backoff-ms");
  if (raw === null) return [1000, 2000, 5000, 15000, 60000];
  const values = raw
    .split(",")
    .map((part) => Number(part.trim()))
    .filter((value) => Number.isFinite(value) && value >= 0);
  if (values.length === 0) throw new Error("--backoff-ms must be a comma-separated list of milliseconds");
  return values;
}

function writeJson(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

function readJsonFile(file, label) {
  let value;
  try {
    value = parseStrictJson(fs.readFileSync(file), { requireObject: true });
  } catch (err) {
    throw new Error(`${label} is not strict JSON: ${err.message}`);
  }
  return value;
}

function upgradedEndpoint(endpoint) {
  if (endpoint.startsWith("tls://") || endpoint.startsWith("wss://")) return endpoint;
  if (endpoint.startsWith("tcp://")) return `tls://${endpoint.slice("tcp://".length)}`;
  if (endpoint.startsWith("ws://")) return `wss://${endpoint.slice("ws://".length)}`;
  throw new TransportConfigError(`TLS is not defined over ${endpoint.split("://")[0]}://; use tls:// or wss://`);
}

// Local quota gate options. `off` (default) keeps the v0 transport unchanged; in
// `enforce` the quota store is mandatory and unavailable state fails closed.
function quotaGateFromArgs(args, { stateDir, realm }) {
  const mode = option(args, "--quota-mode", "off");
  if (!QUOTA_MODES.includes(mode)) throw new Error(`--quota-mode must be ${QUOTA_MODES.join(" or ")}`);
  if (mode === "off") return null;
  const quotaDir = option(args, "--quota-state-dir", stateDir);
  if (!quotaDir) {
    throw new Error("--quota-mode enforce requires --quota-state-dir <dir> (or --state-dir)");
  }
  return createQuotaGate({
    mode,
    stateDir: quotaDir,
    realm,
    lockTimeoutMs: integerOption(args, "--quota-lock-timeout-ms", undefined),
    lockStaleMs: integerOption(args, "--quota-lock-stale-ms", undefined),
  });
}

async function serve(args) {
  const listen = option(args, "--listen", null);
  const trustFile = option(args, "--trust");
  const publicKey = option(args, "--public-key");
  const stateDir = option(args, "--state-dir");
  const realm = option(args, "--realm", "local");
  const tls = hasFlag(args, "--tls");
  const tlsCert = option(args, "--tls-cert");
  const tlsKey = option(args, "--tls-key");
  const tlsClientCa = option(args, "--tls-client-ca");
  const journalPolicyFile = option(args, "--journal-policy");
  if (publicKey) {
    throw new Error("--public-key is no longer accepted; supply --trust <file> for certificate/SAK chain mode");
  }
  if (!trustFile) throw new Error("transport-serve requires --trust <file>");
  if (!stateDir) throw new Error("transport-serve requires --state-dir <dir>");
  const trust = loadTrustFile(trustFile);
  const resolved = resolvePolicyMode(args, stateDir, "off");
  const quotaGate = quotaGateFromArgs(args, { stateDir, realm });
  const announceMode = option(args, "--announce-mode", "off");
  if (!ANNOUNCE_MODES.includes(announceMode)) {
    throw new Error(`--announce-mode must be ${ANNOUNCE_MODES.join(" or ")}`);
  }
  const announceStateDir = option(args, "--announce-state-dir", stateDir);
  const rikKeyringFile = option(args, "--rik-keyring", null);
  // Record which mode this process actually ran with, so an enforced realm has
  // an attributable start even when nobody switched it during the run.
  appendAudit(stateDir, {
    at: new Date().toISOString(),
    op: "policy.serve-start",
    mode: resolved.mode,
    source: resolved.source,
    revision: resolved.revision,
    actor: resolved.actor,
    realm,
  });
  const instance = await startServer({
    listen,
    trust,
    stateDir,
    realm,
    tls,
    tlsCert,
    tlsKey,
    tlsClientCa,
    journalPolicyFile,
    policyMode: resolved.mode,
    quotaMode: quotaGate === null ? "off" : quotaGate.mode,
    quotaStateDir: quotaGate === null ? null : quotaGate.stateDir,
    quotaLockTimeoutMs: integerOption(args, "--quota-lock-timeout-ms", undefined),
    quotaLockStaleMs: integerOption(args, "--quota-lock-stale-ms", undefined),
    announceMode,
    announceStateDir,
    rikKeyringFile,
  });
  process.stdout.write(
    `MF_TRANSPORT_READY ${JSON.stringify({
      impl: "node",
      binding: instance.binding,
      endpoint: instance.endpoint,
      pid: process.pid,
      tls: instance.tls,
      trust: trust.status(),
      journal: instance.journal.summary(),
      policy: { mode: resolved.mode, source: resolved.source, revision: resolved.revision },
      quota: { mode: quotaGate === null ? "off" : quotaGate.mode, state_dir: instance.quota?.state_dir ?? null },
      announce: instance.announce,
    })}\n`
  );
  await new Promise((resolve) => {
    const stop = () => resolve();
    process.once("SIGINT", stop);
    process.once("SIGTERM", stop);
  });
  await instance.close();
  return 0;
}

async function send(args) {
  let endpoint = option(args, "--endpoint");
  const envelopeFile = option(args, "--envelope-file");
  const caFile = option(args, "--tls-ca");
  const serverName = option(args, "--tls-server-name");
  const clientCertFile = option(args, "--tls-client-cert");
  const clientKeyFile = option(args, "--tls-client-key");
  const stateDir = option(args, "--state-dir");
  const realm = option(args, "--realm", "local");
  if (!endpoint) throw new Error("transport-send requires --endpoint");
  if (hasFlag(args, "--tls")) endpoint = upgradedEndpoint(endpoint);
  // The one-shot send path is the second send seam (transport-deliver is the
  // first). Without a state directory there is no registry to consult, so a
  // non-off mode is refused rather than silently skipped.
  const resolved = stateDir === null ? { mode: "off", source: "default", revision: 0, actor: null } : resolvePolicyMode(args, stateDir, "off");
  if (stateDir === null && option(args, "--policy-mode") !== null) {
    throw new Error("transport-send --policy-mode requires --state-dir (realm registry)");
  }
  const policyGate =
    resolved.mode === "off" ? null : createPolicyGate({ mode: resolved.mode, realm, stateDir });
  // The one-shot send seam: the local quota gate runs after hello and before the
  // envelope is written to the wire, using the same store as serve/outbox.
  const quotaGate = quotaGateFromArgs(args, { stateDir, realm });
  let envelope = null;
  if (!hasFlag(args, "--handshake-only")) {
    if (!envelopeFile) throw new Error("transport-send requires --envelope-file or --handshake-only");
    envelope = readJsonFile(envelopeFile, "envelope file");
  }
  const versionMin = Number(option(args, "--version-min", "0"));
  const versionMax = Number(option(args, "--version-max", String(versionMin)));
  const client = await TransportClient.connect({
    endpoint,
    version: { min: versionMin, max: versionMax },
    caFile,
    serverName,
    clientCertFile,
    clientKeyFile,
    capabilities: policyGate === null ? undefined : ["ack", "dedup", "policy/1"],
  });
  try {
    if (envelope === null) {
      writeJson({ ok: true, hello: client.hello, tls: client.tlsInfo });
      return 0;
    }
    if (policyGate !== null) {
      const peerCapabilities =
        client.hello && Array.isArray(client.hello.capabilities) ? client.hello.capabilities : [];
      const decision = policyGate.evaluate({ envelope, direction: "send", peerCapabilities });
      if (!decision.allowed) {
        writeJson({
          ok: false,
          policy: {
            mode: resolved.mode,
            decision: decision.decision,
            code: decision.code,
            reason: decision.detail ? decision.detail.reason : null,
          },
          error: {
            code: decision.code,
            message: `policy denied at send: ${decision.detail ? decision.detail.reason : "policy"}`,
          },
        });
        return 2;
      }
    }
    if (quotaGate !== null) {
      const decision = quotaGate.evaluate({ envelope, direction: "send", hello: client.hello });
      if (!decision.allowed) {
        writeJson({
          ok: false,
          quota: {
            mode: quotaGate.mode,
            decision: decision.decision,
            code: decision.code,
            reason: decision.reason,
            retry_after_ms: decision.retry_after_ms,
          },
          error: {
            code: decision.code,
            message: quotaDecisionMessage(decision),
            retry_after_ms: decision.retry_after_ms,
          },
        });
        return 2;
      }
    }
    const ack = await client.sendEnvelope(envelope);
    writeJson({ ok: true, hello: client.hello, tls: client.tlsInfo, ack });
    return 0;
  } finally {
    client.close();
  }
}

async function deliverCommand(args) {
  let endpoint = option(args, "--endpoint");
  const envelopeFile = option(args, "--envelope-file");
  const stateDir = option(args, "--state-dir");
  const caFile = option(args, "--tls-ca");
  const serverName = option(args, "--tls-server-name");
  const clientCertFile = option(args, "--tls-client-cert");
  const clientKeyFile = option(args, "--tls-client-key");
  if (!endpoint) throw new Error("transport-deliver requires --endpoint");
  if (hasFlag(args, "--tls")) endpoint = upgradedEndpoint(endpoint);
  if (!envelopeFile) throw new Error("transport-deliver requires --envelope-file");
  if (!stateDir) throw new Error("transport-deliver requires --state-dir");
  const envelope = readJsonFile(envelopeFile, "envelope file");
  const outbox = new Outbox(stateDir);
  const resolved = resolvePolicyMode(args, stateDir, "off");
  const policyGate =
    resolved.mode === "off"
      ? null
      : createPolicyGate({ mode: resolved.mode, realm: option(args, "--realm", "local"), stateDir });
  // A policy-enabled sender must declare policy/1 in its hello; otherwise a
  // policy-enabled receiver correctly applies R2 and rejects the envelope.
  const capabilities = policyGate === null ? undefined : ["ack", "dedup", "policy/1"];
  const quotaGate = quotaGateFromArgs(args, { stateDir, realm: option(args, "--realm", "local") });
  const record = await deliver(outbox, envelope, {
    endpoint,
    timeoutMs: integerOption(args, "--timeout-ms", 10000),
    maxAttempts: integerOption(args, "--max-attempts", 8),
    retryWindowMs: integerOption(args, "--retry-window-ms", 3600000),
    backoffMs: backoffOption(args),
    policyGate,
    quotaGate,
    connect: ({ endpoint: target, timeoutMs }) =>
      TransportClient.connect({
        endpoint: target,
        timeoutMs,
        caFile,
        serverName,
        clientCertFile,
        clientKeyFile,
        capabilities,
      }),
  });
  let receiptState = null;
  if (record.state === "accepted" || record.state === "duplicate") {
    receiptState = new ReceiptStore(stateDir).ensureAccepted(record.envelope_id).state;
  }
  writeJson({ ...summarize(record), receipt_state: receiptState, ack: record.last_ack_state });
  return record.state === "accepted" || record.state === "duplicate" ? 0 : 2;
}

function outboxCommand(args) {
  const stateDir = option(args, "--state-dir");
  if (!stateDir) throw new Error("transport-outbox requires --state-dir");
  const outbox = new Outbox(stateDir);
  const id = option(args, "--id");
  if (id) {
    const record = outbox.get(id);
    if (!record) {
      writeJson({ ok: false, error: { code: "E_NOT_FOUND", message: `no outbox record ${id}` } });
      return 2;
    }
    writeJson({ ok: true, item: { ...summarize(record), envelope: record.envelope } });
    return 0;
  }
  writeJson({ ok: true, items: outbox.list().map((record) => summarize(record)) });
  return 0;
}

function receiptApply(args) {
  const stateDir = option(args, "--state-dir");
  const trustFile = option(args, "--trust");
  const receiptFile = option(args, "--receipt-file");
  if (!stateDir) throw new Error("transport-receipt-apply requires --state-dir");
  if (!trustFile) throw new Error("transport-receipt-apply requires --trust");
  if (!receiptFile) throw new Error("transport-receipt-apply requires --receipt-file");
  const trust = loadTrustFile(trustFile);
  const receipt = readJsonFile(receiptFile, "receipt file");
  const result = new ReceiptStore(stateDir).apply(receipt, trust);
  writeJson({ ok: true, ...result });
  return 0;
}

function receiptState(args) {
  const stateDir = option(args, "--state-dir");
  const msgId = option(args, "--msg-id");
  if (!stateDir) throw new Error("transport-receipt-state requires --state-dir");
  if (!msgId) throw new Error("transport-receipt-state requires --msg-id");
  const state = new ReceiptStore(stateDir).get(msgId);
  writeJson({ ok: state !== null, state });
  return state === null ? 2 : 0;
}

function status() {
  writeJson(transportStatus());
  return 0;
}

function spool(args) {
  const stateDir = option(args, "--state-dir");
  if (!stateDir) throw new Error("transport-spool requires --state-dir");
  const journal = Journal.open(stateDir);
  writeJson({ items: journal.list(), journal: journal.summary() });
  return 0;
}

function nowOption(args) {
  const raw = option(args, "--now");
  if (raw === null) return new Date();
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(raw)) {
    throw new Error("--now must be a UTC RFC3339 timestamp, e.g. 2026-12-13T00:00:00.000Z");
  }
  const value = new Date(raw);
  if (Number.isNaN(value.getTime())) throw new Error("--now is not a valid timestamp");
  return value;
}

function journalMaintain(args) {
  const stateDir = option(args, "--state-dir");
  if (!stateDir) throw new Error("transport-journal-maintain requires --state-dir");
  const policyFile = option(args, "--journal-policy");
  const policy = policyFile === null ? null : loadJournalPolicy(policyFile);
  const now = nowOption(args);
  const journal = Journal.open(stateDir, { policy, now });
  const report = journal.maintain({ apply: hasFlag(args, "--apply"), now });
  writeJson(report);
  return report.ok ? 0 : 2;
}

// O10 mode switch: realm authority + audit. The authority is the RIK key id
// pinned for the realm in the trust store; anything else is refused.
function policyMode(args) {
  const stateDir = option(args, "--state-dir");
  if (!stateDir) throw new Error("transport-policy-mode requires --state-dir");
  const realm = option(args, "--realm");
  if (!realm) throw new Error("transport-policy-mode requires --realm");
  const mode = option(args, "--mode");
  if (!mode) throw new Error("transport-policy-mode requires --mode <off|observe|enforce>");
  const actor = option(args, "--actor");
  if (!actor) throw new Error("transport-policy-mode requires --actor <rik-key-id>");
  const trustFile = option(args, "--trust");
  let rikKeyId = null;
  if (trustFile) {
    const entry = loadTrustFile(trustFile).realm(realm);
    rikKeyId = entry === null ? null : entry.rikKeyId;
  }
  const result = setPolicyMode(stateDir, {
    realm,
    mode,
    actor,
    now: nowOption(args).toISOString(),
    localRealm: realm,
    rikKeyId,
    currentMode: option(args, "--policy-mode", "off"),
    apply: hasFlag(args, "--apply"),
  });
  writeJson(result);
  return 0;
}

export async function runTransportCli(args) {
  const command = args[0];
  try {
    switch (command) {
      case "transport-serve":
        return await serve(args.slice(1));
      case "transport-policy-mode":
        return policyMode(args.slice(1));
      case "transport-send":
        return await send(args.slice(1));
      case "transport-deliver":
        return await deliverCommand(args.slice(1));
      case "transport-outbox":
        return outboxCommand(args.slice(1));
      case "transport-receipt-apply":
        return receiptApply(args.slice(1));
      case "transport-receipt-state":
        return receiptState(args.slice(1));
      case "transport-status":
        return status();
      case "transport-spool":
        return spool(args.slice(1));
      case "transport-journal-maintain":
        return journalMaintain(args.slice(1));
      default:
        throw new Error(`unknown transport command: ${command}`);
    }
  } catch (err) {
    if (
      err instanceof TransportError ||
      err instanceof TrustError ||
      err instanceof OutboxError ||
      err instanceof ReceiptError ||
      err instanceof TlsMaterialError ||
      err instanceof TransportConfigError ||
      err instanceof JournalPolicyError ||
      err instanceof PolicyStateError
    ) {
      writeJson({ ok: false, error: { code: err.code, message: err.message } });
      return 2;
    }
    if (err instanceof TransportNotImplementedError) {
      process.stderr.write(`transport: ${err.message}\n`);
      return 3;
    }
    process.stderr.write(`transport: ${err.message}\n`);
    return 3;
  }
}
