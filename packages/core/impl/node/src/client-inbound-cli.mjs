// CLI for the additive client inbound API (local, not wire, not production IPC).
// Commands: client-peers, client-receive-claim, client-ack-complete,
// client-inbound-maintain. No network, no mailbox/role/presence/wake/ledger
// access; only explicit --state-dir and --trust paths are used.

import fs from "node:fs";
import {
  listPeers,
  receiveClaim,
  ackComplete,
  releaseClaim,
  maintainInbound,
  InboundError,
  INBOUND_ERROR_CODES,
  errorJson,
} from "./transport/client-inbound.mjs";
import { parseStrictJson } from "./transport/strict-json.mjs";
import { TrustError } from "./transport/trust.mjs";

function option(args, name, fallback = null) {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : fallback;
}

function hasFlag(args, name) {
  return args.includes(name);
}

function integerOption(args, name, { min = 0, max = Number.MAX_SAFE_INTEGER } = {}) {
  const raw = option(args, name);
  if (raw === null) return undefined;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new InboundError(`${name} must be an integer in [${min}, ${max}]`, "E_PROTO");
  }
  return value;
}

function nowOption(args) {
  const raw = option(args, "--now");
  if (raw === null) return undefined;
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(raw)) {
    throw new InboundError(
      "--now must be a UTC timestamp with milliseconds, e.g. 2026-12-16T00:00:00.000Z",
      "E_PROTO"
    );
  }
  return raw;
}

function lockOptions(args) {
  const out = {};
  const timeoutMs = integerOption(args, "--lock-timeout-ms", { min: 0 });
  const staleMs = integerOption(args, "--lock-stale-ms", { min: 1 });
  if (timeoutMs !== undefined) out.lockTimeoutMs = timeoutMs;
  if (staleMs !== undefined) out.lockStaleMs = staleMs;
  return out;
}

function writeJson(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

function requiredOption(args, command, name) {
  const value = option(args, name);
  if (value === null || value === "") {
    throw new InboundError(`${command} requires ${name}`, "E_PROTO");
  }
  return value;
}

function readJsonFile(file, label) {
  let document;
  try {
    document = parseStrictJson(fs.readFileSync(file), { requireObject: true });
  } catch (err) {
    throw new InboundError(`${label} is not strict JSON: ${err.message}`, "E_PROTO");
  }
  return document;
}

function peersCommand(args) {
  const realm = requiredOption(args, "client-peers", "--realm");
  const trustFile = requiredOption(args, "client-peers", "--trust");
  const mappingFile = option(args, "--mapping");
  const options = { realm, trustFile };
  if (mappingFile !== null) options.mapping = readJsonFile(mappingFile, "--mapping file");
  writeJson(listPeers(options));
  return 0;
}

function receiveClaimCommand(args) {
  const stateDir = requiredOption(args, "client-receive-claim", "--state-dir");
  const consumer = requiredOption(args, "client-receive-claim", "--consumer");
  const options = { stateDir, consumer, ...lockOptions(args) };
  const ttlMs = integerOption(args, "--ttl-ms", { min: 1 });
  const limit = integerOption(args, "--limit", { min: 1 });
  const now = nowOption(args);
  if (ttlMs !== undefined) options.ttlMs = ttlMs;
  if (limit !== undefined) options.limit = limit;
  if (now !== undefined) options.now = now;
  writeJson(receiveClaim(options));
  return 0;
}

function ackCompleteCommand(args) {
  const stateDir = requiredOption(args, "client-ack-complete", "--state-dir");
  const consumer = requiredOption(args, "client-ack-complete", "--consumer");
  const leaseId = requiredOption(args, "client-ack-complete", "--lease-id");
  const options = { stateDir, consumer, leaseId, ...lockOptions(args) };
  const msgId = option(args, "--msg-id");
  const outcome = option(args, "--outcome", "completed");
  const now = nowOption(args);
  if (msgId !== null) options.msgId = msgId;
  if (outcome !== null) options.outcome = outcome;
  if (now !== undefined) options.now = now;
  writeJson(ackComplete(options));
  return 0;
}

function releaseCommand(args) {
  const stateDir = requiredOption(args, "client-release", "--state-dir");
  const consumer = requiredOption(args, "client-release", "--consumer");
  const leaseId = requiredOption(args, "client-release", "--lease-id");
  const options = { stateDir, consumer, leaseId, ...lockOptions(args) };
  const msgId = option(args, "--msg-id");
  const now = nowOption(args);
  if (msgId !== null) options.msgId = msgId;
  if (now !== undefined) options.now = now;
  writeJson(releaseClaim(options));
  return 0;
}

function maintainCommand(args) {
  const stateDir = requiredOption(args, "client-inbound-maintain", "--state-dir");
  const options = { stateDir, apply: hasFlag(args, "--apply"), ...lockOptions(args) };
  const retentionMs = integerOption(args, "--completed-retention-ms", { min: 0 });
  const now = nowOption(args);
  if (retentionMs !== undefined) options.completedRetentionMs = retentionMs;
  if (now !== undefined) options.now = now;
  writeJson(maintainInbound(options));
  return 0;
}

export async function runClientCli(args) {
  const command = args[0];
  try {
    switch (command) {
      case "client-peers":
        return peersCommand(args.slice(1));
      case "client-receive-claim":
        return receiveClaimCommand(args.slice(1));
      case "client-ack-complete":
        return ackCompleteCommand(args.slice(1));
      case "client-release":
        return releaseCommand(args.slice(1));
      case "client-inbound-maintain":
        return maintainCommand(args.slice(1));
      default:
        throw new InboundError(`unknown client command: ${command}`, "E_PROTO");
    }
  } catch (err) {
    if (err instanceof InboundError) {
      writeJson({ ok: false, error: errorJson(err) });
      return 2;
    }
    if (err instanceof TrustError) {
      const meta = INBOUND_ERROR_CODES[err.code] ?? INBOUND_ERROR_CODES.E_INTERNAL;
      writeJson({
        ok: false,
        error: {
          code: meta.code,
          num: meta.num,
          retryable: meta.retryable,
          terminal: meta.terminal,
          informational: meta.informational,
          message: err.message,
        },
      });
      return 2;
    }
    process.stderr.write(`client: ${err.message}\n`);
    return 3;
  }
}
