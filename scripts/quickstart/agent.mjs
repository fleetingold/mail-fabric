#!/usr/bin/env node
// One generic quickstart agent. It reads only the explicit identity file and
// the explicit endpoint/state directory given on the command line; it does not
// discover a mailbox, a key store, DSH state or credentials.
//
//   node scripts/quickstart/agent.mjs send \
//     --identity <agent.identity.json> --endpoint tcp://127.0.0.1:<port> \
//     --to <session-id> [--to-realm <realm>] --body <text> [--nonce <22 chars>] \
//     [--out <envelope.json>]
//
//   node scripts/quickstart/agent.mjs receive \
//     --identity <agent.identity.json> --state-dir <broker-state-dir>

import crypto from "node:crypto";
import path from "node:path";
import { Journal } from "../../packages/core/impl/node/src/transport/journal.mjs";
import { TransportClient } from "../../packages/core/impl/node/src/transport/client.mjs";
import { uuidv7 } from "../../packages/core/impl/node/src/transport/uuid.mjs";
import { makeEnvelope, readJsonFile, writeJsonFile } from "./lib.mjs";

function option(args, name, fallback = null) {
  const index = args.indexOf(name);
  return index >= 0 && args[index + 1] ? args[index + 1] : fallback;
}

function usage() {
  return [
    "Usage:",
    "  node scripts/quickstart/agent.mjs send --identity <file> --endpoint <url> --to <session-id>",
    "       [--to-realm <realm>] [--to-kind session] --body <text> [--nonce <22 chars>] [--out <file>]",
    "  node scripts/quickstart/agent.mjs receive --identity <file> --state-dir <dir>",
  ].join("\n");
}

function loadIdentity(file) {
  const identity = readJsonFile(file);
  if (identity?.v !== 0 || !identity.realm || !identity.subject?.id || !identity.private_key_pkcs8_b64) {
    throw new Error(`identity file is missing required fields: ${file}`);
  }
  return identity;
}

async function send(args) {
  const identityFile = option(args, "--identity");
  const endpoint = option(args, "--endpoint");
  const toId = option(args, "--to");
  const toRealm = option(args, "--to-realm");
  const toKind = option(args, "--to-kind", "session");
  const body = option(args, "--body");
  const nonce = option(args, "--nonce", crypto.randomBytes(16).toString("base64url"));
  const outFile = option(args, "--out");
  if (!identityFile || !endpoint || !toId || body === null) {
    throw new Error("send requires --identity, --endpoint, --to and --body");
  }
  if (!/^[A-Za-z0-9_-]{22}$/.test(nonce)) {
    throw new Error("--nonce must be 22 base64url characters");
  }
  const identity = loadIdentity(identityFile);
  const envelope = makeEnvelope(identity, {
    id: uuidv7(),
    nonce,
    to: { realm: toRealm ?? identity.realm, kind: toKind, id: toId },
    body,
  });
  if (outFile) writeJsonFile(outFile, envelope);
  const client = await TransportClient.connect({ endpoint });
  try {
    const ack = await client.sendEnvelope(envelope);
    process.stdout.write(
      `${JSON.stringify({
        ok: true,
        agent: identity.label,
        ack: ack.payload,
        envelope: { id: envelope.id, nonce, to: envelope.to },
      })}\n`
    );
    return 0;
  } finally {
    client.close();
  }
}

function receive(args) {
  const identityFile = option(args, "--identity");
  const stateDir = option(args, "--state-dir");
  if (!identityFile || !stateDir) throw new Error("receive requires --identity and --state-dir");
  const identity = loadIdentity(identityFile);
  const journal = Journal.open(path.resolve(stateDir));
  const messages = journal
    .list()
    .filter((record) => record.envelope?.to?.id === identity.subject.id)
    .map((record) => ({
      id: record.msg_id,
      from: record.envelope.from,
      to: record.envelope.to,
      body: record.envelope.body,
      received_at: record.received_at,
    }));
  process.stdout.write(`${JSON.stringify({ ok: true, agent: identity.label, messages })}\n`);
  return 0;
}

async function main(argv) {
  const command = argv[0];
  try {
    if (command === "--help" || command === "-h" || !command) {
      process.stdout.write(`${usage()}\n`);
      return 0;
    }
    if (command === "send") return await send(argv.slice(1));
    if (command === "receive") return receive(argv.slice(1));
    throw new Error(`unknown command: ${command}`);
  } catch (err) {
    process.stdout.write(`${JSON.stringify({ ok: false, error: { message: err.message } })}\n`);
    return 2;
  }
}

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
