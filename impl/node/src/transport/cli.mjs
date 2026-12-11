// CLI entry points for the transport profile. These commands are test/P2
// utilities, not a production local API. They never read mailbox, role or
// credential data; the only state directory is the one passed on the command
// line.

import fs from "node:fs";
import { startServer } from "./server.mjs";
import { TransportClient, TransportError } from "./client.mjs";
import { transportStatus } from "./status.mjs";
import { Journal } from "./journal.mjs";
import { TransportNotImplementedError } from "./bindings.mjs";

function option(args, name, fallback = null) {
  const index = args.indexOf(name);
  return index >= 0 && index + 1 < args.length ? args[index + 1] : fallback;
}

function hasFlag(args, name) {
  return args.includes(name);
}

function writeJson(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

async function serve(args) {
  const listen = option(args, "--listen", null);
  const publicKey = option(args, "--public-key");
  const stateDir = option(args, "--state-dir");
  const realm = option(args, "--realm", "local");
  const tls = hasFlag(args, "--tls");
  if (!publicKey) throw new Error("transport-serve requires --public-key <base64url>");
  if (!stateDir) throw new Error("transport-serve requires --state-dir <dir>");
  const instance = await startServer({ listen, publicKeyB64: publicKey, stateDir, realm, tls });
  process.stdout.write(
    `MF_TRANSPORT_READY ${JSON.stringify({
      impl: "node",
      binding: instance.binding,
      endpoint: instance.endpoint,
      pid: process.pid,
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
  const endpoint = option(args, "--endpoint");
  const envelopeFile = option(args, "--envelope-file");
  if (!endpoint) throw new Error("transport-send requires --endpoint");
  if (hasFlag(args, "--tls")) {
    throw new TransportNotImplementedError("tls", "transport-send --tls is not implemented in this slice");
  }
  let envelope = null;
  if (!hasFlag(args, "--handshake-only")) {
    if (!envelopeFile) throw new Error("transport-send requires --envelope-file or --handshake-only");
    envelope = JSON.parse(fs.readFileSync(envelopeFile, "utf8"));
  }
  const versionMin = Number(option(args, "--version-min", "0"));
  const versionMax = Number(option(args, "--version-max", String(versionMin)));
  const client = await TransportClient.connect({
    endpoint,
    version: { min: versionMin, max: versionMax },
  });
  try {
    if (envelope === null) {
      writeJson({ ok: true, hello: client.hello });
      return 0;
    }
    const ack = await client.sendEnvelope(envelope);
    writeJson({ ok: true, hello: client.hello, ack });
    return 0;
  } finally {
    client.close();
  }
}

function status() {
  writeJson(transportStatus());
  return 0;
}

function spool(args) {
  const stateDir = option(args, "--state-dir");
  if (!stateDir) throw new Error("transport-spool requires --state-dir");
  const journal = Journal.open(stateDir);
  writeJson({ items: journal.list() });
  return 0;
}

export async function runTransportCli(args) {
  const command = args[0];
  try {
    switch (command) {
      case "transport-serve":
        return await serve(args.slice(1));
      case "transport-send":
        return await send(args.slice(1));
      case "transport-status":
        return status();
      case "transport-spool":
        return spool(args.slice(1));
      default:
        throw new Error(`unknown transport command: ${command}`);
    }
  } catch (err) {
    if (err instanceof TransportError) {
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
