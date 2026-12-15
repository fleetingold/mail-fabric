#!/usr/bin/env node
// P2 Node skeleton. The transport slice adds local endpoint bindings (test/P2
// only) plus an explicit NOT_IMPLEMENTED status for QUIC/WSS/TLS. It never reads
// mailbox, role or credential files and holds no production key material.
import fs from "node:fs";
import { getManifest } from "./manifest.mjs";
import { runControl } from "./control.mjs";
import { checkBoundary } from "./boundary.mjs";
import { runTransportCli } from "./transport/cli.mjs";
import { runClientCli } from "./client-inbound-cli.mjs";

function usage() {
  console.error(`mf-broker (node skeleton)
  manifest
  conformance                 test-only JSON-lines control channel
  boundary-check --config <file>
  transport-serve --listen tcp://127.0.0.1:<port>|tls://127.0.0.1:<port>|ws://127.0.0.1:<port>/mf|wss://127.0.0.1:<port>/mf|pipe://<name>|unix://<path> --trust <file> --state-dir <dir> [--realm <realm>] [--policy-mode off|observe|enforce] [--quota-mode off|enforce [--quota-state-dir <dir>]] [--announce-mode off|observe [--announce-state-dir <dir>]] [--tls --tls-cert <pem> --tls-key <pem>] [--journal-policy <file>]
  transport-send --endpoint <endpoint> --envelope-file <file> [--handshake-only] [--state-dir <dir> --policy-mode off|observe|enforce --realm <realm>] [--quota-mode off|enforce --quota-state-dir <dir>] [--tls] [--tls-ca <pem>] [--tls-server-name <name>]
  transport-deliver --endpoint <endpoint> --envelope-file <file> --state-dir <dir> [--realm <realm>] [--policy-mode off|observe|enforce] [--quota-mode off|enforce] [--quota-state-dir <dir>] [--tls] [--tls-ca <pem>] [--tls-server-name <name>]
  transport-policy-mode --state-dir <dir> --realm <realm> --mode off|observe|enforce --actor <rik-key-id> --trust <file> [--apply]
  transport-outbox --state-dir <dir> [--id <envelope-id>]
  transport-receipt-apply --state-dir <dir> --trust <file> --receipt-file <file>
  transport-receipt-state --state-dir <dir> --msg-id <uuidv7>
  transport-status
  transport-spool --state-dir <dir>
  transport-journal-maintain --state-dir <dir> [--journal-policy <file>] [--apply] [--now <UTC timestamp>]
  client-peers --realm <realm> --trust <file> [--mapping <file>]
  client-receive-claim --state-dir <dir> --consumer <name> [--ttl-ms <n>] [--limit <n>] [--now <UTC timestamp>] [--lock-timeout-ms <n>] [--lock-stale-ms <n>]
  client-ack-complete --state-dir <dir> --consumer <name> --lease-id <id> [--msg-id <id>] [--outcome completed] [--now <UTC timestamp>]
  client-release --state-dir <dir> --consumer <name> --lease-id <id> [--msg-id <id>] [--now <UTC timestamp>]
  client-inbound-maintain --state-dir <dir> [--completed-retention-ms <n>] [--apply] [--now <UTC timestamp>]
  --version`);
}

async function main(argv) {
  const cmd = argv[0];
  if (!cmd || cmd === "--help" || cmd === "-h") {
    usage();
    return 0;
  }
  if (cmd === "--version" || cmd === "version") {
    console.log(getManifest().impl.version);
    return 0;
  }
  if (cmd === "manifest") {
    console.log(JSON.stringify(getManifest(), null, 2));
    return 0;
  }
  if (cmd === "conformance") {
    runControl();
    return null; // keep the process alive until the control loop exits
  }
  if (cmd === "boundary-check") {
    const idx = argv.indexOf("--config");
    if (idx < 0 || !argv[idx + 1]) {
      console.error("boundary-check requires --config <file>");
      return 3;
    }
    let config;
    try {
      config = JSON.parse(fs.readFileSync(argv[idx + 1], "utf8"));
    } catch (err) {
      console.error(`cannot read config: ${err.message}`);
      return 3;
    }
    const result = checkBoundary(config);
    console.log(JSON.stringify(result, null, 2));
    if (result.error) return 2;
    return result.ok ? 0 : 2;
  }
  if (cmd.startsWith("transport-")) {
    return await runTransportCli(argv);
  }
  if (cmd.startsWith("client-")) {
    return await runClientCli(argv);
  }
  usage();
  return 3;
}

main(process.argv.slice(2))
  .then((code) => {
    if (code !== null) process.exitCode = code;
  })
  .catch((err) => {
    console.error(`mf-broker: ${err.stack ?? err.message}`);
    process.exitCode = 3;
  });
