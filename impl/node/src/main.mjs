#!/usr/bin/env node
// P1 Node skeleton. No network listener, no store, no key material, no mailbox
// or credential file access.
import fs from "node:fs";
import { getManifest } from "./manifest.mjs";
import { runControl } from "./control.mjs";
import { checkBoundary } from "./boundary.mjs";

function usage() {
  console.error(`mf-broker (node skeleton)
  manifest
  conformance                 test-only JSON-lines control channel
  boundary-check --config <file>
  --version`);
}

function main(argv) {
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
  usage();
  return 3;
}

const code = main(process.argv.slice(2));
if (code !== null) process.exitCode = code;
