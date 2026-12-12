#!/usr/bin/env node
// Standalone quickstart: starts a local broker (the Node CLI) and lets two
// generic agents exchange signed envelopes over loopback TCP.
//
// This demo uses only synthetic Ed25519 keys generated in a temporary runtime
// directory. It does not import DSH, read a live mailbox/role/credential store,
// bind a public interface or touch production state.
//
// Usage:
//   node scripts/quickstart/standalone-demo.mjs [--json] [--keep] [--runtime-dir <dir>]

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { makeIdentity, makeRik, makeTrustDocument, writeJsonFile } from "./lib.mjs";
import { uuidv7 } from "../../packages/core/impl/node/src/transport/uuid.mjs";

const ROOT = path.resolve(import.meta.dirname, "..", "..");
const MAIN = path.join(ROOT, "packages", "core", "impl", "node", "src", "main.mjs");
const AGENT = path.join(import.meta.dirname, "agent.mjs");
const READY_PREFIX = "MF_TRANSPORT_READY ";

function option(args, name, fallback = null) {
  const index = args.indexOf(name);
  return index >= 0 && args[index + 1] ? args[index + 1] : fallback;
}

function runProcess(command, args, { timeoutMs = 15000 } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: ROOT,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`process timeout after ${timeoutMs} ms: ${command} ${args.join(" ")}`));
    }, timeoutMs);
    child.once("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr });
    });
  });
}

function lastJsonLine(stdout) {
  const line = stdout
    .trim()
    .split(/\r?\n/)
    .filter(Boolean)
    .pop();
  if (!line) throw new Error("process produced no JSON output");
  return JSON.parse(line);
}

function startBroker(runtimeDir) {
  const trustFile = path.join(runtimeDir, "trust.json");
  const stateDir = path.join(runtimeDir, "broker");
  const child = spawn(
    process.execPath,
    [
      MAIN,
      "transport-serve",
      "--listen",
      "tcp://127.0.0.1:0",
      "--trust",
      trustFile,
      "--state-dir",
      stateDir,
      "--realm",
      "local",
    ],
    { cwd: ROOT, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] }
  );
  let stderr = "";
  child.stderr.setEncoding("utf8");
  child.stderr.on("data", (chunk) => {
    stderr += chunk;
  });
  const ready = new Promise((resolve, reject) => {
    let buffer = "";
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      buffer += chunk;
      const line = buffer
        .split(/\r?\n/)
        .find((candidate) => candidate.startsWith(READY_PREFIX));
      if (line) resolve(JSON.parse(line.slice(READY_PREFIX.length)));
      buffer = buffer.slice(-65536);
    });
    child.once("exit", (code) => {
      reject(new Error(`broker exited before ready (code ${code}): ${stderr.trim()}`));
    });
    const timer = setTimeout(() => reject(new Error(`broker did not become ready: ${stderr.trim()}`)), 15000);
    timer.unref?.();
  });
  return { child, stateDir, ready, stderr: () => stderr };
}

async function stopProcess(child) {
  if (!child || child.exitCode !== null) return;
  child.kill("SIGTERM");
  const exited = new Promise((resolve) => child.once("exit", resolve));
  const timeout = new Promise((resolve) => setTimeout(() => resolve("timeout"), 5000));
  if ((await Promise.race([exited, timeout])) === "timeout") child.kill("SIGKILL");
}

async function agentSend(identityFile, endpoint, recipient, body, extra = []) {
  const result = await runProcess(process.execPath, [
    AGENT,
    "send",
    "--identity",
    identityFile,
    "--endpoint",
    endpoint,
    "--to",
    recipient.subject.id,
    "--to-realm",
    recipient.realm,
    "--body",
    body,
    ...extra,
  ]);
  if (result.code !== 0) throw new Error(`agent send failed: ${result.stdout}${result.stderr}`);
  return lastJsonLine(result.stdout);
}

async function agentReceive(identityFile, stateDir) {
  const result = await runProcess(process.execPath, [
    AGENT,
    "receive",
    "--identity",
    identityFile,
    "--state-dir",
    stateDir,
  ]);
  if (result.code !== 0) throw new Error(`agent receive failed: ${result.stdout}${result.stderr}`);
  return lastJsonLine(result.stdout);
}

async function runCli(args) {
  const result = await runProcess(process.execPath, [MAIN, ...args]);
  if (result.code !== 0) throw new Error(`CLI failed (${args.join(" ")}): ${result.stderr || result.stdout}`);
  return lastJsonLine(result.stdout);
}

async function runDemo({ runtimeDir }) {
  const createdRuntime = runtimeDir === null;
  const dir = runtimeDir ?? fs.mkdtempSync(path.join(os.tmpdir(), "mf-quickstart-"));
  fs.mkdirSync(dir, { recursive: true });

  const rik = makeRik("quickstart", "rik-quickstart-1");
  const agentA = makeIdentity({ rik, label: "agent-a", subjectId: `session-${uuidv7()}` });
  const agentB = makeIdentity({ rik, label: "agent-b", subjectId: `session-${uuidv7()}` });
  const identityA = path.join(dir, "agent-a.identity.json");
  const identityB = path.join(dir, "agent-b.identity.json");
  writeJsonFile(path.join(dir, "trust.json"), makeTrustDocument(rik));
  writeJsonFile(identityA, agentA, { mode: 0o600 });
  writeJsonFile(identityB, agentB, { mode: 0o600 });

  const lines = [];
  let broker = null;
  try {
    broker = startBroker(dir);
    const ready = await broker.ready;
    const endpoint = ready.endpoint;
    lines.push(`broker: ${ready.impl} ${ready.binding} ${endpoint}`);
    lines.push(`runtime: ${dir}`);
    lines.push("keys: synthetic Ed25519 RIK/SAK generated for this run only");

    const envelopeA = path.join(dir, "agent-a-to-b.envelope.json");
    const sentA = await agentSend(identityA, endpoint, agentB, "hello agent-b, this is agent-a", [
      "--out",
      envelopeA,
    ]);
    assert.equal(sentA.ack.state, "accepted");
    const receivedB = await agentReceive(identityB, broker.stateDir);
    assert.ok(receivedB.messages.some((message) => message.id === sentA.envelope.id));
    lines.push(`agent-a -> agent-b: accepted ${sentA.envelope.id}`);

    const sentB = await agentSend(identityB, endpoint, agentA, "hello agent-a, agent-b received it");
    assert.equal(sentB.ack.state, "accepted");
    const receivedA = await agentReceive(identityA, broker.stateDir);
    assert.ok(receivedA.messages.some((message) => message.id === sentB.envelope.id));
    lines.push(`agent-b -> agent-a: accepted ${sentB.envelope.id}`);

    const duplicate = await runCli([
      "transport-send",
      "--endpoint",
      endpoint,
      "--envelope-file",
      envelopeA,
    ]);
    assert.equal(duplicate.ack.payload.state, "duplicate");
    lines.push(`duplicate agent-a -> agent-b: ${duplicate.ack.payload.state}`);

    const replayed = await agentSend(identityA, endpoint, agentB, "same nonce, new envelope id", [
      "--nonce",
      sentA.envelope.nonce,
    ]);
    assert.equal(replayed.ack.state, "rejected");
    assert.equal(replayed.ack.code, "E_REPLAY");
    lines.push(`replay (same nonce, new id): ${replayed.ack.state} ${replayed.ack.code}`);

    const spool = await runCli(["transport-spool", "--state-dir", broker.stateDir]);
    assert.equal(spool.items.length, 2);
    const spooled = new Set(spool.items.map((item) => item.msg_id));
    assert.ok(spooled.has(sentA.envelope.id) && spooled.has(sentB.envelope.id));
    lines.push(`broker spool: ${spool.items.length} accepted envelopes`);

    return {
      ok: true,
      runtimeDir: dir,
      endpoint,
      agents: { a: agentA.subject.id, b: agentB.subject.id },
      messages: [
        { from: "agent-a", to: "agent-b", id: sentA.envelope.id, state: sentA.ack.state },
        { from: "agent-b", to: "agent-a", id: sentB.envelope.id, state: sentB.ack.state },
      ],
      duplicate: duplicate.ack.payload.state,
      replay: { state: replayed.ack.state, code: replayed.ack.code },
      spool: spool.items.length,
      lines,
      createdRuntime,
    };
  } finally {
    await stopProcess(broker?.child);
  }
}

async function main(argv) {
  if (argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(
      [
        "Usage: node scripts/quickstart/standalone-demo.mjs [--json] [--keep] [--runtime-dir <dir>]",
        "",
        "Starts a loopback broker and runs two synthetic agents (agent-a, agent-b)",
        "that exchange signed envelopes. No DSH, live mailbox or credential access.",
      ].join("\n") + "\n"
    );
    return 0;
  }
  const asJson = argv.includes("--json");
  const keep = argv.includes("--keep");
  const explicitRuntime = option(argv, "--runtime-dir");
  let result = null;
  try {
    result = await runDemo({ runtimeDir: explicitRuntime ? path.resolve(explicitRuntime) : null });
    if (asJson) {
      process.stdout.write(`${JSON.stringify(result)}\n`);
    } else {
      for (const line of result.lines) process.stdout.write(`${line}\n`);
      process.stdout.write(
        "PASS: standalone quickstart — two agents exchanged signed messages; duplicate and replay rejected\n"
      );
    }
    return 0;
  } catch (err) {
    if (asJson) process.stdout.write(`${JSON.stringify({ ok: false, error: { message: err.message } })}\n`);
    else process.stderr.write(`quickstart failed: ${err.message}\n`);
    return 1;
  } finally {
    if (result?.runtimeDir && !keep && result.createdRuntime) {
      fs.rmSync(result.runtimeDir, { recursive: true, force: true });
    } else if (result?.runtimeDir) {
      process.stderr.write(`quickstart runtime kept at ${result.runtimeDir}\n`);
    }
  }
}

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
});
