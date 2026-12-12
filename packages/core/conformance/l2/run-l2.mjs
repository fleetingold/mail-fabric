#!/usr/bin/env node
// L2 behavior harness: runs the same signed-envelope/dedup/spool cases against each
// implementation over the test-only control channel. This is a P2 extension, not the
// frozen L1 conformance count.
//
// Usage:
//   node packages/core/conformance/l2/run-l2.mjs [--impl all|node|go|rust] [--json <file>]
//                                  [--junit <file>] [--evidence <dir>]
//
// No mailbox/role/credential access, no network, no production.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn } from "node:child_process";
import { listImpls } from "../lib/runner.mjs";
import { resolveImplCommand } from "../lib/control-client.mjs";
import { canonicalizeBytes } from "../lib/canonical-json.mjs";
import { junitXml } from "../lib/junit.mjs";

const root = path.resolve(import.meta.dirname, "..", "..");
const argv = process.argv.slice(2);

function option(name, fallback = null) {
  const i = argv.indexOf(name);
  return i >= 0 && argv[i + 1] ? argv[i + 1] : fallback;
}

const implFilter = option("--impl", "all");
const jsonPath = option("--json");
const junitPath = option("--junit");
const evidenceDir = option("--evidence");

const SIGNED_FIELDS = [
  "v", "id", "issued_at", "expires_at", "from", "to", "topic", "body", "body_type",
  "reply_to", "expect", "seq", "nonce", "headers", "ext",
];

function envelopeFor(bodyBytes, keyPair) {
  const body = "a".repeat(bodyBytes);
  const env = {
    v: 0,
    id: "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
    issued_at: "2026-12-11T04:00:00.000Z",
    expires_at: "2026-12-18T04:00:00.000Z",
    from: {
      realm: "win-a",
      kind: "session",
      id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      key_id: "sak-win-a-l2-test",
    },
    to: { realm: "wsl-b", kind: "role", id: "ops" },
    topic: "task",
    body,
    body_type: "text/plain",
    reply_to: null,
    expect: "ack",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    headers: { classification: "internal" },
    ext: {},
  };
  const signed = {};
  for (const f of SIGNED_FIELDS) signed[f] = env[f];
  const bytes = canonicalizeBytes(signed);
  const signature = crypto.sign(null, bytes, keyPair.privateKey);
  return {
    ...env,
    sig: { alg: "Ed25519", key_id: "sak-win-a-l2-test", value: signature.toString("base64url") },
    cert: { sak_cert: "", rik_fingerprint: `SHA256:${"0".repeat(64)}` },
  };
}

function startClient(proc) {
  let buf = "";
  let nextId = 0;
  const pending = new Map();
  let stderr = "";
  let exited = false;
  let exitCode = null;

  proc.stdout.setEncoding("utf8");
  proc.stdout.on("data", (chunk) => {
    buf += chunk;
    for (;;) {
      const i = buf.indexOf("\n");
      if (i < 0) break;
      const line = buf.slice(0, i).replace(/\r$/, "");
      buf = buf.slice(i + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        continue;
      }
      const id = msg && typeof msg === "object" ? msg.id : undefined;
      if (id !== undefined && pending.has(String(id))) {
        const p = pending.get(String(id));
        pending.delete(String(id));
        clearTimeout(p.timer);
        p.resolve(msg);
      }
    }
  });
  proc.stderr.setEncoding("utf8");
  proc.stderr.on("data", (c) => {
    stderr += c;
  });
  proc.on("exit", (code) => {
    exited = true;
    exitCode = code;
    for (const [, p] of pending) {
      clearTimeout(p.timer);
      p.reject(new Error("process exited before response"));
    }
    pending.clear();
  });

  function request(op, payload, timeoutMs = 10000) {
    const id = `l2-${++nextId}`;
    const msg = { id, op };
    if (payload !== undefined) msg.payload = payload;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(String(id));
        reject(new Error(`timeout waiting for ${op}`));
      }, timeoutMs);
      pending.set(String(id), { resolve, reject, timer });
      proc.stdin.write(`${JSON.stringify(msg)}\n`, (err) => {
        if (!err) return;
        clearTimeout(timer);
        pending.delete(String(id));
        reject(err);
      });
    });
  }

  return { request, get stderr() { return stderr; }, get exited() { return exited; }, get exitCode() { return exitCode; } };
}

async function waitExit(proc, timeoutMs = 5000) {
  if (proc.exitCode !== null) return proc.exitCode;
  return await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("timeout waiting for process exit")), timeoutMs);
    proc.once("exit", (code) => {
      clearTimeout(timer);
      resolve(code);
    });
  });
}

async function startImpl(impl, stateDir) {
  const resolved = resolveImplCommand(impl, root);
  if (!resolved.available) throw new Error(`${impl.id}: ${resolved.reason}`);
  const proc = spawn(resolved.command, resolved.args, {
    cwd: resolved.cwd,
    windowsHide: true,
    stdio: ["pipe", "pipe", "pipe"],
    env: { ...process.env, MF_CONFORMANCE: "1", MF_IMPL_ID: impl.id, MF_L2_STATE_DIR: stateDir },
  });
  const client = startClient(proc);
  const hello = await client.request("hello");
  if (!hello.ok) throw new Error(`${impl.id}: hello failed: ${JSON.stringify(hello.error)}`);
  return { proc, client };
}

async function stopImpl(proc, client) {
  try {
    await client.request("shutdown", undefined, 3000);
    await waitExit(proc);
  } catch {
    try {
      proc.kill();
    } catch {
      // ignore
    }
  }
}

function caseResult(name, ok, detail = "") {
  return { name, ok, detail };
}

async function runImpl(impl, keyPair, envelope, tamperedBody, tamperedSig) {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), `mf-l2-${impl.id}-`));
  const cases = [];
  try {
    let { proc, client } = await startImpl(impl, stateDir);
    try {
      let r = await client.request("l2.transport.info");
      // The transport slice implements loopback IPC, TLS and WebSocket in
      // Node/Go/Rust. Go implements quic:// with quic-go. The Rust QUIC spike is
      // feature-gated: l2.transport.info reports the compiled features, and quic
      // is IMPLEMENTED only when the "quic" feature is present. Node still
      // reports NOT_IMPLEMENTED. Named pipe and Unix socket remain
      // platform-aware in Rust.
      const expectedLocalIpc = "IMPLEMENTED";
      const expectedSecure = "IMPLEMENTED";
      const features = Array.isArray(r.result?.features) ? r.result.features : [];
      let expectedQuic = "NOT_IMPLEMENTED";
      if (impl.id === "go") expectedQuic = "IMPLEMENTED";
      else if (impl.id === "rust" && features.includes("quic")) expectedQuic = "IMPLEMENTED";
      cases.push(caseResult(
        "transport.info",
        r.ok &&
          r.result?.local_ipc === expectedLocalIpc &&
          r.result?.quic === expectedQuic &&
          r.result?.wss === expectedSecure &&
          r.result?.tls === expectedSecure,
        JSON.stringify(r)
      ));

      r = await client.request("l2.envelope.verify", { envelope, public_key: keyPair.publicKeyB64 });
      cases.push(caseResult("envelope.valid-1kb", r.ok && r.result?.valid === true, JSON.stringify(r)));

      r = await client.request("l2.envelope.verify", { envelope: tamperedBody, public_key: keyPair.publicKeyB64 });
      cases.push(caseResult(
        "envelope.tampered-body",
        r.ok && r.result?.valid === false && r.result?.code === "E_SIGNATURE",
        JSON.stringify(r)
      ));

      r = await client.request("l2.envelope.verify", { envelope: tamperedSig, public_key: keyPair.publicKeyB64 });
      cases.push(caseResult(
        "envelope.tampered-sig",
        r.ok && r.result?.valid === false && r.result?.code === "E_SIGNATURE",
        JSON.stringify(r)
      ));

      r = await client.request("l2.envelope.verify", { envelope, public_key: keyPair.publicKeyB64 });
      cases.push(caseResult("envelope.valid-again", r.ok && r.result?.valid === true, JSON.stringify(r)));

      const msgId = crypto.randomUUID();
      const d1 = await client.request("l2.dedup.check", { origin_realm: "win-a", msg_id: msgId });
      const d2 = await client.request("l2.dedup.check", { origin_realm: "win-a", msg_id: msgId });
      cases.push(caseResult("dedup.first", d1.ok && d1.result?.duplicate === false, JSON.stringify(d1)));
      cases.push(caseResult("dedup.second", d2.ok && d2.result?.duplicate === true, JSON.stringify(d2)));

      const a1 = await client.request("l2.spool.append", { item: { n: 1, text: "one" } });
      const a2 = await client.request("l2.spool.append", { item: { n: 2, text: "two" } });
      const list1 = await client.request("l2.spool.list");
      cases.push(caseResult("spool.append", a1.ok && a2.ok, JSON.stringify([a1, a2])));
      cases.push(caseResult(
        "spool.list-before-restart",
        list1.ok && Array.isArray(list1.result?.items) && list1.result.items.length === 2,
        JSON.stringify(list1)
      ));

      await stopImpl(proc, client);
      ({ proc, client } = await startImpl(impl, stateDir));
      const list2 = await client.request("l2.spool.list");
      const d3 = await client.request("l2.dedup.check", { origin_realm: "win-a", msg_id: msgId });
      cases.push(caseResult(
        "restart.spool-persisted",
        list2.ok && Array.isArray(list2.result?.items) && list2.result.items.length === 2,
        JSON.stringify(list2)
      ));
      cases.push(caseResult("restart.dedup-persisted", d3.ok && d3.result?.duplicate === true, JSON.stringify(d3)));
    } finally {
      await stopImpl(proc, client);
    }
  } finally {
    try {
      fs.rmSync(stateDir, { recursive: true, force: true });
    } catch {
      // test state only; ignore cleanup failure
    }
  }
  return cases;
}

function writeFile(file, text) {
  const resolved = path.resolve(file);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, text, "utf8");
}

async function main() {
  const impls = listImpls(root).filter((i) => implFilter === "all" || i.id === implFilter);
  if (impls.length === 0) throw new Error(`no implementation matched --impl ${implFilter}`);

  const keyPair = crypto.generateKeyPairSync("ed25519");
  const publicJwk = keyPair.publicKey.export({ format: "jwk" });
  const publicKeyB64 = publicJwk.x;
  if (typeof publicKeyB64 !== "string" || Buffer.from(publicKeyB64, "base64url").length !== 32) {
    throw new Error("generated public key is not a 32-byte Ed25519 key");
  }
  const envelope = envelopeFor(1024, keyPair);
  const tamperedBody = structuredClone(envelope);
  tamperedBody.body = `${tamperedBody.body}x`;
  const tamperedSig = structuredClone(envelope);
  const sig = Buffer.from(tamperedSig.sig.value, "base64url");
  sig[0] ^= 0x01;
  tamperedSig.sig.value = sig.toString("base64url");

  const startedAt = new Date().toISOString();
  const results = [];
  const cases = [];
  for (const impl of impls) {
    const implCases = await runImpl(impl, { publicKeyB64, publicKey: keyPair.publicKey }, envelope, tamperedBody, tamperedSig);
    results.push({ impl: impl.id, cases: implCases });
    for (const c of implCases) {
      cases.push({
        classname: `l2.${impl.id}`,
        name: c.name,
        status: c.ok ? "pass" : "fail",
        message: c.ok ? "" : c.detail,
        timeMs: 0,
      });
    }
  }
  const summary = {
    total: cases.length,
    passed: cases.filter((c) => c.status === "pass").length,
    failed: cases.filter((c) => c.status === "fail").length,
  };
  const report = {
    ok: summary.failed === 0,
    spec: { name: "mf/1.0.0", protocol: "mf/0" },
    impls: impls.map((i) => ({ id: i.id, language: i.language, status: i.status })),
    results,
    summary,
    startedAt,
    finishedAt: new Date().toISOString(),
  };
  const json = `${JSON.stringify(report, null, 2)}\n`;
  if (jsonPath) writeFile(jsonPath, json);
  else process.stdout.write(json);
  if (junitPath) writeFile(junitPath, junitXml({ suiteName: "mf-l2", cases, timestamp: startedAt }));
  if (evidenceDir) {
    const dir = path.resolve(evidenceDir);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "run.json"), json, "utf8");
    fs.writeFileSync(path.join(dir, "junit.xml"), junitXml({ suiteName: "mf-l2", cases, timestamp: startedAt }), "utf8");
    const transcript = results
      .map((r) => [`### ${r.impl}`, ...r.cases.map((c) => `${c.ok ? "PASS" : "FAIL"} ${c.name} ${c.ok ? "" : c.detail}`)].join("\n"))
      .join("\n\n");
    fs.writeFileSync(path.join(dir, "transcript.log"), `${transcript}\n`, "utf8");
  }
  console.log(`L2: ${summary.passed}/${summary.total} passed, ${summary.failed} failed`);
  for (const c of cases.filter((x) => x.status === "fail")) console.log(`  FAIL ${c.classname}/${c.name}: ${c.message}`);
  console.log(report.ok ? "RESULT: PASS" : "RESULT: FAIL");
  process.exitCode = report.ok ? 0 : 2;
}

main().catch((err) => {
  console.error(`l2: ${err.stack ?? err.message}`);
  process.exitCode = 3;
});
