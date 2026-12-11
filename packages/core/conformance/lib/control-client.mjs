// Language-neutral conformance control client. Launches an implementation with
// its mf-impl.json run command and drives the test-only JSON-lines control
// channel defined in spec/control-v0.md.

import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { resolveCoreRoot } from "../../lib/layout.mjs";

const MAX_LINE = 1024 * 1024;

export function resolveImplCommand(impl, repoRoot) {
  // M3 moved impl/ under packages/core/; `impl.cwd` stays core-relative so the
  // manifests keep the same contract in both layouts.
  const cwd = path.resolve(resolveCoreRoot(repoRoot), impl.cwd ?? `impl/${impl.id}`);
  if (!Array.isArray(impl.run) || impl.run.length === 0) {
    return { available: false, reason: "mf-impl.json has no run command" };
  }
  const first = impl.run[0];
  if (first.includes("/") || first.includes("\\") || /\.(exe|cmd|bat)$/i.test(first)) {
    const command = path.resolve(cwd, first);
    if (!fs.existsSync(command)) {
      return {
        available: false,
        reason: `binary not built: ${path.relative(repoRoot, command)} (build: ${impl.build ?? "n/a"})`,
      };
    }
    return { available: true, cwd, command, args: impl.run.slice(1) };
  }
  const exts = process.platform === "win32"
    ? (process.env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM").split(";").filter(Boolean)
    : [""];
  const dirs = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, first.toLowerCase().endsWith(ext.toLowerCase()) ? first : first + ext);
      if (fs.existsSync(candidate)) {
        return { available: true, cwd, command: candidate, args: impl.run.slice(1) };
      }
    }
  }
  return { available: false, reason: `toolchain command not found on PATH: ${first}` };
}

class LineChannel {
  constructor(proc, { onLine, onStderr }) {
    this.proc = proc;
    this.onLine = onLine;
    this.onStderr = onStderr;
    this.buf = "";
    this.closed = false;
    proc.stdout.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => {
      this.buf += chunk;
      while (true) {
        const i = this.buf.indexOf("\n");
        if (i < 0) break;
        const line = this.buf.slice(0, i).replace(/\r$/, "");
        this.buf = this.buf.slice(i + 1);
        if (line.length > MAX_LINE) {
          this.onLine({ __malformed: "line too large" });
        } else if (line.length > 0) {
          this.onLine(line);
        }
      }
      if (this.buf.length > MAX_LINE * 2) {
        this.onLine({ __malformed: "stdout buffer too large" });
        this.buf = "";
      }
    });
    proc.stderr.setEncoding("utf8");
    proc.stderr.on("data", (chunk) => this.onStderr?.(chunk));
  }

  close() {
    this.closed = true;
  }
}

export async function runControlChecks(impl, repoRoot, { spec, timeoutMs = 5000 }) {
  const resolved = resolveImplCommand(impl, repoRoot);
  if (!resolved.available) {
    return { available: false, reason: resolved.reason, checks: [], transcript: [] };
  }

  const transcript = [];
  const checks = [];
  const started = Date.now();
  let nextId = 0;
  let pending = new Map();
  let unmatched = [];
  let stderr = "";
  let exited = null;
  let exitCode = null;
  let proc;

  const add = (name, status, message = "", timeMs = 0) => {
    checks.push({ classname: `impl.${impl.id}`, name, status, message, timeMs });
  };

  const record = (dir, text) => {
    transcript.push({ at: new Date().toISOString(), dir, text });
  };

  try {
    proc = spawn(resolved.command, resolved.args, {
      cwd: resolved.cwd,
      windowsHide: true,
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, MF_CONFORMANCE: "1", MF_IMPL_ID: impl.id },
    });
  } catch (err) {
    return { available: false, reason: `spawn failed: ${err.message}`, checks: [], transcript };
  }

  proc.on("error", (err) => {
    stderr += `\n[spawn error] ${err.message}`;
    exited = true;
  });
  proc.on("exit", (code) => {
    exited = true;
    exitCode = code;
  });

  const channel = new LineChannel(proc, {
    onStderr: (text) => {
      stderr += text;
      record("stderr", text.trimEnd());
    },
    onLine: (line) => {
      if (typeof line !== "string") {
        unmatched.push(line);
        record("recv-malformed", JSON.stringify(line));
        return;
      }
      record("recv", line);
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        unmatched.push({ __malformed: "invalid JSON" });
        return;
      }
      const id = msg && typeof msg === "object" ? msg.id : undefined;
      if (id !== undefined && pending.has(String(id))) {
        const p = pending.get(String(id));
        pending.delete(String(id));
        clearTimeout(p.timer);
        p.resolve(msg);
      } else {
        unmatched.push(msg);
      }
    },
  });

  const sendRaw = (line) => {
    record("send-raw", line);
    proc.stdin.write(`${line}\n`);
  };

  const request = (op, payload, timeout = timeoutMs) => {
    const id = `c${++nextId}`;
    const msg = { id, op };
    if (payload !== undefined) msg.payload = payload;
    const line = JSON.stringify(msg);
    record("send", line);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`timeout waiting for ${op} (${timeout}ms)`));
      }, timeout);
      pending.set(id, { resolve, reject, timer });
      try {
        proc.stdin.write(`${line}\n`);
      } catch (err) {
        clearTimeout(timer);
        pending.delete(id);
        reject(err);
      }
    });
  };

  const waitFor = async (predicate, timeout = timeoutMs) => {
    const deadline = Date.now() + timeout;
    while (Date.now() < deadline) {
      const idx = unmatched.findIndex(predicate);
      if (idx >= 0) return unmatched.splice(idx, 1)[0];
      if (exited) throw new Error("process exited while waiting for a response");
      await new Promise((r) => setTimeout(r, 25));
    }
    throw new Error("timeout waiting for unmatched response");
  };

  try {
    // 1. manifest
    const t0 = Date.now();
    try {
      const res = await request("manifest");
      const result = res.result;
      const schema = spec.schemaValidator.validate("manifest.v0.schema.json", result);
      if (!res.ok) throw new Error(`manifest failed: ${JSON.stringify(res.error)}`);
      if (!schema.valid) throw new Error(`manifest schema: ${schema.errors[0]?.message}`);
      if (result.impl.id !== impl.id) throw new Error(`manifest impl.id=${result.impl.id}, expected ${impl.id}`);
      if (result.impl.language !== impl.language) throw new Error(`manifest language=${result.impl.language}, expected ${impl.language}`);
      if (result.protocol !== "mf/0") throw new Error(`manifest protocol=${result.protocol}`);
      if (!result.capabilities.includes("boundary-guard")) {
        throw new Error("manifest lacks boundary-guard capability");
      }
      add("control.manifest", "pass", "", Date.now() - t0);
    } catch (err) {
      add("control.manifest", "fail", err.message, Date.now() - t0);
      throw err;
    }

    // 2. hello
    const t1 = Date.now();
    try {
      const res = await request("hello");
      if (!res.ok) throw new Error(`hello failed: ${JSON.stringify(res.error)}`);
      if (res.result.protocol !== "mf/0") throw new Error("hello protocol mismatch");
      if (res.result.impl !== impl.id) throw new Error("hello impl mismatch");
      if (!Array.isArray(res.result.capabilities)) throw new Error("hello capabilities not an array");
      if (res.result.realm !== null) throw new Error("a skeleton must report realm=null");
      add("control.hello", "pass", "", Date.now() - t1);
    } catch (err) {
      add("control.hello", "fail", err.message, Date.now() - t1);
    }

    // 3. conformance.info
    const t2 = Date.now();
    try {
      const res = await request("conformance.info");
      if (!res.ok) throw new Error(`info failed: ${JSON.stringify(res.error)}`);
      if (!Array.isArray(res.result.scenarios)) throw new Error("scenarios not an array");
      if (!Array.isArray(res.result.pending)) throw new Error("pending not an array");
      add("control.info", "pass", "", Date.now() - t2);
    } catch (err) {
      add("control.info", "fail", err.message, Date.now() - t2);
    }

    // 4. unknown operation
    const t3 = Date.now();
    try {
      const res = await request("definitely-not-an-op");
      if (res.ok !== false) throw new Error("unknown op should fail");
      if (res.error?.code !== "E_UNSUPPORTED") throw new Error(`expected E_UNSUPPORTED, got ${res.error?.code}`);
      if (res.error?.num !== 1002) throw new Error(`expected num 1002, got ${res.error?.num}`);
      if (res.error?.retryable !== false) throw new Error("E_UNSUPPORTED must be non-retryable");
      add("control.unknown-op", "pass", "", Date.now() - t3);
    } catch (err) {
      add("control.unknown-op", "fail", err.message, Date.now() - t3);
    }

    // 5. malformed JSON line, then a liveness request
    const t4 = Date.now();
    try {
      sendRaw("this is not json");
      await waitFor((m) => m && (m.__malformed || m.ok === false), timeoutMs);
      const res = await request("manifest");
      if (!res.ok) throw new Error("process did not survive malformed JSON");
      add("control.malformed-json", "pass", "", Date.now() - t4);
    } catch (err) {
      add("control.malformed-json", "fail", err.message, Date.now() - t4);
    }

    // 6. boundary guard cases
    for (const c of spec.vectors.boundary.cases) {
      const t = Date.now();
      try {
        const res = await request("boundary.check", { config: c.config });
        if (!res.ok) throw new Error(`control error ${res.error?.code}: ${res.error?.message}`);
        const r = res.result;
        if (r.ok !== c.expect.ok) throw new Error(`ok=${r.ok}, expected ${c.expect.ok}`);
        if (c.expect.ok) {
          if (Array.isArray(r.violations) && r.violations.length > 0) {
            throw new Error(`unexpected violations: ${r.violations.map((v) => v.rule).join(",")}`);
          }
        } else {
          const hit = Array.isArray(r.violations) && r.violations.some(
            (v) => v.rule === c.expect.rule && v.code === c.expect.code
          );
          if (!hit) {
            throw new Error(
              `expected ${c.expect.rule}/${c.expect.code}, got ${JSON.stringify((r.violations ?? []).map((v) => ({ rule: v.rule, code: v.code })))}`
            );
          }
        }
        add(`control.boundary.${c.name}`, "pass", "", Date.now() - t);
      } catch (err) {
        add(`control.boundary.${c.name}`, "fail", err.message, Date.now() - t);
      }
    }

    // 7. boundary config schema failures
    for (const c of spec.vectors.boundary.schema_cases) {
      const t = Date.now();
      try {
        const res = await request("boundary.check", { config: c.config });
        if (res.ok !== false) throw new Error("schema-invalid config should be rejected");
        if (res.error?.code !== "E_PROTO") throw new Error(`expected E_PROTO, got ${res.error?.code}`);
        add(`control.boundary-schema.${c.name}`, "pass", "", Date.now() - t);
      } catch (err) {
        add(`control.boundary-schema.${c.name}`, "fail", err.message, Date.now() - t);
      }
    }

    // 8. shutdown
    const t5 = Date.now();
    try {
      const res = await request("shutdown", undefined, 2000);
      if (!res.ok) throw new Error(`shutdown failed: ${JSON.stringify(res.error)}`);
      const deadline = Date.now() + 3000;
      while (!exited && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 25));
      }
      if (!exited) throw new Error("process did not exit after shutdown");
      if (exitCode !== 0) throw new Error(`exit code ${exitCode}, expected 0`);
      add("control.shutdown", "pass", "", Date.now() - t5);
    } catch (err) {
      add("control.shutdown", "fail", err.message, Date.now() - t5);
    }
  } catch (err) {
    // A fatal early check (manifest) already recorded a failure. Ensure the
    // process is not left running.
    if (!exited) {
      try {
        proc.kill();
      } catch {
        // ignore
      }
    }
  } finally {
    channel.close();
    if (!exited) {
      try {
        proc.kill();
      } catch {
        // ignore
      }
    }
    for (const p of pending.values()) {
      clearTimeout(p.timer);
    }
    pending = new Map();
  }

  return {
    available: true,
    checks,
    transcript,
    stderr,
    exitCode,
    durationMs: Date.now() - started,
  };
}
