import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { ADAPTER, MAX_LINE, parseLine, stageLines, stagingId } from "../adapter.mjs";

const ADAPTER_DIR = path.resolve(import.meta.dirname, "..");
const REPO_ROOT = path.resolve(ADAPTER_DIR, "..", "..");
const CLI = path.join(ADAPTER_DIR, "v1-import.mjs");
const LEGACY_CLI = path.join(REPO_ROOT, "migrate", "v1-import.mjs");
const FIXTURE = path.join(ADAPTER_DIR, "fixtures", "v1-sample.jsonl");
const LEGACY_FIXTURE = path.join(REPO_ROOT, "migrate", "fixtures", "v1-sample.jsonl");

// Live v1/production artifact names the read-only adapter must never mention or
// open. This deny-list is intentionally kept in this test file; the boundary
// guard exempts this exact path for the adapter-live-reference rule.
const LIVE_ARTIFACT_TOKENS = [".session-mailbox", "owner.json", ".credentials", "dpapi"];

function run(cli, args, { cwd = REPO_ROOT, expectExit = 0 } = {}) {
  try {
    const stdout = execFileSync(process.execPath, [cli, ...args], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    assert.equal(expectExit, 0, `expected exit ${expectExit}, got 0`);
    return { stdout, stderr: "", code: 0 };
  } catch (err) {
    assert.equal(err.status, expectExit, `expected exit ${expectExit}, got ${err.status}: ${err.stderr}`);
    return { stdout: err.stdout ?? "", stderr: err.stderr ?? "", code: err.status };
  }
}

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function sourceImports(file) {
  const text = fs.readFileSync(file, "utf8");
  return [...text.matchAll(/\bimport\s+(?:[^"'`]*?\s+from\s+)?["']([^"']+)["']/g)].map(
    (match) => match[1]
  );
}

function adapterSourceFiles() {
  const files = [];
  for (const entry of fs.readdirSync(ADAPTER_DIR, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith(".mjs")) files.push(path.join(ADAPTER_DIR, entry.name));
  }
  return files;
}

test("adapter metadata declares a read-only synthetic boundary", () => {
  assert.equal(ADAPTER.id, "dsh-v1");
  assert.equal(ADAPTER.direction, "read-only");
  assert.equal(ADAPTER.input, "synthetic-v1-jsonl");
  assert.equal(ADAPTER.stage, "v1-import");
  assert.equal(ADAPTER.protocol, "mf/1.0.0");
  assert.equal(ADAPTER.wire, "mf/0");
});

test("pure mapping stages the synthetic fixture deterministically", () => {
  const raw = fs.readFileSync(FIXTURE, "utf8");
  const first = stageLines(raw);

  assert.equal(first.errors.length, 0);
  assert.equal(first.records.length, 3);
  assert.deepEqual(first.records, stageLines(raw).records);

  const record = first.records[0];
  assert.equal(record.stage, "v1-import");
  assert.equal(record.signed, false);
  assert.equal(record.target.id, stagingId("msg-001"));
  assert.equal(record.target.from.kind, "legacy");
  assert.equal(record.target.from.id, "legacy:v1:msg-001");
  assert.equal(record.target.headers.classification, "legacy");
  assert.equal(record.target.ext.v1_id, "msg-001");
  assert.match(record.target.nonce, /^[A-Za-z0-9_-]{22}$/);
  assert.ok(record.warnings.some((warning) => warning.includes("unsigned")));
});

test("adapter CLI output equals the pure mapping", () => {
  const out = tempDir("mf-adapter-out-");
  try {
    run(CLI, ["--input", FIXTURE, "--out", out]);
    const staged = fs
      .readFileSync(path.join(out, "staging.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line));
    assert.deepEqual(staged, stageLines(fs.readFileSync(FIXTURE, "utf8")).records);

    const manifest = JSON.parse(fs.readFileSync(path.join(out, "manifest.json"), "utf8"));
    assert.equal(manifest.kind, "v1-import-staging");
    assert.equal(manifest.records, 3);
    assert.equal(manifest.rejected, 0);
    assert.equal(manifest.signed, false);
    assert.equal(manifest.dry_run, false);
    assert.equal(manifest.input_sha256, sha256(FIXTURE));
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
  }
});

test("legacy migrate path delegates byte-identically to the adapter", () => {
  assert.deepEqual(fs.readFileSync(LEGACY_FIXTURE), fs.readFileSync(FIXTURE));

  const legacyOut = tempDir("mf-legacy-out-");
  const adapterOut = tempDir("mf-adapter-out-");
  try {
    const legacy = run(LEGACY_CLI, ["--input", LEGACY_FIXTURE, "--out", legacyOut]);
    const adapter = run(CLI, ["--input", FIXTURE, "--out", adapterOut]);

    for (const file of ["staging.jsonl", "manifest.json"]) {
      const legacyText = fs.readFileSync(path.join(legacyOut, file), "utf8");
      const adapterText = fs.readFileSync(path.join(adapterOut, file), "utf8");
      assert.equal(legacyText, adapterText, `${file} differs between legacy and adapter CLI`);
    }
    assert.equal(legacy.stdout.replace(legacyOut, "<out>"), adapter.stdout.replace(adapterOut, "<out>"));
  } finally {
    fs.rmSync(legacyOut, { recursive: true, force: true });
    fs.rmSync(adapterOut, { recursive: true, force: true });
  }
});

test("legacy and adapter dry runs emit the same manifest", () => {
  const legacy = run(LEGACY_CLI, ["--input", LEGACY_FIXTURE, "--dry-run"]);
  const adapter = run(CLI, ["--input", FIXTURE, "--dry-run"]);
  assert.equal(legacy.stdout, adapter.stdout);
  const manifest = JSON.parse(adapter.stdout);
  assert.equal(manifest.records, 3);
  assert.equal(manifest.rejected, 0);
  assert.equal(manifest.dry_run, true);
});

test("dry run writes nothing and missing arguments exit 3", () => {
  const cwd = tempDir("mf-adapter-cwd-");
  try {
    const { stdout } = run(CLI, ["--input", FIXTURE, "--dry-run"], { cwd });
    assert.equal(JSON.parse(stdout).dry_run, true);
    assert.deepEqual(fs.readdirSync(cwd), []);

    const usage = run(LEGACY_CLI, ["--help"], { cwd, expectExit: 3 });
    assert.match(usage.stderr, /v1-import skeleton/);
    assert.deepEqual(fs.readdirSync(cwd), []);
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});

test("malformed and oversized synthetic lines are rejected with line numbers", () => {
  const truncated = parseLine("x".repeat(MAX_LINE + 1));
  assert.equal(truncated.error, "line exceeds 1 MiB");

  const text = [
    "not-json",
    "[]",
    '{"v1_id":"x","from":"a","to":"b","body":"x","ts":"not-a-time","realm":"win-a"}',
    "x".repeat(MAX_LINE + 1),
  ].join("\n");
  const { records, errors } = stageLines(text);
  assert.equal(records.length, 0);
  assert.deepEqual(
    errors.map((error) => error.line),
    [1, 2, 3, 4]
  );
  assert.match(errors[0].error, /invalid JSON/);
  assert.equal(errors[1].error, "record must be an object");
  assert.equal(errors[2].error, "ts is not a valid timestamp");
  assert.equal(errors[3].error, "line exceeds 1 MiB");
});

test("CLI counts rejected lines and exits 2 without partial success claim", () => {
  const dir = tempDir("mf-adapter-bad-");
  const file = path.join(dir, "bad.jsonl");
  try {
    fs.writeFileSync(file, `${fs.readFileSync(FIXTURE, "utf8")}\nnot-json\n`, "utf8");
    const { stdout } = run(CLI, ["--input", file, "--dry-run"], { expectExit: 2 });
    const manifest = JSON.parse(stdout);
    assert.equal(manifest.records, 3);
    assert.equal(manifest.rejected, 1);
    assert.equal(manifest.errors[0].line, 5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("adapter sources never mention live artifacts, environment or network access", () => {
  for (const file of adapterSourceFiles()) {
    const text = fs.readFileSync(file, "utf8");
    const lower = text.toLowerCase();
    for (const token of LIVE_ARTIFACT_TOKENS) {
      assert.equal(
        lower.includes(token),
        false,
        `${path.basename(file)} contains live artifact token "${token}"`
      );
    }
    assert.equal(lower.includes("process.env"), false, `${path.basename(file)} reads process.env`);
    assert.equal(lower.includes("os.homedir"), false, `${path.basename(file)} reads the home directory`);
  }

  assert.deepEqual(sourceImports(path.join(ADAPTER_DIR, "adapter.mjs")), ["node:crypto"]);
  const cliImports = sourceImports(CLI);
  assert.deepEqual(cliImports, ["node:fs", "node:path", "node:url", "./adapter.mjs"]);
});

test("adapter has no DSH, core, filesystem-scan or network dependency", () => {
  const banned = [
    /^@deepseek-ai(\/|$)/,
    /^dsh-session-mail(\/|$)/,
    /^cordis(\/|$)/,
    /(^|\/)impl\//,
    /(^|\/)conformance\//,
    /^node:net$/,
    /^node:http$/,
    /^node:https$/,
    /^node:child_process$/,
  ];
  for (const file of adapterSourceFiles()) {
    for (const specifier of sourceImports(file)) {
      for (const rule of banned) {
        assert.equal(
          rule.test(specifier),
          false,
          `${path.basename(file)} imports "${specifier}" (${rule})`
        );
      }
    }
  }
});

test("boundary guard scans this adapter as a one-way read-only scope", async () => {
  const { checkBoundary } = await import("../../../packages/core/conformance/bin/mf-boundary-check.mjs");
  const result = checkBoundary({ root: REPO_ROOT });

  assert.equal(result.ok, true, JSON.stringify(result.violations));
  assert.ok(result.adapterScope.includes("adapters/dsh-v1"));
  assert.ok(result.scanned.adapterFiles >= 3);
  assert.equal(
    result.unusedExemptions.length,
    0,
    `stale exemptions: ${result.unusedExemptions.map((entry) => entry.path).join(", ")}`
  );
});
