import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";

const root = path.resolve(import.meta.dirname, "..", "..");
const cli = path.join(root, "migrate", "v1-import.mjs");
const fixture = path.join(root, "migrate", "fixtures", "v1-sample.jsonl");

function run(args, expectExit = 0) {
  try {
    const stdout = execFileSync(process.execPath, [cli, ...args], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    assert.equal(expectExit, 0, `expected exit ${expectExit}, got 0`);
    return { stdout, code: 0 };
  } catch (err) {
    assert.equal(err.status, expectExit, `expected exit ${expectExit}, got ${err.status}: ${err.stderr}`);
    return { stdout: err.stdout ?? "", stderr: err.stderr ?? "", code: err.status };
  }
}

test("dry run reads the synthetic fixture and stages three records", () => {
  const { stdout } = run(["--input", fixture, "--dry-run"]);
  const manifest = JSON.parse(stdout);
  assert.equal(manifest.kind, "v1-import-staging");
  assert.equal(manifest.records, 3);
  assert.equal(manifest.rejected, 0);
  assert.equal(manifest.signed, false);
  assert.equal(manifest.dry_run, true);
  assert.equal(manifest.input_sha256.length, 64);
});

test("import writes staging.jsonl and manifest.json", () => {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "mf-v1-import-"));
  try {
    run(["--input", fixture, "--out", out]);
    const staging = fs.readFileSync(path.join(out, "staging.jsonl"), "utf8").trim().split("\n");
    assert.equal(staging.length, 3);
    const first = JSON.parse(staging[0]);
    assert.equal(first.stage, "v1-import");
    assert.equal(first.signed, false);
    assert.equal(first.target.from.kind, "legacy");
    assert.equal(first.target.from.id, "legacy:v1:msg-001");
    assert.equal(first.target.headers.classification, "legacy");
    assert.equal(first.target.ext.v1_id, "msg-001");
    assert.ok(first.warnings.some((w) => w.includes("unsigned")));

    const manifest = JSON.parse(fs.readFileSync(path.join(out, "manifest.json"), "utf8"));
    assert.equal(manifest.records, 3);
    assert.equal(manifest.rejected, 0);
    assert.equal(manifest.dry_run, false);
  } finally {
    fs.rmSync(out, { recursive: true, force: true });
  }
});

test("malformed input is counted and yields a non-zero exit", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-v1-bad-"));
  const file = path.join(dir, "bad.jsonl");
  try {
    fs.writeFileSync(file, `${fs.readFileSync(fixture, "utf8")}\nnot-json\n`, "utf8");
    const { stdout, code } = run(["--input", file, "--dry-run"], 2);
    assert.equal(code, 2);
    const manifest = JSON.parse(stdout);
    assert.equal(manifest.records, 3);
    assert.equal(manifest.rejected, 1);
    assert.equal(manifest.errors[0].line, 5);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
