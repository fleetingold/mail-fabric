// Node reference import core: replay every committed Rust fixture case through
// the real Node `mf-rik` CLI and assert the same verdict, store and audit
// behavior. Also covers dry-run, idempotency, corruption, atomic writes and
// oversized inputs.
//
// TEST MATERIAL ONLY: the fixtures use fixed synthetic Ed25519 seeds.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { loadPeerGrantStore, verifyInboundGrant } from "../src/transport/peer-grants.mjs";
import { loadTrustFile } from "../src/transport/trust.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, "../src/rik-cli.mjs");
const FIXTURE = path.resolve(HERE, "../../fixtures/rik-cli");
const CROSS = path.resolve(HERE, "../../fixtures/cross-realm-rik");
const TRUST_FILE = path.join(CROSS, "trust.json");
const REALM = "win-b";
const NOW = "2026-12-13T04:00:00.000Z";

function fixturePath(name) {
  return path.join(FIXTURE, name);
}

function crossPath(name) {
  return path.join(CROSS, name);
}

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function makeState(tag) {
  return fs.mkdtempSync(path.join(os.tmpdir(), `mf-rik-node-${tag}-`));
}

function storePath(state) {
  return path.join(state, "peer-grants.json");
}

function auditPath(state) {
  return path.join(state, "peer-grants-audit.jsonl");
}

function tempFiles(state) {
  return fs
    .readdirSync(state)
    .filter((name) => name.includes(".tmp"));
}

function auditLines(state) {
  if (!fs.existsSync(auditPath(state))) return 0;
  return fs.readFileSync(auditPath(state), "utf8").trimEnd().split("\n").filter(Boolean).length;
}

function runCli(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}

function runImport(state, command, bundle, { now = NOW, dryRun = false } = {}) {
  const args = [
    command,
    "--state-dir",
    state,
    "--realm",
    REALM,
    "--trust",
    TRUST_FILE,
    "--bundle",
    bundle,
    "--now",
    now,
  ];
  if (dryRun) args.push("--dry-run");
  return runCli(args);
}

function jsonOf(output) {
  try {
    return JSON.parse(output.stdout);
  } catch (error) {
    assert.fail(
      `stdout is not JSON: ${error.message}\nstdout=${output.stdout}\nstderr=${output.stderr}`
    );
  }
}

function assertError(value, code, reason) {
  assert.equal(value.ok, false, `unexpected success: ${JSON.stringify(value)}`);
  assert.equal(value.error.code, code, `unexpected code: ${JSON.stringify(value)}`);
  assert.equal(value.error.reason, reason, `unexpected reason: ${JSON.stringify(value)}`);
}

function verifyCase(caseSpec, state) {
  if (!caseSpec.verify) return;
  const trust = loadTrustFile(TRUST_FILE);
  const { store, error } = loadPeerGrantStore(state, REALM);
  assert.equal(error, null, "imported store must parse");
  const decision = verifyInboundGrant({
    envelope: caseSpec.verify.envelope,
    store,
    storeError: null,
    trust,
    localRealm: REALM,
    now: NOW,
  });
  assert.equal(decision.allowed, caseSpec.verify.allowed, `${caseSpec.name}: allowed`);
  assert.equal(decision.code, caseSpec.verify.code, `${caseSpec.name}: code`);
  assert.equal(decision.reason, caseSpec.verify.reason, `${caseSpec.name}: reason`);
}

test("Node replays every committed RIK fixture case", () => {
  const cases = readJson(fixturePath("cases.json"));
  assert.equal(cases.cases.length, 22, "fixture case count");
  for (const caseSpec of cases.cases) {
    const state = makeState(caseSpec.name);
    try {
      if (caseSpec.setup_store) {
        fs.copyFileSync(fixturePath(caseSpec.setup_store), storePath(state));
      }
      const setupBytes = fs.existsSync(storePath(state)) ? fs.readFileSync(storePath(state)) : null;
      const dryRun = caseSpec.dry_run === true;
      const output = runImport(state, caseSpec.command, fixturePath(caseSpec.bundle), {
        now: caseSpec.now ?? NOW,
        dryRun,
      });
      const expected = caseSpec.expected;
      if (expected.ok) {
        assert.equal(
          output.status,
          0,
          `${caseSpec.name}: rejected\n${output.stdout}${output.stderr}`
        );
        assert.equal(output.stderr, "", `${caseSpec.name}: success wrote stderr`);
        const value = jsonOf(output);
        assert.equal(value.ok, true);
        if (expected.applied !== undefined) assert.equal(value.applied, expected.applied);
        if (expected.changed !== undefined) assert.equal(value.changed, expected.changed);
        for (const [key, count] of Object.entries(expected.counts ?? {})) {
          assert.equal(value.counts[key], count, `${caseSpec.name}: counts.${key}`);
        }
        assert.equal(fs.existsSync(storePath(state)), !dryRun, `${caseSpec.name}: store presence`);
        assert.equal(auditLines(state), dryRun ? 0 : 1, `${caseSpec.name}: audit line count`);
        if (!dryRun) verifyCase(caseSpec, state);
      } else {
        assert.equal(output.status, 2, `${caseSpec.name}: expected rejection`);
        assertError(jsonOf(output), expected.code, expected.reason);
        const after = fs.existsSync(storePath(state)) ? fs.readFileSync(storePath(state)) : null;
        assert.deepEqual(after, setupBytes, `${caseSpec.name}: rejection changed the store`);
        assert.equal(fs.existsSync(auditPath(state)), false, `${caseSpec.name}: rejection wrote audit`);
      }
      assert.deepEqual(tempFiles(state), [], `${caseSpec.name}: temp files left behind`);
    } finally {
      fs.rmSync(state, { recursive: true, force: true });
    }
  }
});

test("re-import is idempotent, audited and does not rewrite the store", () => {
  const state = makeState("idempotent");
  try {
    const bundle = fixturePath("bundle-grant-valid.json");
    const first = runImport(state, "grant-import", bundle);
    assert.equal(first.status, 0, first.stderr);
    const firstValue = jsonOf(first);
    assert.equal(firstValue.changed, true);
    assert.equal(firstValue.applied, true);
    const storeAfterFirst = fs.readFileSync(storePath(state));
    const auditAfterFirst = fs.readFileSync(auditPath(state), "utf8");

    const second = runImport(state, "grant-import", bundle);
    assert.equal(second.status, 0, second.stderr);
    const secondValue = jsonOf(second);
    assert.equal(secondValue.changed, false);
    assert.equal(secondValue.applied, false);
    assert.equal(secondValue.counts.grants_unchanged, 1);
    assert.deepEqual(fs.readFileSync(storePath(state)), storeAfterFirst);
    const auditAfterSecond = fs.readFileSync(auditPath(state), "utf8");
    assert.equal(auditAfterSecond.trimEnd().split("\n").length, 2);
    assert.ok(auditAfterSecond.startsWith(auditAfterFirst));
    assert.match(auditAfterSecond, /"changed":false/);
  } finally {
    fs.rmSync(state, { recursive: true, force: true });
  }
});

test("dry-run writes neither store nor audit, and writes nothing else", () => {
  const state = makeState("dry-run");
  try {
    const output = runImport(state, "grant-import", fixturePath("bundle-grant-valid.json"), {
      dryRun: true,
    });
    assert.equal(output.status, 0, output.stderr);
    const value = jsonOf(output);
    assert.equal(value.dry_run, true);
    assert.equal(value.applied, false);
    assert.equal(value.changed, true);
    assert.equal(fs.readdirSync(state).length, 0, "dry-run left files behind");
  } finally {
    fs.rmSync(state, { recursive: true, force: true });
  }
});

test("a corrupt store fails closed and is never overwritten", () => {
  const state = makeState("corrupt-store");
  try {
    const corrupt = Buffer.from("{not json\n");
    fs.writeFileSync(storePath(state), corrupt);
    const output = runImport(state, "grant-import", fixturePath("bundle-grant-valid.json"));
    assert.equal(output.status, 2);
    assertError(jsonOf(output), "E_POLICY", "peer_grant_store_invalid");
    assert.deepEqual(fs.readFileSync(storePath(state)), corrupt);
    assert.equal(fs.existsSync(auditPath(state)), false);
  } finally {
    fs.rmSync(state, { recursive: true, force: true });
  }
});

test("oversized and malformed inputs are rejected before any write", () => {
  const state = makeState("oversized");
  try {
    const oversized = path.join(state, "oversized.json");
    fs.writeFileSync(oversized, Buffer.alloc(4 * 1024 * 1024 + 1, 0x20));
    let output = runImport(state, "grant-import", oversized);
    assert.equal(output.status, 2);
    assertError(jsonOf(output), "E_PROTO", "bundle_too_large");
    assert.equal(fs.existsSync(storePath(state)), false);

    const badBundleId = path.join(state, "bad-id.json");
    const bundle = readJson(fixturePath("bundle-grant-valid.json"));
    bundle.bundle_id = "bundle-not-a-uuid";
    fs.writeFileSync(badBundleId, JSON.stringify(bundle));
    output = runImport(state, "grant-import", badBundleId);
    assert.equal(output.status, 2);
    assertError(jsonOf(output), "E_PROTO", "bundle_id");
    assert.equal(fs.existsSync(storePath(state)), false);
    assert.equal(fs.existsSync(auditPath(state)), false);
  } finally {
    fs.rmSync(state, { recursive: true, force: true });
  }
});

test("a changed grant is accepted only when an epoch rises", () => {
  const state = makeState("update");
  try {
    fs.copyFileSync(fixturePath("store-grant-only.json"), storePath(state));
    const output = runImport(state, "grant-import", fixturePath("bundle-grant-epoch-8.json"));
    assert.equal(output.status, 0, `${output.stdout}${output.stderr}`);
    const value = jsonOf(output);
    assert.equal(value.changed, true);
    assert.equal(value.counts.grants_updated, 1);
    assert.equal(value.counts.grants_unchanged, 0);
    const store = readJson(storePath(state));
    assert.equal(store.grants["grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80"].role_epoch, 8);
    assert.equal(auditLines(state), 1);
  } finally {
    fs.rmSync(state, { recursive: true, force: true });
  }
});

test("CLI usage errors exit 3", () => {
  const state = makeState("usage");
  try {
    const missing = runCli(["grant-import", "--state-dir", state]);
    assert.equal(missing.status, 3);
    assert.notEqual(missing.stderr, "");

    const unknown = runCli([
      "grant-import",
      "--state-dir",
      state,
      "--bogus",
      "x",
    ]);
    assert.equal(unknown.status, 3);

    const noSelection = runCli([
      "grant-sign",
      "--state-dir",
      state,
      "--realm",
      "win-a",
      "--trust",
      TRUST_FILE,
      "--rik-key",
      fixturePath("rik-seed-b.hex"),
      "--rik-key-id",
      "rik-win-a-1",
      "--out",
      path.join(state, "x.json"),
    ]);
    assert.equal(noSelection.status, 3);
  } finally {
    fs.rmSync(state, { recursive: true, force: true });
  }
});
