// M1.3 RIK rotation: dual-signed rotation records, keyring chain and overlap.
//
// The committed `fixtures/rik-revoke-rotation/` files are generated from fixed
// public synthetic seeds by `generate.mjs`; Node and Go replay `cases.json`.

import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { loadTrustFile } from "../src/transport/trust.mjs";
import { RikError, importBundle, parseBundle } from "../src/rik/announce.mjs";
import {
  loadKeyringFile,
  loadKeyringIfExists,
  parseKeyring,
  parseRotation,
  rollbackKeyring,
  rotateKeyring,
} from "../src/rik/keyring.mjs";
import { loadPeerGrantStore, verifyInboundGrant } from "../src/transport/peer-grants.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FIXTURES = path.resolve(HERE, "../../fixtures/rik-revoke-rotation");
const CASES = JSON.parse(fs.readFileSync(path.join(FIXTURES, "cases.json"), "utf8"));
const TRUST = loadTrustFile(path.join(FIXTURES, CASES.trust));
const CLI = path.resolve(HERE, "../src/rik-cli.mjs");

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-rot-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function readBundle(name) {
  return fs.readFileSync(path.join(FIXTURES, name));
}

function readJson(name) {
  return JSON.parse(fs.readFileSync(path.join(FIXTURES, name), "utf8"));
}

function at(caseAt) {
  return CASES[caseAt];
}

function keyring(name, now = CASES.now) {
  return name === null ? null : loadKeyringFile(path.join(FIXTURES, CASES.keyrings[name]), { trust: TRUST, now });
}

function seed(name) {
  return fs.readFileSync(path.join(FIXTURES, name), "utf8").trim();
}

function loadRikKeyFromSeed(hex, keyId) {
  const prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const privateKey = crypto.createPrivateKey({
    key: Buffer.concat([prefix, Buffer.from(hex, "hex")]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = Buffer.from(
    crypto.createPublicKey(privateKey).export({ format: "jwk" }).x,
    "base64url"
  );
  return { privateKey, publicKey, keyId };
}

function policyEnvelope(grantId = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80") {
  return {
    from: {
      realm: "win-a",
      kind: "session",
      id: "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
      key_id: "sak-win-a-1",
    },
    to: { realm: "win-b", kind: "role", id: "main" },
    topic: "task",
    policy: {
      grant_id: grantId,
      role: "main",
      role_epoch: 7,
      registry_epoch: 12,
      topic_scope: ["task"],
    },
  };
}

function cli(args, cwd) {
  const result = spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 30_000,
  });
  const line = result.stdout.trim().split("\n").filter(Boolean).at(-1) ?? "";
  let json = null;
  try {
    json = line.length === 0 ? null : JSON.parse(line);
  } catch {
    json = null;
  }
  return { status: result.status, json, stdout: result.stdout, stderr: result.stderr };
}

// ---------------------------------------------------------------------------
// Shared fixture replay
// ---------------------------------------------------------------------------

for (const c of CASES.cases) {
  test(`rotation case ${c.id}`, () => {
    const raw = readBundle(CASES.bundles[c.bundle]);
    const k = keyring(c.keyring, at(c.at));
    const options = {
      localRealm: CASES.realm,
      trust: TRUST,
      kind: "auto",
      now: at(c.at),
      rikKeyring: k,
    };
    if (c.ok) {
      const parsed = parseBundle(raw, options);
      if (c.kind === "revoke") {
        assert.equal(parsed.revokes[0].grant_id, "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80");
      } else {
        assert.equal(parsed.grants[0].grant_id, "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80");
      }
    } else {
      assert.throws(
        () => parseBundle(raw, options),
        (err) => err instanceof RikError && err.reason === c.reason
      );
    }
  });
}

// ---------------------------------------------------------------------------
// Rotation record / keyring validation
// ---------------------------------------------------------------------------

test("a rotation record is dual-signed and any body change invalidates both signatures", () => {
  const document = readJson(CASES.keyrings.rotated);
  const record = document.realms["win-a"].rotations[0];
  const parsed = parseRotation(record, { now: CASES.now });
  assert.equal(parsed.old_key_id, "rik-win-a-1");
  assert.equal(parsed.new_key_id, "rik-win-a-2");

  const tampered = structuredClone(record);
  tampered.overlap_until = "2026-12-21T04:00:00.000Z";
  assert.throws(
    () => parseRotation(tampered, { now: CASES.now }),
    (err) => err.reason === "rotation_signature_invalid"
  );

  const future = structuredClone(record);
  future.rotated_at = "2026-12-14T04:00:00.000Z";
  assert.throws(
    () => parseRotation(future, { now: CASES.now }),
    (err) => err.reason === "rotation_not_yet_valid" || err.reason === "rotation_signature_invalid"
  );
});

test("a keyring with an unlinked extra key is rejected", () => {
  const document = readJson(CASES.keyrings.rotated);
  document.realms["win-a"].keys["rik-win-a-9"] = {
    rik_pub: document.realms["win-a"].keys["rik-win-a-2"].rik_pub,
    rik_fingerprint: document.realms["win-a"].keys["rik-win-a-2"].rik_fingerprint,
  };
  assert.throws(
    () => parseKeyring(document, { trust: TRUST, now: CASES.now }),
    (err) => err.reason === "keyring_key_unused"
  );
});

test("a keyring rooted at a different trust pin is rejected", (t) => {
  const dir = tempDir(t);
  const trust = readJson(CASES.trust);
  trust.realms["win-a"].rik_key_id = "rik-win-a-old";
  const trustFile = path.join(dir, "trust.json");
  fs.writeFileSync(trustFile, `${JSON.stringify(trust, null, 2)}\n`);
  const altered = loadTrustFile(trustFile);
  assert.throws(
    () => loadKeyringFile(path.join(FIXTURES, CASES.keyrings.rotated), { trust: altered, now: CASES.now }),
    (err) => err.reason === "keyring_pin_mismatch"
  );
});

test("a corrupt keyring file fails closed", (t) => {
  const dir = tempDir(t);
  fs.writeFileSync(path.join(dir, "rik-keyring.json"), '{"format":"mf-rik-keyring/1"', "utf8");
  assert.throws(
    () => loadKeyringFile(path.join(dir, "rik-keyring.json"), { trust: TRUST, now: CASES.now }),
    (err) => err.code === "E_PROTO" && err.reason === "keyring_json"
  );
  assert.equal(loadKeyringIfExists(path.join(dir, "missing.json"), { trust: TRUST, now: CASES.now }), null);
});

test("rotating from the wrong or non-active key is rejected before any write", () => {
  const oldKey = loadRikKeyFromSeed(seed("rik-seed-old.hex"), "rik-win-a-1");
  const newKey = loadRikKeyFromSeed(seed("rik-seed-new.hex"), "rik-win-a-2");
  const third = loadRikKeyFromSeed("c3".repeat(32), "rik-win-a-3");
  const document = loadKeyringFile(path.join(FIXTURES, CASES.keyrings.rotated), { trust: TRUST, now: CASES.now });
  const overlapUntil = "2026-12-21T04:00:00.000Z";
  assert.throws(
    () =>
      rotateKeyring({
        document,
        trust: TRUST,
        realm: "win-a",
        oldKey,
        newKey: third,
        now: CASES.now,
        overlapUntil,
      }),
    (err) => err.reason === "rotation_old_key_mismatch"
  );
  assert.throws(
    () =>
      rotateKeyring({
        document,
        trust: TRUST,
        realm: "win-a",
        oldKey: { ...oldKey, keyId: "rik-win-a-2" },
        newKey: third,
        now: CASES.now,
        overlapUntil,
      }),
    (err) => err.reason === "rotation_old_key_mismatch"
  );
  assert.throws(
    () =>
      rotateKeyring({
        document: null,
        trust: TRUST,
        realm: "win-a",
        oldKey: newKey,
        newKey: third,
        now: CASES.now,
        overlapUntil,
      }),
    (err) => err.reason === "rotation_old_key_mismatch"
  );
});

test("rollback re-activates a prior key, keeps history and allows a later forward rotation", () => {
  const rotated = loadKeyringFile(path.join(FIXTURES, CASES.keyrings.rotated), { trust: TRUST, now: CASES.now });
  const oldKey = loadRikKeyFromSeed(seed("rik-seed-old.hex"), "rik-win-a-1");
  const newKey = loadRikKeyFromSeed(seed("rik-seed-new.hex"), "rik-win-a-2");
  const third = loadRikKeyFromSeed("c3".repeat(32), "rik-win-a-3");
  const rolled = rollbackKeyring({
    document: rotated,
    trust: TRUST,
    realm: "win-a",
    currentKey: newKey,
    targetKey: oldKey,
    now: CASES.rollback_now,
    overlapUntil: "2026-12-20T05:00:00.000Z",
  });
  assert.equal(rolled.document.realms["win-a"].active_key_id, "rik-win-a-1");
  assert.equal(rolled.document.realms["win-a"].rotations.length, 2);

  const forward = rotateKeyring({
    document: rolled.document,
    trust: TRUST,
    realm: "win-a",
    oldKey,
    newKey: third,
    now: CASES.rollback_now,
    overlapUntil: "2026-12-20T05:00:00.000Z",
  });
  assert.equal(forward.document.realms["win-a"].active_key_id, "rik-win-a-3");
  assert.equal(forward.document.realms["win-a"].rotations.length, 3);
  assert.throws(
    () => rollbackKeyring({
      document: rolled.document,
      trust: TRUST,
      realm: "win-a",
      currentKey: newKey,
      targetKey: third,
      now: CASES.rollback_now,
      overlapUntil: "2026-12-20T05:00:00.000Z",
    }),
    (err) => err.reason === "rotation_old_key_mismatch"
  );
});

test("the CLI rotates, rolls back and rejects an unknown rollback target", (t) => {
  const dir = tempDir(t);
  const trustFile = path.join(FIXTURES, CASES.trust);
  const keyringFile = path.join(dir, "keyring.json");
  const base = [
    "--state-dir", dir,
    "--realm", "win-a",
    "--trust", trustFile,
    "--keyring", keyringFile,
    "--now", CASES.now,
    "--overlap-seconds", "86400",
  ];
  const first = cli([
    "rotate", ...base,
    "--old-key", path.join(FIXTURES, "rik-seed-old.hex"),
    "--old-key-id", "rik-win-a-1",
    "--new-key", path.join(FIXTURES, "rik-seed-new.hex"),
    "--new-key-id", "rik-win-a-2",
  ], HERE);
  assert.equal(first.status, 0, first.stderr);
  assert.equal(first.json.ok, true);
  assert.equal(first.json.active_key_id, "rik-win-a-2");
  assert.equal(fs.existsSync(keyringFile), true);

  const rollback = cli([
    "rollback", ...base,
    "--key", path.join(FIXTURES, "rik-seed-new.hex"),
    "--key-id", "rik-win-a-2",
    "--to-key", path.join(FIXTURES, "rik-seed-old.hex"),
    "--to-key-id", "rik-win-a-1",
  ], HERE);
  assert.equal(rollback.status, 0, rollback.stderr);
  assert.equal(rollback.json.active_key_id, "rik-win-a-1");

  const missing = cli([
    "rollback", ...base,
    "--key", path.join(FIXTURES, "rik-seed-old.hex"),
    "--key-id", "rik-win-a-1",
    "--to-key", path.join(FIXTURES, "rik-seed-new.hex"),
    "--to-key-id", "rik-win-a-9",
  ], HERE);
  assert.equal(missing.status, 2);
  assert.equal(missing.json.error.reason, "rotation_target_unknown");
});

test("the issuer signs with the active rotation key when given the keyring", (t) => {
  const dir = tempDir(t);
  const out = path.join(dir, "bundle.json");
  const registry = path.resolve(HERE, "../../fixtures/rik-issuer");
  const common = [
    "grant-sign",
    "--state-dir", registry,
    "--realm", "win-a",
    "--trust", path.join(FIXTURES, CASES.trust),
    "--rik-keyring", path.join(FIXTURES, CASES.keyrings.rotated),
    "--grant-id", "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80",
    "--now", CASES.now,
    "--expires-at", "2027-01-11T04:00:00.000Z",
    "--out", out,
  ];
  const signed = cli([
    ...common,
    "--rik-key", path.join(FIXTURES, "rik-seed-new.hex"),
    "--rik-key-id", "rik-win-a-2",
  ], HERE);
  assert.equal(signed.status, 0, signed.stderr);
  assert.equal(signed.json.signer_realm, "win-a");
  const imported = importBundle({
    stateDir: path.join(dir, "receiver"),
    realm: CASES.realm,
    trust: TRUST,
    kind: "grant",
    raw: fs.readFileSync(out),
    now: CASES.now,
    rikKeyring: keyring("rotated"),
  });
  assert.equal(imported.applied, true);

  const wrong = cli([
    ...common,
    "--rik-key", path.join(FIXTURES, "rik-seed-old.hex"),
    "--rik-key-id", "rik-win-a-1",
  ], HERE);
  assert.equal(wrong.status, 2);
  assert.equal(wrong.json.error.reason, "bundle_key_mismatch");

  const baseline = cli([
    "grant-sign",
    "--state-dir", registry,
    "--realm", "win-a",
    "--trust", path.join(FIXTURES, CASES.trust),
    "--rik-key", path.join(FIXTURES, "rik-seed-old.hex"),
    "--rik-key-id", "rik-win-a-1",
    "--grant-id", "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80",
    "--now", CASES.now,
    "--expires-at", "2027-01-11T04:00:00.000Z",
    "--out", path.join(dir, "baseline.json"),
  ], HERE);
  assert.equal(baseline.status, 0, baseline.stderr);
});

// ---------------------------------------------------------------------------
// Data plane: a rotated signing key is accepted through the verifier
// ---------------------------------------------------------------------------

test("new-key grants and revokes authorize through verifyInboundGrant with the keyring", (t) => {
  const dir = tempDir(t);
  const rotated = keyring("rotated", CASES.now);
  const imported = importBundle({
    stateDir: dir,
    realm: CASES.realm,
    trust: TRUST,
    kind: "grant",
    raw: readBundle("bundle-grant-new.json"),
    now: CASES.now,
    rikKeyring: rotated,
  });
  assert.equal(imported.applied, true);
  const store = loadPeerGrantStore(dir, CASES.realm).store;
  assert.equal(
    verifyInboundGrant({
      envelope: policyEnvelope(),
      store,
      trust: TRUST,
      localRealm: CASES.realm,
      now: CASES.now,
      rikKeyring: rotated,
    }).allowed,
    true
  );

  importBundle({
    stateDir: dir,
    realm: CASES.realm,
    trust: TRUST,
    kind: "revoke",
    raw: readBundle("bundle-revoke-new.json"),
    now: CASES.now,
    rikKeyring: rotated,
  });
  const revoked = verifyInboundGrant({
    envelope: policyEnvelope(),
    store: loadPeerGrantStore(dir, CASES.realm).store,
    trust: TRUST,
    localRealm: CASES.realm,
    now: CASES.now,
    rikKeyring: rotated,
  });
  assert.deepEqual(revoked, { allowed: false, code: "E_REALM_DENIED", reason: "grant_revoked" });
});

test("a grant signed by the retired key fails closed after the overlap window", (t) => {
  const dir = tempDir(t);
  const rotated = keyring("rotated", CASES.now);
  importBundle({
    stateDir: dir,
    realm: CASES.realm,
    trust: TRUST,
    kind: "grant",
    raw: readBundle("bundle-grant-old.json"),
    now: CASES.now,
    rikKeyring: rotated,
  });
  const store = loadPeerGrantStore(dir, CASES.realm).store;
  const denied = verifyInboundGrant({
    envelope: policyEnvelope(),
    store,
    trust: TRUST,
    localRealm: CASES.realm,
    now: CASES.after_overlap,
    rikKeyring: rotated,
  });
  assert.deepEqual(denied, { allowed: false, code: "E_REALM_DENIED", reason: "grant_key_retired" });
});

test("without a keyring only the trust-pinned key is accepted (M1.2 behavior)", (t) => {
  const dir = tempDir(t);
  const imported = importBundle({
    stateDir: dir,
    realm: CASES.realm,
    trust: TRUST,
    kind: "grant",
    raw: readBundle("bundle-grant-old.json"),
    now: CASES.now,
  });
  assert.equal(imported.applied, true);
  assert.throws(
    () =>
      importBundle({
        stateDir: path.join(dir, "new"),
        realm: CASES.realm,
        trust: TRUST,
        kind: "grant",
        raw: readBundle("bundle-grant-new.json"),
        now: CASES.now,
      }),
    (err) => err.reason === "bundle_key_mismatch"
  );
});
