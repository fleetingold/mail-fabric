// Deterministic issuer-side fixture generator for the RIK M1 S1 slice.
//
// TEST MATERIAL ONLY: the Ed25519 seed below is a fixed synthetic identity
// (0x11 repeated 32 times, the same test RIK pinned in
// `fixtures/cross-realm-rik/trust.json`), never a realm, mailbox or production
// key.
//
// It builds a real `mf-registry/1` store through the registry operations (so
// role_epoch/registry_epoch/grant bindings are produced by the production
// code, not hand-written), then signs one grant and one revoke bundle with the
// Node reference signer. The committed registry/bundles are replayed by both
// the Node and Rust `mf-rik` CLIs and must match byte for byte.
//
// Regenerate with:
//   node packages/core/impl/fixtures/rik-issuer/generate.mjs

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { initRegistry, runRegistryOp } from "../../node/src/registry.mjs";
import { loadRikKey, signGrant, signRevoke } from "../../node/src/rik/issuer.mjs";
import { loadTrustFile } from "../../node/src/transport/trust.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const TRUST = path.resolve(HERE, "../cross-realm-rik/trust.json");
const REALM = "win-a";
const TARGET = "win-b";
const PRINCIPAL = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE_A = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE_B = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE_C = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72";
const LEASE_D = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80";
const NOW = "2026-12-13T04:00:00.000Z";
const EXPIRES = "2026-12-14T04:00:00.000Z";
const GRANT_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f90";
const REVOKE_BUNDLE_ID = "bundle-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f91";
const TTL = 3_600_000;

function writeJson(name, value) {
  fs.writeFileSync(path.join(HERE, name), `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function op(stateDir, name, now, params) {
  return runRegistryOp(stateDir, name, { now, ...params });
}

function buildRegistry() {
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-rik-issuer-fixture-"));
  try {
    initRegistry(stateDir, { realm: REALM, now: "2026-12-13T01:00:00.000Z" });
    op(stateDir, "lease-claim", "2026-12-13T01:10:00.000Z", {
      role: "main",
      holder: PRINCIPAL,
      expected_epoch: 0,
      ttl_ms: TTL,
      lease_id: LEASE_A,
    });
    op(stateDir, "lease-release", "2026-12-13T01:20:00.000Z", {
      role: "main",
      lease_id: LEASE_A,
      role_epoch: 1,
    });
    op(stateDir, "lease-claim", "2026-12-13T01:30:00.000Z", {
      role: "main",
      holder: PRINCIPAL,
      expected_epoch: 2,
      ttl_ms: TTL,
      lease_id: LEASE_B,
    });
    op(stateDir, "lease-release", "2026-12-13T01:40:00.000Z", {
      role: "main",
      lease_id: LEASE_B,
      role_epoch: 3,
    });
    op(stateDir, "lease-claim", "2026-12-13T01:50:00.000Z", {
      role: "main",
      holder: PRINCIPAL,
      expected_epoch: 4,
      ttl_ms: TTL,
      lease_id: LEASE_C,
    });
    op(stateDir, "lease-release", "2026-12-13T02:00:00.000Z", {
      role: "main",
      lease_id: LEASE_C,
      role_epoch: 5,
    });
    op(stateDir, "lease-claim", "2026-12-13T02:10:00.000Z", {
      role: "main",
      holder: PRINCIPAL,
      expected_epoch: 6,
      ttl_ms: TTL,
      lease_id: LEASE_D,
    });
    // role_epoch stays 7; four renews raise registry_epoch 7 -> 11.
    op(stateDir, "lease-renew", "2026-12-13T02:20:00.000Z", {
      role: "main",
      lease_id: LEASE_D,
      role_epoch: 7,
      ttl_ms: 7_200_000,
    });
    op(stateDir, "lease-renew", "2026-12-13T02:30:00.000Z", {
      role: "main",
      lease_id: LEASE_D,
      role_epoch: 7,
      ttl_ms: 7_200_000,
    });
    op(stateDir, "lease-renew", "2026-12-13T02:40:00.000Z", {
      role: "main",
      lease_id: LEASE_D,
      role_epoch: 7,
      ttl_ms: 7_200_000,
    });
    op(stateDir, "lease-renew", "2026-12-13T02:50:00.000Z", {
      role: "main",
      lease_id: LEASE_D,
      role_epoch: 7,
      ttl_ms: 7_200_000,
    });
    op(stateDir, "grant-create", "2026-12-13T03:00:00.000Z", {
      from_realm: REALM,
      to_realm: TARGET,
      from_role: "main",
      to_role: "main",
      topics: ["task", "info"],
      valid_from: "2026-12-13T03:00:00.000Z",
      valid_until: "2026-12-13T05:00:00.000Z",
      grant_id: GRANT,
    });
    const active = fs.readFileSync(path.join(stateDir, "registry.json"), "utf8");
    op(stateDir, "grant-revoke", NOW, { grant_id: GRANT });
    const revoked = fs.readFileSync(path.join(stateDir, "registry.json"), "utf8");
    return { active, revoked };
  } finally {
    fs.rmSync(stateDir, { recursive: true, force: true });
  }
}

function main() {
  const { active, revoked } = buildRegistry();
  fs.writeFileSync(path.join(HERE, "registry.json"), active, "utf8");
  fs.writeFileSync(path.join(HERE, "registry-revoked.json"), revoked, "utf8");
  fs.writeFileSync(path.join(HERE, "rik-seed-a.hex"), `${"11".repeat(32)}\n`, "utf8");

  const work = fs.mkdtempSync(path.join(os.tmpdir(), "mf-rik-issuer-sign-"));
  try {
    const activeDir = path.join(work, "active");
    const revokedDir = path.join(work, "revoked");
    fs.mkdirSync(activeDir);
    fs.mkdirSync(revokedDir);
    fs.writeFileSync(path.join(activeDir, "registry.json"), active, "utf8");
    fs.writeFileSync(path.join(revokedDir, "registry.json"), revoked, "utf8");
    const trust = loadTrustFile(TRUST);
    const key = loadRikKey(path.join(HERE, "rik-seed-a.hex"), "rik-win-a-1");
    const grantOut = path.join(work, "grant.json");
    const revokeOut = path.join(work, "revoke.json");
    signGrant({
      stateDir: activeDir,
      realm: REALM,
      trust,
      key,
      now: NOW,
      grantId: GRANT,
      expiresAt: EXPIRES,
      bundleId: GRANT_BUNDLE_ID,
      out: grantOut,
    });
    signRevoke({
      stateDir: revokedDir,
      realm: REALM,
      trust,
      key,
      now: NOW,
      grantId: GRANT,
      expiresAt: EXPIRES,
      bundleId: REVOKE_BUNDLE_ID,
      out: revokeOut,
    });
    fs.copyFileSync(grantOut, path.join(HERE, "bundle-grant-signed.json"));
    fs.copyFileSync(revokeOut, path.join(HERE, "bundle-revoke-signed.json"));
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }

  writeJson("cases.json", {
    format: "mf-rik-issuer-cases/1",
    realm: REALM,
    target_realm: TARGET,
    trust: "../cross-realm-rik/trust.json",
    now: NOW,
    expires_at: EXPIRES,
    grant_sign: {
      registry: "registry.json",
      grant_id: GRANT,
      bundle_id: GRANT_BUNDLE_ID,
      out: "bundle-grant-signed.json",
    },
    revoke_sign: {
      registry: "registry-revoked.json",
      grant_id: GRANT,
      bundle_id: REVOKE_BUNDLE_ID,
      out: "bundle-revoke-signed.json",
    },
  });

  fs.writeFileSync(
    path.join(HERE, "README.md"),
    `# RIK issuer fixture

Generated by \`generate.mjs\`; TEST MATERIAL ONLY (fixed synthetic Ed25519 seed,
no realm, mailbox or production key). \`registry.json\` is built through the
real registry operations; the two bundles are signed by the Node reference
signer and must be reproduced byte for byte by the Rust \`mf-rik\` CLI.

Regenerate with:
\`node packages/core/impl/fixtures/rik-issuer/generate.mjs\`
`,
    "utf8"
  );
}

main();
