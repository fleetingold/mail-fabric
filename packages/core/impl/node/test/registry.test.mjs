import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import {
  CLOCK_SKEW_MS,
  DEFAULT_LEASE_TTL_MS,
  REGISTRY_FILE,
  RegistryError,
  TOMBSTONE_MIN_RETENTION_MS,
  checkGrant,
  initRegistry,
  loadRegistry,
  policyView,
  registryPath,
  runRegistryOp,
  serializeRegistry,
  validateStore,
} from "../src/registry.mjs";

const REALM = "win-a";
const REMOTE = "wsl-b";
const HOLDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const HOLDER2 = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const LEASE2 = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71";
const LEASE3 = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const T0 = "2026-12-13T04:00:00.000Z";
const T1 = "2026-12-13T04:00:10.000Z";
const T2 = "2026-12-13T04:00:20.000Z";
const T3 = "2026-12-13T04:00:30.000Z";
const DAY = 24 * 60 * 60 * 1000;

function tempDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mf-registry-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function init(t, { realm = REALM, now = T0 } = {}) {
  const dir = tempDir(t);
  initRegistry(dir, { realm, now });
  return dir;
}

function claim(dir, overrides = {}) {
  return runRegistryOp(dir, "lease-claim", {
    role: "main",
    holder: HOLDER,
    expected_epoch: 0,
    topics: ["task", "info"],
    lease_id: LEASE,
    now: T0,
    ...overrides,
  });
}

function expectCode(fn, code, reason = null) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof RegistryError, `expected RegistryError, got ${err}`);
    assert.equal(err.code, code, err.message);
    if (reason !== null) assert.equal(err.reason, reason, err.message);
    return true;
  });
}

function fileBytes(dir) {
  return fs.readFileSync(registryPath(dir));
}

function tempFiles(dir) {
  return fs.readdirSync(dir).filter((name) => name.endsWith(".tmp"));
}

function mutateStoreFile(dir, mutate) {
  const store = JSON.parse(fs.readFileSync(registryPath(dir), "utf8"));
  mutate(store);
  fs.writeFileSync(registryPath(dir), `${JSON.stringify(store, null, 2)}\n`);
  return store;
}

test("init creates an empty strict store and refuses a second init", (t) => {
  const dir = init(t);
  const store = loadRegistry(dir);
  assert.equal(store.registry, "mf-registry/1");
  assert.equal(store.realm, REALM);
  assert.equal(store.registry_epoch, 0);
  assert.deepEqual(store.roles, {});
  assert.deepEqual(store.grants, {});
  assert.deepEqual(store.tombstones, {});
  assert.equal(store.audit.length, 1);
  assert.equal(store.audit[0].op, "init");
  assert.equal(tempFiles(dir).length, 0);
  expectCode(() => initRegistry(dir, { realm: REALM, now: T1 }), "E_POLICY", "registry_exists");
});

test("missing and corrupt stores fail closed with E_UNAVAILABLE", (t) => {
  const empty = tempDir(t);
  expectCode(() => loadRegistry(empty), "E_UNAVAILABLE", "registry_not_initialized");
  expectCode(() => runRegistryOp(empty, "show", { now: T0 }), "E_UNAVAILABLE");

  const dir = init(t);
  claim(dir);
  const before = fileBytes(dir);

  const cases = [
    ["invalid json", "{ not json", /corrupt/],
    [
      "duplicate key",
      fs.readFileSync(registryPath(dir), "utf8").replace('"realm": "win-a"', '"realm": "win-a", "realm": "win-a"'),
      /duplicate/,
    ],
    ["unknown field", (store) => (store.extra = true), /unknown field/],
    ["bad registry epoch", (store) => (store.registry_epoch = -1), /registry epoch/],
    ["role fence mismatch", (store) => (store.roles.main.fence = 2), /fence/],
    ["forged holder", (store) => (store.roles.main.holder = "Free Text"), /holder/],
    ["short tombstone retention", (store) => {
      store.tombstones[`lease:${LEASE}`] = {
        kind: "lease",
        lease_id: LEASE,
        role: "main",
        role_epoch: 1,
        reason: "revoked",
        at: T0,
        retain_until: T1,
      };
    }, /retention/],
    ["audit seq regression", (store) => (store.audit[1].seq = 1), /increasing/],
  ];
  for (const [label, mutation, pattern] of cases) {
    fs.writeFileSync(registryPath(dir), before);
    if (typeof mutation === "string") {
      fs.writeFileSync(registryPath(dir), mutation);
    } else {
      mutateStoreFile(dir, mutation);
    }
    assert.throws(
      () => loadRegistry(dir),
      (err) => {
        assert.ok(err instanceof RegistryError, `${label}: expected RegistryError`);
        assert.equal(err.code, "E_UNAVAILABLE", `${label}: ${err.message}`);
        assert.match(err.message, pattern, label);
        return true;
      },
      label
    );
    expectCode(() => runRegistryOp(dir, "lease-claim", {
      role: "main",
      holder: HOLDER2,
      expected_epoch: 1,
      now: T1,
    }), "E_UNAVAILABLE");
    assert.equal(fs.readFileSync(registryPath(dir), "utf8").length > 0, true);
  }
});

test("claim, renew, transfer, release and re-claim keep epochs monotonic", (t) => {
  const dir = init(t);
  const first = claim(dir);
  assert.equal(first.role.role_epoch, 1);
  assert.equal(first.role.fence, 1);
  assert.equal(first.role.state, "active");
  assert.equal(first.registry_epoch, 1);

  const renewed = runRegistryOp(dir, "lease-renew", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    ttl_ms: 120_000,
    now: T1,
  });
  assert.equal(renewed.role.role_epoch, 1);
  assert.equal(renewed.role.expires_at, "2026-12-13T04:02:10.000Z");
  assert.equal(renewed.registry_epoch, 2);

  expectCode(() => runRegistryOp(dir, "lease-renew", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 0,
    now: T2,
  }), "E_FENCE_STALE", "role_epoch_stale");
  expectCode(() => runRegistryOp(dir, "lease-renew", {
    role: "main",
    lease_id: LEASE2,
    role_epoch: 1,
    now: T2,
  }), "E_LEASE_EXPIRED", "lease_mismatch");

  const transferred = runRegistryOp(dir, "lease-transfer", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    holder: HOLDER2,
    ttl_ms: 60_000,
    now: T2,
  });
  assert.equal(transferred.role.role_epoch, 2);
  assert.equal(transferred.role.holder, HOLDER2);
  assert.notEqual(transferred.role.lease_id, LEASE);
  assert.equal(transferred.previous_tombstone.lease_id, LEASE);
  assert.equal(transferred.previous_tombstone.role_epoch, 1);
  assert.equal(transferred.registry_epoch, 3);

  const released = runRegistryOp(dir, "lease-release", {
    role: "main",
    lease_id: transferred.role.lease_id,
    role_epoch: 2,
    now: T3,
  });
  assert.equal(released.role.role_epoch, 3);
  assert.equal(released.role.state, "unowned");
  assert.equal(released.role.holder, null);
  assert.equal(released.role.lease_id, null);
  assert.equal(released.tombstone.reason, "released");

  const reclaimed = claim(dir, { expected_epoch: 3, lease_id: LEASE3, holder: HOLDER2, now: T3 });
  assert.equal(reclaimed.role.role_epoch, 4);
  assert.equal(reclaimed.registry_epoch, 5);
  assert.equal(reclaimed.tombstone, null);

  const store = loadRegistry(dir);
  assert.equal(store.roles.main.fence, store.roles.main.role_epoch);
  assert.deepEqual(
    store.audit.map((entry) => entry.registry_epoch),
    [0, 1, 2, 3, 4, 5]
  );
});

test("active lease conflicts, stale expected epochs fail and holder is hinted only", (t) => {
  const dir = init(t);
  claim(dir);
  assert.throws(
    () => claim(dir, { holder: HOLDER2, expected_epoch: 1 }),
    (err) => {
      assert.equal(err.code, "E_ROLE_CONFLICT");
      assert.equal(err.detail.current_epoch, 1);
      assert.ok(err.detail.holder_hint.length < HOLDER.length);
      assert.equal(err.detail.holder_hint.includes(HOLDER), false);
      return true;
    }
  );
  expectCode(() => claim(dir, { expected_epoch: 0 }), "E_FENCE_STALE", "expected_epoch_mismatch");
  expectCode(() => claim(dir, { expected_epoch: 9 }), "E_FENCE_STALE", "expected_epoch_mismatch");
  const store = loadRegistry(dir);
  assert.equal(store.registry_epoch, 1);
});

test("lease expiry fails closed and re-claim tombstones the expired lease", (t) => {
  const dir = init(t);
  claim(dir, { ttl_ms: 1_000 });
  const expiry = "2026-12-13T04:00:01.000Z";
  expectCode(() => runRegistryOp(dir, "lease-renew", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    now: expiry,
  }), "E_LEASE_EXPIRED", "lease_expired");

  const view = policyView(loadRegistry(dir), { now: "2026-12-13T04:00:02.000Z" });
  assert.equal(view.available, true);
  assert.equal(view.roles.main.holder, HOLDER);
  assert.equal(view.roles.main.lease_expires_at, expiry);

  const reclaimed = claim(dir, { expected_epoch: 1, lease_id: LEASE2, now: "2026-12-13T04:00:02.000Z" });
  assert.equal(reclaimed.role.role_epoch, 2);
  assert.equal(reclaimed.tombstone.reason, "expired");
  assert.equal(reclaimed.tombstone.lease_id, LEASE);
  const retain = new Date(reclaimed.tombstone.retain_until).getTime() - new Date(reclaimed.tombstone.at).getTime();
  assert.ok(retain >= TOMBSTONE_MIN_RETENTION_MS);
});

test("revoke is sticky, idempotent and blocks old lease/epoch revival", (t) => {
  const dir = init(t);
  claim(dir);
  expectCode(() => runRegistryOp(dir, "lease-revoke", {
    role: "main",
    lease_id: LEASE2,
    role_epoch: 1,
    now: T1,
  }), "E_LEASE_EXPIRED", "lease_mismatch");
  expectCode(() => runRegistryOp(dir, "lease-revoke", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 9,
    now: T1,
  }), "E_FENCE_STALE", "role_epoch_stale");

  const revoked = runRegistryOp(dir, "lease-revoke", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    now: T1,
  });
  assert.equal(revoked.role.revoked, true);
  assert.equal(revoked.role.role_epoch, 2);
  assert.equal(revoked.role.holder, null);
  assert.equal(revoked.tombstone.reason, "revoked");
  assert.equal(revoked.registry_epoch, 2);

  const again = runRegistryOp(dir, "lease-revoke", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    now: T2,
  });
  assert.equal(again.idempotent, true);
  assert.equal(again.applied, false);
  assert.equal(again.registry_epoch, 2);

  expectCode(() => runRegistryOp(dir, "lease-renew", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    now: T2,
  }), "E_LEASE_EXPIRED", "lease_mismatch");
  expectCode(() => runRegistryOp(dir, "lease-renew", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 2,
    now: T2,
  }), "E_LEASE_EXPIRED", "lease_mismatch");

  const reclaimed = claim(dir, { expected_epoch: 2, lease_id: LEASE2, now: T2 });
  assert.equal(reclaimed.role.revoked, false);
  assert.equal(reclaimed.role.role_epoch, 3);
  const store = loadRegistry(dir);
  assert.ok(store.tombstones[`lease:${LEASE}`], "revocation tombstone must survive re-claim");
});

test("dry-run mutations do not write, bump epochs or append audit", (t) => {
  const dir = init(t);
  const before = fileBytes(dir);
  const dry = claim(dir, { dry_run: true });
  assert.equal(dry.applied, false);
  assert.equal(dry.dry_run, true);
  assert.equal(dry.role.role_epoch, 1);
  assert.deepEqual(fileBytes(dir), before);

  claim(dir);
  const afterClaim = fileBytes(dir);
  expectCode(() => claim(dir, { holder: HOLDER2, expected_epoch: 1, dry_run: true }), "E_ROLE_CONFLICT");
  assert.deepEqual(fileBytes(dir), afterClaim);
  assert.equal(loadRegistry(dir).registry_epoch, 1);
});

test("maintain is dry-run unless applied and honours the 180-day retention floor", (t) => {
  const dir = init(t);
  claim(dir);
  const revoked = runRegistryOp(dir, "lease-revoke", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    now: T1,
  });
  const retainUntil = new Date(revoked.tombstone.retain_until).getTime();
  const before = fileBytes(dir);

  const early = runRegistryOp(dir, "maintain", { now: T1, dry_run: true });
  assert.equal(early.applied, false);
  assert.deepEqual(early.would_remove_tombstones, []);
  assert.deepEqual(fileBytes(dir), before);

  const atRetain = new Date(retainUntil).toISOString();
  const preview = runRegistryOp(dir, "maintain", { now: atRetain });
  assert.equal(preview.dry_run, true);
  assert.equal(preview.applied, false);
  assert.deepEqual(preview.would_remove_tombstones, [`lease:${LEASE}`]);
  assert.deepEqual(fileBytes(dir), before);

  const applied = runRegistryOp(dir, "maintain", { now: atRetain, apply: true });
  assert.equal(applied.applied, true);
  assert.equal(applied.changed, true);
  assert.deepEqual(applied.removed_tombstones, [`lease:${LEASE}`]);
  const store = loadRegistry(dir);
  assert.equal(store.tombstones[`lease:${LEASE}`], undefined);
  assert.equal(store.roles.main.revoked, true);
  assert.equal(store.registry_epoch, 3);

  // After the tombstone is gone, the old lease/epoch still cannot revive: the
  // role record keeps the incremented epoch and no current lease.
  expectCode(() => runRegistryOp(dir, "lease-renew", {
    role: "main",
    lease_id: LEASE,
    role_epoch: 1,
    now: atRetain,
  }), "E_LEASE_EXPIRED", "lease_mismatch");
  expectCode(() => claim(dir, { expected_epoch: 1, now: atRetain }), "E_FENCE_STALE", "expected_epoch_mismatch");
});

test("grant creation validates realm, scope and window", (t) => {
  const dir = init(t);
  claim(dir);
  const base = {
    from_realm: REALM,
    to_realm: REMOTE,
    from_role: "main",
    to_role: "ops",
    topics: ["task"],
    valid_from: T0,
    valid_until: "2026-12-20T04:00:00.000Z",
    grant_id: GRANT,
    now: T0,
  };
  expectCode(() => runRegistryOp(dir, "grant-create", { ...base, from_realm: REMOTE }), "E_REALM_DENIED", "grant_issuer_not_local");
  expectCode(() => runRegistryOp(dir, "grant-create", { ...base, to_realm: REALM }), "E_POLICY", "grant_target_local");
  expectCode(() => runRegistryOp(dir, "grant-create", { ...base, from_role: "ops" }), "E_ROLE_FORBIDDEN", "role_unknown");
  expectCode(() => runRegistryOp(dir, "grant-create", { ...base, topics: ["task", "blocker"] }), "E_POLICY", "grant_scope_widening");
  expectCode(() => runRegistryOp(dir, "grant-create", {
    ...base,
    valid_until: "2026-12-12T04:00:00.000Z",
  }), "E_POLICY", "invalid_grant_window");

  const created = runRegistryOp(dir, "grant-create", base);
  assert.equal(created.grant.grant_id, GRANT);
  assert.equal(created.registry_epoch, 2);
  expectCode(() => runRegistryOp(dir, "grant-create", base), "E_POLICY", "grant_exists");

  const listed = runRegistryOp(dir, "grant-list", { now: T0 });
  assert.equal(listed.grants.length, 1);
  assert.equal(listed.grants[0].state, "active");
});

test("grant check denies cross realm by default and enforces window/target/topic", (t) => {
  const dir = init(t);
  claim(dir);
  const grant = {
    from_realm: REALM,
    to_realm: REMOTE,
    from_role: "main",
    to_role: "ops",
    topics: ["task"],
    valid_from: T0,
    valid_until: "2026-12-20T04:00:00.000Z",
    grant_id: GRANT,
    now: T0,
  };
  const unknown = checkGrant(loadRegistry(dir), {
    grant_id: GRANT,
    to_realm: REMOTE,
    to_role: "ops",
    topic: "task",
    now: T0,
  });
  assert.equal(unknown.allowed, false);
  assert.equal(unknown.reason, "grant_unknown");

  runRegistryOp(dir, "grant-create", grant);
  const allowed = checkGrant(loadRegistry(dir), {
    grant_id: GRANT,
    to_realm: REMOTE,
    to_role: "ops",
    topic: "task",
    now: T1,
  });
  assert.equal(allowed.allowed, true);

  const mismatchA = checkGrant(loadRegistry(dir), {
    grant_id: GRANT,
    to_realm: "win-b",
    to_role: "ops",
    topic: "task",
    now: T1,
  });
  const mismatchB = checkGrant(loadRegistry(dir), {
    grant_id: GRANT,
    to_realm: REMOTE,
    to_role: "main",
    topic: "task",
    now: T1,
  });
  assert.deepEqual(mismatchA, mismatchB);
  assert.equal(mismatchA.reason, "grant_target_mismatch");

  const topicDenied = checkGrant(loadRegistry(dir), {
    grant_id: GRANT,
    to_realm: REMOTE,
    to_role: "ops",
    topic: "blocker",
    now: T1,
  });
  assert.equal(topicDenied.code, "E_ROLE_FORBIDDEN");
  assert.equal(topicDenied.reason, "topic_scope_denied");
  assert.equal(JSON.stringify(topicDenied).includes("blocker"), false);

  const expired = checkGrant(loadRegistry(dir), {
    grant_id: GRANT,
    to_realm: REMOTE,
    to_role: "ops",
    topic: "task",
    now: "2026-12-21T04:00:00.000Z",
  });
  assert.equal(expired.reason, "grant_expired");
});

test("topic denial is identical for unknown vs out-of-scope topics", (t) => {
  const dir = init(t);
  claim(dir);
  runRegistryOp(dir, "grant-create", {
    from_realm: REALM,
    to_realm: REMOTE,
    from_role: "main",
    to_role: "ops",
    topics: ["task"],
    valid_from: T0,
    valid_until: "2026-12-20T04:00:00.000Z",
    grant_id: GRANT,
    now: T0,
  });
  const store = loadRegistry(dir);
  const a = checkGrant(store, { grant_id: GRANT, to_realm: REMOTE, to_role: "ops", topic: "info", now: T1 });
  const b = checkGrant(store, { grant_id: GRANT, to_realm: REMOTE, to_role: "ops", topic: "x-vendor-secret", now: T1 });
  assert.deepEqual(a, b);
  assert.equal(JSON.stringify(a).includes("info"), false);
  assert.equal(JSON.stringify(b).includes("x-vendor-secret"), false);

  // The local role scope is no wider: no wildcards are accepted anywhere.
  expectCode(() => runRegistryOp(dir, "lease-claim", {
    role: "ops",
    holder: HOLDER2,
    expected_epoch: 0,
    topics: ["x-vendor-*"],
    now: T1,
  }), "E_POLICY", "invalid_topic");
});

test("revoked and expired grants cannot revive during the tombstone window", (t) => {
  const dir = init(t);
  claim(dir);
  runRegistryOp(dir, "grant-create", {
    from_realm: REALM,
    to_realm: REMOTE,
    from_role: "main",
    to_role: "ops",
    topics: ["task"],
    valid_from: T0,
    valid_until: "2026-12-20T04:00:00.000Z",
    grant_id: GRANT,
    now: T0,
  });
  const revoked = runRegistryOp(dir, "grant-revoke", { grant_id: GRANT, now: T1 });
  assert.equal(revoked.grant.revoked, true);
  const retain = new Date(revoked.tombstone.retain_until).getTime() - new Date(revoked.tombstone.at).getTime();
  assert.ok(retain >= TOMBSTONE_MIN_RETENTION_MS);

  const check = checkGrant(loadRegistry(dir), {
    grant_id: GRANT,
    to_realm: REMOTE,
    to_role: "ops",
    topic: "task",
    now: T2,
  });
  assert.equal(check.reason, "grant_revoked");
  expectCode(() => runRegistryOp(dir, "grant-create", {
    from_realm: REALM,
    to_realm: REMOTE,
    from_role: "main",
    to_role: "ops",
    topics: ["task"],
    valid_from: T0,
    valid_until: "2026-12-20T04:00:00.000Z",
    grant_id: GRANT,
    now: T2,
  }), "E_POLICY", "grant_exists");

  const idempotent = runRegistryOp(dir, "grant-revoke", { grant_id: GRANT, now: T2 });
  assert.equal(idempotent.idempotent, true);
  assert.equal(idempotent.applied, false);

  const afterWindow = "2027-12-31T00:00:00.000Z";
  runRegistryOp(dir, "maintain", { now: afterWindow, apply: true });
  const late = checkGrant(loadRegistry(dir), {
    grant_id: GRANT,
    to_realm: REMOTE,
    to_role: "ops",
    topic: "task",
    now: afterWindow,
  });
  assert.equal(late.reason, "grant_revoked", "the revoked record remains deny after tombstone GC");
});

test("grant tombstone retention covers long grant validity beyond 180 days", (t) => {
  const dir = init(t);
  claim(dir);
  const validUntil = "2027-12-20T04:00:00.000Z";
  runRegistryOp(dir, "grant-create", {
    from_realm: REALM,
    to_realm: REMOTE,
    from_role: "main",
    to_role: "ops",
    topics: ["task"],
    valid_from: T0,
    valid_until: validUntil,
    grant_id: GRANT,
    now: T0,
  });
  const revoked = runRegistryOp(dir, "grant-revoke", { grant_id: GRANT, now: "2026-12-13T04:01:00.000Z" });
  const retainUntil = new Date(revoked.tombstone.retain_until).getTime();
  assert.ok(retainUntil >= new Date(validUntil).getTime() + CLOCK_SKEW_MS);
});

test("store writes are atomic and leave no temporary files", (t) => {
  const dir = init(t);
  claim(dir);
  runRegistryOp(dir, "lease-renew", { role: "main", lease_id: LEASE, role_epoch: 1, now: T1 });
  assert.deepEqual(tempFiles(dir), []);
  const bytes = fileBytes(dir);
  assert.equal(bytes.toString("utf8"), serializeRegistry(loadRegistry(dir)));
});

test("CLI exit codes and JSON error shape are stable", (t) => {
  const dir = init(t);
  const cli = fileURLToPath(new URL("../src/registry-cli.mjs", import.meta.url));
  const run = (args) => spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
  const ok = run(["lease-claim", "--state-dir", dir, "--role", "main", "--holder", HOLDER,
    "--expected-epoch", "0", "--topics", "task,info", "--lease-id", LEASE, "--now", T0]);
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout).applied, true);

  const conflict = run(["lease-claim", "--state-dir", dir, "--role", "main", "--holder", HOLDER2,
    "--expected-epoch", "1", "--now", T1]);
  assert.equal(conflict.status, 2);
  const parsed = JSON.parse(conflict.stdout);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.error.code, "E_ROLE_CONFLICT");

  fs.writeFileSync(registryPath(dir), "{broken");
  const corrupt = run(["show", "--state-dir", dir]);
  assert.equal(corrupt.status, 2);
  assert.equal(JSON.parse(corrupt.stdout).error.code, "E_UNAVAILABLE");
  assert.equal(fs.readFileSync(registryPath(dir), "utf8"), "{broken");

  const usage = run(["lease-claim", "--state-dir", dir]);
  assert.equal(usage.status, 3);
});

test("validateStore rejects out-of-range and cross-field corruptions", () => {
  const good = {
    registry: "mf-registry/1",
    realm: REALM,
    registry_epoch: 0,
    updated_at: T0,
    roles: {},
    grants: {},
    tombstones: {},
    audit: [],
  };
  const copy = JSON.parse(JSON.stringify(good));
  assert.equal(validateStore(copy), copy);
  const cases = [
    (store) => (store.realm = "A"),
    (store) => (store.registry_epoch = 1.5),
    (store) => (store.updated_at = "2026-12-13"),
    (store) => (store.roles = []),
    (store) => (store.tombstones = []),
  ];
  for (const mutate of cases) {
    const store = JSON.parse(JSON.stringify(good));
    mutate(store);
    assert.throws(() => validateStore(store), RegistryError);
  }
});

test("registry epoch never decreases and every applied mutation is audited", (t) => {
  const dir = init(t);
  let previous = loadRegistry(dir).registry_epoch;
  const steps = [
    () => claim(dir),
    () => runRegistryOp(dir, "lease-renew", { role: "main", lease_id: LEASE, role_epoch: 1, now: T1 }),
    () => runRegistryOp(dir, "grant-create", {
      from_realm: REALM,
      to_realm: REMOTE,
      from_role: "main",
      to_role: "ops",
      topics: ["task"],
      valid_from: T0,
      valid_until: "2026-12-20T04:00:00.000Z",
      grant_id: GRANT,
      now: T2,
    }),
    () => runRegistryOp(dir, "grant-revoke", { grant_id: GRANT, now: T3 }),
  ];
  for (const step of steps) {
    const result = step();
    assert.equal(result.applied, true);
    const store = loadRegistry(dir);
    assert.ok(store.registry_epoch > previous);
    assert.equal(store.audit[store.audit.length - 1].registry_epoch, store.registry_epoch);
    previous = store.registry_epoch;
  }
});

test("DEFAULT_LEASE_TTL_MS and retention constants stay at the approved values", () => {
  assert.equal(DEFAULT_LEASE_TTL_MS, 60_000);
  assert.equal(CLOCK_SKEW_MS, 5 * 60 * 1000);
  assert.equal(TOMBSTONE_MIN_RETENTION_MS, 180 * DAY);
});
