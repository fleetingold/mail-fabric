// Generate the shared Node<->Go policy decision vectors.
//
// The Node evaluator is the reference: every vector is evaluated here and the
// normalized decision is written to vectors.json. Both implementations then run
// the same file (node/test/policy-enforce.test.mjs and
// go/internal/policy/parity_test.go), so a semantics drift fails on both sides.
//
// Run from anywhere:
//   node packages/core/conformance/policy-parity/generate.mjs
//
// Fixtures are literal; no DSH/mailbox/production state is read.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { evaluatePolicy } from "../../impl/node/src/policy.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const OUT = path.join(HERE, "vectors.json");

const SENDER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const OTHER = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99";
const LEASE = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const GRANT = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70";
const NOW = "2026-12-13T04:00:00.000Z";

function envelope(overrides = {}) {
  return {
    v: 0,
    id: "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
    issued_at: NOW,
    expires_at: "2026-12-20T04:00:00.000Z",
    from: { realm: "win-a", kind: "session", id: SENDER, key_id: "key-a" },
    to: { realm: "win-a", kind: "role", id: "main" },
    topic: "task",
    body: "anchor",
    body_type: "text/plain",
    seq: 1,
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    ...overrides,
  };
}

function policy(overrides = {}) {
  return {
    v: 1,
    role: "main",
    lease_id: LEASE,
    role_epoch: 7,
    registry_epoch: 12,
    topic_scope: ["task", "info"],
    grant_id: null,
    ...overrides,
  };
}

function role(overrides = {}) {
  return {
    holder: SENDER,
    role_epoch: 7,
    lease_id: LEASE,
    lease_expires_at: "2026-12-13T04:01:00.000Z",
    topics: ["task", "info"],
    revoked: false,
    ...overrides,
  };
}

function context(overrides = {}) {
  return {
    mode: "observe",
    direction: "receive",
    local_realm: "win-a",
    now: NOW,
    peer: { capabilities: ["policy/1"], required_capabilities: [] },
    registry: { available: true, registry_epoch: 12, roles: { main: role() } },
    ...overrides,
  };
}

function withPolicy(env, overrides = {}) {
  return { ...env, policy: policy(overrides) };
}

function cross(env = {}) {
  return envelope({ to: { realm: "win-b", kind: "role", id: "main" }, ...env });
}

const cases = [];
function add(name, env, ctx = context()) {
  cases.push({ name, envelope: env, context: ctx });
}

// Same realm, valid.
add("allow_same_realm", withPolicy(envelope()), context({ mode: "enforce" }));
// Audit of non-authorization inputs.
add(
  "ignored_ext_and_headers",
  withPolicy(envelope({ ext: { policy: { role: "main" } }, headers: { role_epoch: 1 } })),
  context({ mode: "enforce" })
);
// Off is inert even for a forged role.
add(
  "off_forged_role_allowed",
  withPolicy(envelope({ from: { realm: "win-a", kind: "session", id: OTHER, key_id: "key-a" } })),
  context({ mode: "off" })
);
// Role claim without a policy block: would-deny in observe, deny in enforce.
add("role_policy_missing_observe", envelope(), context());
add("role_policy_missing_enforce", envelope(), context({ mode: "enforce" }));
// Forged holder vs unknown role: one code/reason/check shape.
add(
  "forged_role_observe",
  withPolicy(envelope({ from: { realm: "win-a", kind: "session", id: OTHER, key_id: "key-a" } })),
  context()
);
add(
  "forged_role_enforce",
  withPolicy(envelope({ from: { realm: "win-a", kind: "session", id: OTHER, key_id: "key-a" } })),
  context({ mode: "enforce" })
);
add(
  "unknown_role_enforce",
  withPolicy(envelope(), { role: "missing" }),
  context({ mode: "enforce" })
);
// R1 declaration gates are hard in every mode. `v` must be *absent* here: an
// own property holding `undefined` is not representable in the vector JSON and
// would make Node see "unsupported" instead of "missing".
const missingVersion = policy();
delete missingVersion.v;
add("r1_version_missing", envelope({ policy: missingVersion }), context());
add("r1_version_unsupported", envelope({ policy: policy({ v: 2 }) }), context({ mode: "off" }));
add("r1_unknown_field", envelope({ policy: { ...policy(), extra: true } }), context({ mode: "observe" }));
add("r1_invalid_topic_scope", envelope({ policy: policy({ topic_scope: ["*"] }) }), context());
// R2 capability gate.
add("r2_peer_capability_missing", withPolicy(envelope()), context({ peer: { capabilities: [], required_capabilities: [] } }));
// R3 pinned capability.
add("r3_pinned_capability_missing", envelope(), context({ mode: "enforce", peer: { capabilities: [], required_capabilities: ["policy/1"] } }));
// R4 send-side downgrade.
add(
  "r4_send_target_missing",
  withPolicy(envelope()),
  context({ mode: "observe", direction: "send", peer: { capabilities: [], required_capabilities: [] } })
);
// Realm gates.
add("sender_realm_foreign", withPolicy(envelope({ from: { realm: "win-b", kind: "session", id: SENDER, key_id: "key-a" } })), context({ mode: "enforce" }));
add("local_realm_missing", withPolicy(envelope()), context({ local_realm: null }));
add("cross_realm_no_grant", cross(withPolicy(envelope(), { grant_id: null })), context({ mode: "enforce" }));
add("cross_realm_grant_unchecked", cross(withPolicy(envelope(), { grant_id: GRANT })), context({ mode: "enforce" }));
add(
  "cross_realm_grant_allowed_send",
  cross(withPolicy(envelope(), { grant_id: GRANT })),
  context({ mode: "enforce", direction: "send", grant: { allowed: true } })
);
add(
  "cross_realm_grant_denied_send",
  cross(withPolicy(envelope(), { grant_id: GRANT })),
  context({ mode: "enforce", direction: "send", grant: { allowed: false, code: "E_REALM_DENIED", reason: "grant_expired" } })
);
// Registry availability/epochs.
add(
  "registry_unavailable_role",
  envelope(),
  context({ mode: "enforce", registry: { available: false } })
);
add(
  "registry_epoch_missing",
  withPolicy(envelope()),
  context({ mode: "enforce", registry: { available: true, roles: { main: role() } } })
);
add("role_epoch_stale", withPolicy(envelope(), { role_epoch: 99 }), context({ mode: "enforce" }));
add("registry_epoch_stale", withPolicy(envelope(), { registry_epoch: 99 }), context({ mode: "enforce" }));
// Lease gates.
add("lease_mismatch", withPolicy(envelope(), { lease_id: "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71" }), context({ mode: "enforce" }));
add(
  "lease_expired",
  withPolicy(envelope()),
  context({
    mode: "enforce",
    now: "2026-12-13T04:05:00.000Z",
    registry: { available: true, registry_epoch: 12, roles: { main: role() } },
  })
);
// Topic gates.
add("topic_invalid", withPolicy(envelope({ topic: "no spaces allowed" })), context({ mode: "enforce" }));
add("topic_scope_denied", withPolicy(envelope({ topic: "audit" })), context({ mode: "enforce" }));
add(
  "registry_scope_invalid_is_hard",
  withPolicy(envelope()),
  context({ mode: "observe", registry: { available: true, registry_epoch: 12, roles: { main: role({ topics: ["*"] }) } } })
);
add(
  "topic_scope_intersection_allowed",
  withPolicy(envelope({ topic: "info" }), { topic_scope: ["info"] }),
  context({ mode: "enforce" })
);
// Revocation is checked last.
add("role_revoked", withPolicy(envelope()), context({ mode: "enforce", registry: { available: true, registry_epoch: 12, roles: { main: role({ holder: null, lease_id: null, lease_expires_at: null, revoked: true }) } } }));

const vectors = cases.map((entry) => {
  const decision = evaluatePolicy(entry.envelope, entry.context);
  return {
    name: entry.name,
    envelope: entry.envelope,
    context: entry.context,
    expected: {
      decision: decision.decision,
      allowed: decision.allowed,
      code: decision.code,
      retryable: decision.retryable,
      reason: decision.detail ? decision.detail.reason : null,
      checks: decision.checks,
      audit_kinds: decision.audit.map((record) => record.kind),
    },
  };
});

// One vector per line keeps review diffs case-sized instead of pretty-printing
// every envelope/context across thousands of lines.
const body = vectors.map((vector) => `    ${JSON.stringify(vector)}`).join(",\n");
fs.writeFileSync(OUT, `{\n  "format": "mf-policy-parity/1",\n  "vectors": [\n${body}\n  ]\n}\n`);
process.stdout.write(`wrote ${vectors.length} vectors to ${OUT}\n`);
