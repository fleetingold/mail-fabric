// policy/1 observe/additive layer (P2 test slice, not the frozen mf/0 wire spec).
//
// The frozen spec has no `policy` field. This module evaluates a *declared*
// top-level `policy` object under a caller-supplied realm view; it never reads
// mailbox/role/credential state and never implements grant or lease acquisition.
// Grant/lease acquisition is explicitly out of scope for this slice (O9: policy/1
// first, grant later). The evaluator is deliberately pure: every input the
// production Broker would read from its registry is injected through `context`.
//
// Rejection gates (R1-R4 from docs/policy-design-20261213.md §2.3) are hard:
// an unsupported policy version or a capability downgrade is never ignored,
// even in observe mode. Authorization decisions (role/epoch/lease/topic/realm)
// are recorded as would-deny in observe mode and enforced only in enforce mode.
// `ext.policy` and `headers.role_epoch` are never authorization inputs.

export const POLICY_VERSION = 1;
export const POLICY_CAPABILITY = "policy/1";
// Three-state migration switch (docs/policy-design-20261213.md K8): `off` keeps
// the v0 baseline, `observe` records would-deny without blocking, `enforce`
// blocks. Every state is a single switch and every transition is audited
// (policy-state.mjs, O10 realm-authority gate).
export const POLICY_MODES = ["off", "observe", "enforce"];
export const DEFAULT_POLICY_MODE = "observe";

const ROLE_NAME = /^[a-z][a-z0-9-]{1,31}$/;
const REALM = /^[a-z][a-z0-9-]{2,31}$/;
const LEASE_ID = /^lease-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const GRANT_ID = /^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const CUSTOM_TOPIC = /^x-[a-z0-9]+-[a-z0-9-]{1,48}$/;
const BUILTIN_TOPICS = new Set([
  "task",
  "info",
  "ack",
  "receipt",
  "blocker",
  "question-for-owner",
  "delivery-failed",
  "lease",
  "peer",
  "key",
  "audit",
]);
const POLICY_KEYS = new Set([
  "v",
  "role",
  "lease_id",
  "role_epoch",
  "registry_epoch",
  "topic_scope",
  "grant_id",
]);

// Malformed control input (envelope/context not shaped like an object).
export class PolicyInputError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "PolicyInputError";
    this.code = code;
  }
}

// A declared policy object that cannot be accepted. `code` is a wire error code
// from spec/errors.v0.json; it is always fail-closed, never downgraded.
class PolicyFormatError extends Error {
  constructor(code, reason) {
    super(reason);
    this.name = "PolicyFormatError";
    this.code = code;
    this.reason = reason;
  }
}

export function policyInfo() {
  return {
    v: POLICY_VERSION,
    capability: POLICY_CAPABILITY,
    modes: POLICY_MODES,
    default_mode: DEFAULT_POLICY_MODE,
    enforce: "IMPLEMENTED",
    grant: "INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND",
    grant_rik_signature: "IMPLEMENTED",
    lease: "CALLER_PROVIDED_VIEW",
    registry: "CALLER_PROVIDED_VIEW",
    note: "policy/1 off/observe/enforce; R1-R4 always reject; inbound cross-realm grants require a confirmed peer-RIK-signed record; outbound grants are local authority records",
  };
}

function hasOwn(value, key) {
  return value !== null && typeof value === "object" && Object.prototype.hasOwnProperty.call(value, key);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isSafeInteger(value) {
  return typeof value === "number" && Number.isSafeInteger(value);
}

export function isValidTopic(topic) {
  return typeof topic === "string" && (BUILTIN_TOPICS.has(topic) || CUSTOM_TOPIC.test(topic));
}

function parsePolicyObject(raw) {
  if (!isObject(raw)) throw new PolicyFormatError("E_POLICY", "policy_not_an_object");
  // R1: the version gate runs before every other field so an unknown future
  // policy semantics cannot be partially interpreted.
  if (!hasOwn(raw, "v")) throw new PolicyFormatError("E_UNSUPPORTED", "policy_version_missing");
  if (!isSafeInteger(raw.v) || raw.v !== POLICY_VERSION) {
    throw new PolicyFormatError("E_UNSUPPORTED", "policy_version_unsupported");
  }
  for (const key of Object.keys(raw)) {
    if (!POLICY_KEYS.has(key)) throw new PolicyFormatError("E_POLICY", "unknown_policy_field");
  }
  if (typeof raw.role !== "string" || !ROLE_NAME.test(raw.role)) {
    throw new PolicyFormatError("E_POLICY", "invalid_policy_role");
  }
  if (typeof raw.lease_id !== "string" || !LEASE_ID.test(raw.lease_id)) {
    throw new PolicyFormatError("E_POLICY", "invalid_lease_id");
  }
  if (!isSafeInteger(raw.role_epoch) || raw.role_epoch < 1) {
    throw new PolicyFormatError("E_POLICY", "invalid_role_epoch");
  }
  if (!isSafeInteger(raw.registry_epoch) || raw.registry_epoch < 1) {
    throw new PolicyFormatError("E_POLICY", "invalid_registry_epoch");
  }
  let topicScope = null;
  if (hasOwn(raw, "topic_scope")) {
    if (!Array.isArray(raw.topic_scope)) {
      throw new PolicyFormatError("E_POLICY", "invalid_topic_scope");
    }
    if (raw.topic_scope.length > 64) throw new PolicyFormatError("E_POLICY", "invalid_topic_scope");
    const seen = new Set();
    for (const topic of raw.topic_scope) {
      // No wildcards in v1: only exact built-in or x-<vendor>-<name> names.
      if (!isValidTopic(topic) || seen.has(topic)) {
        throw new PolicyFormatError("E_POLICY", "invalid_topic_scope");
      }
      seen.add(topic);
    }
    topicScope = raw.topic_scope.slice();
  }
  let grantId = null;
  if (hasOwn(raw, "grant_id") && raw.grant_id !== null) {
    if (typeof raw.grant_id !== "string" || !GRANT_ID.test(raw.grant_id)) {
      throw new PolicyFormatError("E_POLICY", "invalid_grant_id");
    }
    grantId = raw.grant_id;
  }
  return {
    role: raw.role,
    lease_id: raw.lease_id,
    role_epoch: raw.role_epoch,
    registry_epoch: raw.registry_epoch,
    topic_scope: topicScope,
    grant_id: grantId,
  };
}

function stringSet(value) {
  if (!Array.isArray(value)) return new Set();
  return new Set(value.filter((item) => typeof item === "string"));
}

function emptyChecks() {
  return {
    policy_present: false,
    version: "not_present",
    capability: "not_checked",
    role: "not_checked",
    epoch: "not_checked",
    lease: "not_checked",
    topic: "not_checked",
    realm: "not_checked",
    registry: "not_checked",
  };
}

function decide(mode, code, reason, checks, audit, { hard = false, retryable = false } = {}) {
  const records = audit.slice();
  // `hard` failures (R1-R4, unknown version, malformed policy, registry
  // unavailable) deny in every mode. Authorization failures deny only in
  // enforce mode; in observe they are recorded as would-deny and pass.
  const enforced = code !== null && (hard || mode === "enforce");
  if (code) records.push({ kind: enforced ? "deny" : "would-deny", code, reason });
  if (!code) {
    return {
      policy: POLICY_VERSION,
      mode,
      decision: "allow",
      allowed: true,
      code: null,
      retryable: false,
      detail: null,
      checks,
      audit: records,
    };
  }
  return {
    policy: POLICY_VERSION,
    mode,
    decision: enforced ? "deny" : "would-deny",
    allowed: !enforced,
    code,
    retryable,
    detail: { reason },
    checks,
    audit: records,
  };
}

/**
 * Evaluate the policy layer for one envelope.
 *
 * @param {object} envelope  v0-shaped envelope, optionally with top-level `policy`.
 * @param {object} context   caller-supplied realm view:
 *   {
 *     mode: "off" | "observe" | "enforce" (default observe),
 *     direction: "receive" | "send" (default receive),
 *     local_realm: "win-a",
 *     now: ISO timestamp (optional; default now),
 *     peer: { capabilities: ["policy/1"], required_capabilities: [] },
 *     grant: { allowed: boolean, code?: string, reason?: string } (cross-realm only,
 *            resolved by the caller from registry.checkGrant),
 *     registry: {
 *       available: true,
 *       registry_epoch: 12,
 *       roles: { main: { holder, role_epoch, lease_id?, lease_expires_at?, topics?, revoked? } }
 *     }
 *   }
 * @returns {object} structured decision; authorization denials are `would-deny`
 *   in observe mode and `deny` in enforce mode. R1-R4 and registry-unavailable
 *   are hard `deny` in every mode.
 */
export function evaluatePolicy(envelope, context = {}) {
  if (!isObject(envelope)) throw new PolicyInputError("E_PROTO", "envelope must be an object");
  if (!isObject(context)) throw new PolicyInputError("E_PROTO", "context must be an object");
  const mode = context.mode === undefined ? DEFAULT_POLICY_MODE : context.mode;
  if (!POLICY_MODES.includes(mode)) {
    throw new PolicyInputError("E_PROTO", "context.mode must be off, observe or enforce");
  }
  const direction = context.direction === undefined ? "receive" : context.direction;
  if (direction !== "receive" && direction !== "send") {
    throw new PolicyInputError("E_PROTO", "context.direction must be receive or send");
  }
  const from = envelope.from;
  const to = envelope.to;
  if (
    !isObject(from) ||
    typeof from.realm !== "string" ||
    typeof from.id !== "string" ||
    !isObject(to) ||
    typeof to.realm !== "string" ||
    typeof to.kind !== "string"
  ) {
    throw new PolicyInputError("E_PROTO", "envelope.from/to are required for policy evaluation");
  }

  const checks = emptyChecks();
  const audit = [];
  const peerCaps = stringSet(context.peer && context.peer.capabilities);
  const pinnedCaps = stringSet(context.peer && context.peer.required_capabilities);
  const crossRealm = from.realm !== to.realm;
  const roleAddressed = to.kind === "role";

  // Non-authorization inputs are surfaced for audit and then ignored: v0 says
  // unknown/extra material must never authorize, and the design names these two
  // explicitly (docs/policy-design-20261213.md §2.3).
  if (isObject(envelope.ext) && hasOwn(envelope.ext, "policy")) {
    audit.push({ kind: "ignored-authz-input", source: "ext.policy" });
  }
  if (isObject(envelope.headers) && hasOwn(envelope.headers, "role_epoch")) {
    audit.push({ kind: "ignored-authz-input", source: "headers.role_epoch" });
  }

  const policyPresent = hasOwn(envelope, "policy");
  checks.policy_present = policyPresent;
  let policy = null;

  // R1 declaration gate: a declared policy with an unknown/missing version is a
  // hard failure; it must never be ignored and delivered as if it were v0.
  if (policyPresent) {
    try {
      policy = parsePolicyObject(envelope.policy);
      checks.version = "v1";
    } catch (err) {
      if (!(err instanceof PolicyFormatError)) throw err;
      checks.version = err.code === "E_UNSUPPORTED" ? "unsupported" : "invalid";
      return decide(mode, err.code, err.reason, checks, audit, { hard: true });
    }
  }

  // R2 capability gate: a peer that has not declared policy/1 cannot have its
  // declared policy field honoured by this endpoint.
  if (policyPresent) {
    if (!peerCaps.has(POLICY_CAPABILITY)) {
      checks.capability = "missing";
      return decide(mode, "E_UNSUPPORTED", "peer_capability_missing", checks, audit, { hard: true });
    }
    checks.capability = "ok";
  }

  // R3 pinned-capability gate: an already-bound peer that requires policy/1 is
  // never temporarily downgraded.
  if (pinnedCaps.has(POLICY_CAPABILITY) && !peerCaps.has(POLICY_CAPABILITY)) {
    checks.capability = "pinned_missing";
    return decide(mode, "E_POLICY", "peer_pinned_capability_missing", checks, audit, { hard: true });
  }

  // R4 send-side gate: do not hand a role-addressed or cross-realm envelope to a
  // v0-only target in the hope that it ignores the policy field.
  if (direction === "send" && (roleAddressed || crossRealm) && !peerCaps.has(POLICY_CAPABILITY)) {
    checks.capability = "send_target_missing";
    return decide(mode, "E_UNSUPPORTED", "send_target_capability_missing", checks, audit, { hard: true });
  }

  if (mode === "off") {
    audit.push({ kind: "mode-off" });
    return decide(mode, null, null, checks, audit);
  }

  // Role addressing needs the realm registry even without a policy claim. An
  // explicitly unavailable registry is fail-closed (O7), never fail-open.
  if (roleAddressed && isObject(context.registry) && context.registry.available === false) {
    checks.registry = "unavailable";
    return decide(mode, "E_UNAVAILABLE", "registry_unavailable", checks, audit, {
      hard: true,
      retryable: true,
    });
  }

  // No declared policy: role addressing and cross-realm delivery are default-deny.
  if (!policyPresent) {
    if (roleAddressed) {
      checks.role = "policy_missing";
      return decide(mode, "E_ROLE_FORBIDDEN", "role_policy_missing", checks, audit);
    }
    if (crossRealm) {
      checks.realm = "cross_realm_no_grant";
      return decide(mode, "E_REALM_DENIED", "cross_realm_no_grant", checks, audit);
    }
    if (typeof envelope.topic === "string" && envelope.topic.startsWith("x-")) {
      checks.topic = "custom_topic_no_scope";
      return decide(mode, "E_POLICY", "custom_topic_requires_scope", checks, audit);
    }
    checks.realm = "same_realm";
    checks.topic = "builtin";
    return decide(mode, null, null, checks, audit);
  }

  // A role claim can only be proven against the realm that issued it. Inbound
  // cross-realm authorization is proven by a grant that the caller verified
  // against the peer's pinned RIK; outbound grants are this realm's own records.
  const localRealm = context.local_realm;
  if (typeof localRealm !== "string" || !REALM.test(localRealm)) {
    checks.realm = "local_realm_missing";
    return decide(mode, "E_POLICY", "local_realm_missing", checks, audit, { hard: true });
  }
  if (crossRealm) {
    if (direction === "receive") {
      if (from.realm === localRealm) {
        checks.realm = "foreign_realm";
        return decide(mode, "E_REALM_DENIED", "sender_realm_not_local", checks, audit);
      }
      const grant = isObject(context.grant) ? context.grant : null;
      if (grant === null) {
        // Historical default-deny shape for inbound traffic that carries no
        // grant reference; a referenced but unchecked grant says so explicitly.
        if (policy.grant_id === null) {
          checks.realm = "foreign_realm";
          return decide(mode, "E_REALM_DENIED", "sender_realm_not_local", checks, audit);
        }
        checks.realm = "cross_realm_grant_required";
        return decide(mode, "E_REALM_DENIED", "grant_unchecked", checks, audit);
      }
      if (grant.allowed !== true) {
        checks.realm = "cross_realm_grant_denied";
        const code = typeof grant.code === "string" ? grant.code : "E_REALM_DENIED";
        const reason = typeof grant.reason === "string" ? grant.reason : "grant_denied";
        return decide(mode, code, reason, checks, audit);
      }
      checks.realm = "cross_realm_granted";
      return decide(mode, null, null, checks, audit);
    }
    // Outbound (send): only this realm may sign messages it sends.
    if (from.realm !== localRealm) {
      checks.realm = "foreign_realm";
      return decide(mode, "E_REALM_DENIED", "sender_realm_not_local", checks, audit);
    }
    // The grant is resolved by the caller from the local grant store
    // (registry.checkGrant) and passed as a decision; the evaluator never trusts
    // `grant_id` on its own.
    const grant = isObject(context.grant) ? context.grant : null;
    if (grant === null) {
      checks.realm = "cross_realm_grant_required";
      return decide(
        mode,
        "E_REALM_DENIED",
        policy.grant_id === null ? "grant_missing" : "grant_unchecked",
        checks,
        audit
      );
    }
    if (grant.allowed !== true) {
      checks.realm = "cross_realm_grant_denied";
      const code = typeof grant.code === "string" ? grant.code : "E_REALM_DENIED";
      const reason = typeof grant.reason === "string" ? grant.reason : "grant_denied";
      return decide(mode, code, reason, checks, audit);
    }
    checks.realm = "cross_realm_granted";
    return decide(mode, null, null, checks, audit);
  }
  if (from.realm !== localRealm) {
    checks.realm = "foreign_realm";
    return decide(mode, "E_REALM_DENIED", "sender_realm_not_local", checks, audit);
  }
  checks.realm = "same_realm";

  const registry = context.registry;
  if (!isObject(registry) || registry.available !== true) {
    // Fail-closed (O7): no role decision may be fabricated from a missing view.
    checks.registry = "unavailable";
    return decide(mode, "E_UNAVAILABLE", "registry_unavailable", checks, audit, {
      hard: true,
      retryable: true,
    });
  }
  checks.registry = "available";
  if (!isSafeInteger(registry.registry_epoch) || registry.registry_epoch < 1) {
    checks.registry = "epoch_missing";
    return decide(mode, "E_UNAVAILABLE", "registry_epoch_missing", checks, audit, {
      hard: true,
      retryable: true,
    });
  }

  const roles = isObject(registry.roles) ? registry.roles : {};
  const record = hasOwn(roles, policy.role) ? roles[policy.role] : null;
  // Unknown role and wrong holder deliberately share one code, one reason and
  // one check value so role probing cannot distinguish "does not exist" from
  // "not yours".
  if (!isObject(record) || record.holder !== from.id) {
    checks.role = "not_bound";
    return decide(mode, "E_ROLE_FORBIDDEN", "role_not_bound", checks, audit);
  }
  checks.role = "ok";

  if (!isSafeInteger(record.role_epoch) || record.role_epoch !== policy.role_epoch) {
    checks.epoch = "role_epoch_stale";
    return decide(mode, "E_FENCE_STALE", "role_epoch_stale", checks, audit);
  }
  if (registry.registry_epoch !== policy.registry_epoch) {
    checks.epoch = "registry_epoch_stale";
    return decide(mode, "E_FENCE_STALE", "registry_epoch_stale", checks, audit);
  }
  checks.epoch = "ok";

  // Lease acquisition/TTL bookkeeping is deferred; when the caller's registry
  // view exposes a bound lease/expiry, enforce that binding (fail-closed).
  if (record.lease_id !== undefined && record.lease_id !== policy.lease_id) {
    checks.lease = "lease_mismatch";
    return decide(mode, "E_LEASE_EXPIRED", "lease_mismatch", checks, audit);
  }
  if (record.lease_expires_at !== undefined) {
    const expiry = Date.parse(record.lease_expires_at);
    const nowMs = context.now === undefined ? Date.now() : Date.parse(context.now);
    if (!Number.isFinite(expiry) || !Number.isFinite(nowMs) || nowMs >= expiry) {
      checks.lease = "lease_expired";
      return decide(mode, "E_LEASE_EXPIRED", "lease_expired", checks, audit);
    }
  }
  checks.lease = "ok";

  const topic = typeof envelope.topic === "string" ? envelope.topic : "";
  if (!isValidTopic(topic)) {
    checks.topic = "invalid";
    return decide(mode, "E_POLICY", "invalid_topic", checks, audit);
  }
  const roleTopics = Array.isArray(record.topics) ? record.topics : [];
  if (roleTopics.some((item) => !isValidTopic(item))) {
    checks.topic = "registry_scope_invalid";
    return decide(mode, "E_POLICY", "registry_scope_invalid", checks, audit, { hard: true });
  }
  const effective = policy.topic_scope === null ? roleTopics : roleTopics.filter((item) => policy.topic_scope.includes(item));
  if (!effective.includes(topic)) {
    // Same code/reason for "not registered" and "not in scope", and no topic in
    // the detail, so the response cannot be used to enumerate topics.
    checks.topic = "denied";
    return decide(mode, "E_ROLE_FORBIDDEN", "topic_scope_denied", checks, audit);
  }
  checks.topic = "ok";

  // Delivery-time recheck of revocation (the caller runs the same evaluator at
  // accept and deliver; revoke is sticky in the caller's view).
  if (record.revoked === true) {
    return decide(mode, "E_POLICY", "role_revoked", checks, audit);
  }

  return decide(mode, null, null, checks, audit);
}
