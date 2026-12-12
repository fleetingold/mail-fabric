// Persisted policy mode + enforcement audit (O10: realm authority + audit).
//
// The off/observe/enforce switch is a realm-level decision, not a per-connection
// flag: a peer that reconnects must not be able to talk its way into observe, and
// a restart must not silently fall back to the permissive mode. The mode is
// therefore persisted next to the registry and every transition is appended to
// the same file's audit trail.
//
// Authority model: the caller must name the local realm *and* present the realm
// authority actor. "Realm authority" here is the RIK key id pinned for that realm
// in the trust store (docs/policy-design-20261213.md O10), which is the same key
// that signs SAK certificates. This is an operator/control-plane check; it does
// not verify a signature over the switch request itself, so the caller is
// assumed to be an authenticated local control channel (see the slice doc for the
// limit). Every accepted switch is audited with actor, from, to and revision.

import fs from "node:fs";
import path from "node:path";

import { DEFAULT_POLICY_MODE, POLICY_MODES } from "./policy.mjs";

export const POLICY_MODE_FORMAT = "mf-policy-mode/1";
export const POLICY_MODE_FILE = "policy-mode.json";
export const POLICY_AUDIT_FILE = "policy-audit.jsonl";
export const MAX_POLICY_AUDIT = 10_000;

const REALM_RE = /^[a-z][a-z0-9-]{2,31}$/;

export class PolicyStateError extends Error {
  constructor(code, reason, message) {
    super(message || reason);
    this.name = "PolicyStateError";
    this.code = code;
    this.reason = reason;
  }
}

export function policyModePath(stateDir) {
  return path.join(stateDir, POLICY_MODE_FILE);
}

export function policyAuditPath(stateDir) {
  return path.join(stateDir, POLICY_AUDIT_FILE);
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function atomicWriteJson(file, value) {
  const dir = path.dirname(file);
  const tmp = path.join(dir, `.${path.basename(file)}.${process.pid}.${Date.now()}.tmp`);
  fs.mkdirSync(dir, { recursive: true });
  const handle = fs.openSync(tmp, "w");
  try {
    fs.writeFileSync(handle, `${JSON.stringify(value, null, 2)}\n`);
    fs.fsyncSync(handle);
  } finally {
    fs.closeSync(handle);
  }
  fs.renameSync(tmp, file);
}

function validateMode(mode) {
  if (typeof mode !== "string" || !POLICY_MODES.includes(mode)) {
    throw new PolicyStateError("E_PROTO", "invalid_policy_mode", "mode must be off, observe or enforce");
  }
  return mode;
}

function validateRealm(realm) {
  if (typeof realm !== "string" || !REALM_RE.test(realm)) {
    throw new PolicyStateError("E_PROTO", "invalid_realm", "realm is invalid");
  }
  return realm;
}

/**
 * Load the persisted policy mode.
 *
 * A missing file is not an error: it means "no switch has ever been applied" and
 * the caller's configured default is used. A present-but-unreadable file is an
 * error, because silently falling back to a default would be a downgrade.
 *
 * @returns {{ available: boolean, mode: string, realm: string|null,
 *   revision: number, actor: string|null, updated_at: string|null, persisted: boolean }}
 */
export function loadPolicyMode(stateDir, { fallback = DEFAULT_POLICY_MODE } = {}) {
  validateMode(fallback);
  const file = policyModePath(stateDir);
  if (!fs.existsSync(file)) {
    return {
      available: true,
      mode: fallback,
      realm: null,
      revision: 0,
      actor: null,
      updated_at: null,
      persisted: false,
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (err) {
    throw new PolicyStateError("E_POLICY", "policy_mode_corrupt", `policy mode file is unreadable: ${err.message}`);
  }
  if (!isObject(parsed) || parsed.format !== POLICY_MODE_FORMAT) {
    throw new PolicyStateError("E_POLICY", "policy_mode_corrupt", "policy mode file has an unknown format");
  }
  validateMode(parsed.mode);
  return {
    available: true,
    mode: parsed.mode,
    realm: typeof parsed.realm === "string" ? parsed.realm : null,
    revision: Number.isSafeInteger(parsed.revision) ? parsed.revision : 0,
    actor: typeof parsed.actor === "string" ? parsed.actor : null,
    updated_at: typeof parsed.updated_at === "string" ? parsed.updated_at : null,
    persisted: true,
  };
}

/**
 * Switch the realm-level policy mode.
 *
 * @param {string} stateDir
 * @param {object} opts
 * @param {string} opts.realm      local realm being switched
 * @param {string} opts.mode       off | observe | enforce
 * @param {string} opts.actor      realm authority actor (RIK key id)
 * @param {string} [opts.now]      ISO timestamp
 * @param {string} [opts.localRealm] realm this broker serves (defaults to realm)
 * @param {string|null} [opts.rikKeyId] trusted RIK key id for `realm`
 * @param {boolean} [opts.apply]   preview when false (default), persist when true
 */
export function setPolicyMode(
  stateDir,
  {
    realm,
    mode,
    actor,
    now = new Date().toISOString(),
    localRealm = null,
    rikKeyId = null,
    currentMode = null,
    apply = false,
  } = {}
) {
  validateRealm(realm);
  validateMode(mode);
  if (typeof actor !== "string" || actor.length === 0 || actor.length > 128) {
    throw new PolicyStateError("E_POLICY", "mode_switch_actor_missing", "an actor is required to switch the policy mode");
  }
  const servedRealm = localRealm === null ? realm : validateRealm(localRealm);
  if (realm !== servedRealm) {
    // A realm switch must be applied where the realm is authoritative.
    throw new PolicyStateError(
      "E_REALM_DENIED",
      "mode_switch_foreign_realm",
      "only the local realm authority can switch the policy mode"
    );
  }
  if (typeof rikKeyId !== "string" || rikKeyId.length === 0) {
    // Without a pinned RIK there is no authority to check against; refuse rather
    // than accept an unaudited switch.
    throw new PolicyStateError(
      "E_POLICY",
      "mode_switch_authority_unknown",
      "no realm authority key is pinned for this realm"
    );
  }
  if (actor !== rikKeyId) {
    throw new PolicyStateError(
      "E_POLICY",
      "mode_switch_not_authorized",
      "the actor is not the realm authority for this realm"
    );
  }

  const current = loadPolicyMode(stateDir, {
    fallback: currentMode === null ? DEFAULT_POLICY_MODE : currentMode,
  });
  const from = current.mode;
  const revision = current.revision + 1;
  const at = new Date(now).toISOString();
  const record = {
    format: POLICY_MODE_FORMAT,
    realm,
    mode,
    revision,
    updated_at: at,
    actor,
  };
  const auditEntry = {
    seq: revision,
    at,
    op: "policy.set-mode",
    realm,
    actor,
    from,
    to: mode,
  };
  if (apply) {
    atomicWriteJson(policyModePath(stateDir), record);
    appendAudit(stateDir, auditEntry);
  }
  return {
    ok: true,
    op: "policy.set-mode",
    applied: apply,
    realm,
    actor,
    from,
    to: mode,
    changed: from !== mode,
    revision,
    audit: auditEntry,
  };
}

export function appendAudit(stateDir, entry) {
  const file = policyAuditPath(stateDir);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.appendFileSync(file, `${JSON.stringify(entry)}\n`);
  return entry;
}

/**
 * Record one policy decision. Only non-allow decisions are recorded, so the log
 * is an enforcement trail rather than a request log.
 */
export function recordDecision(stateDir, { mode, decision, code, reason, direction, realm, from, to, topic }) {
  if (decision === "allow") return null;
  const entry = {
    at: new Date().toISOString(),
    op: "policy.decision",
    mode,
    decision,
    code: code ?? null,
    reason: reason ?? null,
    direction: direction ?? null,
    realm: realm ?? null,
    from: from ?? null,
    to: to ?? null,
    topic: topic ?? null,
  };
  return appendAudit(stateDir, entry);
}

export function readAudit(stateDir, { limit = 100 } = {}) {
  const file = policyAuditPath(stateDir);
  if (!fs.existsSync(file)) return [];
  const lines = fs
    .readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => line.trim() !== "");
  const entries = [];
  for (const line of lines) {
    try {
      entries.push(JSON.parse(line));
    } catch {
      // A torn final line from a crash is skipped; earlier decisions stay valid.
    }
  }
  const capped = Number.isSafeInteger(limit) && limit >= 0 ? entries.slice(-limit) : entries;
  return capped;
}

export { MAX_POLICY_AUDIT as MAX_AUDIT };
