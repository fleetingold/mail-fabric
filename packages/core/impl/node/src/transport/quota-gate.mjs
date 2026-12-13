// Transport quota gate: the seam that applies the local quota/rate-limit policy
// (../quota.mjs) to the transport direction.
//
// It is shared by the three transport seams so they all use one extraction and
// one store:
//   - accept path  (server.mjs): after signature/trust admission and before the
//     journal append, so a rate-limited envelope is neither persisted nor
//     delivered;
//   - one-shot send (cli.mjs transport-send): after hello, before the envelope
//     is written to the wire;
//   - outbox deliver (outbox.mjs): the same gate instance, before each wire
//     write, so a retry cannot bypass the local limit.
//
// Dimensions are extracted from the admitted envelope and the negotiated hello:
//   peer      remote side of the direction: from.id on receive, to.id on send
//   realm     from.realm on receive, to.realm on send (hello.realm fallback)
//   role      to.id when to.kind=="role", else envelope.policy.role if present
//   topic     envelope.topic
//   principal envelope issuer: from.id
// A value that is not a valid quota identifier is skipped (the envelope was
// already admitted; a bad identity is not turned into a quota rejection).
//
// Fail-closed rules:
//   - mode `enforce` and missing/corrupt state, config or lock is
//     E_UNAVAILABLE, never "allow";
//   - a rejection is E_RATE_LIMIT with retry_after_ms; it is never dropped
//     silently, the caller gets an explicit decision;
//   - mode `off` is inert and existing v0 behaviour is unchanged.
//
// No wire change: the quota decision travels in the existing §9 error frame
// (retryable + retry_after_ms) or in the sender's local result JSON.

import { checkQuota, QuotaError } from "../quota.mjs";

export const QUOTA_MODES = ["off", "enforce"];

const QUOTA_VALUE_RE = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,255}$/;

function dimensionValue(value) {
  return typeof value === "string" && QUOTA_VALUE_RE.test(value) ? value : null;
}

function objectField(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value) ? value : {};
}

/**
 * Extract the quota request carried by an admitted envelope.
 *
 * @param {object} envelope admitted envelope
 * @param {{direction: "receive"|"send", hello?: object|null}} options
 * @returns {{peer?: string, realm?: string, role?: string, topic?: string, principal?: string,
 *            skipped: string[]}}
 */
export function extractQuotaRequest(envelope, { direction = "receive", hello = null } = {}) {
  const from = objectField(envelope && envelope.from);
  const to = objectField(envelope && envelope.to);
  const policy = objectField(envelope && envelope.policy);
  const helloObject = objectField(hello);
  const skipped = [];
  const request = { skipped: [] };

  const add = (dimension, value) => {
    const candidate = dimensionValue(value);
    if (candidate === null) {
      if (value !== null && value !== undefined && value !== "") skipped.push(dimension);
      return;
    }
    request[dimension] = candidate;
  };

  const remote = direction === "send" ? to : from;
  add("peer", remote.id);
  add("realm", remote.realm ?? helloObject.realm);
  if (to.kind === "role") add("role", to.id);
  else add("role", policy.role);
  add("topic", envelope && envelope.topic);
  add("principal", from.id);
  request.skipped = skipped;
  return request;
}

function allowed(reason, extra = {}) {
  return {
    ok: true,
    allowed: true,
    decision: "allow",
    code: null,
    reason,
    retryable: false,
    retry_after_ms: 0,
    dimension: null,
    rule_id: null,
    request: null,
    ...extra,
  };
}

function denied(code, reason, retryAfterMs, extra = {}) {
  const retryable = code === "E_RATE_LIMIT" || code === "E_UNAVAILABLE" || code === "E_INTERNAL";
  return {
    ok: true,
    allowed: false,
    decision: "reject",
    code,
    reason,
    retryable,
    retry_after_ms: retryable ? retryAfterMs : null,
    dimension: null,
    rule_id: null,
    request: null,
    ...extra,
  };
}

/**
 * @param {object} opts
 * @param {"off"|"enforce"} opts.mode
 * @param {string} [opts.stateDir] quota state directory (quota.json/config)
 * @param {string} [opts.realm] local realm (metadata only)
 * @param {number} [opts.lockTimeoutMs]
 * @param {number} [opts.lockStaleMs]
 * @param {() => Date} [opts.now]
 */
export function createQuotaGate({
  mode = "off",
  stateDir = null,
  realm = null,
  lockTimeoutMs,
  lockStaleMs,
  now = () => new Date(),
} = {}) {
  if (!QUOTA_MODES.includes(mode)) {
    throw new Error(`quota mode must be ${QUOTA_MODES.join(" or ")}`);
  }
  if (mode !== "off" && (typeof stateDir !== "string" || stateDir.length === 0)) {
    throw new Error("quota mode enforce requires a quota state directory");
  }

  function evaluate({ envelope, direction = "receive", hello = null } = {}) {
    if (mode === "off") return allowed("quota_off", { mode });
    const request = extractQuotaRequest(envelope, { direction, hello });
    const values = {};
    for (const dimension of ["peer", "realm", "role", "topic", "principal"]) {
      if (request[dimension] !== undefined) values[dimension] = request[dimension];
    }
    if (Object.keys(values).length === 0) {
      // Nothing addressable to limit; do not invent a global bucket.
      return allowed("no_dimensions", { mode, request });
    }
    let result;
    try {
      result = checkQuota(stateDir, values, {
        now: now().toISOString(),
        lockTimeoutMs,
        lockStaleMs,
      });
    } catch (err) {
      if (err instanceof QuotaError) {
        const code = err.code === "E_POLICY" ? "E_POLICY" : "E_UNAVAILABLE";
        const hint = Number.isSafeInteger(err.detail?.retry_after_ms) ? err.detail.retry_after_ms : 1000;
        return denied(code, err.reason ?? "quota_store_unavailable", hint, {
          mode,
          request,
          message: err.message,
        });
      }
      return denied("E_UNAVAILABLE", "quota_store_unavailable", 1000, {
        mode,
        request,
        message: err?.message ?? String(err),
      });
    }
    if (result.allowed) {
      return allowed("allow", { mode, request, counted: result.counted, now: result.now });
    }
    return denied("E_RATE_LIMIT", result.reason ?? "rate_limit_exceeded", result.retry_after_ms, {
      mode,
      request,
      dimension: result.dimension,
      rule_id: result.rule_id,
      key: result.key,
      limit: result.limit,
      burst: result.burst,
      window_ms: result.window_ms,
      denied_dimensions: result.denied_dimensions,
      now: result.now,
    });
  }

  return { mode, realm, stateDir, evaluate, extract: extractQuotaRequest };
}

export function quotaDecisionMessage(decision) {
  if (decision.code === "E_RATE_LIMIT") {
    return `rate limited: ${decision.reason ?? "rate_limit_exceeded"}`;
  }
  if (decision.code === "E_UNAVAILABLE") {
    return `quota unavailable: ${decision.reason ?? "quota_store_unavailable"}`;
  }
  if (decision.code === "E_POLICY") {
    return `quota config invalid: ${decision.reason ?? "quota_config_invalid"}`;
  }
  return `quota rejected: ${decision.code}`;
}
