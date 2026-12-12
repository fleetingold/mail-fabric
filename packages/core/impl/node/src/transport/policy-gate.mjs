// Transport policy gate: the seam where off/observe/enforce actually blocks.
//
// The evaluator (../policy.mjs) is deliberately pure; this module is the only
// place that reads the realm's registry store, resolves a cross-realm grant and
// writes the enforcement audit. It is shared by the accept path (server.mjs) and
// the send path (outbox.mjs) so both directions apply the same order of checks.
//
// Fail-closed rules (docs/policy-design-20261213.md §2.4, O7):
//   - a missing or unreadable registry view is `available: false`, never "allow";
//   - an inbound cross-realm grant is verified against the peer RIK through the
//     confirmed peer-grant store (peer-grants.mjs); without a verifier or a
//     usable grant the envelope stays denied;
//   - an outbound cross-realm grant is our own local record and is resolved with
//     registry.checkGrant (no RIK needed: we are the issuer).

import { checkGrant, loadRegistry, policyView } from "../registry.mjs";
import { evaluatePolicy } from "../policy.mjs";
import { recordDecision } from "../policy-state.mjs";

function registryView(stateDir, nowIso) {
  try {
    const store = loadRegistry(stateDir);
    return { view: policyView(store, { now: nowIso }), store, error: null };
  } catch (err) {
    // No store, corrupt store and IO failure are all "we cannot authorize":
    // they must never read as available.
    return { view: { available: false }, store: null, error: err.message };
  }
}

/**
 * @param {object} opts
 * @param {"off"|"observe"|"enforce"} opts.mode  effective realm mode
 * @param {string} opts.realm                   local realm
 * @param {string} opts.stateDir                registry + audit directory
 * @param {string[]} [opts.requiredCapabilities] pinned capabilities (R3)
 * @param {(envelope: object) => object|null} [opts.inboundGrantVerifier]
 *        verifies an inbound cross-realm grant against the pinned peer RIK
 * @param {() => Date} [opts.now]
 */
export function createPolicyGate({
  mode,
  realm,
  stateDir,
  requiredCapabilities = [],
  inboundGrantVerifier = null,
  now = () => new Date(),
} = {}) {
  if (typeof stateDir !== "string" || stateDir.length === 0) {
    throw new Error("policy gate requires a state directory");
  }
  const pinned = Array.isArray(requiredCapabilities) ? requiredCapabilities.slice() : [];

  function evaluate({ envelope, direction, peerCapabilities = [], peerRealm = null }) {
    const at = now().toISOString();
    const { view, store } = registryView(stateDir, at);
    const from = envelope && typeof envelope.from === "object" && envelope.from !== null ? envelope.from : {};
    const to = envelope && typeof envelope.to === "object" && envelope.to !== null ? envelope.to : {};
    const crossRealm = typeof from.realm === "string" && typeof to.realm === "string" && from.realm !== to.realm;

    let grant = null;
    if (crossRealm && direction === "send") {
      // We are the issuer of outbound grants, so the local store is authoritative.
      const grantId = envelope.policy && typeof envelope.policy === "object" ? envelope.policy.grant_id : null;
      if (typeof grantId === "string" && store !== null) {
        const decision = checkGrant(store, {
          grant_id: grantId,
          to_realm: to.realm,
          to_role: typeof to.id === "string" ? to.id : "",
          topic: typeof envelope.topic === "string" ? envelope.topic : "",
          now: at,
        });
        grant = {
          allowed: decision.allowed === true,
          code: decision.code,
          reason: decision.reason,
        };
      }
    } else if (crossRealm && direction === "receive" && typeof inboundGrantVerifier === "function") {
      // Inbound: the grant belongs to the sending realm and is verified against
      // its pinned RIK. A verifier that returns null means "no grant reference";
      // the evaluator keeps its historical cross-realm default-deny reason.
      const verified = inboundGrantVerifier(envelope);
      if (verified !== null && verified !== undefined) {
        grant = {
          allowed: verified.allowed === true,
          code: verified.code,
          reason: verified.reason,
        };
      }
    } else if (crossRealm && direction === "receive") {
      // No verifier wired: fail closed with an explicit, auditable reason
      // instead of pretending the grant was checked.
      grant = {
        allowed: false,
        code: "E_REALM_DENIED",
        reason: "grant_rik_verifier_missing",
      };
    }

    const result = evaluatePolicy(envelope, {
      mode,
      direction,
      local_realm: realm,
      now: at,
      peer: { capabilities: peerCapabilities, required_capabilities: pinned },
      grant,
      registry: view,
    });

    if (result.decision !== "allow") {
      recordDecision(stateDir, {
        mode,
        decision: result.decision,
        code: result.code,
        reason: result.detail ? result.detail.reason : null,
        direction,
        realm,
        from: typeof from.id === "string" ? from.id : null,
        to: typeof to.id === "string" ? to.id : null,
        topic: typeof envelope.topic === "string" ? envelope.topic : null,
      });
    }
    return result;
  }

  return {
    mode,
    realm,
    pinned: pinned.slice(),
    evaluate,
    registryAvailable() {
      return registryView(stateDir, now().toISOString()).view.available;
    },
  };
}
