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

export const POLICY_VERSION = 1;
export const POLICY_CAPABILITY = "policy/1";
export const POLICY_MODES = ["off", "observe", "enforce"];

export function policyInfo() {
  return {
    v: POLICY_VERSION,
    capability: POLICY_CAPABILITY,
    modes: POLICY_MODES,
    default_mode: "observe",
    grant: "NOT_IMPLEMENTED",
    lease: "CALLER_PROVIDED_VIEW",
    registry: "CALLER_PROVIDED_VIEW",
    note: "policy/1 observe/additive slice; no grant or lease acquisition; R1-R4 always reject",
  };
}
