// Package policy implements the policy/1 observe/additive layer for the P2
// test slice. It is not part of the frozen mf/0 wire spec and never reads
// mailbox, role, credential or production state. Grant/lease acquisition is
// deferred (O9); the evaluator is a pure function over a caller-supplied realm
// view, so this package does not implement a registry either.
package policy

// Version is the only policy semantics version this slice understands.
const Version = 1

// Capability is the capability name that gates the policy field.
const Capability = "policy/1"

// Info is the l2.policy.info result.
func Info() map[string]any {
	return map[string]any{
		"v":            Version,
		"capability":   Capability,
		"modes":        []string{"off", "observe", "enforce"},
		"default_mode": "observe",
		"grant":        "NOT_IMPLEMENTED",
		"lease":        "CALLER_PROVIDED_VIEW",
		"registry":     "CALLER_PROVIDED_VIEW",
		"note":         "policy/1 observe/additive slice; no grant or lease acquisition; R1-R4 always reject",
	}
}
