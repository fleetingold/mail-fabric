// Transport policy gate: the seam where off/observe/enforce actually blocks.
//
// Mirrors node/src/transport/policy-gate.mjs. The evaluator in policy.go is pure;
// this file is the only place in the package that reads the realm registry store,
// resolves a cross-realm grant and writes the enforcement audit.
//
// Fail-closed rules (docs/policy-design-20261213.md §2.4, O7):
//   - a missing or unreadable registry view is available=false, never "allow";
//   - an inbound cross-realm grant is verified against the peer RIK by the
//     caller-supplied InboundGrant verifier (transport/peer_grants.go); without
//     one, or when verification fails, the envelope stays denied;
//   - an outbound cross-realm grant is our own local record and is resolved with
//     registry.CheckGrant (no RIK needed: we are the issuer).
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"

	"mailfabric.local/impl-go/internal/registry"
)

// InboundGrantVerifier verifies an inbound cross-realm grant against the peer
// RIK and returns {allowed, code?, reason?}. A nil result means "no grant
// reference"; a nil verifier is fail-closed.
type InboundGrantVerifier func(envelope map[string]any, now string) (map[string]any, error)

// GateOptions configures a Gate.
type GateOptions struct {
	Mode                 string
	Realm                string
	StateDir             string
	RequiredCapabilities []string
	Now                  func() time.Time
	InboundGrant         InboundGrantVerifier
}

// Gate evaluates envelopes for one realm at one mode.
type Gate struct {
	mode         string
	realm        string
	dir          string
	pinned       []string
	now          func() time.Time
	inboundGrant InboundGrantVerifier
}

// NewGate validates the options and builds a gate.
func NewGate(opts GateOptions) (*Gate, error) {
	if !ValidMode(opts.Mode) {
		return nil, newStateError("E_PROTO", "invalid_policy_mode", "mode must be off, observe or enforce")
	}
	if opts.StateDir == "" {
		return nil, newStateError("E_PROTO", "policy_state_dir_missing", "policy gate requires a state directory")
	}
	if !stateRealmRE.MatchString(opts.Realm) {
		return nil, newStateError("E_PROTO", "invalid_realm", "realm is invalid")
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Gate{
		mode:         opts.Mode,
		realm:        opts.Realm,
		dir:          opts.StateDir,
		pinned:       append([]string{}, opts.RequiredCapabilities...),
		now:          now,
		inboundGrant: opts.InboundGrant,
	}, nil
}

// Mode reports the gate's mode.
func (g *Gate) Mode() string { return g.mode }

// Realm reports the gate's realm.
func (g *Gate) Realm() string { return g.realm }

func (g *Gate) registryView(at string) (map[string]any, *registry.Store) {
	store, err := registry.Load(g.dir)
	if err != nil || store == nil {
		return map[string]any{"available": false}, nil
	}
	view, viewErr := registry.PolicyView(store, at)
	if viewErr != nil || view == nil {
		return map[string]any{"available": false}, nil
	}
	return view, store
}

// EvaluateRaw decodes one wire envelope with UseNumber (JSON policy epochs are
// integers on the wire; the default float64 decode would make every policy block
// look malformed) and evaluates it.
func (g *Gate) EvaluateRaw(envelope json.RawMessage, direction string, peerCapabilities []string) (map[string]any, error) {
	decoder := json.NewDecoder(bytes.NewReader(envelope))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil || object == nil {
		return nil, newStateError("E_PROTO", "envelope_not_object", "envelope must be a JSON object")
	}
	return g.Evaluate(object, direction, peerCapabilities)
}

// Evaluate runs the policy layer for one envelope and writes the audit record.
// direction is "receive" or "send".
func (g *Gate) Evaluate(envelope map[string]any, direction string, peerCapabilities []string) (map[string]any, error) {
	at := g.now().UTC().Format("2006-01-02T15:04:05.000Z")
	// `off` is inert: the evaluator never consults the registry on the off path,
	// so do not read (and potentially fail on) it here either.
	var view map[string]any
	var store *registry.Store
	if g.mode == "off" {
		view = map[string]any{"available": false}
	} else {
		view, store = g.registryView(at)
	}

	from, _ := envelope["from"].(map[string]any)
	to, _ := envelope["to"].(map[string]any)
	fromRealm, _ := from["realm"].(string)
	toRealm, _ := to["realm"].(string)
	crossRealm := fromRealm != "" && toRealm != "" && fromRealm != toRealm

	var grant map[string]any
	switch {
	case crossRealm && direction == "send":
		// We issue outbound grants, so the local store is authoritative.
		if policyRaw, ok := envelope["policy"].(map[string]any); ok && store != nil {
			if grantID, ok := policyRaw["grant_id"].(string); ok && grantID != "" {
				toRole, _ := to["id"].(string)
				topic, _ := envelope["topic"].(string)
				decision, err := registry.CheckGrant(store, grantID, toRealm, toRole, topic, at)
				if err != nil {
					// A malformed grant reference is a control-plane failure, not
					// a wire denial: the caller turns it into E_INTERNAL, matching
					// the JS gate (checkGrant throws).
					return nil, err
				}
				grant = map[string]any{
					"allowed": decision.Allowed,
					"code":    decision.Code,
					"reason":  decision.Reason,
				}
			}
		}
	case crossRealm && direction == "receive":
		// Inbound: the grant belongs to the sending realm and is verified
		// against its pinned RIK. A nil verifier or a verifier error is
		// fail-closed; it never degrades into an allow.
		if g.inboundGrant == nil {
			grant = map[string]any{
				"allowed": false,
				"code":    "E_REALM_DENIED",
				"reason":  "grant_rik_verifier_missing",
			}
			break
		}
		verified, err := g.inboundGrant(envelope, at)
		if err != nil {
			return nil, err
		}
		grant = verified
	}

	context := map[string]any{
		"mode":        g.mode,
		"direction":   direction,
		"local_realm": g.realm,
		"now":         at,
		"peer": map[string]any{
			"capabilities":          stringSliceToAny(peerCapabilities),
			"required_capabilities": stringSliceToAny(g.pinned),
		},
		"registry": view,
	}
	if grant != nil {
		context["grant"] = grant
	}

	result, err := evaluate(envelope, context)
	if err != nil {
		return nil, err
	}
	decision, ok := result.(map[string]any)
	if !ok {
		return nil, newStateError("E_INTERNAL", "policy_decision_shape", "policy evaluator returned a non-object decision")
	}
	if decision["decision"] != "allow" {
		reason := ""
		if detail, ok := decision["detail"].(map[string]any); ok {
			reason, _ = detail["reason"].(string)
		}
		record := map[string]any{
			"mode":      g.mode,
			"decision":  decision["decision"],
			"code":      decision["code"],
			"reason":    reason,
			"direction": direction,
			"realm":     g.realm,
			"from":      from["id"],
			"to":        to["id"],
			"topic":     envelope["topic"],
		}
		if auditErr := RecordDecision(g.dir, record); auditErr != nil {
			return nil, auditErr
		}
	}
	return decision, nil
}

func stringSliceToAny(values []string) []any {
	out := make([]any, 0, len(values))
	for _, value := range values {
		out = append(out, value)
	}
	return out
}

// Describe renders a short human label used by the ready line and tests.
func (g *Gate) Describe() string {
	return fmt.Sprintf("policy gate realm=%s mode=%s", g.realm, g.mode)
}
