package policy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

const (
	testLease      = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testLeaseOther = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71"
	testGrant      = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testSender     = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testOtherID    = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99"
	testNow        = "2026-12-13T04:00:00.000Z"
)

func TestInfo(t *testing.T) {
	info := Info()
	if info["v"] != Version || info["capability"] != Capability {
		t.Fatalf("unexpected info: %#v", info)
	}
	if info["enforce"] != "IMPLEMENTED" || info["grant"] != "INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND" ||
		info["grant_rik_signature"] != "IMPLEMENTED" {
		t.Fatalf("feature status not reported honestly: %#v", info)
	}
	modes, ok := info["modes"].([]string)
	if !ok || !reflect.DeepEqual(modes, []string{"off", "observe", "enforce"}) {
		t.Fatalf("modes = %#v", info["modes"])
	}
}

func baseEnvelope() map[string]any {
	return map[string]any{
		"v":          0,
		"id":         "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
		"issued_at":  testNow,
		"expires_at": "2026-12-20T04:00:00.000Z",
		"from": map[string]any{
			"realm": "win-a", "kind": "session", "id": testSender, "key_id": "key-a",
		},
		"to":        map[string]any{"realm": "win-a", "kind": "role", "id": "main"},
		"topic":     "task",
		"body":      "anchor: docs/plan/x.md",
		"body_type": "text/markdown",
		"seq":       1,
		"nonce":     "AAAAAAAAAAAAAAAAAAAAAA",
	}
}

func basePolicy() map[string]any {
	return map[string]any{
		"v":              1,
		"role":           "main",
		"lease_id":       testLease,
		"role_epoch":     7,
		"registry_epoch": 12,
		"topic_scope":    []string{"task", "info"},
		"grant_id":       nil,
	}
}

func baseRole() map[string]any {
	return map[string]any{
		"holder":           testSender,
		"role_epoch":       7,
		"lease_id":         testLease,
		"lease_expires_at": "2026-12-13T04:01:00.000Z",
		"topics":           []string{"task", "info"},
	}
}

func baseContext() map[string]any {
	return map[string]any{
		"mode":        "observe",
		"direction":   "receive",
		"local_realm": "win-a",
		"now":         testNow,
		"peer": map[string]any{
			"capabilities":          []string{"policy/1"},
			"required_capabilities": []string{},
		},
		"registry": map[string]any{
			"available":      true,
			"registry_epoch": 12,
			"roles":          map[string]any{"main": baseRole()},
		},
	}
}

func withPolicy(envelope map[string]any, overrides map[string]any) map[string]any {
	value := basePolicy()
	for key, item := range overrides {
		value[key] = item
	}
	envelope["policy"] = value
	return envelope
}

func evaluateJSON(t *testing.T, envelope, context map[string]any) map[string]any {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"envelope": envelope, "context": context})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	result, err := Evaluate(payload)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	object, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("result is not an object: %T", result)
	}
	return object
}

func code(result map[string]any) string {
	text, _ := result["code"].(string)
	return text
}

func reason(result map[string]any) string {
	detail, _ := result["detail"].(map[string]any)
	text, _ := detail["reason"].(string)
	return text
}

func TestValidPolicyObserve(t *testing.T) {
	result := evaluateJSON(t, withPolicy(baseEnvelope(), nil), baseContext())
	if result["allowed"] != true || result["decision"] != "allow" || result["code"] != nil {
		t.Fatalf("unexpected result: %#v", result)
	}
	checks := result["checks"].(map[string]any)
	for key, want := range map[string]any{
		"policy_present": true, "version": "v1", "capability": "ok",
		"role": "ok", "epoch": "ok", "lease": "ok", "topic": "ok",
		"realm": "same_realm", "registry": "available",
	} {
		if checks[key] != want {
			t.Fatalf("checks[%s] = %v, want %v", key, checks[key], want)
		}
	}
}

func TestMissingPolicyObserve(t *testing.T) {
	observed := evaluateJSON(t, baseEnvelope(), baseContext())
	if observed["allowed"] != true || observed["decision"] != "would-deny" || code(observed) != "E_ROLE_FORBIDDEN" {
		t.Fatalf("unexpected observe result: %#v", observed)
	}
	if reason(observed) != "role_policy_missing" {
		t.Fatalf("reason = %q", reason(observed))
	}
}

func TestEnforceModeDeniesAuthorizationFailures(t *testing.T) {
	// The same forged-role input in three modes: off allows, observe records,
	// enforce blocks.
	forged := withPolicy(baseEnvelope(), map[string]any{})
	forged["from"] = map[string]any{
		"realm":  "win-a",
		"kind":   "session",
		"id":     testOtherID,
		"key_id": "key-a",
	}

	offContext := baseContext()
	offContext["mode"] = "off"
	off := evaluateJSON(t, forged, offContext)
	if off["allowed"] != true || off["decision"] != "allow" || code(off) != "" {
		t.Fatalf("off must allow: %#v", off)
	}

	observeContext := baseContext()
	observeContext["mode"] = "observe"
	observed := evaluateJSON(t, forged, observeContext)
	if observed["allowed"] != true || observed["decision"] != "would-deny" {
		t.Fatalf("observe must only record: %#v", observed)
	}

	enforceContext := baseContext()
	enforceContext["mode"] = "enforce"
	enforced := evaluateJSON(t, forged, enforceContext)
	if enforced["allowed"] != false || enforced["decision"] != "deny" || code(enforced) != "E_ROLE_FORBIDDEN" {
		t.Fatalf("enforce must deny: %#v", enforced)
	}
	if reason(enforced) != "role_not_bound" {
		t.Fatalf("reason = %v", reason(enforced))
	}
}

func TestEnforceKeepsHardGatesHard(t *testing.T) {
	context := baseContext()
	context["mode"] = "enforce"
	context["peer"] = map[string]any{"capabilities": []any{}}
	decision := evaluateJSON(t, withPolicy(baseEnvelope(), map[string]any{}), context)
	if decision["allowed"] != false || code(decision) != "E_UNSUPPORTED" {
		t.Fatalf("R2 must stay hard in enforce: %#v", decision)
	}
	if reason(decision) != "peer_capability_missing" {
		t.Fatalf("reason = %v", reason(decision))
	}
}

func TestUnknownModeIsProto(t *testing.T) {
	context := baseContext()
	context["mode"] = "block"
	payload, err := json.Marshal(map[string]any{"envelope": baseEnvelope(), "context": context})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	_, err = Evaluate(payload)
	var input *InputError
	if !errorsAs(err, &input) || input.Code != "E_PROTO" {
		t.Fatalf("expected E_PROTO InputError, got %v", err)
	}
}

func TestUnknownPolicyVersionFailsClosed(t *testing.T) {
	missingVersion := baseEnvelope()
	missingVersion["policy"] = map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": 7, "registry_epoch": 12,
	}
	for name, raw := range map[string]map[string]any{
		"v2":      withPolicy(baseEnvelope(), map[string]any{"v": 2}),
		"missing": missingVersion,
		"string":  withPolicy(baseEnvelope(), map[string]any{"v": "1"}),
	} {
		result := evaluateJSON(t, raw, baseContext())
		if result["allowed"] != false || result["decision"] != "deny" || code(result) != "E_UNSUPPORTED" {
			t.Fatalf("%s: unexpected result: %#v", name, result)
		}
	}
}

func TestMalformedPolicyV1IsEPolicy(t *testing.T) {
	nullPolicy := baseEnvelope()
	nullPolicy["policy"] = nil
	cases := map[string]map[string]any{
		"null":        nullPolicy,
		"role":        withPolicy(baseEnvelope(), map[string]any{"role": "Main"}),
		"lease":       withPolicy(baseEnvelope(), map[string]any{"lease_id": "lease-nope"}),
		"role_epoch":  withPolicy(baseEnvelope(), map[string]any{"role_epoch": 0}),
		"registry_ep": withPolicy(baseEnvelope(), map[string]any{"registry_epoch": 1.5}),
		"unknown_key": withPolicy(baseEnvelope(), map[string]any{"extra": true}),
	}
	for name, envelope := range cases {
		result := evaluateJSON(t, envelope, baseContext())
		if result["allowed"] != false || code(result) != "E_POLICY" {
			t.Fatalf("%s: unexpected result: %#v", name, result)
		}
	}
}

func TestCapabilityGates(t *testing.T) {
	r2 := baseContext()
	r2["peer"] = map[string]any{"capabilities": []string{}, "required_capabilities": []string{}}
	result := evaluateJSON(t, withPolicy(baseEnvelope(), nil), r2)
	if result["allowed"] != false || code(result) != "E_UNSUPPORTED" || reason(result) != "peer_capability_missing" {
		t.Fatalf("R2: %#v", result)
	}

	r3 := baseContext()
	r3["peer"] = map[string]any{"capabilities": []string{}, "required_capabilities": []string{"policy/1"}}
	result = evaluateJSON(t, baseEnvelope(), r3)
	if result["allowed"] != false || code(result) != "E_POLICY" || reason(result) != "peer_pinned_capability_missing" {
		t.Fatalf("R3: %#v", result)
	}

	r4 := baseContext()
	r4["direction"] = "send"
	r4["peer"] = map[string]any{"capabilities": []string{}, "required_capabilities": []string{}}
	result = evaluateJSON(t, baseEnvelope(), r4)
	if result["allowed"] != false || code(result) != "E_UNSUPPORTED" || reason(result) != "send_target_capability_missing" {
		t.Fatalf("R4: %#v", result)
	}
}

func TestForgedRoleIsIndistinguishableFromUnknownRole(t *testing.T) {
	mismatched := baseContext()
	mismatched["registry"] = map[string]any{
		"available": true, "registry_epoch": 12,
		"roles": map[string]any{"main": map[string]any{
			"holder": testOtherID, "role_epoch": 7, "lease_id": testLease,
			"lease_expires_at": "2026-12-13T04:01:00.000Z", "topics": []string{"task", "info"},
		}},
	}
	unknown := baseContext()
	unknownEnvelope := withPolicy(baseEnvelope(), map[string]any{"role": "split"})
	left := evaluateJSON(t, withPolicy(baseEnvelope(), nil), mismatched)
	right := evaluateJSON(t, unknownEnvelope, unknown)
	if left["allowed"] != true || code(left) != "E_ROLE_FORBIDDEN" || reason(left) != "role_not_bound" {
		t.Fatalf("unexpected forged-role result: %#v", left)
	}
	if !reflect.DeepEqual(left, right) {
		t.Fatalf("role responses differ:\nleft=%#v\nright=%#v", left, right)
	}
}

func TestEpochAndLeaseFailures(t *testing.T) {
	roleEpoch := evaluateJSON(t, withPolicy(baseEnvelope(), map[string]any{"role_epoch": 8}), baseContext())
	if code(roleEpoch) != "E_FENCE_STALE" || reason(roleEpoch) != "role_epoch_stale" {
		t.Fatalf("role epoch: %#v", roleEpoch)
	}
	registryEpoch := evaluateJSON(t, withPolicy(baseEnvelope(), map[string]any{"registry_epoch": 11}), baseContext())
	if code(registryEpoch) != "E_FENCE_STALE" || reason(registryEpoch) != "registry_epoch_stale" {
		t.Fatalf("registry epoch: %#v", registryEpoch)
	}
	leaseMismatch := evaluateJSON(t, withPolicy(baseEnvelope(), map[string]any{"lease_id": testLeaseOther}), baseContext())
	if code(leaseMismatch) != "E_LEASE_EXPIRED" || reason(leaseMismatch) != "lease_mismatch" {
		t.Fatalf("lease mismatch: %#v", leaseMismatch)
	}
	expiredContext := baseContext()
	expiredContext["now"] = "2026-12-13T04:02:00.000Z"
	expired := evaluateJSON(t, withPolicy(baseEnvelope(), nil), expiredContext)
	if code(expired) != "E_LEASE_EXPIRED" || reason(expired) != "lease_expired" {
		t.Fatalf("lease expired: %#v", expired)
	}
}

func TestCrossRealmGrantUnchecked(t *testing.T) {
	cross := withPolicy(baseEnvelope(), nil)
	cross["to"] = map[string]any{"realm": "win-b", "kind": "role", "id": "main"}
	sendContext := baseContext()
	sendContext["direction"] = "send"
	missing := evaluateJSON(t, cross, sendContext)
	if missing["allowed"] != true || code(missing) != "E_REALM_DENIED" || reason(missing) != "grant_missing" {
		t.Fatalf("missing grant: %#v", missing)
	}
	// A grant reference alone proves nothing: without a caller-supplied decision
	// it stays denied.
	withGrant := withPolicy(baseEnvelope(), map[string]any{"grant_id": testGrant})
	withGrant["to"] = map[string]any{"realm": "win-b", "kind": "role", "id": "main"}
	unchecked := evaluateJSON(t, withGrant, sendContext)
	if unchecked["allowed"] != true || code(unchecked) != "E_REALM_DENIED" || reason(unchecked) != "grant_unchecked" {
		t.Fatalf("unchecked grant: %#v", unchecked)
	}
}

func TestCrossRealmFollowsGrantDecision(t *testing.T) {
	cross := withPolicy(baseEnvelope(), map[string]any{"grant_id": testGrant})
	cross["to"] = map[string]any{"realm": "win-b", "kind": "role", "id": "main"}

	allowedContext := baseContext()
	allowedContext["mode"] = "enforce"
	allowedContext["direction"] = "send"
	allowedContext["grant"] = map[string]any{"allowed": true}
	allowed := evaluateJSON(t, cross, allowedContext)
	if allowed["allowed"] != true || allowed["decision"] != "allow" {
		t.Fatalf("granted cross-realm: %#v", allowed)
	}

	deniedContext := baseContext()
	deniedContext["mode"] = "enforce"
	deniedContext["direction"] = "send"
	deniedContext["grant"] = map[string]any{
		"allowed": false, "code": "E_REALM_DENIED", "reason": "grant_expired",
	}
	denied := evaluateJSON(t, cross, deniedContext)
	if denied["allowed"] != false || code(denied) != "E_REALM_DENIED" || reason(denied) != "grant_expired" {
		t.Fatalf("denied cross-realm: %#v", denied)
	}

	observeContext := baseContext()
	observeContext["grant"] = map[string]any{
		"allowed": false, "code": "E_REALM_DENIED", "reason": "grant_expired",
	}
	observed := evaluateJSON(t, cross, observeContext)
	if observed["allowed"] != true || observed["decision"] != "would-deny" {
		t.Fatalf("observe cross-realm: %#v", observed)
	}
}

func TestTopicEnumerationResistanceAndWildcards(t *testing.T) {
	unauthorized := withPolicy(baseEnvelope(), nil)
	unauthorized["topic"] = "audit"
	unknown := withPolicy(baseEnvelope(), nil)
	unknown["topic"] = "x-vendor-not-registered"
	left := evaluateJSON(t, unauthorized, baseContext())
	right := evaluateJSON(t, unknown, baseContext())
	if code(left) != "E_ROLE_FORBIDDEN" || code(right) != "E_ROLE_FORBIDDEN" {
		t.Fatalf("unexpected codes: %#v / %#v", left, right)
	}
	if !reflect.DeepEqual(left, right) {
		t.Fatalf("topic responses differ:\nleft=%#v\nright=%#v", left, right)
	}
	encoded, _ := json.Marshal(left)
	if strings.Contains(string(encoded), "x-vendor-not-registered") {
		t.Fatalf("response leaked the probed topic: %s", encoded)
	}

	wildcard := evaluateJSON(t, withPolicy(baseEnvelope(), map[string]any{"topic_scope": []string{"*"}}), baseContext())
	if wildcard["allowed"] != false || code(wildcard) != "E_POLICY" {
		t.Fatalf("wildcard: %#v", wildcard)
	}
	narrowed := withPolicy(baseEnvelope(), map[string]any{"topic_scope": []string{"task"}})
	if result := evaluateJSON(t, narrowed, baseContext()); result["allowed"] != true {
		t.Fatalf("narrowed task: %#v", result)
	}
	outside := withPolicy(baseEnvelope(), map[string]any{"topic_scope": []string{"task"}})
	outside["topic"] = "info"
	if result := evaluateJSON(t, outside, baseContext()); code(result) != "E_ROLE_FORBIDDEN" {
		t.Fatalf("outside narrowed scope: %#v", result)
	}
}

func TestCustomTopicNeedsExplicitScope(t *testing.T) {
	custom := baseEnvelope()
	custom["to"] = map[string]any{"realm": "win-a", "kind": "session", "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71"}
	custom["topic"] = "x-vendor-report"
	denied := evaluateJSON(t, custom, baseContext())
	if code(denied) != "E_POLICY" || reason(denied) != "custom_topic_requires_scope" {
		t.Fatalf("custom topic without policy: %#v", denied)
	}
	allowedEnvelope := custom
	allowedEnvelope["policy"] = map[string]any{
		"v": 1, "role": "main", "lease_id": testLease, "role_epoch": 7,
		"registry_epoch": 12, "topic_scope": []string{"x-vendor-report"}, "grant_id": nil,
	}
	allowedContext := baseContext()
	allowedContext["registry"] = map[string]any{
		"available": true, "registry_epoch": 12,
		"roles": map[string]any{"main": map[string]any{
			"holder": testSender, "role_epoch": 7, "lease_id": testLease,
			"lease_expires_at": "2026-12-13T04:01:00.000Z",
			"topics":           []string{"task", "info", "x-vendor-report"},
		}},
	}
	if result := evaluateJSON(t, allowedEnvelope, allowedContext); result["allowed"] != true {
		t.Fatalf("custom topic with scope: %#v", result)
	}
}

func TestRegistryUnavailableFailsClosed(t *testing.T) {
	context := baseContext()
	context["registry"] = map[string]any{"available": false, "registry_epoch": 12, "roles": map[string]any{}}
	result := evaluateJSON(t, withPolicy(baseEnvelope(), nil), context)
	if result["allowed"] != false || result["decision"] != "deny" || code(result) != "E_UNAVAILABLE" {
		t.Fatalf("unexpected result: %#v", result)
	}
	if result["retryable"] != true {
		t.Fatalf("retryable = %v", result["retryable"])
	}

	// Role addressing needs the registry even without a policy claim.
	noPolicy := evaluateJSON(t, baseEnvelope(), context)
	if noPolicy["allowed"] != false || code(noPolicy) != "E_UNAVAILABLE" {
		t.Fatalf("unexpected no-policy result: %#v", noPolicy)
	}
}

func TestIgnoredAuthorizationInputs(t *testing.T) {
	viaHeader := baseEnvelope()
	viaHeader["headers"] = map[string]any{"role_epoch": 7}
	headerResult := evaluateJSON(t, viaHeader, baseContext())
	if code(headerResult) != "E_ROLE_FORBIDDEN" || reason(headerResult) != "role_policy_missing" {
		t.Fatalf("header result: %#v", headerResult)
	}
	audit := headerResult["audit"].([]any)
	if len(audit) == 0 || !reflect.DeepEqual(audit[0], map[string]any{"kind": "ignored-authz-input", "source": "headers.role_epoch"}) {
		t.Fatalf("header audit: %#v", audit)
	}

	viaExt := baseEnvelope()
	viaExt["ext"] = map[string]any{"policy": basePolicy()}
	extResult := evaluateJSON(t, viaExt, baseContext())
	if code(extResult) != "E_ROLE_FORBIDDEN" || reason(extResult) != "role_policy_missing" {
		t.Fatalf("ext result: %#v", extResult)
	}
	audit = extResult["audit"].([]any)
	if len(audit) == 0 || !reflect.DeepEqual(audit[0], map[string]any{"kind": "ignored-authz-input", "source": "ext.policy"}) {
		t.Fatalf("ext audit: %#v", audit)
	}
}

func TestInvalidPayloadIsInputError(t *testing.T) {
	var input *InputError
	_, err := Evaluate(json.RawMessage(`{}`))
	if !errorsAs(err, &input) || input.Code != "E_PROTO" {
		t.Fatalf("expected E_PROTO InputError, got %v", err)
	}
	_, err = Evaluate(json.RawMessage(`{"envelope": []}`))
	if !errorsAs(err, &input) || input.Code != "E_PROTO" {
		t.Fatalf("expected E_PROTO InputError, got %v", err)
	}
}

func errorsAs(err error, target **InputError) bool {
	for err != nil {
		if typed, ok := err.(*InputError); ok {
			*target = typed
			return true
		}
		unwrapper, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapper.Unwrap()
	}
	return false
}
