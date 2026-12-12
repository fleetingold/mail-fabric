// policy/1 enforce wiring: off/observe/enforce switching, the O10 authorization
// gate on the switch itself, and the registry-backed transport gate.
//
// Fixtures are literal; no test reads DSH session state, the mailbox, role files,
// credentials or a production directory.

package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"mailfabric.local/impl-go/internal/registry"
)

const (
	gateRealm  = "win-a"
	gateHolder = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	gateOther  = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71"
	gateLease  = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	gateGrant  = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	gateT0     = "2026-12-13T04:00:00.000Z"
	gateT1     = "2026-12-13T04:00:30.000Z"
	rikKeyID   = "rik-win-a-1"
)

func gateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return dir
}

func gatePolicy(overrides map[string]any) map[string]any {
	out := map[string]any{
		"v":              1,
		"role":           "main",
		"lease_id":       gateLease,
		"role_epoch":     int64(1),
		"registry_epoch": int64(1),
		"topic_scope":    []any{"task", "info"},
		"grant_id":       nil,
	}
	for key, value := range overrides {
		out[key] = value
	}
	return out
}

func gateEnvelope(overrides map[string]any) map[string]any {
	out := map[string]any{
		"v":         int64(0),
		"id":        "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72",
		"issued_at": gateT0,
		"from": map[string]any{
			"realm": gateRealm, "kind": "session", "id": gateHolder, "key_id": "key-a",
		},
		"to":        map[string]any{"realm": gateRealm, "kind": "role", "id": "main"},
		"topic":     "task",
		"body":      "anchor",
		"body_type": "text/plain",
		"seq":       int64(1),
		"nonce":     "AAAAAAAAAAAAAAAAAAAAAA",
	}
	for key, value := range overrides {
		out[key] = value
	}
	return out
}

func seededRegistry(t *testing.T) string {
	t.Helper()
	dir := gateTempDir(t)
	if _, err := registry.Init(dir, gateRealm, gateT0); err != nil {
		t.Fatalf("registry init: %v", err)
	}
	if _, err := registry.Run(dir, "lease-claim", map[string]any{
		"role":           "main",
		"holder":         gateHolder,
		"expected_epoch": int64(0),
		"topics":         []any{"task", "info"},
		"lease_id":       gateLease,
		"now":            gateT0,
	}); err != nil {
		t.Fatalf("lease claim: %v", err)
	}
	return dir
}

func fixedGate(t *testing.T, dir, mode string) *Gate {
	t.Helper()
	gate, err := NewGate(GateOptions{
		Mode:     mode,
		Realm:    gateRealm,
		StateDir: dir,
		Now:      func() time.Time { return mustGateTime(gateT0) },
	})
	if err != nil {
		t.Fatalf("new gate: %v", err)
	}
	return gate
}

func mustGateTime(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return parsed
}

func decisionField(t *testing.T, decision map[string]any, key string) string {
	t.Helper()
	text, _ := decision[key].(string)
	return text
}

func decisionReason(t *testing.T, decision map[string]any) string {
	t.Helper()
	detail, ok := decision["detail"].(map[string]any)
	if !ok {
		return ""
	}
	reason, _ := detail["reason"].(string)
	return reason
}

// ---------------------------------------------------------------------------
// O10: the mode switch is realm-authority gated and audited
// ---------------------------------------------------------------------------

func TestModeSwitchRequiresRealmAuthority(t *testing.T) {
	dir := gateTempDir(t)
	cases := []struct {
		name   string
		opts   SetModeOptions
		code   string
		reason string
	}{
		{
			name:   "not the authority",
			opts:   SetModeOptions{StateDir: dir, Realm: gateRealm, Mode: "enforce", Actor: "someone", RIKKeyID: rikKeyID, Apply: true},
			code:   "E_POLICY",
			reason: "mode_switch_not_authorized",
		},
		{
			name:   "no pinned authority",
			opts:   SetModeOptions{StateDir: dir, Realm: gateRealm, Mode: "enforce", Actor: rikKeyID, Apply: true},
			code:   "E_POLICY",
			reason: "mode_switch_authority_unknown",
		},
		{
			name:   "foreign realm",
			opts:   SetModeOptions{StateDir: dir, Realm: "win-b", Mode: "enforce", Actor: rikKeyID, RIKKeyID: rikKeyID, LocalRealm: gateRealm, Apply: true},
			code:   "E_REALM_DENIED",
			reason: "mode_switch_foreign_realm",
		},
		{
			name:   "no actor",
			opts:   SetModeOptions{StateDir: dir, Realm: gateRealm, Mode: "enforce", RIKKeyID: rikKeyID, Apply: true},
			code:   "E_POLICY",
			reason: "mode_switch_actor_missing",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := SetMode(testCase.opts)
			stateErr, ok := err.(*StateError)
			if !ok {
				t.Fatalf("expected StateError, got %v", err)
			}
			if stateErr.Code != testCase.code || stateErr.Reason != testCase.reason {
				t.Fatalf("got %s/%s, want %s/%s", stateErr.Code, stateErr.Reason, testCase.code, testCase.reason)
			}
		})
	}
	if _, err := os.Stat(ModePath(dir)); !os.IsNotExist(err) {
		t.Fatalf("a refused switch must not write a mode file: %v", err)
	}
}

func TestAuthorizedSwitchPersistsAndAudits(t *testing.T) {
	dir := gateTempDir(t)
	preview, err := SetMode(SetModeOptions{
		StateDir: dir, Realm: gateRealm, Mode: "observe", Actor: rikKeyID, RIKKeyID: rikKeyID, Now: gateT0,
	})
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	if preview["applied"] != false {
		t.Fatalf("preview must not apply: %#v", preview)
	}
	if _, err := os.Stat(ModePath(dir)); !os.IsNotExist(err) {
		t.Fatalf("preview must not persist: %v", err)
	}

	if _, err := SetMode(SetModeOptions{
		StateDir: dir, Realm: gateRealm, Mode: "observe", Actor: rikKeyID, RIKKeyID: rikKeyID,
		Now: gateT0, Apply: true,
	}); err != nil {
		t.Fatalf("apply observe: %v", err)
	}
	state, err := LoadMode(dir, DefaultMode)
	if err != nil {
		t.Fatalf("load mode: %v", err)
	}
	if !state.Persisted || state.Mode != "observe" || state.Revision != 1 || state.Actor != rikKeyID {
		t.Fatalf("unexpected state: %#v", state)
	}

	applied, err := SetMode(SetModeOptions{
		StateDir: dir, Realm: gateRealm, Mode: "enforce", Actor: rikKeyID, RIKKeyID: rikKeyID,
		Now: gateT1, Apply: true,
	})
	if err != nil {
		t.Fatalf("apply enforce: %v", err)
	}
	if applied["from"] != "observe" || applied["to"] != "enforce" || applied["revision"] != int64(2) {
		t.Fatalf("unexpected switch result: %#v", applied)
	}

	entries, err := ReadAudit(dir, -1)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	switches := []map[string]any{}
	for _, entry := range entries {
		if entry["op"] == "policy.set-mode" {
			switches = append(switches, entry)
		}
	}
	if len(switches) != 2 {
		t.Fatalf("expected 2 audited switches, got %d", len(switches))
	}
	if switches[1]["from"] != "observe" || switches[1]["to"] != "enforce" || switches[1]["actor"] != rikKeyID {
		t.Fatalf("unexpected audit entry: %#v", switches[1])
	}
}

func TestCorruptModeFileIsAnError(t *testing.T) {
	dir := gateTempDir(t)
	if err := os.WriteFile(filepath.Join(dir, ModeFile), []byte("{not json"), 0o644); err != nil {
		t.Fatalf("write corrupt file: %v", err)
	}
	_, err := LoadMode(dir, DefaultMode)
	stateErr, ok := err.(*StateError)
	if !ok || stateErr.Code != "E_POLICY" || stateErr.Reason != "policy_mode_corrupt" {
		t.Fatalf("expected E_POLICY/policy_mode_corrupt, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// The gate: same-realm enforce is real, registry problems fail closed
// ---------------------------------------------------------------------------

func TestGateObserveRecordsForgedRoleEnforceBlocks(t *testing.T) {
	dir := seededRegistry(t)
	forged := gateEnvelope(map[string]any{
		"from":   map[string]any{"realm": gateRealm, "kind": "session", "id": gateOther, "key_id": "key-a"},
		"policy": gatePolicy(nil),
	})

	observed, err := fixedGate(t, dir, "observe").Evaluate(forged, "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	if observed["decision"] != "would-deny" || observed["allowed"] != true || decisionField(t, observed, "code") != "E_ROLE_FORBIDDEN" {
		t.Fatalf("observe must only record: %#v", observed)
	}

	enforced, err := fixedGate(t, dir, "enforce").Evaluate(forged, "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("enforce: %v", err)
	}
	if enforced["decision"] != "deny" || enforced["allowed"] != false || decisionField(t, enforced, "code") != "E_ROLE_FORBIDDEN" {
		t.Fatalf("enforce must deny: %#v", enforced)
	}

	entries, err := ReadAudit(dir, -1)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	denials := 0
	for _, entry := range entries {
		if entry["op"] == "policy.decision" {
			denials++
		}
	}
	if denials != 2 {
		t.Fatalf("expected 2 audited denials, got %d", denials)
	}

	allowed, err := fixedGate(t, dir, "enforce").Evaluate(gateEnvelope(map[string]any{"policy": gatePolicy(nil)}), "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("valid: %v", err)
	}
	if allowed["allowed"] != true {
		t.Fatalf("valid envelope must pass: %#v", allowed)
	}
	after, err := ReadAudit(dir, -1)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(after) != len(entries) {
		t.Fatalf("allows must not be recorded: %d -> %d", len(entries), len(after))
	}
}

func TestGateOffIsInert(t *testing.T) {
	dir := gateTempDir(t) // deliberately no registry
	decision, err := fixedGate(t, dir, "off").Evaluate(gateEnvelope(nil), "receive", nil)
	if err != nil {
		t.Fatalf("off: %v", err)
	}
	if decision["allowed"] != true || decision["decision"] != "allow" {
		t.Fatalf("off must allow: %#v", decision)
	}
	entries, err := ReadAudit(dir, -1)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("off must not audit: %#v", entries)
	}
}

func TestGateRegistryUnavailableFailsClosed(t *testing.T) {
	corruptDir := gateTempDir(t)
	if err := os.WriteFile(filepath.Join(corruptDir, registry.FileName), []byte("{not json"), 0o644); err != nil {
		t.Fatalf("write corrupt registry: %v", err)
	}
	for _, dir := range []string{gateTempDir(t), corruptDir} {
		for _, mode := range []string{"observe", "enforce"} {
			decision, err := fixedGate(t, dir, mode).Evaluate(gateEnvelope(nil), "receive", nil)
			if err != nil {
				t.Fatalf("%s: %v", mode, err)
			}
			if decision["allowed"] != false || decisionField(t, decision, "code") != "E_UNAVAILABLE" {
				t.Fatalf("%s must fail closed: %#v", mode, decision)
			}
			if decision["retryable"] != true {
				t.Fatalf("%s must be retryable: %#v", mode, decision)
			}
			if decisionReason(t, decision) != "registry_unavailable" {
				t.Fatalf("%s reason = %v", mode, decisionReason(t, decision))
			}
		}
	}
}

func TestGateEnforceDeniesExpiredLease(t *testing.T) {
	dir := seededRegistry(t)
	gate, err := NewGate(GateOptions{
		Mode:     "enforce",
		Realm:    gateRealm,
		StateDir: dir,
		Now:      func() time.Time { return mustGateTime("2026-12-13T04:05:00.000Z") },
	})
	if err != nil {
		t.Fatalf("new gate: %v", err)
	}
	decision, err := gate.Evaluate(gateEnvelope(map[string]any{"policy": gatePolicy(nil)}), "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision["allowed"] != false || decisionField(t, decision, "code") != "E_LEASE_EXPIRED" {
		t.Fatalf("expired lease must deny: %#v", decision)
	}
	if decisionReason(t, decision) != "lease_expired" {
		t.Fatalf("reason = %v", decisionReason(t, decision))
	}
}

func TestGateEnforceDeniesRevokedRole(t *testing.T) {
	dir := seededRegistry(t)
	if _, err := registry.Run(dir, "lease-revoke", map[string]any{
		"role": "main", "lease_id": gateLease, "now": gateT1,
	}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	gate, err := NewGate(GateOptions{
		Mode:     "enforce",
		Realm:    gateRealm,
		StateDir: dir,
		Now:      func() time.Time { return mustGateTime(gateT1) },
	})
	if err != nil {
		t.Fatalf("new gate: %v", err)
	}
	decision, err := gate.Evaluate(gateEnvelope(map[string]any{"policy": gatePolicy(map[string]any{"role_epoch": int64(2)})}), "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision["allowed"] != false {
		t.Fatalf("revoked role must deny: %#v", decision)
	}
	switch decisionField(t, decision, "code") {
	case "E_POLICY", "E_LEASE_EXPIRED", "E_ROLE_FORBIDDEN", "E_FENCE_STALE":
	default:
		t.Fatalf("unexpected denial code: %#v", decision)
	}
}

func TestGateTopicEnumerationResistance(t *testing.T) {
	dir := seededRegistry(t)
	gate := fixedGate(t, dir, "enforce")
	unauthorized, err := gate.Evaluate(gateEnvelope(map[string]any{
		"topic": "audit", "policy": gatePolicy(nil),
	}), "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("unauthorized: %v", err)
	}
	unknown, err := gate.Evaluate(gateEnvelope(map[string]any{
		"topic": "x-vendor-not-registered", "policy": gatePolicy(nil),
	}), "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("unknown: %v", err)
	}
	if decisionField(t, unauthorized, "code") != "E_ROLE_FORBIDDEN" ||
		decisionField(t, unknown, "code") != "E_ROLE_FORBIDDEN" {
		t.Fatalf("both must be E_ROLE_FORBIDDEN: %#v %#v", unauthorized, unknown)
	}
	if decisionReason(t, unauthorized) != decisionReason(t, unknown) {
		t.Fatalf("reasons differ: %v vs %v", decisionReason(t, unauthorized), decisionReason(t, unknown))
	}
	if unauthorized["decision"] != unknown["decision"] || unauthorized["allowed"] != unknown["allowed"] {
		t.Fatalf("decision shape differs: %#v %#v", unauthorized, unknown)
	}
	if _, present := unauthorized["detail"].(map[string]any)["topic"]; present {
		t.Fatalf("detail must not echo the topic: %#v", unauthorized)
	}
}

func TestGateInboundCrossRealmWithoutVerifierIsFailClosed(t *testing.T) {
	dir := seededRegistry(t)
	cross := gateEnvelope(map[string]any{
		"from":   map[string]any{"realm": "win-b", "kind": "session", "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", "key_id": "key-b"},
		"to":     map[string]any{"realm": gateRealm, "kind": "role", "id": "main"},
		"policy": gatePolicy(map[string]any{"grant_id": gateGrant}),
	})
	decision, err := fixedGate(t, dir, "enforce").Evaluate(cross, "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision["allowed"] != false || decisionField(t, decision, "code") != "E_REALM_DENIED" {
		t.Fatalf("inbound cross-realm must deny: %#v", decision)
	}
	if decisionReason(t, decision) != "grant_rik_verifier_missing" {
		t.Fatalf("reason = %v, want grant_rik_verifier_missing", decisionReason(t, decision))
	}
}

func TestGateOutboundCrossRealmUsesLocalGrant(t *testing.T) {
	dir := seededRegistry(t)
	if _, err := registry.Run(dir, "grant-create", map[string]any{
		"from_realm":  gateRealm,
		"to_realm":    "win-b",
		"from_role":   "main",
		"to_role":     "ops",
		"topics":      []any{"task"},
		"valid_from":  gateT0,
		"valid_until": "2026-12-20T04:00:00.000Z",
		"grant_id":    gateGrant,
		"now":         gateT0,
	}); err != nil {
		t.Fatalf("grant create: %v", err)
	}
	gate := fixedGate(t, dir, "enforce")
	cross := gateEnvelope(map[string]any{
		"to":     map[string]any{"realm": "win-b", "kind": "role", "id": "ops"},
		"policy": gatePolicy(map[string]any{"grant_id": gateGrant}),
	})
	allowed, err := gate.Evaluate(cross, "send", []string{"policy/1"})
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if allowed["allowed"] != true {
		t.Fatalf("granted outbound must pass: %#v", allowed)
	}

	wrongTopic, err := gate.Evaluate(gateEnvelope(map[string]any{
		"to":     map[string]any{"realm": "win-b", "kind": "role", "id": "ops"},
		"topic":  "info",
		"policy": gatePolicy(map[string]any{"grant_id": gateGrant}),
	}), "send", []string{"policy/1"})
	if err != nil {
		t.Fatalf("wrong topic: %v", err)
	}
	if wrongTopic["allowed"] != false || decisionField(t, wrongTopic, "code") != "E_ROLE_FORBIDDEN" {
		t.Fatalf("topic outside the grant must deny: %#v", wrongTopic)
	}
}

func TestGateR4RefusesDowngradeInObserve(t *testing.T) {
	dir := seededRegistry(t)
	v0 := gateEnvelope(nil)
	decision, err := fixedGate(t, dir, "observe").Evaluate(v0, "send", nil)
	if err != nil {
		t.Fatalf("evaluate: %v", err)
	}
	if decision["allowed"] != false || decisionField(t, decision, "code") != "E_UNSUPPORTED" {
		t.Fatalf("R4 must refuse a downgrade even in observe: %#v", decision)
	}
	if decisionReason(t, decision) != "send_target_capability_missing" {
		t.Fatalf("reason = %v", decisionReason(t, decision))
	}
}

// TestGateDecisionMatchesDirectEvaluator mirrors the Node sanity check: the gate
// is only a registry/audit seam and must not change the evaluator decision.
func TestGateDecisionMatchesDirectEvaluator(t *testing.T) {
	dir := seededRegistry(t)
	envelope := gateEnvelope(map[string]any{"policy": gatePolicy(nil)})
	gate := fixedGate(t, dir, "enforce")
	viaGate, err := gate.Evaluate(envelope, "receive", []string{"policy/1"})
	if err != nil {
		t.Fatalf("gate evaluate: %v", err)
	}

	store, loadErr := registry.Load(dir)
	if loadErr != nil {
		t.Fatalf("load registry: %v", loadErr)
	}
	view, viewErr := registry.PolicyView(store, gateT0)
	if viewErr != nil {
		t.Fatalf("policy view: %v", viewErr)
	}
	direct, err := evaluate(envelope, map[string]any{
		"mode":        "enforce",
		"direction":   "receive",
		"local_realm": gateRealm,
		"now":         gateT0,
		"peer": map[string]any{
			"capabilities":          []any{"policy/1"},
			"required_capabilities": []any{},
		},
		"registry": view,
	})
	if err != nil {
		t.Fatalf("direct evaluate: %v", err)
	}
	if !reflect.DeepEqual(viaGate, direct) {
		t.Fatalf("gate decision differs from the evaluator:\n gate=%#v\ndirect=%#v", viaGate, direct)
	}
}
