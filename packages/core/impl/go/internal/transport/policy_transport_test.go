// Policy enforcement on the real transport seams: accept path, hello capability
// advertisement and the outbox R4 send door. Mirrors the Node policy-enforce
// suite against the Go registry/gate implementation.
//
// Fixtures are literal and live in t.TempDir(); no test reads DSH session state,
// the mailbox, credentials or a production directory.

package transport

import (
	"encoding/json"
	"testing"
	"time"

	mfpolicy "mailfabric.local/impl-go/internal/policy"
	"mailfabric.local/impl-go/internal/registry"
)

const policyTestRealm = "win-a"
const policyTestRole = "ops"
const policyTestLease = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"

func seededPolicyRegistry(t *testing.T, role, holder string) string {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	if _, err := registry.Init(dir, policyTestRealm, now); err != nil {
		t.Fatalf("registry init: %v", err)
	}
	if _, err := registry.Run(dir, "lease-claim", map[string]any{
		"role":           role,
		"holder":         holder,
		"expected_epoch": int64(0),
		"topics":         []any{"task", "info"},
		"lease_id":       policyTestLease,
		"ttl_ms":         int64(60 * 60 * 1000),
		"now":            now,
	}); err != nil {
		t.Fatalf("lease claim: %v", err)
	}
	return dir
}

func policyTestBlock(role string) map[string]any {
	return map[string]any{
		"v":              1,
		"role":           role,
		"lease_id":       policyTestLease,
		"role_epoch":     1,
		"registry_epoch": 1,
		"topic_scope":    []any{"task"},
		"grant_id":       nil,
	}
}

func policyEnvelope(t *testing.T, identity *testIdentity, id string, withPolicy bool) json.RawMessage {
	t.Helper()
	overrides := map[string]any{
		"id":    id,
		"nonce": "BBBBBBBBBBBBBBBBBBBBBB",
		"to":    map[string]any{"realm": policyTestRealm, "kind": "role", "id": policyTestRole},
	}
	if withPolicy {
		overrides["policy"] = policyTestBlock(policyTestRole)
	}
	return newTestEnvelope(t, identity, overrides, nil)
}

func newTestPolicyGate(stateDir, mode string) (*mfpolicy.Gate, error) {
	return mfpolicy.NewGate(mfpolicy.GateOptions{
		Mode:     mode,
		Realm:    policyTestRealm,
		StateDir: stateDir,
	})
}

func startPolicyServer(t *testing.T, trust *TrustStore, stateDir, mode string, required []string) (*Server, string) {
	t.Helper()
	server, endpoint, err := StartServer(ServerOptions{
		Listen:               "tcp://127.0.0.1:0",
		Trust:                trust,
		StateDir:             stateDir,
		Realm:                policyTestRealm,
		PolicyMode:           mode,
		RequiredCapabilities: required,
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	return server, endpoint
}

func sendEnvelopeWithCapabilities(t *testing.T, endpoint string, envelope json.RawMessage, capabilities []string) map[string]any {
	t.Helper()
	client, err := ConnectClientOpts(ClientOptions{
		Endpoint:     endpoint,
		Timeout:      5 * time.Second,
		Capabilities: capabilities,
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	ack, err := client.SendEnvelope(envelope)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	return ack
}

func ackPayload(t *testing.T, ack map[string]any) map[string]any {
	t.Helper()
	payload, ok := ack["payload"].(map[string]any)
	if !ok {
		t.Fatalf("ack payload is not an object: %#v", ack)
	}
	return payload
}

func TestServerPolicyObserveAcceptsEnforceRejectsForgedRole(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	forged := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", testIdentityOptions{})
	trust := testTrust(t, rik)
	caps := []string{"ack", "dedup", "policy/1"}
	valid := policyEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", true)
	forgedEnvelope := policyEnvelope(t, forged, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f74", true)

	observeDir := seededPolicyRegistry(t, policyTestRole, identity.subjectID)
	observe, observeEndpoint := startPolicyServer(t, trust, observeDir, "observe", nil)
	defer observe.Close()
	if payload := ackPayload(t, sendEnvelopeWithCapabilities(t, observeEndpoint, valid, caps)); payload["state"] != "accepted" {
		t.Fatalf("observe must accept the bound policy envelope: %#v", payload)
	}
	if payload := ackPayload(t, sendEnvelopeWithCapabilities(t, observeEndpoint, forgedEnvelope, caps)); payload["state"] != "accepted" {
		t.Fatalf("observe must only record a forged role: %#v", payload)
	}

	enforceDir := seededPolicyRegistry(t, policyTestRole, identity.subjectID)
	enforce, enforceEndpoint := startPolicyServer(t, trust, enforceDir, "enforce", nil)
	defer enforce.Close()
	if payload := ackPayload(t, sendEnvelopeWithCapabilities(t, enforceEndpoint, valid, caps)); payload["state"] != "accepted" {
		t.Fatalf("enforce must accept the bound policy envelope: %#v", payload)
	}
	denied := ackPayload(t, sendEnvelopeWithCapabilities(t, enforceEndpoint, forgedEnvelope, caps))
	if denied["state"] != "rejected" || denied["code"] != "E_ROLE_FORBIDDEN" {
		t.Fatalf("enforce must reject a forged role: %#v", denied)
	}
	if enforce.journal.Len() != 1 {
		t.Fatalf("denied envelope reached the journal: len=%d", enforce.journal.Len())
	}

	// A denied envelope must not be journaled even on a fresh server.
	deniedDir := seededPolicyRegistry(t, policyTestRole, identity.subjectID)
	deniedServer, deniedEndpoint := startPolicyServer(t, trust, deniedDir, "enforce", nil)
	defer deniedServer.Close()
	_ = sendEnvelopeWithCapabilities(t, deniedEndpoint, forgedEnvelope, caps)
	if deniedServer.journal.Len() != 0 {
		t.Fatalf("denied envelope was journaled: len=%d", deniedServer.journal.Len())
	}
}

func TestServerPolicyEnforceAcceptsSessionTraffic(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	server, endpoint := startPolicyServer(t, trust, t.TempDir(), "enforce", nil)
	defer server.Close()

	envelope := newTestEnvelope(t, identity, map[string]any{
		"to": map[string]any{"realm": policyTestRealm, "kind": "session", "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99"},
	}, nil)
	payload := ackPayload(t, sendEnvelopeWithCapabilities(t, endpoint, envelope, nil))
	if payload["state"] != "accepted" {
		t.Fatalf("plain session traffic must pass enforce: %#v", payload)
	}
}

func TestServerPolicyRegistryRequiredForRoleTraffic(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	server, endpoint := startPolicyServer(t, trust, t.TempDir(), "enforce", nil)
	defer server.Close()

	// No registry and no declared policy: role traffic fails closed.
	envelope := policyEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72", false)
	payload := ackPayload(t, sendEnvelopeWithCapabilities(t, endpoint, envelope, nil))
	if payload["state"] != "rejected" {
		t.Fatalf("role traffic without a registry must be rejected: %#v", payload)
	}
	if payload["code"] != "E_UNAVAILABLE" && payload["code"] != "E_ROLE_FORBIDDEN" {
		t.Fatalf("expected a fail-closed code, got %v", payload["code"])
	}
}

func TestServerPolicyHelloAdvertisesCapability(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	trust := testTrust(t, rik)
	for _, mode := range []string{"off", "observe", "enforce"} {
		server, endpoint := startPolicyServer(t, trust, t.TempDir(), mode, nil)
		if policy := server.Policy(); policy["mode"] != mode {
			t.Fatalf("%s: server.Policy() = %#v", mode, policy)
		}
		client, err := ConnectClientOpts(ClientOptions{Endpoint: endpoint, Timeout: 5 * time.Second})
		if err != nil {
			server.Close()
			t.Fatalf("%s: connect: %v", mode, err)
		}
		capabilities := client.HelloCapabilities()
		client.Close()
		server.Close()
		got := containsString(capabilities, "policy/1")
		if got != (mode != "off") {
			t.Fatalf("%s: policy/1 advertised=%v, caps=%v", mode, got, capabilities)
		}
	}
}

func TestServerPolicyR2RejectsUndeclaredPeer(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	dir := seededPolicyRegistry(t, policyTestRole, identity.subjectID)
	server, endpoint := startPolicyServer(t, trust, dir, "observe", nil)
	defer server.Close()

	envelope := policyEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", true)
	// Default client capabilities deliberately omit policy/1.
	payload := ackPayload(t, sendEnvelopeWithCapabilities(t, endpoint, envelope, nil))
	if payload["state"] != "rejected" || payload["code"] != "E_UNSUPPORTED" {
		t.Fatalf("R2 must reject an undeclared peer: %#v", payload)
	}
}

func TestServerPolicyR3PinnedCapabilityRejectsUndeclaredPeer(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	dir := seededPolicyRegistry(t, policyTestRole, identity.subjectID)
	server, endpoint := startPolicyServer(t, trust, dir, "enforce", []string{"policy/1"})
	defer server.Close()

	// R3 fires even for plain session traffic: a pinned peer is never downgraded.
	envelope := newTestEnvelope(t, identity, map[string]any{
		"to": map[string]any{"realm": policyTestRealm, "kind": "session", "id": "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f99"},
	}, nil)
	payload := ackPayload(t, sendEnvelopeWithCapabilities(t, endpoint, envelope, nil))
	if payload["state"] != "rejected" || payload["code"] != "E_POLICY" {
		t.Fatalf("R3 must reject an undeclared pinned peer: %#v", payload)
	}
}

func TestDeliverPolicyR4StopsBeforeTheWire(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	registryDir := seededPolicyRegistry(t, policyTestRole, identity.subjectID)
	// The target runs `off`, so its hello does not advertise policy/1.
	target, endpoint := startPolicyServer(t, trust, t.TempDir(), "off", nil)
	defer target.Close()

	gate, err := newTestPolicyGate(registryDir, "enforce")
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	envelope := policyEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", true)
	outbox, err := NewOutbox(t.TempDir())
	if err != nil {
		t.Fatalf("outbox: %v", err)
	}
	record, err := Deliver(outbox, envelope, DeliverOptions{
		Endpoint:    endpoint,
		MaxAttempts: 2,
		RetryWindow: time.Hour,
		PolicyGate:  gate,
		Connect: func(targetEndpoint string, timeout time.Duration) (*Client, error) {
			return ConnectClientOpts(ClientOptions{
				Endpoint:     targetEndpoint,
				Timeout:      timeout,
				Capabilities: []string{"ack", "dedup", "policy/1"},
			})
		},
	})
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if record.State != "rejected" {
		t.Fatalf("R4 must reject locally, state=%s", record.State)
	}
	if record.LastAckCode == nil || *record.LastAckCode != "E_UNSUPPORTED" {
		t.Fatalf("last_ack_code = %v", record.LastAckCode)
	}
	if target.journal.Len() != 0 {
		t.Fatalf("R4 sent the envelope: journal len=%d", target.journal.Len())
	}
}

func containsString(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}
