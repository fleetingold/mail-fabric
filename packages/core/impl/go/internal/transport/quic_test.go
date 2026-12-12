package transport

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestQUICServerClient exercises the Go quic:// binding end to end: TLS 1.3
// ALPN mf/0, pinned CA, one accepted envelope, duplicate idempotency and the
// same-nonce/different-id replay rejection, all on the unchanged mf/0 frame and
// journal path.
func TestQUICServerClient(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-quic")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72", testIdentityOptions{})
	trust := testTrust(t, rik)
	good := newTestTLSMaterial(t)
	other := newOtherTLSMaterial(t)

	server, endpoint, err := StartServer(ServerOptions{
		Listen:      "quic://127.0.0.1:0",
		Trust:       trust,
		StateDir:    t.TempDir(),
		Realm:       "wsl-b",
		TLSCertFile: good.certFile,
		TLSKeyFile:  good.keyFile,
	})
	if err != nil {
		t.Fatalf("quic start: %v", err)
	}
	defer server.Close()
	if server.Binding() != "quic" {
		t.Fatalf("binding: %s", server.Binding())
	}
	if !strings.HasPrefix(endpoint, "quic://127.0.0.1:") {
		t.Fatalf("endpoint: %s", endpoint)
	}
	serverTLS := server.TLSInfo()
	if serverTLS["active"] != true || serverTLS["min_version"] != "TLSv1.3" ||
		serverTLS["alpn"] != "mf/0" || serverTLS["transport"] != "quic" {
		t.Fatalf("server QUIC TLS info: %v", serverTLS)
	}
	if server.Capabilities() == nil {
		t.Fatal("server capabilities are nil")
	}
	hasQUIC := false
	for _, capability := range server.Capabilities() {
		if capability == "quic" {
			hasQUIC = true
		}
	}
	if !hasQUIC {
		t.Fatalf("server hello does not advertise quic: %v", server.Capabilities())
	}

	client, err := ConnectClientOpts(ClientOptions{
		Endpoint: endpoint,
		Timeout:  10 * time.Second,
		CAFile:   good.caFile,
	})
	if err != nil {
		t.Fatalf("quic connect: %v", err)
	}
	if client.Binding != "quic" {
		t.Fatalf("client binding: %s", client.Binding)
	}
	if client.TLSInfo["active"] != true || client.TLSInfo["authorized"] != true ||
		client.TLSInfo["protocol"] != "TLSv1.3" || client.TLSInfo["alpn"] != "mf/0" ||
		client.TLSInfo["transport"] != "quic" {
		client.Close()
		t.Fatalf("client QUIC TLS info: %v", client.TLSInfo)
	}
	if client.TLSInfo["peer_fingerprint"] == nil || client.TLSInfo["peer_fingerprint"] == "" {
		client.Close()
		t.Fatalf("client did not record the peer leaf fingerprint: %v", client.TLSInfo)
	}

	first := makeTestEnvelopeWithID(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80", "QQQQQQQQQQQQQQQQQQQQQQ")
	ack, err := client.SendEnvelope(first)
	if err != nil {
		client.Close()
		t.Fatalf("quic send: %v", err)
	}
	payload := ack["payload"].(map[string]any)
	if payload["state"] != "accepted" || payload["code"] != nil {
		client.Close()
		t.Fatalf("unexpected accepted ack: %v", ack)
	}
	ack, err = client.SendEnvelope(first)
	if err != nil {
		client.Close()
		t.Fatalf("quic duplicate send: %v", err)
	}
	if ack["payload"].(map[string]any)["state"] != "duplicate" {
		client.Close()
		t.Fatalf("expected duplicate: %v", ack)
	}
	replay := makeTestEnvelopeWithID(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f81", "QQQQQQQQQQQQQQQQQQQQQQ")
	ack, err = client.SendEnvelope(replay)
	if err != nil {
		client.Close()
		t.Fatalf("quic replay send: %v", err)
	}
	payload = ack["payload"].(map[string]any)
	if payload["state"] != "rejected" || payload["code"] != "E_REPLAY" {
		client.Close()
		t.Fatalf("expected E_REPLAY: %v", ack)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client close: %v", err)
	}
	if server.journal.Len() != 1 {
		t.Fatalf("journal len %d, want 1", server.journal.Len())
	}

	// Pinned CA is mandatory and wrong CA fails closed.
	if _, err := ConnectClientOpts(ClientOptions{
		Endpoint: endpoint, Timeout: 5 * time.Second, CAFile: other.caFile,
	}); err == nil {
		t.Fatal("quic accepted an untrusted CA")
	} else {
		var transportErr *Error
		if !errors.As(err, &transportErr) || transportErr.Code != "E_TLS" {
			t.Fatalf("wrong-CA error: %v", err)
		}
	}
	if _, err := ConnectClientOpts(ClientOptions{Endpoint: endpoint, Timeout: 5 * time.Second}); err == nil {
		t.Fatal("quic without --tls-ca was accepted")
	}
	if _, err := ConnectClientOpts(ClientOptions{
		Endpoint: endpoint, Timeout: 5 * time.Second, CAFile: good.caFile, ServerName: "wrong.example",
	}); err == nil {
		t.Fatal("quic accepted a hostname mismatch")
	}

	// The endpoint grammar is loopback-only, like every other binding.
	if _, err := ConnectClientOpts(ClientOptions{
		Endpoint: "quic://0.0.0.0:1", Timeout: time.Second, CAFile: good.caFile,
	}); err == nil {
		t.Fatal("quic accepted a wildcard bind")
	}
	if upgraded, err := UpgradeTLSEndpoint("quic://127.0.0.1:1"); err != nil || upgraded != "quic://127.0.0.1:1" {
		t.Fatalf("--tls on quic must be a no-op: %q %v", upgraded, err)
	}
}
