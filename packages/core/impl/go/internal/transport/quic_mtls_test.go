package transport

import (
	"errors"
	"net"
	"testing"
	"time"
)

// TestQUICMTLS proves that the Go quic-go binding reuses the same mTLS
// semantics as tls:// and wss://: with --tls-client-ca the server verifies a
// currently valid client certificate chained to the pinned client CA during the
// QUIC TLS 1.3 handshake, before any mf/0 frame. The no-cert, unknown-CA,
// expired and self-signed cases must fail closed, and a valid client must be
// able to send an envelope over the unchanged mf/0 path.
func TestQUICMTLS(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-quic-mtls")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", testIdentityOptions{})
	trust := testTrust(t, rik)

	now := time.Now()
	serverCA, serverCAKey, _ := newTestCA(t, "quic-server-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	serverMaterial := newTestServerMaterial(t, serverCA, serverCAKey,
		now.Add(-time.Hour), now.Add(30*24*time.Hour),
		[]net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	clientCA, clientCAKey, clientCAFile := newTestCA(t, "quic-client-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	valid := newTestClientMaterial(t, clientCA, clientCAKey, "mf-quic-valid-client",
		now.Add(-time.Hour), now.Add(24*time.Hour))
	// A different CA with the trusted CA's distinguished name: the client has a
	// compatible issuer name to offer and the server must reject the chain.
	otherCA, otherCAKey, _ := newTestCA(t, "quic-client-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	unknown := newTestClientMaterial(t, otherCA, otherCAKey, "mf-quic-unknown-ca",
		now.Add(-time.Hour), now.Add(24*time.Hour))
	expired := newTestClientMaterial(t, clientCA, clientCAKey, "mf-quic-expired",
		now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	selfSigned := newTestClientMaterial(t, nil, nil, "mf-quic-self-signed",
		now.Add(-time.Hour), now.Add(24*time.Hour))

	server, endpoint, err := StartServer(ServerOptions{
		Listen:          "quic://127.0.0.1:0",
		Trust:           trust,
		StateDir:        t.TempDir(),
		Realm:           "wsl-b",
		TLSCertFile:     serverMaterial.certFile,
		TLSKeyFile:      serverMaterial.keyFile,
		TLSClientCAFile: clientCAFile,
	})
	if err != nil {
		t.Fatalf("quic mTLS start: %v", err)
	}
	defer server.Close()

	info := server.TLSInfo()
	if info["client_cert_required"] != true || info["client_ca_count"] != 1 {
		t.Fatalf("QUIC mTLS not required in server TLSInfo: %v", info)
	}
	if info["transport"] != "quic" || info["alpn"] != "mf/0" || info["min_version"] != "TLSv1.3" {
		t.Fatalf("QUIC mTLS server facts: %v", info)
	}

	client, err := ConnectClientOpts(ClientOptions{
		Endpoint:    endpoint,
		Timeout:     10 * time.Second,
		CAFile:      serverMaterial.caFile,
		TLSCertFile: valid.certFile,
		TLSKeyFile:  valid.keyFile,
	})
	if err != nil {
		t.Fatalf("QUIC mTLS valid client connect: %v", err)
	}
	if client.TLSInfo["authorized"] != true || client.TLSInfo["client_cert_subject_cn"] != "mf-quic-valid-client" {
		client.Close()
		t.Fatalf("QUIC mTLS client facts: %v", client.TLSInfo)
	}
	transportInfo, _ := client.Hello["transport"].(map[string]any)
	serverTLS, _ := transportInfo["tls"].(map[string]any)
	if serverTLS["authorized"] != true || serverTLS["peer_subject_cn"] != "mf-quic-valid-client" {
		client.Close()
		t.Fatalf("QUIC server did not report the verified client certificate: %v", serverTLS)
	}
	envelope := newTestEnvelope(t, identity, map[string]any{"nonce": "VVVVVVVVVVVVVVVVVVVVVV"}, nil)
	ack, err := client.SendEnvelope(envelope)
	if err != nil {
		client.Close()
		t.Fatalf("QUIC mTLS send: %v", err)
	}
	if ack["payload"].(map[string]any)["state"] != "accepted" {
		client.Close()
		t.Fatalf("QUIC mTLS ack: %v", ack)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("QUIC mTLS client close: %v", err)
	}

	// A client certificate without its key is a configuration error, never a
	// silent downgrade to no client certificate.
	if _, err := ConnectClientOpts(ClientOptions{
		Endpoint:    endpoint,
		Timeout:     5 * time.Second,
		CAFile:      serverMaterial.caFile,
		TLSCertFile: valid.certFile,
	}); err == nil {
		t.Fatal("QUIC mTLS accepted a client certificate without a key")
	} else if transportErr, ok := err.(*Error); !ok || transportErr.Code != "E_TLS_CONFIG" {
		t.Fatalf("QUIC mTLS half pair error: %v", err)
	}

	cases := []struct {
		name string
		cert string
		key  string
	}{
		{"no-cert", "", ""},
		{"unknown-ca", unknown.certFile, unknown.keyFile},
		{"expired", expired.certFile, expired.keyFile},
		{"self-signed", selfSigned.certFile, selfSigned.keyFile},
	}
	for _, testCase := range cases {
		_, err := ConnectClientOpts(ClientOptions{
			Endpoint:    endpoint,
			Timeout:     5 * time.Second,
			CAFile:      serverMaterial.caFile,
			TLSCertFile: testCase.cert,
			TLSKeyFile:  testCase.key,
		})
		if err == nil {
			t.Fatalf("QUIC mTLS %s: client certificate was accepted", testCase.name)
		}
		var transportErr *Error
		if !errors.As(err, &transportErr) || transportErr.Code != "E_TLS" {
			t.Fatalf("QUIC mTLS %s: want E_TLS, got %v", testCase.name, err)
		}
	}
}
