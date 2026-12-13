package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testTLSMaterial struct {
	caFile   string
	certFile string
	keyFile  string
}

func writePEM(t testing.TB, file, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write %s: %v", file, err)
	}
}

func newTestCA(t testing.TB, commonName string, notBefore, notAfter time.Time) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"mail-fabric test"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	writePEM(t, caFile, "CERTIFICATE", der)
	return certificate, key, caFile
}

func newTestServerMaterial(t testing.TB, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, notBefore, notAfter time.Time, ips []net.IP, dns []string) testTLSMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "127.0.0.1", Organization: []string{"mail-fabric test"}},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           ips,
		DNSNames:              dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.pem")
	keyFile := filepath.Join(dir, "server.key.pem")
	caFile := filepath.Join(dir, "ca.pem")
	writePEM(t, certFile, "CERTIFICATE", der)
	writePEM(t, keyFile, "EC PRIVATE KEY", keyDER)
	writePEM(t, caFile, "CERTIFICATE", caCert.Raw)
	return testTLSMaterial{caFile: caFile, certFile: certFile, keyFile: keyFile}
}

func newTestTLSMaterial(t testing.TB) testTLSMaterial {
	t.Helper()
	now := time.Now()
	caCert, caKey, _ := newTestCA(t, "mf-test-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	return newTestServerMaterial(t, caCert, caKey, now.Add(-time.Hour), now.Add(30*24*time.Hour),
		[]net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
}

func newOtherTLSMaterial(t testing.TB) testTLSMaterial {
	t.Helper()
	now := time.Now()
	caCert, caKey, _ := newTestCA(t, "other-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	return newTestServerMaterial(t, caCert, caKey, now.Add(-time.Hour), now.Add(30*24*time.Hour),
		[]net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
}

func newExpiredTLSMaterial(t testing.TB) testTLSMaterial {
	t.Helper()
	now := time.Now()
	caCert, caKey, _ := newTestCA(t, "expired-ca", now.Add(-48*time.Hour), now.Add(30*24*time.Hour))
	return newTestServerMaterial(t, caCert, caKey, now.Add(-48*time.Hour), now.Add(-24*time.Hour),
		[]net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
}

func TestTLSAndWSS(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-tls")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", testIdentityOptions{})
	trust := testTrust(t, rik)
	good := newTestTLSMaterial(t)
	other := newOtherTLSMaterial(t)
	expired := newExpiredTLSMaterial(t)

	for _, scheme := range []string{"tls", "wss"} {
		cleanup := false
		func() {
			listen := scheme + "://127.0.0.1:0"
			if scheme == "wss" {
				listen += "/mf"
			}
			server, endpoint, err := StartServer(ServerOptions{
				Listen:      listen,
				Trust:       trust,
				StateDir:    t.TempDir(),
				Realm:       "wsl-b",
				TLSCertFile: good.certFile,
				TLSKeyFile:  good.keyFile,
			})
			if err != nil {
				t.Fatalf("%s start: %v", scheme, err)
			}
			defer server.Close()
			cleanup = true
			if server.Binding() != map[string]string{"tls": "loopback-tls", "wss": "wss"}[scheme] {
				t.Fatalf("%s binding: %s", scheme, server.Binding())
			}
			if server.TLSInfo()["active"] != true {
				t.Fatalf("%s TLSInfo not active: %v", scheme, server.TLSInfo())
			}

			client, err := ConnectClientOpts(ClientOptions{
				Endpoint: endpoint,
				Timeout:  5 * time.Second,
				CAFile:   good.caFile,
			})
			if err != nil {
				t.Fatalf("%s connect: %v", scheme, err)
			}
			envelope := newTestEnvelope(t, identity, map[string]any{"nonce": "TTTTTTTTTTTTTTTTTTTTTT"}, nil)
			ack, err := client.SendEnvelope(envelope)
			if err != nil {
				client.Close()
				t.Fatalf("%s send: %v", scheme, err)
			}
			if ack["payload"].(map[string]any)["state"] != "accepted" {
				client.Close()
				t.Fatalf("%s ack: %v", scheme, ack)
			}
			if client.TLSInfo["active"] != true || client.TLSInfo["authorized"] != true {
				client.Close()
				t.Fatalf("%s client TLS info: %v", scheme, client.TLSInfo)
			}
			duplicate, err := client.SendEnvelope(envelope)
			client.Close()
			if err != nil || duplicate["payload"].(map[string]any)["state"] != "duplicate" {
				t.Fatalf("%s duplicate: %v %v", scheme, duplicate, err)
			}

			if _, err := ConnectClientOpts(ClientOptions{Endpoint: endpoint, Timeout: 5 * time.Second, CAFile: other.caFile}); err == nil {
				t.Fatalf("%s accepted an untrusted CA", scheme)
			} else if transportErr, ok := err.(*Error); !ok || transportErr.Code != "E_TLS" {
				t.Fatalf("%s wrong-CA error: %v", scheme, err)
			}
			if _, err := ConnectClientOpts(ClientOptions{
				Endpoint: endpoint, Timeout: 5 * time.Second, CAFile: good.caFile, ServerName: "wrong.example",
			}); err == nil {
				t.Fatalf("%s accepted a hostname mismatch", scheme)
			}
		}()
		if !cleanup {
			t.Fatalf("%s did not exercise the server", scheme)
		}
	}

	// Expired server certificate: the client must reject it.
	expiredServer, expiredEndpoint, err := StartServer(ServerOptions{
		Listen:      "wss://127.0.0.1:0/mf",
		Trust:       trust,
		StateDir:    t.TempDir(),
		Realm:       "wsl-b",
		TLSCertFile: expired.certFile,
		TLSKeyFile:  expired.keyFile,
	})
	if err != nil {
		t.Fatalf("expired server start: %v", err)
	}
	defer expiredServer.Close()
	if _, err := ConnectClientOpts(ClientOptions{
		Endpoint: expiredEndpoint, Timeout: 5 * time.Second, CAFile: expired.caFile,
	}); err == nil {
		t.Fatal("expired certificate was accepted")
	}

	// A secure endpoint without a CA fails closed; TLS material without a
	// secure endpoint is a configuration error.
	if _, err := ConnectClientOpts(ClientOptions{Endpoint: expiredEndpoint, Timeout: 5 * time.Second}); err == nil {
		t.Fatal("TLS without --tls-ca was accepted")
	}
	rik2 := newTestRik(t, "win-a", "rik-win-a-tls2")
	if _, _, err := StartServer(ServerOptions{
		Listen: "tcp://127.0.0.1:0", Trust: testTrust(t, rik2), StateDir: t.TempDir(),
		TLSCertFile: good.certFile, TLSKeyFile: good.keyFile,
	}); err == nil {
		t.Fatal("TLS material on a plaintext endpoint was accepted")
	}
}
