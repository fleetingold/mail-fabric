package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type testClientMaterial struct {
	certFile string
	keyFile  string
}

// newTestClientMaterial issues a clientAuth leaf signed by caCert/caKey. A nil
// CA creates a self-signed client certificate (an untrusted identity).
func newTestClientMaterial(t *testing.T, caCert *x509.Certificate, caKey *ecdsa.PrivateKey, commonName string, notBefore, notAfter time.Time) testClientMaterial {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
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
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	parent := caCert
	signer := caKey
	if parent == nil {
		parent = template
		signer = key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}
	dir := t.TempDir()
	material := testClientMaterial{
		certFile: filepath.Join(dir, "client.pem"),
		keyFile:  filepath.Join(dir, "client.key.pem"),
	}
	writePEM(t, material.certFile, "CERTIFICATE", der)
	writePEM(t, material.keyFile, "EC PRIVATE KEY", keyDER)
	return material
}

// TestMTLS proves that --tls-client-ca makes a verified client certificate
// mandatory and that the no-cert, unknown-CA, expired and self-signed cases are
// rejected during the TLS handshake, before the mf hello.
func TestMTLS(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-mtls")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72", testIdentityOptions{})
	trust := testTrust(t, rik)

	now := time.Now()
	serverCA, serverCAKey, _ := newTestCA(t, "server-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	serverMaterial := newTestServerMaterial(t, serverCA, serverCAKey, now.Add(-time.Hour), now.Add(30*24*time.Hour),
		[]net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	clientCA, clientCAKey, clientCAFile := newTestCA(t, "client-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	valid := newTestClientMaterial(t, clientCA, clientCAKey, "mf-valid-client", now.Add(-time.Hour), now.Add(24*time.Hour))
	// The "unknown CA" certificate is signed by a different key that carries the
	// trusted CA's distinguished name: the client therefore offers it, and the
	// server must reject it on chain verification (a forged/unknown anchor).
	otherCA, otherCAKey, _ := newTestCA(t, "client-ca", now.Add(-time.Hour), now.Add(30*24*time.Hour))
	unknown := newTestClientMaterial(t, otherCA, otherCAKey, "mf-unknown-ca-client", now.Add(-time.Hour), now.Add(24*time.Hour))
	expired := newTestClientMaterial(t, clientCA, clientCAKey, "mf-expired-client", now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	selfSigned := newTestClientMaterial(t, nil, nil, "mf-self-signed-client", now.Add(-time.Hour), now.Add(24*time.Hour))

	// mTLS configuration is rejected on a plaintext endpoint.
	if _, _, err := StartServer(ServerOptions{
		Listen:          "tcp://127.0.0.1:0",
		Trust:           trust,
		StateDir:        t.TempDir(),
		TLSClientCAFile: clientCAFile,
	}); err == nil {
		t.Fatal("--tls-client-ca on a plaintext endpoint was accepted")
	} else if transportErr, ok := err.(*Error); !ok || transportErr.Code != "E_TLS_CONFIG" {
		t.Fatalf("wrong plaintext mTLS error: %v", err)
	}

	for _, scheme := range []string{"tls", "wss"} {
		listen := scheme + "://127.0.0.1:0"
		if scheme == "wss" {
			listen += "/mf"
		}
		var mu sync.Mutex
		var handshakeErrors []error
		server, endpoint, err := StartServer(ServerOptions{
			Listen:          listen,
			Trust:           trust,
			StateDir:        t.TempDir(),
			Realm:           "wsl-b",
			TLSCertFile:     serverMaterial.certFile,
			TLSKeyFile:      serverMaterial.keyFile,
			TLSClientCAFile: clientCAFile,
			TLSHandshakeError: func(handshakeErr error) {
				mu.Lock()
				handshakeErrors = append(handshakeErrors, handshakeErr)
				mu.Unlock()
			},
		})
		if err != nil {
			t.Fatalf("%s mTLS start: %v", scheme, err)
		}
		func() {
			defer server.Close()
			info := server.TLSInfo()
			if info["client_cert_required"] != true {
				t.Fatalf("%s mTLS not required in TLSInfo: %v", scheme, info)
			}
			if info["client_ca_count"] != 1 {
				t.Fatalf("%s client CA count: %v", scheme, info)
			}

			client, err := ConnectClientOpts(ClientOptions{
				Endpoint:    endpoint,
				Timeout:     5 * time.Second,
				CAFile:      serverMaterial.caFile,
				TLSCertFile: valid.certFile,
				TLSKeyFile:  valid.keyFile,
			})
			if err != nil {
				t.Fatalf("%s valid client connect: %v", scheme, err)
			}
			envelope := newTestEnvelope(t, identity, map[string]any{"nonce": "UUUUUUUUUUUUUUUUUUUUUU"}, nil)
			ack, err := client.SendEnvelope(envelope)
			if err != nil {
				client.Close()
				t.Fatalf("%s valid client send: %v", scheme, err)
			}
			if ack["payload"].(map[string]any)["state"] != "accepted" {
				client.Close()
				t.Fatalf("%s valid client ack: %v", scheme, ack)
			}
			if client.TLSInfo["client_cert_subject_cn"] != "mf-valid-client" {
				client.Close()
				t.Fatalf("%s client certificate not reported: %v", scheme, client.TLSInfo)
			}
			transportInfo, _ := client.Hello["transport"].(map[string]any)
			serverTLS, _ := transportInfo["tls"].(map[string]any)
			if serverTLS["peer_subject_cn"] != "mf-valid-client" || serverTLS["authorized"] != true {
				client.Close()
				t.Fatalf("%s server-side client identity: %v", scheme, serverTLS)
			}
			duplicate, err := client.SendEnvelope(envelope)
			client.Close()
			if err != nil || duplicate["payload"].(map[string]any)["state"] != "duplicate" {
				t.Fatalf("%s valid client duplicate: %v %v", scheme, duplicate, err)
			}

			// A client certificate without its key is a configuration error,
			// never a silent downgrade to no client certificate.
			if _, err := ConnectClientOpts(ClientOptions{
				Endpoint:    endpoint,
				Timeout:     5 * time.Second,
				CAFile:      serverMaterial.caFile,
				TLSCertFile: valid.certFile,
			}); err == nil {
				t.Fatalf("%s accepted a client certificate without a key", scheme)
			} else if transportErr, ok := err.(*Error); !ok || transportErr.Code != "E_TLS_CONFIG" {
				t.Fatalf("%s half client pair error: %v", scheme, err)
			}

			cases := []struct {
				name string
				cert string
				key  string
				want string
				// Go's TLS client does not offer a certificate whose issuer is not
				// in the server's acceptable-CA list. The self-signed case is
				// therefore driven by a raw tls.Client that offers the certificate
				// unconditionally, so the server-side rejection is still exercised.
				rawClient bool
			}{
				{"no-cert", "", "", "certificate", false},
				{"unknown-ca", unknown.certFile, unknown.keyFile, "unknown authority", false},
				{"expired", expired.certFile, expired.keyFile, "expired", false},
				{"self-signed", selfSigned.certFile, selfSigned.keyFile, "unknown authority", true},
			}
			roots, _, err := loadCAPool(serverMaterial.caFile)
			if err != nil {
				t.Fatalf("%s load server CA: %v", scheme, err)
			}
			for _, testCase := range cases {
				mu.Lock()
				before := len(handshakeErrors)
				mu.Unlock()
				if testCase.rawClient {
					pair, err := tls.LoadX509KeyPair(testCase.cert, testCase.key)
					if err != nil {
						t.Fatalf("%s %s: load pair: %v", scheme, testCase.name, err)
					}
					if err := dialTLSWithRawClient(endpoint, pair, roots); err == nil {
						t.Fatalf("%s %s: self-signed client certificate was accepted", scheme, testCase.name)
					}
				} else if _, err := ConnectClientOpts(ClientOptions{
					Endpoint:    endpoint,
					Timeout:     5 * time.Second,
					CAFile:      serverMaterial.caFile,
					TLSCertFile: testCase.cert,
					TLSKeyFile:  testCase.key,
				}); err == nil {
					t.Fatalf("%s %s: client certificate was accepted", scheme, testCase.name)
				} else if transportErr, ok := err.(*Error); !ok || transportErr.Code != "E_TLS" {
					t.Fatalf("%s %s: wrong error: %v", scheme, testCase.name, err)
				}
				message := waitHandshakeError(t, &mu, &handshakeErrors, before, testCase.want)
				if !strings.Contains(message, testCase.want) {
					t.Fatalf("%s %s: server reason %q does not contain %q", scheme, testCase.name, message, testCase.want)
				}
			}
		}()
	}
}

// TestConnectClientConfigErrorDoesNotDial pins the client-side ordering: a half
// certificate/key pair is E_TLS_CONFIG and must not open a socket. Before this
// ordering was enforced, the probe dial was accepted and closed before the TLS
// handshake; the server recorded it as a handshake EOF, which TestMTLS could
// then attribute to its next case.
func TestConnectClientConfigErrorDoesNotDial(t *testing.T) {
	now := time.Now()
	clientCA, clientCAKey, clientCAFile := newTestCA(t, "client-ca", now.Add(-time.Hour), now.Add(time.Hour))
	valid := newTestClientMaterial(t, clientCA, clientCAKey, "mf-half-pair", now.Add(-time.Hour), now.Add(time.Hour))

	// Reserve a port and release it: a client that dials first sees a
	// connection error, while a client that validates first returns
	// E_TLS_CONFIG without touching the endpoint.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	endpoint := "tls://" + listener.Addr().String()
	_ = listener.Close()

	_, err = ConnectClientOpts(ClientOptions{
		Endpoint:    endpoint,
		Timeout:     500 * time.Millisecond,
		CAFile:      clientCAFile,
		TLSCertFile: valid.certFile,
	})
	transportErr, ok := err.(*Error)
	if !ok || transportErr.Code != "E_TLS_CONFIG" {
		t.Fatalf("half client pair: want E_TLS_CONFIG without dialing, got %v", err)
	}
}

// dialTLSWithRawClient performs only the TLS handshake and offers cert
// unconditionally, bypassing the transport client's certificate selection.
func dialTLSWithRawClient(endpoint string, cert tls.Certificate, roots *x509.CertPool) error {
	info, err := parseEndpoint(endpoint)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", rawListenAddr(info), 5*time.Second)
	if err != nil {
		return err
	}
	config := &tls.Config{
		RootCAs:    roots,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
	}
	tlsConn := tls.Client(conn, config)
	defer tlsConn.Close()
	if err := tlsConn.Handshake(); err != nil {
		return err
	}
	// TLS 1.3 servers can send Finished before validating the client
	// certificate. Write one byte and read: the server's alert (or close) is the
	// observable rejection.
	_ = tlsConn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := tlsConn.Write([]byte{0}); err != nil {
		return err
	}
	_, err = tlsConn.Read(make([]byte, 1))
	return err
}

// waitHandshakeError waits (briefly) for the server-side handshake error that
// contains want and was recorded after the before index, and returns its
// message. Matching the expected reason instead of taking the newest error
// keeps an unrelated handshake failure (for example a probe connection closed
// before its handshake) from being attributed to this case; if no matching
// error appears the failure lists every reason that was observed.
func waitHandshakeError(t *testing.T, mu *sync.Mutex, errors *[]error, before int, want string) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		var message string
		observed := make([]string, 0, len(*errors))
		for index, item := range *errors {
			if index < before {
				continue
			}
			text := item.Error()
			observed = append(observed, text)
			if message == "" && strings.Contains(text, want) {
				message = text
			}
		}
		mu.Unlock()
		if message != "" {
			return message
		}
		if time.Now().After(deadline) {
			t.Fatalf("server recorded no TLS handshake error containing %q after %d: observed %v", want, before, observed)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
