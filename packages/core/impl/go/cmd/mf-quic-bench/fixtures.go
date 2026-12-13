package main

// Bench-only fixture generation. The transport package keeps its fixture
// helpers in _test.go files, so this command carries a small standalone copy of
// the same envelope/cert/TLS shapes. It does not change or bypass the frozen
// mf/0 admission path: the generated envelopes are verified by the real server
// exactly like any other sender.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"mailfabric.local/impl-go/internal/transport"
)

const (
	benchRealm      = "win-a"
	benchPeerRealm  = "wsl-b"
	benchServerName = "127.0.0.1"
	benchSubjectID  = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f74"
)

type benchWorld struct {
	dir        string
	trustFile  string
	serverCert string
	serverKey  string
	clientCA   string
	clientCert string
	clientKey  string
	rik        *benchRIK
	identity   *benchIdentity
}

type benchRIK struct {
	realm       string
	keyID       string
	pub         ed25519.PublicKey
	priv        ed25519.PrivateKey
	fingerprint string
}

type benchIdentity struct {
	realm       string
	subjectID   string
	keyID       string
	sakPub      ed25519.PublicKey
	sakPriv     ed25519.PrivateKey
	certB64     string
	fingerprint string
}

func fingerprintOf(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

func newBenchRIK() (*benchRIK, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate RIK: %w", err)
	}
	return &benchRIK{
		realm:       benchRealm,
		keyID:       "rik-win-a-quic-bench",
		pub:         pub,
		priv:        priv,
		fingerprint: fingerprintOf(pub),
	}, nil
}

func newBenchIdentity(rik *benchRIK) (*benchIdentity, error) {
	sakPub, sakPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate SAK: %w", err)
	}
	now := time.Now().UTC()
	body := map[string]any{
		"v":            0,
		"type":         "sak-cert",
		"realm":        rik.realm,
		"subject":      map[string]any{"kind": "session", "id": benchSubjectID},
		"sak_pub":      base64.RawURLEncoding.EncodeToString(sakPub),
		"capabilities": []any{"send"},
		"valid_from":   now.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z"),
		"valid_until":  now.Add(30 * 24 * time.Hour).Format("2006-01-02T15:04:05.000Z"),
		"rik_key_id":   rik.keyID,
	}
	canonical, err := transport.CanonicalizeJSON(body)
	if err != nil {
		return nil, fmt.Errorf("canonicalize cert: %w", err)
	}
	cert := map[string]any{}
	for key, value := range body {
		cert[key] = value
	}
	cert["sig"] = map[string]any{
		"alg":    "Ed25519",
		"key_id": rik.keyID,
		"value":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(rik.priv, canonical)),
	}
	raw, err := json.Marshal(cert)
	if err != nil {
		return nil, fmt.Errorf("marshal cert: %w", err)
	}
	return &benchIdentity{
		realm:       rik.realm,
		subjectID:   benchSubjectID,
		keyID:       "sak-" + rik.realm + "-" + benchSubjectID,
		sakPub:      sakPub,
		sakPriv:     sakPriv,
		certB64:     base64.RawURLEncoding.EncodeToString(raw),
		fingerprint: rik.fingerprint,
	}, nil
}

// benchEnvelope builds one signed mf/0 envelope. index must be unique inside a
// benchmark run; it feeds both the UUID-shaped id and the replay nonce.
func benchEnvelope(identity *benchIdentity, index int, bodySize int) ([]byte, error) {
	now := time.Now().UTC()
	body := make([]byte, bodySize)
	for i := range body {
		body[i] = 'a'
	}
	envelope := map[string]any{
		"v":          0,
		"id":         fmt.Sprintf("0193f1a2-7c4d-7e8f-9a01-%012x", index),
		"issued_at":  now.Add(-2 * time.Second).Format("2006-01-02T15:04:05.000Z"),
		"expires_at": now.Add(24 * time.Hour).Format("2006-01-02T15:04:05.000Z"),
		"from": map[string]any{
			"realm":  identity.realm,
			"kind":   "session",
			"id":     identity.subjectID,
			"key_id": identity.keyID,
		},
		"to":        map[string]any{"realm": benchPeerRealm, "kind": "role", "id": "ops"},
		"topic":     "task",
		"body":      string(body),
		"body_type": "text/plain",
		"reply_to":  nil,
		"expect":    "ack",
		"seq":       index,
		"nonce":     fmt.Sprintf("%022d", index),
		"headers":   map[string]any{"classification": "internal"},
		"ext":       map[string]any{},
	}
	canonical, err := transport.CanonicalizeJSON(envelope)
	if err != nil {
		return nil, fmt.Errorf("canonicalize envelope: %w", err)
	}
	envelope["sig"] = map[string]any{
		"alg":    "Ed25519",
		"key_id": identity.keyID,
		"value":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(identity.sakPriv, canonical)),
	}
	envelope["cert"] = map[string]any{
		"sak_cert":        identity.certB64,
		"rik_fingerprint": identity.fingerprint,
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		return nil, fmt.Errorf("marshal envelope: %w", err)
	}
	return raw, nil
}

func writeEnvelopePool(path string, identity *benchIdentity, bodySize, count int) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()
	for i := 1; i <= count; i++ {
		raw, err := benchEnvelope(identity, i, bodySize)
		if err != nil {
			return err
		}
		if _, err := file.Write(raw); err != nil {
			return err
		}
		if _, err := file.Write([]byte{'\n'}); err != nil {
			return err
		}
	}
	return file.Sync()
}

func writePEM(path, blockType string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600)
}

type benchCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newBenchCA(commonName string) (*benchCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, fmt.Errorf("CA serial: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"mail-fabric bench"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, fmt.Errorf("create CA: %w", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse CA: %w", err)
	}
	return &benchCA{cert: certificate, key: key}, nil
}

func writeBenchCA(dir, name string, ca *benchCA) (string, error) {
	path := filepath.Join(dir, name)
	if err := writePEM(path, "CERTIFICATE", ca.cert.Raw); err != nil {
		return "", err
	}
	return path, nil
}

func newBenchLeaf(ca *benchCA, commonName string, ips []net.IP, dns []string, usage x509.ExtKeyUsage) (certDER []byte, keyDER []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, fmt.Errorf("leaf serial: %w", err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"mail-fabric bench"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		IPAddresses:           ips,
		DNSNames:              dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return nil, nil, fmt.Errorf("create leaf certificate: %w", err)
	}
	keyDER, err = x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	return der, keyDER, nil
}

func writeBenchLeaf(dir, name string, certDER, keyDER []byte) (certFile, keyFile string, err error) {
	certFile = filepath.Join(dir, name+"-cert.pem")
	keyFile = filepath.Join(dir, name+"-key.pem")
	if err := writePEM(certFile, "CERTIFICATE", certDER); err != nil {
		return "", "", err
	}
	if err := writePEM(keyFile, "EC PRIVATE KEY", keyDER); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

// generateBenchWorld writes the trust file, server mTLS material and client
// mTLS material into dir. All keys are ephemeral and stay outside the
// repository.
func generateBenchWorld(dir string) (*benchWorld, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	rik, err := newBenchRIK()
	if err != nil {
		return nil, err
	}
	identity, err := newBenchIdentity(rik)
	if err != nil {
		return nil, err
	}

	trust := map[string]any{
		"v": 0,
		"realms": map[string]any{
			rik.realm: map[string]any{
				"rik_key_id":       rik.keyID,
				"rik_pub":          base64.RawURLEncoding.EncodeToString(rik.pub),
				"rik_fingerprint":  rik.fingerprint,
				"revoked_key_ids":  []string{},
				"revoked_sak_pubs": []string{},
			},
		},
	}
	trustRaw, err := json.MarshalIndent(trust, "", "  ")
	if err != nil {
		return nil, err
	}
	trustFile := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(trustFile, trustRaw, 0o600); err != nil {
		return nil, err
	}

	serverCA, err := newBenchCA("mf-bench-server-ca")
	if err != nil {
		return nil, err
	}
	clientCA, err := newBenchCA("mf-bench-client-ca")
	if err != nil {
		return nil, err
	}
	if _, err := writeBenchCA(dir, "server-ca.pem", serverCA); err != nil {
		return nil, err
	}
	clientCAFile, err := writeBenchCA(dir, "client-ca.pem", clientCA)
	if err != nil {
		return nil, err
	}
	serverCertDER, serverKeyDER, err := newBenchLeaf(serverCA, benchServerName,
		[]net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"}, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	serverCert, serverKey, err := writeBenchLeaf(dir, "server", serverCertDER, serverKeyDER)
	if err != nil {
		return nil, err
	}
	clientCertDER, clientKeyDER, err := newBenchLeaf(clientCA, "mf-bench-client", nil, nil, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, err
	}
	clientCert, clientKey, err := writeBenchLeaf(dir, "client", clientCertDER, clientKeyDER)
	if err != nil {
		return nil, err
	}

	return &benchWorld{
		dir:        dir,
		trustFile:  trustFile,
		serverCert: serverCert,
		serverKey:  serverKey,
		clientCA:   clientCAFile,
		clientCert: clientCert,
		clientKey:  clientKey,
		rik:        rik,
		identity:   identity,
	}, nil
}

// caFile is the CA the client pins for the server certificate (server-ca.pem).
func (w *benchWorld) caFile() string {
	return filepath.Join(w.dir, "server-ca.pem")
}
