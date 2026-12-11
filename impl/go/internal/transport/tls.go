package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"time"
)

// TLS material and trust helpers for the WSS/TLS transport slice.
//
// Semantics are shared with the Node implementation (docs/transport-v0.md §13):
//   - the server presents a leaf certificate; the client verifies it against a
//     caller-pinned CA file (--tls-ca), never the system trust store;
//   - the certificate host must match the endpoint host (127.0.0.1, IP SAN) or
//     an explicit --tls-server-name;
//   - there is no client certificate / mTLS; the envelope certificate/SAK
//     chain remains the only client identity proof;
//   - TLS 1.2 is the floor; negotiated protocol and cipher are reported, not
//     assumed.

const minTLSVersion = tls.VersionTLS12

type tlsMaterial struct {
	certificate tls.Certificate
	leaf        *x509.Certificate
	fingerprint string
}

func loadServerMaterial(certFile, keyFile string) (*tlsMaterial, error) {
	if certFile == "" || keyFile == "" {
		return nil, &Error{Code: "E_TLS_CONFIG", Message: "TLS requires --tls-cert <pem> and --tls-key <pem>"}
	}
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, &Error{Code: "E_TLS_CONFIG", Message: "cannot load TLS certificate/key pair: " + err.Error()}
	}
	if len(certificate.Certificate) == 0 {
		return nil, &Error{Code: "E_TLS_CONFIG", Message: "TLS certificate chain is empty"}
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, &Error{Code: "E_TLS_CONFIG", Message: "cannot parse server certificate: " + err.Error()}
	}
	sum := sha256.Sum256(leaf.Raw)
	return &tlsMaterial{
		certificate: certificate,
		leaf:        leaf,
		fingerprint: "SHA256:" + hex.EncodeToString(sum[:]),
	}, nil
}

func (m *tlsMaterial) serverConfig() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{m.certificate},
		MinVersion:   minTLSVersion,
	}
}

func (m *tlsMaterial) info() map[string]any {
	san := make([]string, 0, len(m.leaf.DNSNames)+len(m.leaf.IPAddresses))
	for _, name := range m.leaf.DNSNames {
		san = append(san, "DNS:"+name)
	}
	for _, ip := range m.leaf.IPAddresses {
		san = append(san, "IP:"+ip.String())
	}
	return map[string]any{
		"active":           true,
		"min_version":      tlsVersionName(minTLSVersion),
		"cert_fingerprint": m.fingerprint,
		"cert_subject_cn":  m.leaf.Subject.CommonName,
		"cert_issuer_cn":   m.leaf.Issuer.CommonName,
		"cert_san":         san,
		"cert_valid_from":  m.leaf.NotBefore.UTC().Format(time.RFC3339),
		"cert_valid_to":    m.leaf.NotAfter.UTC().Format(time.RFC3339),
	}
}

// loadCAPool reads a PEM CA bundle and replaces the system root store. A file
// with no certificate is an error; there is no silent fallback.
func loadCAPool(caFile string) (*x509.CertPool, int, error) {
	if caFile == "" {
		return nil, 0, &Error{Code: "E_TLS_CONFIG", Message: "--tls-ca <pem> is required for TLS/WSS"}
	}
	data, err := os.ReadFile(caFile)
	if err != nil {
		return nil, 0, &Error{Code: "E_TLS_CONFIG", Message: "cannot read TLS CA file: " + err.Error()}
	}
	pool := x509.NewCertPool()
	count := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, 0, &Error{Code: "E_TLS_CONFIG", Message: "TLS CA file contains an invalid certificate: " + err.Error()}
		}
		pool.AddCert(certificate)
		count++
	}
	if count == 0 {
		return nil, 0, &Error{Code: "E_TLS_CONFIG", Message: "TLS CA file has no CERTIFICATE block"}
	}
	return pool, count, nil
}

func clientTLSConfig(caFile, serverName string) (*tls.Config, error) {
	pool, _, err := loadCAPool(caFile)
	if err != nil {
		return nil, err
	}
	if serverName == "" {
		serverName = "127.0.0.1"
	}
	return &tls.Config{
		RootCAs:    pool,
		ServerName: serverName,
		MinVersion: minTLSVersion,
	}, nil
}

func tlsVersionName(version uint16) string {
	switch version {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS10:
		return "TLSv1.0"
	default:
		return fmt.Sprintf("0x%04x", version)
	}
}

func tlsInfoOf(conn *tls.Conn) map[string]any {
	state := conn.ConnectionState()
	info := map[string]any{
		"active":     true,
		"protocol":   tlsVersionName(state.Version),
		"cipher":     tls.CipherSuiteName(state.CipherSuite),
		"authorized": len(state.VerifiedChains) > 0,
	}
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		sum := sha256.Sum256(leaf.Raw)
		info["peer_fingerprint"] = "SHA256:" + hex.EncodeToString(sum[:])
		info["peer_subject_cn"] = leaf.Subject.CommonName
	}
	return info
}

func tlsHandshake(conn *tls.Conn, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if err := conn.Handshake(); err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	return nil
}

// tlsSchemeError explains why TLS is not layered over a non-TCP binding.
func tlsSchemeError(scheme string) error {
	return &Error{
		Code:    "E_UNSUPPORTED",
		Message: fmt.Sprintf("TLS is not defined over %s://; use tls:// or wss://", scheme),
	}
}

// rawListenAddr returns the TCP host:port for a parsed endpoint.
func rawListenAddr(info endpointInfo) string {
	return net.JoinHostPort(info.Host, fmt.Sprintf("%d", info.Port))
}
