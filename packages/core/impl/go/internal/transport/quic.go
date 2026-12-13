package transport

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// QUIC binding for the frozen mf/0 transport.
//
// One client-opened bidirectional QUIC stream carries the unchanged
// length-prefixed mf/0 frame stream. The stream is adapted to net.Conn, so
// Server.handle and Client reuse the same frame codec, hello exchange,
// trust/SAK admission, replay cache and one-fsync journal as every other
// binding. QUIC is always TLS 1.3 with ALPN "mf/0"; there is no plaintext mode.
// The client pins the server CA through --tls-ca and records the peer leaf
// fingerprint in the hello/transport facts.
//
// mTLS reuses the tls:// / wss:// semantics: --tls-client-ca on the listener
// makes a currently valid client certificate chained to that CA mandatory
// (quicServerConfig), and --tls-client-cert/--tls-client-key on the client
// presents one (clientTLSConfig). TLS 1.3 can reject a client certificate
// after the client Finished; that post-handshake alert is classified as E_TLS
// before any mf/0 frame (isQUICTLSError/quicChannelError).
//
// Scope: one stream per connection, one envelope request/response per stream,
// no 0-RTT, no connection migration, no datagrams, no multi-stream
// multiplexing. Node remains unchanged and does not claim QUIC.
const quicALPN = "mf/0"

func quicConfig() *quic.Config {
	return &quic.Config{
		HandshakeIdleTimeout: 10 * time.Second,
		MaxIdleTimeout:       30 * time.Second,
		Allow0RTT:            false,
	}
}

// quicStreamConn adapts one QUIC stream to net.Conn. Read/Write map to the
// stream; LocalAddr/RemoteAddr map to the QUIC connection.
type quicStreamConn struct {
	conn    *quic.Conn
	stream  *quic.Stream
	tlsInfo map[string]any

	closeOnce sync.Once
}

func newQUICStreamConn(conn *quic.Conn, stream *quic.Stream) *quicStreamConn {
	state := conn.ConnectionState()
	return &quicStreamConn{
		conn:    conn,
		stream:  stream,
		tlsInfo: quicTLSInfo(state),
	}
}

func (c *quicStreamConn) Read(p []byte) (int, error)  { return c.stream.Read(p) }
func (c *quicStreamConn) Write(p []byte) (int, error) { return c.stream.Write(p) }

func (c *quicStreamConn) Close() error {
	c.closeOnce.Do(func() {
		// Close the write side first so the peer receives the pending ack/FIN.
		// Tearing down the QUIC connection immediately can discard in-flight
		// stream data, so the connection close is deferred briefly.
		_ = c.stream.Close()
		go func() {
			select {
			case <-c.conn.Context().Done():
			case <-time.After(250 * time.Millisecond):
			}
			_ = c.conn.CloseWithError(quic.ApplicationErrorCode(0), "")
		}()
	})
	return nil
}

func (c *quicStreamConn) LocalAddr() net.Addr  { return c.conn.LocalAddr() }
func (c *quicStreamConn) RemoteAddr() net.Addr { return c.conn.RemoteAddr() }

func (c *quicStreamConn) SetDeadline(t time.Time) error {
	if err := c.stream.SetReadDeadline(t); err != nil {
		return err
	}
	return c.stream.SetWriteDeadline(t)
}

func (c *quicStreamConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *quicStreamConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

func (c *quicStreamConn) transportTLSInfo() map[string]any {
	out := make(map[string]any, len(c.tlsInfo))
	for key, value := range c.tlsInfo {
		out[key] = value
	}
	return out
}

// quicListener adapts quic.Listener to net.Listener. Accept waits for the
// handshake and then for the client-opened bidirectional stream.
type quicListener struct {
	ln *quic.Listener
}

func listenQUIC(info endpointInfo, config *tls.Config) (net.Listener, string, error) {
	addr := net.JoinHostPort(info.Host, strconv.Itoa(info.Port))
	listener, err := quic.ListenAddr(addr, config, quicConfig())
	if err != nil {
		return nil, "", err
	}
	udpAddr, ok := listener.Addr().(*net.UDPAddr)
	if !ok || udpAddr.IP == nil || !udpAddr.IP.IsLoopback() {
		_ = listener.Close()
		return nil, "", errors.New("QUIC listener is not loopback")
	}
	return &quicListener{ln: listener}, fmt.Sprintf("quic://127.0.0.1:%d", udpAddr.Port), nil
}

func (l *quicListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.ln.Accept(context.Background())
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		stream, err := conn.AcceptStream(ctx)
		cancel()
		if err != nil {
			// A connection that never opens the mf/0 stream must not hold the
			// accept loop; close it and keep serving.
			_ = conn.CloseWithError(quic.ApplicationErrorCode(0), "no stream")
			continue
		}
		return newQUICStreamConn(conn, stream), nil
	}
}

func (l *quicListener) Close() error   { return l.ln.Close() }
func (l *quicListener) Addr() net.Addr { return l.ln.Addr() }

// quicServerConfig builds the TLS 1.3-only config required by QUIC. Unlike the
// TCP TLS path it pins ALPN mf/0 and refuses TLS 1.2.
func (m *tlsMaterial) quicServerConfig(clientCAPool *x509.CertPool) *tls.Config {
	config := &tls.Config{
		Certificates: []tls.Certificate{m.certificate},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{quicALPN},
	}
	if clientCAPool != nil {
		config.ClientCAs = clientCAPool
		config.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return config
}

// connectQUIC dials a quic:// endpoint with a pinned CA, verifies ALPN mf/0 and
// opens the single bidirectional stream used by the mf/0 frame stream.
func connectQUIC(opts ClientOptions, info endpointInfo) (net.Conn, map[string]any, error) {
	config, clientInfo, err := clientTLSConfig(opts.CAFile, opts.ServerName, opts.TLSCertFile, opts.TLSKeyFile)
	if err != nil {
		return nil, nil, err
	}
	config.MinVersion = tls.VersionTLS13
	config.NextProtos = []string{quicALPN}

	ctx, cancel := context.WithTimeout(context.Background(), opts.Timeout)
	defer cancel()
	addr := net.JoinHostPort(info.Host, strconv.Itoa(info.Port))
	conn, err := quic.DialAddr(ctx, addr, config, quicConfig())
	if err != nil {
		code := "E_UNAVAILABLE"
		if isQUICTLSError(err) {
			code = "E_TLS"
		}
		return nil, nil, &Error{Code: code, Message: "QUIC handshake failed: " + err.Error()}
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(0), "no stream")
		if isQUICTLSError(err) {
			return nil, nil, quicChannelError(err)
		}
		return nil, nil, &Error{Code: "E_UNAVAILABLE", Message: "QUIC stream open failed: " + err.Error()}
	}
	state := conn.ConnectionState()
	if state.TLS.NegotiatedProtocol != quicALPN {
		_ = conn.CloseWithError(quic.ApplicationErrorCode(0), "alpn mismatch")
		return nil, nil, &Error{
			Code:    "E_TLS",
			Message: fmt.Sprintf("QUIC ALPN mismatch: got %q, want %q", state.TLS.NegotiatedProtocol, quicALPN),
		}
	}
	tlsInfo := quicTLSInfo(state)
	for key, value := range clientInfo {
		tlsInfo[key] = value
	}
	return newQUICStreamConn(conn, stream), tlsInfo, nil
}

// isQUICTLSError reports whether err is a TLS-layer rejection carried over
// QUIC (handshake alert or a post-handshake certificate alert). TLS 1.3 servers
// can reject a client certificate after the client has already sent Finished,
// so this can surface on the first stream write/read rather than in DialAddr.
func isQUICTLSError(err error) bool {
	text := err.Error()
	return strings.Contains(text, "tls:") ||
		strings.Contains(text, "CRYPTO_ERROR") ||
		strings.Contains(text, "application protocol")
}

// quicChannelError classifies a post-handshake QUIC failure. A TLS alert is an
// E_TLS rejection; anything else is returned unchanged so callers keep the
// transport error they had.
func quicChannelError(err error) error {
	if isQUICTLSError(err) {
		return &Error{Code: "E_TLS", Message: "QUIC TLS channel failed before hello: " + err.Error()}
	}
	return err
}

// quicTLSInfo reports the negotiated QUIC/TLS facts recorded in hello and the
// transport ready/status output. Nothing is inferred: version, ALPN, cipher and
// the peer certificate come from the live connection state.
func quicTLSInfo(state quic.ConnectionState) map[string]any {
	tlsState := state.TLS
	info := map[string]any{
		"active":            true,
		"transport":         "quic",
		"version":           "QUIC" + quicVersionLabel(state.Version),
		"quic_version":      quicVersionLabel(state.Version),
		"min_version":       tlsVersionName(tls.VersionTLS13),
		"protocol":          tlsVersionName(tlsState.Version),
		"cipher":            tls.CipherSuiteName(tlsState.CipherSuite),
		"alpn":              tlsState.NegotiatedProtocol,
		"cert_pin":          "pinned-ca",
		"authorized":        len(tlsState.VerifiedChains) > 0,
		"peer_cert_present": len(tlsState.PeerCertificates) > 0,
	}
	if tlsState.ServerName != "" {
		info["server_name"] = tlsState.ServerName
	}
	if len(tlsState.PeerCertificates) > 0 {
		leaf := tlsState.PeerCertificates[0]
		info["peer_fingerprint"] = fingerprintOfCert(leaf)
		info["peer_subject_cn"] = leaf.Subject.CommonName
	}
	return info
}

func fingerprintOfCert(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

func quicVersionLabel(version quic.Version) string {
	switch uint32(version) {
	case 0x1:
		return "v1"
	case 0x6b3343cf:
		return "v2"
	default:
		return fmt.Sprintf("0x%08x", uint32(version))
	}
}

// quicInfo is the server-side ready-line shape. It mirrors tlsMaterial.info but
// states the QUIC mandatory TLS 1.3 / ALPN facts instead of the TCP TLS floor.
func (m *tlsMaterial) quicInfo(clientCACount int) map[string]any {
	info := m.info(clientCACount)
	info["transport"] = "quic"
	info["version"] = "QUICv1"
	info["min_version"] = tlsVersionName(tls.VersionTLS13)
	info["alpn"] = quicALPN
	info["cert_pin"] = "pinned-ca"
	return info
}

// ensure the stream adapter satisfies the interfaces the transport uses.
var _ net.Conn = (*quicStreamConn)(nil)
var _ io.ReadWriteCloser = (*quicStreamConn)(nil)
