package transport

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

// ClientOptions configures a transport client. TLS trust is pinned: CAFile
// (--tls-ca) replaces the system root store, and ServerName (--tls-server-name)
// overrides the endpoint host for certificate identity. TLSCertFile/TLSKeyFile
// (--tls-client-cert/--tls-client-key) present a client certificate for an
// mTLS listener; both are required together.
type ClientOptions struct {
	Endpoint     string
	VersionMin   int
	VersionMax   int
	Timeout      time.Duration
	CAFile       string
	ServerName   string
	TLSCertFile  string
	TLSKeyFile   string
	Capabilities []string
}

// Client is a minimal local transport client.
type Client struct {
	conn     net.Conn
	Hello    map[string]any
	Binding  string
	Endpoint string
	TLSInfo  map[string]any
}

// ConnectClient dials endpoint, performs the hello handshake and returns a
// client ready to send envelopes. It keeps the historical signature; TLS/WSS
// callers should use ConnectClientOpts with a CA file.
func ConnectClient(endpoint string, versionMin, versionMax int, timeout time.Duration) (*Client, error) {
	return ConnectClientOpts(ClientOptions{
		Endpoint:   endpoint,
		VersionMin: versionMin,
		VersionMax: versionMax,
		Timeout:    timeout,
	})
}

// ConnectClientOpts dials an endpoint, layers TLS and/or WebSocket when the
// scheme requires it, and performs the hello handshake.
func ConnectClientOpts(opts ClientOptions) (*Client, error) {
	if opts.Endpoint == "" {
		return nil, &Error{Code: "E_PROTO", Message: "transport endpoint is required"}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	parsed, err := parseEndpoint(opts.Endpoint)
	if err != nil {
		return nil, err
	}
	var conn net.Conn
	var info endpointInfo
	var tlsInfo map[string]any
	var tlsConfig *tls.Config
	var clientInfo map[string]any
	tlsOverlay := parsed.Secure && !parsed.QUIC
	if tlsOverlay {
		// Validate CA/certificate/key material before dialing. A configuration
		// error must be reported without opening a socket: a probe connection
		// that is closed before the handshake would otherwise show up on the
		// server as a TLS handshake EOF and be misattributed to the next
		// caller (see TestMTLS).
		tlsConfig, clientInfo, err = clientTLSConfig(opts.CAFile, opts.ServerName, opts.TLSCertFile, opts.TLSKeyFile)
		if err != nil {
			return nil, err
		}
	}
	if parsed.QUIC {
		// The QUIC handshake is the TLS handshake; it must not be wrapped in
		// tls.Client a second time. connectQUIC returns the live TLS facts.
		conn, tlsInfo, err = connectQUIC(opts, parsed)
		info = parsed
	} else {
		conn, info, err = dialEndpoint(opts.Endpoint, opts.Timeout)
		tlsInfo = map[string]any{"active": false}
	}
	if err != nil {
		return nil, err
	}
	closeOnError := func(err error) (*Client, error) {
		_ = conn.Close()
		return nil, err
	}
	if tlsOverlay {
		tlsConn := tls.Client(conn, tlsConfig)
		if err := tlsHandshake(tlsConn, opts.Timeout); err != nil {
			return closeOnError(&Error{Code: "E_TLS", Message: "TLS handshake failed: " + err.Error()})
		}
		conn = tlsConn
		tlsInfo = tlsInfoOf(tlsConn)
		for key, value := range clientInfo {
			tlsInfo[key] = value
		}
	}
	if info.WS {
		wsStream, err := dialWebSocket(conn, net.JoinHostPort(info.Host, fmt.Sprintf("%d", info.Port)), info.Path, opts.Timeout)
		if err != nil {
			// On wss, an mTLS rejection can arrive while reading the HTTP
			// upgrade response: the TLS alert or a connection reset fails the
			// read. Report that as a TLS channel failure instead of a WebSocket
			// protocol error; an HTTP-level rejection still exits as E_PROTO.
			if info.Secure && (strings.Contains(err.Error(), "remote error: tls:") ||
				strings.Contains(err.Error(), "invalid websocket upgrade response")) {
				return closeOnError(&Error{Code: "E_TLS", Message: "TLS channel failed before hello: " + err.Error()})
			}
			return closeOnError(err)
		}
		conn = wsStream
	}
	_ = conn.SetDeadline(time.Now().Add(opts.Timeout))
	client := &Client{conn: conn, Binding: info.Binding, Endpoint: info.Endpoint, TLSInfo: tlsInfo}
	capabilities := opts.Capabilities
	if capabilities == nil {
		// The v0 baseline. A policy-enabled sender adds policy/1 explicitly so a
		// receiver's R2 gate can tell "understood" from "silently ignored".
		capabilities = []string{"ack", "dedup"}
	}
	if err := WriteFrame(conn, map[string]any{
		"type":         "hello",
		"v":            0,
		"version":      map[string]int{"min": opts.VersionMin, "max": opts.VersionMax},
		"impl":         "go-client",
		"capabilities": capabilities,
		"transport":    map[string]any{"binding": info.Binding, "tls": tlsInfo},
	}); err != nil {
		if tlsOverlay {
			return closeOnError(&Error{Code: "E_TLS", Message: "TLS channel failed before hello: " + err.Error()})
		}
		if info.QUIC {
			return closeOnError(quicChannelError(err))
		}
		return closeOnError(err)
	}
	raw, err := ReadFrame(conn)
	if err != nil {
		if tlsOverlay {
			return closeOnError(&Error{Code: "E_TLS", Message: "TLS channel failed before hello: " + err.Error()})
		}
		if info.QUIC {
			return closeOnError(quicChannelError(err))
		}
		return closeOnError(err)
	}
	var frame map[string]any
	if err := json.Unmarshal(raw, &frame); err != nil {
		return closeOnError(protoError("hello response is not an object"))
	}
	if frame["type"] == "error" {
		code, message := frameError(frame)
		return closeOnError(&Error{Code: code, Message: message})
	}
	if frame["type"] != "hello" {
		return closeOnError(protoError("server did not answer hello"))
	}
	client.Hello = frame
	return client, nil
}

// SendEnvelope sends one envelope frame and returns the response frame. A
// response error frame is returned as both frame and *Error; an ack frame is
// returned with a nil error.
func (c *Client) SendEnvelope(envelope json.RawMessage) (map[string]any, error) {
	_ = c.conn.SetDeadline(time.Now().Add(60 * time.Second))
	if err := WriteFrame(c.conn, map[string]any{
		"type":      "envelope",
		"v":         0,
		"stream_id": 0,
		"envelope":  json.RawMessage(envelope),
	}); err != nil {
		return nil, err
	}
	raw, err := ReadFrame(c.conn)
	if err != nil {
		return nil, err
	}
	var frame map[string]any
	if err := json.Unmarshal(raw, &frame); err != nil {
		return nil, protoError("response is not an object")
	}
	if frame["type"] == "error" {
		code, message := frameError(frame)
		return frame, &Error{Code: code, Message: message}
	}
	return frame, nil
}

// HelloVersion reads the negotiated version from the hello response.
func (c *Client) HelloVersion() map[string]any {
	version, _ := c.Hello["version"].(map[string]any)
	return version
}

// HelloCapabilities reads the capability strings the server declared in hello.
func (c *Client) HelloCapabilities() []string {
	if c == nil || c.Hello == nil {
		return nil
	}
	items, ok := c.Hello["capabilities"].([]any)
	if !ok {
		return nil
	}
	capabilities := make([]string, 0, len(items))
	for _, item := range items {
		if text, ok := item.(string); ok {
			capabilities = append(capabilities, text)
		}
	}
	return capabilities
}

// Close closes the client connection.
func (c *Client) Close() error {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.Close()
}

func frameError(frame map[string]any) (string, string) {
	payload, _ := frame["payload"].(map[string]any)
	code, _ := payload["code"].(string)
	message, _ := payload["message"].(string)
	if code == "" {
		code = "E_PROTO"
	}
	if message == "" {
		message = "transport error"
	}
	return code, message
}
