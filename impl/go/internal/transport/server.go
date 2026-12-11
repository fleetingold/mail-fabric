package transport

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// ServerOptions configures the loopback transport server.
type ServerOptions struct {
	Listen       string
	PublicKeyB64 string
	StateDir     string
	Realm        string
	Broker       string
}

// Server is a running loopback listener.
type Server struct {
	ln      net.Listener
	journal *Journal
	opts    ServerOptions
	wg      sync.WaitGroup
	mu      sync.Mutex
	conns   map[net.Conn]struct{}
	done    chan struct{}
	once    sync.Once
}

func parseEndpoint(endpoint string) (host string, port int, err error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return "", 0, fmt.Errorf("invalid listen endpoint: %s", endpoint)
	}
	if parsed.Scheme != "tcp" {
		return "", 0, errors.New("only tcp:// endpoints are implemented")
	}
	if parsed.Hostname() != "127.0.0.1" {
		return "", 0, errors.New("loopback binding must be 127.0.0.1 (refusing wildcard/public bind)")
	}
	port, err = strconv.Atoi(parsed.Port())
	if err != nil || port < 0 || port > 65535 {
		return "", 0, errors.New("invalid port")
	}
	return "127.0.0.1", port, nil
}

func decodePublicKey(text string) error {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(text)
	}
	if err != nil {
		return errors.New("--public-key must be base64url")
	}
	if len(raw) != 32 {
		return fmt.Errorf("--public-key must decode to 32 bytes, got %d", len(raw))
	}
	return nil
}

// StartServer opens the journal and starts the loopback listener. The returned
// endpoint carries the actual port (port 0 is allowed).
func StartServer(opts ServerOptions) (*Server, string, error) {
	if opts.Listen == "" {
		opts.Listen = "tcp://127.0.0.1:0"
	}
	if opts.PublicKeyB64 == "" {
		return nil, "", errors.New("--public-key is required")
	}
	if err := decodePublicKey(opts.PublicKeyB64); err != nil {
		return nil, "", err
	}
	if opts.Realm == "" {
		opts.Realm = "local"
	}
	if !ValidRealm(opts.Realm) {
		return nil, "", errors.New("--realm must match ^[a-z][a-z0-9-]{2,31}$")
	}
	if opts.Broker == "" {
		opts.Broker = "mf-go"
	}
	host, port, err := parseEndpoint(opts.Listen)
	if err != nil {
		return nil, "", err
	}
	journal, err := OpenJournal(opts.StateDir)
	if err != nil {
		return nil, "", err
	}
	listener, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, "", err
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || tcpAddr.IP == nil || !tcpAddr.IP.IsLoopback() {
		_ = listener.Close()
		return nil, "", errors.New("listener is not loopback")
	}
	server := &Server{ln: listener, journal: journal, opts: opts, conns: make(map[net.Conn]struct{}), done: make(chan struct{})}
	go server.acceptLoop()
	endpoint := fmt.Sprintf("tcp://127.0.0.1:%d", tcpAddr.Port)
	return server, endpoint, nil
}

func (s *Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.done:
				return
			default:
				return
			}
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(conn)
		}()
	}
}

func (s *Server) handle(conn net.Conn) {
	s.mu.Lock()
	s.conns[conn] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	cid := newConnectionID()
	send := func(frame any) bool {
		if err := WriteFrame(conn, frame); err != nil {
			return false
		}
		return true
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Minute))

	raw, err := ReadFrame(conn)
	if err != nil {
		if !IsClosedError(err) {
			var transportErr *Error
			if errors.As(err, &transportErr) {
				_ = send(ErrorFrame(transportErr.Code, transportErr.Message, cid))
			}
		}
		return
	}

	// First frame must be hello.
	var hello struct {
		Type    string `json:"type"`
		V       int    `json:"v"`
		Version struct {
			Min *int `json:"min"`
			Max *int `json:"max"`
		} `json:"version"`
	}
	if err := json.Unmarshal(raw, &hello); err != nil || hello.Type != "hello" {
		_ = send(ErrorFrame("E_PROTO", "first frame must be hello", cid))
		return
	}
	if hello.V != 0 {
		_ = send(ErrorFrame("E_VERSION", "unsupported transport major version", cid))
		return
	}
	if hello.Version.Min == nil || hello.Version.Max == nil || *hello.Version.Min > *hello.Version.Max {
		_ = send(ErrorFrame("E_PROTO", "hello.version must carry integer min/max", cid))
		return
	}
	if *hello.Version.Min > 0 || *hello.Version.Max < 0 {
		_ = send(ErrorFrame("E_VERSION", "no protocol version intersection", cid))
		return
	}
	if !send(map[string]any{
		"type":         "hello",
		"v":            0,
		"version":      map[string]int{"min": 0, "max": 0},
		"impl":         "go",
		"capabilities": []string{"ack", "dedup", "spool"},
		"realm":        s.opts.Realm,
	}) {
		return
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Minute))
		raw, err := ReadFrame(conn)
		if err != nil {
			if IsClosedError(err) {
				return
			}
			var transportErr *Error
			if errors.As(err, &transportErr) {
				_ = send(ErrorFrame(transportErr.Code, transportErr.Message, cid))
			}
			return
		}
		switch FrameType(raw) {
		case "hello":
			_ = send(ErrorFrame("E_PROTO", "hello was already negotiated", cid))
			return
		case "envelope":
			if !s.handleEnvelope(conn, raw, cid) {
				return
			}
		default:
			_ = send(ErrorFrame("E_UNSUPPORTED", "unsupported frame type", cid))
			return
		}
	}
}

func (s *Server) handleEnvelope(conn net.Conn, raw json.RawMessage, cid string) bool {
	send := func(frame any) bool {
		return WriteFrame(conn, frame) == nil
	}
	envelopeRaw, streamID, err := FrameEnvelope(raw)
	if err != nil {
		var transportErr *Error
		if errors.As(err, &transportErr) {
			_ = send(ErrorFrame(transportErr.Code, transportErr.Message, cid))
		}
		return false
	}
	admission := Admit(envelopeRaw, s.opts.PublicKeyB64)
	if !admission.OK {
		if admission.Kind == "frame" {
			_ = send(ErrorFrame(admission.Code, admission.Message, cid))
			return false
		}
		return send(AckFrame(admission.MsgID, "rejected", admission.Code, s.opts.Realm, s.opts.Broker, streamID))
	}
	duplicate, _, err := s.journal.Accept(admission.OriginRealm, admission.MsgID, envelopeRaw)
	if err != nil {
		_ = send(ErrorFrame("E_INTERNAL", "journal append failed: "+err.Error(), cid))
		return false
	}
	state := "accepted"
	if duplicate {
		state = "duplicate"
	}
	return send(AckFrame(admission.MsgID, state, "", s.opts.Realm, s.opts.Broker, streamID))
}

// Close stops accepting and closes active connections.
func (s *Server) Close() error {
	s.once.Do(func() {
		close(s.done)
		_ = s.ln.Close()
		s.mu.Lock()
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
	return nil
}
