package transport

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// ServerOptions configures the local transport server. Listen accepts tcp://,
// pipe:// (Windows) and unix:// endpoints; TLS is a fail-closed skeleton.
type ServerOptions struct {
	Listen    string
	TrustFile string
	Trust     *TrustStore
	StateDir  string
	Realm     string
	Broker    string
	TLS       bool
	Now       func() time.Time
}

// Server is a running local transport listener.
type Server struct {
	ln       net.Listener
	journal  *Journal
	opts     ServerOptions
	wg       sync.WaitGroup
	mu       sync.Mutex
	conns    map[net.Conn]struct{}
	done     chan struct{}
	once     sync.Once
	endpoint string
	binding  string
}

// StartServer opens the journal and starts the local listener. The returned
// endpoint is canonical (an actual TCP port for tcp:// endpoints).
func StartServer(opts ServerOptions) (*Server, string, error) {
	if opts.Listen == "" {
		opts.Listen = "tcp://127.0.0.1:0"
	}
	if opts.TLS {
		return nil, "", notImplemented("tls", "is not implemented in this slice")
	}
	if opts.Trust == nil {
		if opts.TrustFile == "" {
			return nil, "", errors.New("--trust <file> is required (certificate/SAK chain trust store)")
		}
		trust, err := LoadTrustFile(opts.TrustFile)
		if err != nil {
			return nil, "", err
		}
		opts.Trust = trust
	}
	if opts.StateDir == "" {
		return nil, "", errors.New("--state-dir is required")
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
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	journal, err := OpenJournal(opts.StateDir, JournalOptions{
		ReplayTTL:      time.Duration(opts.Trust.Defaults.ReplayTTLSeconds) * time.Second,
		ReplayCapacity: opts.Trust.Defaults.ReplayCapacity,
		Now:            now,
	})
	if err != nil {
		return nil, "", err
	}
	listener, endpoint, err := openListener(opts.Listen)
	if err != nil {
		return nil, "", err
	}
	server := &Server{ln: listener, journal: journal, opts: opts, conns: make(map[net.Conn]struct{}), done: make(chan struct{}), endpoint: endpoint}
	if parsed, parseErr := parseEndpoint(endpoint); parseErr == nil {
		server.binding = parsed.Binding
	}
	go server.acceptLoop()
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

func (s *Server) now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now().UTC()
	}
	return time.Now().UTC()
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
		"capabilities": []string{"ack", "dedup", "spool", "cert-chain", "replay-cache"},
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
	admission := ValidateEnvelopeChain(envelopeRaw, s.opts.Trust, s.now())
	if !admission.OK {
		if admission.Kind == "frame" {
			_ = send(ErrorFrame(admission.Code, admission.Message, cid))
			return false
		}
		ackFor := admission.MsgID
		if ackFor == "" {
			var meta struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(envelopeRaw, &meta)
			ackFor = meta.ID
		}
		return send(AckFrame(ackFor, "rejected", admission.Code, s.opts.Realm, s.opts.Broker, streamID))
	}
	if os.Getenv("MF_TRANSPORT_CRASH_BEFORE_APPEND") == "1" {
		os.Exit(98)
	}
	duplicate, replay, _, err := s.journal.Accept(
		admission.OriginRealm,
		admission.MsgID,
		admission.KeyID,
		admission.Nonce,
		envelopeRaw,
		s.now(),
	)
	if err != nil {
		_ = send(ErrorFrame("E_INTERNAL", "journal append failed: "+err.Error(), cid))
		return false
	}
	if replay {
		return send(AckFrame(admission.MsgID, "rejected", "E_REPLAY", s.opts.Realm, s.opts.Broker, streamID))
	}
	if os.Getenv("MF_TRANSPORT_CRASH_AFTER_APPEND") == "1" && !duplicate {
		os.Exit(99)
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
	if s.endpoint != "" {
		if parsed, err := parseEndpoint(s.endpoint); err == nil && parsed.Kind == "unix" {
			_ = os.Remove(parsed.Path)
		}
	}
	return nil
}

// Recovery exposes the journal startup repair summary.
func (s *Server) Recovery() Recovery {
	return s.journal.Recovery()
}

// TrustRealms exposes the configured peer realm names for the ready line.
func (s *Server) TrustRealms() []string {
	return s.opts.Trust.Realms()
}

// Binding returns the resolved binding name (loopback-ipc, named-pipe or
// unix-socket).
func (s *Server) Binding() string {
	return s.binding
}
