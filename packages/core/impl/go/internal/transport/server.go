package transport

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	mfpolicy "mailfabric.local/impl-go/internal/policy"
)

// ServerOptions configures the local transport server. Listen accepts tcp://,
// tls://, ws://, wss://, quic://, pipe:// (Windows) and unix:// endpoints. TLS
// material is required for tls://, wss:// and quic:// (QUIC has no plaintext
// mode). TLSClientCAFile opts into mTLS: a currently valid client certificate
// chained to that CA becomes mandatory during the TLS handshake. On quic:// the
// verification is part of the QUIC TLS 1.3 handshake; Go<->Rust mTLS cases are
// covered by tests/quic-interop.mjs.
type ServerOptions struct {
	Listen            string
	TrustFile         string
	Trust             *TrustStore
	StateDir          string
	Realm             string
	Broker            string
	TLS               bool
	TLSCertFile       string
	TLSKeyFile        string
	TLSClientCAFile   string
	JournalPolicy     *JournalPolicy
	JournalPolicyFile string
	Now               func() time.Time
	// PolicyMode is the realm policy switch: "off" (default), "observe" or
	// "enforce". In off the accept gate is inert and v0 behaviour is unchanged.
	PolicyMode string
	// PolicyStateDir holds the registry store and the enforcement audit. It
	// defaults to StateDir.
	PolicyStateDir string
	// RequiredCapabilities are the pinned capabilities (R3) for peers.
	RequiredCapabilities []string
	// QuotaMode is the local quota/rate-limit gate: "off" (default) or
	// "enforce". In enforce the local quota store is mandatory and any
	// missing/corrupt/locked state fails closed as E_UNAVAILABLE.
	QuotaMode string
	// QuotaStateDir holds quota.json/quota-config.json (the same store the
	// mf-quota CLI writes). It defaults to StateDir.
	QuotaStateDir string
	// QuotaLockTimeoutMS / QuotaLockStaleMS override the local file-lock
	// defaults for this process.
	QuotaLockTimeoutMS int64
	QuotaLockStaleMS   int64
	// AnnounceMode is the RIK wire announcement switch: "off" (default),
	// "observe" or "enforce-revoke". Observe verifies and audits a would-apply
	// plan but never writes the confirmed peer-grant store; enforce-revoke
	// applies verified revoke records only.
	AnnounceMode string
	// AnnounceStateDir holds peer-announce.json and the announce audit. It
	// defaults to StateDir.
	AnnounceStateDir string
	// RikKeyringFile optionally enables the M1.3 RIK rotation chain. Absent
	// means the M1.2 single trust-pin behavior.
	RikKeyringFile string
	rikKeyring     *rikKeyring
	// TLSHandshakeError, when set, receives every failed inbound TLS handshake
	// (for example an mTLS client rejected for an untrusted or expired
	// certificate). mTLS rejections happen before the mf hello, so this hook is
	// the server-side audit/observability surface for them.
	TLSHandshakeError func(error)
}

// Server is a running local transport listener.
type Server struct {
	ln            net.Listener
	journal       *Journal
	opts          ServerOptions
	wg            sync.WaitGroup
	mu            sync.Mutex
	conns         map[net.Conn]struct{}
	done          chan struct{}
	once          sync.Once
	endpoint      string
	binding       string
	info          endpointInfo
	material      *tlsMaterial
	tlsConf       *tls.Config
	clientCA      *x509.CertPool
	clientCACount int
	gate          *mfpolicy.Gate
	quotaGate     *QuotaGate
}

// StartServer opens the journal and starts the local listener. The returned
// endpoint is canonical (an actual TCP port for TCP-based endpoints).
func StartServer(opts ServerOptions) (*Server, string, error) {
	if opts.Listen == "" {
		opts.Listen = "tcp://127.0.0.1:0"
	}
	endpoint, err := applyTLSFlag(opts.Listen, opts.TLS)
	if err != nil {
		return nil, "", err
	}
	info, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, "", err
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
	var material *tlsMaterial
	var clientCAPool *x509.CertPool
	var clientCACount int
	if info.Secure {
		material, err = loadServerMaterial(opts.TLSCertFile, opts.TLSKeyFile)
		if err != nil {
			return nil, "", err
		}
		if opts.TLSClientCAFile != "" {
			clientCAPool, clientCACount, err = loadCAPoolFor(opts.TLSClientCAFile, "--tls-client-ca")
			if err != nil {
				return nil, "", err
			}
		}
	} else if opts.TLSCertFile != "" || opts.TLSKeyFile != "" {
		return nil, "", &Error{
			Code:    "E_TLS_CONFIG",
			Message: "TLS material was supplied but the endpoint is not TLS; use tls:// or wss://",
		}
	} else if opts.TLSClientCAFile != "" {
		return nil, "", &Error{
			Code:    "E_TLS_CONFIG",
			Message: "--tls-client-ca was supplied but the endpoint is not TLS; mTLS requires tls:// or wss://",
		}
	}
	now := time.Now().UTC()
	if opts.Now != nil {
		now = opts.Now().UTC()
	}
	if opts.rikKeyring == nil && opts.RikKeyringFile != "" {
		keyring, keyringErr := LoadRikKeyringFile(opts.RikKeyringFile, opts.Trust, now)
		if keyringErr != nil {
			return nil, "", &Error{Code: "E_UNAVAILABLE", Message: "--rik-keyring: " + keyringErr.Message}
		}
		opts.rikKeyring = keyring
	}
	policy := DefaultJournalPolicy()
	switch {
	case opts.JournalPolicy != nil:
		policy = *opts.JournalPolicy
	case opts.JournalPolicyFile != "":
		loaded, err := LoadJournalPolicyFile(opts.JournalPolicyFile)
		if err != nil {
			return nil, "", err
		}
		policy = loaded
	}
	if err := policy.Validate(); err != nil {
		return nil, "", err
	}
	// Realm policy gate. The local variable above is named `policy`, so the
	// package is imported as mfpolicy.
	gateMode := opts.PolicyMode
	if gateMode == "" {
		gateMode = "off"
	}
	gateDir := opts.PolicyStateDir
	if gateDir == "" {
		gateDir = opts.StateDir
	}
	gateNow := opts.Now
	if gateNow == nil {
		gateNow = time.Now
	}
	gate, err := mfpolicy.NewGate(mfpolicy.GateOptions{
		Mode:                 gateMode,
		Realm:                opts.Realm,
		StateDir:             gateDir,
		RequiredCapabilities: opts.RequiredCapabilities,
		Now:                  gateNow,
		InboundGrant:         newInboundGrantVerifier(gateDir, opts.Realm, opts.Trust, opts.rikKeyring),
	})
	if err != nil {
		return nil, "", err
	}
	// Local quota/rate-limit gate. It reads the same store the mf-quota CLI
	// writes; in off it is inert and v0 behaviour is unchanged.
	quotaDir := opts.QuotaStateDir
	if quotaDir == "" {
		quotaDir = opts.StateDir
	}
	quotaGate, err := NewQuotaGate(QuotaGateOptions{
		Mode:          opts.QuotaMode,
		StateDir:      quotaDir,
		Realm:         opts.Realm,
		LockTimeoutMS: opts.QuotaLockTimeoutMS,
		LockStaleMS:   opts.QuotaLockStaleMS,
		Now:           gateNow,
	})
	if err != nil {
		return nil, "", err
	}
	announceMode := opts.AnnounceMode
	if announceMode == "" {
		announceMode = "off"
	}
	validAnnounce := false
	for _, mode := range AnnounceModes {
		if announceMode == mode {
			validAnnounce = true
			break
		}
	}
	if !validAnnounce {
		return nil, "", errors.New("--announce-mode must be off or observe")
	}
	announceDir := opts.AnnounceStateDir
	if announceDir == "" {
		announceDir = opts.StateDir
	}
	opts.AnnounceMode = announceMode
	opts.AnnounceStateDir = announceDir
	journal, err := OpenJournal(opts.StateDir, JournalOptions{
		ReplayTTL:      time.Duration(opts.Trust.Defaults.ReplayTTLSeconds) * time.Second,
		ReplayCapacity: opts.Trust.Defaults.ReplayCapacity,
		Now:            now,
		Policy:         &policy,
	})
	if err != nil {
		return nil, "", err
	}
	if policy.HasRetention() {
		// Retention/compaction never runs silently: it is applied at open only
		// when the policy explicitly sets retention.apply_on_open. Otherwise the
		// ready line carries the dry-run plan and an operator must run
		// `transport-journal-maintain --apply`.
		report, err := journal.Maintain(MaintainOptions{Apply: policy.Retention.ApplyOnOpen, Now: now})
		if err != nil {
			return nil, "", err
		}
		if policy.Retention.ApplyOnOpen && !report.OK {
			details := make([]string, 0, len(report.Applied.Errors))
			for _, item := range report.Applied.Errors {
				details = append(details, item.Operation+":"+item.Message)
			}
			return nil, "", journalError("journal maintenance failed: %s", strings.Join(details, "; "))
		}
	}
	var listener net.Listener
	var actualEndpoint string
	if info.QUIC {
		// QUIC owns its UDP socket and its mandatory TLS 1.3 config, so it does
		// not go through openListener (which only knows stream listeners).
		listener, actualEndpoint, err = listenQUIC(info, material.quicServerConfig(clientCAPool))
	} else {
		listener, actualEndpoint, info, err = openListener(endpoint)
	}
	if err != nil {
		return nil, "", err
	}
	server := &Server{
		ln:            listener,
		journal:       journal,
		opts:          opts,
		conns:         make(map[net.Conn]struct{}),
		done:          make(chan struct{}),
		endpoint:      actualEndpoint,
		binding:       info.Binding,
		info:          info,
		material:      material,
		clientCA:      clientCAPool,
		clientCACount: clientCACount,
		gate:          gate,
		quotaGate:     quotaGate,
	}
	if material != nil && !info.QUIC {
		// QUIC already completed TLS inside the QUIC handshake (see serveConn);
		// applying tls.Server here would double-wrap the stream.
		server.tlsConf = material.serverConfig(clientCAPool)
	}
	go server.acceptLoop()
	return server, actualEndpoint, nil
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
			s.serveConn(conn)
		}()
	}
}

func (s *Server) serveConn(raw net.Conn) {
	conn := raw
	tlsInfo := map[string]any{"active": false}
	switch {
	case s.info.QUIC:
		// The QUIC handshake already performed TLS 1.3 and ALPN mf/0. The
		// adapter carries the negotiated facts; do not wrap tls.Server again.
		if provider, ok := raw.(interface{ transportTLSInfo() map[string]any }); ok {
			tlsInfo = provider.transportTLSInfo()
		}
	case s.info.Secure:
		tlsConn := tls.Server(raw, s.tlsConf)
		if err := tlsHandshake(tlsConn, 30*time.Second); err != nil {
			if s.opts.TLSHandshakeError != nil {
				s.opts.TLSHandshakeError(err)
			}
			_ = raw.Close()
			return
		}
		conn = tlsConn
		tlsInfo = tlsInfoOf(tlsConn)
	}
	if s.info.WS {
		wsConn, err := acceptWebSocket(conn, s.info.Path, 10*time.Second)
		if err != nil {
			_ = conn.Close()
			return
		}
		conn = wsConn
	}
	s.handle(conn, tlsInfo)
}

func (s *Server) now() time.Time {
	if s.opts.Now != nil {
		return s.opts.Now().UTC()
	}
	return time.Now().UTC()
}

func (s *Server) handle(conn net.Conn, tlsInfo map[string]any) {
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
		Type         string `json:"type"`
		Capabilities []any  `json:"capabilities"`
		V            int    `json:"v"`
		Version      struct {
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
		"capabilities": s.Capabilities(),
		"realm":        s.opts.Realm,
		"transport":    map[string]any{"binding": s.binding, "tls": tlsInfo},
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
			if !s.handleEnvelope(conn, raw, cid, stringCapabilities(hello.Capabilities)) {
				return
			}
		default:
			_ = send(ErrorFrame("E_UNSUPPORTED", "unsupported frame type", cid))
			return
		}
	}
}

func (s *Server) handleEnvelope(conn net.Conn, raw json.RawMessage, cid string, peerCapabilities []string) bool {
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

	// RIK wire control plane. The reserved destination is consumed by the
	// broker, never delivered, and skips the realm policy/quota gates (a
	// `topic=peer` control message is not a data message). Envelope dedup still
	// runs through the journal so a replayed envelope is answered with
	// duplicate/E_REPLAY before the announcement is re-evaluated.
	var envelopeMap map[string]any
	if err := json.Unmarshal(envelopeRaw, &envelopeMap); err == nil && IsAnnounceEnvelope(envelopeMap) {
		if os.Getenv("MF_TRANSPORT_CRASH_BEFORE_APPEND") == "1" {
			os.Exit(98)
		}
		duplicate, replay, _, appendErr := s.journal.Accept(
			admission.OriginRealm,
			admission.MsgID,
			admission.KeyID,
			admission.Nonce,
			envelopeRaw,
			s.now(),
		)
		if appendErr != nil {
			_ = send(ErrorFrame("E_INTERNAL", "journal append failed: "+appendErr.Error(), cid))
			return false
		}
		if replay {
			return send(AckFrame(admission.MsgID, "rejected", "E_REPLAY", s.opts.Realm, s.opts.Broker, streamID))
		}
		if os.Getenv("MF_TRANSPORT_CRASH_AFTER_APPEND") == "1" && !duplicate {
			os.Exit(99)
		}
		if duplicate {
			return send(AckFrame(admission.MsgID, "duplicate", "", s.opts.Realm, s.opts.Broker, streamID))
		}
		result := HandleAnnounceEnvelope(envelopeMap, s.opts.StateDir, s.opts.AnnounceStateDir, s.opts.Realm, s.opts.Trust, s.opts.rikKeyring, s.opts.AnnounceMode, s.now())
		return send(AckFrameDetail(admission.MsgID, result.State, result.Code, s.opts.Realm, s.opts.Broker, streamID, result.Detail))
	}

	// Policy gate (off/observe/enforce). Runs after signature/trust admission and
	// before the journal append, so a denied envelope is never persisted and never
	// delivered. In observe mode `allowed` stays true and only the audit is written.
	if s.gate != nil && s.gate.Mode() != "off" {
		decision, policyErr := s.gate.EvaluateRaw(envelopeRaw, "receive", peerCapabilities)
		if policyErr != nil {
			_ = send(ErrorFrame("E_INTERNAL", "policy evaluation failed: "+policyErr.Error(), cid))
			return false
		}
		if decision["allowed"] != true {
			code, _ := decision["code"].(string)
			if code == "" {
				code = "E_POLICY"
			}
			return send(AckFrame(admission.MsgID, "rejected", code, s.opts.Realm, s.opts.Broker, streamID))
		}
	}
	// Quota gate. Runs after signature/trust admission (and after the policy
	// gate) and before the journal append: a rate-limited envelope is neither
	// persisted nor delivered. The decision travels in the existing §9 error
	// frame (retryable + retry_after_ms); the connection stays open so the
	// sender can retry after the hint without a reconnect.
	if s.quotaGate != nil && s.quotaGate.Mode() != QuotaModeOff {
		decision := s.quotaGate.Evaluate(envelopeRaw, "receive", "")
		if decision["allowed"] != true {
			code, _ := decision["code"].(string)
			if code == "" {
				code = "E_UNAVAILABLE"
			}
			_ = send(ErrorFrameRetryAfter(code, quotaDecisionMessage(decision), cid, quotaRetryAfterPointer(decision)))
			return true
		}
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

// JournalSummary exposes rotation/retention/recovery facts for the ready line.
func (s *Server) JournalSummary() (JournalSummary, error) {
	now := time.Now().UTC()
	if s.opts.Now != nil {
		now = s.opts.Now().UTC()
	}
	return s.journal.Summary(now)
}

// TrustRealms exposes the configured peer realm names for the ready line.
func (s *Server) TrustRealms() []string {
	return s.opts.Trust.Realms()
}

// Binding returns the resolved binding name (loopback-ipc, loopback-tls, ws,
// wss, quic, named-pipe or unix-socket).
func (s *Server) Binding() string {
	return s.binding
}

// Endpoint returns the canonical listener endpoint.
func (s *Server) Endpoint() string {
	return s.endpoint
}

// TLSInfo returns the configured server certificate facts, or active=false for
// a plaintext binding. Negotiated session facts are in each connection hello.
func (s *Server) TLSInfo() map[string]any {
	if s.material == nil {
		return map[string]any{"active": false}
	}
	if s.info.QUIC {
		return s.material.quicInfo(s.clientCACount)
	}
	return s.material.info(s.clientCACount)
}

// stringCapabilities filters a peer-declared capability array to strings,
// matching the Node hello parser (non-string entries are ignored, not fatal).
func stringCapabilities(values []any) []string {
	capabilities := make([]string, 0, len(values))
	for _, value := range values {
		if text, ok := value.(string); ok {
			capabilities = append(capabilities, text)
		}
	}
	return capabilities
}

// Capabilities returns the capability set this listener advertises in hello.
// Only a policy-enabled listener may claim policy/1: advertising it in `off`
// would let a sender believe a policy envelope was understood while the
// receiver deliberately ignores it (the silent-downgrade channel R2/R4 close).
func (s *Server) Capabilities() []string {
	capabilities := []string{"ack", "dedup", "spool", "cert-chain", "replay-cache", "tls", "wss"}
	if s.binding == "quic" {
		capabilities = append(capabilities, "quic")
	}
	if s.gate != nil && s.gate.Mode() != "off" {
		capabilities = append(capabilities, "policy/1")
	}
	for _, capability := range AnnounceCapabilities(s.opts.AnnounceMode) {
		capabilities = append(capabilities, capability)
	}
	return capabilities
}

// Announce returns the effective announcement mode and advertised capability
// set for the ready line and tests.
func (s *Server) Announce() map[string]any {
	mode := s.opts.AnnounceMode
	if mode == "" {
		mode = "off"
	}
	info := map[string]any{
		"mode":         mode,
		"state_dir":    s.opts.AnnounceStateDir,
		"capabilities": AnnounceCapabilities(mode),
	}
	if s.opts.rikKeyring != nil {
		realms := make([]string, 0, len(s.opts.rikKeyring.Realms))
		for realm := range s.opts.rikKeyring.Realms {
			realms = append(realms, realm)
		}
		sort.Strings(realms)
		active := map[string]any{}
		for _, realm := range realms {
			active[realm] = s.opts.rikKeyring.Realms[realm].ActiveKeyID
		}
		info["keyring"] = map[string]any{"realms": realms, "active": active}
	}
	return info
}

// Policy returns the effective realm mode and advertised capability set for the
// ready line and tests.
func (s *Server) Policy() map[string]any {
	mode := "off"
	if s.gate != nil {
		mode = s.gate.Mode()
	}
	return map[string]any{"mode": mode, "capabilities": s.Capabilities()}
}

// Quota returns the effective quota mode and store directory for the ready line
// and tests.
func (s *Server) Quota() map[string]any {
	if s.quotaGate == nil {
		return map[string]any{"mode": QuotaModeOff, "state_dir": ""}
	}
	return map[string]any{"mode": s.quotaGate.Mode(), "state_dir": s.quotaGate.StateDir()}
}
