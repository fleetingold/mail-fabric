package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mailfabric.local/impl-go/internal/boundary"
	"mailfabric.local/impl-go/internal/control"
	"mailfabric.local/impl-go/internal/manifest"
	mfpolicy "mailfabric.local/impl-go/internal/policy"
	"mailfabric.local/impl-go/internal/transport"
)

func usage() {
	fmt.Fprintln(os.Stderr, `mf-broker (go skeleton)
  manifest
  conformance
  boundary-check --config <file>
  transport-serve --listen tcp://127.0.0.1:<port>|tls://127.0.0.1:<port>|ws://127.0.0.1:<port>/mf|wss://127.0.0.1:<port>/mf|quic://127.0.0.1:<port>|pipe://<name>|unix://<path> --trust <file> --state-dir <dir> [--realm <realm>] [--policy-mode <off|observe|enforce>] [--quota-mode <off|enforce> [--quota-state-dir <dir>]] [--announce-mode <off|observe|enforce-revoke> [--announce-state-dir <dir>] [--rik-keyring <file>]] [--tls --tls-cert <pem> --tls-key <pem> [--tls-client-ca <pem>]] [--journal-policy <file>]
  transport-policy-mode --state-dir <dir> --realm <realm> --mode <off|observe|enforce> --actor <rik-key-id> [--trust <file>] [--policy-mode <default>] [--now <RFC3339>] [--apply]
  transport-send --endpoint <endpoint> --envelope-file <file> [--handshake-only] [--state-dir <dir>] [--realm <realm>] [--policy-mode <off|observe|enforce>] [--quota-mode <off|enforce> [--quota-state-dir <dir>]] [--tls] [--tls-ca <pem>] [--tls-server-name <name>] [--tls-client-cert <pem> --tls-client-key <pem>]
  transport-deliver --endpoint <endpoint> --envelope-file <file> --state-dir <dir> [--realm <realm>] [--policy-mode <off|observe|enforce>] [--quota-mode <off|enforce> [--quota-state-dir <dir>]] [--tls] [--tls-ca <pem>] [--tls-server-name <name>] [--tls-client-cert <pem> --tls-client-key <pem>]
  transport-outbox --state-dir <dir> [--id <envelope-id>]
  transport-receipt-apply --state-dir <dir> --trust <file> --receipt-file <file>
  transport-receipt-state --state-dir <dir> --msg-id <uuidv7>
  transport-status
  transport-spool --state-dir <dir>
  transport-journal-maintain --state-dir <dir> [--journal-policy <file>] [--apply] [--now <RFC3339>]
  --version`)
}

func argValue(args []string, name, fallback string) string {
	for i, arg := range args {
		if arg == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return fallback
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == name {
			return true
		}
	}
	return false
}

func intValue(args []string, name string, fallback int) (int, error) {
	raw := argValue(args, name, "")
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", name)
	}
	return value, nil
}

// quotaGateFromArgs builds the local quota gate for serve/send/deliver. Mode off
// returns nil; enforce requires an explicit store directory (--quota-state-dir or
// the transport --state-dir) so a missing configuration fails closed instead of
// being silently skipped.
func quotaGateFromArgs(args []string, stateDir, realm string) (*transport.QuotaGate, error) {
	mode := argValue(args, "--quota-mode", "off")
	if mode != "off" && mode != "enforce" {
		return nil, errors.New("--quota-mode must be off or enforce")
	}
	if mode == "off" {
		return nil, nil
	}
	quotaDir := argValue(args, "--quota-state-dir", stateDir)
	if quotaDir == "" {
		return nil, errors.New("--quota-mode enforce requires --quota-state-dir <dir> (or --state-dir)")
	}
	lockTimeout, err := intValue(args, "--quota-lock-timeout-ms", 0)
	if err != nil {
		return nil, err
	}
	lockStale, err := intValue(args, "--quota-lock-stale-ms", 0)
	if err != nil {
		return nil, err
	}
	return transport.NewQuotaGate(transport.QuotaGateOptions{
		Mode:          mode,
		StateDir:      quotaDir,
		Realm:         realm,
		LockTimeoutMS: int64(lockTimeout),
		LockStaleMS:   int64(lockStale),
	})
}

func durationValue(args []string, name string, fallback time.Duration) (time.Duration, error) {
	raw := argValue(args, name, "")
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer (milliseconds)", name)
	}
	return time.Duration(value) * time.Millisecond, nil
}

func backoffValue(args []string) ([]time.Duration, error) {
	raw := argValue(args, "--backoff-ms", "")
	if raw == "" {
		return []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 15 * time.Second, time.Minute}, nil
	}
	parts := strings.Split(raw, ",")
	values := make([]time.Duration, 0, len(parts))
	for _, part := range parts {
		millis, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || millis < 0 {
			return nil, errors.New("--backoff-ms must be a comma-separated list of milliseconds")
		}
		values = append(values, time.Duration(millis)*time.Millisecond)
	}
	if len(values) == 0 {
		return nil, errors.New("--backoff-ms must not be empty")
	}
	return values, nil
}

func printJSON(value any) {
	data, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot encode JSON: %v\n", err)
		os.Exit(3)
	}
	fmt.Println(string(data))
}

func fail(err error) {
	code := "E_INTERNAL"
	var transportErr *transport.Error
	if errors.As(err, &transportErr) {
		code = transportErr.Code
	}
	var stateErr *mfpolicy.StateError
	if errors.As(err, &stateErr) {
		code = stateErr.Code
	}
	printJSON(map[string]any{"ok": false, "error": map[string]any{"code": code, "message": err.Error()}})
	os.Exit(2)
}

func readStrictFile(file, label string) ([]byte, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w", label, err)
	}
	if err := transport.ValidateStrictJSON(data, transport.MaxJSONDepth); err != nil {
		return nil, fmt.Errorf("%s is not strict JSON: %w", label, err)
	}
	return data, nil
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(0)
	}
	switch args[0] {
	case "manifest":
		data, _ := json.MarshalIndent(manifest.Get(), "", "  ")
		fmt.Println(string(data))
	case "conformance":
		os.Exit(control.Run())
	case "boundary-check":
		idx := -1
		for i, a := range args {
			if a == "--config" && i+1 < len(args) {
				idx = i + 1
				break
			}
		}
		if idx < 0 {
			fmt.Fprintln(os.Stderr, "boundary-check requires --config <file>")
			os.Exit(3)
		}
		data, err := os.ReadFile(args[idx])
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read config: %v\n", err)
			os.Exit(3)
		}
		var cfg boundary.Config
		if err := json.Unmarshal(data, &cfg); err != nil {
			fmt.Fprintf(os.Stderr, "invalid config JSON: %v\n", err)
			os.Exit(3)
		}
		result, err := boundary.CheckConfig(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
			os.Exit(2)
		}
		out, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(out))
		if !result.OK {
			os.Exit(2)
		}
	case "transport-serve":
		serve(args[1:])
	case "transport-policy-mode":
		policyMode(args[1:])
	case "transport-send":
		send(args[1:])
	case "transport-deliver":
		deliver(args[1:])
	case "transport-outbox":
		outbox(args[1:])
	case "transport-receipt-apply":
		receiptApply(args[1:])
	case "transport-receipt-state":
		receiptState(args[1:])
	case "transport-status":
		printJSON(transport.Status())
	case "transport-spool":
		spool(args[1:])
	case "transport-journal-maintain":
		journalMaintain(args[1:])
	case "--version", "version":
		fmt.Println(manifest.Get().Impl.Version)
	case "--help", "-h":
		usage()
	default:
		usage()
		os.Exit(3)
	}
}

func serve(args []string) {
	if argValue(args, "--public-key", "") != "" {
		fmt.Fprintln(os.Stderr, "transport-serve: --public-key is no longer accepted; supply --trust <file>")
		os.Exit(3)
	}
	stateDir := argValue(args, "--state-dir", "")
	realm := argValue(args, "--realm", "local")
	if stateDir == "" {
		fmt.Fprintln(os.Stderr, "transport-serve requires --state-dir <dir>")
		os.Exit(3)
	}
	resolved, err := resolvePolicyMode(args, stateDir, "off")
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-serve: %v\n", err)
		os.Exit(3)
	}
	quotaGate, err := quotaGateFromArgs(args, stateDir, realm)
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-serve: %v\n", err)
		os.Exit(3)
	}
	// Record the mode this process actually ran with, so an enforced realm has an
	// attributable start even when nobody switched it during the run (O10).
	if err := mfpolicy.AppendAudit(stateDir, map[string]any{
		"at":       time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"op":       "policy.serve-start",
		"mode":     resolved.Mode,
		"source":   resolved.Source,
		"revision": resolved.Revision,
		"actor":    resolved.Actor,
		"realm":    realm,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "transport-serve: %v\n", err)
		os.Exit(3)
	}
	quotaMode := "off"
	quotaDir := ""
	if quotaGate != nil {
		quotaMode = quotaGate.Mode()
		quotaDir = quotaGate.StateDir()
	}
	quotaLockTimeout, err := intValue(args, "--quota-lock-timeout-ms", 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-serve: %v\n", err)
		os.Exit(3)
	}
	quotaLockStale, err := intValue(args, "--quota-lock-stale-ms", 0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-serve: %v\n", err)
		os.Exit(3)
	}
	announceMode := argValue(args, "--announce-mode", "off")
	validAnnounce := false
	for _, mode := range transport.AnnounceModes {
		if announceMode == mode {
			validAnnounce = true
			break
		}
	}
	if !validAnnounce {
		fmt.Fprintln(os.Stderr, "transport-serve: --announce-mode must be off, observe or enforce-revoke")
		os.Exit(3)
	}
	announceStateDir := argValue(args, "--announce-state-dir", stateDir)
	rikKeyring := argValue(args, "--rik-keyring", "")
	server, endpoint, err := transport.StartServer(transport.ServerOptions{
		Listen:             argValue(args, "--listen", "tcp://127.0.0.1:0"),
		TrustFile:          argValue(args, "--trust", ""),
		StateDir:           stateDir,
		Realm:              realm,
		TLS:                hasFlag(args, "--tls"),
		TLSCertFile:        argValue(args, "--tls-cert", ""),
		TLSKeyFile:         argValue(args, "--tls-key", ""),
		TLSClientCAFile:    argValue(args, "--tls-client-ca", ""),
		JournalPolicyFile:  argValue(args, "--journal-policy", ""),
		PolicyMode:         resolved.Mode,
		QuotaMode:          quotaMode,
		QuotaStateDir:      quotaDir,
		QuotaLockTimeoutMS: int64(quotaLockTimeout),
		QuotaLockStaleMS:   int64(quotaLockStale),
		AnnounceMode:       announceMode,
		AnnounceStateDir:   announceStateDir,
		RikKeyringFile:     rikKeyring,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-serve: %v\n", err)
		os.Exit(3)
	}
	journalSummary, err := server.JournalSummary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-serve: %v\n", err)
		os.Exit(3)
	}
	ready, _ := json.Marshal(map[string]any{
		"impl":     "go",
		"binding":  server.Binding(),
		"endpoint": endpoint,
		"pid":      os.Getpid(),
		"tls":      server.TLSInfo(),
		"trust":    map[string]any{"realms": server.TrustRealms()},
		"journal":  journalSummary,
		"policy":   map[string]any{"mode": resolved.Mode, "source": resolved.Source, "revision": resolved.Revision},
		"quota":    map[string]any{"mode": quotaMode, "state_dir": quotaDir},
		"announce": server.Announce(),
	})
	fmt.Printf("MF_TRANSPORT_READY %s\n", ready)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	<-signals
	_ = server.Close()
}

func send(args []string) {
	endpoint := argValue(args, "--endpoint", "")
	envelopeFile := argValue(args, "--envelope-file", "")
	stateDir := argValue(args, "--state-dir", "")
	realm := argValue(args, "--realm", "local")
	caFile := argValue(args, "--tls-ca", "")
	serverName := argValue(args, "--tls-server-name", "")
	clientCertFile := argValue(args, "--tls-client-cert", "")
	clientKeyFile := argValue(args, "--tls-client-key", "")
	if endpoint == "" {
		fmt.Fprintln(os.Stderr, "transport-send requires --endpoint")
		os.Exit(3)
	}
	if stateDir == "" && argValue(args, "--policy-mode", "") != "" {
		fmt.Fprintln(os.Stderr, "transport-send --policy-mode requires --state-dir (realm registry)")
		os.Exit(3)
	}
	resolved := resolvedPolicy{Mode: "off", Source: "default"}
	if stateDir != "" {
		var err error
		resolved, err = resolvePolicyMode(args, stateDir, "off")
		if err != nil {
			fmt.Fprintf(os.Stderr, "transport-send: %v\n", err)
			os.Exit(3)
		}
	}
	var gate *mfpolicy.Gate
	if resolved.Mode != "off" {
		var err error
		gate, err = mfpolicy.NewGate(mfpolicy.GateOptions{Mode: resolved.Mode, Realm: realm, StateDir: stateDir})
		if err != nil {
			fail(err)
		}
	}
	quotaGate, err := quotaGateFromArgs(args, stateDir, realm)
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-send: %v\n", err)
		os.Exit(3)
	}
	if hasFlag(args, "--tls") {
		upgraded, err := transport.UpgradeTLSEndpoint(endpoint)
		if err != nil {
			fail(err)
		}
		endpoint = upgraded
	}
	var envelope json.RawMessage
	if !hasFlag(args, "--handshake-only") {
		if envelopeFile == "" {
			fmt.Fprintln(os.Stderr, "transport-send requires --envelope-file or --handshake-only")
			os.Exit(3)
		}
		data, err := readStrictFile(envelopeFile, "envelope file")
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			os.Exit(3)
		}
		envelope = json.RawMessage(data)
	}
	capabilities := []string{"ack", "dedup"}
	if gate != nil {
		// A policy-enabled sender must declare policy/1; otherwise a
		// policy-enabled receiver correctly applies R2 and rejects the envelope.
		capabilities = append(capabilities, "policy/1")
	}
	client, err := transport.ConnectClientOpts(transport.ClientOptions{
		Endpoint:     endpoint,
		Timeout:      10 * time.Second,
		CAFile:       caFile,
		ServerName:   serverName,
		TLSCertFile:  clientCertFile,
		TLSKeyFile:   clientKeyFile,
		Capabilities: capabilities,
	})
	if err != nil {
		fail(err)
	}
	defer client.Close()
	if envelope == nil {
		printJSON(map[string]any{"ok": true, "hello": client.Hello, "binding": client.Binding, "tls": client.TLSInfo})
		return
	}
	if gate != nil {
		decision, err := gate.EvaluateRaw(envelope, "send", client.HelloCapabilities())
		if err != nil {
			fail(err)
		}
		if decision["allowed"] != true {
			code, _ := decision["code"].(string)
			reason := policyReason(decision)
			printJSON(map[string]any{
				"ok": false,
				"policy": map[string]any{
					"mode":     resolved.Mode,
					"decision": decision["decision"],
					"code":     code,
					"reason":   reason,
				},
				"error": map[string]any{
					"code":    code,
					"message": "policy denied at send: " + reason,
				},
			})
			os.Exit(2)
		}
	}
	if quotaGate != nil {
		helloRealm := ""
		if value, ok := client.Hello["realm"].(string); ok {
			helloRealm = value
		}
		decision := quotaGate.Evaluate(envelope, "send", helloRealm)
		if decision["allowed"] != true {
			code, _ := decision["code"].(string)
			reason, _ := decision["reason"].(string)
			if reason == "" {
				reason = "quota"
			}
			printJSON(map[string]any{
				"ok": false,
				"quota": map[string]any{
					"mode":           quotaGate.Mode(),
					"decision":       decision["decision"],
					"code":           code,
					"reason":         reason,
					"retry_after_ms": decision["retry_after_ms"],
				},
				"error": map[string]any{
					"code":    code,
					"message": "quota denied at send: " + reason,
				},
			})
			os.Exit(2)
		}
	}
	ack, err := client.SendEnvelope(envelope)
	if err != nil {
		printJSON(map[string]any{"ok": false, "error": map[string]any{"code": errorCode(err), "message": err.Error()}, "frame": ack})
		os.Exit(2)
	}
	printJSON(map[string]any{"ok": true, "hello": client.Hello, "binding": client.Binding, "tls": client.TLSInfo, "ack": ack})
}

func deliver(args []string) {
	endpoint := argValue(args, "--endpoint", "")
	envelopeFile := argValue(args, "--envelope-file", "")
	stateDir := argValue(args, "--state-dir", "")
	realm := argValue(args, "--realm", "local")
	caFile := argValue(args, "--tls-ca", "")
	serverName := argValue(args, "--tls-server-name", "")
	clientCertFile := argValue(args, "--tls-client-cert", "")
	clientKeyFile := argValue(args, "--tls-client-key", "")
	if endpoint == "" || envelopeFile == "" || stateDir == "" {
		fmt.Fprintln(os.Stderr, "transport-deliver requires --endpoint, --envelope-file and --state-dir")
		os.Exit(3)
	}
	resolved, err := resolvePolicyMode(args, stateDir, "off")
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-deliver: %v\n", err)
		os.Exit(3)
	}
	var gate *mfpolicy.Gate
	if resolved.Mode != "off" {
		gate, err = mfpolicy.NewGate(mfpolicy.GateOptions{Mode: resolved.Mode, Realm: realm, StateDir: stateDir})
		if err != nil {
			fail(err)
		}
	}
	capabilities := []string{"ack", "dedup"}
	if gate != nil {
		// A policy-enabled sender must declare policy/1 in its hello; otherwise a
		// policy-enabled receiver correctly applies R2 and rejects the envelope.
		capabilities = append(capabilities, "policy/1")
	}
	quotaGate, err := quotaGateFromArgs(args, stateDir, realm)
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-deliver: %v\n", err)
		os.Exit(3)
	}
	if hasFlag(args, "--tls") {
		upgraded, err := transport.UpgradeTLSEndpoint(endpoint)
		if err != nil {
			fail(err)
		}
		endpoint = upgraded
	}
	data, err := readStrictFile(envelopeFile, "envelope file")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(3)
	}
	outbox, err := transport.NewOutbox(stateDir)
	if err != nil {
		fail(err)
	}
	timeout, err := durationValue(args, "--timeout-ms", 10*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(3)
	}
	maxAttempts, err := intValue(args, "--max-attempts", 8)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(3)
	}
	retryWindow, err := durationValue(args, "--retry-window-ms", time.Hour)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(3)
	}
	backoff, err := backoffValue(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(3)
	}
	record, err := transport.Deliver(outbox, json.RawMessage(data), transport.DeliverOptions{
		Endpoint:    endpoint,
		Timeout:     timeout,
		MaxAttempts: maxAttempts,
		RetryWindow: retryWindow,
		Backoff:     backoff,
		PolicyGate:  gate,
		QuotaGate:   quotaGate,
		Connect: func(target string, connectTimeout time.Duration) (*transport.Client, error) {
			return transport.ConnectClientOpts(transport.ClientOptions{
				Endpoint:     target,
				Timeout:      connectTimeout,
				CAFile:       caFile,
				ServerName:   serverName,
				TLSCertFile:  clientCertFile,
				TLSKeyFile:   clientKeyFile,
				Capabilities: capabilities,
			})
		},
	})
	if err != nil {
		fail(err)
	}
	var receiptState any
	if record.State == "accepted" || record.State == "duplicate" {
		receipts, err := transport.NewReceiptStore(stateDir)
		if err != nil {
			fail(err)
		}
		state, err := receipts.EnsureAccepted(record.EnvelopeID, time.Now().UTC())
		if err != nil {
			fail(err)
		}
		receiptState = state.State
	}
	result := transport.Summarize(record)
	result["receipt_state"] = receiptState
	result["ack"] = record.LastAckState
	printJSON(result)
	if record.State != "accepted" && record.State != "duplicate" {
		os.Exit(2)
	}
}

// resolvedPolicy is the effective realm mode plus its provenance. An audited
// switch (policy-mode.json) always wins; a conflicting flag is a start-time
// error rather than a silent downgrade.
type resolvedPolicy struct {
	Mode     string
	Source   string
	Revision int64
	Actor    string
}

func resolvePolicyMode(args []string, stateDir, fallback string) (resolvedPolicy, error) {
	requested := argValue(args, "--policy-mode", "")
	if requested != "" && !mfpolicy.ValidMode(requested) {
		return resolvedPolicy{}, errors.New("--policy-mode must be off, observe or enforce")
	}
	if stateDir == "" {
		mode := fallback
		if requested != "" {
			mode = requested
		}
		return resolvedPolicy{Mode: mode, Source: "flag"}, nil
	}
	state, err := mfpolicy.LoadMode(stateDir, fallback)
	if err != nil {
		return resolvedPolicy{}, err
	}
	if state.Persisted {
		if requested != "" && requested != state.Mode {
			return resolvedPolicy{}, fmt.Errorf(
				"--policy-mode %s conflicts with the audited mode %s; switch it with transport-policy-mode instead of overriding the audited value",
				requested, state.Mode)
		}
		return resolvedPolicy{
			Mode: state.Mode, Source: mfpolicy.ModeFile, Revision: state.Revision, Actor: state.Actor,
		}, nil
	}
	mode := fallback
	if requested != "" {
		mode = requested
	}
	return resolvedPolicy{Mode: mode, Source: "flag"}, nil
}

func policyReason(decision map[string]any) string {
	if detail, ok := decision["detail"].(map[string]any); ok {
		if reason, ok := detail["reason"].(string); ok && reason != "" {
			return reason
		}
	}
	return "policy"
}

// policyMode is the O10 realm-authority switch: the authority is the RIK key id
// pinned for the realm in the trust store; anything else is refused. apply=false
// previews without writing.
func policyMode(args []string) {
	stateDir := argValue(args, "--state-dir", "")
	realm := argValue(args, "--realm", "")
	mode := argValue(args, "--mode", "")
	actor := argValue(args, "--actor", "")
	if stateDir == "" {
		fmt.Fprintln(os.Stderr, "transport-policy-mode requires --state-dir")
		os.Exit(3)
	}
	if realm == "" {
		fmt.Fprintln(os.Stderr, "transport-policy-mode requires --realm")
		os.Exit(3)
	}
	if mode == "" {
		fmt.Fprintln(os.Stderr, "transport-policy-mode requires --mode <off|observe|enforce>")
		os.Exit(3)
	}
	if actor == "" {
		fmt.Fprintln(os.Stderr, "transport-policy-mode requires --actor <rik-key-id>")
		os.Exit(3)
	}
	rikKeyID := ""
	if trustFile := argValue(args, "--trust", ""); trustFile != "" {
		trust, err := transport.LoadTrustFile(trustFile)
		if err != nil {
			fail(err)
		}
		rikKeyID, _ = trust.RealmAuthority(realm)
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	if raw := argValue(args, "--now", ""); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "transport-policy-mode: --now is not a valid timestamp\n")
			os.Exit(3)
		}
		now = parsed.UTC().Format("2006-01-02T15:04:05.000Z")
	}
	result, err := mfpolicy.SetMode(mfpolicy.SetModeOptions{
		StateDir:    stateDir,
		Realm:       realm,
		Mode:        mode,
		Actor:       actor,
		Now:         now,
		LocalRealm:  realm,
		RIKKeyID:    rikKeyID,
		CurrentMode: argValue(args, "--policy-mode", "off"),
		Apply:       hasFlag(args, "--apply"),
	})
	if err != nil {
		fail(err)
	}
	printJSON(result)
}

func outbox(args []string) {
	stateDir := argValue(args, "--state-dir", "")
	if stateDir == "" {
		fmt.Fprintln(os.Stderr, "transport-outbox requires --state-dir")
		os.Exit(3)
	}
	store, err := transport.NewOutbox(stateDir)
	if err != nil {
		fail(err)
	}
	if id := argValue(args, "--id", ""); id != "" {
		record, err := store.Load(id)
		if err != nil {
			fail(err)
		}
		if record == nil {
			printJSON(map[string]any{"ok": false, "error": map[string]any{"code": "E_NOT_FOUND", "message": "no outbox record " + id}})
			os.Exit(2)
		}
		item := transport.Summarize(record)
		item["envelope"] = json.RawMessage(record.Envelope)
		printJSON(map[string]any{"ok": true, "item": item})
		return
	}
	records, err := store.List()
	if err != nil {
		fail(err)
	}
	items := make([]any, 0, len(records))
	for _, record := range records {
		items = append(items, transport.Summarize(record))
	}
	printJSON(map[string]any{"ok": true, "items": items})
}

func receiptApply(args []string) {
	stateDir := argValue(args, "--state-dir", "")
	trustFile := argValue(args, "--trust", "")
	receiptFile := argValue(args, "--receipt-file", "")
	if stateDir == "" || trustFile == "" || receiptFile == "" {
		fmt.Fprintln(os.Stderr, "transport-receipt-apply requires --state-dir, --trust and --receipt-file")
		os.Exit(3)
	}
	trust, err := transport.LoadTrustFile(trustFile)
	if err != nil {
		fail(err)
	}
	data, err := readStrictFile(receiptFile, "receipt file")
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(3)
	}
	store, err := transport.NewReceiptStore(stateDir)
	if err != nil {
		fail(err)
	}
	result, err := store.Apply(json.RawMessage(data), trust, time.Now().UTC())
	if err != nil {
		fail(err)
	}
	printJSON(result)
}

func receiptState(args []string) {
	stateDir := argValue(args, "--state-dir", "")
	msgID := argValue(args, "--msg-id", "")
	if stateDir == "" || msgID == "" {
		fmt.Fprintln(os.Stderr, "transport-receipt-state requires --state-dir and --msg-id")
		os.Exit(3)
	}
	store, err := transport.NewReceiptStore(stateDir)
	if err != nil {
		fail(err)
	}
	state, err := store.Get(msgID)
	if err != nil {
		fail(err)
	}
	printJSON(map[string]any{"ok": state != nil, "state": state})
	if state == nil {
		os.Exit(2)
	}
}

func spool(args []string) {
	stateDir := argValue(args, "--state-dir", "")
	if stateDir == "" {
		fmt.Fprintln(os.Stderr, "transport-spool requires --state-dir")
		os.Exit(3)
	}
	journal, err := transport.OpenJournal(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-spool: %v\n", err)
		os.Exit(3)
	}
	summary, err := journal.Summary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-spool: %v\n", err)
		os.Exit(3)
	}
	printJSON(map[string]any{"items": journal.List(), "journal": summary})
}

func journalMaintain(args []string) {
	stateDir := argValue(args, "--state-dir", "")
	if stateDir == "" {
		fmt.Fprintln(os.Stderr, "transport-journal-maintain requires --state-dir")
		os.Exit(3)
	}
	var policy *transport.JournalPolicy
	if policyFile := argValue(args, "--journal-policy", ""); policyFile != "" {
		loaded, err := transport.LoadJournalPolicyFile(policyFile)
		if err != nil {
			fail(err)
		}
		policy = &loaded
	}
	now := time.Now().UTC()
	if raw := argValue(args, "--now", ""); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "transport-journal-maintain: --now must be RFC3339: %v\n", err)
			os.Exit(3)
		}
		now = parsed.UTC()
	}
	journal, err := transport.OpenJournal(stateDir, transport.JournalOptions{Policy: policy, Now: now})
	if err != nil {
		fail(err)
	}
	report, err := journal.Maintain(transport.MaintainOptions{Apply: hasFlag(args, "--apply"), Now: now})
	if err != nil {
		fail(err)
	}
	printJSON(report)
	if !report.OK {
		os.Exit(2)
	}
}

func errorCode(err error) string {
	var transportErr *transport.Error
	if errors.As(err, &transportErr) {
		return transportErr.Code
	}
	var stateErr *mfpolicy.StateError
	if errors.As(err, &stateErr) {
		return stateErr.Code
	}
	return "E_INTERNAL"
}
