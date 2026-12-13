// Quota/rate-limit wiring on the real transport seams: the accept path (after
// admission, before the journal), the one-shot send and the outbox retry loop.
// Every store and fixture lives in t.TempDir(); no test reads DSH session state,
// the mailbox, credentials or a production directory.

package transport

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	mfquota "mailfabric.local/impl-go/internal/quota"
)

const quotaTestRealm = "wsl-b"

func quotaRule(overrides map[string]any) map[string]any {
	rule := map[string]any{
		"algorithm": "token_bucket",
		"limit":     int64(1000),
		"burst":     int64(1000),
		"window_ms": int64(60_000),
		"mode":      "off",
	}
	for key, value := range overrides {
		rule[key] = value
	}
	return rule
}

// seedQuotaState initializes a quota store with explicit rules, using the same
// quota.json/quota-config.json files the mf-quota CLI writes.
func seedQuotaState(t *testing.T, rules map[string]map[string]any) string {
	t.Helper()
	dir := t.TempDir()
	now := time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	realm := quotaTestRealm
	if _, quotaErr := mfquota.Init(dir, &realm, now, nil); quotaErr != nil {
		t.Fatalf("quota init: %v", quotaErr)
	}
	dimensions := map[string]any{}
	for _, dimension := range []string{"peer", "realm", "role", "topic", "principal"} {
		dimensions[dimension] = quotaRule(rules[dimension])
	}
	document := map[string]any{
		"quota":      "mf-quota-config/1",
		"realm":      quotaTestRealm,
		"dimensions": dimensions,
		"overrides":  []any{},
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal quota config: %v", err)
	}
	config, quotaErr := mfquota.ParseConfig(raw)
	if quotaErr != nil {
		t.Fatalf("parse quota config: %v", quotaErr)
	}
	if quotaErr := mfquota.SaveConfig(dir, config); quotaErr != nil {
		t.Fatalf("save quota config: %v", quotaErr)
	}
	return dir
}

func quotaFixedNow(now time.Time) func() time.Time {
	return func() time.Time { return now }
}

func startQuotaServer(t *testing.T, trust *TrustStore, journalDir, quotaDir, mode string, lockTimeoutMS int64) (*Server, string) {
	t.Helper()
	server, endpoint, err := StartServer(ServerOptions{
		Listen:             "tcp://127.0.0.1:0",
		Trust:              trust,
		StateDir:           journalDir,
		Realm:              quotaTestRealm,
		QuotaMode:          mode,
		QuotaStateDir:      quotaDir,
		QuotaLockTimeoutMS: lockTimeoutMS,
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	return server, endpoint
}

func quotaEnvelope(t *testing.T, identity *testIdentity, id, nonce string) json.RawMessage {
	t.Helper()
	return newTestEnvelope(t, identity, map[string]any{"id": id, "nonce": nonce}, nil)
}

func rawQuotaEnvelope(fromID, topic string) json.RawMessage {
	data, _ := json.Marshal(map[string]any{
		"from":  map[string]any{"realm": "win-a", "id": fromID},
		"to":    map[string]any{"realm": quotaTestRealm, "kind": "session", "id": "session-x"},
		"topic": topic,
	})
	return data
}

func quotaErrorOf(t *testing.T, err error) *Error {
	t.Helper()
	transportErr, ok := err.(*Error)
	if !ok {
		t.Fatalf("expected a transport error, got %v", err)
	}
	return transportErr
}

func TestServerQuotaRejectsOverLimitBeforeJournal(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	other := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", testIdentityOptions{})
	trust := testTrust(t, rik)
	quotaDir := seedQuotaState(t, map[string]map[string]any{
		"peer": {"algorithm": "token_bucket", "limit": int64(1), "burst": int64(2), "window_ms": int64(60_000), "mode": "enforce"},
	})
	server, endpoint := startQuotaServer(t, trust, t.TempDir(), quotaDir, "enforce", 0)
	defer server.Close()
	if server.Quota()["mode"] != "enforce" || server.Quota()["state_dir"] != quotaDir {
		t.Fatalf("server quota status = %#v", server.Quota())
	}
	client, err := ConnectClientOpts(ClientOptions{Endpoint: endpoint, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	first := quotaEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", "AAAAAAAAAAAAAAAAAAAAAA")
	second := quotaEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f74", "BBBBBBBBBBBBBBBBBBBBBB")
	third := quotaEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f75", "CCCCCCCCCCCCCCCCCCCCCC")
	ack, err := client.SendEnvelope(first)
	if err != nil || ackPayload(t, ack)["state"] != "accepted" {
		t.Fatalf("first send: err=%v ack=%#v", err, ack)
	}
	ack, err = client.SendEnvelope(second)
	if err != nil || ackPayload(t, ack)["state"] != "accepted" {
		t.Fatalf("second send: err=%v ack=%#v", err, ack)
	}
	frame, sendErr := client.SendEnvelope(third)
	if sendErr == nil {
		t.Fatalf("over-limit send returned no error: %#v", frame)
	}
	transportErr := quotaErrorOf(t, sendErr)
	if transportErr.Code != "E_RATE_LIMIT" {
		t.Fatalf("over-limit code = %s", transportErr.Code)
	}
	payload, ok := frame["payload"].(map[string]any)
	if !ok {
		t.Fatalf("error frame payload = %#v", frame)
	}
	// The client decodes the wire JSON, so numbers arrive as float64.
	num, _ := payload["num"].(float64)
	retryable, _ := payload["retryable"].(bool)
	if num != 3002 || !retryable {
		t.Fatalf("error frame = %#v", payload)
	}
	retryAfter, ok := payload["retry_after_ms"].(float64)
	if !ok || retryAfter <= 0 {
		t.Fatalf("retry_after_ms = %#v", payload["retry_after_ms"])
	}
	if server.journal.Len() != 2 {
		t.Fatalf("denied envelope reached the journal: len=%d", server.journal.Len())
	}

	otherClient, err := ConnectClientOpts(ClientOptions{Endpoint: endpoint, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("connect other: %v", err)
	}
	defer otherClient.Close()
	otherAck, err := otherClient.SendEnvelope(quotaEnvelope(t, other, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f76", "DDDDDDDDDDDDDDDDDDDDDD"))
	if err != nil || ackPayload(t, otherAck)["state"] != "accepted" {
		t.Fatalf("other peer send: err=%v ack=%#v", err, otherAck)
	}
	if server.journal.Len() != 3 {
		t.Fatalf("other peer did not reach the journal: len=%d", server.journal.Len())
	}
}

func TestQuotaGateBurstWindowAndRestart(t *testing.T) {
	t0 := time.Date(2026, 12, 13, 4, 0, 0, 0, time.UTC)
	burstDir := seedQuotaState(t, map[string]map[string]any{
		"peer": {"algorithm": "token_bucket", "limit": int64(10), "burst": int64(2), "window_ms": int64(1000), "mode": "enforce"},
	})
	now := t0
	gate, err := NewQuotaGate(QuotaGateOptions{
		Mode:     "enforce",
		StateDir: burstDir,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	envelope := rawQuotaEnvelope("peer-a", "info")
	if gate.Evaluate(envelope, "receive", "")["allowed"] != true {
		t.Fatalf("first burst token must be allowed")
	}
	if gate.Evaluate(envelope, "receive", "")["allowed"] != true {
		t.Fatalf("second burst token must be allowed")
	}
	denied := gate.Evaluate(envelope, "receive", "")
	if denied["allowed"] != false || denied["code"] != "E_RATE_LIMIT" {
		t.Fatalf("burst exhaustion = %#v", denied)
	}
	now = t0.Add(100 * time.Millisecond) // 10 tokens/second refills exactly one
	if gate.Evaluate(envelope, "receive", "")["allowed"] != true {
		t.Fatalf("a refilled token must be allowed")
	}

	windowDir := seedQuotaState(t, map[string]map[string]any{
		"topic": {"algorithm": "fixed_window", "limit": int64(2), "burst": int64(0), "window_ms": int64(1000), "mode": "enforce"},
	})
	windowGate, err := NewQuotaGate(QuotaGateOptions{
		Mode:     "enforce",
		StateDir: windowDir,
		Now:      func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("window gate: %v", err)
	}
	taskEnvelope := rawQuotaEnvelope("peer-b", "task")
	if windowGate.Evaluate(taskEnvelope, "receive", "")["allowed"] != true {
		t.Fatalf("first window slot must be allowed")
	}
	if windowGate.Evaluate(taskEnvelope, "receive", "")["allowed"] != true {
		t.Fatalf("second window slot must be allowed")
	}
	windowDenied := windowGate.Evaluate(taskEnvelope, "receive", "")
	if windowDenied["allowed"] != false || windowDenied["dimension"] != "topic" {
		t.Fatalf("window exhaustion = %#v", windowDenied)
	}
	now = now.Add(1000 * time.Millisecond)
	if windowGate.Evaluate(taskEnvelope, "receive", "")["allowed"] != true {
		t.Fatalf("the next window must allow again")
	}

	// Restart: a new gate over the same store keeps the consumed window.
	restartDir := seedQuotaState(t, map[string]map[string]any{
		"peer": {"algorithm": "fixed_window", "limit": int64(1), "burst": int64(0), "window_ms": int64(60_000), "mode": "enforce"},
	})
	restartEnvelope := rawQuotaEnvelope("peer-restart", "info")
	firstGate, err := NewQuotaGate(QuotaGateOptions{Mode: "enforce", StateDir: restartDir, Now: quotaFixedNow(t0)})
	if err != nil {
		t.Fatalf("restart gate: %v", err)
	}
	if firstGate.Evaluate(restartEnvelope, "receive", "")["allowed"] != true {
		t.Fatalf("restart: first check must be allowed")
	}
	if firstGate.Evaluate(restartEnvelope, "receive", "")["allowed"] != false {
		t.Fatalf("restart: second check must be denied")
	}
	restarted, err := NewQuotaGate(QuotaGateOptions{Mode: "enforce", StateDir: restartDir, Now: quotaFixedNow(t0.Add(500 * time.Millisecond))})
	if err != nil {
		t.Fatalf("restarted gate: %v", err)
	}
	afterRestart := restarted.Evaluate(restartEnvelope, "receive", "")
	if afterRestart["allowed"] != false || afterRestart["code"] != "E_RATE_LIMIT" {
		t.Fatalf("restart lost the consumed window: %#v", afterRestart)
	}
}

func TestQuotaGateFailsClosedForLockAndMissingState(t *testing.T) {
	dir := seedQuotaState(t, map[string]map[string]any{})
	lockFile := filepath.Join(dir, mfquota.LockName)
	if err := os.WriteFile(lockFile, []byte(`{"pid":1,"token":"held","at":"2026-12-13T04:00:00.000Z"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	gate, err := NewQuotaGate(QuotaGateOptions{
		Mode:          "enforce",
		StateDir:      dir,
		LockTimeoutMS: 100,
		Now:           quotaFixedNow(time.Date(2026, 12, 13, 4, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	locked := gate.Evaluate(rawQuotaEnvelope("peer-a", "info"), "receive", "")
	if locked["allowed"] != false || locked["code"] != "E_UNAVAILABLE" || locked["reason"] != "quota_lock_timeout" {
		t.Fatalf("held lock = %#v", locked)
	}
	if retry, ok := locked["retry_after_ms"].(int64); !ok || retry <= 0 {
		t.Fatalf("lock retry_after_ms = %#v", locked["retry_after_ms"])
	}

	missing, err := NewQuotaGate(QuotaGateOptions{Mode: "enforce", StateDir: filepath.Join(t.TempDir(), "absent"), Now: quotaFixedNow(time.Now().UTC())})
	if err != nil {
		t.Fatalf("missing gate: %v", err)
	}
	missingDecision := missing.Evaluate(rawQuotaEnvelope("peer-a", "info"), "receive", "")
	if missingDecision["allowed"] != false || missingDecision["code"] != "E_UNAVAILABLE" || missingDecision["reason"] != "quota_not_initialized" {
		t.Fatalf("missing store = %#v", missingDecision)
	}
}

func TestServerQuotaUnavailableNeverJournals(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	quotaDir := seedQuotaState(t, map[string]map[string]any{})
	if err := os.WriteFile(filepath.Join(quotaDir, mfquota.LockName), []byte(`{"pid":1,"token":"held","at":"2026-12-13T04:00:00.000Z"}`+"\n"), 0o600); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	server, endpoint := startQuotaServer(t, testTrust(t, rik), t.TempDir(), quotaDir, "enforce", 100)
	defer server.Close()
	client, err := ConnectClientOpts(ClientOptions{Endpoint: endpoint, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	frame, sendErr := client.SendEnvelope(quotaEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", "AAAAAAAAAAAAAAAAAAAAAA"))
	if sendErr == nil {
		t.Fatalf("locked quota store accepted the envelope: %#v", frame)
	}
	transportErr := quotaErrorOf(t, sendErr)
	if transportErr.Code != "E_UNAVAILABLE" {
		t.Fatalf("unavailable code = %s", transportErr.Code)
	}
	if server.journal.Len() != 0 {
		t.Fatalf("unavailable quota store reached the journal: len=%d", server.journal.Len())
	}
}

func TestDeliverQuotaGateKeepsPendingAndAcceptedIsTerminal(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	target, endpoint := startQuotaServer(t, trust, t.TempDir(), "", "off", 0)
	defer target.Close()
	quotaDir := seedQuotaState(t, map[string]map[string]any{
		"peer": {"algorithm": "fixed_window", "limit": int64(1), "burst": int64(0), "window_ms": int64(60_000), "mode": "enforce"},
	})
	gate, err := NewQuotaGate(QuotaGateOptions{Mode: "enforce", StateDir: quotaDir, Now: quotaFixedNow(time.Date(2026, 12, 13, 4, 0, 0, 0, time.UTC))})
	if err != nil {
		t.Fatalf("gate: %v", err)
	}
	envelope := quotaEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", "AAAAAAAAAAAAAAAAAAAAAA")
	if gate.Evaluate(envelope, "send", "")["allowed"] != true {
		t.Fatalf("pre-consuming the window token failed")
	}
	outbox, err := NewOutbox(t.TempDir())
	if err != nil {
		t.Fatalf("outbox: %v", err)
	}
	record, err := Deliver(outbox, envelope, DeliverOptions{
		Endpoint:    endpoint,
		MaxAttempts: 1,
		RetryWindow: time.Hour,
		QuotaGate:   gate,
	})
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if record.State != "pending" {
		t.Fatalf("retryable quota denial state = %s", record.State)
	}
	if record.LastError == nil || record.LastError.Code != "E_RATE_LIMIT" {
		t.Fatalf("quota last_error = %#v", record.LastError)
	}
	if target.journal.Len() != 0 {
		t.Fatalf("a locally denied envelope reached the wire: len=%d", target.journal.Len())
	}

	acceptedEnvelope := quotaEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f74", "BBBBBBBBBBBBBBBBBBBBBB")
	accepted, err := Deliver(outbox, acceptedEnvelope, DeliverOptions{Endpoint: endpoint, MaxAttempts: 1, RetryWindow: time.Hour})
	if err != nil {
		t.Fatalf("accepted deliver: %v", err)
	}
	if accepted.State != "accepted" {
		t.Fatalf("accepted state = %s", accepted.State)
	}
	if target.journal.Len() != 1 {
		t.Fatalf("accepted envelope journal len = %d", target.journal.Len())
	}
	replayed, err := Deliver(outbox, acceptedEnvelope, DeliverOptions{
		Endpoint:    endpoint,
		MaxAttempts: 1,
		RetryWindow: time.Hour,
		QuotaGate:   gate,
		Connect: func(string, time.Duration) (*Client, error) {
			t.Fatalf("an already accepted record must not reconnect")
			return nil, nil
		},
	})
	if err != nil {
		t.Fatalf("replay deliver: %v", err)
	}
	if replayed.State != "accepted" {
		t.Fatalf("already accepted record changed state: %s", replayed.State)
	}
}

func TestQuotaExtractionDimensions(t *testing.T) {
	envelope := json.RawMessage(`{
		"from": {"realm": "win-a", "id": "peer-a", "kind": "session"},
		"to": {"realm": "wsl-b", "kind": "role", "id": "ops"},
		"topic": "task",
		"policy": {"role": "main"}
	}`)
	receive := extractQuotaRequest(envelope, "receive", "")
	if receive["peer"] != "peer-a" || receive["realm"] != "win-a" || receive["role"] != "ops" ||
		receive["topic"] != "task" || receive["principal"] != "peer-a" {
		t.Fatalf("receive extraction = %#v", receive)
	}
	send := extractQuotaRequest(envelope, "send", "wsl-b")
	if send["peer"] != "ops" || send["realm"] != "wsl-b" || send["role"] != "ops" || send["principal"] != "peer-a" {
		t.Fatalf("send extraction = %#v", send)
	}
	odd := extractQuotaRequest(json.RawMessage(`{"from":{"realm":"win-a","id":"bad/value"},"to":{"realm":"wsl-b","kind":"session","id":"s"},"topic":"info"}`), "receive", "")
	if _, present := odd["peer"]; present {
		t.Fatalf("an invalid quota value must be skipped: %#v", odd)
	}
}

func TestTransportSendCLIQuotaGate(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	server, endpoint := startQuotaServer(t, testTrust(t, rik), t.TempDir(), "", "off", 0)
	defer server.Close()
	quotaDir := seedQuotaState(t, map[string]map[string]any{
		"peer": {"algorithm": "fixed_window", "limit": int64(1), "burst": int64(0), "window_ms": int64(60_000), "mode": "enforce"},
	})
	dir := t.TempDir()
	firstFile := filepath.Join(dir, "first.json")
	secondFile := filepath.Join(dir, "second.json")
	first := quotaEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", "AAAAAAAAAAAAAAAAAAAAAA")
	second := quotaEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f74", "BBBBBBBBBBBBBBBBBBBBBB")
	if err := os.WriteFile(firstFile, append(first, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondFile, append(second, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := buildBrokerBinary(t)
	sendArgs := func(file string) []string {
		return []string{
			"transport-send",
			"--endpoint", endpoint,
			"--envelope-file", file,
			"--quota-mode", "enforce",
			"--quota-state-dir", quotaDir,
		}
	}
	allowed, code := runBroker(t, binary, sendArgs(firstFile)...)
	if code != 0 || allowed["ok"] != true {
		t.Fatalf("allowed send: code=%d %#v", code, allowed)
	}
	if server.journal.Len() != 1 {
		t.Fatalf("allowed envelope journal len = %d", server.journal.Len())
	}
	denied, code := runBroker(t, binary, sendArgs(secondFile)...)
	if code != 2 || denied["ok"] != false {
		t.Fatalf("over-limit send: code=%d %#v", code, denied)
	}
	quotaResult, ok := denied["quota"].(map[string]any)
	if !ok || quotaResult["code"] != "E_RATE_LIMIT" {
		t.Fatalf("denied quota block = %#v", denied["quota"])
	}
	errorInfo, ok := denied["error"].(map[string]any)
	if !ok || errorInfo["code"] != "E_RATE_LIMIT" {
		t.Fatalf("denied error = %#v", denied["error"])
	}
	if server.journal.Len() != 1 {
		t.Fatalf("a locally denied envelope was sent: len=%d", server.journal.Len())
	}
}
