package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

type testRik struct {
	realm       string
	keyID       string
	pub         ed25519.PublicKey
	priv        ed25519.PrivateKey
	fingerprint string
}

type testIdentity struct {
	realm       string
	subjectID   string
	keyID       string
	sakPub      ed25519.PublicKey
	sakPriv     ed25519.PrivateKey
	certB64     string
	fingerprint string
}

func newTestRik(t testing.TB, realm, keyID string) *testRik {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate RIK: %v", err)
	}
	return &testRik{realm: realm, keyID: keyID, pub: pub, priv: priv, fingerprint: fingerprintOf(pub)}
}

type testIdentityOptions struct {
	sak             ed25519.PrivateKey
	sakPub          ed25519.PublicKey
	signCertWithSak bool
	certSigner      *testRik
	certOverrides   map[string]any
	validFrom       time.Time
	validUntil      time.Time
}

func newTestIdentity(t testing.TB, rik *testRik, subjectID string, options testIdentityOptions) *testIdentity {
	t.Helper()
	sakPub, sakPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate SAK: %v", err)
	}
	if options.sak != nil {
		sakPriv = options.sak
		sakPub = options.sakPub
	}
	if options.validFrom.IsZero() {
		options.validFrom = time.Now().UTC().Add(-time.Hour)
	}
	if options.validUntil.IsZero() {
		options.validUntil = time.Now().UTC().Add(30 * 24 * time.Hour)
	}
	body := map[string]any{
		"v":            0,
		"type":         "sak-cert",
		"realm":        rik.realm,
		"subject":      map[string]any{"kind": "session", "id": subjectID},
		"sak_pub":      base64.RawURLEncoding.EncodeToString(sakPub),
		"capabilities": []any{"send"},
		"valid_from":   options.validFrom.UTC().Format("2006-01-02T15:04:05.000Z"),
		"valid_until":  options.validUntil.UTC().Format("2006-01-02T15:04:05.000Z"),
		"rik_key_id":   rik.keyID,
	}
	for key, value := range options.certOverrides {
		body[key] = value
	}
	canonical, err := CanonicalizeJSON(body)
	if err != nil {
		t.Fatalf("canonicalize cert: %v", err)
	}
	signer := rik.priv
	if options.certSigner != nil {
		signer = options.certSigner.priv
	}
	if options.signCertWithSak {
		signer = sakPriv
	}
	certKeyID, _ := body["rik_key_id"].(string)
	cert := map[string]any{}
	for key, value := range body {
		cert[key] = value
	}
	cert["sig"] = map[string]any{
		"alg":    "Ed25519",
		"key_id": certKeyID,
		"value":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(signer, canonical)),
	}
	raw, err := json.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal cert: %v", err)
	}
	return &testIdentity{
		realm:       rik.realm,
		subjectID:   subjectID,
		keyID:       "sak-" + rik.realm + "-" + subjectID,
		sakPub:      sakPub,
		sakPriv:     sakPriv,
		certB64:     base64.RawURLEncoding.EncodeToString(raw),
		fingerprint: rik.fingerprint,
	}
}

func testTrustDocument(riks ...*testRik) TrustDocument {
	realms := map[string]TrustRealm{}
	for _, rik := range riks {
		realms[rik.realm] = TrustRealm{
			RikKeyID:       rik.keyID,
			RikPub:         base64.RawURLEncoding.EncodeToString(rik.pub),
			RikFingerprint: rik.fingerprint,
		}
	}
	return TrustDocument{V: 0, Realms: realms}
}

func testTrust(t testing.TB, riks ...*testRik) *TrustStore {
	t.Helper()
	trust, err := NewTrustStore(testTrustDocument(riks...))
	if err != nil {
		t.Fatalf("trust store: %v", err)
	}
	return trust
}

func tamperTestCert(t *testing.T, identity *testIdentity, mutate func(map[string]any)) *testIdentity {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(identity.certB64)
	if err != nil {
		t.Fatalf("decode cert: %v", err)
	}
	var cert map[string]any
	if err := json.Unmarshal(raw, &cert); err != nil {
		t.Fatalf("unmarshal cert: %v", err)
	}
	mutate(cert)
	raw, err = json.Marshal(cert)
	if err != nil {
		t.Fatalf("marshal tampered cert: %v", err)
	}
	clone := *identity
	clone.certB64 = base64.RawURLEncoding.EncodeToString(raw)
	return &clone
}

func tamperTestEnvelopeBody(t *testing.T, raw json.RawMessage, body string) json.RawMessage {
	t.Helper()
	var envelope map[string]any
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("unmarshal envelope: %v", err)
	}
	envelope["body"] = body
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal tampered envelope: %v", err)
	}
	return tampered
}

func newTestEnvelope(t testing.TB, identity *testIdentity, overrides map[string]any, signer *testIdentity) json.RawMessage {
	t.Helper()
	now := time.Now().UTC()
	envelope := map[string]any{
		"v":          0,
		"id":         "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
		"issued_at":  now.Add(-time.Second).Format("2006-01-02T15:04:05.000Z"),
		"expires_at": now.Add(24 * time.Hour).Format("2006-01-02T15:04:05.000Z"),
		"from": map[string]any{
			"realm":  identity.realm,
			"kind":   "session",
			"id":     identity.subjectID,
			"key_id": identity.keyID,
		},
		"to":        map[string]any{"realm": "wsl-b", "kind": "role", "id": "ops"},
		"topic":     "task",
		"body":      "go transport test",
		"body_type": "text/plain",
		"reply_to":  nil,
		"expect":    "ack",
		"seq":       1,
		"nonce":     "AAAAAAAAAAAAAAAAAAAAAA",
		"headers":   map[string]any{"classification": "internal"},
		"ext":       map[string]any{},
	}
	for key, value := range overrides {
		envelope[key] = value
	}
	canonical, err := canonicalSignedSet(envelope)
	if err != nil {
		t.Fatalf("canonicalize envelope: %v", err)
	}
	actualSigner := identity
	if signer != nil {
		actualSigner = signer
	}
	envelope["sig"] = map[string]any{
		"alg":    "Ed25519",
		"key_id": actualSigner.keyID,
		"value":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(actualSigner.sakPriv, canonical)),
	}
	envelope["cert"] = map[string]any{
		"sak_cert":        identity.certB64,
		"rik_fingerprint": identity.fingerprint,
	}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw
}

// sizedTestEnvelope builds a signed envelope whose JSON encoding is exactly
// target bytes; the pad is a signed extension header so only size changes.
func sizedTestEnvelope(t testing.TB, identity *testIdentity, target int) json.RawMessage {
	t.Helper()
	probe := newTestEnvelope(t, identity, map[string]any{
		"headers": map[string]any{"classification": "internal", "x-pad": ""},
	}, nil)
	pad := target - len(probe)
	if pad < 0 {
		t.Fatalf("target %d is smaller than the envelope (%d)", target, len(probe))
	}
	raw := newTestEnvelope(t, identity, map[string]any{
		"headers": map[string]any{"classification": "internal", "x-pad": strings.Repeat("a", pad)},
	}, nil)
	if len(raw) != target {
		t.Fatalf("sized envelope is %d bytes, want %d", len(raw), target)
	}
	return raw
}

func startTestServer(t *testing.T, trust *TrustStore, stateDir string) (*Server, string) {
	t.Helper()
	server, endpoint, err := StartServer(ServerOptions{
		Listen:   "tcp://127.0.0.1:0",
		Trust:    trust,
		StateDir: stateDir,
		Realm:    "wsl-b",
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	return server, endpoint
}

func sendEnvelope(t *testing.T, endpoint string, envelope json.RawMessage) map[string]any {
	t.Helper()
	client, err := ConnectClient(endpoint, 0, 0, 5*time.Second)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()
	ack, err := client.SendEnvelope(envelope)
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	return ack
}

func TestFrameRoundTripAndErrors(t *testing.T) {
	var buffer []byte
	writer := &sliceWriter{&buffer}
	if err := WriteFrame(writer, map[string]any{"type": "hello", "v": 0}); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	raw, err := ReadFrame(&sliceReader{data: buffer})
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if FrameType(raw) != "hello" {
		t.Fatalf("frame type %q", FrameType(raw))
	}

	envelopeFrame := []byte(`{"type":"envelope","v":0,"stream_id":7,"envelope":{ "body": "x" }}`)
	envelopeRaw, streamID, err := FrameEnvelope(envelopeFrame)
	if err != nil {
		t.Fatalf("frame envelope: %v", err)
	}
	if streamID != 7 || string(envelopeRaw) != `{ "body": "x" }` {
		t.Fatalf("frame envelope bytes: %d %q", streamID, envelopeRaw)
	}

	zero := make([]byte, 4)
	if _, err := ReadFrame(&sliceReader{data: zero}); err == nil || err.(*Error).Code != "E_PROTO" {
		t.Fatalf("zero length: %v", err)
	}
	huge := make([]byte, 4)
	binary.BigEndian.PutUint32(huge, MaxFrameBytes+1)
	if _, err := ReadFrame(&sliceReader{data: huge}); err == nil || err.(*Error).Code != "E_TOO_LARGE" {
		t.Fatalf("oversize: %v", err)
	}
	bad := make([]byte, 7)
	binary.BigEndian.PutUint32(bad, 3)
	copy(bad[4:], "not")
	if _, err := ReadFrame(&sliceReader{data: bad}); err == nil || err.(*Error).Code != "E_PROTO" {
		t.Fatalf("malformed: %v", err)
	}

	duplicate := []byte(`{"a":1,"a":2}`)
	header := make([]byte, 4)
	binary.BigEndian.PutUint32(header, uint32(len(duplicate)))
	if _, err := ReadFrame(&sliceReader{data: append(header, duplicate...)}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate key: %v", err)
	}
	deep := []byte(strings.Repeat(`{"a":`, 33) + "0" + strings.Repeat("}", 33))
	if err := ValidateStrictJSON(deep, MaxJSONDepth); err == nil {
		t.Fatal("depth 33 must be rejected")
	}
	if err := ValidateStrictJSON([]byte(`{"a":1e400}`), MaxJSONDepth); err == nil {
		t.Fatal("1e400 must be rejected")
	}
}

func TestEnvelopeAdmissionSizeLimits(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	now := time.Now().UTC()

	bodyAtLimit := newTestEnvelope(t, identity, map[string]any{
		"body": strings.Repeat("a", MaxBodyBytes),
	}, nil)
	if admission := ValidateEnvelopeChain(bodyAtLimit, trust, now); !admission.OK {
		t.Fatalf("64 KiB body must be admitted: %+v", admission)
	}

	bodyOver := newTestEnvelope(t, identity, map[string]any{
		"body": "TOPSECRET" + strings.Repeat("b", MaxBodyBytes),
	}, nil)
	admission := ValidateEnvelopeChain(bodyOver, trust, now)
	if admission.OK || admission.Kind != "frame" || admission.Code != "E_PROTO" {
		t.Fatalf("over-limit body must be frame E_PROTO: %+v", admission)
	}
	if !strings.Contains(admission.Message, "envelope.body is 65545 bytes") {
		t.Fatalf("unexpected body-limit message: %q", admission.Message)
	}
	if strings.Contains(admission.Message, "TOPSECRET") {
		t.Fatalf("body content leaked into message: %q", admission.Message)
	}

	bodyPlusOne := newTestEnvelope(t, identity, map[string]any{
		"body": strings.Repeat("c", MaxBodyBytes+1),
	}, nil)
	admission = ValidateEnvelopeChain(bodyPlusOne, trust, now)
	if !strings.Contains(admission.Message, "envelope.body is 65537 bytes") {
		t.Fatalf("body +1 must report 65537 bytes: %+v", admission)
	}

	envAtLimit := sizedTestEnvelope(t, identity, MaxEnvelopeBytes)
	if admission := ValidateEnvelopeChain(envAtLimit, trust, now); !admission.OK {
		t.Fatalf("256 KiB envelope must be admitted: %+v", admission)
	}

	envOver := sizedTestEnvelope(t, identity, MaxEnvelopeBytes+1)
	admission = ValidateEnvelopeChain(envOver, trust, now)
	if admission.OK || admission.Kind != "frame" || admission.Code != "E_PROTO" {
		t.Fatalf("over-limit envelope must be frame E_PROTO: %+v", admission)
	}
	if !strings.Contains(admission.Message, "envelope is 262145 bytes") {
		t.Fatalf("unexpected envelope-limit message: %q", admission.Message)
	}

	// The raw-size bound is checked before any JSON parse, trust lookup or
	// signature work.
	unparsable := json.RawMessage(strings.Repeat("x", MaxEnvelopeBytes+1))
	admission = ValidateEnvelopeChain(unparsable, trust, now)
	if admission.Kind != "frame" || admission.Code != "E_PROTO" ||
		!strings.Contains(admission.Message, "envelope is 262145 bytes") {
		t.Fatalf("oversize must reject before parse: %+v", admission)
	}
}

func TestServerRejectsOversizeBeforeJournal(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	server, endpoint := startTestServer(t, trust, t.TempDir())
	defer server.Close()

	bodyOver := newTestEnvelope(t, identity, map[string]any{
		"body": "TOPSECRET" + strings.Repeat("d", MaxBodyBytes),
	}, nil)
	client, err := ConnectClient(endpoint, 0, 0, 5*time.Second)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	frame, sendErr := client.SendEnvelope(bodyOver)
	if sendErr == nil {
		t.Fatalf("over-limit body was accepted: %v", frame)
	}
	code, message := frameError(frame)
	if code != "E_PROTO" || !strings.Contains(message, "65545") || strings.Contains(message, "TOPSECRET") {
		t.Fatalf("unexpected body rejection: %s %q", code, message)
	}
	_ = client.Close()

	envOver := sizedTestEnvelope(t, identity, MaxEnvelopeBytes+1)
	client, err = ConnectClient(endpoint, 0, 0, 5*time.Second)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	frame, sendErr = client.SendEnvelope(envOver)
	if sendErr == nil {
		t.Fatalf("over-limit envelope was accepted: %v", frame)
	}
	code, message = frameError(frame)
	if code != "E_PROTO" || !strings.Contains(message, "262145") {
		t.Fatalf("unexpected envelope rejection: %s %q", code, message)
	}
	_ = client.Close()

	if server.journal.Len() != 0 {
		t.Fatalf("journal len %d after rejected admission, want 0", server.journal.Len())
	}
}

func TestJournalDedupReplayAndRecovery(t *testing.T) {
	dir := t.TempDir()
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	envelope := newTestEnvelope(t, identity, nil, nil)
	journal, err := OpenJournal(dir)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	now := time.Now().UTC()
	duplicate, replay, bytesWritten, err := journal.Accept("win-a", "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", identity.keyID, "AAAAAAAAAAAAAAAAAAAAAA", envelope, now)
	if err != nil || duplicate || replay {
		t.Fatalf("first accept: duplicate=%v replay=%v err=%v", duplicate, replay, err)
	}
	info, err := os.Stat(filepath.Join(dir, JournalFile))
	if err != nil || info.Size() != int64(bytesWritten) {
		t.Fatalf("journal size %v vs %d, err %v", info, bytesWritten, err)
	}
	reopened, err := OpenJournal(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !reopened.Has("win-a", "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70") || reopened.Len() != 1 {
		t.Fatalf("dedup did not persist: len=%d", reopened.Len())
	}
	duplicate, replay, _, err = reopened.Accept("win-a", "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", identity.keyID, "AAAAAAAAAAAAAAAAAAAAAA", envelope, now)
	if err != nil || !duplicate || replay {
		t.Fatalf("duplicate accept: duplicate=%v replay=%v err=%v", duplicate, replay, err)
	}
	replayEnvelope := makeTestEnvelopeWithID(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", "AAAAAAAAAAAAAAAAAAAAAA")
	duplicate, replay, _, err = reopened.Accept("win-a", "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", identity.keyID, "AAAAAAAAAAAAAAAAAAAAAA", replayEnvelope, now)
	if err != nil || duplicate || !replay {
		t.Fatalf("replay accept: duplicate=%v replay=%v err=%v", duplicate, replay, err)
	}
	file, err := os.OpenFile(filepath.Join(dir, JournalFile), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString(`{"partial":`); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	recovered, err := OpenJournal(dir)
	if err != nil {
		t.Fatalf("recover partial tail: %v", err)
	}
	if recovered.Recovery().TruncatedBytes == 0 || recovered.Len() != 1 {
		t.Fatalf("recovery: %+v", recovered.Recovery())
	}
	file, err = os.OpenFile(filepath.Join(dir, JournalFile), os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.WriteString("{\"v\":0,\"v\":0}\n"); err != nil {
		t.Fatal(err)
	}
	_ = file.Close()
	if _, err := OpenJournal(dir); err == nil {
		t.Fatal("duplicate-key journal line must fail closed")
	}
}

func makeTestEnvelopeWithID(t testing.TB, identity *testIdentity, id, nonce string) json.RawMessage {
	t.Helper()
	return newTestEnvelope(t, identity, map[string]any{"id": id, "nonce": nonce}, nil)
}

func TestServerAcceptedDuplicateRejectedAndReplay(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rik)
	server, endpoint := startTestServer(t, trust, t.TempDir())
	defer server.Close()

	envelope := newTestEnvelope(t, identity, nil, nil)
	ack := sendEnvelope(t, endpoint, envelope)
	payload := ack["payload"].(map[string]any)
	if payload["state"] != "accepted" || payload["code"] != nil {
		t.Fatalf("unexpected accepted ack: %v", ack)
	}
	ack = sendEnvelope(t, endpoint, envelope)
	if ack["payload"].(map[string]any)["state"] != "duplicate" {
		t.Fatalf("expected duplicate: %v", ack)
	}
	replayEnvelope := makeTestEnvelopeWithID(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", "AAAAAAAAAAAAAAAAAAAAAA")
	ack = sendEnvelope(t, endpoint, replayEnvelope)
	payload = ack["payload"].(map[string]any)
	if payload["state"] != "rejected" || payload["code"] != "E_REPLAY" {
		t.Fatalf("expected E_REPLAY: %v", ack)
	}

	tamperedMap := map[string]any{}
	_ = json.Unmarshal(newTestEnvelope(t, identity, nil, nil), &tamperedMap)
	tamperedMap["body"] = "tampered after signing"
	tamperedRaw, _ := json.Marshal(tamperedMap)
	ack = sendEnvelope(t, endpoint, tamperedRaw)
	payload = ack["payload"].(map[string]any)
	if payload["state"] != "rejected" || payload["code"] != "E_SIGNATURE" {
		t.Fatalf("expected rejected/E_SIGNATURE: %v", ack)
	}
	if server.journal.Len() != 1 {
		t.Fatalf("journal len %d, want 1", server.journal.Len())
	}
}

func TestServerRejectsSelfSignedExpiredAndKeySwap(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	subjectID := "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	now := time.Now().UTC()
	trust := testTrust(t, rik)
	server, endpoint := startTestServer(t, trust, t.TempDir())
	defer server.Close()

	selfSigned := newTestIdentity(t, rik, subjectID, testIdentityOptions{signCertWithSak: true})
	ack := sendEnvelope(t, endpoint, newTestEnvelope(t, selfSigned, nil, nil))
	if ack["payload"].(map[string]any)["code"] != "E_SIGNATURE" {
		t.Fatalf("self-signed must be E_SIGNATURE: %v", ack)
	}

	equalKeys := newTestIdentity(t, rik, subjectID, testIdentityOptions{sak: rik.priv, sakPub: rik.pub})
	ack = sendEnvelope(t, endpoint, newTestEnvelope(t, equalKeys, nil, nil))
	if ack["payload"].(map[string]any)["code"] != "E_SIGNATURE" {
		t.Fatalf("sak_pub==rik_pub must be E_SIGNATURE: %v", ack)
	}

	expired := newTestIdentity(t, rik, subjectID, testIdentityOptions{
		validFrom:  now.Add(-2 * time.Hour),
		validUntil: now.Add(-time.Hour),
	})
	ack = sendEnvelope(t, endpoint, newTestEnvelope(t, expired, nil, nil))
	if ack["payload"].(map[string]any)["code"] != "E_KEY_EXPIRED" {
		t.Fatalf("expired cert must be E_KEY_EXPIRED: %v", ack)
	}

	otherRik := newTestRik(t, "win-a", "rik-win-a-1")
	other := newTestIdentity(t, otherRik, subjectID, testIdentityOptions{})
	ack = sendEnvelope(t, endpoint, newTestEnvelope(t, newTestIdentity(t, rik, subjectID, testIdentityOptions{}), nil, other))
	if ack["payload"].(map[string]any)["code"] != "E_SIGNATURE" {
		t.Fatalf("key swap must be E_SIGNATURE: %v", ack)
	}
}

func TestRejectsChainBindingAndTamperedMaterial(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	subjectID := "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	now := time.Now().UTC()
	trust := testTrust(t, rik)
	server, endpoint := startTestServer(t, trust, t.TempDir())
	defer server.Close()

	assertCode := func(envelope json.RawMessage, code string) {
		t.Helper()
		ack := sendEnvelope(t, endpoint, envelope)
		payload := ack["payload"].(map[string]any)
		if payload["state"] != "rejected" || payload["code"] != code {
			t.Fatalf("expected rejected/%s: %v", code, ack)
		}
	}

	identity := newTestIdentity(t, rik, subjectID, testIdentityOptions{})

	notYetValid := newTestIdentity(t, rik, subjectID, testIdentityOptions{
		validFrom:  now.Add(time.Hour),
		validUntil: now.Add(2 * time.Hour),
	})
	assertCode(newTestEnvelope(t, notYetValid, nil, nil), "E_KEY_EXPIRED")

	realmMismatch := newTestIdentity(t, rik, subjectID, testIdentityOptions{
		certOverrides: map[string]any{"realm": "win-other"},
	})
	assertCode(newTestEnvelope(t, realmMismatch, nil, nil), "E_SIGNATURE")

	// The certificate claims the pinned RIK key id but is signed by an
	// unpinned RIK: the signature check, not the key-id comparison, must fail.
	unpinnedRik := newTestRik(t, "win-a", "rik-unpinned")
	wrongIssuer := newTestIdentity(t, unpinnedRik, subjectID, testIdentityOptions{
		certOverrides: map[string]any{"rik_key_id": rik.keyID},
	})
	wrongIssuer.fingerprint = rik.fingerprint
	assertCode(newTestEnvelope(t, wrongIssuer, nil, nil), "E_SIGNATURE")

	tamperedCert := tamperTestCert(t, identity, func(cert map[string]any) {
		cert["capabilities"] = []any{"receive"}
	})
	assertCode(newTestEnvelope(t, tamperedCert, nil, nil), "E_SIGNATURE")

	tamperedBody := tamperTestEnvelopeBody(t, newTestEnvelope(t, identity, nil, nil), "changed after signing")
	assertCode(tamperedBody, "E_SIGNATURE")

	longTTL := newTestEnvelope(t, identity, map[string]any{
		"expires_at": now.Add(31 * 24 * time.Hour).UTC().Format("2006-01-02T15:04:05.000Z"),
	}, nil)
	assertCode(longTTL, "E_PROTO")

	reversed := newTestEnvelope(t, identity, map[string]any{
		"issued_at":  now.Add(-time.Second).UTC().Format("2006-01-02T15:04:05.000Z"),
		"expires_at": now.Add(-2 * time.Second).UTC().Format("2006-01-02T15:04:05.000Z"),
	}, nil)
	assertCode(reversed, "E_PROTO")
}

func TestRejectsRevokedKeyIDRikAndSakPub(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	subjectID := "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	identity := newTestIdentity(t, rik, subjectID, testIdentityOptions{})

	cases := []struct {
		name   string
		mutate func(*TrustRealm)
	}{
		{"key-id", func(realm *TrustRealm) { realm.RevokedKeyIDs = []string{identity.keyID} }},
		{"rik", func(realm *TrustRealm) { realm.RevokedKeyIDs = []string{rik.keyID} }},
		{"sak-pub", func(realm *TrustRealm) {
			realm.RevokedSakPubs = []string{base64.RawURLEncoding.EncodeToString(identity.sakPub)}
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			document := testTrustDocument(rik)
			realm := document.Realms["win-a"]
			testCase.mutate(&realm)
			document.Realms["win-a"] = realm
			trust, err := NewTrustStore(document)
			if err != nil {
				t.Fatalf("trust store: %v", err)
			}
			server, endpoint := startTestServer(t, trust, t.TempDir())
			defer server.Close()
			ack := sendEnvelope(t, endpoint, newTestEnvelope(t, identity, nil, nil))
			payload := ack["payload"].(map[string]any)
			if payload["state"] != "rejected" || payload["code"] != "E_KEY_REVOKED" {
				t.Fatalf("expected rejected/E_KEY_REVOKED: %v", ack)
			}
		})
	}
}

func TestReplayCacheSurvivesRestart(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	subjectID := "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	identity := newTestIdentity(t, rik, subjectID, testIdentityOptions{})
	trust := testTrust(t, rik)
	dir := t.TempDir()

	server, endpoint := startTestServer(t, trust, dir)
	base := newTestEnvelope(t, identity, nil, nil)
	ack := sendEnvelope(t, endpoint, base)
	if ack["payload"].(map[string]any)["state"] != "accepted" {
		t.Fatalf("base envelope must be accepted: %v", ack)
	}
	server.Close()

	server, endpoint = startTestServer(t, trust, dir)
	defer server.Close()
	replayed := newTestEnvelope(t, identity, map[string]any{
		"id": "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71",
	}, nil)
	ack = sendEnvelope(t, endpoint, replayed)
	payload := ack["payload"].(map[string]any)
	if payload["state"] != "rejected" || payload["code"] != "E_REPLAY" {
		t.Fatalf("durable replay must be E_REPLAY: %v", ack)
	}
	ack = sendEnvelope(t, endpoint, base)
	if ack["payload"].(map[string]any)["state"] != "duplicate" {
		t.Fatalf("base envelope must stay duplicate after restart: %v", ack)
	}
}

func TestStrictDuplicateKeyFrameIsProto(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	server, endpoint := startTestServer(t, testTrust(t, rik), t.TempDir())
	defer server.Close()
	body := []byte(`{"type":"hello","v":0,"version":{"min":0,"max":0},"version":{"min":0,"max":0}}`)
	frame := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(frame, uint32(len(body)))
	copy(frame[4:], body)
	conn, err := net.Dial("tcp", strings.TrimPrefix(endpoint, "tcp://"))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write(frame); err != nil {
		t.Fatalf("write: %v", err)
	}
	raw, err := ReadFrame(conn)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var response map[string]any
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatal(err)
	}
	payload := response["payload"].(map[string]any)
	if payload["code"] != "E_PROTO" {
		t.Fatalf("expected E_PROTO: %v", response)
	}
}

func TestOutboxAndReceiptStateMachine(t *testing.T) {
	rikA := newTestRik(t, "win-a", "rik-win-a-1")
	rikB := newTestRik(t, "wsl-b", "rik-wsl-b-1")
	sender := newTestIdentity(t, rikA, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	receiver := newTestIdentity(t, rikB, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72", testIdentityOptions{})
	trust := testTrust(t, rikA, rikB)
	dir := t.TempDir()
	server, endpoint := startTestServer(t, trust, dir)
	defer server.Close()

	envelope := newTestEnvelope(t, sender, nil, nil)
	outbox, err := NewOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	record, err := Deliver(outbox, envelope, DeliverOptions{Endpoint: endpoint, MaxAttempts: 2, Backoff: []time.Duration{10 * time.Millisecond}})
	if err != nil {
		t.Fatalf("deliver: %v", err)
	}
	if record.State != "accepted" || record.Attempts != 1 {
		t.Fatalf("deliver state=%s attempts=%d", record.State, record.Attempts)
	}
	record, err = Deliver(outbox, envelope, DeliverOptions{Endpoint: endpoint, MaxAttempts: 2})
	if err != nil || record.State != "accepted" || record.Attempts != 1 {
		t.Fatalf("resume: %v state=%s attempts=%d", err, record.State, record.Attempts)
	}

	receipts, err := NewReceiptStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	original, _ := outbox.Load("0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70")
	if original == nil {
		t.Fatal("missing outbox record")
	}
	if state, err := receipts.EnsureAccepted(original.EnvelopeID, time.Now().UTC()); err != nil || state.State != "accepted" {
		t.Fatalf("ensure accepted: %v %v", state, err)
	}
	receiptDelivered := makeTestReceipt(t, receiver, original, "delivered", nil)
	result, err := receipts.Apply(receiptDelivered, trust, time.Now().UTC())
	if err != nil || result["state"] != "delivered" {
		t.Fatalf("delivered: %v %v", result, err)
	}
	result, err = receipts.Apply(receiptDelivered, trust, time.Now().UTC())
	if err != nil || result["duplicate"] != true || result["state"] != "delivered" {
		t.Fatalf("duplicate receipt: %v %v", result, err)
	}
	receiptConsumed := makeTestReceipt(t, receiver, original, "consumed", nil)
	result, err = receipts.Apply(receiptConsumed, trust, time.Now().UTC())
	if err != nil || result["state"] != "consumed" {
		t.Fatalf("consumed: %v %v", result, err)
	}
	receiptBackwards := makeTestReceipt(t, receiver, original, "delivered", nil)
	if _, err := receipts.Apply(receiptBackwards, trust, time.Now().UTC()); err == nil {
		t.Fatal("terminal receipt must reject a backwards transition")
	}
	tampered := json.RawMessage{}
	var tamperedMap map[string]any
	_ = json.Unmarshal(makeTestReceipt(t, receiver, original, "delivered", nil), &tamperedMap)
	sig := tamperedMap["sig"].(map[string]any)
	sigBytes, _ := base64.RawURLEncoding.DecodeString(sig["value"].(string))
	sigBytes[0] ^= 1
	sig["value"] = base64.RawURLEncoding.EncodeToString(sigBytes)
	tampered, _ = json.Marshal(tamperedMap)
	if _, err := receipts.Apply(tampered, trust, time.Now().UTC()); err == nil {
		t.Fatal("tampered receipt must be rejected")
	}
	state, err := receipts.Get(original.EnvelopeID)
	if err != nil || state.State != "consumed" {
		t.Fatalf("final state: %v %v", state, err)
	}
}

func makeTestReceipt(t *testing.T, identity *testIdentity, original *OutboxRecord, state string, code *string) json.RawMessage {
	t.Helper()
	var originalEnvelope struct {
		ID   string         `json:"id"`
		From map[string]any `json:"from"`
	}
	if err := json.Unmarshal(original.Envelope, &originalEnvelope); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	var codeValue any
	if code != nil {
		codeValue = *code
	}
	receipt := map[string]any{
		"v":          0,
		"id":         newUUIDv7(),
		"issued_at":  now.Add(-time.Second).Format("2006-01-02T15:04:05.000Z"),
		"expires_at": now.Add(24 * time.Hour).Format("2006-01-02T15:04:05.000Z"),
		"from": map[string]any{
			"realm":  identity.realm,
			"kind":   "session",
			"id":     identity.subjectID,
			"key_id": identity.keyID,
		},
		"to":        originalEnvelope.From,
		"topic":     "receipt",
		"body":      "receipt " + state,
		"body_type": "text/plain",
		"reply_to":  originalEnvelope.ID,
		"expect":    "none",
		"seq":       2,
		"nonce":     "BBBBBBBBBBBBBBBBBBBBBB",
		"headers": map[string]any{
			"classification": "internal",
			"receipt_for":    originalEnvelope.ID,
			"receipt_state":  state,
			"receipt_code":   codeValue,
			"wake":           false,
		},
		"ext": map[string]any{},
	}
	canonical, err := canonicalSignedSet(receipt)
	if err != nil {
		t.Fatal(err)
	}
	receipt["sig"] = map[string]any{
		"alg":    "Ed25519",
		"key_id": identity.keyID,
		"value":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(identity.sakPriv, canonical)),
	}
	receipt["cert"] = map[string]any{"sak_cert": identity.certB64, "rik_fingerprint": identity.fingerprint}
	raw, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestJCSFloatVectors(t *testing.T) {
	vectors := []struct {
		number json.Number
		want   string
	}{
		{"333333333.33333329", "333333333.3333333"},
		{"1e30", "1e+30"},
		{"4.50", "4.5"},
		{"2e-3", "0.002"},
		{"1e-27", "1e-27"},
		{"-0", "0"},
		{"1e-6", "0.000001"},
		{"1e21", "1e+21"},
		{"9007199254740992", "9007199254740992"},
		{"5e-324", "5e-324"},
		{"1.7976931348623157e308", "1.7976931348623157e+308"},
	}
	for _, vector := range vectors {
		got, err := CanonicalizeJSON(map[string]any{"n": vector.number})
		if err != nil {
			t.Fatalf("canonicalize %s: %v", vector.number, err)
		}
		want := `{"n":` + vector.want + `}`
		if string(got) != want {
			t.Fatalf("canonicalize %s = %s, want %s", vector.number, got, want)
		}
	}
}

func TestStatusIsExplicit(t *testing.T) {
	status := Status()
	if status["platform"] == "" {
		t.Fatal("status must carry the platform")
	}
	bindings := status["bindings"].(map[string]any)
	loopback := bindings["loopback-ipc"].(map[string]any)
	if loopback["status"] != "IMPLEMENTED" {
		t.Fatalf("loopback status: %v", loopback["status"])
	}
	unix := bindings["unix-socket"].(map[string]any)
	if unix["status"] != "IMPLEMENTED" {
		t.Fatalf("unix-socket status: %v", unix["status"])
	}
	pipe := bindings["named-pipe"].(map[string]any)
	wantPipe := "NOT_IMPLEMENTED"
	if runtime.GOOS == "windows" {
		wantPipe = "IMPLEMENTED"
	}
	if pipe["status"] != wantPipe {
		t.Fatalf("named-pipe status: %v, want %s", pipe["status"], wantPipe)
	}
	for _, name := range []string{"loopback-tls", "ws", "wss", "quic"} {
		binding := bindings[name].(map[string]any)
		if binding["status"] != "IMPLEMENTED" {
			t.Fatalf("%s status: %v", name, binding["status"])
		}
		if binding["skeleton"] != false {
			t.Fatalf("%s must not be marked as a skeleton", name)
		}
	}
	if status["tls"].(map[string]any)["status"] != "IMPLEMENTED" {
		t.Fatalf("tls status: %v", status["tls"])
	}
}

func TestFactoryRejectsUnimplementedBindings(t *testing.T) {
	for _, binding := range []string{"unknown"} {
		_, _, err := NewServer(binding, ServerOptions{})
		if !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("%s: expected ErrNotImplemented, got %v", binding, err)
		}
	}
	// quic:// is implemented but still requires a listener endpoint.
	if _, _, err := NewServer("quic", ServerOptions{}); err == nil || errors.Is(err, ErrNotImplemented) {
		t.Fatalf("quic without --listen: expected a listen-required error, got %v", err)
	}
	rik := newTestRik(t, "win-a", "rik-win-a-factory")
	_, _, err := StartServer(ServerOptions{
		Listen: "tcp://127.0.0.1:0", Trust: testTrust(t, rik), StateDir: t.TempDir(), TLS: true,
	})
	var transportErr *Error
	if !errors.As(err, &transportErr) || transportErr.Code != "E_TLS_CONFIG" {
		t.Fatalf("TLS without material: expected E_TLS_CONFIG, got %v", err)
	}
}

func TestUnixSocketServerClient(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", testIdentityOptions{})
	socketPath := filepath.Join(t.TempDir(), "mf-transport.sock")
	endpoint := "unix://" + filepath.ToSlash(socketPath)
	server, actualEndpoint, err := StartServer(ServerOptions{
		Listen:   endpoint,
		Trust:    testTrust(t, rik),
		StateDir: t.TempDir(),
		Realm:    "wsl-b",
	})
	if err != nil {
		t.Fatalf("start unix server: %v", err)
	}
	if actualEndpoint != endpoint {
		t.Fatalf("endpoint %q != %q", actualEndpoint, endpoint)
	}
	defer server.Close()

	client, err := ConnectClient(endpoint, 0, 0, 5*time.Second)
	if err != nil {
		t.Fatalf("connect unix: %v", err)
	}
	defer client.Close()
	envelope := newTestEnvelope(t, identity, map[string]any{"nonce": "CCCCCCCCCCCCCCCCCCCCCC"}, nil)
	ack, err := client.SendEnvelope(envelope)
	if err != nil {
		t.Fatalf("unix accepted: %v", err)
	}
	if ack["payload"].(map[string]any)["state"] != "accepted" {
		t.Fatalf("unexpected unix ack: %v", ack)
	}
	duplicate, err := client.SendEnvelope(envelope)
	if err != nil {
		t.Fatalf("unix duplicate: %v", err)
	}
	if duplicate["payload"].(map[string]any)["state"] != "duplicate" {
		t.Fatalf("expected unix duplicate: %v", duplicate)
	}
}

type sliceWriter struct{ data *[]byte }

func (w *sliceWriter) Write(p []byte) (int, error) {
	*w.data = append(*w.data, p...)
	return len(p), nil
}

type sliceReader struct{ data []byte }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}
