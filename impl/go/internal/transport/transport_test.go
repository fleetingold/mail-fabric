package transport

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return publicKey, privateKey, base64.RawURLEncoding.EncodeToString(publicKey)
}

func testEnvelope(t *testing.T, privateKey ed25519.PrivateKey, id string) json.RawMessage {
	t.Helper()
	envelope := map[string]any{
		"v":          0,
		"id":         id,
		"issued_at":  "2026-12-11T04:00:00.000Z",
		"expires_at": "2026-12-18T04:00:00.000Z",
		"from": map[string]any{
			"realm":  "win-a",
			"kind":   "session",
			"id":     "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
			"key_id": "sak-test",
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
	signed := map[string]any{}
	for _, field := range []string{"v", "id", "issued_at", "expires_at", "from", "to", "topic", "body", "body_type", "reply_to", "expect", "seq", "nonce", "headers", "ext"} {
		if value, ok := envelope[field]; ok {
			signed[field] = value
		}
	}
	canonical, err := json.Marshal(signed)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	envelope["sig"] = map[string]any{
		"alg":    "Ed25519",
		"key_id": "sak-test",
		"value":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(privateKey, canonical)),
	}
	envelope["cert"] = map[string]any{"sak_cert": "", "rik_fingerprint": "SHA256:" + strings.Repeat("0", 64)}
	raw, err := json.Marshal(envelope)
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	return raw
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
}

func TestJournalDedupAndDurability(t *testing.T) {
	dir := t.TempDir()
	journal, err := OpenJournal(dir)
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	envelope := json.RawMessage(`{"id":"0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"}`)
	duplicate, bytes, err := journal.Accept("win-a", "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", envelope)
	if err != nil || duplicate {
		t.Fatalf("first accept: duplicate=%v err=%v", duplicate, err)
	}
	info, err := os.Stat(filepath.Join(dir, JournalFile))
	if err != nil || info.Size() != int64(bytes) {
		t.Fatalf("journal size %v vs %d, err %v", info, bytes, err)
	}
	reopened, err := OpenJournal(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if !reopened.Has("win-a", "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70") || reopened.Len() != 1 {
		t.Fatalf("dedup did not persist: len=%d", reopened.Len())
	}
	duplicate, _, err = reopened.Accept("win-a", "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", envelope)
	if err != nil || !duplicate || reopened.Len() != 1 {
		t.Fatalf("duplicate accept: duplicate=%v err=%v len=%d", duplicate, err, reopened.Len())
	}
	if err := os.WriteFile(filepath.Join(dir, JournalFile), []byte(`{"partial":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenJournal(dir); err == nil {
		t.Fatal("incomplete journal must fail closed")
	}
}

func TestServerClientAcceptedDuplicateRejected(t *testing.T) {
	_, privateKey, publicKeyB64 := testKey(t)
	server, endpoint, err := StartServer(ServerOptions{
		Listen:       "tcp://127.0.0.1:0",
		PublicKeyB64: publicKeyB64,
		StateDir:     t.TempDir(),
		Realm:        "wsl-b",
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	defer server.Close()

	client, err := ConnectClient(endpoint, 0, 0, 5*time.Second)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer client.Close()

	id := "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	envelope := testEnvelope(t, privateKey, id)
	ack, err := client.SendEnvelope(envelope)
	if err != nil {
		t.Fatalf("send accepted: %v", err)
	}
	if ack["type"] != "ack" || ack["payload"].(map[string]any)["state"] != "accepted" {
		t.Fatalf("unexpected ack: %v", ack)
	}
	duplicate, err := client.SendEnvelope(envelope)
	if err != nil {
		t.Fatalf("send duplicate: %v", err)
	}
	if duplicate["payload"].(map[string]any)["state"] != "duplicate" {
		t.Fatalf("expected duplicate: %v", duplicate)
	}

	var tampered map[string]any
	if err := json.Unmarshal(envelope, &tampered); err != nil {
		t.Fatal(err)
	}
	tampered["body"] = "tampered"
	raw, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := client.SendEnvelope(raw)
	if err != nil {
		t.Fatalf("send rejected: %v", err)
	}
	payload := rejected["payload"].(map[string]any)
	if payload["state"] != "rejected" || payload["code"] != "E_SIGNATURE" {
		t.Fatalf("expected rejected/E_SIGNATURE: %v", rejected)
	}
	if payload["ack_for"] != id {
		t.Fatalf("rejected ack_for %v, want %s", payload["ack_for"], id)
	}
	if server.journal.Len() != 1 {
		t.Fatalf("journal len %d, want 1", server.journal.Len())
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
	for _, name := range []string{"quic", "wss", "tls"} {
		binding := bindings[name].(map[string]any)
		if binding["status"] != "NOT_IMPLEMENTED" {
			t.Fatalf("%s status: %v", name, binding["status"])
		}
		if binding["skeleton"] != true {
			t.Fatalf("%s must be marked as a skeleton", name)
		}
	}
}

func TestFactoryRejectsUnimplementedBindings(t *testing.T) {
	for _, binding := range []string{"quic", "wss", "unknown"} {
		_, _, err := NewServer(binding, ServerOptions{})
		if !errors.Is(err, ErrNotImplemented) {
			t.Fatalf("%s: expected ErrNotImplemented, got %v", binding, err)
		}
	}
	_, _, err := StartServer(ServerOptions{TLS: true})
	if !errors.Is(err, ErrNotImplemented) {
		t.Fatalf("TLS: expected ErrNotImplemented, got %v", err)
	}
}

func TestUnixSocketServerClient(t *testing.T) {
	_, privateKey, publicKeyB64 := testKey(t)
	socketPath := filepath.Join(t.TempDir(), "mf-transport.sock")
	endpoint := "unix://" + filepath.ToSlash(socketPath)
	server, actualEndpoint, err := StartServer(ServerOptions{
		Listen:       endpoint,
		PublicKeyB64: publicKeyB64,
		StateDir:     t.TempDir(),
		Realm:        "wsl-b",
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
	envelope := testEnvelope(t, privateKey, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71")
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
