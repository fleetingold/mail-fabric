package transport

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// BenchmarkQUICStream measures the frozen mf/0 envelope request/response path
// over one client-opened bidirectional QUIC stream on loopback: one connection,
// sequential sends, the same frame codec, Ed25519 admission, replay cache and
// one-fsync journal as every other binding. It is a single-stream throughput
// probe, not a capacity or connection-count claim.
func BenchmarkQUICStream(b *testing.B) {
	for _, size := range []struct {
		name  string
		bytes int
	}{
		{"1KB", 1024},
		{"64KB", 64 * 1024},
	} {
		b.Run(size.name, func(b *testing.B) {
			benchmarkQUICStream(b, size.bytes)
		})
	}
}

func benchmarkQUICStream(b *testing.B, bodySize int) {
	rik := newTestRik(b, "win-a", "rik-win-a-quic-bench")
	identity := newTestIdentity(b, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f74", testIdentityOptions{})
	trust := testTrust(b, rik)
	good := newTestTLSMaterial(b)

	server, endpoint, err := StartServer(ServerOptions{
		Listen:      "quic://127.0.0.1:0",
		Trust:       trust,
		StateDir:    b.TempDir(),
		Realm:       "wsl-b",
		TLSCertFile: good.certFile,
		TLSKeyFile:  good.keyFile,
	})
	if err != nil {
		b.Fatalf("quic bench server: %v", err)
	}
	defer server.Close()

	client, err := ConnectClientOpts(ClientOptions{
		Endpoint: endpoint,
		Timeout:  10 * time.Second,
		CAFile:   good.caFile,
	})
	if err != nil {
		b.Fatalf("quic bench connect: %v", err)
	}
	defer client.Close()

	// Signing is setup, not transport: build every unique envelope before the
	// timer starts. Duplicate ids/nonces would be rejected by the replay cache.
	body := strings.Repeat("a", bodySize)
	envelopes := make([]json.RawMessage, b.N)
	for i := 0; i < b.N; i++ {
		envelopes[i] = newTestEnvelope(b, identity, map[string]any{
			"id":    fmt.Sprintf("0193f1a2-7c4d-7e8f-9a01-%012x", i),
			"nonce": fmt.Sprintf("%022d", i),
			"body":  body,
		}, nil)
	}

	b.SetBytes(int64(bodySize))
	b.ResetTimer()
	started := time.Now()
	for i := 0; i < b.N; i++ {
		ack, err := client.SendEnvelope(envelopes[i])
		if err != nil {
			b.Fatalf("quic bench send %d: %v", i, err)
		}
		payload, ok := ack["payload"].(map[string]any)
		if !ok || payload["state"] != "accepted" {
			b.Fatalf("quic bench ack %d: %v", i, ack)
		}
	}
	elapsed := time.Since(started)
	b.StopTimer()

	if server.journal.Len() != b.N {
		b.Fatalf("journal len %d, want %d", server.journal.Len(), b.N)
	}
	if elapsed > 0 {
		b.ReportMetric(float64(b.N)/elapsed.Seconds(), "env/s")
	}
}
