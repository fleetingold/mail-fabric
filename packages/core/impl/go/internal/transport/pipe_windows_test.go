//go:build windows

package transport

import (
	"fmt"
	"os"
	"testing"
	"time"
)

func TestNamedPipeServerClient(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72", testIdentityOptions{})
	name := fmt.Sprintf("mf-transport-test-%d", os.Getpid())
	endpoint := "pipe://" + name
	server, actualEndpoint, err := StartServer(ServerOptions{
		Listen:   endpoint,
		Trust:    testTrust(t, rik),
		StateDir: t.TempDir(),
		Realm:    "wsl-b",
	})
	if err != nil {
		t.Fatalf("start named pipe server: %v", err)
	}
	if actualEndpoint != endpoint {
		t.Fatalf("endpoint %q != %q", actualEndpoint, endpoint)
	}
	defer server.Close()

	client, err := ConnectClient(endpoint, 0, 0, 5*time.Second)
	if err != nil {
		t.Fatalf("connect named pipe: %v", err)
	}
	defer client.Close()
	envelope := newTestEnvelope(t, identity, map[string]any{"nonce": "DDDDDDDDDDDDDDDDDDDDDD"}, nil)
	ack, err := client.SendEnvelope(envelope)
	if err != nil {
		t.Fatalf("pipe accepted: %v", err)
	}
	if ack["payload"].(map[string]any)["state"] != "accepted" {
		t.Fatalf("unexpected pipe ack: %v", ack)
	}
	duplicate, err := client.SendEnvelope(envelope)
	if err != nil {
		t.Fatalf("pipe duplicate: %v", err)
	}
	if duplicate["payload"].(map[string]any)["state"] != "duplicate" {
		t.Fatalf("expected pipe duplicate: %v", duplicate)
	}
}

func TestNamedPipeFactoryChecksBinding(t *testing.T) {
	rik := newTestRik(t, "win-a", "rik-win-a-1")
	trust := testTrust(t, rik)
	server, _, err := NewServer("named-pipe", ServerOptions{
		Listen:   fmt.Sprintf("pipe://mf-factory-test-%d", os.Getpid()),
		Trust:    trust,
		StateDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("factory did not resolve named-pipe: %v", err)
	}
	_ = server.Close()

	if _, _, err := NewServer("named-pipe", ServerOptions{
		Listen:   "tcp://127.0.0.1:0",
		Trust:    trust,
		StateDir: t.TempDir(),
	}); err == nil {
		t.Fatal("factory must reject a tcp endpoint for the named-pipe binding")
	}
}
