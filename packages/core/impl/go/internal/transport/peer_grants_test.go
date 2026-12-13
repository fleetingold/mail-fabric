package transport

// Cross-realm inbound authorization: RIK-signed grant verification.
//
// Two layers are covered here:
//  1. the shared fixture replay (packages/core/impl/fixtures/cross-realm-rik) —
//     the Node suite replays the same signed bytes, so this is the Node<->Go
//     parity gate for the verifier semantics;
//  2. the real accept path with ephemeral keys: a confirmed grant is accepted,
//     a forged signature or a revoked grant is rejected before the journal.
//
// Fixtures are committed synthetic test keys only; no test reads DSH session
// state, the mailbox, credentials or a production directory.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"mailfabric.local/impl-go/internal/registry"
)

type rikFixtureExpectation struct {
	Allowed bool   `json:"allowed"`
	Code    string `json:"code"`
	Reason  string `json:"reason"`
}

type rikFixtureCase struct {
	Name     string                `json:"name"`
	Store    string                `json:"store"`
	Trust    string                `json:"trust"`
	Now      string                `json:"now"`
	Envelope map[string]any        `json:"envelope"`
	Expected rikFixtureExpectation `json:"expected"`
}

type rikFixtureFile struct {
	Format string           `json:"format"`
	Realm  string           `json:"realm"`
	Now    string           `json:"now"`
	Trust  string           `json:"trust"`
	Cases  []rikFixtureCase `json:"cases"`
}

func crossRealmFixtureDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test source file")
	}
	// .../packages/core/impl/go/internal/transport -> .../packages/core/impl/fixtures
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "fixtures", "cross-realm-rik")
}

func loadRikFixtureCases(t *testing.T) (rikFixtureFile, string) {
	t.Helper()
	dir := crossRealmFixtureDir(t)
	raw, err := os.ReadFile(filepath.Join(dir, "cases.json"))
	if err != nil {
		t.Fatalf("read cases fixture: %v", err)
	}
	var file rikFixtureFile
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse cases fixture: %v", err)
	}
	if file.Format != "mf-cross-realm-rik-cases/1" || len(file.Cases) < 15 {
		t.Fatalf("unexpected fixture format/coverage: %q %d cases", file.Format, len(file.Cases))
	}
	return file, dir
}

func TestCrossRealmRIKFixtureParity(t *testing.T) {
	file, dir := loadRikFixtureCases(t)
	defaultTrust, err := LoadTrustFile(filepath.Join(dir, file.Trust))
	if err != nil {
		t.Fatalf("load default trust: %v", err)
	}
	for _, testCase := range file.Cases {
		t.Run(testCase.Name, func(t *testing.T) {
			storeRaw, err := os.ReadFile(filepath.Join(dir, testCase.Store))
			if err != nil {
				t.Fatalf("read store fixture: %v", err)
			}
			store, storeErr := parsePeerGrantStore(storeRaw, file.Realm)
			trust := defaultTrust
			if testCase.Trust != "" {
				trust, err = LoadTrustFile(filepath.Join(dir, testCase.Trust))
				if err != nil {
					t.Fatalf("load trust fixture: %v", err)
				}
			}
			now := testCase.Now
			if now == "" {
				now = file.Now
			}
			decision := verifyInboundGrant(testCase.Envelope, store, storeErr, trust, nil, file.Realm, now)
			if decision == nil {
				t.Fatal("a referenced grant must produce a decision, got nil")
			}
			allowed, _ := decision["allowed"].(bool)
			code, _ := decision["code"].(string)
			reason, _ := decision["reason"].(string)
			if allowed != testCase.Expected.Allowed || code != testCase.Expected.Code || reason != testCase.Expected.Reason {
				t.Fatalf("decision = %#v, want allowed=%v code=%q reason=%q",
					decision, testCase.Expected.Allowed, testCase.Expected.Code, testCase.Expected.Reason)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// Real accept path
// ---------------------------------------------------------------------------

const rikCrossRealmFrom = "win-a"
const rikCrossRealmTo = "win-b"
const rikCrossRealmGrant = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f80"

func rikGrantBody() map[string]any {
	now := time.Now().UTC()
	return map[string]any{
		"type":           "role-grant",
		"v":              int64(0),
		"grant_id":       rikCrossRealmGrant,
		"from_realm":     rikCrossRealmFrom,
		"to_realm":       rikCrossRealmTo,
		"from_role":      "main",
		"to_role":        "main",
		"topics":         []any{"task", "info"},
		"role_epoch":     int64(7),
		"registry_epoch": int64(12),
		"from_principal": nil,
		"valid_from":     now.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z"),
		"valid_until":    now.Add(time.Hour).Format("2006-01-02T15:04:05.000Z"),
		"issued_at":      now.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z"),
	}
}

func signRikRecord(t *testing.T, rik *testRik, body map[string]any) map[string]any {
	t.Helper()
	message, err := CanonicalizeJSON(body)
	if err != nil {
		t.Fatalf("canonicalize record: %v", err)
	}
	record := map[string]any{}
	for key, value := range body {
		record[key] = value
	}
	record["sig"] = map[string]any{
		"alg":    "Ed25519",
		"key_id": rik.keyID,
		"value":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(rik.priv, message)),
	}
	return record
}

func rikPolicyBlock() map[string]any {
	return map[string]any{
		"v":              1,
		"role":           "main",
		"lease_id":       "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
		"role_epoch":     7,
		"registry_epoch": 12,
		"topic_scope":    []any{"task"},
		"grant_id":       rikCrossRealmGrant,
	}
}

func writePeerGrantFixture(t *testing.T, dir string, grants, revokes map[string]any) {
	t.Helper()
	if grants == nil {
		grants = map[string]any{}
	}
	if revokes == nil {
		revokes = map[string]any{}
	}
	document := map[string]any{
		"format":     PeerGrantsFormat,
		"realm":      rikCrossRealmTo,
		"updated_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"grants":     grants,
		"revokes":    revokes,
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatalf("marshal peer grants: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, PeerGrantsFile), raw, 0o600); err != nil {
		t.Fatalf("write peer grants: %v", err)
	}
}

func startRikCrossRealmServer(t *testing.T, trust *TrustStore, dir string) (*Server, string) {
	t.Helper()
	server, endpoint, err := StartServer(ServerOptions{
		Listen:     "tcp://127.0.0.1:0",
		Trust:      trust,
		StateDir:   dir,
		Realm:      rikCrossRealmTo,
		PolicyMode: "enforce",
	})
	if err != nil {
		t.Fatalf("start server: %v", err)
	}
	return server, endpoint
}

func rikCrossRealmEnvelope(t *testing.T, identity *testIdentity) json.RawMessage {
	t.Helper()
	return newTestEnvelope(t, identity, map[string]any{
		"to":     map[string]any{"realm": rikCrossRealmTo, "kind": "role", "id": "main"},
		"policy": rikPolicyBlock(),
	}, nil)
}

func TestServerAcceptsConfirmedCrossRealmRIKGrant(t *testing.T) {
	rikA := newTestRik(t, rikCrossRealmFrom, "rik-win-a-1")
	rikB := newTestRik(t, rikCrossRealmTo, "rik-win-b-1")
	identity := newTestIdentity(t, rikA, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	trust := testTrust(t, rikA, rikB)
	dir := t.TempDir()
	if _, err := registry.Init(dir, rikCrossRealmTo, time.Now().UTC().Format("2006-01-02T15:04:05.000Z")); err != nil {
		t.Fatalf("registry init: %v", err)
	}
	writePeerGrantFixture(t, dir, map[string]any{
		rikCrossRealmGrant: signRikRecord(t, rikA, rikGrantBody()),
	}, nil)

	server, endpoint := startRikCrossRealmServer(t, trust, dir)
	defer server.Close()
	ack := sendEnvelopeWithCapabilities(t, endpoint, rikCrossRealmEnvelope(t, identity), []string{"ack", "dedup", "policy/1"})
	payload := ackPayload(t, ack)
	if payload["state"] != "accepted" {
		t.Fatalf("ack = %#v, want accepted", payload)
	}
	if _, err := os.Stat(filepath.Join(dir, JournalFile)); err != nil {
		t.Fatalf("accepted envelope was not journaled: %v", err)
	}
}

func TestServerRejectsForgedAndRevokedCrossRealmRIKGrant(t *testing.T) {
	for _, tc := range []struct {
		name    string
		grants  func(t *testing.T, rikA *testRik) map[string]any
		revokes func(t *testing.T, rikA *testRik) map[string]any
	}{
		{
			name: "forged signature",
			grants: func(t *testing.T, rikA *testRik) map[string]any {
				attacker := newTestRik(t, rikCrossRealmFrom, "rik-win-a-1")
				return map[string]any{rikCrossRealmGrant: signRikRecord(t, attacker, rikGrantBody())}
			},
		},
		{
			name: "revoked",
			grants: func(t *testing.T, rikA *testRik) map[string]any {
				return map[string]any{rikCrossRealmGrant: signRikRecord(t, rikA, rikGrantBody())}
			},
			revokes: func(t *testing.T, rikA *testRik) map[string]any {
				return map[string]any{rikCrossRealmGrant: signRikRecord(t, rikA, map[string]any{
					"type":       "role-grant-revoke",
					"v":          int64(0),
					"grant_id":   rikCrossRealmGrant,
					"from_realm": rikCrossRealmFrom,
					"to_realm":   rikCrossRealmTo,
					"from_role":  "main",
					"to_role":    "main",
					"revoked_at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
				})}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rikA := newTestRik(t, rikCrossRealmFrom, "rik-win-a-1")
			rikB := newTestRik(t, rikCrossRealmTo, "rik-win-b-1")
			identity := newTestIdentity(t, rikA, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
			trust := testTrust(t, rikA, rikB)
			dir := t.TempDir()
			if _, err := registry.Init(dir, rikCrossRealmTo, time.Now().UTC().Format("2006-01-02T15:04:05.000Z")); err != nil {
				t.Fatalf("registry init: %v", err)
			}
			var revokes map[string]any
			if tc.revokes != nil {
				revokes = tc.revokes(t, rikA)
			}
			writePeerGrantFixture(t, dir, tc.grants(t, rikA), revokes)

			server, endpoint := startRikCrossRealmServer(t, trust, dir)
			defer server.Close()
			ack := sendEnvelopeWithCapabilities(t, endpoint, rikCrossRealmEnvelope(t, identity), []string{"ack", "dedup", "policy/1"})
			payload := ackPayload(t, ack)
			if payload["state"] != "rejected" || payload["code"] != "E_REALM_DENIED" {
				t.Fatalf("ack = %#v, want rejected/E_REALM_DENIED", payload)
			}
			if _, err := os.Stat(filepath.Join(dir, JournalFile)); !os.IsNotExist(err) {
				t.Fatalf("denied envelope must not be journaled (stat err=%v)", err)
			}
		})
	}
}
