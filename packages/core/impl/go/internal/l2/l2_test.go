package l2

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testID     = "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testKeyID  = "sak-win-a-session-0193f1a2-20261211"
	testNonce  = "AAAAAAAAAAAAAAAAAAAAAA"
	testBody1K = 1024
)

// testEnvelope builds a complete v2-shaped envelope with a 1 KB body, mirroring
// the harness case 1 payload. It is unsigned until signTestEnvelope runs.
func testEnvelope() map[string]any {
	return map[string]any{
		"v":          0,
		"id":         testID,
		"issued_at":  "2026-12-11T04:00:00.000Z",
		"expires_at": "2026-12-11T04:05:00.000Z",
		"from": map[string]any{
			"realm":  "win-a",
			"kind":   "session",
			"id":     "session-" + testID,
			"key_id": testKeyID,
		},
		"to": map[string]any{
			"realm": "wsl-b",
			"kind":  "role",
			"id":    "ops",
		},
		"topic":     "task",
		"body":      strings.Repeat("x", testBody1K),
		"body_type": "text/markdown",
		"reply_to":  nil,
		"expect":    "ack",
		"seq":       1,
		"nonce":     testNonce,
		"headers":   map[string]any{"classification": "internal"},
		"ext":       map[string]any{},
	}
}

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	return publicKey, privateKey
}

func signTestEnvelope(t *testing.T, envelope map[string]any, privateKey ed25519.PrivateKey) {
	t.Helper()
	canonical, err := canonicalSignedSet(envelope)
	if err != nil {
		t.Fatalf("canonicalize test envelope: %v", err)
	}
	signature := ed25519.Sign(privateKey, canonical)
	envelope["sig"] = map[string]any{
		"alg":    "Ed25519",
		"key_id": testKeyID,
		"value":  base64.RawURLEncoding.EncodeToString(signature),
	}
	// The certificate chain is not validated in this slice; a shape-only stub
	// keeps the payload realistic.
	envelope["cert"] = map[string]any{
		"sak_cert":        "eyJ2IjowfQ",
		"rik_fingerprint": "SHA256:" + strings.Repeat("c", 64),
	}
}

func keyText(publicKey ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(publicKey)
}

func verifyPayload(t *testing.T, envelope map[string]any, publicKey ed25519.PublicKey) json.RawMessage {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"envelope":   envelope,
		"public_key": keyText(publicKey),
	})
	if err != nil {
		t.Fatalf("marshal verify payload: %v", err)
	}
	return payload
}

func requireCode(t *testing.T, err error, code string) {
	t.Helper()
	var l2Error *Error
	if !errors.As(err, &l2Error) {
		t.Fatalf("expected *l2.Error with code %s, got %v", code, err)
	}
	if l2Error.Code != code {
		t.Fatalf("expected code %s, got %s (%s)", code, l2Error.Code, l2Error.Message)
	}
}

func requireVerifyResult(t *testing.T, result any) map[string]any {
	t.Helper()
	object, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("verify result is not an object: %T", result)
	}
	return object
}

// TestCanonicalSignedSet locks the exact JCS bytes of the signed field set:
// sorted keys, only the §5.2 fields, sig/cert excluded, HTML not escaped and
// null reply_to present.
func TestCanonicalSignedSet(t *testing.T) {
	envelope := map[string]any{
		"v":          0,
		"id":         "01",
		"issued_at":  "2026-12-11T04:00:00.000Z",
		"expires_at": "2026-12-11T04:05:00.000Z",
		"from": map[string]any{
			"realm": "win-a", "kind": "session", "id": "session-01", "key_id": "sak-1",
		},
		"to":        map[string]any{"realm": "wsl-b", "kind": "role", "id": "ops"},
		"topic":     "task",
		"body":      "a <b> & \"c\"\n",
		"body_type": "text/plain",
		"reply_to":  nil,
		"expect":    "ack",
		"seq":       7,
		"nonce":     testNonce,
		"headers":   map[string]any{"classification": "internal"},
		"ext":       map[string]any{},
		"sig":       map[string]any{"alg": "Ed25519", "value": "must-not-be-signed"},
		"cert":      map[string]any{"sak_cert": "must-not-be-signed"},
	}

	canonical, err := canonicalSignedSet(envelope)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	want := `{"body":"a <b> & \"c\"\n","body_type":"text/plain","expect":"ack","expires_at":"2026-12-11T04:05:00.000Z","ext":{},"from":{"id":"session-01","key_id":"sak-1","kind":"session","realm":"win-a"},"headers":{"classification":"internal"},"id":"01","issued_at":"2026-12-11T04:00:00.000Z","nonce":"AAAAAAAAAAAAAAAAAAAAAA","reply_to":null,"seq":7,"to":{"id":"ops","kind":"role","realm":"wsl-b"},"topic":"task","v":0}`
	if string(canonical) != want {
		t.Fatalf("canonical signed set mismatch\nwant: %s\n got: %s", want, canonical)
	}
	if strings.Contains(string(canonical), "sig") || strings.Contains(string(canonical), "cert") {
		t.Fatalf("canonical signed set leaked unsigned fields: %s", canonical)
	}
}

// TestPolicyFieldSignedWhenPresent locks the policy/1 additive rule: a declared
// top-level policy is part of the signed set, while an envelope without it keeps
// the frozen v0 canonical bytes. Tampering with the signed policy must fail.
func TestPolicyFieldSignedWhenPresent(t *testing.T) {
	publicKey, privateKey := testKey(t)
	envelope := testEnvelope()
	envelope["policy"] = map[string]any{
		"v": 1, "role": "main", "lease_id": "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70",
		"role_epoch": 7, "registry_epoch": 12, "topic_scope": []string{"task"}, "grant_id": nil,
	}
	canonical, err := canonicalSignedSet(envelope)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	if !strings.Contains(string(canonical), `"policy":{`) {
		t.Fatalf("canonical signed set is missing policy: %s", canonical)
	}
	signTestEnvelope(t, envelope, privateKey)
	result, err := VerifyEnvelope(verifyPayload(t, envelope, publicKey))
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if object := requireVerifyResult(t, result); object["valid"] != true {
		t.Fatalf("valid policy envelope did not verify: %#v", object)
	}

	envelope["policy"].(map[string]any)["role_epoch"] = 8
	result, err = VerifyEnvelope(verifyPayload(t, envelope, publicKey))
	if err != nil {
		t.Fatalf("verify tampered: %v", err)
	}
	object := requireVerifyResult(t, result)
	if object["valid"] != false || object["code"] != "E_SIGNATURE" {
		t.Fatalf("tampered policy verified: %#v", object)
	}
}

// TestCanonicalSignedSetOmitsAbsentOptionalFields checks that optional signed
// fields are omitted (not nulled) when the envelope does not carry them.
func TestCanonicalSignedSetOmitsAbsentOptionalFields(t *testing.T) {
	envelope := testEnvelope()
	delete(envelope, "reply_to")
	delete(envelope, "expect")
	delete(envelope, "headers")
	delete(envelope, "ext")

	canonical, err := canonicalSignedSet(envelope)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	text := string(canonical)
	for _, absent := range []string{"reply_to", "expect", "headers", "ext"} {
		if strings.Contains(text, `"`+absent+`"`) {
			t.Fatalf("canonical signed set contains absent optional field %q: %s", absent, text)
		}
	}
	for _, present := range requiredSignedFields {
		if !strings.Contains(text, `"`+present+`"`) {
			t.Fatalf("canonical signed set missing required field %q: %s", present, text)
		}
	}
}

// TestCanonicalSignedSetKeepsNumberLiterals guards against float64 rounding of
// seq values near the JSON safe-integer limit.
func TestCanonicalSignedSetKeepsNumberLiterals(t *testing.T) {
	envelope := testEnvelope()
	envelope["v"] = json.Number("0")
	envelope["seq"] = json.Number("9007199254740991")

	canonical, err := canonicalSignedSet(envelope)
	if err != nil {
		t.Fatalf("canonicalize: %v", err)
	}
	text := string(canonical)
	if !strings.Contains(text, `"seq":9007199254740991`) {
		t.Fatalf("seq was not preserved exactly: %s", text)
	}
	if !strings.Contains(text, `"v":0`) {
		t.Fatalf("v was not preserved exactly: %s", text)
	}
}

func TestVerifyValidEnvelope(t *testing.T) {
	publicKey, privateKey := testKey(t)
	envelope := testEnvelope()
	signTestEnvelope(t, envelope, privateKey)

	result := requireVerifyResult(t, mustVerify(t, verifyPayload(t, envelope, publicKey)))
	if valid, ok := result["valid"].(bool); !ok || !valid {
		t.Fatalf("expected valid:true, got %v", result)
	}
	if len(result) != 1 {
		t.Fatalf("valid result must only carry valid:true, got %v", result)
	}
}

func TestVerifyTamperedBody(t *testing.T) {
	publicKey, privateKey := testKey(t)
	envelope := testEnvelope()
	signTestEnvelope(t, envelope, privateKey)
	envelope["body"] = "tampered after signing"

	result := requireVerifyResult(t, mustVerify(t, verifyPayload(t, envelope, publicKey)))
	if result["valid"] != false {
		t.Fatalf("expected valid:false, got %v", result)
	}
	if result["code"] != "E_SIGNATURE" {
		t.Fatalf("expected code E_SIGNATURE, got %v", result)
	}
	if message, ok := result["message"].(string); !ok || message == "" {
		t.Fatalf("expected a non-empty message, got %v", result)
	}
}

func TestVerifyTamperedSignature(t *testing.T) {
	publicKey, privateKey := testKey(t)
	envelope := testEnvelope()
	signTestEnvelope(t, envelope, privateKey)

	sig := envelope["sig"].(map[string]any)
	raw, err := decodeBase64URL(sig["value"].(string), ed25519.SignatureSize)
	if err != nil {
		t.Fatalf("decode test signature: %v", err)
	}
	raw[0] ^= 0x01
	sig["value"] = base64.RawURLEncoding.EncodeToString(raw)

	result := requireVerifyResult(t, mustVerify(t, verifyPayload(t, envelope, publicKey)))
	if result["valid"] != false || result["code"] != "E_SIGNATURE" {
		t.Fatalf("expected E_SIGNATURE failure, got %v", result)
	}
}

// TestVerifyNoStateCarryOver mirrors harness case 4: a failing verification
// must not poison the next valid one.
func TestVerifyNoStateCarryOver(t *testing.T) {
	publicKey, privateKey := testKey(t)

	valid := testEnvelope()
	signTestEnvelope(t, valid, privateKey)

	tampered := testEnvelope()
	signTestEnvelope(t, tampered, privateKey)
	tampered["body"] = "changed"

	again := testEnvelope()
	signTestEnvelope(t, again, privateKey)

	for index, envelope := range []map[string]any{valid, tampered, again} {
		result := requireVerifyResult(t, mustVerify(t, verifyPayload(t, envelope, publicKey)))
		wantValid := index != 1
		if result["valid"] != wantValid {
			t.Fatalf("case %d: expected valid:%v, got %v", index, wantValid, result)
		}
	}
}

func TestVerifyShapeErrors(t *testing.T) {
	publicKey, privateKey := testKey(t)
	shortKey := base64.RawURLEncoding.EncodeToString(make([]byte, 16))

	cases := []struct {
		name   string
		mutate func(payload map[string]any, envelope map[string]any)
	}{
		{
			name: "missing-public-key",
			mutate: func(payload map[string]any, _ map[string]any) {
				delete(payload, "public_key")
			},
		},
		{
			name: "public-key-not-base64url",
			mutate: func(payload map[string]any, _ map[string]any) {
				payload["public_key"] = "!!!!"
			},
		},
		{
			name: "public-key-wrong-length",
			mutate: func(payload map[string]any, _ map[string]any) {
				payload["public_key"] = shortKey
			},
		},
		{
			name: "envelope-not-object",
			mutate: func(payload map[string]any, _ map[string]any) {
				payload["envelope"] = "envelope"
			},
		},
		{
			name: "missing-v",
			mutate: func(_ map[string]any, envelope map[string]any) {
				delete(envelope, "v")
			},
		},
		{
			name: "v-not-integer",
			mutate: func(_ map[string]any, envelope map[string]any) {
				envelope["v"] = "0"
			},
		},
		{
			name: "missing-body",
			mutate: func(_ map[string]any, envelope map[string]any) {
				delete(envelope, "body")
			},
		},
		{
			name: "from-not-object",
			mutate: func(_ map[string]any, envelope map[string]any) {
				envelope["from"] = "win-a"
			},
		},
		{
			name: "reply-to-not-string",
			mutate: func(_ map[string]any, envelope map[string]any) {
				envelope["reply_to"] = 42
			},
		},
		{
			name: "missing-sig",
			mutate: func(_ map[string]any, envelope map[string]any) {
				delete(envelope, "sig")
			},
		},
		{
			name: "sig-alg-not-ed25519",
			mutate: func(_ map[string]any, envelope map[string]any) {
				envelope["sig"].(map[string]any)["alg"] = "HS256"
			},
		},
		{
			name: "sig-value-not-base64url",
			mutate: func(_ map[string]any, envelope map[string]any) {
				envelope["sig"].(map[string]any)["value"] = "***"
			},
		},
		{
			name: "sig-value-wrong-length",
			mutate: func(_ map[string]any, envelope map[string]any) {
				envelope["sig"].(map[string]any)["value"] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			},
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			envelope := testEnvelope()
			signTestEnvelope(t, envelope, privateKey)
			payload := map[string]any{
				"envelope":   envelope,
				"public_key": keyText(publicKey),
			}
			testCase.mutate(payload, envelope)
			encoded, err := json.Marshal(payload)
			if err != nil {
				t.Fatalf("marshal payload: %v", err)
			}
			_, err = VerifyEnvelope(encoded)
			requireCode(t, err, CodeProto)
		})
	}

	t.Run("payload-not-object", func(t *testing.T) {
		_, err := VerifyEnvelope(json.RawMessage(`[]`))
		requireCode(t, err, CodeProto)
	})
	t.Run("payload-null", func(t *testing.T) {
		_, err := VerifyEnvelope(json.RawMessage(`null`))
		requireCode(t, err, CodeProto)
	})
	t.Run("payload-missing-envelope", func(t *testing.T) {
		_, err := VerifyEnvelope(json.RawMessage(`{"public_key":"` + keyText(publicKey) + `"}`))
		requireCode(t, err, CodeProto)
	})
}

func mustVerify(t *testing.T, payload json.RawMessage) any {
	t.Helper()
	result, err := VerifyEnvelope(payload)
	if err != nil {
		t.Fatalf("VerifyEnvelope returned control error: %v", err)
	}
	return result
}

// ---------------------------------------------------------------------------
// l2.dedup.check
// ---------------------------------------------------------------------------

func TestDedupFirstAndSecond(t *testing.T) {
	t.Setenv("MF_L2_STATE_DIR", t.TempDir())

	first := mustCheckDedup(t, `{"origin_realm":"win-a","msg_id":"`+testID+`"}`)
	if first != false {
		t.Fatalf("first check: expected duplicate:false, got %v", first)
	}
	second := mustCheckDedup(t, `{"origin_realm":"win-a","msg_id":"`+testID+`"}`)
	if second != true {
		t.Fatalf("second check: expected duplicate:true, got %v", second)
	}
}

// TestDedupPersistsAcrossInstances proves durability: a brand-new State over
// the same directory (as after a process restart) still sees the key.
func TestDedupPersistsAcrossInstances(t *testing.T) {
	dir := t.TempDir()

	first := NewState(dir)
	duplicate, err := first.DedupCheck("win-a", testID)
	if err != nil {
		t.Fatalf("first instance: %v", err)
	}
	if duplicate {
		t.Fatalf("first instance: expected duplicate:false")
	}

	second := NewState(dir)
	duplicate, err = second.DedupCheck("win-a", testID)
	if err != nil {
		t.Fatalf("second instance: %v", err)
	}
	if !duplicate {
		t.Fatalf("second instance: expected duplicate:true")
	}

	restarted := NewState(dir)
	duplicate, err = restarted.DedupCheck("win-a", testID)
	if err != nil {
		t.Fatalf("restarted instance: %v", err)
	}
	if !duplicate {
		t.Fatalf("restarted instance: expected duplicate:true")
	}

	// Keys are case-sensitive and the colon is literal.
	other := NewState(dir)
	for _, pair := range [][2]string{
		{"win-a", "different-msg"},
		{"Win-A", testID},
	} {
		duplicate, err = other.DedupCheck(pair[0], pair[1])
		if err != nil {
			t.Fatalf("distinct key %v: %v", pair, err)
		}
		if duplicate {
			t.Fatalf("distinct key %v: expected duplicate:false", pair)
		}
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read state dir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != dedupFileName {
		t.Fatalf("expected only %s in state dir, got %v", dedupFileName, entries)
	}
	data, err := os.ReadFile(filepath.Join(dir, dedupFileName))
	if err != nil {
		t.Fatalf("read dedup state: %v", err)
	}
	if !strings.Contains(string(data), "win-a:"+testID) {
		t.Fatalf("dedup state does not contain key: %s", data)
	}
}

func TestDedupRejectsBadInput(t *testing.T) {
	t.Setenv("MF_L2_STATE_DIR", t.TempDir())
	cases := []string{
		`{}`,
		`{"origin_realm":"win-a"}`,
		`{"origin_realm":"","msg_id":"` + testID + `"}`,
		`{"origin_realm":"win-a","msg_id":42}`,
		`[]`,
	}
	for _, payload := range cases {
		_, err := CheckDedup(json.RawMessage(payload))
		requireCode(t, err, CodeProto)
	}
}

func TestDedupRequiresStateDir(t *testing.T) {
	t.Setenv("MF_L2_STATE_DIR", "")
	_, err := CheckDedup(json.RawMessage(`{"origin_realm":"win-a","msg_id":"` + testID + `"}`))
	requireCode(t, err, CodeProto)
}

func mustCheckDedup(t *testing.T, payload string) bool {
	t.Helper()
	result, err := CheckDedup(json.RawMessage(payload))
	if err != nil {
		t.Fatalf("CheckDedup returned control error: %v", err)
	}
	object, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("dedup result is not an object: %T", result)
	}
	duplicate, ok := object["duplicate"].(bool)
	if !ok {
		t.Fatalf("dedup result has no duplicate bool: %v", object)
	}
	if len(object) != 1 {
		t.Fatalf("dedup result must only carry duplicate, got %v", object)
	}
	return duplicate
}

// ---------------------------------------------------------------------------
// l2.spool.append / l2.spool.list
// ---------------------------------------------------------------------------

// spoolLine2 is the canonical (key-sorted) form of the item sent below; the
// spool stores re-encoded compact JSON, not the request bytes.
const (
	spoolLine1 = `{"a":1,"b":"two"}`
	spoolLine2 = `{"n":null,"nested":{"k":true}}`
)

func TestSpoolAppendList(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MF_L2_STATE_DIR", dir)

	first := mustAppendSpool(t, `{"item":`+spoolLine1+`}`)
	if first != len(spoolLine1)+1 {
		t.Fatalf("first append: expected %d bytes, got %d", len(spoolLine1)+1, first)
	}
	second := mustAppendSpool(t, `{"item":`+spoolLine2+`}`)
	if second != len(spoolLine2)+1 {
		t.Fatalf("second append: expected %d bytes, got %d", len(spoolLine2)+1, second)
	}

	items := mustListSpool(t)
	if len(items) != 2 {
		t.Fatalf("expected 2 items, got %d: %v", len(items), items)
	}
	if string(items[0]) != spoolLine1 {
		t.Fatalf("item 0 mismatch: %s", items[0])
	}
	if string(items[1]) != spoolLine2 {
		t.Fatalf("item 1 mismatch: %s", items[1])
	}

	// The file itself must hold the same two lines.
	data, err := os.ReadFile(filepath.Join(dir, spoolFileName))
	if err != nil {
		t.Fatalf("read spool: %v", err)
	}
	if string(data) != spoolLine1+"\n"+spoolLine2+"\n" {
		t.Fatalf("unexpected spool file contents: %q", data)
	}
}

func TestSpoolListEmpty(t *testing.T) {
	t.Setenv("MF_L2_STATE_DIR", t.TempDir())

	items := mustListSpool(t)
	if len(items) != 0 {
		t.Fatalf("expected no items, got %v", items)
	}
	encoded, err := json.Marshal(items)
	if err != nil {
		t.Fatalf("marshal items: %v", err)
	}
	if string(encoded) != "[]" {
		t.Fatalf("empty spool must encode as [], got %s", encoded)
	}
}

func TestSpoolListCorruptLine(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MF_L2_STATE_DIR", dir)
	if _, err := AppendSpool(json.RawMessage(`{"item":` + spoolLine1 + `}`)); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, spoolFileName), []byte(spoolLine1+"\nnot json\n"), 0o600); err != nil {
		t.Fatalf("write corrupt spool: %v", err)
	}

	_, err := ListSpool(json.RawMessage(`{}`))
	requireCode(t, err, CodeInternal)
}

func TestSpoolRejectsBadInput(t *testing.T) {
	t.Setenv("MF_L2_STATE_DIR", t.TempDir())
	cases := []string{
		`{}`,
		`{"item":null}`,
		`{"item":[1,2]}`,
		`{"item":"text"}`,
		`[]`,
	}
	for _, payload := range cases {
		_, err := AppendSpool(json.RawMessage(payload))
		requireCode(t, err, CodeProto)
	}
	_, err := ListSpool(json.RawMessage(`[]`))
	requireCode(t, err, CodeProto)
}

func TestSpoolRequiresStateDir(t *testing.T) {
	t.Setenv("MF_L2_STATE_DIR", "")
	_, err := AppendSpool(json.RawMessage(`{"item":` + spoolLine1 + `}`))
	requireCode(t, err, CodeProto)
	_, err = ListSpool(json.RawMessage(`{}`))
	requireCode(t, err, CodeProto)
}

func mustAppendSpool(t *testing.T, payload string) int {
	t.Helper()
	result, err := AppendSpool(json.RawMessage(payload))
	if err != nil {
		t.Fatalf("AppendSpool returned control error: %v", err)
	}
	object, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("append result is not an object: %T", result)
	}
	if object["ok"] != true {
		t.Fatalf("append result ok is not true: %v", object)
	}
	written, ok := object["bytes"].(int)
	if !ok {
		t.Fatalf("append result has no bytes int: %v", object)
	}
	return written
}

func mustListSpool(t *testing.T) []json.RawMessage {
	t.Helper()
	result, err := ListSpool(json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("ListSpool returned control error: %v", err)
	}
	object, ok := result.(map[string]any)
	if !ok {
		t.Fatalf("list result is not an object: %T", result)
	}
	items, ok := object["items"].([]json.RawMessage)
	if !ok {
		t.Fatalf("list result has no items slice: %v", object)
	}
	return items
}
