package rik

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Distinctive synthetic seed (64 hex characters) so a leak assertion cannot
// collide with a hash.
const syntheticSeed = "feedfacecafebeef" +
	"feedfacecafebeef" +
	"feedfacecafebeef" +
	"feedfacecafebeef"

func TestNormalizeKeyProvider(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"", KeyProviderPlaintext},
		{KeyProviderPlaintext, KeyProviderPlaintext},
		{KeyProviderDPAPI, KeyProviderDPAPI},
	}
	for _, tc := range cases {
		got, rikErr := NormalizeKeyProvider(tc.input)
		if rikErr != nil {
			t.Fatalf("NormalizeKeyProvider(%q): %+v", tc.input, rikErr)
		}
		if got != tc.want {
			t.Fatalf("NormalizeKeyProvider(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
	if _, rikErr := NormalizeKeyProvider("kms"); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_provider_invalid" {
		t.Fatalf("invalid provider: %+v", rikErr)
	}
}

func TestPlaintextCompatibilityAndFailClosed(t *testing.T) {
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "rik-seed.hex")
	seedText := syntheticSeed + "\n"
	if err := os.WriteFile(seedPath, []byte(seedText), 0o600); err != nil {
		t.Fatalf("write seed: %v", err)
	}
	raw, rikErr := ReadSeedBytes(seedPath, "")
	if rikErr != nil {
		t.Fatalf("ReadSeedBytes default: %+v", rikErr)
	}
	if string(raw) != seedText {
		t.Fatal("default plaintext read changed the raw seed bytes")
	}
	explicitRaw, rikErr := ReadSeedBytes(seedPath, KeyProviderPlaintext)
	if rikErr != nil || !bytes.Equal(explicitRaw, raw) {
		t.Fatalf("explicit plaintext read differs: %+v", rikErr)
	}

	pattern := []byte{0xfe, 0xed, 0xfa, 0xce, 0xca, 0xfe, 0xbe, 0xef}
	expectedSeed := make([]byte, 32)
	for i := range expectedSeed {
		expectedSeed[i] = pattern[i%len(pattern)]
	}
	expectedPrivate := ed25519.NewKeyFromSeed(expectedSeed)
	expectedPublic := expectedPrivate.Public().(ed25519.PublicKey)

	loaded, rikErr := LoadRikKey(seedPath, "rik-win-a-1", "")
	if rikErr != nil {
		t.Fatalf("LoadRikKey default: %+v", rikErr)
	}
	if !bytes.Equal(loaded.PublicKey, expectedPublic) || loaded.KeyID != "rik-win-a-1" {
		t.Fatal("default plaintext key does not match the synthetic seed")
	}
	loaded.Destroy()
	if !bytes.Equal(loaded.SigningKey, make([]byte, ed25519.PrivateKeySize)) {
		t.Fatal("Destroy did not clear the signing key")
	}

	base64Seed := base64.RawURLEncoding.EncodeToString(expectedSeed)
	base64Path := filepath.Join(dir, "rik-seed.b64")
	if err := os.WriteFile(base64Path, []byte(base64Seed+"\n"), 0o600); err != nil {
		t.Fatalf("write base64url seed: %v", err)
	}
	base64Key, rikErr := LoadRikKey(base64Path, "rik-win-a-1", KeyProviderPlaintext)
	if rikErr != nil {
		t.Fatalf("LoadRikKey base64url: %+v", rikErr)
	}
	if !bytes.Equal(base64Key.PublicKey, expectedPublic) {
		t.Fatal("base64url seed does not match the synthetic seed")
	}
	base64Key.Destroy()

	missing := filepath.Join(dir, "absent.hex")
	if _, rikErr := LoadRikKey(missing, "rik-win-a-1", ""); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_unreadable" {
		t.Fatalf("missing seed: %+v", rikErr)
	}
	badPath := filepath.Join(dir, "bad.hex")
	if err := os.WriteFile(badPath, []byte("not-a-seed\n"), 0o600); err != nil {
		t.Fatalf("write bad seed: %v", err)
	}
	if _, rikErr := LoadRikKey(badPath, "rik-win-a-1", ""); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_invalid" {
		t.Fatalf("bad seed: %+v", rikErr)
	}
	largePath := filepath.Join(dir, "large.hex")
	if err := os.WriteFile(largePath, bytes.Repeat([]byte{'a'}, 4097), 0o600); err != nil {
		t.Fatalf("write oversized seed: %v", err)
	}
	if _, rikErr := LoadRikKey(largePath, "rik-win-a-1", ""); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_too_large" {
		t.Fatalf("oversized seed: %+v", rikErr)
	}
	if _, rikErr := LoadRikKey(seedPath, "", ""); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_id_invalid" {
		t.Fatalf("empty key id: %+v", rikErr)
	}
	if _, rikErr := LoadRikKey(seedPath, strings.Repeat("k", 129), ""); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_id_invalid" {
		t.Fatalf("oversized key id: %+v", rikErr)
	}
	if _, rikErr := ReadSeedBytes(missing, "kms"); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_provider_invalid" {
		t.Fatalf("invalid provider must fail before reading the file: %+v", rikErr)
	}
}

func TestDPAPIPrecheckAndProtectValidation(t *testing.T) {
	if _, rikErr := DPAPIUnprotectBytes(make([]byte, 63)); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_dpapi_blob_invalid" {
		t.Fatalf("short blob: %+v", rikErr)
	}
	badVersion := make([]byte, 64)
	badVersion[0] = 0x02
	if _, rikErr := DPAPIUnprotectBytes(badVersion); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_blob_invalid" {
		t.Fatalf("bad version: %+v", rikErr)
	}
	badProvider := make([]byte, 64)
	copy(badProvider[:4], []byte{0x01, 0x00, 0x00, 0x00})
	badProvider[4] = 0x00
	if _, rikErr := DPAPIUnprotectBytes(badProvider); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_blob_invalid" {
		t.Fatalf("bad provider: %+v", rikErr)
	}
	if _, rikErr := DPAPIUnprotectBytes(make([]byte, 16385)); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_dpapi_too_large" {
		t.Fatalf("oversized blob: %+v", rikErr)
	}
	if _, rikErr := DPAPIProtectBytes(nil); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_dpapi_plaintext_invalid" {
		t.Fatalf("empty plaintext: %+v", rikErr)
	}
	if _, rikErr := DPAPIProtectBytes(bytes.Repeat([]byte{'a'}, 4097)); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_too_large" {
		t.Fatalf("oversized plaintext: %+v", rikErr)
	}
}

func TestHelperArgumentsAndOutputDecoding(t *testing.T) {
	args := helperArguments(dpapiUnprotectScript)
	if len(args) != 4 || args[0] != "-NoProfile" || args[1] != "-NonInteractive" ||
		args[2] != "-EncodedCommand" || args[3] != encodedCommand(dpapiUnprotectScript) {
		t.Fatalf("unexpected helper argv: %#v", args[:min(len(args), 3)])
	}
	if strings.Contains(strings.Join(args, " "), syntheticSeed) {
		t.Fatal("helper argv contains seed text")
	}
	if _, rikErr := decodeHelperPlaintext(nil); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_unprotect_failed" {
		t.Fatalf("nil helper output: %+v", rikErr)
	}
	if _, rikErr := decodeHelperPlaintext(&helperOutput{success: false}); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_unprotect_failed" {
		t.Fatalf("failed helper status: %+v", rikErr)
	}
	invalid := &helperOutput{success: true, stdout: []byte("not base64!")}
	if _, rikErr := decodeHelperPlaintext(invalid); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_unprotect_failed" {
		t.Fatalf("invalid base64: %+v", rikErr)
	}
	oversized := &helperOutput{
		success: true,
		stdout:  []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{'a'}, 4097))),
	}
	if _, rikErr := decodeHelperPlaintext(oversized); rikErr == nil ||
		rikErr.Reason != "rik_key_too_large" {
		t.Fatalf("oversized decrypted seed: %+v", rikErr)
	}
	valid := &helperOutput{
		success: true,
		stdout:  []byte(base64.StdEncoding.EncodeToString([]byte("hello"))),
	}
	plain, rikErr := decodeHelperPlaintext(valid)
	if rikErr != nil || string(plain) != "hello" {
		t.Fatalf("valid helper output: %q %+v", plain, rikErr)
	}
	if _, rikErr := decodeProtectBlob(&helperOutput{success: false}); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_dpapi_helper_failed" {
		t.Fatalf("failed protect helper: %+v", rikErr)
	}
	if _, rikErr := decodeProtectBlob(&helperOutput{success: true, stdout: []byte("bad!")}); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_helper_failed" ||
		!strings.Contains(rikErr.Message, "invalid blob") {
		t.Fatalf("invalid protect helper blob: %+v", rikErr)
	}
}

func TestDPAPIHelperRoutesBlobViaStdinNotArgv(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DPAPI helper is only available on windows")
	}
	blob := make([]byte, 80)
	copy(blob[:4], dpapiBlobVersion)
	copy(blob[4:20], dpapiProviderGUID)
	called := false
	fake := func(program string, args []string, input []byte) (*helperOutput, *RikError) {
		called = true
		if program == "" {
			t.Fatal("helper program is empty")
		}
		if !bytes.Equal(input, blob) {
			t.Fatal("blob did not reach the helper over stdin")
		}
		expectedArgs := helperArguments(dpapiUnprotectScript)
		if len(args) != len(expectedArgs) {
			t.Fatalf("helper argv length %d, want %d", len(args), len(expectedArgs))
		}
		for index := range args {
			if args[index] != expectedArgs[index] {
				t.Fatalf("helper argv[%d] differs from the constant invocation", index)
			}
		}
		joined := strings.Join(args, " ")
		if strings.Contains(joined, syntheticSeed) ||
			strings.Contains(joined, base64.StdEncoding.EncodeToString(blob)) {
			t.Fatal("blob or seed leaked into helper argv")
		}
		return &helperOutput{
			success: true,
			stdout:  []byte(base64.StdEncoding.EncodeToString([]byte(syntheticSeed))),
		}, nil
	}
	plain, rikErr := dpapiUnprotectBytesWith(blob, fake)
	if rikErr != nil {
		t.Fatalf("fake helper unprotect: %+v", rikErr)
	}
	if !called {
		t.Fatal("helper executor was not called")
	}
	if string(plain) != syntheticSeed {
		t.Fatal("unexpected decrypted seed")
	}
	zeroBytes(plain)

	called = false
	failing := func(string, []string, []byte) (*helperOutput, *RikError) {
		called = true
		return &helperOutput{success: false, stdout: []byte("secret-ish stdout")}, nil
	}
	if _, rikErr := dpapiUnprotectBytesWith(blob, failing); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_unprotect_failed" || !called {
		t.Fatalf("failed helper status must fail closed: %+v", rikErr)
	}
}

func TestDPAPICurrentUserRoundTrip(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DPAPI is only available on windows")
	}
	seedText := syntheticSeed
	blob, rikErr := DPAPIProtectBytes([]byte(seedText))
	if rikErr != nil {
		t.Fatalf("protect seed: %+v", rikErr)
	}
	if len(blob) < minDPAPIBlobBytes ||
		!bytes.Equal(blob[:4], dpapiBlobVersion) ||
		!bytes.Equal(blob[4:20], dpapiProviderGUID) {
		t.Fatalf("unexpected DPAPI blob header/length %d", len(blob))
	}
	plain, rikErr := DPAPIUnprotectBytes(blob)
	if rikErr != nil {
		t.Fatalf("unprotect blob: %+v", rikErr)
	}
	if string(plain) != seedText {
		t.Fatal("DPAPI round-trip changed the seed bytes")
	}
	zeroBytes(plain)

	dir := t.TempDir()
	blobPath := filepath.Join(dir, "rik-seed.dpapi")
	if err := os.WriteFile(blobPath, blob, 0o600); err != nil {
		t.Fatalf("write blob: %v", err)
	}
	dpapiKey, rikErr := LoadRikKey(blobPath, "rik-win-a-1", KeyProviderDPAPI)
	if rikErr != nil {
		t.Fatalf("load DPAPI key: %+v", rikErr)
	}
	defer dpapiKey.Destroy()
	plainPath := filepath.Join(dir, "rik-seed.hex")
	if err := os.WriteFile(plainPath, []byte(seedText+"\n"), 0o600); err != nil {
		t.Fatalf("write plaintext seed: %v", err)
	}
	plainKey, rikErr := LoadRikKey(plainPath, "rik-win-a-1", KeyProviderPlaintext)
	if rikErr != nil {
		t.Fatalf("load plaintext key: %+v", rikErr)
	}
	defer plainKey.Destroy()
	if !bytes.Equal(dpapiKey.PublicKey, plainKey.PublicKey) {
		t.Fatal("DPAPI and plaintext providers derived different public keys")
	}
	if dpapiKey.KeyID != "rik-win-a-1" {
		t.Fatalf("unexpected key id %q", dpapiKey.KeyID)
	}
	message := []byte("m14-dpapi-round-trip")
	signature := ed25519.Sign(dpapiKey.SigningKey, message)
	if !ed25519.Verify(dpapiKey.PublicKey, message, signature) {
		t.Fatal("Ed25519 signature from the DPAPI-loaded key did not verify")
	}

	secondBlob, rikErr := DPAPIProtectBytes([]byte(seedText))
	if rikErr != nil {
		t.Fatalf("protect second seed: %+v", rikErr)
	}
	secondPath := filepath.Join(dir, "rik-seed-2.dpapi")
	if err := os.WriteFile(secondPath, secondBlob, 0o600); err != nil {
		t.Fatalf("write second blob: %v", err)
	}
	secondKey, rikErr := LoadRikKey(secondPath, "rik-win-a-1", KeyProviderDPAPI)
	if rikErr != nil {
		t.Fatalf("load second DPAPI key: %+v", rikErr)
	}
	defer secondKey.Destroy()
	if !bytes.Equal(dpapiKey.PublicKey, secondKey.PublicKey) {
		t.Fatal("two DPAPI blobs derived different public keys")
	}
}

func TestDPAPIFailClosed(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DPAPI is only available on windows")
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "absent.dpapi")
	if _, rikErr := ReadSeedBytes(missing, KeyProviderDPAPI); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_dpapi_unreadable" {
		t.Fatalf("missing blob: %+v", rikErr)
	}
	huge := filepath.Join(dir, "huge.dpapi")
	if err := os.WriteFile(huge, bytes.Repeat([]byte{'A'}, 16385), 0o600); err != nil {
		t.Fatalf("write oversized blob: %v", err)
	}
	if _, rikErr := ReadSeedBytes(huge, KeyProviderDPAPI); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_dpapi_too_large" {
		t.Fatalf("oversized blob: %+v", rikErr)
	}

	goodBlob, rikErr := DPAPIProtectBytes([]byte(syntheticSeed))
	if rikErr != nil {
		t.Fatalf("protect seed: %+v", rikErr)
	}
	badVersion := append([]byte(nil), goodBlob...)
	badVersion[0] = 0x02
	if _, rikErr := DPAPIUnprotectBytes(badVersion); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_blob_invalid" {
		t.Fatalf("bad version: %+v", rikErr)
	}
	badProvider := append([]byte(nil), goodBlob...)
	badProvider[4] = 0x00
	if _, rikErr := DPAPIUnprotectBytes(badProvider); rikErr == nil ||
		rikErr.Reason != "rik_dpapi_blob_invalid" {
		t.Fatalf("bad provider: %+v", rikErr)
	}

	corrupted := append([]byte(nil), goodBlob...)
	corrupted[len(corrupted)-1] ^= 0xff
	truncated := append([]byte(nil), goodBlob[:len(goodBlob)-16]...)
	foreignKey := append([]byte(nil), goodBlob...)
	for i := 24; i < 40; i++ {
		foreignKey[i] = 0xaa
	}
	cases := []struct {
		label string
		blob  []byte
	}{
		{"corrupted ciphertext", corrupted},
		{"truncated", truncated},
		{"foreign master key", foreignKey},
	}
	for _, tc := range cases {
		file := filepath.Join(dir, "bad.dpapi")
		if err := os.WriteFile(file, tc.blob, 0o600); err != nil {
			t.Fatalf("write bad blob: %v", err)
		}
		_, rikErr := ReadSeedBytes(file, KeyProviderDPAPI)
		if rikErr == nil || rikErr.Code != "E_PROTO" ||
			rikErr.Reason != "rik_dpapi_unprotect_failed" {
			t.Fatalf("%s: %+v", tc.label, rikErr)
		}
		serialized := rikErr.Code + " " + rikErr.Reason + " " + rikErr.Message
		if strings.Contains(serialized, syntheticSeed) {
			t.Fatalf("%s: error leaks the decrypted seed", tc.label)
		}
	}

	nonSeed, rikErr := DPAPIProtectBytes([]byte("not-a-seed\n"))
	if rikErr != nil {
		t.Fatalf("protect non-seed: %+v", rikErr)
	}
	nonSeedPath := filepath.Join(dir, "not-a-seed.dpapi")
	if err := os.WriteFile(nonSeedPath, nonSeed, 0o600); err != nil {
		t.Fatalf("write non-seed blob: %v", err)
	}
	if _, rikErr := LoadRikKey(nonSeedPath, "rik-win-a-1", KeyProviderDPAPI); rikErr == nil ||
		rikErr.Code != "E_PROTO" || rikErr.Reason != "rik_key_invalid" {
		t.Fatalf("non-seed blob: %+v", rikErr)
	}
}

func TestZeroBytesAndDecodeSeedHelpers(t *testing.T) {
	buffer := bytes.Repeat([]byte{0x5a}, 64)
	zeroBytes(buffer)
	if !bytes.Equal(buffer, make([]byte, 64)) {
		t.Fatal("zeroBytes did not clear the buffer")
	}
	if _, ok := decodeSeed([]byte("not-a-seed")); ok {
		t.Fatal("decodeSeed accepted invalid input")
	}
	seed, ok := decodeSeed([]byte(syntheticSeed))
	if !ok || len(seed) != 32 {
		t.Fatal("decodeSeed rejected the synthetic seed")
	}
}
