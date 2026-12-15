//go:build windows && dpapi_interop

package rik

import (
	"bytes"
	"os"
	"testing"
)

// TestNodeDPAPIBlobInterop is run explicitly by the Node/Rust/Go DPAPI parity
// script. It reads a real CurrentUser DPAPI blob produced by Node and compares
// the derived RIK with the same plaintext seed.
func TestNodeDPAPIBlobInterop(t *testing.T) {
	blobPath := os.Getenv("MF_M14_NODE_DPAPI_BLOB")
	seedPath := os.Getenv("MF_M14_NODE_DPAPI_SEED")
	keyID := os.Getenv("MF_M14_NODE_DPAPI_KEY_ID")
	if blobPath == "" || seedPath == "" || keyID == "" {
		t.Fatal("MF_M14_NODE_DPAPI_BLOB, MF_M14_NODE_DPAPI_SEED and MF_M14_NODE_DPAPI_KEY_ID are required")
	}
	dpapiKey, rikErr := LoadRikKey(blobPath, keyID, KeyProviderDPAPI)
	if rikErr != nil {
		t.Fatalf("load Node DPAPI blob: %+v", rikErr)
	}
	defer dpapiKey.Destroy()
	plainKey, rikErr := LoadRikKey(seedPath, keyID, KeyProviderPlaintext)
	if rikErr != nil {
		t.Fatalf("load plaintext seed: %+v", rikErr)
	}
	defer plainKey.Destroy()
	if !bytes.Equal(dpapiKey.PublicKey, plainKey.PublicKey) {
		t.Fatal("Node DPAPI blob and plaintext seed derived different public keys")
	}
}
