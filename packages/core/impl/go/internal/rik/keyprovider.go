// Package rik contains the RIK seed key-provider seam (M1.4 Go parity).
//
// A provider answers one question only: how are the raw seed-file bytes
// obtained?
//   - "plaintext" (default): read the explicit seed file as before.
//   - "dpapi":                read a Windows DPAPI (CurrentUser) blob and
//     unprotect it with the current Windows user.
//
// Both providers hand the same bytes to LoadRikKey, so seed encoding, key-id
// validation and Ed25519 key construction stay shared. DPAPI execution uses the
// same fixed PowerShell helper as the Node slice: the blob is written to the
// helper's stdin and the decrypted seed is read back from stdout as base64.
// Neither the blob nor the seed ever appears in a process argument, an
// environment variable or a command line. Any helper failure, timeout,
// malformed response or truncated/garbage output fails closed before a key is
// constructed. No CLI command in this slice reaches the protect helper.
package rik

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	KeyProviderPlaintext = "plaintext"
	KeyProviderDPAPI     = "dpapi"

	maxSeedFileBytes  = 4096
	maxDPAPIBlobBytes = 16384
	minDPAPIBlobBytes = 64

	helperTimeout      = 30 * time.Second
	helperProbeTimeout = 10 * time.Second
	helperMaxBuffer    = 1024 * 1024
)

var (
	dpapiBlobVersion  = []byte{0x01, 0x00, 0x00, 0x00}
	dpapiProviderGUID = []byte{
		0xd0, 0x8c, 0x9d, 0xdf, 0x01, 0x15, 0xd1, 0x11, 0x8c, 0x7a, 0x00, 0xc0, 0x4f, 0xc2,
		0x97, 0xeb,
	}
)

// Fixed, content-free helper programs. Kept as constants so no caller can ever
// interpolate data into the script.
const dpapiUnprotectScript = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
$stdin = [Console]::OpenStandardInput()
$memory = New-Object System.IO.MemoryStream
$stdin.CopyTo($memory)
$blob = $memory.ToArray()
try {
  $plain = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $blob,
    $null,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser
  )
} catch {
  [Console]::Error.Write('rik-dpapi-unprotect-failed')
  exit 22
}
[Console]::Out.Write([Convert]::ToBase64String($plain))
`

const dpapiProtectScript = `
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security -ErrorAction SilentlyContinue
$stdin = [Console]::OpenStandardInput()
$memory = New-Object System.IO.MemoryStream
$stdin.CopyTo($memory)
$plain = $memory.ToArray()
$blob = [System.Security.Cryptography.ProtectedData]::Protect(
  $plain,
  $null,
  [System.Security.Cryptography.DataProtectionScope]::CurrentUser
)
[Console]::Out.Write([Convert]::ToBase64String($blob))
`

// RikError is the domain error shape used by the key-provider seam. Its
// messages are fixed and never include seed or plaintext bytes.
type RikError struct {
	Code    string
	Reason  string
	Message string
}

func (e *RikError) Error() string {
	if e == nil {
		return ""
	}
	return e.Message
}

func proto(reason, message string) *RikError {
	return &RikError{Code: "E_PROTO", Reason: reason, Message: message}
}

func providerFailed() *RikError {
	return proto("rik_key_provider_invalid", "RIK key provider must be plaintext or dpapi")
}

func helperRunFailed() *RikError {
	return proto("rik_dpapi_helper_failed", "the DPAPI helper process could not run")
}

func unprotectFailed() *RikError {
	return proto(
		"rik_dpapi_unprotect_failed",
		"the DPAPI blob could not be decrypted for the current user",
	)
}

// NormalizeKeyProvider selects a provider. Empty selects plaintext, matching
// Node's normalizeKeyProvider(undefined|null|"").
func NormalizeKeyProvider(value string) (string, *RikError) {
	switch value {
	case "", KeyProviderPlaintext:
		return KeyProviderPlaintext, nil
	case KeyProviderDPAPI:
		return KeyProviderDPAPI, nil
	default:
		return "", providerFailed()
	}
}

// zeroBytes clears temporary seed/plaintext buffers. runtime.KeepAlive keeps
// the slice live across the loop so the compiler cannot elide the stores.
func zeroBytes(data []byte) {
	for index := range data {
		data[index] = 0
	}
	runtime.KeepAlive(data)
}

func encodedCommand(script string) string {
	units := utf16.Encode([]rune(script))
	raw := make([]byte, len(units)*2)
	for index, unit := range units {
		raw[index*2] = byte(unit)
		raw[index*2+1] = byte(unit >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func helperArguments(script string) []string {
	return []string{
		"-NoProfile",
		"-NonInteractive",
		"-EncodedCommand",
		encodedCommand(script),
	}
}

var (
	dpapiHelperOnce    sync.Once
	dpapiHelperProgram string
)

func resolveDPAPIHelper() string {
	dpapiHelperOnce.Do(func() {
		if runtime.GOOS != "windows" {
			return
		}
		for _, candidate := range []string{"pwsh", "powershell.exe"} {
			ctx, cancel := context.WithTimeout(context.Background(), helperProbeTimeout)
			command := exec.CommandContext(
				ctx,
				candidate,
				"-NoProfile",
				"-NonInteractive",
				"-Command",
				"exit 0",
			)
			hideHelperWindow(command)
			command.Stdin = nil
			command.Stdout = nil
			command.Stderr = nil
			err := command.Run()
			cancel()
			if err == nil {
				dpapiHelperProgram = candidate
				return
			}
		}
	})
	return dpapiHelperProgram
}

type helperOutput struct {
	success bool
	stdout  []byte
}

type helperExecutor func(program string, args []string, input []byte) (*helperOutput, *RikError)

var errHelperOutputTooLarge = errors.New("helper output limit exceeded")

type limitedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	if b.buf.Len()+len(data) > b.limit {
		b.overflow = true
		return 0, errHelperOutputTooLarge
	}
	return b.buf.Write(data)
}

func executeHelperProcess(program string, args []string, input []byte) (*helperOutput, *RikError) {
	ctx, cancel := context.WithTimeout(context.Background(), helperTimeout)
	defer cancel()
	command := exec.CommandContext(ctx, program, args...)
	hideHelperWindow(command)
	command.Stdin = bytes.NewReader(input)
	command.Stderr = io.Discard
	stdout := &limitedBuffer{limit: helperMaxBuffer}
	command.Stdout = stdout
	err := command.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, helperRunFailed()
	}
	if stdout.overflow {
		return nil, helperRunFailed()
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return &helperOutput{success: false, stdout: stdout.buf.Bytes()}, nil
		}
		return nil, helperRunFailed()
	}
	return &helperOutput{success: true, stdout: stdout.buf.Bytes()}, nil
}

func runHelperWith(script string, input []byte, executor helperExecutor) (*helperOutput, *RikError) {
	helper := resolveDPAPIHelper()
	if helper == "" {
		return nil, proto(
			"rik_dpapi_unsupported",
			"the DPAPI RIK key provider requires Windows and PowerShell",
		)
	}
	return executor(helper, helperArguments(script), input)
}

func validBase64Text(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	padding := 0
	for index, value := range data {
		if value == '=' {
			if index == 0 || padding == 2 {
				return false
			}
			padding++
		} else if (value >= 'A' && value <= 'Z') ||
			(value >= 'a' && value <= 'z') ||
			(value >= '0' && value <= '9') ||
			value == '+' || value == '/' {
			if padding > 0 {
				return false
			}
		} else {
			return false
		}
	}
	return true
}

func decodeBase64Text(data []byte) ([]byte, bool) {
	if !validBase64Text(data) {
		return nil, false
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(data)))
	n, err := base64.StdEncoding.Decode(decoded, data)
	if err != nil {
		zeroBytes(decoded)
		return nil, false
	}
	return decoded[:n], true
}

func decodeHelperPlaintext(output *helperOutput) ([]byte, *RikError) {
	if output == nil || !output.success {
		return nil, unprotectFailed()
	}
	plain, ok := decodeBase64Text(bytes.TrimSpace(output.stdout))
	if !ok {
		return nil, unprotectFailed()
	}
	if len(plain) == 0 {
		zeroBytes(plain)
		return nil, unprotectFailed()
	}
	if len(plain) > maxSeedFileBytes {
		zeroBytes(plain)
		return nil, proto("rik_key_too_large", "RIK seed file is larger than 4096 bytes")
	}
	return plain, nil
}

func decodeProtectBlob(output *helperOutput) ([]byte, *RikError) {
	if output == nil || !output.success || len(output.stdout) == 0 {
		return nil, proto(
			"rik_dpapi_helper_failed",
			"the DPAPI helper process could not protect the seed",
		)
	}
	blob, ok := decodeBase64Text(bytes.TrimSpace(output.stdout))
	if !ok {
		return nil, proto(
			"rik_dpapi_helper_failed",
			"the DPAPI helper process returned an invalid blob",
		)
	}
	return blob, nil
}

func dpapiUnprotectBytesWith(blob []byte, executor helperExecutor) ([]byte, *RikError) {
	if len(blob) < minDPAPIBlobBytes {
		return nil, proto("rik_dpapi_blob_invalid", "the DPAPI blob is too small")
	}
	if len(blob) > maxDPAPIBlobBytes {
		return nil, proto("rik_dpapi_too_large", "the DPAPI blob is larger than 16384 bytes")
	}
	if !bytes.Equal(blob[:len(dpapiBlobVersion)], dpapiBlobVersion) {
		return nil, proto("rik_dpapi_blob_invalid", "the DPAPI blob has an unknown version")
	}
	guidEnd := 4 + len(dpapiProviderGUID)
	if !bytes.Equal(blob[4:guidEnd], dpapiProviderGUID) {
		return nil, proto("rik_dpapi_blob_invalid", "the DPAPI blob has an unknown provider")
	}
	output, rikErr := runHelperWith(dpapiUnprotectScript, blob, executor)
	if rikErr != nil {
		return nil, rikErr
	}
	plain, decodeErr := decodeHelperPlaintext(output)
	zeroBytes(output.stdout)
	return plain, decodeErr
}

// DPAPIUnprotectBytes unprotects a Windows DPAPI (CurrentUser) blob. Exported
// for tests and future provisioning; the read path calls this internally.
func DPAPIUnprotectBytes(blob []byte) ([]byte, *RikError) {
	return dpapiUnprotectBytesWith(blob, executeHelperProcess)
}

func dpapiProtectBytesWith(plaintext []byte, executor helperExecutor) ([]byte, *RikError) {
	if len(plaintext) == 0 {
		return nil, proto("rik_dpapi_plaintext_invalid", "the DPAPI plaintext is empty")
	}
	if len(plaintext) > maxSeedFileBytes {
		return nil, proto("rik_key_too_large", "RIK seed file is larger than 4096 bytes")
	}
	output, rikErr := runHelperWith(dpapiProtectScript, plaintext, executor)
	if rikErr != nil {
		return nil, rikErr
	}
	blob, decodeErr := decodeProtectBlob(output)
	zeroBytes(output.stdout)
	return blob, decodeErr
}

// DPAPIProtectBytes protects seed-file text with Windows DPAPI (CurrentUser).
// Test/provisioning helper only: no CLI command reaches it, it never generates
// key material and it does not print the plaintext. Returns raw blob bytes.
func DPAPIProtectBytes(plaintext []byte) ([]byte, *RikError) {
	return dpapiProtectBytesWith(plaintext, executeHelperProcess)
}

// ReadSeedBytes reads raw seed-file bytes through the selected provider. Empty
// keeps the historical plaintext behavior. Any failure returns before key
// material.
func ReadSeedBytes(file, provider string) ([]byte, *RikError) {
	selected, rikErr := NormalizeKeyProvider(provider)
	if rikErr != nil {
		return nil, rikErr
	}
	if selected == KeyProviderPlaintext {
		raw, err := os.ReadFile(file)
		if err != nil {
			return nil, proto("rik_key_unreadable", fmt.Sprintf("cannot read RIK seed file: %v", err))
		}
		if len(raw) > maxSeedFileBytes {
			zeroBytes(raw)
			return nil, proto("rik_key_too_large", "RIK seed file is larger than 4096 bytes")
		}
		return raw, nil
	}
	blob, err := os.ReadFile(file)
	if err != nil {
		return nil, proto("rik_dpapi_unreadable", "cannot read the DPAPI RIK seed file")
	}
	return DPAPIUnprotectBytes(blob)
}

func isHex64(data []byte) bool {
	if len(data) != 64 {
		return false
	}
	for _, value := range data {
		if !((value >= '0' && value <= '9') ||
			(value >= 'a' && value <= 'f') ||
			(value >= 'A' && value <= 'F')) {
			return false
		}
	}
	return true
}

func isBase64URL43(data []byte) bool {
	if len(data) != 43 {
		return false
	}
	for _, value := range data {
		if !((value >= 'A' && value <= 'Z') ||
			(value >= 'a' && value <= 'z') ||
			(value >= '0' && value <= '9') ||
			value == '-' || value == '_') {
			return false
		}
	}
	return true
}

func decodeSeed(raw []byte) ([32]byte, bool) {
	var seed [32]byte
	trimmed := bytes.TrimSpace(raw)
	if isHex64(trimmed) {
		n, err := hex.Decode(seed[:], trimmed)
		if err != nil || n != len(seed) {
			zeroBytes(seed[:])
			return seed, false
		}
		return seed, true
	}
	if !isBase64URL43(trimmed) {
		return seed, false
	}
	decoded := make([]byte, 32)
	n, err := base64.RawURLEncoding.Decode(decoded, trimmed)
	if err != nil || n != len(seed) {
		zeroBytes(decoded)
		return seed, false
	}
	copy(seed[:], decoded[:n])
	zeroBytes(decoded)
	return seed, true
}

// RikKey is a loaded Ed25519 RIK. Destroy zeroes the private-key bytes when the
// caller is done; Go cannot zero a value that has already been copied elsewhere.
type RikKey struct {
	SigningKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	KeyID      string
}

func (k *RikKey) Destroy() {
	if k != nil {
		zeroBytes(k.SigningKey)
	}
}

// LoadRikKey loads a 32-byte Ed25519 seed through plaintext (default) or
// Windows DPAPI. A malformed key never falls back to a generated or zero key.
func LoadRikKey(file, keyID, provider string) (*RikKey, *RikError) {
	raw, rikErr := ReadSeedBytes(file, provider)
	if rikErr != nil {
		return nil, rikErr
	}
	seed, ok := decodeSeed(raw)
	zeroBytes(raw)
	if !ok {
		return nil, proto(
			"rik_key_invalid",
			"RIK seed must be 64 hex or 43 base64url characters",
		)
	}
	if len(keyID) == 0 || utf8.RuneCountInString(keyID) > 128 {
		zeroBytes(seed[:])
		return nil, proto("rik_key_id_invalid", "RIK key id must be 1..=128 characters")
	}
	signing := ed25519.NewKeyFromSeed(seed[:])
	zeroBytes(seed[:])
	public := append(ed25519.PublicKey(nil), signing[32:]...)
	return &RikKey{SigningKey: signing, PublicKey: public, KeyID: keyID}, nil
}
