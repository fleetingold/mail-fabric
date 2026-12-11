// Package l2 implements the P2 L2 behavior slice shared by the mail-fabric
// implementations. The contract lives in conformance/l2/README.md; it is a
// test-only skeleton, not a transport and not part of the frozen mf/1.0.0
// wire spec.
//
// Everything here is offline: no network, no mailbox, no credential access,
// and no certificate/SAK chain validation (that is a later slice). Only the
// envelope signature itself is verified.
package l2

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

// Control error codes produced by this package. They must stay within the L1
// error table so the control response shape does not change.
const (
	CodeProto    = "E_PROTO"
	CodeInternal = "E_INTERNAL"
)

// Error carries the control error code a caller must report.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

func protoError(format string, args ...any) error {
	return &Error{Code: CodeProto, Message: fmt.Sprintf(format, args...)}
}

func internalError(format string, args ...any) error {
	return &Error{Code: CodeInternal, Message: fmt.Sprintf(format, args...)}
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

// decodePayloadObject decodes a control payload that must be a JSON object. An
// absent payload is treated as {}, matching the documented `payload: {}`.
func decodePayloadObject(payload json.RawMessage) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(payload)) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return nil, protoError("payload must be a JSON object")
	}
	return fields, nil
}

// decodeJSONValue decodes exactly one JSON value, keeping numbers in their
// literal form so canonicalization cannot introduce float round-tripping.
func decodeJSONValue(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

// encodeJSON renders one compact JSON value without HTML escaping and without
// a trailing newline.
func encodeJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

func stringField(fields map[string]json.RawMessage, name string) (string, error) {
	raw, ok := fields[name]
	if !ok {
		return "", protoError("%s is required", name)
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", protoError("%s must be a string", name)
	}
	if value == "" {
		return "", protoError("%s must not be empty", name)
	}
	return value, nil
}

// ---------------------------------------------------------------------------
// l2.envelope.verify
// ---------------------------------------------------------------------------

// signedFields is the exact signed field set from protocol §5.2. JCS sorts the
// keys itself, so this list exists only to select and document the set.
var signedFields = []string{
	"v", "id", "issued_at", "expires_at", "from", "to", "topic", "body",
	"body_type", "reply_to", "expect", "seq", "nonce", "headers", "ext",
}

// requiredSignedFields is the subset protocol §5.2 marks as required. Missing
// optional fields are simply absent from the canonical bytes.
var requiredSignedFields = []string{
	"v", "id", "issued_at", "expires_at", "from", "to", "topic", "body",
	"body_type", "seq", "nonce",
}

// VerifyEnvelope implements l2.envelope.verify. It returns {valid:true}, or
// {valid:false, code:"E_SIGNATURE", message} when canonicalization or the
// Ed25519 check fails. Shape problems are E_PROTO control errors.
func VerifyEnvelope(payload json.RawMessage) (any, error) {
	fields, err := decodePayloadObject(payload)
	if err != nil {
		return nil, err
	}

	keyRaw, ok := fields["public_key"]
	if !ok {
		return nil, protoError("public_key is required")
	}
	var keyText string
	if err := json.Unmarshal(keyRaw, &keyText); err != nil {
		return nil, protoError("public_key must be a base64url string")
	}
	publicKey, err := decodeBase64URL(keyText, ed25519.PublicKeySize)
	if err != nil {
		return nil, protoError("public_key: %v", err)
	}

	envelopeRaw, ok := fields["envelope"]
	if !ok {
		return nil, protoError("envelope is required")
	}
	var envelope map[string]any
	if err := decodeJSONValue(envelopeRaw, &envelope); err != nil || envelope == nil {
		return nil, protoError("envelope must be a JSON object")
	}
	if err := checkEnvelopeShape(envelope); err != nil {
		return nil, err
	}
	signature, err := decodeEnvelopeSignature(envelope)
	if err != nil {
		return nil, err
	}

	canonical, err := canonicalSignedSet(envelope)
	if err != nil {
		return signatureFailure("canonicalization failed: " + err.Error()), nil
	}
	if !ed25519.Verify(ed25519.PublicKey(publicKey), canonical, signature) {
		return signatureFailure("signature verification failed"), nil
	}
	return map[string]any{"valid": true}, nil
}

func signatureFailure(message string) map[string]any {
	return map[string]any{"valid": false, "code": "E_SIGNATURE", "message": message}
}

// checkEnvelopeShape rejects structural problems with E_PROTO. Field semantics
// (versions, timestamps, sizes, certificates) are intentionally out of scope.
func checkEnvelopeShape(envelope map[string]any) error {
	for _, name := range requiredSignedFields {
		if _, ok := envelope[name]; !ok {
			return protoError("envelope is missing required field %q", name)
		}
	}
	for _, name := range []string{"id", "issued_at", "expires_at", "topic", "body", "body_type", "nonce"} {
		if _, ok := envelope[name].(string); !ok {
			return protoError("envelope field %q must be a string", name)
		}
	}
	for _, name := range []string{"from", "to"} {
		if _, ok := envelope[name].(map[string]any); !ok {
			return protoError("envelope field %q must be an object", name)
		}
	}
	for _, name := range []string{"v", "seq"} {
		number, ok := envelope[name].(json.Number)
		if !ok {
			return protoError("envelope field %q must be an integer", name)
		}
		if _, err := number.Int64(); err != nil {
			return protoError("envelope field %q must be an integer", name)
		}
	}
	if value, ok := envelope["expect"]; ok {
		if _, ok := value.(string); !ok {
			return protoError("envelope field %q must be a string", "expect")
		}
	}
	if value, ok := envelope["reply_to"]; ok && value != nil {
		if _, ok := value.(string); !ok {
			return protoError("envelope field %q must be a string or null", "reply_to")
		}
	}
	for _, name := range []string{"headers", "ext"} {
		if value, ok := envelope[name]; ok {
			if _, ok := value.(map[string]any); !ok {
				return protoError("envelope field %q must be an object", name)
			}
		}
	}
	return nil
}

// decodeEnvelopeSignature checks the sig object shape and returns the raw 64
// signature bytes. A wrong algorithm is a shape problem in this slice (the
// certificate/key rules are a later slice), hence E_PROTO.
func decodeEnvelopeSignature(envelope map[string]any) ([]byte, error) {
	raw, ok := envelope["sig"]
	if !ok {
		return nil, protoError("envelope is missing required field %q", "sig")
	}
	sig, ok := raw.(map[string]any)
	if !ok {
		return nil, protoError("envelope field %q must be an object", "sig")
	}
	algorithm, ok := sig["alg"].(string)
	if !ok || algorithm != "Ed25519" {
		return nil, protoError("envelope sig.alg must be %q", "Ed25519")
	}
	value, ok := sig["value"].(string)
	if !ok {
		return nil, protoError("envelope sig.value must be a base64url string")
	}
	signature, err := decodeBase64URL(value, ed25519.SignatureSize)
	if err != nil {
		return nil, protoError("envelope sig.value: %v", err)
	}
	return signature, nil
}

// canonicalSignedSet returns RFC 8785 JCS bytes of the signed field set, using
// only the keys present in the envelope (protocol §5.2). encoding/json sorts
// object keys; the signed field names and the harness keys are ASCII, so this
// matches JCS for this slice.
func canonicalSignedSet(envelope map[string]any) ([]byte, error) {
	signed := make(map[string]any, len(signedFields))
	for _, name := range signedFields {
		value, ok := envelope[name]
		if !ok {
			continue
		}
		signed[name] = value
	}
	return encodeJSON(signed)
}

func decodeBase64URL(text string, size int) ([]byte, error) {
	if text == "" {
		return nil, errors.New("empty value")
	}
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		// Tolerate padded URL-safe base64; the decoded length is still checked.
		raw, err = base64.URLEncoding.DecodeString(text)
		if err != nil {
			return nil, errors.New("not valid base64url")
		}
	}
	if len(raw) != size {
		return nil, fmt.Errorf("decoded length %d, want %d", len(raw), size)
	}
	return raw, nil
}

// ---------------------------------------------------------------------------
// Durable state (l2.dedup.check / l2.spool.*)
// ---------------------------------------------------------------------------

const (
	dedupFileName = "dedup.json"
	spoolFileName = "spool.jsonl"
)

// State is a durable L2 state directory. A State holds no in-memory state, so
// a fresh State over the same directory observes everything an earlier one
// persisted (process restart durability).
type State struct {
	dir string
}

// NewState returns a handle over dir.
func NewState(dir string) *State { return &State{dir: dir} }

// StateFromEnv opens the directory named by MF_L2_STATE_DIR, which the harness
// must set. A missing or empty value is E_PROTO.
func StateFromEnv() (*State, error) {
	dir := os.Getenv("MF_L2_STATE_DIR")
	if dir == "" {
		return nil, protoError("MF_L2_STATE_DIR is required")
	}
	return NewState(dir), nil
}

func (s *State) prepare() error {
	if s == nil || s.dir == "" {
		return protoError("MF_L2_STATE_DIR is required")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return internalError("cannot create L2 state directory: %v", err)
	}
	return nil
}

type dedupState struct {
	Version int      `json:"version"`
	Keys    []string `json:"keys"`
}

// dedupLock serializes the dedup read-modify-write inside this process.
var dedupLock sync.Mutex

// DedupCheck records origin_realm+":"+msg_id and reports whether it was
// already known. The record is durable (fsync plus atomic rename) before the
// call returns.
func (s *State) DedupCheck(originRealm, msgID string) (bool, error) {
	if originRealm == "" || msgID == "" {
		return false, protoError("origin_realm and msg_id are required")
	}
	key := originRealm + ":" + msgID

	dedupLock.Lock()
	defer dedupLock.Unlock()

	if err := s.prepare(); err != nil {
		return false, err
	}
	path := filepath.Join(s.dir, dedupFileName)
	state := dedupState{Version: 0}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		if err := json.Unmarshal(data, &state); err != nil {
			return false, internalError("dedup state is corrupt: %v", err)
		}
	case errors.Is(err, fs.ErrNotExist):
		// First write for this directory.
	default:
		return false, internalError("cannot read dedup state: %v", err)
	}
	for _, known := range state.Keys {
		if known == key {
			return true, nil
		}
	}
	state.Keys = append(state.Keys, key)
	encoded, err := encodeJSON(state)
	if err != nil {
		return false, internalError("cannot encode dedup state: %v", err)
	}
	if err := writeFileAtomic(path, encoded); err != nil {
		return false, internalError("cannot persist dedup state: %v", err)
	}
	return false, nil
}

// writeFileAtomic writes data to a temporary sibling, fsyncs it, renames it
// over path, and (where supported) fsyncs the directory.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".mf-l2-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return syncDirectory(dir)
}

// syncDirectory makes the rename durable. Windows has no supported directory
// fsync; the rename plus NTFS metadata journaling is the durability bound
// there, so the call is a no-op.
func syncDirectory(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// SpoolAppend appends one JSON line to spool.jsonl and returns the UTF-8 bytes
// written including the newline. The file is fsynced before returning.
func (s *State) SpoolAppend(item json.RawMessage) (int, error) {
	line, err := compactJSON(item)
	if err != nil {
		return 0, protoError("item must be valid JSON: %v", err)
	}
	line = append(line, '\n')
	if err := s.prepare(); err != nil {
		return 0, err
	}
	path := filepath.Join(s.dir, spoolFileName)
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return 0, internalError("cannot open spool: %v", err)
	}
	written, writeErr := file.Write(line)
	if writeErr == nil && written != len(line) {
		writeErr = fmt.Errorf("short write: %d of %d bytes", written, len(line))
	}
	if writeErr == nil {
		writeErr = file.Sync()
	}
	if closeErr := file.Close(); writeErr == nil && closeErr != nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		return 0, internalError("cannot append to spool: %v", writeErr)
	}
	return written, nil
}

// SpoolList parses spool.jsonl in append order. Corrupt lines are E_INTERNAL
// and are never silently dropped.
func (s *State) SpoolList() ([]json.RawMessage, error) {
	if err := s.prepare(); err != nil {
		return nil, err
	}
	path := filepath.Join(s.dir, spoolFileName)
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return []json.RawMessage{}, nil
		}
		return nil, internalError("cannot read spool: %v", err)
	}
	items := make([]json.RawMessage, 0, 8)
	for index, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !json.Valid([]byte(trimmed)) {
			return nil, internalError("spool.jsonl line %d is corrupt", index+1)
		}
		items = append(items, json.RawMessage(trimmed))
	}
	return items, nil
}

// compactJSON re-encodes one JSON value without HTML escaping so the spool
// holds a single compact line.
func compactJSON(raw []byte) ([]byte, error) {
	var value any
	if err := decodeJSONValue(raw, &value); err != nil {
		return nil, err
	}
	return encodeJSON(value)
}

// ---------------------------------------------------------------------------
// Control payload handlers
// ---------------------------------------------------------------------------

// CheckDedup implements l2.dedup.check.
func CheckDedup(payload json.RawMessage) (any, error) {
	fields, err := decodePayloadObject(payload)
	if err != nil {
		return nil, err
	}
	originRealm, err := stringField(fields, "origin_realm")
	if err != nil {
		return nil, err
	}
	msgID, err := stringField(fields, "msg_id")
	if err != nil {
		return nil, err
	}
	state, err := StateFromEnv()
	if err != nil {
		return nil, err
	}
	duplicate, err := state.DedupCheck(originRealm, msgID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"duplicate": duplicate}, nil
}

// AppendSpool implements l2.spool.append.
func AppendSpool(payload json.RawMessage) (any, error) {
	fields, err := decodePayloadObject(payload)
	if err != nil {
		return nil, err
	}
	item, ok := fields["item"]
	if !ok {
		return nil, protoError("item is required")
	}
	var object map[string]any
	if err := decodeJSONValue(item, &object); err != nil || object == nil {
		return nil, protoError("item must be a JSON object")
	}
	state, err := StateFromEnv()
	if err != nil {
		return nil, err
	}
	written, err := state.SpoolAppend(item)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": true, "bytes": written}, nil
}

// ListSpool implements l2.spool.list.
func ListSpool(payload json.RawMessage) (any, error) {
	if _, err := decodePayloadObject(payload); err != nil {
		return nil, err
	}
	state, err := StateFromEnv()
	if err != nil {
		return nil, err
	}
	items, err := state.SpoolList()
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []json.RawMessage{}
	}
	return map[string]any{"items": items}, nil
}

// TransportInfo implements l2.transport.info. It is a status probe: the P1
// skeleton has no transport, so every transport is reported explicitly.
func TransportInfo() any {
	return map[string]any{
		"local_ipc": "NOT_IMPLEMENTED",
		"quic":      "NOT_IMPLEMENTED",
		"wss":       "NOT_IMPLEMENTED",
		"note":      "P1 skeleton: no transport; control channel is test-only",
	}
}
