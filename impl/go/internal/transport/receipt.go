package transport

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ReceiptsDir is the per-message receipt state directory.
const ReceiptsDir = "receipts"

var receiptStates = []string{"accepted", "delivered", "consumed", "failed", "expired", "rejected", "revoked"}
var receiptTerminal = map[string]struct{}{"consumed": {}, "failed": {}, "expired": {}, "rejected": {}, "revoked": {}}
var legalReceiptTransitions = map[string]map[string]struct{}{
	"accepted":  {"delivered": {}, "failed": {}, "expired": {}, "rejected": {}, "revoked": {}},
	"delivered": {"consumed": {}, "failed": {}, "expired": {}, "revoked": {}},
	"consumed":  {},
	"failed":    {},
	"expired":   {},
	"rejected":  {},
	"revoked":   {},
}

// SeenReceipt is one idempotency entry.
type SeenReceipt struct {
	Key   string `json:"key"`
	Realm string `json:"realm"`
	ID    string `json:"id"`
	At    string `json:"at"`
}

// ReceiptHistory is one applied transition.
type ReceiptHistory struct {
	State     string  `json:"state"`
	At        string  `json:"at"`
	ReceiptID *string `json:"receipt_id"`
	Code      *string `json:"code"`
}

// ReceiptState is the durable per-message receipt state.
type ReceiptState struct {
	V            int              `json:"v"`
	Type         string           `json:"type"`
	MsgID        string           `json:"msg_id"`
	State        string           `json:"state"`
	UpdatedAt    string           `json:"updated_at"`
	History      []ReceiptHistory `json:"history"`
	SeenReceipts []SeenReceipt    `json:"seen_receipts"`
}

// ReceiptStore is the per-message receipt state directory.
type ReceiptStore struct {
	stateDir string
	dir      string
	outbox   *Outbox
}

// NewReceiptStore creates a receipt store rooted at stateDir.
func NewReceiptStore(stateDir string) (*ReceiptStore, error) {
	if stateDir == "" {
		return nil, &Error{Code: "E_PROTO", Message: "receipt state directory is required"}
	}
	outbox, err := NewOutbox(stateDir)
	if err != nil {
		return nil, err
	}
	return &ReceiptStore{stateDir: stateDir, dir: filepath.Join(stateDir, ReceiptsDir), outbox: outbox}, nil
}

func (s *ReceiptStore) fileFor(msgID string) (string, error) {
	if !uuidV7Pattern.MatchString(msgID) {
		return "", &Error{Code: "E_PROTO", Message: "invalid message id"}
	}
	return filepath.Join(s.dir, msgID+".json"), nil
}

func validateReceiptState(state *ReceiptState) error {
	if state.V != 0 || state.Type != "receipt-state" {
		return &Error{Code: "E_INTERNAL", Message: "unsupported receipt state document"}
	}
	if !uuidV7Pattern.MatchString(state.MsgID) {
		return &Error{Code: "E_INTERNAL", Message: "receipt state has an invalid msg_id"}
	}
	if _, ok := legalReceiptTransitions[state.State]; !ok {
		return &Error{Code: "E_INTERNAL", Message: "receipt state has an invalid state"}
	}
	if state.History == nil || state.SeenReceipts == nil {
		return &Error{Code: "E_INTERNAL", Message: "receipt state is missing history/seen_receipts"}
	}
	return nil
}

// Get returns one receipt state or nil.
func (s *ReceiptStore) Get(msgID string) (*ReceiptState, error) {
	file, err := s.fileFor(msgID)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot read receipt state: " + err.Error()}
	}
	if err := ValidateStrictJSON(data, MaxJSONDepth); err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "receipt state is corrupt: " + err.Error()}
	}
	var state ReceiptState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "receipt state is corrupt: " + err.Error()}
	}
	if err := validateReceiptState(&state); err != nil {
		return nil, err
	}
	return &state, nil
}

func (s *ReceiptStore) save(state *ReceiptState, now time.Time) error {
	state.UpdatedAt = nowISO(now)
	if err := validateReceiptState(state); err != nil {
		return err
	}
	file, err := s.fileFor(state.MsgID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return &Error{Code: "E_INTERNAL", Message: "cannot create receipt directory: " + err.Error()}
	}
	data, err := json.Marshal(state)
	if err != nil {
		return &Error{Code: "E_INTERNAL", Message: "cannot encode receipt state: " + err.Error()}
	}
	data = append(data, '\n')
	tmp := file + fmt.Sprintf(".%d.tmp", os.Getpid())
	handle, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return &Error{Code: "E_INTERNAL", Message: "cannot open receipt tmp file: " + err.Error()}
	}
	writeErr := writeAll(handle, data)
	if writeErr == nil {
		writeErr = handle.Sync()
	}
	if closeErr := handle.Close(); writeErr == nil && closeErr != nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(tmp)
		return &Error{Code: "E_INTERNAL", Message: "cannot write receipt state: " + writeErr.Error()}
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return &Error{Code: "E_INTERNAL", Message: "cannot rename receipt state: " + err.Error()}
	}
	syncDir(filepath.Dir(file))
	return nil
}

// EnsureAccepted creates the initial accepted state if missing.
func (s *ReceiptStore) EnsureAccepted(msgID string, now time.Time) (*ReceiptState, error) {
	existing, err := s.Get(msgID)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		return existing, nil
	}
	at := nowISO(now)
	state := &ReceiptState{
		V:            0,
		Type:         "receipt-state",
		MsgID:        msgID,
		State:        "accepted",
		UpdatedAt:    at,
		History:      []ReceiptHistory{{State: "accepted", At: at}},
		SeenReceipts: []SeenReceipt{},
	}
	if err := s.save(state, now); err != nil {
		return nil, err
	}
	return state, nil
}

func headerString(headers map[string]any, field string) (string, bool) {
	value, ok := headers[field].(string)
	return value, ok
}

func addressOf(value map[string]any) (realm, kind, id string) {
	realm, _ = value["realm"].(string)
	kind, _ = value["kind"].(string)
	id, _ = value["id"].(string)
	return realm, kind, id
}

func knownErrorCode(code string) bool {
	_, ok := errorTable[code]
	return ok
}

// Apply validates a signed receipt envelope and applies one monotonic state
// transition. A signature/chain failure returns an error before any state is
// touched; a duplicate receipt id is a no-op.
func (s *ReceiptStore) Apply(receiptRaw json.RawMessage, trust *TrustStore, now time.Time) (map[string]any, error) {
	if err := ValidateStrictJSON(receiptRaw, MaxJSONDepth); err != nil {
		return nil, err
	}
	chain := ValidateEnvelopeChain(receiptRaw, trust, now)
	if !chain.OK {
		return nil, &Error{Code: chain.Code, Message: "receipt rejected: " + chain.Message}
	}
	var receipt struct {
		ID      string         `json:"id"`
		Topic   string         `json:"topic"`
		ReplyTo string         `json:"reply_to"`
		Expect  string         `json:"expect"`
		To      map[string]any `json:"to"`
		Headers map[string]any `json:"headers"`
	}
	if err := json.Unmarshal(receiptRaw, &receipt); err != nil {
		return nil, protoError("receipt must be an object")
	}
	if receipt.Topic != "receipt" {
		return nil, protoError("receipt topic must be receipt")
	}
	receiptFor, ok := headerString(receipt.Headers, "receipt_for")
	if !ok || !uuidV7Pattern.MatchString(receiptFor) {
		return nil, protoError("receipt_for must be a UUIDv7")
	}
	if receipt.ReplyTo != receiptFor {
		return nil, protoError("receipt reply_to must equal receipt_for")
	}
	receiptState, ok := headerString(receipt.Headers, "receipt_state")
	if !ok || !contains(receiptStates, receiptState) {
		return nil, protoError("receipt_state is invalid")
	}
	var receiptCode *string
	if value, exists := receipt.Headers["receipt_code"]; exists && value != nil {
		code, ok := value.(string)
		if !ok || !knownErrorCode(code) {
			return nil, protoError("receipt_code must be null or a frozen error code")
		}
		receiptCode = &code
	}
	if receiptCode == nil && contains([]string{"failed", "rejected", "expired", "revoked"}, receiptState) {
		return nil, protoError("terminal receipt states require receipt_code")
	}
	if value, exists := receipt.Headers["wake"]; exists {
		if _, ok := value.(bool); !ok {
			return nil, protoError("headers.wake must be a boolean")
		}
	}
	if receipt.Expect != "none" {
		return nil, protoError("a receipt must not request a receipt")
	}
	original, err := s.outbox.Load(receiptFor)
	if err != nil {
		return nil, err
	}
	if original == nil {
		return nil, &Error{Code: "E_POLICY", Message: "no outbox record for receipt_for"}
	}
	if original.State != "accepted" && original.State != "duplicate" {
		return nil, &Error{Code: "E_POLICY", Message: "receipt_for is not an accepted message"}
	}
	var originalEnvelope struct {
		Topic string         `json:"topic"`
		From  map[string]any `json:"from"`
	}
	if err := json.Unmarshal(original.Envelope, &originalEnvelope); err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "outbox envelope is corrupt"}
	}
	if originalEnvelope.Topic == "receipt" {
		return map[string]any{"ok": true, "ignored": true, "reason": "receipt-for-a-receipt is ignored", "state": nil}, nil
	}
	toRealm, toKind, toID := addressOf(receipt.To)
	fromRealm, fromKind, fromID := addressOf(originalEnvelope.From)
	if toRealm != fromRealm || toKind != fromKind || toID != fromID {
		return nil, &Error{Code: "E_POLICY", Message: "receipt.to must be the original envelope.from"}
	}
	current, err := s.EnsureAccepted(receiptFor, now)
	if err != nil {
		return nil, err
	}
	dedupKey := chain.OriginRealm + ":" + receipt.ID
	for _, seen := range current.SeenReceipts {
		if seen.Key == dedupKey {
			return map[string]any{
				"ok":        true,
				"duplicate": true,
				"state":     current.State,
				"previous":  current.State,
				"ignored":   false,
			}, nil
		}
	}
	previous := current.State
	nextState := receiptState
	if _, terminal := receiptTerminal[previous]; terminal && nextState != previous {
		return nil, &Error{Code: "E_POLICY", Message: "receipt state " + previous + " is terminal"}
	}
	if nextState != previous {
		if _, allowed := legalReceiptTransitions[previous][nextState]; !allowed {
			return nil, &Error{Code: "E_POLICY", Message: fmt.Sprintf("illegal receipt transition %s -> %s", previous, nextState)}
		}
	}
	at := nowISO(now)
	if nextState != previous {
		current.State = nextState
		current.History = append(current.History, ReceiptHistory{State: nextState, At: at, ReceiptID: stringPtr(receipt.ID), Code: receiptCode})
	}
	current.SeenReceipts = append(current.SeenReceipts, SeenReceipt{Key: dedupKey, Realm: chain.OriginRealm, ID: receipt.ID, At: at})
	if err := s.save(current, now); err != nil {
		return nil, err
	}
	_, terminal := receiptTerminal[current.State]
	return map[string]any{
		"ok":        true,
		"duplicate": false,
		"state":     current.State,
		"previous":  previous,
		"changed":   nextState != previous,
		"terminal":  terminal,
		"ignored":   false,
	}, nil
}

// ListReceiptStates returns all receipt state documents sorted by msg_id.
func (s *ReceiptStore) ListReceiptStates() ([]*ReceiptState, error) {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot create receipt directory: " + err.Error()}
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot list receipts: " + err.Error()}
	}
	states := make([]*ReceiptState, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := entry.Name()[:len(entry.Name())-len(".json")]
		if !uuidV7Pattern.MatchString(id) {
			continue
		}
		state, err := s.Get(id)
		if err != nil {
			return nil, err
		}
		if state != nil {
			states = append(states, state)
		}
	}
	sort.Slice(states, func(i, j int) bool { return states[i].MsgID < states[j].MsgID })
	return states, nil
}
