package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// JournalFile is the durable transport journal in the state directory.
const JournalFile = "transport-journal.jsonl"

// Default replay-cache limits (protocol §8.2).
const (
	DefaultReplayTTL      = 24 * time.Hour
	DefaultReplayCapacity = 10000
)

// Recovery records what startup had to repair. A non-zero TruncatedBytes means
// one unacknowledged, incomplete trailing line was removed; complete records
// are never discarded.
type Recovery struct {
	TruncatedBytes int64 `json:"truncated_bytes"`
	Records        int   `json:"records"`
}

// JournalOptions tunes the replay cache. The value is test/CLI configuration;
// production limits come from the trust realm defaults.
type JournalOptions struct {
	ReplayTTL      time.Duration
	ReplayCapacity int
	Now            time.Time
}

// Record is one accepted envelope: dedup key plus spooled envelope in a single
// fsynced append. Keeping both in one record is the minimal way to make
// "dedup written" and "message persisted" atomic (protocol §8.1.2).
type Record struct {
	V           int             `json:"v"`
	Type        string          `json:"type"`
	Key         string          `json:"key"`
	MsgID       string          `json:"msg_id"`
	OriginRealm string          `json:"origin_realm"`
	ReceivedAt  string          `json:"received_at"`
	Envelope    json.RawMessage `json:"envelope"`
}

// PublicRecord is the spool view returned by transport-spool.
type PublicRecord struct {
	MsgID       string          `json:"msg_id"`
	OriginRealm string          `json:"origin_realm"`
	ReceivedAt  string          `json:"received_at"`
	Envelope    json.RawMessage `json:"envelope"`
}

type replayEntry struct {
	expiresAt time.Time
}

// Journal is a process-wide append-only transport journal. Appends are
// serialized by mu and fsynced before Accept returns; the same lock protects the
// dedup and replay checks so a concurrent same-nonce pair cannot both append.
type Journal struct {
	dir            string
	file           string
	mu             sync.Mutex
	keys           map[string]struct{}
	records        []Record
	replay         map[string]replayEntry
	recovery       Recovery
	replayTTL      time.Duration
	replayCapacity int
}

func journalError(format string, args ...any) error {
	return &Error{Code: "E_INTERNAL", Message: fmt.Sprintf(format, args...)}
}

func normalizeJournalOptions(options []JournalOptions) JournalOptions {
	result := JournalOptions{ReplayTTL: DefaultReplayTTL, ReplayCapacity: DefaultReplayCapacity, Now: time.Now().UTC()}
	if len(options) > 0 {
		if options[0].ReplayTTL > 0 {
			result.ReplayTTL = options[0].ReplayTTL
		}
		if options[0].ReplayCapacity > 0 {
			result.ReplayCapacity = options[0].ReplayCapacity
		}
		if !options[0].Now.IsZero() {
			result.Now = options[0].Now
		}
	}
	return result
}

// OpenJournal opens or creates the journal under dir and rebuilds the durable
// replay cache from the accepted records.
func OpenJournal(dir string, options ...JournalOptions) (*Journal, error) {
	opts := normalizeJournalOptions(options)
	if dir == "" {
		return nil, journalError("transport state directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, journalError("cannot create transport state directory: %v", err)
	}
	journal := &Journal{
		dir:            dir,
		file:           filepath.Join(dir, JournalFile),
		keys:           make(map[string]struct{}),
		replay:         make(map[string]replayEntry),
		replayTTL:      opts.ReplayTTL,
		replayCapacity: opts.ReplayCapacity,
	}
	data, err := os.ReadFile(journal.file)
	switch {
	case err == nil:
		if len(data) > 0 && data[len(data)-1] != '\n' {
			cut := bytes.LastIndexByte(data, '\n') + 1
			journal.recovery.TruncatedBytes = int64(len(data) - cut)
			if err := os.Truncate(journal.file, int64(cut)); err != nil {
				return nil, journalError("cannot truncate incomplete journal tail: %v", err)
			}
			handle, err := os.OpenFile(journal.file, os.O_WRONLY, 0o600)
			if err != nil {
				return nil, journalError("cannot reopen journal after truncation: %v", err)
			}
			_ = handle.Sync()
			_ = handle.Close()
			data = data[:cut]
		}
		for index, line := range strings.Split(string(data), "\n") {
			if line == "" {
				continue
			}
			if err := ValidateStrictJSON([]byte(line), MaxJSONDepth); err != nil {
				return nil, journalError("journal line %d is corrupt: %v", index+1, err)
			}
			var record Record
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				return nil, journalError("journal line %d is corrupt: %v", index+1, err)
			}
			if err := validateJournalRecord(record, index+1); err != nil {
				return nil, err
			}
			if _, duplicate := journal.keys[record.Key]; duplicate {
				return nil, journalError("journal contains duplicate dedup key %s", record.Key)
			}
			journal.keys[record.Key] = struct{}{}
			journal.records = append(journal.records, record)
		}
	case errors.Is(err, fs.ErrNotExist):
		syncDir(dir)
	default:
		return nil, journalError("cannot read journal: %v", err)
	}
	journal.recovery.Records = len(journal.records)
	journal.seedReplay(opts.Now)
	return journal, nil
}

func validateJournalRecord(record Record, lineNumber int) error {
	if record.V != 0 || record.Type != "accepted" {
		return journalError("journal line %d has an unsupported record type", lineNumber)
	}
	if record.Key == "" || record.MsgID == "" || record.OriginRealm == "" {
		return journalError("journal line %d is missing dedup fields", lineNumber)
	}
	if record.Key != record.OriginRealm+":"+record.MsgID {
		return journalError("journal line %d has a mismatched dedup key", lineNumber)
	}
	if len(record.Envelope) == 0 {
		return journalError("journal line %d is missing the envelope", lineNumber)
	}
	var envelope struct {
		ID   string `json:"id"`
		From struct {
			Realm string `json:"realm"`
			KeyID string `json:"key_id"`
		} `json:"from"`
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(record.Envelope, &envelope); err != nil {
		return journalError("journal line %d envelope is invalid: %v", lineNumber, err)
	}
	if envelope.ID != record.MsgID {
		return journalError("journal line %d has an envelope id that does not match msg_id", lineNumber)
	}
	if envelope.From.Realm != record.OriginRealm {
		return journalError("journal line %d has an envelope realm that does not match origin_realm", lineNumber)
	}
	if envelope.From.KeyID == "" || envelope.Nonce == "" {
		return journalError("journal line %d is missing replay fields", lineNumber)
	}
	if _, err := time.Parse(time.RFC3339, record.ReceivedAt); err != nil {
		return journalError("journal line %d has an invalid received_at", lineNumber)
	}
	return nil
}

func replayKey(originRealm, keyID, nonce string) string {
	return originRealm + "\x00" + keyID + "\x00" + nonce
}

func (j *Journal) seedReplay(now time.Time) {
	for _, record := range j.records {
		receivedAt, err := time.Parse(time.RFC3339, record.ReceivedAt)
		if err != nil {
			continue
		}
		if now.Sub(receivedAt) > j.replayTTL {
			continue
		}
		var envelope struct {
			From struct {
				KeyID string `json:"key_id"`
			} `json:"from"`
			Nonce string `json:"nonce"`
		}
		if err := json.Unmarshal(record.Envelope, &envelope); err != nil {
			continue
		}
		key := replayKey(record.OriginRealm, envelope.From.KeyID, envelope.Nonce)
		if _, exists := j.replay[key]; exists {
			continue
		}
		j.replay[key] = replayEntry{expiresAt: receivedAt.Add(j.replayTTL)}
		if len(j.replay) > j.replayCapacity {
			for oldest := range j.replay {
				delete(j.replay, oldest)
				break
			}
		}
	}
}

func (j *Journal) isReplayLocked(originRealm, keyID, nonce string, now time.Time) bool {
	key := replayKey(originRealm, keyID, nonce)
	entry, exists := j.replay[key]
	if !exists {
		return false
	}
	if !entry.expiresAt.After(now) {
		delete(j.replay, key)
		return false
	}
	return true
}

// Recovery returns the startup repair summary.
func (j *Journal) Recovery() Recovery {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.recovery
}

// Len returns the number of accepted envelopes.
func (j *Journal) Len() int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return len(j.records)
}

// Has reports whether the dedup key is present.
func (j *Journal) Has(originRealm, msgID string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, ok := j.keys[originRealm+":"+msgID]
	return ok
}

// Accept appends one accepted record unless the key already exists. The append
// is fsynced before Accept returns; only then may the caller ack. A nonce that
// was already accepted under a different message id returns replay=true without
// appending.
func (j *Journal) Accept(originRealm, msgID, keyID, nonce string, envelope json.RawMessage, now time.Time) (duplicate bool, replay bool, bytesWritten int, err error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	key := originRealm + ":" + msgID
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, ok := j.keys[key]; ok {
		return true, false, 0, nil
	}
	if j.isReplayLocked(originRealm, keyID, nonce, now) {
		return false, true, 0, nil
	}
	record := Record{
		V:           0,
		Type:        "accepted",
		Key:         key,
		MsgID:       msgID,
		OriginRealm: originRealm,
		ReceivedAt:  timestamp(now),
		Envelope:    envelope,
	}
	line, err := json.Marshal(record)
	if err != nil {
		return false, false, 0, journalError("cannot encode journal record: %v", err)
	}
	line = append(line, '\n')
	file, err := os.OpenFile(j.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return false, false, 0, journalError("cannot open journal: %v", err)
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
		// Fail closed: the in-memory keys must not claim a record that is not durable.
		return false, false, 0, journalError("cannot append journal: %v", writeErr)
	}
	j.keys[key] = struct{}{}
	j.records = append(j.records, record)
	j.replay[replayKey(originRealm, keyID, nonce)] = replayEntry{expiresAt: now.Add(j.replayTTL)}
	for len(j.replay) > j.replayCapacity {
		for oldest := range j.replay {
			delete(j.replay, oldest)
			break
		}
	}
	return false, false, written, nil
}

// List returns the spool view in append order.
func (j *Journal) List() []PublicRecord {
	j.mu.Lock()
	defer j.mu.Unlock()
	items := make([]PublicRecord, 0, len(j.records))
	for _, record := range j.records {
		items = append(items, PublicRecord{
			MsgID:       record.MsgID,
			OriginRealm: record.OriginRealm,
			ReceivedAt:  record.ReceivedAt,
			Envelope:    record.Envelope,
		})
	}
	return items
}

// syncDir makes a rename/append durable in the directory entry on POSIX.
// Windows has no supported directory fsync (the NTFS journal is the bound).
func syncDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if handle, err := os.Open(dir); err == nil {
		_ = handle.Sync()
		_ = handle.Close()
	}
}
