package transport

import (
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

// Journal is a process-wide append-only transport journal. Appends are
// serialized by mu and fsynced before Accept returns.
type Journal struct {
	dir     string
	file    string
	mu      sync.Mutex
	keys    map[string]struct{}
	records []Record
}

func journalError(format string, args ...any) error {
	return &Error{Code: "E_INTERNAL", Message: fmt.Sprintf(format, args...)}
}

// OpenJournal opens or creates the journal under dir.
func OpenJournal(dir string) (*Journal, error) {
	if dir == "" {
		return nil, journalError("transport state directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, journalError("cannot create transport state directory: %v", err)
	}
	journal := &Journal{
		dir:  dir,
		file: filepath.Join(dir, JournalFile),
		keys: make(map[string]struct{}),
	}
	data, err := os.ReadFile(journal.file)
	switch {
	case err == nil:
		if len(data) > 0 && data[len(data)-1] != '\n' {
			return nil, journalError("journal has an incomplete trailing record; refusing to guess")
		}
		for index, line := range strings.Split(string(data), "\n") {
			if line == "" {
				continue
			}
			var record Record
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				return nil, journalError("journal line %d is corrupt: %v", index+1, err)
			}
			if record.V != 0 || record.Type != "accepted" {
				return nil, journalError("journal line %d has an unsupported record type", index+1)
			}
			if record.Key == "" || record.MsgID == "" || record.OriginRealm == "" {
				return nil, journalError("journal line %d is missing dedup fields", index+1)
			}
			if record.Key != record.OriginRealm+":"+record.MsgID {
				return nil, journalError("journal line %d has a mismatched dedup key", index+1)
			}
			var envelope map[string]json.RawMessage
			if len(record.Envelope) == 0 || json.Unmarshal(record.Envelope, &envelope) != nil || envelope == nil {
				return nil, journalError("journal line %d is missing the envelope", index+1)
			}
			if _, duplicate := journal.keys[record.Key]; duplicate {
				return nil, journalError("journal contains duplicate dedup key %s", record.Key)
			}
			journal.keys[record.Key] = struct{}{}
			journal.records = append(journal.records, record)
		}
	case errors.Is(err, fs.ErrNotExist):
		// Empty journal.
	default:
		return nil, journalError("cannot read journal: %v", err)
	}
	return journal, nil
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
// is fsynced before Accept returns; only then may the caller ack.
func (j *Journal) Accept(originRealm, msgID string, envelope json.RawMessage) (duplicate bool, bytesWritten int, err error) {
	key := originRealm + ":" + msgID
	j.mu.Lock()
	defer j.mu.Unlock()
	if _, ok := j.keys[key]; ok {
		return true, 0, nil
	}
	record := Record{
		V:           0,
		Type:        "accepted",
		Key:         key,
		MsgID:       msgID,
		OriginRealm: originRealm,
		ReceivedAt:  timestamp(time.Now()),
		Envelope:    envelope,
	}
	line, err := json.Marshal(record)
	if err != nil {
		return false, 0, journalError("cannot encode journal record: %v", err)
	}
	line = append(line, '\n')
	file, err := os.OpenFile(j.file, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return false, 0, journalError("cannot open journal: %v", err)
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
		return false, 0, journalError("cannot append journal: %v", writeErr)
	}
	j.keys[key] = struct{}{}
	j.records = append(j.records, record)
	return false, written, nil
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
