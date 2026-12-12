package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// JournalFile is the durable transport journal in the state directory. Sealed
// segments are `transport-journal.<seq>.jsonl`; startup reads them in sequence
// order and then the active file, so dedup, spool order and the replay cache
// survive rotation and restart.
const JournalFile = "transport-journal.jsonl"

const (
	journalSegmentPrefix      = "transport-journal."
	journalSegmentSuffix      = ".jsonl"
	journalDay                = 24 * time.Hour
	maxJournalSegmentSequence = 999999999999
)

// Default replay-cache limits (protocol §8.2).
const (
	DefaultReplayTTL      = 24 * time.Hour
	DefaultReplayCapacity = 10000
)

var journalSegmentPattern = regexp.MustCompile(`^transport-journal\.([0-9]+)\.jsonl$`)

// Recovery records what startup had to repair. A non-zero TruncatedBytes means
// one unacknowledged, incomplete trailing line was removed from the active
// file; complete records are never discarded.
type Recovery struct {
	TruncatedBytes int64 `json:"truncated_bytes"`
	Records        int   `json:"records"`
}

// JournalOptions tunes the replay cache and storage policy. The value is
// test/CLI configuration; production limits come from the journal policy file.
type JournalOptions struct {
	ReplayTTL      time.Duration
	ReplayCapacity int
	Now            time.Time
	Policy         *JournalPolicy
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

type journalEntry struct {
	record Record
	line   []byte
}

type journalSegment struct {
	name    string
	seq     int64
	active  bool
	bytes   int64
	entries []journalEntry
}

// RotationErrorInfo is reported when sealing the active file failed. The append
// that follows is still durable in the active file.
type RotationErrorInfo struct {
	At      string `json:"at"`
	Message string `json:"message"`
}

// SegmentInventory is one journal file in the startup/maintenance report.
type SegmentInventory struct {
	Name             string  `json:"name"`
	Sequence         *int64  `json:"sequence"`
	Active           bool    `json:"active"`
	Bytes            int64   `json:"bytes"`
	Records          int     `json:"records"`
	OldestReceivedAt *string `json:"oldest_received_at"`
	NewestReceivedAt *string `json:"newest_received_at"`
}

// RetentionTotals is the byte/record accounting for one maintenance plan.
type RetentionTotals struct {
	Segments         int   `json:"segments"`
	Bytes            int64 `json:"bytes"`
	Records          int   `json:"records"`
	ActiveBytes      int64 `json:"active_bytes"`
	SealedBytes      int64 `json:"sealed_bytes"`
	ProjectedBytes   int64 `json:"projected_bytes"`
	ProjectedRecords int   `json:"projected_records"`
}

// RetentionDelete is one whole sealed segment selected for deletion.
type RetentionDelete struct {
	Name             string  `json:"name"`
	Bytes            int64   `json:"bytes"`
	Records          int     `json:"records"`
	OldestReceivedAt *string `json:"oldest_received_at"`
	NewestReceivedAt *string `json:"newest_received_at"`
	Reason           string  `json:"reason"`
}

// RetentionCompaction is one segment rewrite that drops expired records.
type RetentionCompaction struct {
	Name           string `json:"name"`
	Active         bool   `json:"active"`
	BytesBefore    int64  `json:"bytes_before"`
	BytesAfter     int64  `json:"bytes_after"`
	RecordsBefore  int    `json:"records_before"`
	RecordsAfter   int    `json:"records_after"`
	ExpiredRecords int    `json:"expired_records"`
}

// RetentionPlan is the dry-run/apply report for age and size retention.
type RetentionPlan struct {
	Enabled       bool                  `json:"enabled"`
	MaxAgeDays    int                   `json:"max_age_days"`
	MaxTotalBytes int64                 `json:"max_total_bytes"`
	Cutoff        *string               `json:"cutoff"`
	Totals        RetentionTotals       `json:"totals"`
	Deletes       []RetentionDelete     `json:"deletes"`
	Compactions   []RetentionCompaction `json:"compactions"`
	OverCap       bool                  `json:"over_cap"`
	OverCapBytes  int64                 `json:"over_cap_bytes"`
}

// JournalSummary is the rotation/replay/recovery report in the ready line and
// transport-spool output.
type JournalSummary struct {
	TruncatedBytes  int64              `json:"truncated_bytes"`
	Records         int                `json:"records"`
	Segments        []SegmentInventory `json:"segments"`
	Policy          JournalPolicy      `json:"policy"`
	Retention       *RetentionPlan     `json:"retention"`
	RotationError   *RotationErrorInfo `json:"rotation_error"`
	LastMaintenance *MaintainReport    `json:"last_maintenance"`
}

// MaintainError is one failed delete/compact/reload during an apply.
type MaintainError struct {
	Operation string `json:"operation"`
	Name      string `json:"name"`
	Message   string `json:"message"`
}

// MaintainApply is what an apply actually did.
type MaintainApply struct {
	Deleted   []RetentionDelete     `json:"deleted"`
	Compacted []RetentionCompaction `json:"compacted"`
	Errors    []MaintainError       `json:"errors"`
	Reloaded  bool                  `json:"reloaded"`
}

// MaintainReport is the JSON report emitted by transport-journal-maintain.
type MaintainReport struct {
	OK     bool `json:"ok"`
	DryRun bool `json:"dry_run"`
	RetentionPlan
	Applied MaintainApply `json:"applied"`
}

// MaintainOptions selects dry-run or apply and fixes the clock for evidence.
type MaintainOptions struct {
	Apply bool
	Now   time.Time
}

// Journal is a process-wide append-only transport journal. Appends are
// serialized by mu and fsynced before Accept returns; the same lock protects the
// dedup and replay checks so a concurrent same-nonce pair cannot both append.
type Journal struct {
	dir             string
	file            string
	mu              sync.Mutex
	policy          JournalPolicy
	segments        []*journalSegment
	entries         []journalEntry
	keys            map[string]struct{}
	replay          map[string]replayEntry
	recovery        Recovery
	replayTTL       time.Duration
	replayCapacity  int
	nextSeq         int64
	rotationErr     *RotationErrorInfo
	lastMaintenance *MaintainReport
}

func journalError(format string, args ...any) error {
	return &Error{Code: "E_INTERNAL", Message: fmt.Sprintf(format, args...)}
}

func normalizeJournalOptions(options []JournalOptions) JournalOptions {
	result := JournalOptions{
		ReplayTTL:      DefaultReplayTTL,
		ReplayCapacity: DefaultReplayCapacity,
		Now:            time.Now().UTC(),
	}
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
		if options[0].Policy != nil {
			result.Policy = options[0].Policy
		}
	}
	return result
}

// OpenJournal opens or creates the journal under dir and rebuilds the durable
// dedup and replay state from every segment.
func OpenJournal(dir string, options ...JournalOptions) (*Journal, error) {
	opts := normalizeJournalOptions(options)
	policy := DefaultJournalPolicy()
	if opts.Policy != nil {
		policy = *opts.Policy
	}
	if err := policy.Validate(); err != nil {
		return nil, err
	}
	opts.Policy = &policy
	if dir == "" {
		return nil, journalError("transport state directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, journalError("cannot create transport state directory: %v", err)
	}
	return loadJournal(dir, opts)
}

func loadJournal(dir string, opts JournalOptions) (*Journal, error) {
	journal := &Journal{
		dir:            dir,
		file:           filepath.Join(dir, JournalFile),
		policy:         *opts.Policy,
		keys:           make(map[string]struct{}),
		replay:         make(map[string]replayEntry),
		replayTTL:      opts.ReplayTTL,
		replayCapacity: opts.ReplayCapacity,
		nextSeq:        1,
	}
	segments, err := scanJournalSegments(dir)
	if err != nil {
		return nil, err
	}
	for _, meta := range segments {
		data, err := os.ReadFile(filepath.Join(dir, meta.name))
		if err != nil {
			return nil, journalError("cannot read journal segment %s: %v", meta.name, err)
		}
		if len(data) > 0 && data[len(data)-1] != '\n' {
			if !meta.active {
				// A sealed segment is only renamed after every line was fsynced.
				// An incomplete tail here means external damage or a failed
				// rotation, not an unacknowledged append; fail closed.
				return nil, journalError("sealed journal segment %s has an incomplete trailing line", meta.name)
			}
			cut := bytes.LastIndexByte(data, '\n') + 1
			journal.recovery.TruncatedBytes += int64(len(data) - cut)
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
		entries, err := parseJournalSegment(meta.name, data)
		if err != nil {
			return nil, err
		}
		segment := &journalSegment{
			name:    meta.name,
			seq:     meta.seq,
			active:  meta.active,
			bytes:   int64(len(data)),
			entries: entries,
		}
		journal.segments = append(journal.segments, segment)
		for _, entry := range entries {
			if _, duplicate := journal.keys[entry.record.Key]; duplicate {
				return nil, journalError("journal contains duplicate dedup key %s", entry.record.Key)
			}
			journal.keys[entry.record.Key] = struct{}{}
			journal.entries = append(journal.entries, entry)
		}
	}
	if len(segments) == 0 {
		journal.segments = append(journal.segments, &journalSegment{
			name:   JournalFile,
			active: true,
		})
		syncDir(dir)
	}
	for _, segment := range journal.segments {
		if segment.active {
			continue
		}
		if segment.seq >= journal.nextSeq {
			journal.nextSeq = segment.seq + 1
		}
	}
	journal.recovery.Records = len(journal.entries)
	journal.seedReplay(opts.Now)
	return journal, nil
}

type segmentMeta struct {
	name   string
	seq    int64
	active bool
}

func scanJournalSegments(dir string) ([]segmentMeta, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, journalError("cannot list transport state directory: %v", err)
	}
	var sealed []segmentMeta
	var active *segmentMeta
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if name == JournalFile {
			active = &segmentMeta{name: name, active: true}
			continue
		}
		match := journalSegmentPattern.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		seq, err := strconv.ParseInt(match[1], 10, 64)
		if err != nil || seq < 1 {
			continue
		}
		sealed = append(sealed, segmentMeta{name: name, seq: seq})
	}
	sort.Slice(sealed, func(left, right int) bool { return sealed[left].seq < sealed[right].seq })
	result := sealed
	if active != nil {
		result = append(result, *active)
	}
	return result, nil
}

func parseJournalSegment(name string, data []byte) ([]journalEntry, error) {
	if len(data) == 0 {
		return nil, nil
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	entries := make([]journalEntry, 0, len(lines))
	for index, line := range lines {
		if line == "" {
			return nil, journalError("journal %s line %d is empty", name, index+1)
		}
		if err := ValidateStrictJSON([]byte(line), MaxJSONDepth); err != nil {
			return nil, journalError("journal %s line %d is corrupt: %v", name, index+1, err)
		}
		var record Record
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			return nil, journalError("journal %s line %d is corrupt: %v", name, index+1, err)
		}
		if err := validateJournalRecord(record, index+1, name); err != nil {
			return nil, err
		}
		entries = append(entries, journalEntry{record: record, line: []byte(line)})
	}
	return entries, nil
}

func validateJournalRecord(record Record, lineNumber int, segmentName string) error {
	if record.V != 0 || record.Type != "accepted" {
		return journalError("journal %s line %d has an unsupported record type", segmentName, lineNumber)
	}
	if record.Key == "" || record.MsgID == "" || record.OriginRealm == "" {
		return journalError("journal %s line %d is missing dedup fields", segmentName, lineNumber)
	}
	if record.Key != record.OriginRealm+":"+record.MsgID {
		return journalError("journal %s line %d has a mismatched dedup key", segmentName, lineNumber)
	}
	if len(record.Envelope) == 0 {
		return journalError("journal %s line %d is missing the envelope", segmentName, lineNumber)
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
		return journalError("journal %s line %d envelope is invalid: %v", segmentName, lineNumber, err)
	}
	if envelope.ID != record.MsgID {
		return journalError("journal %s line %d has an envelope id that does not match msg_id", segmentName, lineNumber)
	}
	if envelope.From.Realm != record.OriginRealm {
		return journalError(
			"journal %s line %d has an envelope realm that does not match origin_realm",
			segmentName, lineNumber,
		)
	}
	if envelope.From.KeyID == "" || envelope.Nonce == "" {
		return journalError("journal %s line %d is missing replay fields", segmentName, lineNumber)
	}
	if _, err := time.Parse(time.RFC3339, record.ReceivedAt); err != nil {
		return journalError("journal %s line %d has an invalid received_at", segmentName, lineNumber)
	}
	return nil
}

func replayKey(originRealm, keyID, nonce string) string {
	return originRealm + "\x00" + keyID + "\x00" + nonce
}

func (j *Journal) seedReplay(now time.Time) {
	for _, entry := range j.entries {
		record := entry.record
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
	return len(j.entries)
}

// Has reports whether the dedup key is present.
func (j *Journal) Has(originRealm, msgID string) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, ok := j.keys[originRealm+":"+msgID]
	return ok
}

func (j *Journal) activeSegmentLocked() *journalSegment {
	for index := len(j.segments) - 1; index >= 0; index-- {
		if j.segments[index].active {
			return j.segments[index]
		}
	}
	panic("journal has no active segment")
}

func (j *Journal) rotateLocked(active *journalSegment) bool {
	if active.bytes <= 0 {
		return false
	}
	sequence := j.nextSeq
	name := fmt.Sprintf("%s%06d%s", journalSegmentPrefix, sequence, journalSegmentSuffix)
	free := false
	for !free {
		_, statErr := os.Stat(filepath.Join(j.dir, name))
		switch {
		case statErr == nil:
			sequence++
			if sequence > maxJournalSegmentSequence {
				j.rotationErr = &RotationErrorInfo{At: timestamp(time.Now().UTC()), Message: "no free journal segment sequence number"}
				return false
			}
			name = fmt.Sprintf("%s%06d%s", journalSegmentPrefix, sequence, journalSegmentSuffix)
		case errors.Is(statErr, fs.ErrNotExist):
			free = true
		default:
			j.rotationErr = &RotationErrorInfo{At: timestamp(time.Now().UTC()), Message: statErr.Error()}
			return false
		}
	}
	if err := os.Rename(j.file, filepath.Join(j.dir, name)); err != nil {
		j.rotationErr = &RotationErrorInfo{At: timestamp(time.Now().UTC()), Message: err.Error()}
		return false
	}
	syncDir(j.dir)
	if info, err := os.Stat(filepath.Join(j.dir, name)); err == nil {
		active.bytes = info.Size()
	}
	active.name = name
	active.seq = sequence
	active.active = false
	j.segments = append(j.segments, &journalSegment{name: JournalFile, active: true})
	j.nextSeq = sequence + 1
	j.rotationErr = nil
	return true
}

// Accept appends one accepted record unless the key already exists. The append
// is fsynced before Accept returns; only then may the caller ack. A nonce that
// was already accepted under a different message id returns replay=true without
// appending. Rotation is attempted before an append that would exceed the
// segment bound; a rotation failure is reported in the summary but never fails
// the append (the record stays durable in the active file).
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
	active := j.activeSegmentLocked()
	if active.bytes > 0 && active.bytes+int64(len(line)) > j.policy.SegmentMaxBytes {
		j.rotateLocked(active)
		active = j.activeSegmentLocked()
	}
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
	entry := journalEntry{record: record, line: line[:len(line)-1]}
	active.entries = append(active.entries, entry)
	active.bytes += int64(len(line))
	j.entries = append(j.entries, entry)
	j.keys[key] = struct{}{}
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
	items := make([]PublicRecord, 0, len(j.entries))
	for _, entry := range j.entries {
		items = append(items, PublicRecord{
			MsgID:       entry.record.MsgID,
			OriginRealm: entry.record.OriginRealm,
			ReceivedAt:  entry.record.ReceivedAt,
			Envelope:    entry.record.Envelope,
		})
	}
	return items
}

func timingOf(entries []journalEntry) (oldest *time.Time, newest *time.Time) {
	for _, entry := range entries {
		receivedAt, err := time.Parse(time.RFC3339, entry.record.ReceivedAt)
		if err != nil {
			continue
		}
		if oldest == nil || receivedAt.Before(*oldest) {
			value := receivedAt
			oldest = &value
		}
		if newest == nil || receivedAt.After(*newest) {
			value := receivedAt
			newest = &value
		}
	}
	return oldest, newest
}

func timestampPointer(value *time.Time) *string {
	if value == nil {
		return nil
	}
	formatted := timestamp(*value)
	return &formatted
}

func sequencePointer(segment *journalSegment) *int64 {
	if segment.active {
		return nil
	}
	value := segment.seq
	return &value
}

func segmentInventory(segment *journalSegment) SegmentInventory {
	oldest, newest := timingOf(segment.entries)
	return SegmentInventory{
		Name:             segment.name,
		Sequence:         sequencePointer(segment),
		Active:           segment.active,
		Bytes:            segment.bytes,
		Records:          len(segment.entries),
		OldestReceivedAt: timestampPointer(oldest),
		NewestReceivedAt: timestampPointer(newest),
	}
}

type retentionDeleteTarget struct {
	segment *journalSegment
	info    RetentionDelete
}

type retentionCompactionTarget struct {
	segment *journalSegment
	kept    []journalEntry
	info    RetentionCompaction
}

type retentionPlanInternal struct {
	public      RetentionPlan
	deletes     []retentionDeleteTarget
	compactions []retentionCompactionTarget
}

func (j *Journal) planRetentionLocked(now time.Time) (retentionPlanInternal, error) {
	retention := j.policy.Retention
	ageEnabled := retention.MaxAgeDays > 0
	sizeEnabled := retention.MaxTotalBytes > 0
	var cutoff *time.Time
	if ageEnabled {
		value := now.Add(-time.Duration(retention.MaxAgeDays) * journalDay)
		cutoff = &value
	}

	type segmentPlan struct {
		segment        *journalSegment
		kept           []journalEntry
		expired        int
		projectedBytes int64
	}
	plans := make([]segmentPlan, 0, len(j.segments))
	for _, segment := range j.segments {
		kept := segment.entries
		expired := 0
		if cutoff != nil {
			kept = make([]journalEntry, 0, len(segment.entries))
			for _, entry := range segment.entries {
				receivedAt, err := time.Parse(time.RFC3339, entry.record.ReceivedAt)
				if err != nil {
					return retentionPlanInternal{}, journalError("journal record has an invalid received_at: %v", err)
				}
				if !receivedAt.Before(*cutoff) {
					kept = append(kept, entry)
				}
			}
			expired = len(segment.entries) - len(kept)
		}
		projectedBytes := segment.bytes
		if expired > 0 {
			projectedBytes = 0
			for _, entry := range kept {
				projectedBytes += int64(len(entry.line)) + 1
			}
		}
		plans = append(plans, segmentPlan{
			segment:        segment,
			kept:           kept,
			expired:        expired,
			projectedBytes: projectedBytes,
		})
	}

	var activePlan *segmentPlan
	for index := range plans {
		if plans[index].segment.active {
			activePlan = &plans[index]
			break
		}
	}
	if activePlan == nil {
		return retentionPlanInternal{}, journalError("journal has no active segment")
	}
	deleteTargets := make([]retentionDeleteTarget, 0)
	remaining := make([]*segmentPlan, 0, len(plans))
	for index := range plans {
		plan := &plans[index]
		if plan.segment.active {
			continue
		}
		if ageEnabled && len(plan.segment.entries) > 0 && len(plan.kept) == 0 {
			oldest, newest := timingOf(plan.segment.entries)
			deleteTargets = append(deleteTargets, retentionDeleteTarget{
				segment: plan.segment,
				info: RetentionDelete{
					Name:             plan.segment.name,
					Bytes:            plan.segment.bytes,
					Records:          len(plan.segment.entries),
					OldestReceivedAt: timestampPointer(oldest),
					NewestReceivedAt: timestampPointer(newest),
					Reason:           "retention_age",
				},
			})
			continue
		}
		remaining = append(remaining, plan)
	}
	sort.Slice(remaining, func(left, right int) bool {
		return remaining[left].segment.seq < remaining[right].segment.seq
	})

	projectedBytes := activePlan.projectedBytes
	projectedRecords := len(activePlan.kept)
	for _, plan := range remaining {
		projectedBytes += plan.projectedBytes
		projectedRecords += len(plan.kept)
	}
	if sizeEnabled {
		for projectedBytes > retention.MaxTotalBytes && len(remaining) > 0 {
			victim := remaining[0]
			remaining = remaining[1:]
			oldest, newest := timingOf(victim.segment.entries)
			deleteTargets = append(deleteTargets, retentionDeleteTarget{
				segment: victim.segment,
				info: RetentionDelete{
					Name:             victim.segment.name,
					Bytes:            victim.segment.bytes,
					Records:          len(victim.segment.entries),
					OldestReceivedAt: timestampPointer(oldest),
					NewestReceivedAt: timestampPointer(newest),
					Reason:           "retention_size",
				},
			})
			projectedBytes -= victim.projectedBytes
			projectedRecords -= len(victim.kept)
		}
	}

	compactionTargets := make([]retentionCompactionTarget, 0)
	appendCompaction := func(plan *segmentPlan) {
		compactionTargets = append(compactionTargets, retentionCompactionTarget{
			segment: plan.segment,
			kept:    plan.kept,
			info: RetentionCompaction{
				Name:           plan.segment.name,
				Active:         plan.segment.active,
				BytesBefore:    plan.segment.bytes,
				BytesAfter:     plan.projectedBytes,
				RecordsBefore:  len(plan.segment.entries),
				RecordsAfter:   len(plan.kept),
				ExpiredRecords: plan.expired,
			},
		})
	}
	if activePlan.expired > 0 {
		appendCompaction(activePlan)
	}
	for _, plan := range remaining {
		if plan.expired > 0 {
			appendCompaction(plan)
		}
	}

	var totalBytes, activeBytes int64
	for _, segment := range j.segments {
		totalBytes += segment.bytes
		if segment.active {
			activeBytes += segment.bytes
		}
	}
	publicDeletes := make([]RetentionDelete, 0, len(deleteTargets))
	for _, target := range deleteTargets {
		publicDeletes = append(publicDeletes, target.info)
	}
	publicCompactions := make([]RetentionCompaction, 0, len(compactionTargets))
	for _, target := range compactionTargets {
		publicCompactions = append(publicCompactions, target.info)
	}
	overCap := sizeEnabled && projectedBytes > retention.MaxTotalBytes
	overCapBytes := int64(0)
	if overCap {
		overCapBytes = projectedBytes - retention.MaxTotalBytes
	}
	var cutoffPointer *string
	if cutoff != nil {
		formatted := timestamp(*cutoff)
		cutoffPointer = &formatted
	}
	return retentionPlanInternal{
		public: RetentionPlan{
			Enabled:       ageEnabled || sizeEnabled,
			MaxAgeDays:    retention.MaxAgeDays,
			MaxTotalBytes: retention.MaxTotalBytes,
			Cutoff:        cutoffPointer,
			Totals: RetentionTotals{
				Segments:         len(j.segments),
				Bytes:            totalBytes,
				Records:          len(j.entries),
				ActiveBytes:      activeBytes,
				SealedBytes:      totalBytes - activeBytes,
				ProjectedBytes:   projectedBytes,
				ProjectedRecords: projectedRecords,
			},
			Deletes:      publicDeletes,
			Compactions:  publicCompactions,
			OverCap:      overCap,
			OverCapBytes: overCapBytes,
		},
		deletes:     deleteTargets,
		compactions: compactionTargets,
	}, nil
}

// Summary reports recovery, segments, policy and (when configured) the dry-run
// retention plan. It does not modify the journal. An optional clock keeps test
// and ready-line summaries deterministic; production callers omit it.
func (j *Journal) Summary(at ...time.Time) (JournalSummary, error) {
	now := time.Now().UTC()
	if len(at) > 0 && !at[0].IsZero() {
		now = at[0].UTC()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	segments := make([]SegmentInventory, 0, len(j.segments))
	for _, segment := range j.segments {
		segments = append(segments, segmentInventory(segment))
	}
	summary := JournalSummary{
		TruncatedBytes:  j.recovery.TruncatedBytes,
		Records:         len(j.entries),
		Segments:        segments,
		Policy:          j.policy,
		RotationError:   j.rotationErr,
		LastMaintenance: j.lastMaintenance,
	}
	if j.policy.HasRetention() {
		plan, err := j.planRetentionLocked(now)
		if err != nil {
			return JournalSummary{}, err
		}
		summary.Retention = &plan.public
	}
	return summary, nil
}

func (j *Journal) reloadLocked(now time.Time) error {
	policy := j.policy
	fresh, err := loadJournal(j.dir, JournalOptions{
		ReplayTTL:      j.replayTTL,
		ReplayCapacity: j.replayCapacity,
		Now:            now,
		Policy:         &policy,
	})
	if err != nil {
		return err
	}
	fresh.rotationErr = j.rotationErr
	j.segments = fresh.segments
	j.entries = fresh.entries
	j.keys = fresh.keys
	j.replay = fresh.replay
	j.recovery = fresh.recovery
	j.nextSeq = fresh.nextSeq
	return nil
}

func writeCompactionSegment(dir string, target retentionCompactionTarget) (int64, error) {
	file := filepath.Join(dir, target.segment.name)
	temporary := filepath.Join(
		dir,
		fmt.Sprintf("%s.compact-%d-%d.tmp", target.segment.name, os.Getpid(), time.Now().UnixNano()),
	)
	handle, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	var written int64
	cleanup := func() {
		_ = handle.Close()
		_ = os.Remove(temporary)
	}
	for _, entry := range target.kept {
		n, err := handle.Write(entry.line)
		if err != nil {
			cleanup()
			return 0, err
		}
		written += int64(n)
		if _, err := handle.Write([]byte{'\n'}); err != nil {
			cleanup()
			return 0, err
		}
		written++
	}
	if err := handle.Sync(); err != nil {
		cleanup()
		return 0, err
	}
	if err := handle.Close(); err != nil {
		_ = os.Remove(temporary)
		return 0, err
	}
	if err := os.Rename(temporary, file); err != nil {
		_ = os.Remove(temporary)
		return 0, err
	}
	syncDir(dir)
	return written, nil
}

// Maintain computes and optionally applies age/size retention and compaction.
// Dry-run is the default at the CLI; a server applies only when the policy
// explicitly sets retention.apply_on_open.
func (j *Journal) Maintain(options MaintainOptions) (MaintainReport, error) {
	now := options.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	planned, err := j.planRetentionLocked(now)
	if err != nil {
		return MaintainReport{}, err
	}
	report := MaintainReport{
		OK:            true,
		DryRun:        !options.Apply,
		RetentionPlan: planned.public,
		Applied: MaintainApply{
			Deleted:   make([]RetentionDelete, 0),
			Compacted: make([]RetentionCompaction, 0),
			Errors:    make([]MaintainError, 0),
		},
	}
	if !options.Apply {
		return report, nil
	}
	mutated := false
	for _, target := range planned.deletes {
		if err := os.Remove(filepath.Join(j.dir, target.segment.name)); err != nil {
			report.OK = false
			report.Applied.Errors = append(report.Applied.Errors, MaintainError{
				Operation: "delete",
				Name:      target.segment.name,
				Message:   err.Error(),
			})
			continue
		}
		mutated = true
		report.Applied.Deleted = append(report.Applied.Deleted, target.info)
	}
	if len(report.Applied.Deleted) > 0 {
		syncDir(j.dir)
	}
	for _, target := range planned.compactions {
		bytesAfter, err := writeCompactionSegment(j.dir, target)
		if err != nil {
			report.OK = false
			report.Applied.Errors = append(report.Applied.Errors, MaintainError{
				Operation: "compact",
				Name:      target.segment.name,
				Message:   err.Error(),
			})
			continue
		}
		mutated = true
		info := target.info
		info.BytesAfter = bytesAfter
		report.Applied.Compacted = append(report.Applied.Compacted, info)
	}
	if mutated {
		if err := j.reloadLocked(now); err != nil {
			report.OK = false
			report.Applied.Errors = append(report.Applied.Errors, MaintainError{
				Operation: "reload",
				Name:      j.dir,
				Message:   err.Error(),
			})
		} else {
			report.Applied.Reloaded = true
		}
	}
	j.lastMaintenance = &report
	return report, nil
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
