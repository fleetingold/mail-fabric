package transport

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

var journalTestBase = time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC)

const journalTestDay = 24 * time.Hour

func journalTestID(index int) string {
	return fmt.Sprintf("0193f1a2-7c4d-7e8f-9a01-%012d", index)
}

func journalTestEnvelope(index int, nonce string) json.RawMessage {
	envelope := map[string]any{
		"id":        journalTestID(index),
		"from":      map[string]any{"realm": "win-a", "key_id": "rik-win-a-1"},
		"nonce":     nonce,
		"topic":     "journal-test",
		"body":      fmt.Sprintf("message-%d", index),
		"body_type": "text",
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		panic(err)
	}
	return json.RawMessage(data)
}

func journalTestNonce(index int) string {
	return fmt.Sprintf("N%021d", index)
}

func acceptJournalRecord(t *testing.T, journal *Journal, index int, at time.Time) {
	t.Helper()
	envelope := journalTestEnvelope(index, journalTestNonce(index))
	duplicate, replay, _, err := journal.Accept("win-a", journalTestID(index), "rik-win-a-1", journalTestNonce(index), envelope, at)
	if err != nil {
		t.Fatalf("accept %d: %v", index, err)
	}
	if duplicate || replay {
		t.Fatalf("accept %d: duplicate=%v replay=%v", index, duplicate, replay)
	}
}

func sealedJournalNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0)
	for _, entry := range entries {
		name := entry.Name()
		if name == JournalFile || entry.IsDir() {
			continue
		}
		if journalSegmentPattern.MatchString(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func snapshotJournalDir(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		snapshot[entry.Name()] = string(data)
	}
	return snapshot
}

func equalStringMaps(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, value := range left {
		if right[key] != value {
			return false
		}
	}
	return true
}

func journalTestPolicy(t *testing.T, document string) JournalPolicy {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "journal-policy.json")
	if err := os.WriteFile(file, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	policy, err := LoadJournalPolicyFile(file)
	if err != nil {
		t.Fatalf("load policy: %v", err)
	}
	return policy
}

func journalExpectedLine(index int, at time.Time) []byte {
	record := Record{
		V:           0,
		Type:        "accepted",
		Key:         "win-a:" + journalTestID(index),
		MsgID:       journalTestID(index),
		OriginRealm: "win-a",
		ReceivedAt:  timestamp(at),
		Envelope:    journalTestEnvelope(index, journalTestNonce(index)),
	}
	line, err := json.Marshal(record)
	if err != nil {
		panic(err)
	}
	return append(line, '\n')
}

func TestJournalPolicyDefaultsAndValidation(t *testing.T) {
	defaults := DefaultJournalPolicy()
	if defaults.V != 0 || defaults.SegmentMaxBytes != 64*1024*1024 {
		t.Fatalf("unexpected defaults: %+v", defaults)
	}
	if defaults.Retention.MaxAgeDays != 0 || defaults.Retention.MaxTotalBytes != 0 || defaults.Retention.ApplyOnOpen {
		t.Fatalf("retention defaults must be disabled: %+v", defaults.Retention)
	}
	if err := defaults.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}

	policy := journalTestPolicy(t, `{"v":0,"segment_max_bytes":4096,"retention":{"max_age_days":7,"max_total_bytes":8192,"apply_on_open":true}}`)
	if policy.SegmentMaxBytes != 4096 || policy.Retention.MaxAgeDays != 7 || policy.Retention.MaxTotalBytes != 8192 || !policy.Retention.ApplyOnOpen {
		t.Fatalf("loaded policy mismatch: %+v", policy)
	}

	invalidPolicies := []JournalPolicy{
		{V: 1, SegmentMaxBytes: 4096},
		{V: 0, SegmentMaxBytes: 1023},
		{V: 0, SegmentMaxBytes: MaxJournalSegmentBytes + 1},
		{V: 0, SegmentMaxBytes: 4096, Retention: JournalRetentionPolicy{MaxAgeDays: -1}},
		{V: 0, SegmentMaxBytes: 4096, Retention: JournalRetentionPolicy{MaxAgeDays: MaxJournalRetentionDays + 1}},
		{V: 0, SegmentMaxBytes: 4096, Retention: JournalRetentionPolicy{MaxTotalBytes: 4095}},
		{V: 0, SegmentMaxBytes: 4096, Retention: JournalRetentionPolicy{MaxTotalBytes: MaxJournalTotalBytes + 1}},
	}
	for _, candidate := range invalidPolicies {
		if err := candidate.Validate(); err == nil {
			t.Fatalf("policy must be rejected: %+v", candidate)
		}
	}

	dir := t.TempDir()
	invalidDocuments := []string{
		`{"segment_max_bytes":4096,"unknown":1}`,
		`{"segment_max_bytes":4096,"retention":{"unknown":1}}`,
		`{"segment_max_bytes":4096,"retention":{"max_age_days":"seven"}}`,
		`{"segment_max_bytes":4096,"segment_max_bytes":8192}`,
		`{"segment_max_bytes":4096} {"segment_max_bytes":4096}`,
		`{"segment_max_bytes":4096,"retention":{"max_total_bytes":2048}}`,
	}
	for index, document := range invalidDocuments {
		file := filepath.Join(dir, fmt.Sprintf("invalid-%d.json", index))
		if err := os.WriteFile(file, []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadJournalPolicyFile(file); err == nil {
			t.Fatalf("policy document must be rejected: %s", document)
		}
	}
}

func TestJournalRotationPreservesDedupSpoolReplay(t *testing.T) {
	dir := t.TempDir()
	policy := journalTestPolicy(t, `{"v":0,"segment_max_bytes":1024}`)
	journal, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	for index := 1; index <= 10; index++ {
		acceptJournalRecord(t, journal, index, journalTestBase.Add(time.Duration(index)*time.Second))
	}
	sealed := sealedJournalNames(t, dir)
	if len(sealed) < 2 {
		t.Fatalf("expected multiple sealed segments, got %v", sealed)
	}
	for _, name := range sealed {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > 1024 {
			t.Fatalf("%s is %d bytes", name, info.Size())
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if len(data) == 0 || data[len(data)-1] != '\n' {
			t.Fatalf("%s does not end with a newline", name)
		}
	}
	if info, err := os.Stat(filepath.Join(dir, JournalFile)); err != nil || info.Size() > 1024 {
		t.Fatalf("active journal is not bounded: %v %v", info, err)
	}

	reopened, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 10 {
		t.Fatalf("reopened len %d, want 10", reopened.Len())
	}
	items := reopened.List()
	for index, item := range items {
		want := journalTestID(index + 1)
		if item.MsgID != want {
			t.Fatalf("spool order at %d: got %s want %s", index, item.MsgID, want)
		}
	}
	duplicate, replay, _, err := reopened.Accept("win-a", journalTestID(1), "rik-win-a-1", journalTestNonce(1), journalTestEnvelope(1, journalTestNonce(1)), journalTestBase.Add(time.Second))
	if err != nil || !duplicate || replay {
		t.Fatalf("duplicate after rotation: duplicate=%v replay=%v err=%v", duplicate, replay, err)
	}
	replayEnvelope := journalTestEnvelope(11, journalTestNonce(5))
	duplicate, replay, _, err = reopened.Accept("win-a", journalTestID(11), "rik-win-a-1", journalTestNonce(5), replayEnvelope, journalTestBase.Add(11*time.Second))
	if err != nil || duplicate || !replay {
		t.Fatalf("replay after rotation: duplicate=%v replay=%v err=%v", duplicate, replay, err)
	}
	if reopened.isReplayLocked("win-a", "rik-win-a-1", journalTestNonce(5), journalTestBase.Add(12*time.Second)) != true {
		t.Fatal("replay cache did not survive rotation")
	}
}

func TestJournalAgeRetentionCutoffDryRunAndCompaction(t *testing.T) {
	dir := t.TempDir()
	policy := journalTestPolicy(t, `{"v":0,"segment_max_bytes":1024,"retention":{"max_age_days":2}}`)
	journal, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	ages := []int{10, 9, 5, 2, 1}
	for index, age := range ages {
		acceptJournalRecord(t, journal, index+1, journalTestBase.Add(-time.Duration(age)*journalTestDay))
	}
	if len(sealedJournalNames(t, dir)) != 2 {
		t.Fatalf("expected two sealed segments")
	}

	before := snapshotJournalDir(t, dir)
	dry, err := journal.Maintain(MaintainOptions{Apply: false, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	if !dry.DryRun || !dry.Enabled {
		t.Fatalf("unexpected dry-run flags: %+v", dry.RetentionPlan)
	}
	if len(dry.Deletes) != 1 || dry.Deletes[0].Reason != "retention_age" {
		t.Fatalf("unexpected deletes: %+v", dry.Deletes)
	}
	if len(dry.Compactions) != 1 || dry.Compactions[0].RecordsBefore != 2 || dry.Compactions[0].RecordsAfter != 1 {
		t.Fatalf("unexpected compactions: %+v", dry.Compactions)
	}
	if dry.Totals.Records != 5 || dry.Totals.ProjectedRecords != 2 {
		t.Fatalf("unexpected totals: %+v", dry.Totals)
	}
	if !equalStringMaps(before, snapshotJournalDir(t, dir)) {
		t.Fatal("dry-run modified the journal")
	}

	applied, err := journal.Maintain(MaintainOptions{Apply: true, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	if !applied.OK || !applied.Applied.Reloaded || len(applied.Applied.Errors) != 0 {
		t.Fatalf("apply did not succeed: %+v", applied)
	}
	if len(applied.Applied.Deleted) != 1 || len(applied.Applied.Compacted) != 1 {
		t.Fatalf("unexpected applied result: %+v", applied.Applied)
	}
	if journal.Len() != 2 {
		t.Fatalf("len after retention %d, want 2", journal.Len())
	}
	if journal.Has("win-a", journalTestID(1)) {
		t.Fatal("expired record survived")
	}
	if !journal.Has("win-a", journalTestID(4)) || !journal.Has("win-a", journalTestID(5)) {
		t.Fatal("retained records disappeared")
	}
	boundaryFile := filepath.Join(dir, applied.Applied.Compacted[0].Name)
	data, err := os.ReadFile(boundaryFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(journalExpectedLine(4, journalTestBase.Add(-2*journalTestDay))) {
		t.Fatalf("compacted segment content mismatch:\n%s", data)
	}
	if entries, err := os.ReadDir(dir); err != nil {
		t.Fatal(err)
	} else {
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".tmp") {
				t.Fatalf("temporary compaction file left behind: %s", entry.Name())
			}
		}
	}
	duplicate, replay, _, err := journal.Accept("win-a", journalTestID(4), "rik-win-a-1", journalTestNonce(4), journalTestEnvelope(4, journalTestNonce(4)), journalTestBase.Add(-2*journalTestDay))
	if err != nil || !duplicate || replay {
		t.Fatalf("boundary dedup broken: duplicate=%v replay=%v err=%v", duplicate, replay, err)
	}
	duplicate, replay, _, err = journal.Accept("win-a", journalTestID(1), "rik-win-a-1", journalTestNonce(1), journalTestEnvelope(1, journalTestNonce(1)), journalTestBase.Add(time.Second))
	if err != nil || duplicate || replay {
		t.Fatalf("retention should bound the dedup window: duplicate=%v replay=%v err=%v", duplicate, replay, err)
	}

	reopened, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	if reopened.Len() != 3 {
		t.Fatalf("reopened len %d, want 3", reopened.Len())
	}
}

func TestJournalActiveCompactionNeverDeletesActive(t *testing.T) {
	dir := t.TempDir()
	policy := journalTestPolicy(t, `{"v":0,"retention":{"max_age_days":1}}`)
	journal, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	ages := []float64{5, 4, 2, 1, 0.5}
	for index, age := range ages {
		at := journalTestBase.Add(-time.Duration(age * float64(journalTestDay)))
		acceptJournalRecord(t, journal, index+1, at)
	}
	if len(sealedJournalNames(t, dir)) != 0 {
		t.Fatal("test expected no rotation")
	}
	applied, err := journal.Maintain(MaintainOptions{Apply: true, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	if !applied.OK || len(applied.Applied.Deleted) != 0 || len(applied.Applied.Compacted) != 1 {
		t.Fatalf("unexpected active compaction: %+v", applied.Applied)
	}
	if !applied.Applied.Compacted[0].Active || applied.Applied.Compacted[0].RecordsBefore != 5 || applied.Applied.Compacted[0].RecordsAfter != 2 {
		t.Fatalf("unexpected compaction info: %+v", applied.Applied.Compacted[0])
	}
	data, err := os.ReadFile(filepath.Join(dir, JournalFile))
	if err != nil {
		t.Fatal(err)
	}
	want := append(
		journalExpectedLine(4, journalTestBase.Add(-journalTestDay)),
		journalExpectedLine(5, journalTestBase.Add(-journalTestDay/2))...,
	)
	if string(data) != string(want) {
		t.Fatalf("active compacted content mismatch:\n%s", data)
	}
	if journal.Len() != 2 || !journal.Has("win-a", journalTestID(4)) || !journal.Has("win-a", journalTestID(5)) {
		t.Fatalf("active retention state mismatch: len=%d", journal.Len())
	}
	if journal.Has("win-a", journalTestID(1)) {
		t.Fatal("expired active record survived")
	}
}

func TestJournalSizeRetentionDeletesOldestSealed(t *testing.T) {
	dir := t.TempDir()
	policy := journalTestPolicy(t, `{"v":0,"segment_max_bytes":1024,"retention":{"max_total_bytes":2048}}`)
	journal, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	for index := 1; index <= 10; index++ {
		acceptJournalRecord(t, journal, index, journalTestBase.Add(time.Duration(index)*time.Second))
	}
	sealedBefore := sealedJournalNames(t, dir)
	if len(sealedBefore) != 4 {
		t.Fatalf("expected four sealed segments, got %v", sealedBefore)
	}
	applied, err := journal.Maintain(MaintainOptions{Apply: true, Now: journalTestBase.Add(20 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if !applied.OK || applied.OverCap {
		t.Fatalf("unexpected size result: %+v", applied.RetentionPlan)
	}
	if len(applied.Applied.Deleted) != 3 {
		t.Fatalf("deleted %d segments, want 3", len(applied.Applied.Deleted))
	}
	for index, item := range applied.Applied.Deleted {
		if item.Name != sealedBefore[index] || item.Reason != "retention_size" {
			t.Fatalf("unexpected delete %d: %+v", index, item)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, JournalFile)); err != nil {
		t.Fatalf("active journal was deleted: %v", err)
	}
	if journal.Len() != 4 {
		t.Fatalf("len after size retention %d, want 4", journal.Len())
	}
	items := journal.List()
	for index, item := range items {
		want := journalTestID(index + 7)
		if item.MsgID != want {
			t.Fatalf("spool after size retention at %d: got %s want %s", index, item.MsgID, want)
		}
	}
	if journal.Has("win-a", journalTestID(1)) || !journal.Has("win-a", journalTestID(7)) {
		t.Fatal("unexpected dedup state after size retention")
	}
}

func TestJournalOversizedActiveReportsOverCap(t *testing.T) {
	dir := t.TempDir()
	policy := journalTestPolicy(t, `{"v":0,"segment_max_bytes":1024,"retention":{"max_total_bytes":1024}}`)
	journal, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	envelope := map[string]any{
		"id":        journalTestID(1),
		"from":      map[string]any{"realm": "win-a", "key_id": "rik-win-a-1"},
		"nonce":     journalTestNonce(1),
		"topic":     "journal-test",
		"body":      strings.Repeat("x", 800),
		"body_type": "text",
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := journal.Accept("win-a", journalTestID(1), "rik-win-a-1", journalTestNonce(1), data, journalTestBase); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, JournalFile))
	if err != nil {
		t.Fatal(err)
	}
	if len(before) <= 1024 {
		t.Fatalf("test record is %d bytes, want > 1024", len(before))
	}
	report, err := journal.Maintain(MaintainOptions{Apply: true, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	if !report.OK || !report.OverCap || report.OverCapBytes <= 0 {
		t.Fatalf("oversized active segment must report over-cap: %+v", report.RetentionPlan)
	}
	if len(report.Applied.Deleted) != 0 || len(report.Applied.Compacted) != 0 {
		t.Fatalf("active file must not be deleted or compacted without age retention: %+v", report.Applied)
	}
	after, err := os.ReadFile(filepath.Join(dir, JournalFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Fatal("over-cap active journal was modified")
	}
}

func TestJournalSealedDamageFailsClosedAndActiveTailRecovers(t *testing.T) {
	dir := t.TempDir()
	policy := journalTestPolicy(t, `{"v":0,"segment_max_bytes":1024}`)
	journal, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	for index := 1; index <= 3; index++ {
		acceptJournalRecord(t, journal, index, journalTestBase.Add(time.Duration(index)*time.Second))
	}
	sealed := sealedJournalNames(t, dir)
	if len(sealed) != 1 {
		t.Fatalf("expected one sealed segment, got %v", sealed)
	}
	sealedFile := filepath.Join(dir, sealed[0])
	sealedBefore, err := os.ReadFile(sealedFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sealedFile, append(append([]byte{}, sealedBefore...), []byte(`{"partial":`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase}); err == nil {
		t.Fatal("incomplete sealed segment must fail closed")
	}
	after, err := os.ReadFile(sealedFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(append(append([]byte{}, sealedBefore...), []byte(`{"partial":`)...)) {
		t.Fatal("fail-closed open modified the damaged sealed segment")
	}

	if err := os.WriteFile(sealedFile, sealedBefore, 0o600); err != nil {
		t.Fatal(err)
	}
	activeFile := filepath.Join(dir, JournalFile)
	activeBefore, err := os.ReadFile(activeFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(activeFile, append(append([]byte{}, activeBefore...), []byte(`{"partial":`)...), 0o600); err != nil {
		t.Fatal(err)
	}
	recovered, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	if recovered.Recovery().TruncatedBytes == 0 || recovered.Len() != 3 {
		t.Fatalf("active tail recovery: %+v len=%d", recovered.Recovery(), recovered.Len())
	}
	for index := 1; index <= 3; index++ {
		if !recovered.Has("win-a", journalTestID(index)) {
			t.Fatalf("record %d lost in active tail recovery", index)
		}
	}
}

func TestServerAppliesJournalPolicyOnOpen(t *testing.T) {
	dir := t.TempDir()
	policy := journalTestPolicy(t, `{"v":0,"segment_max_bytes":1024,"retention":{"max_age_days":2,"apply_on_open":true}}`)
	seed, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	acceptJournalRecord(t, seed, 1, journalTestBase.Add(-10*journalTestDay))
	acceptJournalRecord(t, seed, 2, journalTestBase.Add(-9*journalTestDay))
	if seed.Len() != 2 {
		t.Fatalf("seed len %d, want 2", seed.Len())
	}
	trust := testTrust(t, newTestRik(t, "win-a", "rik-win-a-1"))
	server, _, err := StartServer(ServerOptions{
		Listen:        "tcp://127.0.0.1:0",
		Trust:         trust,
		StateDir:      dir,
		JournalPolicy: &policy,
		Now:           func() time.Time { return journalTestBase },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if server.journal.Len() != 0 {
		t.Fatalf("journal len %d, want 0 after apply_on_open", server.journal.Len())
	}
	if _, err := os.Stat(filepath.Join(dir, JournalFile)); err != nil {
		t.Fatalf("active journal was deleted: %v", err)
	}
	summary, err := server.JournalSummary()
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 0 || summary.Retention == nil {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(summary.Retention.Deletes) != 0 || len(summary.Retention.Compactions) != 0 {
		t.Fatalf("retention plan is not empty after apply: %+v", summary.Retention)
	}
	if summary.LastMaintenance == nil || !summary.LastMaintenance.OK ||
		len(summary.LastMaintenance.Applied.Compacted) != 1 {
		t.Fatalf("apply_on_open maintenance is not visible in the summary: %+v", summary.LastMaintenance)
	}
}

func TestServerReportsButDoesNotApplyWithoutApplyOnOpen(t *testing.T) {
	dir := t.TempDir()
	policy := journalTestPolicy(t, `{"v":0,"segment_max_bytes":1024,"retention":{"max_age_days":2}}`)
	seed, err := OpenJournal(dir, JournalOptions{Policy: &policy, Now: journalTestBase})
	if err != nil {
		t.Fatal(err)
	}
	acceptJournalRecord(t, seed, 1, journalTestBase.Add(-10*journalTestDay))
	acceptJournalRecord(t, seed, 2, journalTestBase.Add(-9*journalTestDay))
	if seed.Len() != 2 {
		t.Fatalf("seed len %d, want 2", seed.Len())
	}
	before := snapshotJournalDir(t, dir)
	trust := testTrust(t, newTestRik(t, "win-a", "rik-win-a-1"))
	server, _, err := StartServer(ServerOptions{
		Listen:        "tcp://127.0.0.1:0",
		Trust:         trust,
		StateDir:      dir,
		JournalPolicy: &policy,
		Now:           func() time.Time { return journalTestBase },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	// The dry-run plan is visible, but no file was deleted, rewritten or created.
	if server.journal.Len() != 2 {
		t.Fatalf("journal len %d, want 2 without apply_on_open", server.journal.Len())
	}
	summary, err := server.JournalSummary()
	if err != nil {
		t.Fatal(err)
	}
	if summary.Records != 2 || summary.Retention == nil {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if len(summary.Retention.Deletes) != 0 || len(summary.Retention.Compactions) != 1 {
		t.Fatalf("unexpected dry-run plan: %+v", summary.Retention)
	}
	// Dry-run maintenance only reports; LastMaintenance is reserved for an
	// applied run, so it stays nil here.
	if summary.LastMaintenance != nil {
		t.Fatalf("dry-run must not record an applied maintenance: %+v", summary.LastMaintenance)
	}
	if !equalStringMaps(before, snapshotJournalDir(t, dir)) {
		t.Fatal("server modified the journal without apply_on_open")
	}
}
