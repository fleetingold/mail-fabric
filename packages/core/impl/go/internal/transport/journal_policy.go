package transport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Journal retention/rotation policy for the P2 transport state directory. The
// policy is storage policy, not trust policy, and lives in its own strict JSON
// file (`--journal-policy <file>`). Defaults are conservative: bounded
// rotation, no deletion unless a retention limit is explicitly configured, and
// no automatic application unless `retention.apply_on_open` is true.
const (
	JournalPolicyVersion       = 0
	MinJournalSegmentBytes     = 1024 // 1 KiB (test/P2-grade layout)
	MaxJournalSegmentBytes     = 1024 * 1024 * 1024
	DefaultJournalSegmentBytes = 64 * 1024 * 1024
	MinJournalTotalBytes       = 1024
	MaxJournalTotalBytes       = 1024 * 1024 * 1024 * 1024
	MaxJournalRetentionDays    = 3650
)

// JournalRetentionPolicy controls age/size retention and whether it is applied
// at server open. Zero limits disable deletion.
type JournalRetentionPolicy struct {
	MaxAgeDays    int   `json:"max_age_days"`
	MaxTotalBytes int64 `json:"max_total_bytes"`
	ApplyOnOpen   bool  `json:"apply_on_open"`
}

// JournalPolicy is the validated rotation/retention policy.
type JournalPolicy struct {
	V               int                    `json:"v"`
	SegmentMaxBytes int64                  `json:"segment_max_bytes"`
	Retention       JournalRetentionPolicy `json:"retention"`
}

// DefaultJournalPolicy returns the conservative defaults.
func DefaultJournalPolicy() JournalPolicy {
	return JournalPolicy{
		V:               JournalPolicyVersion,
		SegmentMaxBytes: DefaultJournalSegmentBytes,
		Retention:       JournalRetentionPolicy{},
	}
}

// HasRetention reports whether any deletion limit is configured.
func (p JournalPolicy) HasRetention() bool {
	return p.Retention.MaxAgeDays > 0 || p.Retention.MaxTotalBytes > 0
}

func journalPolicyError(format string, args ...any) error {
	return &Error{Code: "E_CONFIG", Message: fmt.Sprintf(format, args...)}
}

// Validate rejects values outside the explicit accepted ranges. It is applied
// both to a loaded file and to an in-process policy so a caller cannot widen a
// limit by passing a partially filled struct.
func (p JournalPolicy) Validate() error {
	if p.V != JournalPolicyVersion {
		return journalPolicyError("journal-policy.v must be %d", JournalPolicyVersion)
	}
	if p.SegmentMaxBytes < MinJournalSegmentBytes || p.SegmentMaxBytes > MaxJournalSegmentBytes {
		return journalPolicyError(
			"segment_max_bytes must be %d..%d, got %d",
			MinJournalSegmentBytes, MaxJournalSegmentBytes, p.SegmentMaxBytes,
		)
	}
	if p.Retention.MaxAgeDays < 0 || p.Retention.MaxAgeDays > MaxJournalRetentionDays {
		return journalPolicyError("retention.max_age_days must be 0..%d, got %d", MaxJournalRetentionDays, p.Retention.MaxAgeDays)
	}
	if p.Retention.MaxTotalBytes != 0 &&
		(p.Retention.MaxTotalBytes < MinJournalTotalBytes || p.Retention.MaxTotalBytes > MaxJournalTotalBytes) {
		return journalPolicyError(
			"retention.max_total_bytes must be 0 or %d..%d, got %d",
			MinJournalTotalBytes, MaxJournalTotalBytes, p.Retention.MaxTotalBytes,
		)
	}
	if p.Retention.MaxTotalBytes != 0 && p.Retention.MaxTotalBytes < p.SegmentMaxBytes {
		return journalPolicyError(
			"retention.max_total_bytes (%d) must be 0 or at least segment_max_bytes (%d)",
			p.Retention.MaxTotalBytes, p.SegmentMaxBytes,
		)
	}
	return nil
}

type journalRetentionDocument struct {
	MaxAgeDays    *int   `json:"max_age_days"`
	MaxTotalBytes *int64 `json:"max_total_bytes"`
	ApplyOnOpen   *bool  `json:"apply_on_open"`
}

type journalPolicyDocument struct {
	V               *int                      `json:"v"`
	SegmentMaxBytes *int64                    `json:"segment_max_bytes"`
	Retention       *journalRetentionDocument `json:"retention"`
}

// LoadJournalPolicyFile reads and validates a strict JSON journal policy. A
// missing field takes the conservative default; an unknown field or an
// out-of-range value is an error, never a silently widened limit.
func LoadJournalPolicyFile(file string) (JournalPolicy, error) {
	if file == "" {
		return JournalPolicy{}, journalPolicyError("journal policy file path is required")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return JournalPolicy{}, journalPolicyError("cannot read journal policy: %v", err)
	}
	if err := ValidateStrictJSON(data, MaxJSONDepth); err != nil {
		return JournalPolicy{}, journalPolicyError("journal policy is not strict JSON: %v", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var document journalPolicyDocument
	if err := decoder.Decode(&document); err != nil {
		return JournalPolicy{}, journalPolicyError("journal policy is invalid: %v", err)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return JournalPolicy{}, journalPolicyError("journal policy has trailing data")
	}

	policy := DefaultJournalPolicy()
	if document.V != nil {
		policy.V = *document.V
	}
	if document.SegmentMaxBytes != nil {
		policy.SegmentMaxBytes = *document.SegmentMaxBytes
	}
	if document.Retention != nil {
		if document.Retention.MaxAgeDays != nil {
			policy.Retention.MaxAgeDays = *document.Retention.MaxAgeDays
		}
		if document.Retention.MaxTotalBytes != nil {
			policy.Retention.MaxTotalBytes = *document.Retention.MaxTotalBytes
		}
		if document.Retention.ApplyOnOpen != nil {
			policy.Retention.ApplyOnOpen = *document.Retention.ApplyOnOpen
		}
	}
	if err := policy.Validate(); err != nil {
		return JournalPolicy{}, err
	}
	return policy, nil
}
