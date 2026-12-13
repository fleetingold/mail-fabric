// Package quota implements the local quota / rate-limit policy for the Go
// implementation. It mirrors packages/core/impl/node/src/quota.mjs.
//
// Scope (docs/quota-rate-limit-20261213.md): local CLI/policy only. No wire
// announcement, no protocol change, no registry read. The five dimensions are
// peer, realm, role, topic and principal; every present dimension is checked
// with a token bucket or a fixed window. One unit is consumed from all matching
// buckets atomically: if any denied, none is consumed.
//
// Fail-closed rules: missing/corrupt config or state is E_UNAVAILABLE, never
// "allow"; a live lock times out as E_UNAVAILABLE/quota_lock_timeout; a
// rejection is counted and written to a bounded audit trail, never dropped
// silently.
//
// Error codes are the frozen spec set. There is no E_LIMIT in
// spec/errors.v0.json; rate/window exhaustion is E_RATE_LIMIT (retryable,
// retry_after_ms) and quota state unavailability is E_UNAVAILABLE.
package quota

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

const (
	Format       = "mf-quota/1"
	ConfigFormat = "mf-quota-config/1"
	FileName     = "quota.json"
	ConfigName   = "quota-config.json"
	LockName     = "quota.lock"

	MaxLimit       int64 = 1_000_000
	MaxBurst       int64 = 1_000_000
	MinWindowMS    int64 = 1_000
	MaxWindowMS    int64 = 24 * 60 * 60 * 1000
	MaxAudit             = 1_000
	MaxValueLength       = 256

	DefaultLockTimeout = 2 * time.Second
	DefaultLockStale   = 30 * time.Second
	lockRetry          = 20 * time.Millisecond
)

// Dimensions is the fixed evaluation order. It is also the order used by the
// CLI and by the Node implementation.
var Dimensions = []string{"peer", "realm", "role", "topic", "principal"}

var dimensionSet = func() map[string]bool {
	out := map[string]bool{}
	for _, dimension := range Dimensions {
		out[dimension] = true
	}
	return out
}()

var (
	algorithmSet = map[string]bool{"token_bucket": true, "fixed_window": true}
	modeSet      = map[string]bool{"enforce": true, "off": true}
	valueRE      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,255}$`)
	ruleIDRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._:-]{0,127}$`)
	// Timestamps accepted by the CLI and canonicalized to UTC milliseconds.
	timestampInRE        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$`)
	timestampCanonicalRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)
)

// Error is a quota management error with a stable spec code and sanitized
// reason.
type Error struct {
	Code      string
	Reason    string
	Message   string
	Retryable bool
	Detail    map[string]any
}

func (e *Error) Error() string { return e.Message }

// CodeOf returns the stable error code, or E_INTERNAL for non-quota errors.
func CodeOf(err error) string {
	var quotaErr *Error
	if errors.As(err, &quotaErr) {
		return quotaErr.Code
	}
	return "E_INTERNAL"
}

func newError(code, reason, message string, retryable bool, detail map[string]any) *Error {
	return &Error{Code: code, Reason: reason, Message: message, Retryable: retryable, Detail: detail}
}

func unavailable(reason, message string, detail map[string]any) *Error {
	return newError("E_UNAVAILABLE", reason, message, true, detail)
}

func invalidConfig(message string) *Error {
	return newError("E_POLICY", "quota_config_invalid", "quota config is invalid: "+message, false, nil)
}

func corruptState(message string) *Error {
	return unavailable("quota_state_corrupt", "quota state is corrupt: "+message, nil)
}

// Rule is the effective configuration for one dimension or one exact value.
type Rule struct {
	Algorithm string `json:"algorithm"`
	Limit     int64  `json:"limit"`
	Burst     int64  `json:"burst"`
	WindowMS  int64  `json:"window_ms"`
	Mode      string `json:"mode"`
}

// Override narrows a dimension rule to one exact value.
type Override struct {
	ID        string `json:"id"`
	Dimension string `json:"dimension"`
	Value     string `json:"value"`
	Algorithm string `json:"algorithm"`
	Limit     int64  `json:"limit"`
	Burst     int64  `json:"burst"`
	WindowMS  int64  `json:"window_ms"`
	Mode      string `json:"mode"`
}

// Config is the on-disk quota-config.json. Field order is the on-disk order.
type Config struct {
	Quota      string           `json:"quota"`
	Realm      *string          `json:"realm"`
	Dimensions map[string]*Rule `json:"dimensions"`
	Overrides  []*Override      `json:"overrides"`
	index      map[string]*Rule // exact-value overrides, not serialized
	indexID    map[string]string
}

// Bucket is one persisted bucket. Field order is the on-disk order.
type Bucket struct {
	Dimension    string `json:"dimension"`
	Value        string `json:"value"`
	RuleID       string `json:"rule_id"`
	Algorithm    string `json:"algorithm"`
	Limit        int64  `json:"limit"`
	Burst        int64  `json:"burst"`
	WindowMS     int64  `json:"window_ms"`
	TokensMilli  int64  `json:"tokens_milli"`
	LastRefillMS int64  `json:"last_refill_ms"`
	WindowStart  int64  `json:"window_start_ms"`
	Count        int64  `json:"count"`
	UpdatedAt    string `json:"updated_at"`
}

// DimensionCounter is the accepted/rejected pair for one dimension.
type DimensionCounter struct {
	Accepted int64 `json:"accepted"`
	Rejected int64 `json:"rejected"`
}

// Counters are the persisted audit counts. They are counts, not a full event
// log; the bounded Audit slice keeps the recent rejection trail.
type Counters struct {
	Accepted    int64                        `json:"accepted"`
	Rejected    int64                        `json:"rejected"`
	ByDimension map[string]*DimensionCounter `json:"by_dimension"`
	ByRule      map[string]int64             `json:"by_rule"`
	ByCode      map[string]int64             `json:"by_code"`
}

// Audit is one init or rejection record.
type Audit struct {
	Seq          int64   `json:"seq"`
	At           string  `json:"at"`
	Op           string  `json:"op"`
	Decision     *string `json:"decision"`
	Code         *string `json:"code"`
	Reason       *string `json:"reason"`
	Dimension    *string `json:"dimension"`
	RuleID       *string `json:"rule_id"`
	Key          *string `json:"key"`
	RetryAfterMS *int64  `json:"retry_after_ms"`
}

// State is the on-disk quota.json. Field order is the on-disk order.
type State struct {
	Quota     string             `json:"quota"`
	Realm     *string            `json:"realm"`
	UpdatedAt string             `json:"updated_at"`
	Buckets   map[string]*Bucket `json:"buckets"`
	Counters  *Counters          `json:"counters"`
	Audit     []*Audit           `json:"audit"`
}

func ptrString(value string) *string { return &value }
func ptrInt(value int64) *int64      { return &value }

func isValue(value string) bool {
	return len(value) <= MaxValueLength+1 && valueRE.MatchString(value)
}

func canonical(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// NormalizeTimestamp parses an RFC 3339 timestamp and canonicalizes it to UTC
// with milliseconds.
func NormalizeTimestamp(value, label string) (string, time.Time, *Error) {
	if !timestampInRE.MatchString(value) {
		return "", time.Time{}, newError("E_PROTO", "invalid_timestamp", label+" must be an RFC 3339 timestamp", false, nil)
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return "", time.Time{}, newError("E_PROTO", "invalid_timestamp", label+" must be an RFC 3339 timestamp", false, nil)
	}
	iso := canonical(parsed)
	if !timestampCanonicalRE.MatchString(iso) {
		return "", time.Time{}, newError("E_PROTO", "invalid_timestamp", label+" must be an RFC 3339 timestamp", false, nil)
	}
	return iso, parsed, nil
}

func path(stateDir string) string       { return filepath.Join(stateDir, FileName) }
func configPath(stateDir string) string { return filepath.Join(stateDir, ConfigName) }
func lockPath(stateDir string) string   { return filepath.Join(stateDir, LockName) }

func defaultRule() *Rule {
	return &Rule{Algorithm: "token_bucket", Limit: 30, Burst: 5, WindowMS: 60_000, Mode: "enforce"}
}

// DefaultConfig returns the conservative defaults written by Init.
func DefaultConfig(realm *string) *Config {
	dimensions := map[string]*Rule{}
	for _, dimension := range Dimensions {
		dimensions[dimension] = defaultRule()
	}
	config := &Config{
		Quota:      ConfigFormat,
		Realm:      realm,
		Dimensions: dimensions,
		Overrides:  []*Override{},
		index:      map[string]*Rule{},
		indexID:    map[string]string{},
	}
	return config
}

func validRealm(realm *string) bool {
	return realm == nil || isValue(*realm)
}

func normalizeRule(raw *Rule, label string) (*Rule, *Error) {
	if raw == nil {
		return nil, invalidConfig(label + " must be an object")
	}
	if !algorithmSet[raw.Algorithm] {
		return nil, invalidConfig(label + ".algorithm must be token_bucket or fixed_window")
	}
	if !modeSet[raw.Mode] {
		return nil, invalidConfig(label + ".mode must be enforce or off")
	}
	if raw.Limit < 1 || raw.Limit > MaxLimit {
		return nil, invalidConfig(fmt.Sprintf("%s.limit must be an integer in [1, %d]", label, MaxLimit))
	}
	if raw.WindowMS < MinWindowMS || raw.WindowMS > MaxWindowMS {
		return nil, invalidConfig(fmt.Sprintf("%s.window_ms must be an integer in [%d, %d]", label, MinWindowMS, MaxWindowMS))
	}
	burst := int64(0)
	if raw.Algorithm == "token_bucket" {
		if raw.Burst < 1 || raw.Burst > MaxBurst {
			return nil, invalidConfig(fmt.Sprintf("%s.burst must be an integer in [1, %d]", label, MaxBurst))
		}
		burst = raw.Burst
	} else if raw.Burst != 0 {
		return nil, invalidConfig(label + ".burst must be 0 for fixed_window")
	}
	return &Rule{
		Algorithm: raw.Algorithm,
		Limit:     raw.Limit,
		Burst:     burst,
		WindowMS:  raw.WindowMS,
		Mode:      raw.Mode,
	}, nil
}

// NormalizeConfig validates and copies a config, filling override IDs and
// building the exact-value index.
func NormalizeConfig(raw *Config) (*Config, *Error) {
	if raw == nil {
		return nil, invalidConfig("config must be an object")
	}
	if raw.Quota != ConfigFormat {
		return nil, invalidConfig("config.quota must be " + ConfigFormat)
	}
	if !validRealm(raw.Realm) {
		return nil, invalidConfig("realm must be null or a valid identifier")
	}
	if raw.Dimensions == nil {
		return nil, invalidConfig("config.dimensions must be an object")
	}
	for key := range raw.Dimensions {
		if !dimensionSet[key] {
			return nil, invalidConfig(fmt.Sprintf("config.dimensions has unknown dimension %q", key))
		}
	}
	dimensions := map[string]*Rule{}
	for _, dimension := range Dimensions {
		rule, ok := raw.Dimensions[dimension]
		if !ok {
			return nil, invalidConfig("config.dimensions is missing " + dimension)
		}
		normalized, err := normalizeRule(rule, "dimensions."+dimension)
		if err != nil {
			return nil, err
		}
		dimensions[dimension] = normalized
	}
	overrides := []*Override{}
	index := map[string]*Rule{}
	indexID := map[string]string{}
	ids := map[string]bool{}
	for position, override := range raw.Overrides {
		label := fmt.Sprintf("overrides[%d]", position)
		if override == nil {
			return nil, invalidConfig(label + " must be an object")
		}
		if !dimensionSet[override.Dimension] {
			return nil, invalidConfig(label + ".dimension is invalid")
		}
		if !isValue(override.Value) {
			return nil, invalidConfig(label + ".value is invalid")
		}
		id := override.ID
		if id == "" {
			id = override.Dimension + ":" + override.Value
		}
		if !ruleIDRE.MatchString(id) {
			return nil, invalidConfig(label + ".id is invalid")
		}
		if ids[id] {
			return nil, invalidConfig(fmt.Sprintf("duplicate override id %q", id))
		}
		ids[id] = true
		rule, err := normalizeRule(&Rule{
			Algorithm: override.Algorithm,
			Limit:     override.Limit,
			Burst:     override.Burst,
			WindowMS:  override.WindowMS,
			Mode:      override.Mode,
		}, label)
		if err != nil {
			return nil, err
		}
		key := override.Dimension + ":" + override.Value
		if _, exists := index[key]; exists {
			return nil, invalidConfig("duplicate override for " + key)
		}
		normalized := &Override{
			ID:        id,
			Dimension: override.Dimension,
			Value:     override.Value,
			Algorithm: rule.Algorithm,
			Limit:     rule.Limit,
			Burst:     rule.Burst,
			WindowMS:  rule.WindowMS,
			Mode:      rule.Mode,
		}
		overrides = append(overrides, normalized)
		index[key] = &Rule{
			Algorithm: rule.Algorithm,
			Limit:     rule.Limit,
			Burst:     rule.Burst,
			WindowMS:  rule.WindowMS,
			Mode:      rule.Mode,
		}
		indexID[key] = id
	}
	return &Config{
		Quota:      ConfigFormat,
		Realm:      raw.Realm,
		Dimensions: dimensions,
		Overrides:  overrides,
		index:      index,
		indexID:    indexID,
	}, nil
}

// ParseConfig validates a raw quota-config.json payload.
func ParseConfig(raw []byte) (*Config, *Error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var config Config
	if err := decoder.Decode(&config); err != nil {
		return nil, invalidConfig("cannot parse " + ConfigName + ": " + err.Error())
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, invalidConfig("cannot parse " + ConfigName + ": trailing data")
	}
	return NormalizeConfig(&config)
}

// LoadConfig reads and validates quota-config.json. Missing config is
// fail-closed E_UNAVAILABLE; invalid content is E_POLICY/quota_config_invalid.
func LoadConfig(stateDir string) (*Config, *Error) {
	raw, err := os.ReadFile(configPath(stateDir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, unavailable("quota_config_not_found", "quota config is not initialized", map[string]any{"path": configPath(stateDir)})
		}
		return nil, unavailable("quota_store_unavailable", "quota config cannot be read", nil)
	}
	return ParseConfig(raw)
}

// SaveConfig validates and atomically writes quota-config.json.
func SaveConfig(stateDir string, config *Config) *Error {
	normalized, err := NormalizeConfig(config)
	if err != nil {
		return err
	}
	return atomicWriteJSON(configPath(stateDir), normalized)
}

func normalizeCounters(raw *Counters) (*Counters, *Error) {
	if raw == nil {
		return nil, corruptState("counters must be an object")
	}
	if raw.Accepted < 0 || raw.Rejected < 0 {
		return nil, corruptState("counters must not be negative")
	}
	if raw.ByDimension == nil || raw.ByRule == nil || raw.ByCode == nil {
		return nil, corruptState("counter maps must be objects")
	}
	byDimension := map[string]*DimensionCounter{}
	for dimension, counter := range raw.ByDimension {
		if !dimensionSet[dimension] {
			return nil, corruptState(fmt.Sprintf("counters.by_dimension has unknown %q", dimension))
		}
		if counter == nil || counter.Accepted < 0 || counter.Rejected < 0 {
			return nil, corruptState("counters.by_dimension entry is invalid")
		}
		byDimension[dimension] = &DimensionCounter{Accepted: counter.Accepted, Rejected: counter.Rejected}
	}
	for _, dimension := range Dimensions {
		if _, ok := byDimension[dimension]; !ok {
			return nil, corruptState("counters.by_dimension is missing " + dimension)
		}
	}
	byRule := map[string]int64{}
	for key, value := range raw.ByRule {
		if len(key) == 0 || len(key) > 256 || value < 0 {
			return nil, corruptState("counters.by_rule entry is invalid")
		}
		byRule[key] = value
	}
	byCode := map[string]int64{}
	for key, value := range raw.ByCode {
		if len(key) == 0 || len(key) > 256 || value < 0 {
			return nil, corruptState("counters.by_code entry is invalid")
		}
		byCode[key] = value
	}
	return &Counters{
		Accepted:    raw.Accepted,
		Rejected:    raw.Rejected,
		ByDimension: byDimension,
		ByRule:      byRule,
		ByCode:      byCode,
	}, nil
}

func validateBucket(key string, bucket *Bucket) *Error {
	if bucket == nil {
		return corruptState("bucket " + key + " must be an object")
	}
	if !dimensionSet[bucket.Dimension] {
		return corruptState("bucket " + key + " has an invalid dimension")
	}
	if !isValue(bucket.Value) {
		return corruptState("bucket " + key + " has an invalid value")
	}
	if key != bucket.Dimension+":"+bucket.Value {
		return corruptState("bucket key " + key + " does not match its record")
	}
	if !ruleIDRE.MatchString(bucket.RuleID) {
		return corruptState("bucket " + key + " has an invalid rule_id")
	}
	if !algorithmSet[bucket.Algorithm] {
		return corruptState("bucket " + key + " has an invalid algorithm")
	}
	if bucket.Limit < 1 || bucket.Limit > MaxLimit {
		return corruptState("bucket " + key + " has an invalid limit")
	}
	if bucket.WindowMS < MinWindowMS || bucket.WindowMS > MaxWindowMS {
		return corruptState("bucket " + key + " has an invalid window_ms")
	}
	if bucket.Burst < 0 || bucket.Burst > MaxBurst {
		return corruptState("bucket " + key + " has an invalid burst")
	}
	if bucket.Algorithm == "token_bucket" {
		if bucket.Burst < 1 {
			return corruptState("bucket " + key + " burst must be positive for token_bucket")
		}
		if bucket.TokensMilli < 0 || bucket.TokensMilli > bucket.Burst*1000 {
			return corruptState("bucket " + key + " has invalid tokens_milli")
		}
		if bucket.LastRefillMS < 0 {
			return corruptState("bucket " + key + " has invalid last_refill_ms")
		}
		if bucket.WindowStart != 0 || bucket.Count != 0 {
			return corruptState("bucket " + key + " has fixed-window fields set")
		}
	} else {
		if bucket.Burst != 0 {
			return corruptState("bucket " + key + " burst must be 0 for fixed_window")
		}
		if bucket.TokensMilli != 0 || bucket.LastRefillMS != 0 {
			return corruptState("bucket " + key + " has token-bucket fields set")
		}
		if bucket.WindowStart < 0 || bucket.WindowStart%bucket.WindowMS != 0 {
			return corruptState("bucket " + key + " window_start_ms is not aligned")
		}
		if bucket.Count < 0 {
			return corruptState("bucket " + key + " has invalid count")
		}
	}
	if !timestampCanonicalRE.MatchString(bucket.UpdatedAt) {
		return corruptState("bucket " + key + " updated_at is not canonical")
	}
	return nil
}

func validateState(store *State) *Error {
	if store == nil {
		return corruptState("quota state must be an object")
	}
	if store.Quota != Format {
		return corruptState("unsupported quota format")
	}
	if !validRealm(store.Realm) {
		return corruptState("quota realm is invalid")
	}
	if !timestampCanonicalRE.MatchString(store.UpdatedAt) {
		return corruptState("quota updated_at is not canonical")
	}
	if store.Buckets == nil {
		return corruptState("buckets must be an object")
	}
	for key, bucket := range store.Buckets {
		if err := validateBucket(key, bucket); err != nil {
			return err
		}
	}
	counters, err := normalizeCounters(store.Counters)
	if err != nil {
		return err
	}
	store.Counters = counters
	if store.Audit == nil {
		return corruptState("audit must be an array")
	}
	if len(store.Audit) > MaxAudit {
		return corruptState("audit is longer than its bound")
	}
	var previous int64
	for _, entry := range store.Audit {
		if entry == nil {
			return corruptState("audit entry must be an object")
		}
		if entry.Seq < 1 || entry.Seq <= previous {
			return corruptState("audit seq must be strictly increasing")
		}
		previous = entry.Seq
		if !timestampCanonicalRE.MatchString(entry.At) {
			return corruptState("audit at is not canonical")
		}
		if entry.Op != "init" && entry.Op != "check" {
			return corruptState("audit op is invalid")
		}
		if entry.Decision != nil && *entry.Decision != "reject" {
			return corruptState("audit decision is invalid")
		}
		if entry.Code != nil && *entry.Code != "E_RATE_LIMIT" {
			return corruptState("audit code is invalid")
		}
		if entry.Dimension != nil && !dimensionSet[*entry.Dimension] {
			return corruptState("audit dimension is invalid")
		}
		if entry.RuleID != nil && !ruleIDRE.MatchString(*entry.RuleID) {
			return corruptState("audit rule_id is invalid")
		}
		if entry.RetryAfterMS != nil && *entry.RetryAfterMS < 0 {
			return corruptState("audit retry_after_ms is invalid")
		}
	}
	return nil
}

// Load reads and validates quota.json. Missing state is fail-closed
// E_UNAVAILABLE/quota_not_initialized; corrupt state is
// E_UNAVAILABLE/quota_state_corrupt.
func Load(stateDir string) (*State, *Error) {
	raw, err := os.ReadFile(path(stateDir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, unavailable("quota_not_initialized", "quota store is not initialized", map[string]any{"path": path(stateDir)})
		}
		return nil, unavailable("quota_store_unavailable", "quota state cannot be read", nil)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var store State
	if err := decoder.Decode(&store); err != nil {
		return nil, corruptState("cannot parse " + FileName + ": " + err.Error())
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		return nil, corruptState("cannot parse " + FileName + ": trailing data")
	}
	if err := validateState(&store); err != nil {
		return nil, err
	}
	return &store, nil
}

// Save validates and atomically writes quota.json (temp + fsync + rename).
func Save(stateDir string, store *State) *Error {
	if err := validateState(store); err != nil {
		return err
	}
	return atomicWriteJSON(path(stateDir), store)
}

func atomicWriteJSON(file string, value any) *Error {
	dir := filepath.Clean(filepath.Dir(file))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return unavailable("quota_store_unavailable", "quota store cannot be written", nil)
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return unavailable("quota_store_unavailable", "quota store cannot be written", nil)
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(dir, ".quota-*.tmp")
	if err != nil {
		return unavailable("quota_store_unavailable", "quota store cannot be written", nil)
	}
	name := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		_ = os.Remove(name)
	}
	if _, err := temporary.Write(data); err != nil {
		cleanup()
		return unavailable("quota_store_unavailable", "quota store cannot be written", nil)
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return unavailable("quota_store_unavailable", "quota store cannot be written", nil)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(name)
		return unavailable("quota_store_unavailable", "quota store cannot be written", nil)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return unavailable("quota_store_unavailable", "quota store cannot be written", nil)
	}
	if err := os.Rename(name, file); err != nil {
		_ = os.Remove(name)
		return unavailable("quota_store_unavailable", "quota store cannot be written", nil)
	}
	syncDir(dir)
	return nil
}

func syncDir(dir string) {
	handle, err := os.Open(dir)
	if err != nil {
		return
	}
	defer handle.Close()
	_ = handle.Sync()
}

type lockHandle struct {
	file  string
	token string
}

func randomToken() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "00000000000000000000000000000000"
	}
	return hex.EncodeToString(raw[:])
}

func acquireLock(stateDir string, timeout, stale time.Duration) (*lockHandle, *Error) {
	file := lockPath(stateDir)
	started := time.Now()
	token := randomToken()
	for {
		handle, err := os.OpenFile(file, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			payload := fmt.Sprintf(`{"pid":%d,"token":%q,"at":%q}`+"\n", os.Getpid(), token, canonical(time.Now()))
			_, writeErr := handle.WriteString(payload)
			closeErr := handle.Close()
			if writeErr != nil || closeErr != nil {
				_ = os.Remove(file)
				return nil, unavailable("quota_lock_unavailable", "quota lock cannot be created", map[string]any{"path": file})
			}
			return &lockHandle{file: file, token: token}, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, unavailable("quota_lock_unavailable", "quota lock cannot be created", map[string]any{"path": file})
		}
		info, statErr := os.Stat(file)
		if statErr != nil {
			if errors.Is(statErr, fs.ErrNotExist) {
				continue
			}
			return nil, unavailable("quota_lock_unavailable", "quota lock cannot be inspected", map[string]any{"path": file})
		}
		if time.Since(info.ModTime()) > stale {
			_ = os.Remove(file)
			continue
		}
		if time.Since(started) >= timeout {
			return nil, unavailable("quota_lock_timeout", "quota lock is held by another process", map[string]any{"retry_after_ms": 100})
		}
		time.Sleep(lockRetry)
	}
}

func (handle *lockHandle) release() {
	raw, err := os.ReadFile(handle.file)
	if err != nil {
		return
	}
	var parsed struct {
		Token string `json:"token"`
	}
	if json.Unmarshal(raw, &parsed) == nil && parsed.Token == handle.token {
		_ = os.Remove(handle.file)
	}
}

// Request carries the dimension values for one check. Empty values are skipped.
type Request struct {
	Peer      string
	Realm     string
	Role      string
	Topic     string
	Principal string
}

func (request Request) present() ([]dimensionValue, *Error) {
	present := []dimensionValue{}
	for _, dimension := range Dimensions {
		var value string
		switch dimension {
		case "peer":
			value = request.Peer
		case "realm":
			value = request.Realm
		case "role":
			value = request.Role
		case "topic":
			value = request.Topic
		case "principal":
			value = request.Principal
		}
		if value == "" {
			continue
		}
		if !isValue(value) {
			return nil, newError("E_PROTO", "invalid_quota_request", "quota request "+dimension+" is invalid", false, nil)
		}
		present = append(present, dimensionValue{dimension: dimension, value: value})
	}
	if len(present) == 0 {
		return nil, newError("E_PROTO", "invalid_quota_request", "quota request must carry at least one dimension", false, nil)
	}
	return present, nil
}

type dimensionValue struct {
	dimension string
	value     string
}

// Options controls one check.
type Options struct {
	Now           string
	DryRun        bool
	LockTimeoutMS int64
	LockStaleMS   int64
}

type evaluation struct {
	dimension    string
	value        string
	key          string
	rule         *Rule
	ruleID       string
	allowed      bool
	retryAfterMS int64
	remaining    int64
	record       *Bucket
}

func resolveRule(config *Config, dimension, value string) (*Rule, string) {
	key := dimension + ":" + value
	if rule, ok := config.index[key]; ok {
		return rule, config.indexID[key]
	}
	return config.Dimensions[dimension], key
}

func ceilingDiv(numerator, denominator int64) int64 {
	return (numerator + denominator - 1) / denominator
}

type tokenProjection struct {
	tokens   int64
	last     int64
	capacity int64
}

func projectToken(burst, limit, windowMS, tokens, last, nowMS int64) tokenProjection {
	capacity := burst * 1000
	if last > nowMS {
		last = nowMS
	}
	if tokens >= capacity {
		return tokenProjection{tokens: capacity, last: nowMS, capacity: capacity}
	}
	elapsed := nowMS - last
	if elapsed <= 0 {
		return tokenProjection{tokens: tokens, last: last, capacity: capacity}
	}
	needed := ceilingDiv((capacity-tokens)*windowMS, limit*1000)
	if elapsed >= needed {
		return tokenProjection{tokens: capacity, last: nowMS, capacity: capacity}
	}
	added := elapsed * limit * 1000 / windowMS
	if added <= 0 {
		return tokenProjection{tokens: tokens, last: last, capacity: capacity}
	}
	tokens += added
	advanced := added * windowMS / (limit * 1000)
	last += advanced
	if last > nowMS {
		last = nowMS
	}
	if tokens > capacity {
		tokens = capacity
		last = nowMS
	}
	return tokenProjection{tokens: tokens, last: last, capacity: capacity}
}

func checkToken(bucket *Bucket, rule *Rule, ruleID, at string, nowMS int64) *evaluation {
	var tokens, last int64
	if bucket == nil {
		tokens = rule.Burst * 1000
		last = nowMS
	} else {
		tokens = bucket.TokensMilli
		last = bucket.LastRefillMS
	}
	projected := projectToken(rule.Burst, rule.Limit, rule.WindowMS, tokens, last, nowMS)
	allowed := false
	retryAfter := int64(0)
	nextTokens := projected.tokens
	if projected.tokens >= 1000 {
		nextTokens = projected.tokens - 1000
		allowed = true
	} else {
		retryAfter = ceilingDiv((1000-projected.tokens)*rule.WindowMS, rule.Limit*1000)
		if retryAfter < 1 {
			retryAfter = 1
		}
	}
	return &evaluation{
		rule:         rule,
		ruleID:       ruleID,
		allowed:      allowed,
		retryAfterMS: retryAfter,
		remaining:    nextTokens / 1000,
		record: &Bucket{
			RuleID:       ruleID,
			Algorithm:    rule.Algorithm,
			Limit:        rule.Limit,
			Burst:        rule.Burst,
			WindowMS:     rule.WindowMS,
			TokensMilli:  nextTokens,
			LastRefillMS: projected.last,
			WindowStart:  0,
			Count:        0,
			UpdatedAt:    at,
		},
	}
}

type fixedProjection struct {
	start         int64
	count         int64
	nextAllowedAt int64
}

func projectFixed(bucket *Bucket, rule *Rule, nowMS int64) fixedProjection {
	start := nowMS / rule.WindowMS * rule.WindowMS
	if bucket == nil {
		return fixedProjection{start: start, count: 0, nextAllowedAt: start}
	}
	windowStart := bucket.WindowStart
	count := bucket.Count
	if windowStart%rule.WindowMS != 0 {
		// A config edit changed the window size; never persist an unaligned start.
		windowStart = start
		count = 0
	} else if nowMS >= windowStart+rule.WindowMS {
		windowStart = start
		count = 0
	}
	return fixedProjection{start: windowStart, count: count, nextAllowedAt: windowStart + rule.WindowMS}
}

func checkFixed(bucket *Bucket, rule *Rule, ruleID, at, dimension, value string, nowMS int64) *evaluation {
	projected := projectFixed(bucket, rule, nowMS)
	allowed := false
	retryAfter := int64(0)
	nextCount := projected.count
	if projected.count+1 <= rule.Limit {
		nextCount = projected.count + 1
		allowed = true
	} else {
		retryAfter = projected.nextAllowedAt - nowMS
		if retryAfter < 1 {
			retryAfter = 1
		}
	}
	remaining := rule.Limit - nextCount
	if remaining < 0 {
		remaining = 0
	}
	return &evaluation{
		rule:         rule,
		ruleID:       ruleID,
		allowed:      allowed,
		retryAfterMS: retryAfter,
		remaining:    remaining,
		record: &Bucket{
			Dimension:   dimension,
			Value:       value,
			RuleID:      ruleID,
			Algorithm:   rule.Algorithm,
			Limit:       rule.Limit,
			Burst:       0,
			WindowMS:    rule.WindowMS,
			TokensMilli: 0,
			WindowStart: projected.start,
			Count:       nextCount,
			UpdatedAt:   at,
		},
	}
}

func rememberRejection(store *State, rejection *evaluation, at string) {
	store.Counters.Rejected++
	if counter := store.Counters.ByDimension[rejection.dimension]; counter != nil {
		counter.Rejected++
	}
	store.Counters.ByRule[rejection.ruleID]++
	store.Counters.ByCode["E_RATE_LIMIT"]++
	seq := int64(1)
	if len(store.Audit) > 0 {
		seq = store.Audit[len(store.Audit)-1].Seq + 1
	}
	store.Audit = append(store.Audit, &Audit{
		Seq:          seq,
		At:           at,
		Op:           "check",
		Decision:     ptrString("reject"),
		Code:         ptrString("E_RATE_LIMIT"),
		Reason:       ptrString("rate_limit_exceeded"),
		Dimension:    ptrString(rejection.dimension),
		RuleID:       ptrString(rejection.ruleID),
		Key:          ptrString(rejection.key),
		RetryAfterMS: ptrInt(rejection.retryAfterMS),
	})
	if len(store.Audit) > MaxAudit {
		store.Audit = store.Audit[len(store.Audit)-MaxAudit:]
	}
}

func rememberAcceptance(store *State, evaluations []*evaluation) {
	store.Counters.Accepted++
	for _, item := range evaluations {
		if counter := store.Counters.ByDimension[item.dimension]; counter != nil {
			counter.Accepted++
		}
		store.Counters.ByRule[item.ruleID]++
	}
}

// Check evaluates one request. A clean allow/reject returns a result map and
// nil error; state/config/lock failures return E_UNAVAILABLE or E_POLICY.
func Check(stateDir string, request Request, options Options) (map[string]any, *Error) {
	if stateDir == "" {
		return nil, newError("E_PROTO", "invalid_state_dir", "quota state directory is required", false, nil)
	}
	at := options.Now
	if at == "" {
		at = canonical(time.Now())
	}
	nowISO, nowTime, err := NormalizeTimestamp(at, "now")
	if err != nil {
		return nil, err
	}
	present, err := request.present()
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(stateDir); statErr != nil {
		if errors.Is(statErr, fs.ErrNotExist) {
			return nil, unavailable("quota_not_initialized", "quota store is not initialized", map[string]any{"path": stateDir})
		}
		return nil, unavailable("quota_store_unavailable", "quota store cannot be read", nil)
	}
	timeout := DefaultLockTimeout
	if options.LockTimeoutMS > 0 {
		timeout = time.Duration(options.LockTimeoutMS) * time.Millisecond
	}
	stale := DefaultLockStale
	if options.LockStaleMS > 0 {
		stale = time.Duration(options.LockStaleMS) * time.Millisecond
	}
	lock, lockErr := acquireLock(stateDir, timeout, stale)
	if lockErr != nil {
		return nil, lockErr
	}
	defer lock.release()

	config, configErr := LoadConfig(stateDir)
	if configErr != nil {
		return nil, configErr
	}
	store, stateErr := Load(stateDir)
	if stateErr != nil {
		return nil, stateErr
	}
	nowMS := nowTime.UnixMilli()
	evaluations := []*evaluation{}
	for _, item := range present {
		rule, ruleID := resolveRule(config, item.dimension, item.value)
		if rule == nil {
			return nil, invalidConfig("missing rule for " + item.dimension)
		}
		if rule.Mode == "off" {
			continue
		}
		key := item.dimension + ":" + item.value
		var result *evaluation
		if rule.Algorithm == "token_bucket" {
			result = checkToken(store.Buckets[key], rule, ruleID, nowISO, nowMS)
		} else {
			result = checkFixed(store.Buckets[key], rule, ruleID, nowISO, item.dimension, item.value, nowMS)
		}
		result.dimension = item.dimension
		result.value = item.value
		result.key = key
		if result.record.Dimension == "" {
			result.record.Dimension = item.dimension
		}
		if result.record.Value == "" {
			result.record.Value = item.value
		}
		evaluations = append(evaluations, result)
	}

	denied := []*evaluation{}
	for _, item := range evaluations {
		if !item.allowed {
			denied = append(denied, item)
		}
	}
	if len(denied) > 0 {
		rejection := denied[0]
		deniedDimensions := []string{}
		for _, item := range denied {
			deniedDimensions = append(deniedDimensions, item.dimension)
		}
		if !options.DryRun {
			rememberRejection(store, rejection, nowISO)
			store.UpdatedAt = nowISO
			if saveErr := Save(stateDir, store); saveErr != nil {
				return nil, saveErr
			}
		}
		return map[string]any{
			"ok":                true,
			"allowed":           false,
			"decision":          "reject",
			"code":              "E_RATE_LIMIT",
			"reason":            "rate_limit_exceeded",
			"retryable":         true,
			"retry_after_ms":    rejection.retryAfterMS,
			"dimension":         rejection.dimension,
			"rule_id":           rejection.ruleID,
			"key":               rejection.key,
			"window_ms":         rejection.rule.WindowMS,
			"limit":             rejection.rule.Limit,
			"burst":             rejection.rule.Burst,
			"denied_dimensions": deniedDimensions,
			"dry_run":           options.DryRun,
			"now":               nowISO,
			"counted":           []map[string]any{},
		}, nil
	}

	counted := []map[string]any{}
	for _, item := range evaluations {
		counted = append(counted, map[string]any{
			"dimension": item.dimension,
			"value":     item.value,
			"rule_id":   item.ruleID,
			"key":       item.key,
			"algorithm": item.rule.Algorithm,
			"limit":     item.rule.Limit,
			"burst":     item.rule.Burst,
			"window_ms": item.rule.WindowMS,
			"remaining": item.remaining,
		})
	}
	if !options.DryRun {
		for _, item := range evaluations {
			store.Buckets[item.key] = item.record
		}
		rememberAcceptance(store, evaluations)
		store.UpdatedAt = nowISO
		if saveErr := Save(stateDir, store); saveErr != nil {
			return nil, saveErr
		}
	}
	return map[string]any{
		"ok":                true,
		"allowed":           true,
		"decision":          "allow",
		"code":              nil,
		"reason":            nil,
		"retryable":         false,
		"retry_after_ms":    int64(0),
		"dry_run":           options.DryRun,
		"now":               nowISO,
		"counted":           counted,
		"denied_dimensions": []string{},
	}, nil
}

// Init creates a new store. It refuses to clobber an existing state file. An
// existing config file is validated and reused unless an explicit config is
// supplied.
func Init(stateDir string, realm *string, now string, config *Config) (map[string]any, *Error) {
	if stateDir == "" {
		return nil, newError("E_PROTO", "invalid_state_dir", "quota state directory is required", false, nil)
	}
	at, _, err := NormalizeTimestamp(now, "now")
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(path(stateDir)); statErr == nil {
		return nil, newError("E_POLICY", "quota_exists", "quota store is already initialized", false, nil)
	}
	var normalized *Config
	wroteConfig := false
	if config != nil {
		if _, statErr := os.Stat(configPath(stateDir)); statErr == nil {
			return nil, newError("E_POLICY", "quota_config_exists", "quota config is already initialized", false, nil)
		}
		normalized, err = NormalizeConfig(config)
		if err != nil {
			return nil, err
		}
		if realm != nil {
			if normalized.Realm != nil && *normalized.Realm != *realm {
				return nil, newError("E_POLICY", "quota_realm_mismatch", "quota config realm does not match --realm", false, nil)
			}
			normalized.Realm = realm
		}
		if saveErr := SaveConfig(stateDir, normalized); saveErr != nil {
			return nil, saveErr
		}
		wroteConfig = true
	} else if _, statErr := os.Stat(configPath(stateDir)); statErr == nil {
		loaded, loadErr := LoadConfig(stateDir)
		if loadErr != nil {
			return nil, loadErr
		}
		normalized = loaded
		if realm != nil {
			if normalized.Realm != nil && *normalized.Realm != *realm {
				return nil, newError("E_POLICY", "quota_realm_mismatch", "quota config realm does not match --realm", false, nil)
			}
			normalized.Realm = realm
			if saveErr := SaveConfig(stateDir, normalized); saveErr != nil {
				return nil, saveErr
			}
			wroteConfig = true
		}
	} else {
		normalized = DefaultConfig(realm)
		if saveErr := SaveConfig(stateDir, normalized); saveErr != nil {
			return nil, saveErr
		}
		wroteConfig = true
	}
	store := newState(normalized.Realm, at)
	if saveErr := Save(stateDir, store); saveErr != nil {
		return nil, saveErr
	}
	return map[string]any{
		"ok":             true,
		"op":             "quota.init",
		"realm":          normalized.Realm,
		"config_written": wroteConfig,
		"dimensions":     append([]string{}, Dimensions...),
		"overrides":      len(normalized.Overrides),
	}, nil
}

func newState(realm *string, at string) *State {
	byDimension := map[string]*DimensionCounter{}
	for _, dimension := range Dimensions {
		byDimension[dimension] = &DimensionCounter{}
	}
	return &State{
		Quota:     Format,
		Realm:     realm,
		UpdatedAt: at,
		Buckets:   map[string]*Bucket{},
		Counters: &Counters{
			Accepted:    0,
			Rejected:    0,
			ByDimension: byDimension,
			ByRule:      map[string]int64{},
			ByCode:      map[string]int64{},
		},
		Audit: []*Audit{{
			Seq:          1,
			At:           at,
			Op:           "init",
			Decision:     nil,
			Code:         nil,
			Reason:       nil,
			Dimension:    nil,
			RuleID:       nil,
			Key:          nil,
			RetryAfterMS: nil,
		}},
	}
}

func bucketSummary(key string, bucket *Bucket, nowMS int64) map[string]any {
	remaining := int64(0)
	if bucket.Algorithm == "token_bucket" {
		projected := projectToken(bucket.Burst, bucket.Limit, bucket.WindowMS, bucket.TokensMilli, bucket.LastRefillMS, nowMS)
		remaining = projected.tokens / 1000
	} else {
		projected := projectFixed(bucket, &Rule{WindowMS: bucket.WindowMS, Limit: bucket.Limit}, nowMS)
		remaining = bucket.Limit - projected.count
		if remaining < 0 {
			remaining = 0
		}
	}
	return map[string]any{
		"key":             key,
		"dimension":       bucket.Dimension,
		"value":           bucket.Value,
		"rule_id":         bucket.RuleID,
		"algorithm":       bucket.Algorithm,
		"limit":           bucket.Limit,
		"burst":           bucket.Burst,
		"window_ms":       bucket.WindowMS,
		"remaining":       remaining,
		"tokens_milli":    bucket.TokensMilli,
		"last_refill_ms":  bucket.LastRefillMS,
		"window_start_ms": bucket.WindowStart,
		"count":           bucket.Count,
		"updated_at":      bucket.UpdatedAt,
	}
}

func sortedBucketKeys(buckets map[string]*Bucket) []string {
	keys := make([]string, 0, len(buckets))
	for key := range buckets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func counterSummary(counters *Counters) map[string]any {
	byDimension := map[string]any{}
	for dimension, counter := range counters.ByDimension {
		byDimension[dimension] = map[string]any{"accepted": counter.Accepted, "rejected": counter.Rejected}
	}
	byRule := map[string]any{}
	for key, value := range counters.ByRule {
		byRule[key] = value
	}
	byCode := map[string]any{}
	for key, value := range counters.ByCode {
		byCode[key] = value
	}
	return map[string]any{
		"accepted":     counters.Accepted,
		"rejected":     counters.Rejected,
		"by_dimension": byDimension,
		"by_rule":      byRule,
		"by_code":      byCode,
	}
}

func auditSummary(audit []*Audit) []map[string]any {
	start := 0
	if len(audit) > 20 {
		start = len(audit) - 20
	}
	out := []map[string]any{}
	for _, entry := range audit[start:] {
		out = append(out, map[string]any{
			"seq":            entry.Seq,
			"at":             entry.At,
			"op":             entry.Op,
			"decision":       entry.Decision,
			"code":           entry.Code,
			"reason":         entry.Reason,
			"dimension":      entry.Dimension,
			"rule_id":        entry.RuleID,
			"key":            entry.Key,
			"retry_after_ms": entry.RetryAfterMS,
		})
	}
	return out
}

func summary(store *State, nowMS int64) map[string]any {
	buckets := []map[string]any{}
	for _, key := range sortedBucketKeys(store.Buckets) {
		buckets = append(buckets, bucketSummary(key, store.Buckets[key], nowMS))
	}
	return map[string]any{
		"quota":      Format,
		"realm":      store.Realm,
		"updated_at": store.UpdatedAt,
		"buckets":    buckets,
		"counters":   counterSummary(store.Counters),
		"audit":      auditSummary(store.Audit),
	}
}

func configSummary(config *Config) map[string]any {
	overrides := append([]*Override{}, config.Overrides...)
	sort.Slice(overrides, func(left, right int) bool { return overrides[left].ID < overrides[right].ID })
	return map[string]any{
		"realm":      config.Realm,
		"dimensions": config.Dimensions,
		"overrides":  overrides,
	}
}

// Report returns counters, bucket projections and the recent audit trail.
func Report(stateDir, now string) (map[string]any, *Error) {
	if now == "" {
		now = canonical(time.Now())
	}
	at, parsed, err := NormalizeTimestamp(now, "now")
	if err != nil {
		return nil, err
	}
	config, configErr := LoadConfig(stateDir)
	if configErr != nil {
		return nil, configErr
	}
	store, stateErr := Load(stateDir)
	if stateErr != nil {
		return nil, stateErr
	}
	result := map[string]any{"ok": true}
	for key, value := range summary(store, parsed.UnixMilli()) {
		result[key] = value
	}
	result["config"] = configSummary(config)
	_ = at
	return result, nil
}

// Show returns the normalized config and the full state summary.
func Show(stateDir, now string) (map[string]any, *Error) {
	if now == "" {
		now = canonical(time.Now())
	}
	_, parsed, err := NormalizeTimestamp(now, "now")
	if err != nil {
		return nil, err
	}
	config, configErr := LoadConfig(stateDir)
	if configErr != nil {
		return nil, configErr
	}
	store, stateErr := Load(stateDir)
	if stateErr != nil {
		return nil, stateErr
	}
	return map[string]any{
		"ok":     true,
		"config": config,
		"state":  summary(store, parsed.UnixMilli()),
	}, nil
}

// Verify validates the config and state without mutating anything.
func Verify(stateDir string) (map[string]any, *Error) {
	config, configErr := LoadConfig(stateDir)
	if configErr != nil {
		return nil, configErr
	}
	store, stateErr := Load(stateDir)
	if stateErr != nil {
		return nil, stateErr
	}
	return map[string]any{
		"ok":        true,
		"valid":     true,
		"realm":     config.Realm,
		"buckets":   len(store.Buckets),
		"overrides": len(config.Overrides),
		"audit":     len(store.Audit),
	}, nil
}
