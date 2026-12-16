// Package grantquota implements the local per-grant fixed-window quota layer
// (Shape A) for the Go implementation. It mirrors
// packages/core/impl/node/src/grant-quota.mjs.
//
// Scope (docs/quota-distributed-design-20261213.md §3,
// docs/grant-quota-20261214.md): a separate grant layer with its own files
// (grant-quota-config.json, grant-quota.json, grant-quota.lock). It never
// changes the v1 quota state/config semantics.
//
// Shape A exactness: a grant targets one role; the broker may only count the
// grant while it holds that role's current lease/fence. The role lease view is
// resolved from the local registry by the CLI and bound into the bucket. A
// missing/expired lease, or a lease change inside one window, fails closed
// instead of spending from a bucket whose authority is no longer exclusive.
//
// Error codes are the frozen spec set: E_RATE_LIMIT for window exhaustion,
// E_UNAVAILABLE for store/lease unavailability, E_POLICY for invalid config or
// limit, E_PROTO for a malformed check request.
package grantquota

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
	Format       = "mf-grant-quota/1"
	ConfigFormat = "mf-grant-quota-config/1"
	FileName     = "grant-quota.json"
	ConfigName   = "grant-quota-config.json"
	LockName     = "grant-quota.lock"

	WindowMS int64 = 60_000
	MinLimit int64 = 1
	MaxLimit int64 = 60_000
	MaxAudit       = 1_000

	DefaultLockTimeout = 2 * time.Second
	DefaultLockStale   = 30 * time.Second
	lockRetry          = 20 * time.Millisecond

	roleLeaseRetryMS int64 = 1_000
	minRetryAfterMS  int64 = 100
)

var (
	modeSet   = map[string]bool{"off": true, "observe": true, "enforce": true}
	absentSet = map[string]bool{"unlimited": true, "default": true}

	grantRE = regexp.MustCompile(`^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	roleRE  = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	leaseRE = regexp.MustCompile(`^lease-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

	timestampInRE        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$`)
	timestampCanonicalRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)
)

// Error is a grant-quota management error with a stable spec code and a
// sanitized reason.
type Error struct {
	Code      string
	Reason    string
	Message   string
	Retryable bool
	Detail    map[string]any
}

func (e *Error) Error() string { return e.Message }

// CodeOf returns the stable error code, or E_INTERNAL for non-grant-quota errors.
func CodeOf(err error) string {
	var grantErr *Error
	if errors.As(err, &grantErr) {
		return grantErr.Code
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
	return newError("E_POLICY", "grant_quota_config_invalid", "grant quota config is invalid: "+message, false, nil)
}

func corruptState(message string) *Error {
	return unavailable("grant_quota_state_corrupt", "grant quota state is corrupt: "+message, nil)
}

func canonical(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// NormalizeTimestamp accepts an RFC 3339 timestamp and returns its canonical
// UTC millisecond form. It mirrors normalizeTimestamp in the Node module.
func NormalizeTimestamp(value, label string) (string, time.Time, *Error) {
	if !timestampInRE.MatchString(value) {
		return "", time.Time{}, newError("E_PROTO", "invalid_timestamp", label+" must be an RFC 3339 timestamp", false, nil)
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return "", time.Time{}, newError("E_PROTO", "invalid_timestamp", label+" is not a valid timestamp", false, nil)
	}
	iso := canonical(parsed)
	if !timestampCanonicalRE.MatchString(iso) {
		return "", time.Time{}, newError("E_PROTO", "invalid_timestamp", label+" is not a canonical timestamp", false, nil)
	}
	return iso, parsed, nil
}

// StoreConfig is the store selection: local (Shape A) or shared (Shape B).
type StoreConfig struct {
	Kind string `json:"kind"`
}

// SharedConfig is the shared-shard tuning block and its deployment shape.
// Deployment selects the probe scope/gate: same-host (default for legacy
// configs) or multi-host (requires multi-host probe PASS).
type SharedConfig struct {
	Deployment    string `json:"deployment"`
	ShardCount    int    `json:"shard_count"`
	LeaseTTLMS    int64  `json:"lease_ttl_ms"`
	RenewMS       int64  `json:"renew_ms"`
	ReserveBlock  int64  `json:"reserve_block"`
	LockTimeoutMS int64  `json:"lock_timeout_ms"`
}

// PartitionConfig is the Shape D static-partition identity.
type PartitionConfig struct {
	BrokerCount int `json:"broker_count"`
	BrokerIndex int `json:"broker_index"`
}

// MetricsConfig is part of the strict config shape.
type MetricsConfig struct {
	Enabled *bool `json:"enabled"`
}

// Config is mf-grant-quota-config/1.
type Config struct {
	Format       string           `json:"format"`
	Mode         string           `json:"mode"`
	WindowMS     int64            `json:"window_ms"`
	Absent       string           `json:"absent"`
	DefaultLimit *int64           `json:"default_limit"`
	Store        *StoreConfig     `json:"store"`
	Shared       *SharedConfig    `json:"shared,omitempty"`
	Partition    *PartitionConfig `json:"partition,omitempty"`
	Metrics      *MetricsConfig   `json:"metrics"`
}

// Bucket is one per-grant fixed-window counter, bound to the role lease that
// authorized it.
type Bucket struct {
	GrantID       string `json:"grant_id"`
	Role          string `json:"role"`
	RoleEpoch     int64  `json:"role_epoch"`
	LeaseID       string `json:"lease_id"`
	WindowMS      int64  `json:"window_ms"`
	WindowStartMS int64  `json:"window_start_ms"`
	Limit         int64  `json:"limit"`
	Used          int64  `json:"used"`
	Remaining     int64  `json:"remaining"`
	ShadowUsed    int64  `json:"shadow_used"`
	UpdatedAt     string `json:"updated_at"`
}

// Counters is the bounded decision counter block.
type Counters struct {
	Accepted      int64            `json:"accepted"`
	Rejected      int64            `json:"rejected"`
	WouldDeny     int64            `json:"would_deny"`
	Unavailable   int64            `json:"unavailable"`
	ClockRollback int64            `json:"clock_rollback"`
	ByCode        map[string]int64 `json:"by_code"`
}

// Audit is one bounded audit line (init or check denial).
type Audit struct {
	Seq          int64   `json:"seq"`
	At           string  `json:"at"`
	Op           string  `json:"op"`
	Decision     *string `json:"decision"`
	Code         *string `json:"code"`
	Reason       *string `json:"reason"`
	GrantID      *string `json:"grant_id"`
	Role         *string `json:"role"`
	RoleEpoch    *int64  `json:"role_epoch"`
	LeaseID      *string `json:"lease_id"`
	RetryAfterMS *int64  `json:"retry_after_ms"`
}

// State is mf-grant-quota/1.
type State struct {
	Format    string             `json:"format"`
	Realm     *string            `json:"realm"`
	UpdatedAt string             `json:"updated_at"`
	Buckets   map[string]*Bucket `json:"buckets"`
	Counters  *Counters          `json:"counters"`
	Audit     []*Audit           `json:"audit"`
}

// RoleLease is the local registry role-lease view that makes Shape A exact.
type RoleLease struct {
	Role      string `json:"role"`
	RoleEpoch int64  `json:"role_epoch"`
	Fence     int64  `json:"fence"`
	LeaseID   string `json:"lease_id"`
	ExpiresAt string `json:"expires_at"`

	expiresAtMS int64
}

// Request is one grant-quota check. An empty GrantID means "no grant"; a nil
// Limit means "unlimited" unless config.Absent=default.
type Request struct {
	GrantID   string
	Limit     *int64
	RoleLease *RoleLease
}

// Options controls one check.
type Options struct {
	Now           string
	DryRun        bool
	LockTimeoutMS int64
	LockStaleMS   int64
	// BrokerID and BrokerBoot identify a shared-store writer. They are ignored
	// by the local (Shape A) store. The CLI supplies BrokerID; BrokerBoot
	// defaults to a random per-process nonce.
	BrokerID   string
	BrokerBoot string
}

func path(stateDir string) string       { return filepath.Join(stateDir, FileName) }
func configPath(stateDir string) string { return filepath.Join(stateDir, ConfigName) }
func lockPath(stateDir string) string   { return filepath.Join(stateDir, LockName) }

func defaultConfig(mode string) *Config {
	enabled := true
	return &Config{
		Format:       ConfigFormat,
		Mode:         mode,
		WindowMS:     WindowMS,
		Absent:       "unlimited",
		DefaultLimit: nil,
		Store:        &StoreConfig{Kind: "local"},
		Metrics:      &MetricsConfig{Enabled: &enabled},
	}
}

// NormalizeConfig validates and copies a config.
func NormalizeConfig(raw *Config) (*Config, *Error) {
	if raw == nil {
		return nil, invalidConfig("config must be an object")
	}
	if raw.Format != ConfigFormat {
		return nil, invalidConfig("config.format must be " + ConfigFormat)
	}
	if !modeSet[raw.Mode] {
		return nil, invalidConfig("config.mode must be off, observe or enforce")
	}
	if raw.WindowMS != WindowMS {
		return nil, invalidConfig(fmt.Sprintf("config.window_ms must be %d (fixed window)", WindowMS))
	}
	if !absentSet[raw.Absent] {
		return nil, invalidConfig("config.absent must be unlimited or default")
	}
	var defaultLimit *int64
	if raw.Absent == "default" {
		if raw.DefaultLimit == nil || *raw.DefaultLimit < MinLimit || *raw.DefaultLimit > MaxLimit {
			return nil, invalidConfig(fmt.Sprintf("config.default_limit must be an integer in [%d, %d] when absent=default", MinLimit, MaxLimit))
		}
		value := *raw.DefaultLimit
		defaultLimit = &value
	} else if raw.DefaultLimit != nil {
		return nil, invalidConfig("config.default_limit must be null when absent=unlimited")
	}
	if raw.Store == nil {
		return nil, invalidConfig("config.store must be an object")
	}
	var store *StoreConfig
	var shared *SharedConfig
	var partition *PartitionConfig
	switch raw.Store.Kind {
	case "local":
		if raw.Shared != nil {
			return nil, invalidConfig("config.shared must be absent/null when store.kind=local")
		}
		if raw.Partition != nil {
			return nil, invalidConfig("config.partition must be absent/null when store.kind=local")
		}
		store = &StoreConfig{Kind: "local"}
	case "shared":
		if raw.Shared == nil {
			return nil, invalidConfig("config.shared is required when store.kind=shared")
		}
		if raw.Partition != nil {
			return nil, invalidConfig("config.partition must be absent/null when store.kind=shared")
		}
		store = &StoreConfig{Kind: "shared"}
		normalized, sharedErr := normalizeSharedConfig(raw.Shared)
		if sharedErr != nil {
			return nil, sharedErr
		}
		shared = normalized
	case "partitioned":
		if raw.Partition == nil {
			return nil, invalidConfig("config.partition is required when store.kind=partitioned")
		}
		if raw.Shared != nil {
			return nil, invalidConfig("config.shared must be absent/null when store.kind=partitioned")
		}
		store = &StoreConfig{Kind: "partitioned"}
		normalized, partitionErr := normalizePartitionConfig(raw.Partition)
		if partitionErr != nil {
			return nil, partitionErr
		}
		partition = normalized
	default:
		return nil, invalidConfig("config.store.kind must be local, shared or partitioned")
	}
	if raw.Metrics == nil || raw.Metrics.Enabled == nil {
		return nil, invalidConfig("config.metrics.enabled must be a boolean")
	}
	enabled := *raw.Metrics.Enabled
	return &Config{
		Format:       ConfigFormat,
		Mode:         raw.Mode,
		WindowMS:     WindowMS,
		Absent:       raw.Absent,
		DefaultLimit: defaultLimit,
		Store:        store,
		Shared:       shared,
		Partition:    partition,
		Metrics:      &MetricsConfig{Enabled: &enabled},
	}, nil
}

func normalizePartitionConfig(raw *PartitionConfig) (*PartitionConfig, *Error) {
	if raw.BrokerCount < 1 || raw.BrokerCount > 256 {
		return nil, invalidConfig("config.partition.broker_count must be an integer in [1, 256]")
	}
	if raw.BrokerIndex < 0 || raw.BrokerIndex >= raw.BrokerCount {
		return nil, invalidConfig("config.partition.broker_index must be an integer in [0, broker_count)")
	}
	return &PartitionConfig{BrokerCount: raw.BrokerCount, BrokerIndex: raw.BrokerIndex}, nil
}

func normalizeSharedConfig(raw *SharedConfig) (*SharedConfig, *Error) {
	deployment := raw.Deployment
	if deployment == "" {
		deployment = "same-host"
	}
	if deployment != "same-host" && deployment != "multi-host" {
		return nil, invalidConfig("config.shared.deployment must be same-host or multi-host")
	}
	if raw.ShardCount < 1 || raw.ShardCount > 256 {
		return nil, invalidConfig(fmt.Sprintf("config.shared.shard_count must be an integer in [1, %d]", 256))
	}
	if raw.LeaseTTLMS < 1_000 || raw.LeaseTTLMS > WindowMS {
		return nil, invalidConfig(fmt.Sprintf("config.shared.lease_ttl_ms must be an integer in [1000, %d]", WindowMS))
	}
	if raw.RenewMS < 100 || raw.RenewMS > raw.LeaseTTLMS/2 {
		return nil, invalidConfig("config.shared.renew_ms must be an integer in [100, lease_ttl_ms/2]")
	}
	if raw.ReserveBlock < 0 || raw.ReserveBlock > 256 {
		return nil, invalidConfig("config.shared.reserve_block must be an integer in [0, 256]")
	}
	if raw.LockTimeoutMS < 1 || raw.LockTimeoutMS > 30_000 {
		return nil, invalidConfig("config.shared.lock_timeout_ms must be an integer in [1, 30000]")
	}
	return &SharedConfig{
		Deployment:    deployment,
		ShardCount:    raw.ShardCount,
		LeaseTTLMS:    raw.LeaseTTLMS,
		RenewMS:       raw.RenewMS,
		ReserveBlock:  raw.ReserveBlock,
		LockTimeoutMS: raw.LockTimeoutMS,
	}, nil
}

// ParseConfig validates a raw grant-quota-config.json payload.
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

// LoadConfig reads and validates grant-quota-config.json.
func LoadConfig(stateDir string) (*Config, *Error) {
	raw, err := os.ReadFile(configPath(stateDir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, unavailable("grant_quota_config_not_found", "grant quota config is not initialized",
				map[string]any{"path": configPath(stateDir)})
		}
		return nil, unavailable("grant_quota_store_unavailable", "grant quota config cannot be read", nil)
	}
	return ParseConfig(raw)
}

// SaveConfig validates and atomically writes grant-quota-config.json.
func SaveConfig(stateDir string, config *Config) *Error {
	normalized, err := NormalizeConfig(config)
	if err != nil {
		return err
	}
	return atomicWriteJSON(configPath(stateDir), normalized)
}

func newState(realm *string, at string) *State {
	null := (*string)(nil)
	nullInt := (*int64)(nil)
	return &State{
		Format:    Format,
		Realm:     realm,
		UpdatedAt: at,
		Buckets:   map[string]*Bucket{},
		Counters: &Counters{
			ByCode: map[string]int64{},
		},
		Audit: []*Audit{
			{
				Seq:          1,
				At:           at,
				Op:           "init",
				Decision:     null,
				Code:         null,
				Reason:       null,
				GrantID:      null,
				Role:         null,
				RoleEpoch:    nullInt,
				LeaseID:      null,
				RetryAfterMS: nullInt,
			},
		},
	}
}

func isCanonical(value string) bool {
	if !timestampCanonicalRE.MatchString(value) {
		return false
	}
	parsed, err := time.Parse(time.RFC3339Nano, value)
	return err == nil && canonical(parsed) == value
}

func validateBucket(key string, bucket *Bucket) *Error {
	if bucket == nil {
		return corruptState("bucket " + key + " must be an object")
	}
	if !grantRE.MatchString(bucket.GrantID) {
		return corruptState("bucket " + key + " has an invalid grant_id")
	}
	if key != "grant:"+bucket.GrantID {
		return corruptState("bucket key " + key + " does not match its grant_id")
	}
	if !roleRE.MatchString(bucket.Role) {
		return corruptState("bucket " + key + " has an invalid role")
	}
	if bucket.RoleEpoch < 1 {
		return corruptState("bucket " + key + ".role_epoch must be >= 1")
	}
	if !leaseRE.MatchString(bucket.LeaseID) {
		return corruptState("bucket " + key + " has an invalid lease_id")
	}
	if bucket.WindowMS != WindowMS {
		return corruptState(fmt.Sprintf("bucket %s.window_ms must be %d", key, WindowMS))
	}
	if bucket.WindowStartMS < 0 || bucket.WindowStartMS%WindowMS != 0 {
		return corruptState("bucket " + key + ".window_start_ms is not aligned")
	}
	if bucket.Limit < MinLimit || bucket.Limit > MaxLimit {
		return corruptState("bucket " + key + ".limit is invalid")
	}
	if bucket.Used < 0 || bucket.Used > bucket.Limit {
		return corruptState("bucket " + key + ".used is invalid")
	}
	if bucket.Remaining < 0 || bucket.Remaining > bucket.Limit {
		return corruptState("bucket " + key + ".remaining is invalid")
	}
	if bucket.Used+bucket.Remaining != bucket.Limit {
		return corruptState("bucket " + key + " used + remaining must equal limit")
	}
	if bucket.ShadowUsed < 0 || bucket.ShadowUsed > bucket.Limit {
		return corruptState("bucket " + key + ".shadow_used is invalid")
	}
	if !isCanonical(bucket.UpdatedAt) {
		return corruptState("bucket " + key + ".updated_at is not canonical")
	}
	return nil
}

func validateState(store *State) *Error {
	if store == nil {
		return corruptState("state must be an object")
	}
	if store.Format != Format {
		return corruptState("unsupported grant quota format")
	}
	if store.Realm != nil && *store.Realm == "" {
		return corruptState("grant quota realm is invalid")
	}
	if !isCanonical(store.UpdatedAt) {
		return corruptState("grant quota updated_at is not canonical")
	}
	if store.Buckets == nil {
		return corruptState("buckets must be an object")
	}
	for key, bucket := range store.Buckets {
		if err := validateBucket(key, bucket); err != nil {
			return err
		}
	}
	if store.Counters == nil {
		return corruptState("counters must be an object")
	}
	if store.Counters.Accepted < 0 || store.Counters.Rejected < 0 || store.Counters.WouldDeny < 0 ||
		store.Counters.Unavailable < 0 || store.Counters.ClockRollback < 0 {
		return corruptState("counters must not be negative")
	}
	if store.Counters.ByCode == nil {
		return corruptState("counters.by_code must be an object")
	}
	for code, count := range store.Counters.ByCode {
		if code != "E_RATE_LIMIT" && code != "E_UNAVAILABLE" {
			return corruptState("counters.by_code has an unknown code " + code)
		}
		if count < 0 {
			return corruptState("counters.by_code." + code + " must not be negative")
		}
	}
	if len(store.Audit) > MaxAudit {
		return corruptState("grant quota audit must be a bounded array")
	}
	previous := int64(0)
	for _, entry := range store.Audit {
		if entry == nil {
			return corruptState("audit entry must be an object")
		}
		if entry.Seq < 1 || entry.Seq <= previous {
			return corruptState("audit seq must be strictly increasing")
		}
		previous = entry.Seq
		if !isCanonical(entry.At) {
			return corruptState("audit at is not canonical")
		}
		if entry.Op != "init" && entry.Op != "check" {
			return corruptState("audit op is invalid")
		}
		if entry.Decision != nil && *entry.Decision != "reject" && *entry.Decision != "would_reject" {
			return corruptState("audit decision is invalid")
		}
		if entry.Code != nil && *entry.Code != "E_RATE_LIMIT" && *entry.Code != "E_UNAVAILABLE" {
			return corruptState("audit code is invalid")
		}
		if entry.GrantID != nil && !grantRE.MatchString(*entry.GrantID) {
			return corruptState("audit grant_id is invalid")
		}
		if entry.Role != nil && !roleRE.MatchString(*entry.Role) {
			return corruptState("audit role is invalid")
		}
		if entry.RoleEpoch != nil && *entry.RoleEpoch < 1 {
			return corruptState("audit role_epoch is invalid")
		}
		if entry.LeaseID != nil && !leaseRE.MatchString(*entry.LeaseID) {
			return corruptState("audit lease_id is invalid")
		}
		if entry.RetryAfterMS != nil && *entry.RetryAfterMS < 0 {
			return corruptState("audit retry_after_ms is invalid")
		}
	}
	return nil
}

// Load reads and validates grant-quota.json.
func Load(stateDir string) (*State, *Error) {
	raw, err := os.ReadFile(path(stateDir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, unavailable("grant_quota_not_initialized", "grant quota store is not initialized",
				map[string]any{"path": path(stateDir)})
		}
		return nil, unavailable("grant_quota_store_unavailable", "grant quota state cannot be read", nil)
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

// Save validates and atomically writes grant-quota.json.
func Save(stateDir string, store *State) *Error {
	if err := validateState(store); err != nil {
		return err
	}
	return atomicWriteJSON(path(stateDir), store)
}

func atomicWriteJSON(file string, value any) *Error {
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return unavailable("grant_quota_store_unavailable", "grant quota store cannot be written", nil)
	}
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return unavailable("grant_quota_store_unavailable", "grant quota store cannot be encoded", nil)
	}
	data = append(data, '\n')
	temporary := filepath.Join(dir, fmt.Sprintf(".%s.%d.%s.tmp", filepath.Base(file), os.Getpid(), randomToken()))
	handle, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return unavailable("grant_quota_store_unavailable", "grant quota store cannot be written", nil)
	}
	if _, err := handle.Write(data); err != nil {
		_ = handle.Close()
		_ = os.Remove(temporary)
		return unavailable("grant_quota_store_unavailable", "grant quota store cannot be written", nil)
	}
	if err := handle.Sync(); err != nil {
		_ = handle.Close()
		_ = os.Remove(temporary)
		return unavailable("grant_quota_store_unavailable", "grant quota store cannot be written", nil)
	}
	if err := handle.Close(); err != nil {
		_ = os.Remove(temporary)
		return unavailable("grant_quota_store_unavailable", "grant quota store cannot be written", nil)
	}
	if err := os.Rename(temporary, file); err != nil {
		_ = os.Remove(temporary)
		return unavailable("grant_quota_store_unavailable", "grant quota store cannot be written", nil)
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

func randomToken() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "00000000000000000000000000000000"
	}
	return hex.EncodeToString(raw[:])
}

type lockHandle struct {
	file  string
	token string
}

func acquireLock(stateDir string, timeout, stale time.Duration) (*lockHandle, *Error) {
	return acquireLockFile(lockPath(stateDir), timeout, stale)
}

func acquireLockFile(file string, timeout, stale time.Duration) (*lockHandle, *Error) {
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
				return nil, unavailable("grant_quota_lock_unavailable", "grant quota lock cannot be created",
					map[string]any{"path": file})
			}
			return &lockHandle{file: file, token: token}, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, unavailable("grant_quota_lock_unavailable", "grant quota lock cannot be created",
				map[string]any{"path": file})
		}
		info, statErr := os.Stat(file)
		if statErr != nil {
			if errors.Is(statErr, fs.ErrNotExist) {
				continue
			}
			return nil, unavailable("grant_quota_lock_unavailable", "grant quota lock cannot be inspected",
				map[string]any{"path": file})
		}
		if time.Since(info.ModTime()) > stale {
			_ = os.Remove(file)
			continue
		}
		if time.Since(started) >= timeout {
			return nil, unavailable("grant_quota_lock_timeout", "grant quota lock is held by another process",
				map[string]any{"retry_after_ms": 100})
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

func normalizeRoleLease(lease *RoleLease) (*RoleLease, *Error) {
	if lease == nil {
		return nil, nil
	}
	if !roleRE.MatchString(lease.Role) {
		return nil, newError("E_PROTO", "invalid_role_lease", "role lease role is invalid", false, nil)
	}
	if lease.RoleEpoch < 1 {
		return nil, newError("E_PROTO", "invalid_role_lease", "role lease role_epoch is invalid", false, nil)
	}
	if lease.Fence != lease.RoleEpoch {
		return nil, newError("E_PROTO", "invalid_role_lease", "role lease fence must equal role_epoch", false, nil)
	}
	if !leaseRE.MatchString(lease.LeaseID) {
		return nil, newError("E_PROTO", "invalid_role_lease", "role lease lease_id is invalid", false, nil)
	}
	iso, parsed, err := NormalizeTimestamp(lease.ExpiresAt, "role lease expires_at")
	if err != nil {
		return nil, err
	}
	return &RoleLease{
		Role:        lease.Role,
		RoleEpoch:   lease.RoleEpoch,
		Fence:       lease.Fence,
		LeaseID:     lease.LeaseID,
		ExpiresAt:   iso,
		expiresAtMS: parsed.UnixMilli(),
	}, nil
}

func normalizeRequest(request Request) (Request, *Error) {
	if request.GrantID != "" && !grantRE.MatchString(request.GrantID) {
		return Request{}, newError("E_PROTO", "invalid_grant_id", "grant id is invalid", false, nil)
	}
	if request.Limit != nil {
		if *request.Limit < MinLimit || *request.Limit > MaxLimit {
			return Request{}, newError("E_POLICY", "grant_quota_invalid",
				fmt.Sprintf("grant quota limit must be an integer in [%d, %d]", MinLimit, MaxLimit), false, nil)
		}
		if request.GrantID == "" {
			return Request{}, newError("E_PROTO", "invalid_grant_quota_request", "a grant limit requires a grant id", false, nil)
		}
	}
	lease, err := normalizeRoleLease(request.RoleLease)
	if err != nil {
		return Request{}, err
	}
	return Request{GrantID: request.GrantID, Limit: request.Limit, RoleLease: lease}, nil
}

func normalizeNow(now string) (string, int64, *Error) {
	if now == "" {
		now = canonical(time.Now().UTC())
	}
	iso, parsed, err := NormalizeTimestamp(now, "now")
	if err != nil {
		return "", 0, err
	}
	return iso, parsed.UnixMilli(), nil
}

func clampRetryAfter(value int64) int64 {
	if value < minRetryAfterMS {
		return minRetryAfterMS
	}
	if value > WindowMS {
		return WindowMS
	}
	return value
}

func grantSummary(status string, request Request, dryRun bool) map[string]any {
	var grantID any
	if request.GrantID != "" {
		grantID = request.GrantID
	}
	return map[string]any{
		"status":          status,
		"grant_id":        grantID,
		"limit":           nil,
		"role":            nil,
		"role_epoch":      nil,
		"lease_id":        nil,
		"window_ms":       WindowMS,
		"window_start_ms": nil,
		"used":            nil,
		"remaining":       nil,
		"shadow_used":     nil,
		"counted":         false,
		"would_deny":      false,
		"dry_run":         dryRun,
	}
}

func applyBucketToSummary(summary map[string]any, bucket *Bucket) {
	summary["role"] = bucket.Role
	summary["role_epoch"] = bucket.RoleEpoch
	summary["lease_id"] = bucket.LeaseID
	summary["window_start_ms"] = bucket.WindowStartMS
	summary["limit"] = bucket.Limit
	summary["used"] = bucket.Used
	summary["remaining"] = bucket.Remaining
	summary["shadow_used"] = bucket.ShadowUsed
}

func decision(allowed bool, code, reason string, retryable bool, retryAfter int64, now string, summary map[string]any) map[string]any {
	var codeValue any
	var reasonValue any
	if code != "" {
		codeValue = code
	}
	if reason != "" {
		reasonValue = reason
	}
	decisionValue := "allow"
	if !allowed {
		decisionValue = "reject"
	}
	if allowed {
		retryAfter = 0
	}
	return map[string]any{
		"ok":             true,
		"allowed":        allowed,
		"decision":       decisionValue,
		"code":           codeValue,
		"reason":         reasonValue,
		"retryable":      retryable,
		"retry_after_ms": retryAfter,
		"now":            now,
		"grant":          summary,
	}
}

func strPtr(value string) *string { return &value }
func intPtr(value int64) *int64   { return &value }

func rememberAudit(state *State, entry *Audit) {
	seq := int64(1)
	if len(state.Audit) > 0 {
		seq = state.Audit[len(state.Audit)-1].Seq + 1
	}
	entry.Seq = seq
	state.Audit = append(state.Audit, entry)
	if len(state.Audit) > MaxAudit {
		state.Audit = state.Audit[len(state.Audit)-MaxAudit:]
	}
}

func auditDenial(state *State, at string, request Request, lease *RoleLease, code, reason string, retryAfter int64, decisionValue string) {
	entry := &Audit{
		At:           at,
		Op:           "check",
		Decision:     strPtr(decisionValue),
		Code:         strPtr(code),
		Reason:       strPtr(reason),
		RetryAfterMS: intPtr(retryAfter),
	}
	if request.GrantID != "" {
		entry.GrantID = strPtr(request.GrantID)
	}
	if lease != nil {
		entry.Role = strPtr(lease.Role)
		entry.RoleEpoch = intPtr(lease.RoleEpoch)
		entry.LeaseID = strPtr(lease.LeaseID)
	}
	rememberAudit(state, entry)
}

func incrementByCode(state *State, code string) {
	state.Counters.ByCode[code]++
}

// Check evaluates one grant quota decision.
func Check(stateDir string, request Request, options Options) (map[string]any, *Error) {
	nowISO, nowMS, err := normalizeNow(options.Now)
	if err != nil {
		return nil, err
	}
	req, err := normalizeRequest(request)
	if err != nil {
		return nil, err
	}
	if stateDir == "" {
		return nil, newError("E_PROTO", "invalid_state_dir", "grant quota state directory is required", false, nil)
	}
	config, loadErr := LoadConfig(stateDir)
	if loadErr != nil {
		return nil, loadErr
	}
	if config.Mode == "off" {
		return decision(true, "", "", false, 0, nowISO, grantSummary("off", req, options.DryRun)), nil
	}
	if req.GrantID == "" {
		return decision(true, "", "", false, 0, nowISO, grantSummary("absent", req, options.DryRun)), nil
	}
	var limit *int64
	if req.Limit != nil {
		limit = req.Limit
	} else if config.Absent == "default" {
		limit = config.DefaultLimit
	}
	if limit == nil {
		return decision(true, "", "", false, 0, nowISO, grantSummary("unlimited", req, options.DryRun)), nil
	}
	if config.Store.Kind == "shared" {
		return checkShared(stateDir, config, req, *limit, nowISO, nowMS, options)
	}

	localDir := stateDir
	storeLimit := *limit
	if config.Store.Kind == "partitioned" {
		manifest, manifestErr := loadPartitionManifest(stateDir, config)
		if manifestErr != nil {
			return nil, manifestErr
		}
		storeLimit = PartitionShare(*limit, manifest.BrokerCount, manifest.BrokerIndex)
		localDir = partitionDir(stateDir)
	}

	if _, statErr := os.Stat(localDir); statErr != nil {
		return nil, unavailable("grant_quota_not_initialized", "grant quota store is not initialized",
			map[string]any{"path": localDir})
	}
	timeout := DefaultLockTimeout
	if options.LockTimeoutMS > 0 {
		timeout = time.Duration(options.LockTimeoutMS) * time.Millisecond
	}
	stale := DefaultLockStale
	if options.LockStaleMS > 0 {
		stale = time.Duration(options.LockStaleMS) * time.Millisecond
	}
	lock, lockErr := acquireLock(localDir, timeout, stale)
	if lockErr != nil {
		return nil, lockErr
	}
	defer lock.release()

	state, stateErr := Load(localDir)
	if stateErr != nil {
		return nil, stateErr
	}
	lease := req.RoleLease
	key := "grant:" + req.GrantID
	bucket := state.Buckets[key]
	candidateStart := (nowMS / WindowMS) * WindowMS
	windowStart := candidateStart
	if bucket != nil && candidateStart < bucket.WindowStartMS {
		// A clock rollback never resets or extends the current window.
		windowStart = bucket.WindowStartMS
		state.Counters.ClockRollback++
	}
	hasCurrentWindowBucket := bucket != nil && bucket.WindowStartMS == windowStart

	var leaseReason string
	var leaseRetry int64
	if lease == nil {
		leaseReason = "quota_role_lease_unavailable"
		leaseRetry = roleLeaseRetryMS
	} else if nowMS >= lease.expiresAtMS {
		leaseReason = "quota_role_lease_expired"
		leaseRetry = roleLeaseRetryMS
	} else if hasCurrentWindowBucket &&
		(bucket.Role != lease.Role || bucket.RoleEpoch != lease.RoleEpoch || bucket.LeaseID != lease.LeaseID) {
		leaseReason = "quota_role_fence_changed"
		leaseRetry = roleLeaseRetryMS
	}

	if leaseReason != "" {
		if config.Mode == "observe" {
			state.Counters.WouldDeny++
			incrementByCode(state, "E_UNAVAILABLE")
			auditDenial(state, nowISO, req, lease, "E_UNAVAILABLE", leaseReason, leaseRetry, "would_reject")
			state.UpdatedAt = nowISO
			if !options.DryRun {
				if saveErr := Save(localDir, state); saveErr != nil {
					return nil, saveErr
				}
			}
			summary := grantSummary("observe", req, options.DryRun)
			if bucket != nil {
				applyBucketToSummary(summary, bucket)
			}
			summary["would_deny"] = true
			return decision(true, "", "", false, 0, nowISO, summary), nil
		}
		state.Counters.Unavailable++
		incrementByCode(state, "E_UNAVAILABLE")
		auditDenial(state, nowISO, req, lease, "E_UNAVAILABLE", leaseReason, leaseRetry, "reject")
		state.UpdatedAt = nowISO
		if !options.DryRun {
			if saveErr := Save(localDir, state); saveErr != nil {
				return nil, saveErr
			}
		}
		summary := grantSummary("denied", req, options.DryRun)
		if bucket != nil {
			applyBucketToSummary(summary, bucket)
		}
		return decision(false, "E_UNAVAILABLE", leaseReason, true, leaseRetry, nowISO, summary), nil
	}

	effectiveLimit := storeLimit
	if hasCurrentWindowBucket && bucket.Limit < effectiveLimit {
		effectiveLimit = bucket.Limit
	}
	used := int64(0)
	if hasCurrentWindowBucket {
		used = bucket.Used
	}

	if config.Mode == "observe" {
		// Observe never authorizes a spend: it only advances a shadow tally so
		// would_deny is meaningful before enforce is switched on.
		shadowUsed := int64(0)
		if hasCurrentWindowBucket {
			shadowUsed = bucket.ShadowUsed
		}
		wouldDeny := used+shadowUsed >= effectiveLimit
		nextShadow := shadowUsed + 1
		if wouldDeny {
			nextShadow = shadowUsed
		} else {
			state.Buckets[key] = &Bucket{
				GrantID:       req.GrantID,
				Role:          lease.Role,
				RoleEpoch:     lease.RoleEpoch,
				LeaseID:       lease.LeaseID,
				WindowMS:      WindowMS,
				WindowStartMS: windowStart,
				Limit:         effectiveLimit,
				Used:          used,
				Remaining:     effectiveLimit - used,
				ShadowUsed:    nextShadow,
				UpdatedAt:     nowISO,
			}
		}
		if wouldDeny {
			state.Counters.WouldDeny++
			incrementByCode(state, "E_RATE_LIMIT")
			auditDenial(state, nowISO, req, lease, "E_RATE_LIMIT", "grant_rate_limit_exceeded",
				clampRetryAfter(windowStart+WindowMS-nowMS), "would_reject")
		}
		state.UpdatedAt = nowISO
		if !options.DryRun {
			if saveErr := Save(localDir, state); saveErr != nil {
				return nil, saveErr
			}
		}
		summary := grantSummary("observe", req, options.DryRun)
		summary["role"] = lease.Role
		summary["role_epoch"] = lease.RoleEpoch
		summary["lease_id"] = lease.LeaseID
		summary["window_start_ms"] = windowStart
		summary["limit"] = effectiveLimit
		summary["used"] = used
		summary["shadow_used"] = nextShadow
		summary["remaining"] = maxInt64(0, effectiveLimit-used-nextShadow)
		summary["would_deny"] = wouldDeny
		return decision(true, "", "", false, 0, nowISO, summary), nil
	}

	if used >= effectiveLimit {
		retryAfter := clampRetryAfter(windowStart + WindowMS - nowMS)
		state.Counters.Rejected++
		incrementByCode(state, "E_RATE_LIMIT")
		auditDenial(state, nowISO, req, lease, "E_RATE_LIMIT", "grant_rate_limit_exceeded", retryAfter, "reject")
		state.UpdatedAt = nowISO
		if !options.DryRun {
			if saveErr := Save(localDir, state); saveErr != nil {
				return nil, saveErr
			}
		}
		summary := grantSummary("denied", req, options.DryRun)
		if bucket != nil {
			applyBucketToSummary(summary, bucket)
		}
		summary["limit"] = effectiveLimit
		summary["used"] = effectiveLimit
		summary["remaining"] = int64(0)
		return decision(false, "E_RATE_LIMIT", "grant_rate_limit_exceeded", true, retryAfter, nowISO, summary), nil
	}

	nextUsed := used + 1
	state.Buckets[key] = &Bucket{
		GrantID:       req.GrantID,
		Role:          lease.Role,
		RoleEpoch:     lease.RoleEpoch,
		LeaseID:       lease.LeaseID,
		WindowMS:      WindowMS,
		WindowStartMS: windowStart,
		Limit:         effectiveLimit,
		Used:          nextUsed,
		Remaining:     effectiveLimit - nextUsed,
		ShadowUsed:    int64(0),
		UpdatedAt:     nowISO,
	}
	if hasCurrentWindowBucket {
		state.Buckets[key].ShadowUsed = bucket.ShadowUsed
	}
	state.Counters.Accepted++
	state.UpdatedAt = nowISO
	if !options.DryRun {
		if saveErr := Save(localDir, state); saveErr != nil {
			return nil, saveErr
		}
	}
	summary := grantSummary("allowed", req, options.DryRun)
	applyBucketToSummary(summary, state.Buckets[key])
	summary["counted"] = !options.DryRun
	return decision(true, "", "", false, 0, nowISO, summary), nil
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// Init creates the grant-quota config/state. It refuses to clobber an existing
// state file, reuses an existing config unless an explicit config is supplied,
// and applies an optional mode override.
func Init(stateDir string, realm *string, now string, config *Config, mode string) (map[string]any, *Error) {
	if stateDir == "" {
		return nil, newError("E_PROTO", "invalid_state_dir", "grant quota state directory is required", false, nil)
	}
	at, _, err := normalizeNow(now)
	if err != nil {
		return nil, err
	}
	if _, statErr := os.Stat(path(stateDir)); statErr == nil {
		return nil, newError("E_POLICY", "grant_quota_exists", "grant quota store is already initialized", false, nil)
	}
	var normalized *Config
	wroteConfig := false
	if config != nil {
		if _, statErr := os.Stat(configPath(stateDir)); statErr == nil {
			return nil, newError("E_POLICY", "grant_quota_config_exists", "grant quota config is already initialized", false, nil)
		}
		normalized, err = NormalizeConfig(config)
		if err != nil {
			return nil, err
		}
		if mode != "" {
			normalized, err = withMode(normalized, mode)
			if err != nil {
				return nil, err
			}
		}
		if saveErr := SaveConfig(stateDir, normalized); saveErr != nil {
			return nil, saveErr
		}
		wroteConfig = true
	} else if _, statErr := os.Stat(configPath(stateDir)); statErr == nil {
		normalized, err = LoadConfig(stateDir)
		if err != nil {
			return nil, err
		}
		if mode != "" {
			normalized, err = withMode(normalized, mode)
			if err != nil {
				return nil, err
			}
			if saveErr := SaveConfig(stateDir, normalized); saveErr != nil {
				return nil, saveErr
			}
			wroteConfig = true
		}
	} else {
		if mode == "" {
			mode = "off"
		}
		normalized = defaultConfig(mode)
		if _, err := NormalizeConfig(normalized); err != nil {
			return nil, err
		}
		if saveErr := SaveConfig(stateDir, normalized); saveErr != nil {
			return nil, saveErr
		}
		wroteConfig = true
	}
	if normalized.Store.Kind == "shared" {
		manifest, initErr := initSharedStore(stateDir, normalized, realm, at)
		if initErr != nil {
			return nil, initErr
		}
		var defaultLimit any
		if normalized.DefaultLimit != nil {
			defaultLimit = *normalized.DefaultLimit
		}
		return map[string]any{
			"ok":             true,
			"op":             "grant.init",
			"realm":          realm,
			"mode":           normalized.Mode,
			"window_ms":      WindowMS,
			"absent":         normalized.Absent,
			"default_limit":  defaultLimit,
			"config_written": wroteConfig,
			"store":          "shared",
			"shard_count":    manifest.ShardCount,
			"probe_status":   "PASS",
			"probe_scope":    normalized.Shared.Deployment,
		}, nil
	}
	if normalized.Store.Kind == "partitioned" {
		manifest, initErr := initPartitionStore(stateDir, normalized, realm, at)
		if initErr != nil {
			return nil, initErr
		}
		var defaultLimit any
		if normalized.DefaultLimit != nil {
			defaultLimit = *normalized.DefaultLimit
		}
		return map[string]any{
			"ok":             true,
			"op":             "grant.init",
			"realm":          realm,
			"mode":           normalized.Mode,
			"window_ms":      WindowMS,
			"absent":         normalized.Absent,
			"default_limit":  defaultLimit,
			"config_written": wroteConfig,
			"store":          "partitioned",
			"broker_count":   manifest.BrokerCount,
			"broker_index":   manifest.BrokerIndex,
		}, nil
	}
	if saveErr := Save(stateDir, newState(realm, at)); saveErr != nil {
		return nil, saveErr
	}
	var defaultLimit any
	if normalized.DefaultLimit != nil {
		defaultLimit = *normalized.DefaultLimit
	}
	return map[string]any{
		"ok":             true,
		"op":             "grant.init",
		"realm":          realm,
		"mode":           normalized.Mode,
		"window_ms":      WindowMS,
		"absent":         normalized.Absent,
		"default_limit":  defaultLimit,
		"config_written": wroteConfig,
	}, nil
}

func withMode(config *Config, mode string) (*Config, *Error) {
	if !modeSet[mode] {
		return nil, invalidConfig("config.mode must be off, observe or enforce")
	}
	var store *StoreConfig
	var shared *SharedConfig
	var partition *PartitionConfig
	if config.Store != nil {
		store = &StoreConfig{Kind: config.Store.Kind}
	}
	if config.Shared != nil {
		copied := *config.Shared
		shared = &copied
	}
	if config.Partition != nil {
		copied := *config.Partition
		partition = &copied
	}
	return NormalizeConfig(&Config{
		Format:       ConfigFormat,
		Mode:         mode,
		WindowMS:     WindowMS,
		Absent:       config.Absent,
		DefaultLimit: config.DefaultLimit,
		Store:        store,
		Shared:       shared,
		Partition:    partition,
		Metrics:      &MetricsConfig{Enabled: config.Metrics.Enabled},
	})
}

func bucketMap(key string, bucket *Bucket) map[string]any {
	return map[string]any{
		"key":             key,
		"grant_id":        bucket.GrantID,
		"role":            bucket.Role,
		"role_epoch":      bucket.RoleEpoch,
		"lease_id":        bucket.LeaseID,
		"window_ms":       bucket.WindowMS,
		"window_start_ms": bucket.WindowStartMS,
		"limit":           bucket.Limit,
		"used":            bucket.Used,
		"remaining":       bucket.Remaining,
		"shadow_used":     bucket.ShadowUsed,
		"updated_at":      bucket.UpdatedAt,
	}
}

func summaryState(state *State) map[string]any {
	keys := make([]string, 0, len(state.Buckets))
	for key := range state.Buckets {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	buckets := make([]map[string]any, 0, len(keys))
	for _, key := range keys {
		buckets = append(buckets, bucketMap(key, state.Buckets[key]))
	}
	byCode := map[string]int64{}
	for code, count := range state.Counters.ByCode {
		byCode[code] = count
	}
	audit := state.Audit
	if len(audit) > 20 {
		audit = audit[len(audit)-20:]
	}
	return map[string]any{
		"format":     Format,
		"realm":      state.Realm,
		"updated_at": state.UpdatedAt,
		"buckets":    buckets,
		"counters": map[string]any{
			"accepted":       state.Counters.Accepted,
			"rejected":       state.Counters.Rejected,
			"would_deny":     state.Counters.WouldDeny,
			"unavailable":    state.Counters.Unavailable,
			"clock_rollback": state.Counters.ClockRollback,
			"by_code":        byCode,
		},
		"audit": audit,
	}
}

func configSummary(config *Config) map[string]any {
	var defaultLimit any
	if config.DefaultLimit != nil {
		defaultLimit = *config.DefaultLimit
	}
	storeKind := "local"
	if config.Store != nil {
		storeKind = config.Store.Kind
	}
	result := map[string]any{
		"format":        ConfigFormat,
		"mode":          config.Mode,
		"window_ms":     WindowMS,
		"absent":        config.Absent,
		"default_limit": defaultLimit,
		"store":         map[string]any{"kind": storeKind},
		"metrics":       map[string]any{"enabled": config.Metrics.Enabled != nil && *config.Metrics.Enabled},
	}
	if config.Shared != nil {
		result["shared"] = sharedConfigMap(config.Shared)
	}
	if config.Partition != nil {
		result["partition"] = partitionConfigMap(config.Partition)
	}
	return result
}

func sharedConfigMap(shared *SharedConfig) map[string]any {
	deployment := shared.Deployment
	if deployment == "" {
		deployment = "same-host"
	}
	return map[string]any{
		"deployment":      deployment,
		"shard_count":     shared.ShardCount,
		"lease_ttl_ms":    shared.LeaseTTLMS,
		"renew_ms":        shared.RenewMS,
		"reserve_block":   shared.ReserveBlock,
		"lock_timeout_ms": shared.LockTimeoutMS,
	}
}

// Report returns the bounded state plus config projection.
func Report(stateDir, now string) (map[string]any, *Error) {
	at, _, err := normalizeNow(now)
	if err != nil {
		return nil, err
	}
	config, err := LoadConfig(stateDir)
	if err != nil {
		return nil, err
	}
	if config.Store != nil && config.Store.Kind == "shared" {
		return reportShared(stateDir, config, at)
	}
	if config.Store != nil && config.Store.Kind == "partitioned" {
		manifest, manifestErr := loadPartitionManifest(stateDir, config)
		if manifestErr != nil {
			return nil, manifestErr
		}
		state, stateErr := Load(partitionDir(stateDir))
		if stateErr != nil {
			return nil, stateErr
		}
		var defaultLimit any
		if config.DefaultLimit != nil {
			defaultLimit = *config.DefaultLimit
		}
		result := summaryState(state)
		result["ok"] = true
		result["store"] = "partitioned"
		result["partition"] = partitionManifestMap(manifest)
		result["config"] = map[string]any{
			"mode":          config.Mode,
			"window_ms":     WindowMS,
			"absent":        config.Absent,
			"default_limit": defaultLimit,
			"store":         map[string]any{"kind": "partitioned"},
			"partition":     partitionConfigMap(config.Partition),
		}
		result["now"] = at
		return result, nil
	}
	state, err := Load(stateDir)
	if err != nil {
		return nil, err
	}
	var defaultLimit any
	if config.DefaultLimit != nil {
		defaultLimit = *config.DefaultLimit
	}
	result := summaryState(state)
	result["ok"] = true
	result["config"] = map[string]any{
		"mode":          config.Mode,
		"window_ms":     WindowMS,
		"absent":        config.Absent,
		"default_limit": defaultLimit,
		"store":         map[string]any{"kind": "local"},
	}
	result["now"] = at
	return result, nil
}

// Show returns the config plus the bounded state.
func Show(stateDir, now string) (map[string]any, *Error) {
	at, _, err := normalizeNow(now)
	if err != nil {
		return nil, err
	}
	config, err := LoadConfig(stateDir)
	if err != nil {
		return nil, err
	}
	if config.Store != nil && config.Store.Kind == "shared" {
		return showShared(stateDir, config, at)
	}
	if config.Store != nil && config.Store.Kind == "partitioned" {
		manifest, manifestErr := loadPartitionManifest(stateDir, config)
		if manifestErr != nil {
			return nil, manifestErr
		}
		state, stateErr := Load(partitionDir(stateDir))
		if stateErr != nil {
			return nil, stateErr
		}
		stateMap := summaryState(state)
		stateMap["store"] = "partitioned"
		return map[string]any{
			"ok":        true,
			"config":    configSummary(config),
			"state":     stateMap,
			"partition": partitionManifestMap(manifest),
			"now":       at,
		}, nil
	}
	state, err := Load(stateDir)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":     true,
		"config": configSummary(config),
		"state":  summaryState(state),
		"now":    at,
	}, nil
}

// Verify validates config and state and returns a summary.
func Verify(stateDir string) (map[string]any, *Error) {
	config, err := LoadConfig(stateDir)
	if err != nil {
		return nil, err
	}
	if config.Store != nil && config.Store.Kind == "shared" {
		return verifyShared(stateDir, config)
	}
	if config.Store != nil && config.Store.Kind == "partitioned" {
		manifest, manifestErr := loadPartitionManifest(stateDir, config)
		if manifestErr != nil {
			return nil, manifestErr
		}
		state, stateErr := Load(partitionDir(stateDir))
		if stateErr != nil {
			return nil, stateErr
		}
		return map[string]any{
			"ok":           true,
			"valid":        true,
			"store":        "partitioned",
			"mode":         config.Mode,
			"window_ms":    WindowMS,
			"absent":       config.Absent,
			"realm":        manifest.Realm,
			"broker_count": manifest.BrokerCount,
			"broker_index": manifest.BrokerIndex,
			"buckets":      len(state.Buckets),
			"audit":        len(state.Audit),
		}, nil
	}
	state, err := Load(stateDir)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":        true,
		"valid":     true,
		"mode":      config.Mode,
		"window_ms": WindowMS,
		"absent":    config.Absent,
		"realm":     state.Realm,
		"buckets":   len(state.Buckets),
		"audit":     len(state.Audit),
	}, nil
}
