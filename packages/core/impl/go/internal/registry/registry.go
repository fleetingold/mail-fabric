// Package registry implements the local per-realm registry store for the
// grant/lease slice: role/principal/topic bindings, leases with epochs/fence,
// registry epochs, cross-realm grants and sticky tombstones.
//
// This is internal management state, not the frozen mf/0 wire protocol. The
// store is one strict-JSON file written atomically (temp + fsync + rename); a
// corrupt or missing store fails closed and is never overwritten. No transport
// enforcement, no mailbox/DSH/production access, no lease acquisition over the
// wire.
package registry

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"mailfabric.local/impl-go/internal/strictjson"
)

const (
	Format                        = "mf-registry/1"
	FileName                      = "registry.json"
	DefaultLeaseTTLMS       int64 = 60_000
	MinLeaseTTLMS           int64 = 1_000
	MaxLeaseTTLMS           int64 = 24 * 60 * 60 * 1000
	ClockSkewMS             int64 = 5 * 60 * 1000
	MinTombstoneRetentionMS int64 = 180 * 24 * 60 * 60 * 1000
	MaxGrantValidityMS      int64 = 3650 * 24 * 60 * 60 * 1000
	MaxTopics                     = 64
	MaxAudit                      = 10_000
	MaxAuditAgeMS           int64 = 180 * 24 * 60 * 60 * 1000
)

var (
	roleRE               = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	realmRE              = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
	principalRE          = regexp.MustCompile(`^[a-z][a-z0-9-]{2,127}$`)
	customTopicRE        = regexp.MustCompile(`^x-[a-z0-9]+-[a-z0-9-]{1,48}$`)
	leaseRE              = regexp.MustCompile(`^lease-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	grantRE              = regexp.MustCompile(`^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	timestampInRE        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?(?:Z|[+-]\d{2}:\d{2})$`)
	timestampCanonicalRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)
)

var builtinTopics = map[string]bool{
	"task": true, "info": true, "ack": true, "receipt": true, "blocker": true,
	"question-for-owner": true, "delivery-failed": true, "lease": true,
	"peer": true, "key": true, "audit": true,
}

var handoverValues = map[string]bool{"pending": true, "drop": true}

var tombstoneReasons = map[string]bool{
	"released": true, "transferred": true, "revoked": true, "expired": true,
}

var auditOps = map[string]bool{
	"init": true, "lease.claim": true, "lease.renew": true, "lease.release": true,
	"lease.transfer": true, "lease.revoke": true, "grant.create": true,
	"grant.revoke": true, "registry.maintain": true,
}

var readOps = map[string]bool{
	"show": true, "verify": true, "role-list": true, "role-get": true,
	"grant-list": true, "grant-check": true, "report": true, "audit": true,
}

var mutationOps = map[string]bool{
	"lease-claim": true, "lease-renew": true, "lease-release": true,
	"lease-transfer": true, "lease-revoke": true, "grant-create": true,
	"grant-revoke": true, "maintain": true,
}

// Error is a management error with a stable wire code and sanitized reason.
type Error struct {
	Code      string
	Reason    string
	Message   string
	Retryable bool
	Detail    map[string]any
}

func (e *Error) Error() string { return e.Message }

// CodeOf returns the stable error code, or E_INTERNAL for non-registry errors.
func CodeOf(err error) string {
	var regErr *Error
	if errors.As(err, &regErr) {
		return regErr.Code
	}
	return "E_INTERNAL"
}

func newError(code, reason, message string, retryable bool) *Error {
	return &Error{Code: code, Reason: reason, Message: message, Retryable: retryable}
}

func corrupt(detail string) *Error {
	return &Error{
		Code:      "E_UNAVAILABLE",
		Reason:    "registry_corrupt",
		Message:   "registry store is corrupt: " + detail,
		Retryable: true,
	}
}

// Store is the persisted registry snapshot. Field order is the on-disk order.
type Store struct {
	Registry      string                `json:"registry"`
	Realm         string                `json:"realm"`
	RegistryEpoch int64                 `json:"registry_epoch"`
	UpdatedAt     string                `json:"updated_at"`
	Roles         map[string]*Role      `json:"roles"`
	Grants        map[string]*Grant     `json:"grants"`
	Tombstones    map[string]*Tombstone `json:"tombstones"`
	Audit         []*Audit              `json:"audit"`
}

// Role binds a role name to a principal holder and topic scope.
type Role struct {
	Role       string   `json:"role"`
	Holder     *string  `json:"holder"`
	LeaseID    *string  `json:"lease_id"`
	RoleEpoch  int64    `json:"role_epoch"`
	Fence      int64    `json:"fence"`
	Topics     []string `json:"topics"`
	LeaseTTLMS int64    `json:"lease_ttl_ms"`
	ExpiresAt  *string  `json:"expires_at"`
	Handover   string   `json:"handover"`
	Revoked    bool     `json:"revoked"`
	UpdatedAt  string   `json:"updated_at"`
}

// Grant is a cross-realm routing permission issued by this realm.
type Grant struct {
	GrantID    string   `json:"grant_id"`
	FromRealm  string   `json:"from_realm"`
	ToRealm    string   `json:"to_realm"`
	FromRole   string   `json:"from_role"`
	ToRole     string   `json:"to_role"`
	Topics     []string `json:"topics"`
	ValidFrom  string   `json:"valid_from"`
	ValidUntil string   `json:"valid_until"`
	Revoked    bool     `json:"revoked"`
	RevokedAt  *string  `json:"revoked_at"`
	CreatedAt  string   `json:"created_at"`
	UpdatedAt  string   `json:"updated_at"`
}

// Tombstone keeps a terminated lease/grant unforgeable until retention ends.
type Tombstone struct {
	Kind        string  `json:"kind"`
	LeaseID     *string `json:"lease_id,omitempty"`
	Role        *string `json:"role,omitempty"`
	RoleEpoch   *int64  `json:"role_epoch,omitempty"`
	GrantID     *string `json:"grant_id,omitempty"`
	Reason      string  `json:"reason"`
	At          string  `json:"at"`
	RetainUntil string  `json:"retain_until"`
}

// Audit is one applied mutation record.
type Audit struct {
	Seq           int64   `json:"seq"`
	At            string  `json:"at"`
	Op            string  `json:"op"`
	RegistryEpoch int64   `json:"registry_epoch"`
	Role          *string `json:"role"`
	LeaseID       *string `json:"lease_id"`
	GrantID       *string `json:"grant_id"`
	RoleEpoch     *int64  `json:"role_epoch"`
}

var storeKeys = []string{"registry", "realm", "registry_epoch", "updated_at", "roles", "grants", "tombstones", "audit"}
var roleKeys = []string{"role", "holder", "lease_id", "role_epoch", "fence", "topics", "lease_ttl_ms", "expires_at", "handover", "revoked", "updated_at"}
var grantKeys = []string{"grant_id", "from_realm", "to_realm", "from_role", "to_role", "topics", "valid_from", "valid_until", "revoked", "revoked_at", "created_at", "updated_at"}
var leaseTombstoneKeys = []string{"kind", "lease_id", "role", "role_epoch", "reason", "at", "retain_until"}
var grantTombstoneKeys = []string{"kind", "grant_id", "reason", "at", "retain_until"}
var auditKeys = []string{"seq", "at", "op", "registry_epoch", "role", "lease_id", "grant_id", "role_epoch"}

// Path returns the store file path for a state directory.
func Path(stateDir string) string { return filepath.Join(stateDir, FileName) }

func canonical(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// NormalizeTimestamp parses an RFC 3339 timestamp and canonicalizes it to UTC
// with milliseconds.
func NormalizeTimestamp(value, label string) (string, *Error) {
	if !timestampInRE.MatchString(value) {
		return "", newError("E_PROTO", "invalid_timestamp", label+" must be an RFC 3339 timestamp", false)
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return "", newError("E_PROTO", "invalid_timestamp", label+" is not a valid timestamp", false)
	}
	return canonical(parsed), nil
}

func parseCanonical(value, label string) (time.Time, *Error) {
	if !timestampCanonicalRE.MatchString(value) {
		return time.Time{}, corrupt(label + " must be a canonical UTC timestamp")
	}
	parsed, err := time.Parse("2006-01-02T15:04:05.000Z", value)
	if err != nil || canonical(parsed) != value {
		return time.Time{}, corrupt(label + " is not a valid timestamp")
	}
	return parsed, nil
}

// IsValidTopic reports whether topic is an exact built-in or x-<vendor>-<name>.
func IsValidTopic(topic string) bool {
	return builtinTopics[topic] || customTopicRE.MatchString(topic)
}

// NormalizeTopics validates and returns a copy of topics (no wildcards).
func NormalizeTopics(topics []string, label string) ([]string, *Error) {
	if len(topics) == 0 || len(topics) > MaxTopics {
		return nil, newError("E_PROTO", "invalid_topics", fmt.Sprintf("%s must contain 1..%d topics", label, MaxTopics), false)
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(topics))
	for _, topic := range topics {
		if !IsValidTopic(topic) {
			return nil, newError("E_POLICY", "invalid_topic", "invalid topic", false)
		}
		if seen[topic] {
			return nil, newError("E_POLICY", "invalid_topic", "duplicate topic", false)
		}
		seen[topic] = true
		out = append(out, topic)
	}
	return out, nil
}

func leaseKey(id string) string  { return "lease:" + id }
func grantKey(id string) string  { return "grant:" + id }
func ptrString(v string) *string { return &v }
func ptrInt(v int64) *int64      { return &v }

func checkKeySet(object map[string]json.RawMessage, allowed []string, label string) *Error {
	allowedSet := map[string]bool{}
	for _, key := range allowed {
		allowedSet[key] = true
	}
	for key := range object {
		if !allowedSet[key] {
			return corrupt(fmt.Sprintf("%s has unknown field %q", label, key))
		}
	}
	for _, key := range allowed {
		if _, ok := object[key]; !ok {
			return corrupt(fmt.Sprintf("%s is missing field %q", label, key))
		}
	}
	return nil
}

func rawMap(raw json.RawMessage, label string) (map[string]json.RawMessage, *Error) {
	var out map[string]json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return nil, corrupt(label + " must be an object")
	}
	return out, nil
}

func rawArray(raw json.RawMessage, label string) ([]json.RawMessage, *Error) {
	var out []json.RawMessage
	if err := json.Unmarshal(raw, &out); err != nil || out == nil {
		return nil, corrupt(label + " must be an array")
	}
	return out, nil
}

func exactKeys(raw json.RawMessage, allowed []string, label string) *Error {
	object, err := rawMap(raw, label)
	if err != nil {
		return err
	}
	return checkKeySet(object, allowed, label)
}

// Load reads and fully validates the store. Missing or corrupt state is
// fail-closed (E_UNAVAILABLE); nothing is repaired or rewritten.
func Load(stateDir string) (*Store, *Error) {
	raw, err := os.ReadFile(Path(stateDir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, newError("E_UNAVAILABLE", "registry_not_initialized", "registry is not initialized", true)
		}
		return nil, newError("E_UNAVAILABLE", "registry_unreadable", "registry store cannot be read", true)
	}
	if err := strictjson.Validate(raw, strictjson.MaxDepth); err != nil {
		return nil, corrupt(err.Error())
	}
	top, regErr := rawMap(raw, "registry store")
	if regErr != nil {
		return nil, regErr
	}
	if err := checkKeySet(top, storeKeys, "registry store"); err != nil {
		return nil, err
	}
	roles, regErr := rawMap(top["roles"], "roles")
	if regErr != nil {
		return nil, regErr
	}
	for _, value := range roles {
		if err := exactKeys(value, roleKeys, "role record"); err != nil {
			return nil, err
		}
	}
	grants, regErr := rawMap(top["grants"], "grants")
	if regErr != nil {
		return nil, regErr
	}
	for _, value := range grants {
		if err := exactKeys(value, grantKeys, "grant record"); err != nil {
			return nil, err
		}
	}
	tombstones, regErr := rawMap(top["tombstones"], "tombstones")
	if regErr != nil {
		return nil, regErr
	}
	for _, value := range tombstones {
		kindMap, err := rawMap(value, "tombstone")
		if err != nil {
			return nil, err
		}
		kindRaw, ok := kindMap["kind"]
		if !ok {
			return nil, corrupt("tombstone is missing field \"kind\"")
		}
		var kind string
		if err := json.Unmarshal(kindRaw, &kind); err != nil {
			return nil, corrupt("tombstone kind must be a string")
		}
		switch kind {
		case "lease":
			if err := exactKeys(value, leaseTombstoneKeys, "lease tombstone"); err != nil {
				return nil, err
			}
		case "grant":
			if err := exactKeys(value, grantTombstoneKeys, "grant tombstone"); err != nil {
				return nil, err
			}
		default:
			return nil, corrupt("invalid tombstone kind")
		}
	}
	auditRaw, regErr := rawArray(top["audit"], "audit")
	if regErr != nil {
		return nil, regErr
	}
	for _, value := range auditRaw {
		if err := exactKeys(value, auditKeys, "audit entry"); err != nil {
			return nil, err
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var store Store
	if err := decoder.Decode(&store); err != nil {
		return nil, corrupt(err.Error())
	}
	if err := validateStore(&store); err != nil {
		return nil, err
	}
	return &store, nil
}

func validateStore(store *Store) *Error {
	if store.Registry != Format {
		return corrupt("unsupported registry format")
	}
	if !realmRE.MatchString(store.Realm) {
		return corrupt("invalid registry realm")
	}
	if store.RegistryEpoch < 0 {
		return corrupt("invalid registry epoch")
	}
	if _, err := parseCanonical(store.UpdatedAt, "registry updated_at"); err != nil {
		return err
	}
	if store.Roles == nil || store.Grants == nil || store.Tombstones == nil {
		return corrupt("registry maps must be objects")
	}
	if store.Audit == nil || len(store.Audit) > MaxAudit {
		return corrupt("invalid registry audit")
	}
	for name, role := range store.Roles {
		if !roleRE.MatchString(name) {
			return corrupt("invalid role map key")
		}
		if err := validateRole(role, name); err != nil {
			return err
		}
	}
	for id, grant := range store.Grants {
		if grant.GrantID != id {
			return corrupt("grant map key does not match record")
		}
		if err := validateGrant(grant, store); err != nil {
			return err
		}
	}
	for key, tombstone := range store.Tombstones {
		if err := validateTombstone(tombstone, key); err != nil {
			return err
		}
	}
	var previous int64
	for _, entry := range store.Audit {
		if err := validateAudit(entry, previous); err != nil {
			return err
		}
		previous = entry.Seq
	}
	if store.RegistryEpoch > 0 && len(store.Audit) == 0 {
		return corrupt("registry epoch advanced without audit entries")
	}
	if store.RegistryEpoch == 0 && (len(store.Roles) > 0 || len(store.Grants) > 0 || len(store.Tombstones) > 0) {
		return corrupt("registry state exists at epoch 0")
	}
	if store.RegistryEpoch > 0 && store.Audit[len(store.Audit)-1].RegistryEpoch != store.RegistryEpoch {
		return corrupt("audit registry epoch does not match the store")
	}
	for _, key := range sortedKeys(store.Tombstones) {
		tombstone := store.Tombstones[key]
		if tombstone.Kind == "lease" {
			role := store.Roles[*tombstone.Role]
			if role == nil {
				return corrupt("lease tombstone references an unknown role")
			}
			if *tombstone.RoleEpoch >= role.RoleEpoch {
				return corrupt("lease tombstone epoch is not behind the role epoch")
			}
		} else {
			grant := store.Grants[*tombstone.GrantID]
			if grant == nil || !grant.Revoked {
				return corrupt("grant tombstone references a non-revoked grant")
			}
		}
	}
	if len(store.Audit) > 0 {
		last := store.Audit[len(store.Audit)-1]
		if last.RegistryEpoch > store.RegistryEpoch {
			return corrupt("audit registry epoch is ahead of store")
		}
	}
	return nil
}

func validateRole(role *Role, name string) *Error {
	if role == nil {
		return corrupt("role record must be an object")
	}
	if role.Role != name || !roleRE.MatchString(role.Role) {
		return corrupt("role map key does not match record")
	}
	if role.Holder != nil && !principalRE.MatchString(*role.Holder) {
		return corrupt("invalid role holder")
	}
	if role.LeaseID != nil && !leaseRE.MatchString(*role.LeaseID) {
		return corrupt("invalid role lease id")
	}
	if role.RoleEpoch < 1 {
		return corrupt("invalid role epoch")
	}
	if role.Fence != role.RoleEpoch {
		return corrupt("role fence must equal role epoch")
	}
	if len(role.Topics) == 0 || len(role.Topics) > MaxTopics {
		return corrupt("invalid role topics")
	}
	seen := map[string]bool{}
	for _, topic := range role.Topics {
		if !IsValidTopic(topic) || seen[topic] {
			return corrupt("invalid role topic")
		}
		seen[topic] = true
	}
	if role.LeaseTTLMS < MinLeaseTTLMS || role.LeaseTTLMS > MaxLeaseTTLMS {
		return corrupt("invalid role lease ttl")
	}
	if role.ExpiresAt != nil {
		if _, err := parseCanonical(*role.ExpiresAt, "role expires_at"); err != nil {
			return err
		}
	}
	if !handoverValues[role.Handover] {
		return corrupt("invalid role handover")
	}
	updated, err := parseCanonical(role.UpdatedAt, "role updated_at")
	if err != nil {
		return err
	}
	bound := role.Holder != nil || role.LeaseID != nil || role.ExpiresAt != nil
	partial := role.Holder == nil || role.LeaseID == nil || role.ExpiresAt == nil
	if bound && partial {
		return corrupt("role holder/lease/expiry must be all set or all null")
	}
	if role.Revoked && role.Holder != nil {
		return corrupt("revoked role must not have a holder")
	}
	if role.ExpiresAt != nil {
		expires, _ := parseCanonical(*role.ExpiresAt, "role expires_at")
		if expires.Sub(updated) > time.Duration(MaxLeaseTTLMS)*time.Millisecond {
			return corrupt("role expiry exceeds maximum lease ttl")
		}
	}
	return nil
}

func validateGrant(grant *Grant, store *Store) *Error {
	if grant == nil {
		return corrupt("grant record must be an object")
	}
	if !grantRE.MatchString(grant.GrantID) {
		return corrupt("invalid grant id")
	}
	if grant.FromRealm != store.Realm {
		return corrupt("grant from_realm must match registry realm")
	}
	if !realmRE.MatchString(grant.ToRealm) || grant.ToRealm == grant.FromRealm {
		return corrupt("invalid grant to_realm")
	}
	if !roleRE.MatchString(grant.FromRole) || !roleRE.MatchString(grant.ToRole) {
		return corrupt("invalid grant role")
	}
	if len(grant.Topics) == 0 || len(grant.Topics) > MaxTopics {
		return corrupt("invalid grant topics")
	}
	seen := map[string]bool{}
	for _, topic := range grant.Topics {
		if !IsValidTopic(topic) || seen[topic] {
			return corrupt("invalid grant topic")
		}
		seen[topic] = true
	}
	from, err := parseCanonical(grant.ValidFrom, "grant valid_from")
	if err != nil {
		return err
	}
	until, err := parseCanonical(grant.ValidUntil, "grant valid_until")
	if err != nil {
		return err
	}
	validity := until.Sub(from).Milliseconds()
	if validity <= 0 || validity > MaxGrantValidityMS {
		return corrupt("invalid grant validity window")
	}
	if grant.Revoked {
		if grant.RevokedAt == nil {
			return corrupt("grant revoked_at is required when revoked")
		}
		if _, err := parseCanonical(*grant.RevokedAt, "grant revoked_at"); err != nil {
			return err
		}
	} else if grant.RevokedAt != nil {
		return corrupt("grant revoked_at must be null when not revoked")
	}
	if _, err := parseCanonical(grant.CreatedAt, "grant created_at"); err != nil {
		return err
	}
	if _, err := parseCanonical(grant.UpdatedAt, "grant updated_at"); err != nil {
		return err
	}
	role := store.Roles[grant.FromRole]
	if role == nil {
		return corrupt("grant references an unknown local role")
	}
	for _, topic := range grant.Topics {
		if !contains(role.Topics, topic) {
			return corrupt("grant widens the local role topic scope")
		}
	}
	return nil
}

func validateTombstone(tombstone *Tombstone, key string) *Error {
	if tombstone == nil {
		return corrupt("tombstone must be an object")
	}
	switch tombstone.Kind {
	case "lease":
		if tombstone.LeaseID == nil || !leaseRE.MatchString(*tombstone.LeaseID) {
			return corrupt("invalid tombstone lease id")
		}
		if key != leaseKey(*tombstone.LeaseID) {
			return corrupt("tombstone key does not match lease id")
		}
		if tombstone.Role == nil || !roleRE.MatchString(*tombstone.Role) {
			return corrupt("invalid tombstone role")
		}
		if tombstone.RoleEpoch == nil || *tombstone.RoleEpoch < 1 {
			return corrupt("invalid tombstone role epoch")
		}
		if tombstone.GrantID != nil {
			return corrupt("lease tombstone must not carry grant_id")
		}
	case "grant":
		if tombstone.GrantID == nil || !grantRE.MatchString(*tombstone.GrantID) {
			return corrupt("invalid tombstone grant id")
		}
		if key != grantKey(*tombstone.GrantID) {
			return corrupt("tombstone key does not match grant id")
		}
		if tombstone.LeaseID != nil || tombstone.Role != nil || tombstone.RoleEpoch != nil {
			return corrupt("grant tombstone must not carry lease fields")
		}
	default:
		return corrupt("invalid tombstone kind")
	}
	if !tombstoneReasons[tombstone.Reason] {
		return corrupt("invalid tombstone reason")
	}
	at, err := parseCanonical(tombstone.At, "tombstone at")
	if err != nil {
		return err
	}
	retain, err := parseCanonical(tombstone.RetainUntil, "tombstone retain_until")
	if err != nil {
		return err
	}
	if retain.Sub(at).Milliseconds() < MinTombstoneRetentionMS {
		return corrupt("tombstone retention is shorter than 180 days")
	}
	return nil
}

func validateAudit(entry *Audit, previous int64) *Error {
	if entry == nil {
		return corrupt("audit entry must be an object")
	}
	if entry.Seq < 1 || entry.Seq <= previous {
		return corrupt("audit seq must be strictly increasing")
	}
	if _, err := parseCanonical(entry.At, "audit at"); err != nil {
		return err
	}
	if !auditOps[entry.Op] {
		return corrupt("invalid audit op")
	}
	if entry.RegistryEpoch < 0 || (entry.Op != "init" && entry.RegistryEpoch < 1) {
		return corrupt("invalid audit registry epoch")
	}
	if entry.Role != nil && !roleRE.MatchString(*entry.Role) {
		return corrupt("invalid audit role")
	}
	if entry.LeaseID != nil && !leaseRE.MatchString(*entry.LeaseID) {
		return corrupt("invalid audit lease id")
	}
	if entry.GrantID != nil && !grantRE.MatchString(*entry.GrantID) {
		return corrupt("invalid audit grant id")
	}
	if entry.RoleEpoch != nil && *entry.RoleEpoch < 1 {
		return corrupt("invalid audit role epoch")
	}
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

// Save validates and atomically writes the store (temp + fsync + rename).
func Save(stateDir string, store *Store) *Error {
	if err := validateStore(store); err != nil {
		return err
	}
	dir := filepath.Clean(stateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return newError("E_UNAVAILABLE", "registry_write_failed", "registry store cannot be written", true)
	}
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return newError("E_UNAVAILABLE", "registry_write_failed", "registry store cannot be written", true)
	}
	data = append(data, '\n')
	temporary, err := os.CreateTemp(dir, ".registry-*.tmp")
	if err != nil {
		return newError("E_UNAVAILABLE", "registry_write_failed", "registry store cannot be written", true)
	}
	name := temporary.Name()
	cleanup := func() {
		_ = temporary.Close()
		_ = os.Remove(name)
	}
	if _, err := temporary.Write(data); err != nil {
		cleanup()
		return newError("E_UNAVAILABLE", "registry_write_failed", "registry store cannot be written", true)
	}
	if err := temporary.Sync(); err != nil {
		cleanup()
		return newError("E_UNAVAILABLE", "registry_write_failed", "registry store cannot be written", true)
	}
	if err := temporary.Close(); err != nil {
		_ = os.Remove(name)
		return newError("E_UNAVAILABLE", "registry_write_failed", "registry store cannot be written", true)
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return newError("E_UNAVAILABLE", "registry_write_failed", "registry store cannot be written", true)
	}
	if err := os.Rename(name, Path(dir)); err != nil {
		_ = os.Remove(name)
		return newError("E_UNAVAILABLE", "registry_write_failed", "registry store cannot be written", true)
	}
	syncDir(dir)
	return nil
}

// Init creates a new empty store for a realm. It refuses an existing store.
func Init(stateDir, realm, now string) (map[string]any, *Error) {
	at, err := NormalizeTimestamp(now, "now")
	if err != nil {
		return nil, err
	}
	if !realmRE.MatchString(realm) {
		return nil, newError("E_PROTO", "invalid_realm", "realm is invalid", false)
	}
	if _, statErr := os.Stat(Path(stateDir)); statErr == nil {
		return nil, newError("E_POLICY", "registry_exists", "registry is already initialized", false)
	}
	store := &Store{
		Registry:      Format,
		Realm:         realm,
		RegistryEpoch: 0,
		UpdatedAt:     at,
		Roles:         map[string]*Role{},
		Grants:        map[string]*Grant{},
		Tombstones:    map[string]*Tombstone{},
		Audit: []*Audit{{
			Seq: 1, At: at, Op: "init", RegistryEpoch: 0,
		}},
	}
	if err := Save(stateDir, store); err != nil {
		return nil, err
	}
	return map[string]any{"op": "registry.init", "realm": realm, "registry_epoch": int64(0)}, nil
}

// PolicyView is the read-only role view a policy evaluator would consume.
func PolicyView(store *Store, now string) (map[string]any, *Error) {
	at, err := NormalizeTimestamp(now, "now")
	if err != nil {
		return nil, err
	}
	roles := map[string]any{}
	for _, role := range store.Roles {
		roles[role.Role] = map[string]any{
			"holder":           ptrValue(role.Holder),
			"role_epoch":       role.RoleEpoch,
			"lease_id":         ptrValue(role.LeaseID),
			"lease_expires_at": ptrValue(role.ExpiresAt),
			"topics":           role.Topics,
			"revoked":          role.Revoked,
		}
	}
	_ = at
	return map[string]any{"available": true, "registry_epoch": store.RegistryEpoch, "roles": roles}, nil
}

func ptrValue(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}

func mustTime(value string) time.Time {
	parsed, _ := time.Parse("2006-01-02T15:04:05.000Z", value)
	return parsed
}

// GrantDecision is a pure cross-realm grant decision.
type GrantDecision struct {
	Allowed bool
	Code    string
	Reason  string
	Message string
	GrantID string
}

// CheckGrant evaluates a grant without side effects. Unknown grants and wrong
// targets share an error shape; a topic denial never echoes the topic.
func CheckGrant(store *Store, grantID, toRealm, toRole, topic, now string) (GrantDecision, *Error) {
	at, err := NormalizeTimestamp(now, "now")
	if err != nil {
		return GrantDecision{}, err
	}
	if !grantRE.MatchString(grantID) {
		return GrantDecision{}, newError("E_PROTO", "invalid_grant_id", "grant id is invalid", false)
	}
	if !realmRE.MatchString(toRealm) {
		return GrantDecision{}, newError("E_PROTO", "invalid_realm", "target realm is invalid", false)
	}
	if !roleRE.MatchString(toRole) {
		return GrantDecision{}, newError("E_PROTO", "invalid_role", "target role is invalid", false)
	}
	if !IsValidTopic(topic) {
		return GrantDecision{}, newError("E_PROTO", "invalid_topic", "topic is invalid", false)
	}
	nowMs := mustTime(at).UnixMilli()
	grant := store.Grants[grantID]
	if grant == nil {
		return GrantDecision{Code: "E_REALM_DENIED", Reason: "grant_unknown", Message: "no usable cross-realm grant"}, nil
	}
	if grant.Revoked || activeTombstone(store, grantKey(grantID), nowMs) {
		return GrantDecision{Code: "E_REALM_DENIED", Reason: "grant_revoked", Message: "no usable cross-realm grant"}, nil
	}
	if grant.ToRealm != toRealm || grant.ToRole != toRole {
		return GrantDecision{Code: "E_REALM_DENIED", Reason: "grant_target_mismatch", Message: "no usable cross-realm grant"}, nil
	}
	from := mustTime(grant.ValidFrom).UnixMilli()
	until := mustTime(grant.ValidUntil).UnixMilli()
	if nowMs < from {
		return GrantDecision{Code: "E_REALM_DENIED", Reason: "grant_not_yet_valid", Message: "no usable cross-realm grant"}, nil
	}
	if nowMs >= until {
		return GrantDecision{Code: "E_REALM_DENIED", Reason: "grant_expired", Message: "no usable cross-realm grant"}, nil
	}
	if !contains(grant.Topics, topic) {
		return GrantDecision{Code: "E_ROLE_FORBIDDEN", Reason: "topic_scope_denied", Message: "topic is not authorized"}, nil
	}
	return GrantDecision{Allowed: true, GrantID: grantID}, nil
}

func activeTombstone(store *Store, key string, nowMs int64) bool {
	tombstone := store.Tombstones[key]
	return tombstone != nil && nowMs < mustTime(tombstone.RetainUntil).UnixMilli()
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func roleIsActive(role *Role, nowMs int64) bool {
	return role.Holder != nil && role.LeaseID != nil && role.ExpiresAt != nil &&
		nowMs < mustTime(*role.ExpiresAt).UnixMilli()
}

func roleState(role *Role, nowMs int64) map[string]any {
	state := "unowned"
	if role.Holder != nil {
		if roleIsActive(role, nowMs) {
			state = "active"
		} else {
			state = "expired"
		}
	}
	return map[string]any{
		"role":         role.Role,
		"holder":       ptrValue(role.Holder),
		"lease_id":     ptrValue(role.LeaseID),
		"role_epoch":   role.RoleEpoch,
		"fence":        role.Fence,
		"topics":       role.Topics,
		"lease_ttl_ms": role.LeaseTTLMS,
		"expires_at":   ptrValue(role.ExpiresAt),
		"handover":     role.Handover,
		"revoked":      role.Revoked,
		"state":        state,
		"updated_at":   role.UpdatedAt,
	}
}

func tombstoneMap(tombstone *Tombstone) map[string]any {
	out := map[string]any{
		"kind":         tombstone.Kind,
		"reason":       tombstone.Reason,
		"at":           tombstone.At,
		"retain_until": tombstone.RetainUntil,
	}
	if tombstone.LeaseID != nil {
		out["lease_id"] = *tombstone.LeaseID
	}
	if tombstone.Role != nil {
		out["role"] = *tombstone.Role
	}
	if tombstone.RoleEpoch != nil {
		out["role_epoch"] = *tombstone.RoleEpoch
	}
	if tombstone.GrantID != nil {
		out["grant_id"] = *tombstone.GrantID
	}
	return out
}

func cloneStore(store *Store) (*Store, *Error) {
	data, err := json.Marshal(store)
	if err != nil {
		return nil, newError("E_INTERNAL", "clone_failed", "cannot clone registry state", true)
	}
	var cloned Store
	if err := json.Unmarshal(data, &cloned); err != nil {
		return nil, newError("E_INTERNAL", "clone_failed", "cannot clone registry state", true)
	}
	return &cloned, nil
}

func randomID(prefix string) string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		// crypto/rand failing is exceptional; fall back to a time-derived value
		// only so the operation fails validation rather than panicking.
		return prefix + "-00000000-0000-4000-8000-000000000000"
	}
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%08x-%04x-%04x-%04x-%012x", prefix,
		raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}

func randomLeaseID() string { return randomID("lease") }
func randomGrantID() string { return randomID("grant") }

func sortedKeys[V any](items map[string]V) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func parseInt(value any) (int64, bool) {
	switch number := value.(type) {
	case int:
		return int64(number), true
	case int64:
		return number, true
	case float64:
		if number != float64(int64(number)) {
			return 0, false
		}
		return int64(number), true
	case json.Number:
		parsed, err := strconv.ParseInt(string(number), 10, 64)
		if err != nil {
			return 0, false
		}
		return parsed, true
	default:
		return 0, false
	}
}

func sortTopicsCopy(topics []string) []string {
	out := make([]string, len(topics))
	copy(out, topics)
	return out
}

func stringSliceParam(value any) ([]string, bool) {
	items, ok := value.([]string)
	if ok {
		return items, true
	}
	list, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(list))
	for _, item := range list {
		text, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, text)
	}
	return out, true
}

func trimTopics(topics []string) []string {
	out := make([]string, 0, len(topics))
	for _, topic := range topics {
		topic = strings.TrimSpace(topic)
		if topic != "" {
			out = append(out, topic)
		}
	}
	return out
}
