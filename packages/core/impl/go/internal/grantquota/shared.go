// Shape B (same-host shared shards) for the Go grant quota layer.
//
// Layout (docs/quota-distributed-design-20261213.md §5):
//
//	<grant-state-dir>/shared/manifest.json   mf-grant-quota-shared/1
//	<grant-state-dir>/shared/shard-NN.json   mf-grant-quota-shard/1
//	<grant-state-dir>/shared/shard-NN.lock   O_CREATE|O_EXCL token lock
//	<grant-state-dir>/shared/shard-NN.lease  mf-grant-quota-lease/1
//
// The shard checkpoint is the durable authority: a unit is subtracted from
// `remaining` (under the shard lock and a live fenced lease) before the caller
// may spend it. A process reserves a block, spends it locally, and can only
// ever spend units that were already deducted. Expired leases leave unspent
// units as bounded waste, never overshoot. Shape C (multi-host) and Shape D
// (static partitions) are deliberately not implemented.
package grantquota

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	SharedFormat  = "mf-grant-quota-shared/1"
	ShardFormat   = "mf-grant-quota-shard/1"
	LeaseFormat   = "mf-grant-quota-lease/1"
	SharedDirName = "shared"

	reservationRing = 64
	maxShards       = 256
	maxReserveBlock = 256
)

var (
	brokerRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$`)
	bootRE   = regexp.MustCompile(`^[A-Za-z0-9-]{8,64}$`)
)

// Manifest is mf-grant-quota-shared/1.
type Manifest struct {
	Format     string  `json:"format"`
	ShardCount int     `json:"shard_count"`
	WindowMS   int64   `json:"window_ms"`
	Realm      *string `json:"realm"`
	CreatedAt  string  `json:"created_at"`
	UpdatedAt  string  `json:"updated_at"`
}

// SharedBucket is one durable per-grant counter inside a shard.
type SharedBucket struct {
	WindowStartMS int64 `json:"window_start_ms"`
	Limit         int64 `json:"limit"`
	Used          int64 `json:"used"`
	Remaining     int64 `json:"remaining"`
}

// Reservation is one bounded idempotency/audit record in a shard.
type Reservation struct {
	ReservationID string `json:"reservation_id"`
	Key           string `json:"key"`
	WindowStartMS int64  `json:"window_start_ms"`
	Count         int64  `json:"count"`
	Epoch         int64  `json:"epoch"`
}

// ShardCounters is the per-shard bounded decision counter block.
type ShardCounters struct {
	Rejected      int64            `json:"rejected"`
	WouldDeny     int64            `json:"would_deny"`
	Unavailable   int64            `json:"unavailable"`
	ClockRollback int64            `json:"clock_rollback"`
	ReservedWaste int64            `json:"reserved_waste"`
	Reservations  int64            `json:"reservations"`
	ByCode        map[string]int64 `json:"by_code"`
}

// Shard is mf-grant-quota-shard/1, the durable authority checkpoint.
type Shard struct {
	Format             string                   `json:"format"`
	Shard              int                      `json:"shard"`
	ShardCount         int                      `json:"shard_count"`
	Epoch              int64                    `json:"epoch"`
	Seq                int64                    `json:"seq"`
	UpdatedAt          string                   `json:"updated_at"`
	Buckets            map[string]*SharedBucket `json:"buckets"`
	RecentReservations []*Reservation           `json:"recent_reservations"`
	Counters           *ShardCounters           `json:"counters"`
}

// Lease is mf-grant-quota-lease/1, the fenced shard ownership record.
type Lease struct {
	Format     string `json:"format"`
	Shard      int    `json:"shard"`
	Owner      string `json:"owner"`
	OwnerBoot  string `json:"owner_boot"`
	Epoch      int64  `json:"epoch"`
	AcquiredAt string `json:"acquired_at"`
	RenewedAt  string `json:"renewed_at"`
	ExpiresAt  string `json:"expires_at"`
	TTLMS      int64  `json:"ttl_ms"`
}

func sharedDir(stateDir string) string {
	return filepath.Join(stateDir, SharedDirName)
}

func sharedManifestPath(stateDir string) string {
	return filepath.Join(sharedDir(stateDir), "manifest.json")
}

func sharedShardPath(stateDir string, shard int) string {
	return filepath.Join(sharedDir(stateDir), fmt.Sprintf("shard-%02d.json", shard))
}

func sharedLockPath(stateDir string, shard int) string {
	return filepath.Join(sharedDir(stateDir), fmt.Sprintf("shard-%02d.lock", shard))
}

func sharedLeasePath(stateDir string, shard int) string {
	return filepath.Join(sharedDir(stateDir), fmt.Sprintf("shard-%02d.lease", shard))
}

// FNV1a64 is the design's grant-key hash (FNV-1a, 64-bit).
func FNV1a64(text string) uint64 {
	const offset = uint64(14695981039346656037)
	const prime = uint64(1099511628211)
	hash := offset
	for _, b := range []byte(text) {
		hash ^= uint64(b)
		hash *= prime
	}
	return hash
}

// GrantShard maps a grant id to a shard index.
func GrantShard(grantID string, shardCount int) int {
	if shardCount < 1 {
		return 0
	}
	return int(FNV1a64("grant:"+grantID) % uint64(shardCount))
}

func sharedCorrupt(message string) *Error {
	return unavailable("grant_quota_state_corrupt", "shared grant quota state is corrupt: "+message, nil)
}

func manifestUnavailable(message string, detail map[string]any) *Error {
	return unavailable("grant_quota_shared_not_initialized", message, detail)
}

func parseStrict(raw []byte, target any, label string, corrupt bool) *Error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		message := label + " cannot be parsed: " + err.Error()
		if corrupt {
			return sharedCorrupt(message)
		}
		return invalidConfig(message)
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		message := label + " has trailing data"
		if corrupt {
			return sharedCorrupt(message)
		}
		return invalidConfig(message)
	}
	return nil
}

func probeSharedStore(dir string) *Error {
	probe := filepath.Join(dir, fmt.Sprintf(".probe.%d.%s.tmp", os.Getpid(), randomToken()))
	renamed := probe + ".done"
	cleanup := func() {
		_ = os.Remove(probe)
		_ = os.Remove(renamed)
		_ = os.Remove(filepath.Join(dir, ".probe.lock"))
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		cleanup()
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store cannot create its directory: "+err.Error(), false, nil)
	}
	handle, err := os.OpenFile(probe, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		cleanup()
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store does not support exclusive create: "+err.Error(), false, nil)
	}
	if _, err := handle.WriteString("mf-grant-quota-probe\n"); err != nil {
		_ = handle.Close()
		cleanup()
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store cannot write its probe: "+err.Error(), false, nil)
	}
	if err := handle.Sync(); err != nil {
		_ = handle.Close()
		cleanup()
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store cannot fsync its probe: "+err.Error(), false, nil)
	}
	_ = handle.Close()
	if err := os.Rename(probe, renamed); err != nil {
		cleanup()
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store does not support atomic rename: "+err.Error(), false, nil)
	}
	raw, err := os.ReadFile(renamed)
	if err != nil || string(raw) != "mf-grant-quota-probe\n" {
		cleanup()
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store did not preserve the probe after rename", false, nil)
	}
	cleanup()

	probeLock := filepath.Join(dir, ".probe.lock")
	first, err := os.OpenFile(probeLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store does not support exclusive create: "+err.Error(), false, nil)
	}
	_ = first.Close()
	second, secondErr := os.OpenFile(probeLock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if secondErr == nil {
		_ = second.Close()
		cleanup()
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store exclusive create is not exclusive", false, nil)
	}
	if !errors.Is(secondErr, fs.ErrExist) {
		cleanup()
		return newError("E_POLICY", "quota_store_unsupported",
			"shared grant quota store exclusive create failed unexpectedly: "+secondErr.Error(), false, nil)
	}
	cleanup()
	return nil
}

func validateManifest(manifest *Manifest, config *Config) *Error {
	if manifest == nil {
		return sharedCorrupt("manifest must be an object")
	}
	if manifest.Format != SharedFormat {
		return sharedCorrupt("unsupported manifest format")
	}
	if manifest.ShardCount < 1 || manifest.ShardCount > maxShards {
		return sharedCorrupt("manifest shard_count is invalid")
	}
	if manifest.WindowMS != WindowMS {
		return sharedCorrupt("manifest window_ms is invalid")
	}
	if manifest.Realm != nil && (*manifest.Realm == "" || len(*manifest.Realm) > 64) {
		return sharedCorrupt("manifest realm is invalid")
	}
	if !isCanonical(manifest.CreatedAt) || !isCanonical(manifest.UpdatedAt) {
		return sharedCorrupt("manifest timestamps are not canonical")
	}
	if config != nil && config.Shared != nil && manifest.ShardCount != config.Shared.ShardCount {
		return newError("E_POLICY", "quota_shard_mismatch",
			fmt.Sprintf("shared store has shard_count=%d, config has %d; resharding requires a new directory",
				manifest.ShardCount, config.Shared.ShardCount), false, nil)
	}
	return nil
}

func loadManifest(stateDir string, config *Config) (*Manifest, *Error) {
	file := sharedManifestPath(stateDir)
	raw, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, manifestUnavailable("shared grant quota store is not initialized",
				map[string]any{"path": file})
		}
		return nil, unavailable("grant_quota_store_unavailable", "shared grant quota manifest cannot be read", nil)
	}
	var manifest Manifest
	if parseErr := parseStrict(raw, &manifest, "shared grant quota manifest", true); parseErr != nil {
		return nil, parseErr
	}
	if validateErr := validateManifest(&manifest, config); validateErr != nil {
		return nil, validateErr
	}
	return &manifest, nil
}

func saveManifest(stateDir string, manifest *Manifest) *Error {
	return atomicWriteJSON(sharedManifestPath(stateDir), manifest)
}

func initSharedStore(stateDir string, config *Config, realm *string, now string) (*Manifest, *Error) {
	if _, err := os.Stat(sharedManifestPath(stateDir)); err == nil {
		return nil, newError("E_POLICY", "grant_quota_exists", "shared grant quota store is already initialized", false, nil)
	}
	if probeErr := probeSharedStore(sharedDir(stateDir)); probeErr != nil {
		return nil, probeErr
	}
	manifest := &Manifest{
		Format:     SharedFormat,
		ShardCount: config.Shared.ShardCount,
		WindowMS:   WindowMS,
		Realm:      realm,
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if saveErr := saveManifest(stateDir, manifest); saveErr != nil {
		return nil, saveErr
	}
	return manifest, nil
}

func newShard(shard, shardCount int, epoch int64, at string) *Shard {
	return &Shard{
		Format:             ShardFormat,
		Shard:              shard,
		ShardCount:         shardCount,
		Epoch:              epoch,
		UpdatedAt:          at,
		Buckets:            map[string]*SharedBucket{},
		RecentReservations: []*Reservation{},
		Counters: &ShardCounters{
			ByCode: map[string]int64{},
		},
	}
}

func validateShard(shard *Shard, expectedShard, shardCount int) *Error {
	if shard == nil {
		return sharedCorrupt(fmt.Sprintf("shard %d must be an object", expectedShard))
	}
	if shard.Format != ShardFormat {
		return sharedCorrupt(fmt.Sprintf("shard %d has an unsupported format", expectedShard))
	}
	if shard.Shard != expectedShard {
		return sharedCorrupt(fmt.Sprintf("shard file %d declares shard %d", expectedShard, shard.Shard))
	}
	if shard.ShardCount != shardCount {
		return sharedCorrupt(fmt.Sprintf("shard %d has a mismatched shard_count", expectedShard))
	}
	if shard.Epoch < 1 {
		return sharedCorrupt(fmt.Sprintf("shard %d epoch is invalid", expectedShard))
	}
	if shard.Seq < 0 {
		return sharedCorrupt(fmt.Sprintf("shard %d seq is invalid", expectedShard))
	}
	if !isCanonical(shard.UpdatedAt) {
		return sharedCorrupt(fmt.Sprintf("shard %d updated_at is not canonical", expectedShard))
	}
	if shard.Buckets == nil {
		return sharedCorrupt(fmt.Sprintf("shard %d buckets must be an object", expectedShard))
	}
	for key, bucket := range shard.Buckets {
		if !strings.HasPrefix(key, "grant:") || !grantRE.MatchString(strings.TrimPrefix(key, "grant:")) {
			return sharedCorrupt(fmt.Sprintf("shard %d has an invalid bucket key", expectedShard))
		}
		if bucket == nil {
			return sharedCorrupt(fmt.Sprintf("shard %d bucket %s must be an object", expectedShard, key))
		}
		if bucket.WindowStartMS < 0 || bucket.WindowStartMS%WindowMS != 0 {
			return sharedCorrupt(fmt.Sprintf("shard bucket %s window_start_ms is not aligned", key))
		}
		if bucket.Limit < MinLimit || bucket.Limit > MaxLimit {
			return sharedCorrupt(fmt.Sprintf("shard bucket %s limit is invalid", key))
		}
		if bucket.Used < 0 || bucket.Used > bucket.Limit {
			return sharedCorrupt(fmt.Sprintf("shard bucket %s used is invalid", key))
		}
		if bucket.Remaining < 0 || bucket.Remaining > bucket.Limit {
			return sharedCorrupt(fmt.Sprintf("shard bucket %s remaining is invalid", key))
		}
		if bucket.Used+bucket.Remaining != bucket.Limit {
			return sharedCorrupt(fmt.Sprintf("shard bucket %s used + remaining must equal limit", key))
		}
	}
	if len(shard.RecentReservations) > reservationRing {
		return sharedCorrupt(fmt.Sprintf("shard %d recent_reservations is too large", expectedShard))
	}
	for _, reservation := range shard.RecentReservations {
		if reservation == nil {
			return sharedCorrupt(fmt.Sprintf("shard %d has a null reservation", expectedShard))
		}
		if !bootRE.MatchString(reservation.ReservationID) {
			return sharedCorrupt(fmt.Sprintf("shard %d reservation id is invalid", expectedShard))
		}
		if !strings.HasPrefix(reservation.Key, "grant:") || !grantRE.MatchString(strings.TrimPrefix(reservation.Key, "grant:")) {
			return sharedCorrupt(fmt.Sprintf("shard %d reservation key is invalid", expectedShard))
		}
		if reservation.WindowStartMS < 0 || reservation.WindowStartMS%WindowMS != 0 {
			return sharedCorrupt(fmt.Sprintf("shard %d reservation window is not aligned", expectedShard))
		}
		if reservation.Count < 1 || reservation.Count > MaxLimit {
			return sharedCorrupt(fmt.Sprintf("shard %d reservation count is invalid", expectedShard))
		}
		if reservation.Epoch < 1 {
			return sharedCorrupt(fmt.Sprintf("shard %d reservation epoch is invalid", expectedShard))
		}
	}
	if shard.Counters == nil {
		return sharedCorrupt(fmt.Sprintf("shard %d counters must be an object", expectedShard))
	}
	counters := shard.Counters
	if counters.Rejected < 0 || counters.WouldDeny < 0 || counters.Unavailable < 0 ||
		counters.ClockRollback < 0 || counters.ReservedWaste < 0 || counters.Reservations < 0 {
		return sharedCorrupt(fmt.Sprintf("shard %d counters must not be negative", expectedShard))
	}
	if counters.ByCode == nil {
		return sharedCorrupt(fmt.Sprintf("shard %d counters.by_code must be an object", expectedShard))
	}
	for code, count := range counters.ByCode {
		if code != "E_RATE_LIMIT" && code != "E_UNAVAILABLE" {
			return sharedCorrupt(fmt.Sprintf("shard %d counters.by_code has an unknown code", expectedShard))
		}
		if count < 0 {
			return sharedCorrupt(fmt.Sprintf("shard %d counters.by_code must not be negative", expectedShard))
		}
	}
	return nil
}

func loadSharedShard(stateDir string, shard, shardCount int) (*Shard, *Error) {
	file := sharedShardPath(stateDir, shard)
	raw, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, unavailable("grant_quota_store_unavailable", "shared grant quota shard cannot be read", nil)
	}
	var checkpoint Shard
	if parseErr := parseStrict(raw, &checkpoint, "shared grant quota shard", true); parseErr != nil {
		return nil, parseErr
	}
	if validateErr := validateShard(&checkpoint, shard, shardCount); validateErr != nil {
		return nil, validateErr
	}
	return &checkpoint, nil
}

func saveSharedShard(stateDir string, shard int, shardCount int, checkpoint *Shard) *Error {
	if validateErr := validateShard(checkpoint, shard, shardCount); validateErr != nil {
		return validateErr
	}
	return atomicWriteJSON(sharedShardPath(stateDir, shard), checkpoint)
}

func validateLease(lease *Lease, expectedShard int) *Error {
	if lease == nil {
		return sharedCorrupt(fmt.Sprintf("shard %d lease must be an object", expectedShard))
	}
	if lease.Format != LeaseFormat {
		return sharedCorrupt(fmt.Sprintf("shard %d lease has an unsupported format", expectedShard))
	}
	if lease.Shard != expectedShard {
		return sharedCorrupt(fmt.Sprintf("shard %d lease declares shard %d", expectedShard, lease.Shard))
	}
	if !brokerRE.MatchString(lease.Owner) {
		return sharedCorrupt("lease owner is invalid")
	}
	if !bootRE.MatchString(lease.OwnerBoot) {
		return sharedCorrupt("lease owner_boot is invalid")
	}
	if lease.Epoch < 1 {
		return sharedCorrupt("lease epoch is invalid")
	}
	if !isCanonical(lease.AcquiredAt) || !isCanonical(lease.RenewedAt) || !isCanonical(lease.ExpiresAt) {
		return sharedCorrupt("lease timestamps are not canonical")
	}
	expires := parseCanonicalMS(lease.ExpiresAt)
	renewed := parseCanonicalMS(lease.RenewedAt)
	if expires <= renewed {
		return sharedCorrupt("lease expires_at must be after renewed_at")
	}
	if lease.TTLMS < 1 || lease.TTLMS > WindowMS {
		return sharedCorrupt("lease ttl_ms is invalid")
	}
	return nil
}

func parseCanonicalMS(value string) int64 {
	parsed, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return 0
	}
	return parsed.UnixMilli()
}

func loadSharedLease(stateDir string, shard int) (*Lease, *Error) {
	file := sharedLeasePath(stateDir, shard)
	raw, err := os.ReadFile(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, unavailable("grant_quota_store_unavailable", "shared grant quota lease cannot be read", nil)
	}
	var lease Lease
	if parseErr := parseStrict(raw, &lease, "shared grant quota lease", true); parseErr != nil {
		return nil, parseErr
	}
	if validateErr := validateLease(&lease, shard); validateErr != nil {
		return nil, validateErr
	}
	return &lease, nil
}

func saveSharedLease(stateDir string, shard int, lease *Lease) *Error {
	if validateErr := validateLease(lease, shard); validateErr != nil {
		return validateErr
	}
	return atomicWriteJSON(sharedLeasePath(stateDir, shard), lease)
}

type sharedLeaseState struct {
	epoch       int64
	expiresAtMS int64
	renewAtMS   int64
}

type sharedBlock struct {
	shard          int
	key            string
	windowStart    int64
	limit          int64
	startRemaining int64
	remaining      int64
	deadlineMS     int64
	renewAtMS      int64
	epoch          int64
}

type sharedRuntime struct {
	stateDir    string
	brokerID    string
	boot        string
	fingerprint string
	config      *Config
	leases      map[int]*sharedLeaseState
	blocks      map[string]*sharedBlock
}

var (
	sharedRuntimeMu sync.Mutex
	sharedRuntimes  = map[string]*sharedRuntime{}
)

func brokerIdentity(options Options) (string, string, *Error) {
	brokerID := options.BrokerID
	if brokerID == "" {
		host, _ := os.Hostname()
		brokerID = fmt.Sprintf("%s:%d", host, os.Getpid())
	}
	if !brokerRE.MatchString(brokerID) {
		return "", "", newError("E_PROTO", "invalid_broker_id",
			"shared grant quota broker id is invalid", false, nil)
	}
	boot := options.BrokerBoot
	if boot == "" {
		boot = randomToken()
	}
	if !bootRE.MatchString(boot) {
		return "", "", newError("E_PROTO", "invalid_broker_boot",
			"shared grant quota broker boot nonce is invalid", false, nil)
	}
	return brokerID, boot, nil
}

func getSharedRuntime(stateDir string, config *Config, options Options) (*sharedRuntime, *Error) {
	brokerID, boot, identityErr := brokerIdentity(options)
	if identityErr != nil {
		return nil, identityErr
	}
	absolute, err := filepath.Abs(stateDir)
	if err != nil {
		absolute = stateDir
	}
	key := absolute + "\x00" + brokerID
	fingerprint := fmt.Sprintf("%d/%d/%d/%d/%d", config.Shared.ShardCount, config.Shared.LeaseTTLMS,
		config.Shared.RenewMS, config.Shared.ReserveBlock, config.Shared.LockTimeoutMS)
	runtime, ok := sharedRuntimes[key]
	if !ok {
		runtime = &sharedRuntime{
			stateDir:    absolute,
			brokerID:    brokerID,
			boot:        boot,
			fingerprint: fingerprint,
			config:      config,
			leases:      map[int]*sharedLeaseState{},
			blocks:      map[string]*sharedBlock{},
		}
		sharedRuntimes[key] = runtime
	} else {
		runtime.config = config
		if runtime.fingerprint != fingerprint {
			runtime.leases = map[int]*sharedLeaseState{}
			runtime.blocks = map[string]*sharedBlock{}
			runtime.fingerprint = fingerprint
		}
	}
	return runtime, nil
}

func sameLeaseOwner(lease *Lease, runtime *sharedRuntime) bool {
	return lease.Owner == runtime.brokerID && lease.OwnerBoot == runtime.boot
}

func leaseIsLive(lease *Lease, nowMS int64) bool {
	return parseCanonicalMS(lease.ExpiresAt) > nowMS
}

func acquireOrRenewLeaseLocked(stateDir string, shard int, config *Config, runtime *sharedRuntime,
	nowISO string, nowMS int64) (*sharedLeaseState, *Error) {
	current, err := loadSharedLease(stateDir, shard)
	if err != nil {
		return nil, err
	}
	checkpoint, err := loadSharedShard(stateDir, shard, config.Shared.ShardCount)
	if err != nil {
		return nil, err
	}
	ttl := config.Shared.LeaseTTLMS
	expiresAtMS := nowMS + ttl
	renewAtMS := nowMS + config.Shared.RenewMS
	expiresAt := formatMS(expiresAtMS)
	if current != nil {
		if leaseIsLive(current, nowMS) {
			if !sameLeaseOwner(current, runtime) {
				return nil, unavailable("quota_lease_held",
					"shared grant quota shard lease is held by another process", map[string]any{
						"shard": shard, "owner": current.Owner, "epoch": current.Epoch, "retry_after_ms": 1000,
					})
			}
			current.RenewedAt = nowISO
			current.ExpiresAt = expiresAt
			current.TTLMS = ttl
			if saveErr := saveSharedLease(stateDir, shard, current); saveErr != nil {
				return nil, saveErr
			}
			state := &sharedLeaseState{epoch: current.Epoch, expiresAtMS: expiresAtMS, renewAtMS: renewAtMS}
			runtime.leases[shard] = state
			return state, nil
		}
	}
	var checkpointEpoch int64
	if checkpoint != nil {
		checkpointEpoch = checkpoint.Epoch
	}
	var currentEpoch int64
	if current != nil {
		currentEpoch = current.Epoch
	}
	epoch := maxInt64(currentEpoch, checkpointEpoch) + 1
	lease := &Lease{
		Format:     LeaseFormat,
		Shard:      shard,
		Owner:      runtime.brokerID,
		OwnerBoot:  runtime.boot,
		Epoch:      epoch,
		AcquiredAt: nowISO,
		RenewedAt:  nowISO,
		ExpiresAt:  expiresAt,
		TTLMS:      ttl,
	}
	if saveErr := saveSharedLease(stateDir, shard, lease); saveErr != nil {
		return nil, saveErr
	}
	state := &sharedLeaseState{epoch: epoch, expiresAtMS: expiresAtMS, renewAtMS: renewAtMS}
	runtime.leases[shard] = state
	return state, nil
}

func renewLeaseForBlock(stateDir string, shard int, config *Config, runtime *sharedRuntime,
	nowISO string, nowMS int64) (*sharedLeaseState, *Error) {
	lock, lockErr := acquireLockFile(sharedLockPath(stateDir, shard),
		time.Duration(config.Shared.LockTimeoutMS)*time.Millisecond, DefaultLockStale)
	if lockErr != nil {
		return nil, lockErr
	}
	defer lock.release()
	current, err := loadSharedLease(stateDir, shard)
	if err != nil {
		return nil, err
	}
	if current == nil || !leaseIsLive(current, nowMS) || !sameLeaseOwner(current, runtime) {
		reason := "quota_lease_expired"
		if current != nil && leaseIsLive(current, nowMS) {
			reason = "quota_lease_held"
		}
		return nil, unavailable(reason, "shared grant quota lease is no longer held by this process",
			map[string]any{"shard": shard, "retry_after_ms": 1000})
	}
	ttl := config.Shared.LeaseTTLMS
	expiresAtMS := nowMS + ttl
	renewAtMS := nowMS + config.Shared.RenewMS
	current.RenewedAt = nowISO
	current.ExpiresAt = formatMS(expiresAtMS)
	current.TTLMS = ttl
	if saveErr := saveSharedLease(stateDir, shard, current); saveErr != nil {
		return nil, saveErr
	}
	state := &sharedLeaseState{epoch: current.Epoch, expiresAtMS: expiresAtMS, renewAtMS: renewAtMS}
	runtime.leases[shard] = state
	return state, nil
}

func formatMS(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

func blockKey(shard int, key string, windowStart int64) string {
	return fmt.Sprintf("%d\x00%s\x00%d", shard, key, windowStart)
}

func sharedBlockSize(config *Config, limit int64) int64 {
	if config.Shared.ReserveBlock > 0 {
		if config.Shared.ReserveBlock < limit {
			return config.Shared.ReserveBlock
		}
		return limit
	}
	size := limit / 8
	if size < 1 {
		return 1
	}
	if size > 32 {
		return 32
	}
	return size
}

func dropBlockWithWaste(stateDir string, config *Config, runtime *sharedRuntime, block *sharedBlock, nowISO string) {
	delete(runtime.blocks, blockKey(block.shard, block.key, block.windowStart))
	if block.remaining <= 0 {
		return
	}
	lock, lockErr := acquireLockFile(sharedLockPath(stateDir, block.shard),
		time.Duration(config.Shared.LockTimeoutMS)*time.Millisecond, DefaultLockStale)
	if lockErr != nil {
		return
	}
	defer lock.release()
	current, err := loadSharedLease(stateDir, block.shard)
	if err != nil || current == nil || !sameLeaseOwner(current, runtime) || current.Epoch != block.epoch {
		return
	}
	checkpoint, err := loadSharedShard(stateDir, block.shard, config.Shared.ShardCount)
	if err != nil || checkpoint == nil || checkpoint.Epoch != block.epoch {
		return
	}
	checkpoint.Counters.ReservedWaste += block.remaining
	checkpoint.UpdatedAt = nowISO
	checkpoint.Seq++
	_ = saveSharedShard(stateDir, block.shard, config.Shared.ShardCount, checkpoint)
}

func releaseLeaseAndWaste(stateDir string, config *Config, runtime *sharedRuntime, shard int, nowISO string) (bool, int64) {
	blocks := []*sharedBlock{}
	for _, block := range runtime.blocks {
		if block.shard == shard {
			blocks = append(blocks, block)
		}
	}
	released := false
	var wasted int64
	lock, lockErr := acquireLockFile(sharedLockPath(stateDir, shard),
		time.Duration(config.Shared.LockTimeoutMS)*time.Millisecond, DefaultLockStale)
	if lockErr == nil {
		current, err := loadSharedLease(stateDir, shard)
		if err == nil && current != nil && sameLeaseOwner(current, runtime) {
			checkpoint, _ := loadSharedShard(stateDir, shard, config.Shared.ShardCount)
			if checkpoint != nil {
				for _, block := range blocks {
					if block.remaining > 0 && checkpoint.Epoch == block.epoch {
						checkpoint.Counters.ReservedWaste += block.remaining
						wasted += block.remaining
					}
				}
				if wasted > 0 {
					checkpoint.UpdatedAt = nowISO
					checkpoint.Seq++
					_ = saveSharedShard(stateDir, shard, config.Shared.ShardCount, checkpoint)
				}
			}
			current.RenewedAt = formatMS(parseCanonicalMS(nowISO) - 1)
			current.ExpiresAt = nowISO
			if saveErr := saveSharedLease(stateDir, shard, current); saveErr == nil {
				released = true
			}
		}
		lock.release()
	}
	for _, block := range blocks {
		delete(runtime.blocks, blockKey(block.shard, block.key, block.windowStart))
	}
	delete(runtime.leases, shard)
	return released, wasted
}

// CloseSharedRuntime releases every live shard lease and accounts unspent
// reserved units as waste. The CLI calls it before exiting; library users may
// call it on graceful shutdown.
func CloseSharedRuntime(stateDir, brokerID, now string) map[string]any {
	nowISO, nowMS, err := normalizeNow(now)
	if err != nil {
		return map[string]any{"released": 0, "wasted": 0}
	}
	_ = nowMS
	sharedRuntimeMu.Lock()
	defer sharedRuntimeMu.Unlock()
	absolute, absErr := filepath.Abs(stateDir)
	if absErr != nil {
		absolute = stateDir
	}
	released := 0
	var wasted int64
	for key, runtime := range sharedRuntimes {
		if runtime.stateDir != absolute {
			continue
		}
		if brokerID != "" && runtime.brokerID != brokerID {
			continue
		}
		for shard := range runtime.leases {
			releasedNow, wastedNow := releaseLeaseAndWaste(stateDir, runtime.config, runtime, shard, nowISO)
			if releasedNow {
				released++
			}
			wasted += wastedNow
		}
		delete(sharedRuntimes, key)
	}
	return map[string]any{"released": released, "wasted": wasted}
}

type sharedReservation struct {
	allowed      bool
	code         string
	reason       string
	retryAfterMS int64
	block        *sharedBlock
	bucket       *SharedBucket
	shard        int
	epoch        int64
	windowStart  int64
}

func reserveSharedBlock(stateDir string, config *Config, runtime *sharedRuntime, request Request,
	limit int64, nowISO string, nowMS int64, options Options) (*sharedReservation, *Error) {
	timeout := time.Duration(config.Shared.LockTimeoutMS) * time.Millisecond
	if options.LockTimeoutMS > 0 {
		timeout = time.Duration(options.LockTimeoutMS) * time.Millisecond
	}
	deadline := time.Now().Add(timeout)
	for {
		remaining := time.Until(deadline)
		if remaining < time.Millisecond {
			remaining = time.Millisecond
		}
		reservation, err := reserveSharedBlockOnce(stateDir, config, runtime, request, limit,
			nowISO, nowMS, options, remaining)
		if err != nil {
			if err.Reason == "quota_lease_held" && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			return nil, err
		}
		return reservation, nil
	}
}

func reserveSharedBlockOnce(stateDir string, config *Config, runtime *sharedRuntime, request Request,
	limit int64, nowISO string, nowMS int64, options Options, timeout time.Duration) (*sharedReservation, *Error) {
	shard := GrantShard(request.GrantID, config.Shared.ShardCount)
	key := "grant:" + request.GrantID
	stale := DefaultLockStale
	if options.LockStaleMS > 0 {
		stale = time.Duration(options.LockStaleMS) * time.Millisecond
	}
	lock, lockErr := acquireLockFile(sharedLockPath(stateDir, shard), timeout, stale)
	if lockErr != nil {
		return nil, lockErr
	}
	defer lock.release()
	lease, leaseErr := acquireOrRenewLeaseLocked(stateDir, shard, config, runtime, nowISO, nowMS)
	if leaseErr != nil {
		return nil, leaseErr
	}
	checkpoint, cpErr := loadSharedShard(stateDir, shard, config.Shared.ShardCount)
	if cpErr != nil {
		return nil, cpErr
	}
	if checkpoint == nil {
		checkpoint = newShard(shard, config.Shared.ShardCount, lease.epoch, nowISO)
	}
	if checkpoint.Epoch > lease.epoch {
		return nil, unavailable("quota_lease_stale",
			"shared grant quota shard epoch is ahead of the acquired lease", map[string]any{
				"shard": shard, "epoch": checkpoint.Epoch, "lease_epoch": lease.epoch,
			})
	}
	candidate := (nowMS / WindowMS) * WindowMS
	bucket, hasBucket := checkpoint.Buckets[key]
	windowStart := candidate
	if hasBucket && candidate < bucket.WindowStartMS {
		windowStart = bucket.WindowStartMS
		checkpoint.Counters.ClockRollback++
	}
	hasCurrent := hasBucket && bucket.WindowStartMS == windowStart
	effectiveLimit := limit
	used := int64(0)
	remaining := limit
	if hasCurrent {
		if bucket.Limit < effectiveLimit {
			effectiveLimit = bucket.Limit
		}
		used = bucket.Used
		remaining = bucket.Remaining
	}
	if remaining <= 0 {
		checkpoint.Counters.Rejected++
		checkpoint.Counters.ByCode["E_RATE_LIMIT"]++
		checkpoint.Epoch = lease.epoch
		checkpoint.UpdatedAt = nowISO
		checkpoint.Seq++
		if saveErr := saveSharedShard(stateDir, shard, config.Shared.ShardCount, checkpoint); saveErr != nil {
			return nil, saveErr
		}
		return &sharedReservation{
			allowed:      false,
			code:         "E_RATE_LIMIT",
			reason:       "grant_rate_limit_exceeded",
			retryAfterMS: clampRetryAfter(windowStart + WindowMS - nowMS),
			bucket:       bucket,
			shard:        shard,
			epoch:        lease.epoch,
			windowStart:  windowStart,
		}, nil
	}
	want := sharedBlockSize(config, effectiveLimit)
	if remaining < want {
		want = remaining
	}
	checkpoint.Buckets[key] = &SharedBucket{
		WindowStartMS: windowStart,
		Limit:         effectiveLimit,
		Used:          used + want,
		Remaining:     remaining - want,
	}
	checkpoint.Epoch = lease.epoch
	checkpoint.UpdatedAt = nowISO
	checkpoint.Seq++
	checkpoint.Counters.Reservations++
	checkpoint.RecentReservations = append(checkpoint.RecentReservations, &Reservation{
		ReservationID: randomToken(),
		Key:           key,
		WindowStartMS: windowStart,
		Count:         want,
		Epoch:         lease.epoch,
	})
	if len(checkpoint.RecentReservations) > reservationRing {
		checkpoint.RecentReservations = checkpoint.RecentReservations[len(checkpoint.RecentReservations)-reservationRing:]
	}
	if saveErr := saveSharedShard(stateDir, shard, config.Shared.ShardCount, checkpoint); saveErr != nil {
		return nil, saveErr
	}
	block := &sharedBlock{
		shard:          shard,
		key:            key,
		windowStart:    windowStart,
		limit:          effectiveLimit,
		startRemaining: want,
		remaining:      want,
		deadlineMS:     minInt64(windowStart+WindowMS, lease.expiresAtMS),
		renewAtMS:      lease.renewAtMS,
		epoch:          lease.epoch,
	}
	runtime.blocks[blockKey(shard, key, windowStart)] = block
	return &sharedReservation{
		allowed:     true,
		block:       block,
		bucket:      checkpoint.Buckets[key],
		shard:       shard,
		epoch:       lease.epoch,
		windowStart: windowStart,
	}, nil
}

func minInt64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

func applySharedBlockToSummary(summary map[string]any, block *sharedBlock, dryRun bool) {
	summary["store"] = "shared"
	summary["shard"] = block.shard
	summary["epoch"] = block.epoch
	summary["window_start_ms"] = block.windowStart
	summary["limit"] = block.limit
	summary["block_limit"] = block.startRemaining
	summary["used"] = block.startRemaining - block.remaining
	summary["remaining"] = block.remaining
	summary["block_remaining"] = block.remaining
	summary["shadow_used"] = nil
	summary["scope"] = "shared_block"
	summary["counted"] = !dryRun
}

func sharedLeaseDenial(err *Error, request Request, nowISO string, dryRun bool) map[string]any {
	if err == nil {
		return nil
	}
	switch err.Reason {
	case "quota_lease_held", "quota_lease_expired", "quota_lease_stale":
	default:
		return nil
	}
	retryAfter := int64(1000)
	if err.Detail != nil {
		if value, ok := err.Detail["retry_after_ms"].(int); ok {
			retryAfter = int64(value)
		}
		if value, ok := err.Detail["retry_after_ms"].(int64); ok {
			retryAfter = value
		}
	}
	summary := grantSummary("denied", request, dryRun)
	summary["store"] = "shared"
	summary["shadow_used"] = nil
	summary["counted"] = false
	summary["scope"] = "shared_durable"
	return decision(false, "E_UNAVAILABLE", err.Reason, true, retryAfter, nowISO, summary)
}

func checkShared(stateDir string, config *Config, request Request, limit int64, nowISO string,
	nowMS int64, options Options) (map[string]any, *Error) {
	sharedRuntimeMu.Lock()
	defer sharedRuntimeMu.Unlock()
	if config.Mode == "observe" {
		return sharedObserve(stateDir, config, request, limit, nowISO, nowMS, options)
	}
	if options.DryRun {
		return sharedDryRun(stateDir, config, request, limit, nowISO, nowMS, options)
	}
	if _, err := loadManifest(stateDir, config); err != nil {
		return nil, err
	}
	runtime, runtimeErr := getSharedRuntime(stateDir, config, options)
	if runtimeErr != nil {
		return nil, runtimeErr
	}
	candidate := (nowMS / WindowMS) * WindowMS
	key := "grant:" + request.GrantID
	var block *sharedBlock
	for _, candidateBlock := range runtime.blocks {
		if candidateBlock.key == key {
			block = candidateBlock
			break
		}
	}
	if block != nil && block.remaining <= 0 {
		delete(runtime.blocks, blockKey(block.shard, block.key, block.windowStart))
		block = nil
	}
	if block != nil && block.windowStart != candidate {
		dropBlockWithWaste(stateDir, config, runtime, block, nowISO)
		block = nil
	}
	if block != nil && request.Limit != nil && *request.Limit < block.limit {
		dropBlockWithWaste(stateDir, config, runtime, block, nowISO)
		block = nil
	}
	if block != nil {
		if nowMS >= block.renewAtMS {
			renewed, renewErr := renewLeaseForBlock(stateDir, block.shard, config, runtime, nowISO, nowMS)
			if renewErr != nil {
				dropBlockWithWaste(stateDir, config, runtime, block, nowISO)
				if denial := sharedLeaseDenial(renewErr, request, nowISO, options.DryRun); denial != nil {
					return denial, nil
				}
				return nil, renewErr
			}
			block.renewAtMS = renewed.renewAtMS
			block.deadlineMS = minInt64(block.windowStart+WindowMS, renewed.expiresAtMS)
		}
		if nowMS >= block.deadlineMS {
			dropBlockWithWaste(stateDir, config, runtime, block, nowISO)
			return decision(false, "E_UNAVAILABLE", "quota_lease_expired", true, 1000, nowISO,
				grantSummary("denied", request, options.DryRun)), nil
		}
		block.remaining--
		summary := grantSummary("allowed", request, options.DryRun)
		applySharedBlockToSummary(summary, block, options.DryRun)
		return decision(true, "", "", false, 0, nowISO, summary), nil
	}
	reservation, reserveErr := reserveSharedBlock(stateDir, config, runtime, request, limit, nowISO, nowMS, options)
	if reserveErr != nil {
		if denial := sharedLeaseDenial(reserveErr, request, nowISO, options.DryRun); denial != nil {
			return denial, nil
		}
		return nil, reserveErr
	}
	if !reservation.allowed {
		summary := grantSummary("denied", request, options.DryRun)
		summary["store"] = "shared"
		summary["shard"] = reservation.shard
		summary["epoch"] = reservation.epoch
		summary["window_start_ms"] = reservation.windowStart
		summary["shadow_used"] = nil
		if reservation.bucket != nil {
			summary["limit"] = reservation.bucket.Limit
			summary["used"] = reservation.bucket.Used
			summary["remaining"] = reservation.bucket.Remaining
		} else {
			summary["limit"] = limit
			summary["used"] = limit
			summary["remaining"] = int64(0)
		}
		summary["counted"] = false
		return decision(false, reservation.code, reservation.reason, true, reservation.retryAfterMS, nowISO, summary), nil
	}
	reservation.block.remaining--
	summary := grantSummary("allowed", request, options.DryRun)
	applySharedBlockToSummary(summary, reservation.block, options.DryRun)
	return decision(true, "", "", false, 0, nowISO, summary), nil
}

func sharedDryRun(stateDir string, config *Config, request Request, limit int64, nowISO string,
	nowMS int64, options Options) (map[string]any, *Error) {
	manifest, err := loadManifest(stateDir, config)
	if err != nil {
		return nil, err
	}
	shard := GrantShard(request.GrantID, manifest.ShardCount)
	checkpoint, cpErr := loadSharedShard(stateDir, shard, manifest.ShardCount)
	if cpErr != nil {
		return nil, cpErr
	}
	key := "grant:" + request.GrantID
	candidate := (nowMS / WindowMS) * WindowMS
	var bucket *SharedBucket
	if checkpoint != nil {
		bucket = checkpoint.Buckets[key]
	}
	windowStart := candidate
	if bucket != nil && candidate < bucket.WindowStartMS {
		windowStart = bucket.WindowStartMS
	}
	hasCurrent := bucket != nil && bucket.WindowStartMS == windowStart
	effectiveLimit := limit
	used := int64(0)
	remaining := limit
	if hasCurrent {
		if bucket.Limit < effectiveLimit {
			effectiveLimit = bucket.Limit
		}
		used = bucket.Used
		remaining = bucket.Remaining
	}
	summary := grantSummary("dry_run", request, options.DryRun)
	summary["store"] = "shared"
	summary["shard"] = shard
	summary["window_start_ms"] = windowStart
	summary["limit"] = effectiveLimit
	summary["used"] = used
	summary["remaining"] = remaining
	summary["shadow_used"] = nil
	summary["counted"] = false
	summary["scope"] = "shared_durable"
	if remaining <= 0 {
		return decision(false, "E_RATE_LIMIT", "grant_rate_limit_exceeded", true,
			clampRetryAfter(windowStart+WindowMS-nowMS), nowISO, summary), nil
	}
	return decision(true, "", "", false, 0, nowISO, summary), nil
}

func sharedObserve(stateDir string, config *Config, request Request, limit int64, nowISO string,
	nowMS int64, options Options) (map[string]any, *Error) {
	manifest, err := loadManifest(stateDir, config)
	if err != nil {
		return nil, err
	}
	shard := GrantShard(request.GrantID, manifest.ShardCount)
	checkpoint, cpErr := loadSharedShard(stateDir, shard, manifest.ShardCount)
	if cpErr != nil {
		return nil, cpErr
	}
	key := "grant:" + request.GrantID
	candidate := (nowMS / WindowMS) * WindowMS
	var bucket *SharedBucket
	if checkpoint != nil {
		bucket = checkpoint.Buckets[key]
	}
	windowStart := candidate
	if bucket != nil && candidate < bucket.WindowStartMS {
		windowStart = bucket.WindowStartMS
	}
	hasCurrent := bucket != nil && bucket.WindowStartMS == windowStart
	effectiveLimit := limit
	used := int64(0)
	remaining := limit
	if hasCurrent {
		if bucket.Limit < effectiveLimit {
			effectiveLimit = bucket.Limit
		}
		used = bucket.Used
		remaining = bucket.Remaining
	}
	summary := grantSummary("observe", request, options.DryRun)
	summary["store"] = "shared"
	summary["shard"] = shard
	summary["window_start_ms"] = windowStart
	summary["limit"] = effectiveLimit
	summary["used"] = used
	summary["remaining"] = remaining
	summary["shadow_used"] = nil
	summary["would_deny"] = remaining <= 0
	summary["counted"] = false
	summary["scope"] = "shared_durable"
	return decision(true, "", "", false, 0, nowISO, summary), nil
}

func sharedSummaryState(stateDir string, config *Config) (map[string]any, *Error) {
	manifest, err := loadManifest(stateDir, config)
	if err != nil {
		return nil, err
	}
	buckets := []map[string]any{}
	shards := []map[string]any{}
	accepted := int64(0)
	rejected := int64(0)
	wouldDeny := int64(0)
	unavailableCount := int64(0)
	clockRollback := int64(0)
	reservedWaste := int64(0)
	reservations := int64(0)
	byCode := map[string]int64{}
	updatedAt := manifest.UpdatedAt
	for shard := 0; shard < manifest.ShardCount; shard++ {
		checkpoint, cpErr := loadSharedShard(stateDir, shard, manifest.ShardCount)
		if cpErr != nil {
			return nil, cpErr
		}
		if checkpoint == nil {
			shards = append(shards, map[string]any{
				"shard": shard, "initialized": false, "epoch": int64(0), "seq": int64(0),
				"buckets": 0, "updated_at": nil,
			})
			continue
		}
		if checkpoint.UpdatedAt > updatedAt {
			updatedAt = checkpoint.UpdatedAt
		}
		keys := make([]string, 0, len(checkpoint.Buckets))
		for key := range checkpoint.Buckets {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			bucket := checkpoint.Buckets[key]
			accepted += bucket.Used
			buckets = append(buckets, map[string]any{
				"key": key, "grant_id": strings.TrimPrefix(key, "grant:"),
				"role": nil, "role_epoch": nil, "lease_id": nil,
				"window_ms": WindowMS, "window_start_ms": bucket.WindowStartMS,
				"limit": bucket.Limit, "used": bucket.Used, "remaining": bucket.Remaining,
				"shadow_used": int64(0), "updated_at": checkpoint.UpdatedAt,
				"store": "shared", "shard": shard, "epoch": checkpoint.Epoch,
			})
		}
		rejected += checkpoint.Counters.Rejected
		wouldDeny += checkpoint.Counters.WouldDeny
		unavailableCount += checkpoint.Counters.Unavailable
		clockRollback += checkpoint.Counters.ClockRollback
		reservedWaste += checkpoint.Counters.ReservedWaste
		reservations += checkpoint.Counters.Reservations
		for code, count := range checkpoint.Counters.ByCode {
			byCode[code] += count
		}
		shards = append(shards, map[string]any{
			"shard": shard, "initialized": true, "epoch": checkpoint.Epoch, "seq": checkpoint.Seq,
			"buckets": len(keys), "updated_at": checkpoint.UpdatedAt,
		})
	}
	sort.Slice(buckets, func(i, j int) bool {
		return buckets[i]["key"].(string) < buckets[j]["key"].(string)
	})
	return map[string]any{
		"format":     Format,
		"store":      "shared",
		"realm":      manifest.Realm,
		"updated_at": updatedAt,
		"buckets":    buckets,
		"counters": map[string]any{
			"accepted":       accepted,
			"rejected":       rejected,
			"would_deny":     wouldDeny,
			"unavailable":    unavailableCount,
			"clock_rollback": clockRollback,
			"reserved_waste": reservedWaste,
			"reservations":   reservations,
			"by_code":        byCode,
		},
		"audit": []any{},
		"manifest": map[string]any{
			"format": manifest.Format, "shard_count": manifest.ShardCount, "window_ms": manifest.WindowMS,
			"realm": manifest.Realm, "created_at": manifest.CreatedAt, "updated_at": manifest.UpdatedAt,
		},
		"shards": shards,
	}, nil
}

func reportShared(stateDir string, config *Config, now string) (map[string]any, *Error) {
	state, err := sharedSummaryState(stateDir, config)
	if err != nil {
		return nil, err
	}
	var defaultLimit any
	if config.DefaultLimit != nil {
		defaultLimit = *config.DefaultLimit
	}
	state["ok"] = true
	state["config"] = map[string]any{
		"mode":          config.Mode,
		"window_ms":     WindowMS,
		"absent":        config.Absent,
		"default_limit": defaultLimit,
		"store":         map[string]any{"kind": "shared"},
		"shared":        sharedConfigMap(config.Shared),
	}
	state["now"] = now
	return state, nil
}

func showShared(stateDir string, config *Config, now string) (map[string]any, *Error) {
	state, err := sharedSummaryState(stateDir, config)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"ok":     true,
		"config": configSummary(config),
		"state":  state,
		"now":    now,
	}, nil
}

func verifyShared(stateDir string, config *Config) (map[string]any, *Error) {
	manifest, err := loadManifest(stateDir, config)
	if err != nil {
		return nil, err
	}
	initialized := 0
	buckets := 0
	reservations := 0
	var maxEpoch int64
	for shard := 0; shard < manifest.ShardCount; shard++ {
		checkpoint, cpErr := loadSharedShard(stateDir, shard, manifest.ShardCount)
		if cpErr != nil {
			return nil, cpErr
		}
		if checkpoint == nil {
			continue
		}
		initialized++
		buckets += len(checkpoint.Buckets)
		reservations += len(checkpoint.RecentReservations)
		if checkpoint.Epoch > maxEpoch {
			maxEpoch = checkpoint.Epoch
		}
	}
	return map[string]any{
		"ok":                 true,
		"valid":              true,
		"store":              "shared",
		"mode":               config.Mode,
		"window_ms":          WindowMS,
		"absent":             config.Absent,
		"realm":              manifest.Realm,
		"shard_count":        manifest.ShardCount,
		"initialized_shards": initialized,
		"max_epoch":          maxEpoch,
		"buckets":            buckets,
		"reservations":       reservations,
	}, nil
}
