package grantquota

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func testSharedConfig(shardCount int, reserveBlock int64) *Config {
	enabled := true
	return &Config{
		Format:   ConfigFormat,
		Mode:     "enforce",
		WindowMS: WindowMS,
		Absent:   "unlimited",
		Store:    &StoreConfig{Kind: "shared"},
		Shared: &SharedConfig{
			ShardCount:    shardCount,
			LeaseTTLMS:    5_000,
			RenewMS:       1_000,
			ReserveBlock:  reserveBlock,
			LockTimeoutMS: 2_000,
		},
		Metrics: &MetricsConfig{Enabled: &enabled},
	}
}

func initSharedTest(t *testing.T, config *Config) string {
	t.Helper()
	dir := t.TempDir()
	realm := testRealm
	if _, err := Init(dir, &realm, testT0, config, ""); err != nil {
		t.Fatalf("shared init: %+v", err)
	}
	return dir
}

func checkAs(t *testing.T, dir string, request Request, now, brokerID string, lockTimeoutMS int64) (map[string]any, *Error) {
	t.Helper()
	return Check(dir, request, Options{
		Now:           now,
		BrokerID:      brokerID,
		LockTimeoutMS: lockTimeoutMS,
	})
}

func TestSharedFNVVectors(t *testing.T) {
	if got := FNV1a64("hello"); got != 0xa430d84680aabd0b {
		t.Fatalf("FNV hello = %x", got)
	}
	if got := FNV1a64("a"); got != 0xaf63dc4c8601ec8c {
		t.Fatalf("FNV a = %x", got)
	}
	if got := FNV1a64("grant:" + testGrant); got != 0x477568a4aaf502ed {
		t.Fatalf("FNV grant = %x", got)
	}
	for _, count := range []int{1, 4, 16, 64} {
		shard := GrantShard(testGrant, count)
		if shard < 0 || shard >= count {
			t.Fatalf("shard %d out of [0,%d)", shard, count)
		}
		if shard != GrantShard(testGrant, count) {
			t.Fatal("shard selection is not stable")
		}
	}
}

func TestSharedInitWritesManifestOnly(t *testing.T) {
	dir := initSharedTest(t, testSharedConfig(4, 0))
	if _, err := os.Stat(sharedManifestPath(dir)); err != nil {
		t.Fatalf("manifest missing: %v", err)
	}
	if _, err := os.Stat(path(dir)); !os.IsNotExist(err) {
		t.Fatal("shared init must not create the local grant state file")
	}
	manifest, err := loadManifest(dir, nil)
	if err != nil {
		t.Fatalf("load manifest: %+v", err)
	}
	if manifest.ShardCount != 4 || manifest.Format != SharedFormat {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	if _, err := Init(dir, nil, testT0, nil, "enforce"); err == nil || err.Reason != "grant_quota_exists" {
		t.Fatalf("shared re-init must fail with grant_quota_exists, got %+v", err)
	}
}

func TestSharedCheckCountsExactlyTheLimit(t *testing.T) {
	dir := initSharedTest(t, testSharedConfig(1, 1))
	request := Request{GrantID: testGrant, Limit: int64Ptr(2)}
	first, err := checkAs(t, dir, request, testT0, "broker-a", 2_000)
	if err != nil || !allowed(t, first) {
		t.Fatalf("first: %+v %+v", first, err)
	}
	second, err := checkAs(t, dir, request, at(testT0, time.Second), "broker-a", 2_000)
	if err != nil || !allowed(t, second) {
		t.Fatalf("second: %+v %+v", second, err)
	}
	third, err := checkAs(t, dir, request, at(testT0, 2*time.Second), "broker-a", 2_000)
	if err != nil || allowed(t, third) {
		t.Fatalf("third must deny: %+v %+v", third, err)
	}
	report, reportErr := Report(dir, at(testT0, 2*time.Second))
	if reportErr != nil {
		t.Fatalf("report: %+v", reportErr)
	}
	counters := report["counters"].(map[string]any)
	if counters["accepted"].(int64) != 2 || counters["rejected"].(int64) != 1 {
		t.Fatalf("unexpected counters: %+v", counters)
	}
	buckets := report["buckets"].([]map[string]any)
	if len(buckets) != 1 || buckets[0]["used"].(int64) != 2 || buckets[0]["remaining"].(int64) != 0 {
		t.Fatalf("unexpected buckets: %+v", buckets)
	}
}

func TestSharedConcurrentChecksAdmitExactlyTheLimit(t *testing.T) {
	dir := initSharedTest(t, testSharedConfig(1, 1))
	limit := int64(8)
	var wait sync.WaitGroup
	results := make(chan bool, 20)
	for index := 0; index < 20; index++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: &limit}, testT0, "broker-a", 5_000)
			if err != nil {
				results <- false
				return
			}
			results <- allowed(t, result)
		}()
	}
	wait.Wait()
	close(results)
	admitted := 0
	for value := range results {
		if value {
			admitted++
		}
	}
	if admitted != int(limit) {
		t.Fatalf("admitted %d, want %d", admitted, limit)
	}
}

func TestSharedLockTimeoutAndStaleTakeover(t *testing.T) {
	dir := initSharedTest(t, testSharedConfig(1, 1))
	shard := GrantShard(testGrant, 1)
	lockFile := sharedLockPath(dir, shard)
	if err := os.WriteFile(lockFile, []byte(`{"pid":999999,"token":"held"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(2)}, testT0, "broker-a", 80)
	expectError(t, err, "E_UNAVAILABLE", "grant_quota_lock_timeout")
	if _, statErr := os.Stat(lockFile); statErr != nil {
		t.Fatal("live lock must not be removed")
	}
	old := time.Now().Add(-time.Minute)
	if err := os.Chtimes(lockFile, old, old); err != nil {
		t.Fatal(err)
	}
	result, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(2)}, testT0, "broker-a", 500)
	if err != nil || !allowed(t, result) {
		t.Fatalf("stale takeover: %+v %+v", result, err)
	}
	if _, statErr := os.Stat(lockFile); !os.IsNotExist(statErr) {
		t.Fatal("taken-over lock must be released")
	}
}

func TestSharedLeaseHeldAndClose(t *testing.T) {
	dir := initSharedTest(t, testSharedConfig(1, 4))
	first, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(8)}, testT0, "broker-a", 2_000)
	if err != nil || !allowed(t, first) {
		t.Fatalf("first: %+v %+v", first, err)
	}
	held, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(8)}, at(testT0, time.Second), "broker-b", 100)
	if err != nil {
		t.Fatalf("held must be a decision, got error %+v", err)
	}
	if allowed(t, held) || held["reason"] != "quota_lease_held" {
		t.Fatalf("expected quota_lease_held, got %+v", held)
	}
	closed := CloseSharedRuntime(dir, "broker-a", at(testT0, time.Second))
	if closed["released"].(int) != 1 || closed["wasted"].(int64) != 3 {
		t.Fatalf("unexpected close result: %+v", closed)
	}
	second, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(8)}, at(testT0, 2*time.Second), "broker-b", 2_000)
	if err != nil || !allowed(t, second) {
		t.Fatalf("second: %+v %+v", second, err)
	}
	report, reportErr := Report(dir, at(testT0, 2*time.Second))
	if reportErr != nil {
		t.Fatal(reportErr)
	}
	counters := report["counters"].(map[string]any)
	if counters["reserved_waste"].(int64) != 3 || counters["reservations"].(int64) != 2 {
		t.Fatalf("unexpected counters: %+v", counters)
	}
}

func TestSharedFailoverNeverExceedsTheCap(t *testing.T) {
	config := testSharedConfig(1, 4)
	config.Shared.LeaseTTLMS = 1_000
	config.Shared.RenewMS = 200
	dir := initSharedTest(t, config)
	first, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(8)}, testT0, "broker-a", 2_000)
	if err != nil || !allowed(t, first) {
		t.Fatalf("first: %+v %+v", first, err)
	}
	takeover := at(testT0, 6*time.Second)
	admitted := 0
	for index := 0; index < 5; index++ {
		result, checkErr := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(8)}, takeover, "broker-b", 2_000)
		if checkErr != nil {
			t.Fatalf("broker-b check: %+v", checkErr)
		}
		if allowed(t, result) {
			admitted++
		}
	}
	if admitted != 4 {
		t.Fatalf("broker-b admitted %d, want 4", admitted)
	}
	stale, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(8)}, takeover, "broker-a", 100)
	if err != nil {
		t.Fatalf("stale check must be a decision: %+v", err)
	}
	if allowed(t, stale) {
		t.Fatalf("stale owner must not be admitted: %+v", stale)
	}
	report, reportErr := Report(dir, takeover)
	if reportErr != nil {
		t.Fatal(reportErr)
	}
	buckets := report["buckets"].([]map[string]any)
	if buckets[0]["used"].(int64) != 8 || buckets[0]["remaining"].(int64) != 0 {
		t.Fatalf("durable bucket must be capped: %+v", buckets)
	}
}

func TestSharedReservationWasteOnWindowRollover(t *testing.T) {
	config := testSharedConfig(1, 4)
	config.Shared.LeaseTTLMS = 10_000
	config.Shared.RenewMS = 1_000
	dir := initSharedTest(t, config)
	first, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(8)}, testT0, "broker-a", 2_000)
	if err != nil || !allowed(t, first) {
		t.Fatalf("first: %+v %+v", first, err)
	}
	rolled, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(8)}, at(testT0, time.Minute), "broker-a", 2_000)
	if err != nil || !allowed(t, rolled) {
		t.Fatalf("rollover: %+v %+v", rolled, err)
	}
	report, reportErr := Report(dir, at(testT0, time.Minute))
	if reportErr != nil {
		t.Fatal(reportErr)
	}
	counters := report["counters"].(map[string]any)
	if counters["reserved_waste"].(int64) != 3 || counters["reservations"].(int64) != 2 {
		t.Fatalf("unexpected counters: %+v", counters)
	}
	buckets := report["buckets"].([]map[string]any)
	if buckets[0]["window_start_ms"].(int64) != parseCanonicalMS(at(testT0, time.Minute)) {
		t.Fatalf("unexpected window: %+v", buckets[0])
	}
	if buckets[0]["used"].(int64) != 4 {
		t.Fatalf("unexpected bucket: %+v", buckets[0])
	}
}

func TestSharedObserveAndDryRunDoNotConsume(t *testing.T) {
	observeConfig := testSharedConfig(2, 1)
	observeConfig.Mode = "observe"
	observeDir := initSharedTest(t, observeConfig)
	for index := 0; index < 5; index++ {
		result, err := checkAs(t, observeDir, Request{GrantID: testGrant, Limit: int64Ptr(1)}, testT0, "observer", 2_000)
		if err != nil || !allowed(t, result) {
			t.Fatalf("observe: %+v %+v", result, err)
		}
		if result["grant"].(map[string]any)["status"] != "observe" {
			t.Fatalf("unexpected observe summary: %+v", result)
		}
	}
	if _, err := os.Stat(sharedShardPath(observeDir, GrantShard(testGrant, 2))); !os.IsNotExist(err) {
		t.Fatal("observe must not create a shard")
	}

	dryDir := initSharedTest(t, testSharedConfig(1, 1))
	for index := 0; index < 2; index++ {
		result, err := Check(dryDir, Request{GrantID: testGrant, Limit: int64Ptr(1)},
			Options{Now: testT0, DryRun: true, BrokerID: "p"})
		if err != nil || !allowed(t, result) {
			t.Fatalf("dry-run: %+v %+v", result, err)
		}
	}
	if _, err := os.Stat(sharedShardPath(dryDir, GrantShard(testGrant, 1))); !os.IsNotExist(err) {
		t.Fatal("dry-run must not create a shard")
	}
	real, err := checkAs(t, dryDir, Request{GrantID: testGrant, Limit: int64Ptr(1)}, testT0, "p", 2_000)
	if err != nil || !allowed(t, real) {
		t.Fatalf("real: %+v %+v", real, err)
	}
	denied, err := Check(dryDir, Request{GrantID: testGrant, Limit: int64Ptr(1)},
		Options{Now: testT0, DryRun: true, BrokerID: "p"})
	if err != nil {
		t.Fatal(err)
	}
	if allowed(t, denied) || denied["code"] != "E_RATE_LIMIT" {
		t.Fatalf("dry-run after exhaustion must deny: %+v", denied)
	}
}

func TestSharedLocalConfigStaysCompatible(t *testing.T) {
	raw := []byte(`{"format":"mf-grant-quota-config/1","mode":"enforce","window_ms":60000,"absent":"unlimited","default_limit":null,"store":{"kind":"local"},"metrics":{"enabled":true}}`)
	config, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("M2.2 local config must parse: %+v", err)
	}
	if config.Store.Kind != "local" || config.Shared != nil {
		t.Fatalf("unexpected config: %+v", config)
	}
	dir := t.TempDir()
	if _, err := Init(dir, nil, testT0, config, ""); err != nil {
		t.Fatalf("init local: %+v", err)
	}
	saved, readErr := os.ReadFile(configPath(dir))
	if readErr != nil {
		t.Fatal(readErr)
	}
	var parsed map[string]any
	if jsonErr := json.Unmarshal(saved, &parsed); jsonErr != nil {
		t.Fatal(jsonErr)
	}
	if _, exists := parsed["shared"]; exists {
		t.Fatalf("local config must not grow a shared key: %s", saved)
	}
}

func TestSharedMismatchCorruptAndProbeFailClosed(t *testing.T) {
	dir := initSharedTest(t, testSharedConfig(2, 1))
	config, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	config.Shared.ShardCount = 4
	if saveErr := SaveConfig(dir, config); saveErr != nil {
		t.Fatal(saveErr)
	}
	_, checkErr := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(1)}, testT0, "p", 2_000)
	expectError(t, checkErr, "E_POLICY", "quota_shard_mismatch")

	bad := initSharedTest(t, testSharedConfig(1, 1))
	shard := GrantShard(testGrant, 1)
	if err := os.WriteFile(sharedShardPath(bad, shard), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, corruptErr := checkAs(t, bad, Request{GrantID: testGrant, Limit: int64Ptr(1)}, testT0, "p", 2_000)
	expectError(t, corruptErr, "E_UNAVAILABLE", "grant_quota_state_corrupt")

	unsupported := t.TempDir()
	if err := os.WriteFile(sharedDir(unsupported), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, initErr := Init(unsupported, nil, testT0, testSharedConfig(1, 1), "enforce")
	expectError(t, initErr, "E_POLICY", "quota_store_unsupported")
}

func TestSharedReportShowVerify(t *testing.T) {
	dir := initSharedTest(t, testSharedConfig(2, 1))
	if _, err := checkAs(t, dir, Request{GrantID: testGrant, Limit: int64Ptr(2)}, testT0, "p", 2_000); err != nil {
		t.Fatal(err)
	}
	if _, err := checkAs(t, dir, Request{GrantID: testGrant2, Limit: int64Ptr(1)}, testT0, "p", 2_000); err != nil {
		t.Fatal(err)
	}
	report, err := Report(dir, testT0)
	if err != nil {
		t.Fatal(err)
	}
	if report["store"] != "shared" || len(report["buckets"].([]map[string]any)) != 2 {
		t.Fatalf("unexpected report: %+v", report)
	}
	manifest := report["manifest"].(map[string]any)
	if manifest["shard_count"].(int) != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
	show, err := Show(dir, testT0)
	if err != nil {
		t.Fatal(err)
	}
	showConfig := show["config"].(map[string]any)
	if showConfig["store"].(map[string]any)["kind"] != "shared" {
		t.Fatalf("unexpected show config: %+v", showConfig)
	}
	verify, err := Verify(dir)
	if err != nil {
		t.Fatal(err)
	}
	if verify["store"] != "shared" || verify["shard_count"].(int) != 2 || verify["buckets"].(int) != 2 {
		t.Fatalf("unexpected verify: %+v", verify)
	}
	if verify["max_epoch"].(int64) < 1 {
		t.Fatalf("unexpected epoch: %+v", verify)
	}
}

func TestSharedForeignLeaseIsVisible(t *testing.T) {
	dir := initSharedTest(t, testSharedConfig(1, 1))
	shard := GrantShard(testGrant, 1)
	lease := &Lease{
		Format:     LeaseFormat,
		Shard:      shard,
		Owner:      "broker-other",
		OwnerBoot:  "0123456789abcdef",
		Epoch:      7,
		AcquiredAt: testT0,
		RenewedAt:  testT0,
		ExpiresAt:  at(testT0, time.Second),
		TTLMS:      5_000,
	}
	if err := saveSharedLease(dir, shard, lease); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadSharedLease(dir, shard)
	if err != nil || loaded.Epoch != 7 {
		t.Fatalf("load lease: %+v %+v", loaded, err)
	}
	if checkpoint, cpErr := loadSharedShard(dir, shard, 1); cpErr != nil || checkpoint != nil {
		t.Fatalf("missing shard must be nil: %+v %+v", checkpoint, cpErr)
	}
}

func int64Ptr(value int64) *int64 {
	return &value
}

var _ = filepath.Join
