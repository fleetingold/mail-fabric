package grantquota

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func testPartitionConfig(brokerCount, brokerIndex int, mode string) *Config {
	enabled := true
	return &Config{
		Format:   ConfigFormat,
		Mode:     mode,
		WindowMS: WindowMS,
		Absent:   "unlimited",
		Store:    &StoreConfig{Kind: "partitioned"},
		Partition: &PartitionConfig{
			BrokerCount: brokerCount,
			BrokerIndex: brokerIndex,
		},
		Metrics: &MetricsConfig{Enabled: &enabled},
	}
}

func initPartitionStoreForTest(t *testing.T, brokerCount, brokerIndex int, mode string) string {
	t.Helper()
	dir := t.TempDir()
	realm := testRealm
	if _, err := Init(dir, &realm, testT0, testPartitionConfig(brokerCount, brokerIndex, mode), ""); err != nil {
		t.Fatalf("init partitioned: %+v", err)
	}
	return dir
}

func TestPartitionShare(t *testing.T) {
	cases := []struct {
		limit        int64
		count, index int
		want         int64
	}{
		{10, 4, 0, 3}, {10, 4, 1, 3}, {10, 4, 2, 2}, {10, 4, 3, 2},
		{10, 3, 0, 4}, {10, 3, 1, 3}, {10, 3, 2, 3},
		{1, 4, 0, 1}, {1, 4, 1, 0}, {1, 4, 3, 0},
		{2, 4, 0, 1}, {2, 4, 1, 1}, {2, 4, 2, 0},
		{60_000, 256, 0, 235}, {60_000, 256, 255, 234},
	}
	for _, test := range cases {
		if got := PartitionShare(test.limit, test.count, test.index); got != test.want {
			t.Fatalf("PartitionShare(%d,%d,%d) = %d, want %d", test.limit, test.count, test.index, got, test.want)
		}
	}
	for _, limit := range []int64{1, 2, 7, 10, 30, 60_000} {
		for _, count := range []int{1, 2, 3, 4, 8, 256} {
			var sum int64
			for index := 0; index < count; index++ {
				share := PartitionShare(limit, count, index)
				if share > (limit+int64(count)-1)/int64(count) {
					t.Fatalf("share %d exceeds ceil for limit=%d count=%d", share, limit, count)
				}
				sum += share
			}
			if sum != limit {
				t.Fatalf("shares sum to %d, want %d (limit=%d count=%d)", sum, limit, limit, count)
			}
		}
	}
}

func TestPartitionConfigIsStrict(t *testing.T) {
	valid := map[string]any{
		"format":        ConfigFormat,
		"mode":          "enforce",
		"window_ms":     WindowMS,
		"absent":        "unlimited",
		"default_limit": nil,
		"store":         map[string]any{"kind": "partitioned"},
		"partition":     map[string]any{"broker_count": 4, "broker_index": 2},
		"metrics":       map[string]any{"enabled": true},
	}
	raw, _ := json.Marshal(valid)
	config, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("valid partition config rejected: %+v", err)
	}
	if config.Partition == nil || config.Partition.BrokerCount != 4 || config.Partition.BrokerIndex != 2 {
		t.Fatalf("partition not normalized: %+v", config.Partition)
	}
	invalid := []map[string]any{
		func() map[string]any { copied := copyMap(valid); delete(copied, "partition"); return copied }(),
		func() map[string]any {
			copied := copyMap(valid)
			copied["partition"] = map[string]any{"broker_count": 4, "broker_index": 4}
			return copied
		}(),
		func() map[string]any {
			copied := copyMap(valid)
			copied["partition"] = map[string]any{"broker_count": 0, "broker_index": 0}
			return copied
		}(),
		func() map[string]any {
			copied := copyMap(valid)
			copied["partition"] = map[string]any{"broker_count": 257, "broker_index": 0}
			return copied
		}(),
		func() map[string]any {
			copied := copyMap(valid)
			copied["partition"] = map[string]any{"broker_count": 4, "broker_index": 0, "extra": true}
			return copied
		}(),
		func() map[string]any {
			copied := copyMap(valid)
			copied["store"] = map[string]any{"kind": "local"}
			return copied
		}(),
		func() map[string]any {
			copied := copyMap(valid)
			copied["store"] = map[string]any{"kind": "shared"}
			copied["shared"] = map[string]any{
				"shard_count": 1, "lease_ttl_ms": 5000, "renew_ms": 1000,
				"reserve_block": 0, "lock_timeout_ms": 5000,
			}
			return copied
		}(),
	}
	for index, candidate := range invalid {
		encoded, _ := json.Marshal(candidate)
		if _, err := ParseConfig(encoded); err == nil || err.Code != "E_POLICY" {
			t.Fatalf("invalid config %d was accepted: %+v", index, err)
		}
	}
}

func copyMap(source map[string]any) map[string]any {
	out := map[string]any{}
	for key, value := range source {
		out[key] = value
	}
	return out
}

func TestPartitionInitReportShowVerify(t *testing.T) {
	dir := initPartitionStoreForTest(t, 4, 1, "enforce")
	manifestPath := filepath.Join(dir, PartitionDir, "partition.json")
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("partition manifest missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "shared")); !os.IsNotExist(err) {
		t.Fatalf("partitioned init must not create shared/: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "grant-quota.json")); !os.IsNotExist(err) {
		t.Fatalf("partitioned init must not write a root grant-quota.json: %v", err)
	}

	request := Request{GrantID: testGrant, Limit: intPtr(10), RoleLease: testLeaseView()}
	result, err := Check(dir, request, Options{Now: testT0})
	if err != nil || !allowed(t, result) {
		t.Fatalf("partition check failed: %+v %+v", result, err)
	}
	summary := result["grant"].(map[string]any)
	if summary["limit"].(int64) != 3 {
		t.Fatalf("share limit = %v, want 3", summary["limit"])
	}

	report, reportErr := Report(dir, testT0)
	if reportErr != nil {
		t.Fatalf("report: %+v", reportErr)
	}
	if report["store"] != "partitioned" || report["ok"] != true {
		t.Fatalf("report store: %+v", report)
	}
	partition := report["partition"].(map[string]any)
	if partition["broker_count"] != 4 || partition["broker_index"] != 1 {
		t.Fatalf("report partition: %+v", partition)
	}
	configPart := report["config"].(map[string]any)["partition"].(map[string]any)
	if configPart["broker_index"] != 1 {
		t.Fatalf("report config partition: %+v", configPart)
	}

	show, showErr := Show(dir, testT0)
	if showErr != nil {
		t.Fatalf("show: %+v", showErr)
	}
	showState := show["state"].(map[string]any)
	if showState["store"] != "partitioned" {
		t.Fatalf("show state store: %+v", showState)
	}
	showConfig := show["config"].(map[string]any)
	if showConfig["format"] != ConfigFormat {
		t.Fatalf("show config: %+v", showConfig)
	}

	verify, verifyErr := Verify(dir)
	if verifyErr != nil {
		t.Fatalf("verify: %+v", verifyErr)
	}
	if verify["store"] != "partitioned" || verify["valid"] != true ||
		verify["broker_count"] != 4 || verify["broker_index"] != 1 ||
		verify["buckets"] != 1 {
		t.Fatalf("verify: %+v", verify)
	}

	realm := testRealm
	if _, err := Init(dir, &realm, testT0, nil, ""); err == nil ||
		err.Code != "E_POLICY" || err.Reason != "grant_quota_exists" {
		t.Fatalf("re-init should fail closed: %+v", err)
	}
}

func TestPartitionManifestMismatchFailsClosed(t *testing.T) {
	dir := initPartitionStoreForTest(t, 4, 0, "enforce")
	raw, err := os.ReadFile(configPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]any
	if err := json.Unmarshal(raw, &config); err != nil {
		t.Fatal(err)
	}
	config["partition"] = map[string]any{"broker_count": 4, "broker_index": 1}
	encoded, _ := json.Marshal(config)
	if err := os.WriteFile(configPath(dir), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	request := Request{GrantID: testGrant, Limit: intPtr(10), RoleLease: testLeaseView()}
	if _, checkErr := Check(dir, request, Options{Now: testT0}); checkErr == nil ||
		checkErr.Code != "E_POLICY" || checkErr.Reason != "quota_partition_mismatch" {
		t.Fatalf("check should fail with quota_partition_mismatch: %+v", checkErr)
	}
	if _, reportErr := Report(dir, testT0); reportErr == nil || reportErr.Reason != "quota_partition_mismatch" {
		t.Fatalf("report should fail with quota_partition_mismatch: %+v", reportErr)
	}
	if _, showErr := Show(dir, testT0); showErr == nil || showErr.Reason != "quota_partition_mismatch" {
		t.Fatalf("show should fail with quota_partition_mismatch: %+v", showErr)
	}
	if _, verifyErr := Verify(dir); verifyErr == nil || verifyErr.Reason != "quota_partition_mismatch" {
		t.Fatalf("verify should fail with quota_partition_mismatch: %+v", verifyErr)
	}
}

func TestPartitionConcurrentExactSum(t *testing.T) {
	const limit = 30
	const count = 4
	const attempts = 25
	dirs := make([]string, count)
	for index := 0; index < count; index++ {
		dirs[index] = initPartitionStoreForTest(t, count, index, "enforce")
	}
	results := make([]int, count)
	var wait sync.WaitGroup
	for index := 0; index < count; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			request := Request{GrantID: testGrant, Limit: intPtr(limit), RoleLease: testLeaseView()}
			for attempt := 0; attempt < attempts; attempt++ {
				decision, err := Check(dirs[index], request, Options{Now: testT0})
				if err != nil {
					t.Errorf("worker %d: %+v", index, err)
					return
				}
				if allowed(t, decision) {
					results[index]++
				}
			}
		}(index)
	}
	wait.Wait()
	total := 0
	for index := 0; index < count; index++ {
		total += results[index]
		report, err := Report(dirs[index], testT0)
		if err != nil {
			t.Fatalf("report %d: %+v", index, err)
		}
		buckets := report["buckets"].([]map[string]any)
		if len(buckets) != 1 {
			t.Fatalf("broker %d buckets = %d", index, len(buckets))
		}
		wantShare := PartitionShare(limit, count, index)
		if buckets[0]["limit"].(int64) != wantShare {
			t.Fatalf("broker %d limit = %v, want %d", index, buckets[0]["limit"], wantShare)
		}
		if buckets[0]["used"].(int64) != int64(results[index]) {
			t.Fatalf("broker %d used = %v, admitted %d", index, buckets[0]["used"], results[index])
		}
	}
	if total != limit {
		t.Fatalf("total admitted = %d, want %d", total, limit)
	}
}

func TestPartitionZeroShareObserveAndDryRun(t *testing.T) {
	zero := initPartitionStoreForTest(t, 4, 3, "enforce")
	request := Request{GrantID: testGrant, Limit: intPtr(2), RoleLease: testLeaseView()}
	result, err := Check(zero, request, Options{Now: testT0})
	if err != nil {
		t.Fatal(err)
	}
	if allowed(t, result) {
		t.Fatal("zero-share broker admitted a message")
	}
	report, _ := Report(zero, testT0)
	if report["buckets"].([]map[string]any) != nil && len(report["buckets"].([]map[string]any)) != 0 {
		t.Fatalf("zero share wrote buckets: %+v", report["buckets"])
	}

	observe := initPartitionStoreForTest(t, 2, 0, "observe")
	observeRequest := Request{GrantID: testGrant, Limit: intPtr(3), RoleLease: testLeaseView()}
	for attempt := 0; attempt < 3; attempt++ {
		decision, err := Check(observe, observeRequest, Options{Now: testT0})
		if err != nil || !allowed(t, decision) {
			t.Fatalf("observe denied: %+v %+v", decision, err)
		}
	}
	observeReport, _ := Report(observe, testT0)
	observeSummary := observeReport["counters"].(map[string]any)
	if observeSummary["accepted"].(int64) != 0 || observeSummary["would_deny"].(int64) != 1 {
		t.Fatalf("observe counters: %+v", observeSummary)
	}

	dry := initPartitionStoreForTest(t, 2, 0, "enforce")
	for attempt := 0; attempt < 3; attempt++ {
		decision, err := Check(dry, Request{GrantID: testGrant, Limit: intPtr(4), RoleLease: testLeaseView()},
			Options{Now: testT0, DryRun: true})
		if err != nil || !allowed(t, decision) {
			t.Fatalf("dry-run denied: %+v %+v", decision, err)
		}
	}
	dryReport, _ := Report(dry, testT0)
	if len(dryReport["buckets"].([]map[string]any)) != 0 {
		t.Fatalf("dry-run wrote buckets: %+v", dryReport["buckets"])
	}
}
