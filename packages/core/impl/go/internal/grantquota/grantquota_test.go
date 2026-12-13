package grantquota

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

const (
	testRealm  = "win-a"
	testT0     = "2026-12-14T04:00:00.000Z"
	testGrant  = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testGrant2 = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71"
	testLease  = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testLease2 = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71"
)

func at(t0 string, offset time.Duration) string {
	parsed, err := time.Parse(time.RFC3339Nano, t0)
	if err != nil {
		panic(err)
	}
	return parsed.Add(offset).UTC().Format("2006-01-02T15:04:05.000Z")
}

func testLeaseView() *RoleLease {
	return &RoleLease{
		Role:      "ops",
		RoleEpoch: 1,
		Fence:     1,
		LeaseID:   testLease,
		ExpiresAt: at(testT0, 4*time.Minute),
	}
}

func initTestStore(t *testing.T, mode string, config *Config) string {
	t.Helper()
	dir := t.TempDir()
	realm := testRealm
	if _, err := Init(dir, &realm, testT0, config, mode); err != nil {
		t.Fatalf("init: %+v", err)
	}
	return dir
}

func check(t *testing.T, dir string, request Request, now string) (map[string]any, *Error) {
	t.Helper()
	result, err := Check(dir, request, Options{Now: now})
	return result, err
}

func allowed(t *testing.T, result map[string]any) bool {
	t.Helper()
	value, ok := result["allowed"].(bool)
	if !ok {
		t.Fatalf("decision has no bool allowed: %+v", result)
	}
	return value
}

func expectError(t *testing.T, err *Error, code, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s/%s, got nil", code, reason)
	}
	if err.Code != code || err.Reason != reason {
		t.Fatalf("expected %s/%s, got %s/%s (%s)", code, reason, err.Code, err.Reason, err.Message)
	}
}

func TestInitWritesSeparateStrictFiles(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	if _, err := os.Stat(configPath(dir)); err != nil {
		t.Fatalf("config missing: %v", err)
	}
	if _, err := os.Stat(path(dir)); err != nil {
		t.Fatalf("state missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "quota.json")); !os.IsNotExist(err) {
		t.Fatal("grant init must not create the v1 quota state")
	}
	config, err := LoadConfig(dir)
	if err != nil {
		t.Fatalf("load config: %+v", err)
	}
	if config.Mode != "enforce" || config.WindowMS != WindowMS || config.Store.Kind != "local" {
		t.Fatalf("unexpected config: %+v", config)
	}
	state, err := Load(dir)
	if err != nil {
		t.Fatalf("load state: %+v", err)
	}
	if len(state.Buckets) != 0 || state.Audit[0].Op != "init" {
		t.Fatalf("unexpected state: %+v", state)
	}
	if _, err := Init(dir, nil, testT0, nil, "enforce"); err == nil || err.Reason != "grant_quota_exists" {
		t.Fatalf("re-init must fail with grant_quota_exists, got %+v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	enabled := true
	window := int64(1000)
	limit := int64(2)
	cases := []struct {
		name   string
		config *Config
		reason string
	}{
		{"bad mode", &Config{Format: ConfigFormat, Mode: "bogus", WindowMS: WindowMS, Absent: "unlimited",
			Store: &StoreConfig{Kind: "local"}, Metrics: &MetricsConfig{Enabled: &enabled}}, "grant_quota_config_invalid"},
		{"bad window", &Config{Format: ConfigFormat, Mode: "enforce", WindowMS: window, Absent: "unlimited",
			Store: &StoreConfig{Kind: "local"}, Metrics: &MetricsConfig{Enabled: &enabled}}, "grant_quota_config_invalid"},
		{"absent default missing limit", &Config{Format: ConfigFormat, Mode: "enforce", WindowMS: WindowMS, Absent: "default",
			Store: &StoreConfig{Kind: "local"}, Metrics: &MetricsConfig{Enabled: &enabled}}, "grant_quota_config_invalid"},
		{"default limit with unlimited", &Config{Format: ConfigFormat, Mode: "enforce", WindowMS: WindowMS, Absent: "unlimited",
			DefaultLimit: &limit, Store: &StoreConfig{Kind: "local"}, Metrics: &MetricsConfig{Enabled: &enabled}}, "grant_quota_config_invalid"},
		{"shared store without shared block", &Config{Format: ConfigFormat, Mode: "enforce", WindowMS: WindowMS, Absent: "unlimited",
			Store: &StoreConfig{Kind: "shared"}, Metrics: &MetricsConfig{Enabled: &enabled}}, "grant_quota_config_invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			_, err := Init(dir, nil, testT0, tc.config, "")
			expectError(t, err, "E_POLICY", tc.reason)
		})
	}

	raw := []byte(`{"format":"mf-grant-quota-config/1","mode":"enforce","window_ms":60000,"absent":"unlimited","default_limit":null,"store":{"kind":"local"},"metrics":{"enabled":true},"extra":1}`)
	_, err := ParseConfig(raw)
	expectError(t, err, "E_POLICY", "grant_quota_config_invalid")
	valid := []byte(`{"format":"mf-grant-quota-config/1","mode":"enforce","window_ms":60000,"absent":"default","default_limit":2,"store":{"kind":"local"},"metrics":{"enabled":true}}`)
	config, err := ParseConfig(valid)
	if err != nil || *config.DefaultLimit != 2 {
		t.Fatalf("parse default config: %+v %+v", config, err)
	}
}

func TestMissingAndUnlimitedDoNotWrite(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	before, readErr := os.ReadFile(path(dir))
	if readErr != nil {
		t.Fatal(readErr)
	}
	result, err := check(t, dir, Request{}, testT0)
	if err != nil {
		t.Fatalf("absent: %+v", err)
	}
	summary := result["grant"].(map[string]any)
	if !allowed(t, result) || summary["status"] != "absent" {
		t.Fatalf("absent decision: %+v", result)
	}
	result, err = check(t, dir, Request{GrantID: testGrant}, testT0)
	if err != nil {
		t.Fatalf("unlimited: %+v", err)
	}
	summary = result["grant"].(map[string]any)
	if !allowed(t, result) || summary["status"] != "unlimited" {
		t.Fatalf("unlimited decision: %+v", result)
	}
	after, readErr := os.ReadFile(path(dir))
	if readErr != nil {
		t.Fatal(readErr)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("no-grant/unlimited checks must not write state")
	}
	state, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	if len(state.Buckets) != 0 {
		t.Fatal("no bucket may be created")
	}
}

func TestOverLimitAndRetry(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	request := Request{GrantID: testGrant, Limit: intPtr(2), RoleLease: testLeaseView()}
	for i := 0; i < 2; i++ {
		result, err := check(t, dir, request, testT0)
		if err != nil || !allowed(t, result) {
			t.Fatalf("check %d: %+v %+v", i, result, err)
		}
	}
	result, err := check(t, dir, request, testT0)
	if err != nil {
		t.Fatalf("deny: %+v", err)
	}
	if allowed(t, result) || result["code"] != "E_RATE_LIMIT" || result["retry_after_ms"].(int64) != 60_000 {
		t.Fatalf("expected E_RATE_LIMIT with 60000 retry, got %+v", result)
	}
	state, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	if state.Counters.Accepted != 2 || state.Counters.Rejected != 1 || state.Counters.ByCode["E_RATE_LIMIT"] != 1 {
		t.Fatalf("unexpected counters: %+v", state.Counters)
	}

	bad := []Request{
		{GrantID: testGrant, Limit: intPtr(0), RoleLease: testLeaseView()},
		{GrantID: testGrant, Limit: intPtr(60_001), RoleLease: testLeaseView()},
		{Limit: intPtr(1), RoleLease: testLeaseView()},
		{GrantID: "grant-not-a-uuid", Limit: intPtr(1)},
	}
	reasons := []string{"grant_quota_invalid", "grant_quota_invalid", "invalid_grant_quota_request", "invalid_grant_id"}
	for index, request := range bad {
		_, err := check(t, dir, request, testT0)
		if err == nil || err.Reason != reasons[index] {
			t.Fatalf("case %d: expected %s, got %+v", index, reasons[index], err)
		}
	}
}

func TestWindowBoundaryAndRollback(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	request := Request{GrantID: testGrant, Limit: intPtr(1), RoleLease: testLeaseView()}
	result, err := check(t, dir, request, testT0)
	if err != nil || !allowed(t, result) {
		t.Fatalf("first: %+v %+v", result, err)
	}
	result, err = check(t, dir, request, at(testT0, 59_999*time.Millisecond))
	if err != nil {
		t.Fatalf("last ms: %+v", err)
	}
	if allowed(t, result) || result["retry_after_ms"].(int64) != 100 {
		t.Fatalf("expected 100 ms clamp, got %+v", result)
	}
	result, err = check(t, dir, request, at(testT0, time.Minute))
	if err != nil || !allowed(t, result) {
		t.Fatalf("next window: %+v %+v", result, err)
	}

	later := initTestStore(t, "enforce", nil)
	two := Request{GrantID: testGrant, Limit: intPtr(2), RoleLease: testLeaseView()}
	for i := 0; i < 2; i++ {
		result, err = check(t, later, two, at(testT0, 2*time.Minute))
		if err != nil || !allowed(t, result) {
			t.Fatalf("spend %d: %+v %+v", i, result, err)
		}
	}
	result, err = check(t, later, two, at(testT0, time.Minute))
	if err != nil {
		t.Fatalf("rollback: %+v", err)
	}
	if allowed(t, result) || result["retry_after_ms"].(int64) != 60_000 {
		t.Fatalf("expected rollback deny, got %+v", result)
	}
	summary := result["grant"].(map[string]any)
	if summary["window_start_ms"].(int64) != mustMillis(t, at(testT0, 2*time.Minute)) {
		t.Fatalf("window start moved: %+v", summary)
	}
	state, err := Load(later)
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	if state.Counters.ClockRollback != 1 {
		t.Fatalf("clock_rollback: %+v", state.Counters)
	}
	result, err = check(t, later, two, at(testT0, 3*time.Minute))
	if err != nil || !allowed(t, result) {
		t.Fatalf("new window after rollback: %+v %+v", result, err)
	}
}

func mustMillis(t *testing.T, iso string) int64 {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339Nano, iso)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.UnixMilli()
}

func TestRoleLeaseAndFence(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	result, err := check(t, dir, Request{GrantID: testGrant, Limit: intPtr(1)}, testT0)
	if err != nil {
		t.Fatalf("missing lease: %+v", err)
	}
	if allowed(t, result) || result["reason"] != "quota_role_lease_unavailable" || result["retry_after_ms"].(int64) != 1_000 {
		t.Fatalf("missing lease decision: %+v", result)
	}
	expired := testLeaseView()
	expired.ExpiresAt = testT0
	result, err = check(t, dir, Request{GrantID: testGrant, Limit: intPtr(1), RoleLease: expired}, testT0)
	if err != nil || allowed(t, result) || result["reason"] != "quota_role_lease_expired" {
		t.Fatalf("expired lease decision: %+v %+v", result, err)
	}

	result, err = check(t, dir, Request{GrantID: testGrant, Limit: intPtr(2), RoleLease: testLeaseView()}, testT0)
	if err != nil || !allowed(t, result) {
		t.Fatalf("allowed: %+v %+v", result, err)
	}
	changed := testLeaseView()
	changed.RoleEpoch = 2
	changed.Fence = 2
	changed.LeaseID = testLease2
	result, err = check(t, dir, Request{GrantID: testGrant, Limit: intPtr(2), RoleLease: changed}, testT0)
	if err != nil || allowed(t, result) || result["reason"] != "quota_role_fence_changed" {
		t.Fatalf("fence change decision: %+v %+v", result, err)
	}
	state, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	if state.Buckets["grant:"+testGrant].Used != 1 {
		t.Fatalf("fence denial consumed a unit: %+v", state.Buckets)
	}
}

func TestMultipleRolesCountIndependently(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	ops := testLeaseView()
	worker := testLeaseView()
	worker.Role = "worker"
	worker.LeaseID = testLease2
	opsRequest := Request{GrantID: testGrant, Limit: intPtr(1), RoleLease: ops}
	workerRequest := Request{GrantID: testGrant2, Limit: intPtr(1), RoleLease: worker}
	if result, err := check(t, dir, opsRequest, testT0); err != nil || !allowed(t, result) {
		t.Fatalf("ops: %+v %+v", result, err)
	}
	if result, err := check(t, dir, opsRequest, testT0); err != nil || allowed(t, result) {
		t.Fatalf("ops second: %+v %+v", result, err)
	}
	if result, err := check(t, dir, workerRequest, testT0); err != nil || !allowed(t, result) {
		t.Fatalf("worker: %+v %+v", result, err)
	}
	state, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	if state.Buckets["grant:"+testGrant2].Used != 1 {
		t.Fatalf("worker bucket: %+v", state.Buckets)
	}
}

func TestObserveShadowNeverConsumes(t *testing.T) {
	dir := initTestStore(t, "observe", nil)
	request := Request{GrantID: testGrant, Limit: intPtr(1), RoleLease: testLeaseView()}
	first, err := check(t, dir, request, testT0)
	if err != nil || !allowed(t, first) {
		t.Fatalf("first observe: %+v %+v", first, err)
	}
	second, err := check(t, dir, request, testT0)
	if err != nil || !allowed(t, second) {
		t.Fatalf("second observe: %+v %+v", second, err)
	}
	summary := second["grant"].(map[string]any)
	if summary["would_deny"] != true || summary["shadow_used"].(int64) != 1 {
		t.Fatalf("observe summary: %+v", summary)
	}
	state, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	bucket := state.Buckets["grant:"+testGrant]
	if bucket == nil || bucket.Used != 0 || bucket.ShadowUsed != 1 {
		t.Fatalf("observe bucket: %+v", bucket)
	}
	if state.Counters.Accepted != 0 || state.Counters.Rejected != 0 || state.Counters.WouldDeny != 1 {
		t.Fatalf("observe counters: %+v", state.Counters)
	}
}

func TestLockTimeoutAndStaleTakeover(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	if err := os.WriteFile(lockPath(dir), []byte(`{"pid":1,"token":"test-holder"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Check(dir, Request{GrantID: testGrant, Limit: intPtr(1), RoleLease: testLeaseView()},
		Options{Now: testT0, LockTimeoutMS: 50})
	expectError(t, err, "E_UNAVAILABLE", "grant_quota_lock_timeout")
	if removeErr := os.Remove(lockPath(dir)); removeErr != nil {
		t.Fatal(removeErr)
	}
	old := time.Now().Add(-time.Minute)
	if err := os.WriteFile(lockPath(dir), []byte(`{"pid":999999,"token":"stale"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(lockPath(dir), old, old); err != nil {
		t.Fatal(err)
	}
	result, err := Check(dir, Request{GrantID: testGrant, Limit: intPtr(1), RoleLease: testLeaseView()},
		Options{Now: testT0, LockStaleMS: 1_000})
	if err != nil || !allowed(t, result) {
		t.Fatalf("stale takeover: %+v %+v", result, err)
	}
	if _, statErr := os.Stat(lockPath(dir)); !os.IsNotExist(statErr) {
		t.Fatal("the taken-over lock must be released")
	}
}

func TestConcurrentChecksAdmitExactlyTheLimit(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	request := Request{GrantID: testGrant, Limit: intPtr(10), RoleLease: testLeaseView()}
	var wait sync.WaitGroup
	results := make([]bool, 16)
	for index := 0; index < 16; index++ {
		wait.Add(1)
		go func(index int) {
			defer wait.Done()
			result, err := Check(dir, request, Options{Now: testT0, LockTimeoutMS: 5_000})
			if err != nil {
				t.Errorf("check %d: %+v", index, err)
				return
			}
			results[index] = result["allowed"].(bool)
		}(index)
	}
	wait.Wait()
	admitted := 0
	for _, value := range results {
		if value {
			admitted++
		}
	}
	if admitted != 10 {
		t.Fatalf("expected exactly 10 admissions, got %d", admitted)
	}
	state, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %+v", err)
	}
	if state.Counters.Accepted != 10 || state.Counters.Rejected != 6 {
		t.Fatalf("counters: %+v", state.Counters)
	}
}

func TestCorruptStateFailsClosed(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	request := Request{GrantID: testGrant, Limit: intPtr(2), RoleLease: testLeaseView()}
	if result, err := check(t, dir, request, testT0); err != nil || !allowed(t, result) {
		t.Fatalf("prime: %+v %+v", result, err)
	}
	raw, err := os.ReadFile(path(dir))
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	buckets := parsed["buckets"].(map[string]any)
	bucket := buckets["grant:"+testGrant].(map[string]any)
	bucket["used"] = 99
	corrupted, _ := json.Marshal(parsed)
	if err := os.WriteFile(path(dir), corrupted, 0o600); err != nil {
		t.Fatal(err)
	}
	_, checkErr := check(t, dir, request, testT0)
	expectError(t, checkErr, "E_UNAVAILABLE", "grant_quota_state_corrupt")
}

func TestReportShowVerify(t *testing.T) {
	dir := initTestStore(t, "enforce", nil)
	if result, err := check(t, dir, Request{GrantID: testGrant, Limit: intPtr(2), RoleLease: testLeaseView()}, testT0); err != nil || !allowed(t, result) {
		t.Fatalf("prime: %+v %+v", result, err)
	}
	report, err := Report(dir, testT0)
	if err != nil {
		t.Fatalf("report: %+v", err)
	}
	if report["format"] != Format || report["counters"].(map[string]any)["accepted"].(int64) != 1 {
		t.Fatalf("report: %+v", report)
	}
	show, err := Show(dir, testT0)
	if err != nil {
		t.Fatalf("show: %+v", err)
	}
	if show["config"].(map[string]any)["window_ms"] != int64(WindowMS) {
		t.Fatalf("show config: %+v", show)
	}
	verify, err := Verify(dir)
	if err != nil {
		t.Fatalf("verify: %+v", err)
	}
	if verify["valid"] != true || verify["buckets"].(int) != 1 {
		t.Fatalf("verify: %+v", verify)
	}
}
