package quota

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"mailfabric.local/impl-go/internal/registry"
)

const (
	testRealm = "win-a"
	testT0    = "2026-12-13T04:00:00.000Z"
	testT10   = "2026-12-13T04:00:10.000Z"
	testT20   = "2026-12-13T04:00:20.000Z"
	testT30   = "2026-12-13T04:00:30.000Z"
	testT40   = "2026-12-13T04:00:40.000Z"
	testT60   = "2026-12-13T04:01:00.000Z"
)

func testConfig(t *testing.T, mutate func(*Config)) *Config {
	t.Helper()
	config := DefaultConfig(ptrString(testRealm))
	if mutate != nil {
		mutate(config)
	}
	normalized, err := NormalizeConfig(config)
	if err != nil {
		t.Fatalf("normalize config: %v", err)
	}
	return normalized
}

func initStore(t *testing.T, config *Config) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := Init(dir, ptrString(testRealm), testT0, config); err != nil {
		t.Fatalf("init: %v", err)
	}
	return dir
}

func requireCheck(t *testing.T, dir string, request Request, now string, dryRun bool) map[string]any {
	t.Helper()
	result, err := Check(dir, request, Options{Now: now, DryRun: dryRun})
	if err != nil {
		t.Fatalf("check: %v (%s/%s)", err, err.Code, err.Reason)
	}
	return result
}

func expectQuotaErr(t *testing.T, err *Error, code, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s/%s, got nil", code, reason)
	}
	if err.Code != code || err.Reason != reason {
		t.Fatalf("expected %s/%s, got %s/%s (%s)", code, reason, err.Code, err.Reason, err.Message)
	}
}

func boolField(t *testing.T, result map[string]any, key string) bool {
	t.Helper()
	value, ok := result[key].(bool)
	if !ok {
		t.Fatalf("%s is not a bool: %#v", key, result[key])
	}
	return value
}

func intField(t *testing.T, result map[string]any, key string) int64 {
	t.Helper()
	switch value := result[key].(type) {
	case int64:
		return value
	case int:
		return int64(value)
	default:
		t.Fatalf("%s is not an integer: %#v", key, result[key])
		return 0
	}
}

func stringField(t *testing.T, result map[string]any, key string) string {
	t.Helper()
	value, ok := result[key].(string)
	if !ok {
		t.Fatalf("%s is not a string: %#v", key, result[key])
	}
	return value
}

func counted(result map[string]any) []map[string]any {
	value, _ := result["counted"].([]map[string]any)
	return value
}

func TestTokenBucketBurstAndRefill(t *testing.T) {
	dir := initStore(t, testConfig(t, func(config *Config) {
		config.Dimensions["principal"] = &Rule{Algorithm: "token_bucket", Limit: 1, Burst: 2, WindowMS: 60_000, Mode: "enforce"}
	}))
	check := func(now string) map[string]any {
		return requireCheck(t, dir, Request{Principal: "alice"}, now, false)
	}

	first := check(testT0)
	if !boolField(t, first, "allowed") {
		t.Fatal("first check must pass")
	}
	if remaining := counted(first)[0]["remaining"].(int64); remaining != 1 {
		t.Fatalf("remaining after first = %d, want 1", remaining)
	}
	second := check(testT0)
	if !boolField(t, second, "allowed") {
		t.Fatal("second check must pass")
	}

	third := check(testT0)
	if boolField(t, third, "allowed") {
		t.Fatal("third check must be rejected")
	}
	if code := stringField(t, third, "code"); code != "E_RATE_LIMIT" {
		t.Fatalf("code = %s", code)
	}
	if retry := intField(t, third, "retry_after_ms"); retry != 60_000 {
		t.Fatalf("retry_after_ms = %d, want 60000", retry)
	}
	if key := stringField(t, third, "key"); key != "principal:alice" {
		t.Fatalf("key = %s", key)
	}

	half := check(testT30)
	if boolField(t, half, "allowed") {
		t.Fatal("half-token check must be rejected")
	}
	if retry := intField(t, half, "retry_after_ms"); retry <= 0 || retry > 30_000 {
		t.Fatalf("retry_after_ms = %d", retry)
	}

	refilled := check(testT60)
	if !boolField(t, refilled, "allowed") {
		t.Fatal("a token must be refilled after the window")
	}

	report, err := Report(dir, testT60)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	counters := report["counters"].(map[string]any)
	if accepted := counters["accepted"].(int64); accepted != 3 {
		t.Fatalf("accepted = %d, want 3", accepted)
	}
	if rejected := counters["rejected"].(int64); rejected != 2 {
		t.Fatalf("rejected = %d, want 2", rejected)
	}
	byCode := counters["by_code"].(map[string]any)
	if value := byCode["E_RATE_LIMIT"].(int64); value != 2 {
		t.Fatalf("by_code E_RATE_LIMIT = %d", value)
	}
	audit := report["audit"].([]map[string]any)
	rejections := 0
	for _, entry := range audit {
		if decision, ok := entry["decision"].(*string); ok && decision != nil && *decision == "reject" {
			rejections++
		}
	}
	if rejections != 2 {
		t.Fatalf("audit rejections = %d, want 2", rejections)
	}
}

func TestFixedWindowReset(t *testing.T) {
	dir := initStore(t, testConfig(t, func(config *Config) {
		config.Overrides = append(config.Overrides, &Override{
			ID: "topic:task", Dimension: "topic", Value: "task",
			Algorithm: "fixed_window", Limit: 2, Burst: 0, WindowMS: 60_000, Mode: "enforce",
		})
	}))
	check := func(now string) map[string]any {
		return requireCheck(t, dir, Request{Topic: "task"}, now, false)
	}
	if !boolField(t, check(testT10), "allowed") {
		t.Fatal("first window check must pass")
	}
	if !boolField(t, check(testT20), "allowed") {
		t.Fatal("second window check must pass")
	}
	denied := check(testT30)
	if boolField(t, denied, "allowed") {
		t.Fatal("third window check must be rejected")
	}
	if retry := intField(t, denied, "retry_after_ms"); retry != 30_000 {
		t.Fatalf("retry_after_ms = %d, want 30000", retry)
	}
	if !boolField(t, check(testT60), "allowed") {
		t.Fatal("a new epoch window must reset the counter")
	}
}

func TestMultiDimensionAllOrNothing(t *testing.T) {
	dir := initStore(t, testConfig(t, func(config *Config) {
		config.Dimensions["principal"] = &Rule{Algorithm: "token_bucket", Limit: 1, Burst: 1, WindowMS: 60_000, Mode: "enforce"}
		config.Dimensions["topic"] = &Rule{Algorithm: "token_bucket", Limit: 2, Burst: 2, WindowMS: 60_000, Mode: "enforce"}
	}))
	request := Request{Principal: "alice", Topic: "task"}
	if !boolField(t, requireCheck(t, dir, request, testT0, false), "allowed") {
		t.Fatal("first check must pass")
	}
	denied := requireCheck(t, dir, request, testT0, false)
	if boolField(t, denied, "allowed") {
		t.Fatal("second check must be rejected by the principal bucket")
	}
	if dimension := stringField(t, denied, "dimension"); dimension != "principal" {
		t.Fatalf("dimension = %s", dimension)
	}
	topicOnly := requireCheck(t, dir, Request{Topic: "task"}, testT0, false)
	if !boolField(t, topicOnly, "allowed") {
		t.Fatal("the denied request must not consume a topic token")
	}
	if remaining := counted(topicOnly)[0]["remaining"].(int64); remaining != 0 {
		t.Fatalf("topic remaining = %d, want 0", remaining)
	}
}

func TestDryRunDoesNotConsume(t *testing.T) {
	dir := initStore(t, testConfig(t, func(config *Config) {
		config.Dimensions["principal"] = &Rule{Algorithm: "token_bucket", Limit: 1, Burst: 1, WindowMS: 60_000, Mode: "enforce"}
	}))
	for attempt := 0; attempt < 2; attempt++ {
		result := requireCheck(t, dir, Request{Principal: "alice"}, testT0, true)
		if !boolField(t, result, "allowed") {
			t.Fatal("dry-run must preview an allow twice")
		}
	}
	if !boolField(t, requireCheck(t, dir, Request{Principal: "alice"}, testT0, false), "allowed") {
		t.Fatal("the real check must pass after dry-runs")
	}
	if boolField(t, requireCheck(t, dir, Request{Principal: "alice"}, testT0, false), "allowed") {
		t.Fatal("the second real check must be rejected")
	}
	report, err := Report(dir, testT0)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	counters := report["counters"].(map[string]any)
	if counters["accepted"].(int64) != 1 || counters["rejected"].(int64) != 1 {
		t.Fatalf("unexpected counters: %#v", counters)
	}
	if len(report["audit"].([]map[string]any)) != 2 {
		t.Fatalf("audit = %d entries, want init + one rejection", len(report["audit"].([]map[string]any)))
	}
}

func TestOverrideAndOffMode(t *testing.T) {
	dir := initStore(t, testConfig(t, func(config *Config) {
		config.Overrides = append(config.Overrides, &Override{
			ID: "principal:vip", Dimension: "principal", Value: "vip",
			Algorithm: "fixed_window", Limit: 1, Burst: 0, WindowMS: 60_000, Mode: "enforce",
		})
		config.Dimensions["role"] = &Rule{Algorithm: "token_bucket", Limit: 1, Burst: 1, WindowMS: 60_000, Mode: "off"}
	}))
	if !boolField(t, requireCheck(t, dir, Request{Principal: "vip"}, testT0, false), "allowed") {
		t.Fatal("vip first check must pass")
	}
	vipRejected := requireCheck(t, dir, Request{Principal: "vip"}, testT0, false)
	if boolField(t, vipRejected, "allowed") {
		t.Fatal("vip second check must be rejected")
	}
	if ruleID := stringField(t, vipRejected, "rule_id"); ruleID != "principal:vip" {
		t.Fatalf("vip rule_id = %s, want the override id", ruleID)
	}
	if !boolField(t, requireCheck(t, dir, Request{Principal: "ordinary"}, testT0, false), "allowed") {
		t.Fatal("ordinary principal must use the dimension rule")
	}
	roleOnly := requireCheck(t, dir, Request{Role: "main"}, testT0, false)
	if !boolField(t, roleOnly, "allowed") || len(counted(roleOnly)) != 0 {
		t.Fatal("an off dimension must be skipped, not silently counted")
	}
	store, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	for key := range store.Buckets {
		if strings.HasPrefix(key, "role:") {
			t.Fatalf("off dimension created bucket %s", key)
		}
	}
}

func TestInitDefaultsAndRefusesClobber(t *testing.T) {
	dir := t.TempDir()
	result, err := Init(dir, ptrString(testRealm), testT0, nil)
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	if !result["config_written"].(bool) {
		t.Fatal("default init must write a config")
	}
	config, loadErr := LoadConfig(dir)
	if loadErr != nil {
		t.Fatalf("load config: %v", loadErr)
	}
	for _, dimension := range Dimensions {
		rule := config.Dimensions[dimension]
		if rule.Algorithm != "token_bucket" || rule.Limit != 30 || rule.Burst != 5 || rule.WindowMS != 60_000 || rule.Mode != "enforce" {
			t.Fatalf("unexpected default rule for %s: %#v", dimension, rule)
		}
	}
	if _, err := Init(dir, ptrString(testRealm), testT0, nil); err == nil || err.Code != "E_POLICY" || err.Reason != "quota_exists" {
		t.Fatalf("second init must be refused, got %#v", err)
	}
	if _, err := Verify(dir); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestMissingAndCorruptFailClosed(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	_, err := Check(missing, Request{Principal: "alice"}, Options{Now: testT0})
	expectQuotaErr(t, err, "E_UNAVAILABLE", "quota_not_initialized")

	corrupt := initStore(t, testConfig(t, nil))
	if writeErr := os.WriteFile(path(corrupt), []byte(`{"quota":`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	_, err = Check(corrupt, Request{Principal: "alice"}, Options{Now: testT0})
	expectQuotaErr(t, err, "E_UNAVAILABLE", "quota_state_corrupt")

	badConfig := initStore(t, testConfig(t, nil))
	if writeErr := os.WriteFile(configPath(badConfig), []byte(`{"quota":"mf-quota-config/1"}`), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	_, err = Check(badConfig, Request{Principal: "alice"}, Options{Now: testT0})
	expectQuotaErr(t, err, "E_POLICY", "quota_config_invalid")
}

func TestStateAndCountersSurviveReload(t *testing.T) {
	dir := initStore(t, testConfig(t, func(config *Config) {
		config.Dimensions["principal"] = &Rule{Algorithm: "token_bucket", Limit: 1, Burst: 2, WindowMS: 60_000, Mode: "enforce"}
	}))
	requireCheck(t, dir, Request{Principal: "alice"}, testT0, false)
	requireCheck(t, dir, Request{Principal: "alice"}, testT0, false)
	store, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if store.Counters.Accepted != 2 {
		t.Fatalf("accepted = %d", store.Counters.Accepted)
	}
	if rejected := requireCheck(t, dir, Request{Principal: "alice"}, testT0, false); boolField(t, rejected, "allowed") {
		t.Fatal("a fresh load must still see the exhausted bucket")
	}
	store, err = Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if store.Counters.Accepted != 2 || store.Counters.Rejected != 1 {
		t.Fatalf("counters after rejection: %#v", store.Counters)
	}
}

func TestLockTimeoutAndStaleTakeover(t *testing.T) {
	dir := initStore(t, testConfig(t, nil))
	lock := lockPath(dir)
	if writeErr := os.WriteFile(lock, []byte(`{"pid":999999,"token":"holder","at":"2026-12-13T04:00:00.000Z"}`+"\n"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	_, err := Check(dir, Request{Principal: "alice"}, Options{Now: testT0, LockTimeoutMS: 50})
	expectQuotaErr(t, err, "E_UNAVAILABLE", "quota_lock_timeout")

	if removeErr := os.Remove(lock); removeErr != nil {
		t.Fatal(removeErr)
	}
	if writeErr := os.WriteFile(lock, []byte(`{"pid":999999,"token":"stale","at":"2020-01-01T00:00:00.000Z"}`+"\n"), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	old := time.Now().Add(-2 * time.Hour)
	if chtimesErr := os.Chtimes(lock, old, old); chtimesErr != nil {
		t.Fatal(chtimesErr)
	}
	if !boolField(t, requireCheckWithLock(t, dir, testT0, 1_000), "allowed") {
		t.Fatal("a stale lock must be taken over, not fail closed")
	}
	if _, statErr := os.Stat(lock); !os.IsNotExist(statErr) {
		t.Fatal("the taken-over lock must be released")
	}
}

func requireCheckWithLock(t *testing.T, dir, now string, staleMS int64) map[string]any {
	t.Helper()
	result, err := Check(dir, Request{Principal: "alice"}, Options{Now: now, LockStaleMS: staleMS})
	if err != nil {
		t.Fatalf("check: %v (%s/%s)", err, err.Code, err.Reason)
	}
	return result
}

func TestConcurrentChecksAreSerialized(t *testing.T) {
	dir := initStore(t, testConfig(t, func(config *Config) {
		config.Dimensions["principal"] = &Rule{Algorithm: "token_bucket", Limit: 1, Burst: 5, WindowMS: 600_000, Mode: "enforce"}
	}))
	const workers = 8
	results := make(chan map[string]any, workers)
	errors := make(chan *Error, workers)
	var group sync.WaitGroup
	for index := 0; index < workers; index++ {
		group.Add(1)
		go func() {
			defer group.Done()
			result, err := Check(dir, Request{Principal: "alice"}, Options{Now: testT0})
			if err != nil {
				errors <- err
				return
			}
			results <- result
		}()
	}
	group.Wait()
	close(results)
	close(errors)
	for err := range errors {
		t.Fatalf("concurrent check: %v", err)
	}
	allowed := 0
	rejected := 0
	for result := range results {
		if boolField(t, result, "allowed") {
			allowed++
		} else {
			rejected++
		}
	}
	if allowed != 5 || rejected != 3 {
		t.Fatalf("allowed=%d rejected=%d, want 5/3", allowed, rejected)
	}
	store, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if store.Counters.Accepted != 5 || store.Counters.Rejected != 3 {
		t.Fatalf("counters: %#v", store.Counters)
	}
}

func TestRegistryUnavailableNotConfused(t *testing.T) {
	quotaOnly := initStore(t, testConfig(t, nil))
	if _, err := registry.Load(quotaOnly); err == nil || err.Code != "E_UNAVAILABLE" || err.Reason != "registry_not_initialized" {
		t.Fatalf("expected registry_not_initialized, got %#v", err)
	}
	if !boolField(t, requireCheck(t, quotaOnly, Request{Principal: "alice"}, testT0, false), "allowed") {
		t.Fatal("quota must work without a registry")
	}

	registryOnly := t.TempDir()
	if _, err := registry.Init(registryOnly, testRealm, testT0); err != nil {
		t.Fatalf("registry init: %v", err)
	}
	_, err := Check(registryOnly, Request{Principal: "alice"}, Options{Now: testT0})
	expectQuotaErr(t, err, "E_UNAVAILABLE", "quota_config_not_found")
}

func TestConfigEditAdaptsBuckets(t *testing.T) {
	tokenDir := initStore(t, testConfig(t, func(config *Config) {
		config.Dimensions["principal"] = &Rule{Algorithm: "token_bucket", Limit: 1, Burst: 5, WindowMS: 60_000, Mode: "enforce"}
	}))
	requireCheck(t, tokenDir, Request{Principal: "alice"}, testT0, false)
	tokenConfig, err := LoadConfig(tokenDir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	tokenConfig.Dimensions["principal"].Burst = 2
	if saveErr := SaveConfig(tokenDir, tokenConfig); saveErr != nil {
		t.Fatalf("save config: %v", saveErr)
	}
	if !boolField(t, requireCheck(t, tokenDir, Request{Principal: "alice"}, testT0, false), "allowed") {
		t.Fatal("a reduced burst must clamp existing tokens, not corrupt state")
	}
	report, reportErr := Report(tokenDir, testT0)
	if reportErr != nil {
		t.Fatalf("report: %v", reportErr)
	}
	buckets := report["buckets"].([]map[string]any)
	if tokens := buckets[0]["tokens_milli"].(int64); tokens != 1_000 {
		t.Fatalf("tokens_milli = %d, want 1000", tokens)
	}

	windowDir := initStore(t, testConfig(t, func(config *Config) {
		config.Overrides = append(config.Overrides, &Override{
			ID: "topic:task", Dimension: "topic", Value: "task",
			Algorithm: "fixed_window", Limit: 2, Burst: 0, WindowMS: 30_000, Mode: "enforce",
		})
	}))
	requireCheck(t, windowDir, Request{Topic: "task"}, testT30, false)
	windowConfig, err := LoadConfig(windowDir)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	windowConfig.Overrides[0].WindowMS = 60_000
	if saveErr := SaveConfig(windowDir, windowConfig); saveErr != nil {
		t.Fatalf("save config: %v", saveErr)
	}
	requireCheck(t, windowDir, Request{Topic: "task"}, testT40, false)
	windowReport, reportErr := Report(windowDir, testT40)
	if reportErr != nil {
		t.Fatalf("report: %v", reportErr)
	}
	windowBuckets := windowReport["buckets"].([]map[string]any)
	if start := windowBuckets[0]["window_start_ms"].(int64); start%60_000 != 0 {
		t.Fatalf("window_start_ms = %d is not aligned after a window edit", start)
	}
}

func TestReportJSONShape(t *testing.T) {
	dir := initStore(t, testConfig(t, nil))
	requireCheck(t, dir, Request{Principal: "alice"}, testT0, false)
	report, err := Report(dir, testT0)
	if err != nil {
		t.Fatalf("report: %v", err)
	}
	encoded, marshalErr := json.Marshal(report)
	if marshalErr != nil {
		t.Fatalf("marshal: %v", marshalErr)
	}
	for _, key := range []string{"ok", "quota", "realm", "updated_at", "buckets", "counters", "audit", "config"} {
		if !strings.Contains(string(encoded), `"`+key+`"`) {
			t.Fatalf("report is missing key %s: %s", key, encoded)
		}
	}
}
