package registry

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	testRealm   = "win-a"
	testRemote  = "wsl-b"
	testHolder  = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testHolder2 = "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71"
	testLease   = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testLease2  = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71"
	testLease3  = "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f72"
	testGrant   = "grant-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"
	testT0      = "2026-12-13T04:00:00.000Z"
	testT1      = "2026-12-13T04:00:10.000Z"
	testT2      = "2026-12-13T04:00:20.000Z"
	testT3      = "2026-12-13T04:00:30.000Z"
)

func tempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	return dir
}

func initStore(t *testing.T, realm string) string {
	t.Helper()
	dir := tempDir(t)
	if _, err := Init(dir, realm, testT0); err != nil {
		t.Fatalf("init: %v", err)
	}
	return dir
}

func mustRun(t *testing.T, dir, op string, params map[string]any) map[string]any {
	t.Helper()
	if _, ok := params["now"]; !ok {
		params["now"] = testT0
	}
	result, err := Run(dir, op, params)
	if err != nil {
		t.Fatalf("%s: %v", op, err)
	}
	return result
}

func expectErr(t *testing.T, err *Error, code, reason string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s/%s, got nil", code, reason)
	}
	if err.Code != code {
		t.Fatalf("expected code %s, got %s (%s)", code, err.Code, err.Message)
	}
	if reason != "" && err.Reason != reason {
		t.Fatalf("expected reason %s, got %s (%s)", reason, err.Reason, err.Message)
	}
}

func claimRole(t *testing.T, dir string, overrides map[string]any) map[string]any {
	t.Helper()
	params := map[string]any{
		"role": "main", "holder": testHolder, "expected_epoch": int64(0),
		"topics": []string{"task", "info"}, "lease_id": testLease, "now": testT0,
	}
	for key, value := range overrides {
		params[key] = value
	}
	return mustRun(t, dir, "lease-claim", params)
}

func roleMap(t *testing.T, result map[string]any) map[string]any {
	t.Helper()
	role, ok := result["role"].(map[string]any)
	if !ok {
		t.Fatalf("result.role is not an object: %#v", result["role"])
	}
	return role
}

func tombstoneMapOf(t *testing.T, result map[string]any, key string) map[string]any {
	t.Helper()
	value, ok := result[key]
	if !ok || value == nil {
		t.Fatalf("result.%s is missing", key)
	}
	if mapped, ok := value.(map[string]any); ok {
		return mapped
	}
	tombstone, ok := value.(*Tombstone)
	if !ok {
		t.Fatalf("result.%s has unexpected type %T", key, value)
	}
	return tombstoneMap(tombstone)
}

func readStore(t *testing.T, dir string) *Store {
	t.Helper()
	store, err := Load(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return store
}

func readBytes(t *testing.T, dir string) []byte {
	t.Helper()
	data, err := os.ReadFile(Path(dir))
	if err != nil {
		t.Fatalf("read store: %v", err)
	}
	return data
}

func writeStore(t *testing.T, dir string, mutate func(*Store)) {
	t.Helper()
	store := readStore(t, dir)
	mutate(store)
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(Path(dir), append(data, '\n'), 0o600); err != nil {
		t.Fatalf("write store: %v", err)
	}
}

func TestInitAndMissingStore(t *testing.T) {
	dir := initStore(t, testRealm)
	store := readStore(t, dir)
	if store.Registry != Format || store.Realm != testRealm || store.RegistryEpoch != 0 {
		t.Fatalf("unexpected store: %+v", store)
	}
	if len(store.Audit) != 1 || store.Audit[0].Op != "init" {
		t.Fatalf("unexpected audit: %+v", store.Audit)
	}
	if _, err := Init(dir, testRealm, testT1); err == nil || err.Code != "E_POLICY" || err.Reason != "registry_exists" {
		t.Fatalf("second init should fail closed, got %+v", err)
	}

	empty := tempDir(t)
	if _, err := Load(empty); err == nil || err.Code != "E_UNAVAILABLE" || err.Reason != "registry_not_initialized" || !err.Retryable {
		t.Fatalf("missing store should be E_UNAVAILABLE, got %+v", err)
	}
}

func TestCorruptStoreFailsClosed(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, nil)
	valid := readBytes(t, dir)

	cases := []struct {
		name   string
		mutate func(string) string
		match  string
	}{
		{"invalid json", func(string) string { return "{ not json" }, "corrupt"},
		{"duplicate key", func(raw string) string {
			return strings.Replace(raw, `"realm": "win-a"`, `"realm": "win-a", "realm": "win-a"`, 1)
		}, "duplicate"},
		{"unknown field", func(string) string {
			store := readStore(t, dir)
			store.RegistryEpoch = 9
			store.Realm = "x"
			data, _ := json.MarshalIndent(store, "", "  ")
			return strings.Replace(string(data), `"registry_epoch": 9`, `"registry_epoch": 9, "extra": true`, 1)
		}, "unknown field"},
		{"short retention", func(string) string {
			store := readStore(t, dir)
			store.Tombstones[leaseKey(testLease)] = &Tombstone{
				Kind: "lease", LeaseID: ptrString(testLease), Role: ptrString("main"),
				RoleEpoch: ptrInt(1), Reason: "revoked", At: testT0, RetainUntil: testT1,
			}
			data, _ := json.MarshalIndent(store, "", "  ")
			return string(data) + "\n"
		}, "retention"},
		{"audit regression", func(string) string {
			store := readStore(t, dir)
			store.Audit[1].Seq = 1
			data, _ := json.MarshalIndent(store, "", "  ")
			return string(data) + "\n"
		}, "increasing"},
	}
	for _, testCase := range cases {
		if err := os.WriteFile(Path(dir), []byte(testCase.mutate(string(valid))), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(dir); err == nil || err.Code != "E_UNAVAILABLE" || !strings.Contains(err.Message, testCase.match) {
			t.Fatalf("%s: expected E_UNAVAILABLE containing %q, got %+v", testCase.name, testCase.match, err)
		}
		if _, err := Run(dir, "lease-claim", map[string]any{
			"role": "main", "holder": testHolder2, "expected_epoch": int64(1), "now": testT1,
		}); err == nil || err.Code != "E_UNAVAILABLE" {
			t.Fatalf("%s: mutation on corrupt store must fail closed, got %+v", testCase.name, err)
		}
		if err := os.WriteFile(Path(dir), valid, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEpochLifecycle(t *testing.T) {
	dir := initStore(t, testRealm)
	first := claimRole(t, dir, nil)
	if roleMap(t, first)["role_epoch"].(int64) != 1 || roleMap(t, first)["fence"].(int64) != 1 {
		t.Fatalf("unexpected first claim: %+v", first)
	}
	if first["registry_epoch"].(int64) != 1 {
		t.Fatalf("registry epoch: %+v", first)
	}

	renewed := mustRun(t, dir, "lease-renew", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(1), "ttl_ms": int64(120_000), "now": testT1,
	})
	if roleMap(t, renewed)["role_epoch"].(int64) != 1 {
		t.Fatalf("renew changed role epoch: %+v", renewed)
	}
	if renewed["registry_epoch"].(int64) != 2 {
		t.Fatalf("renew registry epoch: %+v", renewed)
	}

	_, err := Run(dir, "lease-renew", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(0), "now": testT2,
	})
	expectErr(t, err, "E_FENCE_STALE", "role_epoch_stale")
	_, err = Run(dir, "lease-renew", map[string]any{
		"role": "main", "lease_id": testLease2, "role_epoch": int64(1), "now": testT2,
	})
	expectErr(t, err, "E_LEASE_EXPIRED", "lease_mismatch")

	transferred := mustRun(t, dir, "lease-transfer", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(1),
		"holder": testHolder2, "ttl_ms": int64(60_000), "now": testT2,
	})
	if roleMap(t, transferred)["role_epoch"].(int64) != 2 || roleMap(t, transferred)["holder"].(string) != testHolder2 {
		t.Fatalf("unexpected transfer: %+v", transferred)
	}
	previous := tombstoneMapOf(t, transferred, "previous_tombstone")
	if previous["lease_id"].(string) != testLease || previous["role_epoch"].(int64) != 1 {
		t.Fatalf("unexpected transfer tombstone: %+v", previous)
	}

	newLease := roleMap(t, transferred)["lease_id"].(string)
	released := mustRun(t, dir, "lease-release", map[string]any{
		"role": "main", "lease_id": newLease, "role_epoch": int64(2), "now": testT3,
	})
	if roleMap(t, released)["role_epoch"].(int64) != 3 || roleMap(t, released)["state"].(string) != "unowned" {
		t.Fatalf("unexpected release: %+v", released)
	}
	reclaimed := claimRole(t, dir, map[string]any{
		"expected_epoch": int64(3), "lease_id": testLease3, "holder": testHolder2, "now": testT3,
	})
	if roleMap(t, reclaimed)["role_epoch"].(int64) != 4 || reclaimed["registry_epoch"].(int64) != 5 {
		t.Fatalf("unexpected reclaim: %+v", reclaimed)
	}
	if tombstoneMapOf(t, released, "tombstone")["reason"].(string) != "released" {
		t.Fatalf("release tombstone missing")
	}
}

func TestActiveConflictAndStaleEpoch(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, nil)
	_, err := Run(dir, "lease-claim", map[string]any{
		"role": "main", "holder": testHolder2, "expected_epoch": int64(1), "now": testT0,
	})
	expectErr(t, err, "E_ROLE_CONFLICT", "role_conflict")
	if err.Detail["current_epoch"].(int64) != 1 {
		t.Fatalf("missing epoch detail: %+v", err.Detail)
	}
	hint := err.Detail["holder_hint"].(string)
	if strings.Contains(hint, testHolder) || len(hint) >= len(testHolder) {
		t.Fatalf("holder hint leaks the full holder: %q", hint)
	}
	if store := readStore(t, dir); store.RegistryEpoch != 1 {
		t.Fatalf("conflict changed state: %+v", store)
	}
}

func TestLeaseExpiryAndReclaim(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, map[string]any{"ttl_ms": int64(1_000)})
	expiry := "2026-12-13T04:00:01.000Z"
	_, err := Run(dir, "lease-renew", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(1), "now": expiry,
	})
	expectErr(t, err, "E_LEASE_EXPIRED", "lease_expired")

	view, viewErr := PolicyView(readStore(t, dir), "2026-12-13T04:00:02.000Z")
	if viewErr != nil {
		t.Fatal(viewErr)
	}
	roleView := view["roles"].(map[string]any)["main"].(map[string]any)
	if roleView["lease_expires_at"].(string) != expiry {
		t.Fatalf("policy view expiry: %+v", roleView)
	}
	reclaimed := claimRole(t, dir, map[string]any{
		"expected_epoch": int64(1), "lease_id": testLease2, "now": "2026-12-13T04:00:02.000Z",
	})
	if roleMap(t, reclaimed)["role_epoch"].(int64) != 2 {
		t.Fatalf("unexpected reclaim: %+v", reclaimed)
	}
	tombstone := tombstoneMapOf(t, reclaimed, "tombstone")
	if tombstone["reason"].(string) != "expired" || tombstone["lease_id"].(string) != testLease {
		t.Fatalf("unexpected expired tombstone: %+v", tombstone)
	}
}

func TestRevokeIsStickyAndIdempotent(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, nil)
	_, err := Run(dir, "lease-revoke", map[string]any{
		"role": "main", "lease_id": testLease2, "role_epoch": int64(1), "now": testT1,
	})
	expectErr(t, err, "E_LEASE_EXPIRED", "lease_mismatch")
	revoked := mustRun(t, dir, "lease-revoke", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(1), "now": testT1,
	})
	if roleMap(t, revoked)["revoked"].(bool) != true || roleMap(t, revoked)["role_epoch"].(int64) != 2 {
		t.Fatalf("unexpected revoke: %+v", revoked)
	}
	if revoked["registry_epoch"].(int64) != 2 {
		t.Fatalf("revoke registry epoch: %+v", revoked)
	}
	again := mustRun(t, dir, "lease-revoke", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(1), "now": testT2,
	})
	if again["idempotent"].(bool) != true || again["applied"].(bool) != false {
		t.Fatalf("unexpected idempotent revoke: %+v", again)
	}
	_, err = Run(dir, "lease-renew", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(1), "now": testT2,
	})
	expectErr(t, err, "E_LEASE_EXPIRED", "lease_mismatch")
	reclaimed := claimRole(t, dir, map[string]any{"expected_epoch": int64(2), "lease_id": testLease2, "now": testT2})
	if roleMap(t, reclaimed)["revoked"].(bool) != false {
		t.Fatalf("reclaim should clear revocation: %+v", reclaimed)
	}
	if readStore(t, dir).Tombstones[leaseKey(testLease)] == nil {
		t.Fatalf("revocation tombstone did not survive reclaim")
	}
}

func TestDryRunDoesNotWrite(t *testing.T) {
	dir := initStore(t, testRealm)
	before := readBytes(t, dir)
	result := claimRole(t, dir, map[string]any{"dry_run": true})
	if result["applied"].(bool) != false || result["dry_run"].(bool) != true {
		t.Fatalf("unexpected dry run result: %+v", result)
	}
	if string(before) != string(readBytes(t, dir)) {
		t.Fatalf("dry run wrote the store")
	}
	claimRole(t, dir, nil)
	after := readBytes(t, dir)
	_, err := Run(dir, "lease-claim", map[string]any{
		"role": "main", "holder": testHolder2, "expected_epoch": int64(1), "now": testT1, "dry_run": true,
	})
	expectErr(t, err, "E_ROLE_CONFLICT", "role_conflict")
	if string(after) != string(readBytes(t, dir)) {
		t.Fatalf("failed dry run wrote the store")
	}
}

func TestMaintainRetention(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, nil)
	revoked := mustRun(t, dir, "lease-revoke", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(1), "now": testT1,
	})
	tombstone := tombstoneMapOf(t, revoked, "tombstone")
	retainUntil := tombstone["retain_until"].(string)
	before := readBytes(t, dir)

	preview := mustRun(t, dir, "maintain", map[string]any{"now": testT1})
	if preview["applied"].(bool) != false || preview["dry_run"].(bool) != true {
		t.Fatalf("preview should not apply: %+v", preview)
	}
	if string(before) != string(readBytes(t, dir)) {
		t.Fatalf("maintain preview wrote the store")
	}
	preview = mustRun(t, dir, "maintain", map[string]any{"now": retainUntil})
	removed := preview["would_remove_tombstones"].([]string)
	if len(removed) != 1 || removed[0] != leaseKey(testLease) {
		t.Fatalf("unexpected would-remove: %+v", preview)
	}
	applied := mustRun(t, dir, "maintain", map[string]any{"now": retainUntil, "apply": true})
	if applied["applied"].(bool) != true || applied["changed"].(bool) != true {
		t.Fatalf("maintain should apply: %+v", applied)
	}
	if readStore(t, dir).Tombstones[leaseKey(testLease)] != nil {
		t.Fatalf("tombstone was not removed")
	}
	// The old lease/epoch stays unusable after the tombstone is gone because the
	// role record carries the incremented epoch and no current lease.
	_, err := Run(dir, "lease-renew", map[string]any{
		"role": "main", "lease_id": testLease, "role_epoch": int64(1), "now": retainUntil,
	})
	expectErr(t, err, "E_LEASE_EXPIRED", "lease_mismatch")
	_, err = Run(dir, "lease-claim", map[string]any{
		"role": "main", "holder": testHolder, "expected_epoch": int64(1), "now": retainUntil,
	})
	expectErr(t, err, "E_FENCE_STALE", "expected_epoch_mismatch")
}

func TestGrantLifecycle(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, nil)
	base := map[string]any{
		"from_realm": testRealm, "to_realm": testRemote, "from_role": "main", "to_role": "ops",
		"topics": []string{"task"}, "valid_from": testT0, "valid_until": "2026-12-20T04:00:00.000Z",
		"grant_id": testGrant, "now": testT0,
	}
	rename := func(key string, value any) map[string]any {
		copied := map[string]any{}
		for name, item := range base {
			copied[name] = item
		}
		copied[key] = value
		return copied
	}
	_, err := Run(dir, "grant-create", rename("from_realm", testRemote))
	expectErr(t, err, "E_REALM_DENIED", "grant_issuer_not_local")
	_, err = Run(dir, "grant-create", rename("to_realm", testRealm))
	expectErr(t, err, "E_POLICY", "grant_target_local")
	_, err = Run(dir, "grant-create", rename("from_role", "ops"))
	expectErr(t, err, "E_ROLE_FORBIDDEN", "role_unknown")
	_, err = Run(dir, "grant-create", rename("topics", []string{"task", "blocker"}))
	expectErr(t, err, "E_POLICY", "grant_scope_widening")

	created := mustRun(t, dir, "grant-create", base)
	grant, ok := created["grant"].(*Grant)
	if !ok || grant.GrantID != testGrant {
		t.Fatalf("unexpected grant: %+v", created)
	}
	_, err = Run(dir, "grant-create", base)
	expectErr(t, err, "E_POLICY", "grant_exists")
	listed := mustRun(t, dir, "grant-list", map[string]any{"now": testT0})
	grants := listed["grants"].([]any)
	if len(grants) != 1 || grants[0].(map[string]any)["state"].(string) != "active" {
		t.Fatalf("unexpected grant list: %+v", listed)
	}
}

func TestGrantCheckAndTopicEnumeration(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, nil)
	store := readStore(t, dir)
	decision, err := CheckGrant(store, testGrant, testRemote, "ops", "task", testT0)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed || decision.Reason != "grant_unknown" {
		t.Fatalf("unknown grant should deny: %+v", decision)
	}
	mustRun(t, dir, "grant-create", map[string]any{
		"from_realm": testRealm, "to_realm": testRemote, "from_role": "main", "to_role": "ops",
		"topics": []string{"task"}, "valid_from": testT0, "valid_until": "2026-12-20T04:00:00.000Z",
		"grant_id": testGrant, "now": testT0,
	})
	allowed, err := CheckGrant(readStore(t, dir), testGrant, testRemote, "ops", "task", testT1)
	if err != nil || !allowed.Allowed {
		t.Fatalf("grant should allow: %+v %+v", allowed, err)
	}
	a, _ := CheckGrant(readStore(t, dir), testGrant, testRemote, "ops", "info", testT1)
	b, _ := CheckGrant(readStore(t, dir), testGrant, testRemote, "ops", "x-vendor-secret", testT1)
	if a.Allowed || b.Allowed || a.Code != b.Code || a.Reason != b.Reason || a.Message != b.Message {
		t.Fatalf("topic denials differ: %+v %+v", a, b)
	}
	encoded, _ := json.Marshal(a)
	if strings.Contains(string(encoded), "info") {
		t.Fatalf("topic denial echoed the topic: %s", encoded)
	}
	mismatch, _ := CheckGrant(readStore(t, dir), testGrant, "win-b", "ops", "task", testT1)
	if mismatch.Reason != "grant_target_mismatch" {
		t.Fatalf("unexpected target mismatch: %+v", mismatch)
	}
	expired, _ := CheckGrant(readStore(t, dir), testGrant, testRemote, "ops", "task", "2026-12-21T04:00:00.000Z")
	if expired.Reason != "grant_expired" {
		t.Fatalf("unexpected expiry: %+v", expired)
	}
}

func TestGrantRevokeTombstone(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, nil)
	mustRun(t, dir, "grant-create", map[string]any{
		"from_realm": testRealm, "to_realm": testRemote, "from_role": "main", "to_role": "ops",
		"topics": []string{"task"}, "valid_from": testT0, "valid_until": "2026-12-20T04:00:00.000Z",
		"grant_id": testGrant, "now": testT0,
	})
	revoked := mustRun(t, dir, "grant-revoke", map[string]any{"grant_id": testGrant, "now": testT1})
	tombstone := tombstoneMapOf(t, revoked, "tombstone")
	at := mustTime(tombstone["at"].(string)).UnixMilli()
	retain := mustTime(tombstone["retain_until"].(string)).UnixMilli()
	if retain-at < MinTombstoneRetentionMS {
		t.Fatalf("grant tombstone shorter than 180d: %+v", tombstone)
	}
	decision, _ := CheckGrant(readStore(t, dir), testGrant, testRemote, "ops", "task", testT2)
	if decision.Reason != "grant_revoked" {
		t.Fatalf("revoked grant should deny: %+v", decision)
	}
	again := mustRun(t, dir, "grant-revoke", map[string]any{"grant_id": testGrant, "now": testT2})
	if again["idempotent"].(bool) != true || again["applied"].(bool) != false {
		t.Fatalf("unexpected idempotent revoke: %+v", again)
	}
}

func TestStrictStoreSnapshotRoundTrip(t *testing.T) {
	dir := initStore(t, testRealm)
	claimRole(t, dir, nil)
	store := readStore(t, dir)
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(tempDir(t), FileName)
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, loadErr := Load(filepath.Dir(path)); loadErr != nil {
		t.Fatalf("round trip failed: %v", loadErr)
	}
}

func TestEpochNeverDecreases(t *testing.T) {
	dir := initStore(t, testRealm)
	previous := readStore(t, dir).RegistryEpoch
	steps := []func() map[string]any{
		func() map[string]any { return claimRole(t, dir, nil) },
		func() map[string]any {
			return mustRun(t, dir, "lease-renew", map[string]any{
				"role": "main", "lease_id": testLease, "role_epoch": int64(1), "now": testT1,
			})
		},
		func() map[string]any {
			return mustRun(t, dir, "grant-create", map[string]any{
				"from_realm": testRealm, "to_realm": testRemote, "from_role": "main", "to_role": "ops",
				"topics": []string{"task"}, "valid_from": testT0, "valid_until": "2026-12-20T04:00:00.000Z",
				"grant_id": testGrant, "now": testT2,
			})
		},
		func() map[string]any {
			return mustRun(t, dir, "grant-revoke", map[string]any{"grant_id": testGrant, "now": testT3})
		},
	}
	for _, step := range steps {
		result := step()
		if result["applied"].(bool) != true {
			t.Fatalf("step did not apply: %+v", result)
		}
		store := readStore(t, dir)
		if store.RegistryEpoch <= previous {
			t.Fatalf("registry epoch did not increase: %d <= %d", store.RegistryEpoch, previous)
		}
		last := store.Audit[len(store.Audit)-1]
		if last.RegistryEpoch != store.RegistryEpoch {
			t.Fatalf("audit epoch mismatch: %+v", last)
		}
		previous = store.RegistryEpoch
	}
}

func TestRetentionConstants(t *testing.T) {
	if DefaultLeaseTTLMS != 60_000 || ClockSkewMS != 5*60*1000 || MinTombstoneRetentionMS != 180*24*60*60*1000 {
		t.Fatalf("retention constants drifted")
	}
	if time.Duration(MinTombstoneRetentionMS)*time.Millisecond != 180*24*time.Hour {
		t.Fatalf("retention floor is not 180 days")
	}
}
