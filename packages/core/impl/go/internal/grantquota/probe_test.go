package grantquota

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runFakePeerCLI(dir, token string) {
	mode := os.Getenv("MF_PROBE_PEER_FAKE")
	if mode == "" {
		mode = "pass"
	}
	if mode == "crash" {
		fmt.Fprintln(os.Stderr, "fake probe peer crashed")
		os.Exit(1)
	}
	paths := newProbePaths(dir, token)
	host := "fixture-second-host.invalid"
	if mode == "same_host" {
		host = hostnameOrUnknown()
	}
	if mode != "no_child_value" {
		_ = atomicWriteJSON(paths.childValue, map[string]any{
			"token":   token,
			"pid":     os.Getpid(),
			"host":    host,
			"wall_ms": time.Now().UnixMilli(),
			"mono_ms": 0,
		})
	}
	if mode != "stale_not_taken" {
		_ = os.WriteFile(paths.staleLock, []byte(fmt.Sprintf(`{"owner":"probe-peer","token":%q}`, token)), 0o600)
	}
	started := time.Now().UnixMilli()
	clockShift := int64(0)
	if mode == "clock_fail" {
		clockShift = 60_000
	}
	result := probePeerResult{
		Format:         ProbePeerResultFormat,
		OK:             true,
		Token:          token,
		Host:           host,
		Platform:       "test/test",
		Impl:           "fixture",
		PID:            os.Getpid(),
		StartedWallMS:  started + clockShift,
		FinishedWallMS: started + 25 + clockShift,
		Monotonic:      probePeerMonotonic{OK: true, DeltaMS: 20},
		WallMonotonic: probePeerWallMonotonic{
			OK:               mode != "wall_monotonic_fail",
			WallDeltaMS:      25,
			MonotonicDeltaMS: 25,
			SkewMS:           0,
			ToleranceMS:      peerWallMonoTolMS,
		},
		Capabilities: probePeerCapabilities{
			StoreDir:        peerCapability(true, nil),
			ExclusiveCreate: peerCapability(true, nil),
			AtomicReplace:   peerCapability(true, nil),
			FileFsync:       peerCapability(true, nil),
			DirFsync:        probePeerCapability{Status: "UNSUPPORTED", Detail: map[string]any{"error": "EPERM"}},
			ExclusiveLock:   peerCapability(mode != "capability_fail", nil),
			StaleTakeover:   peerCapability(true, nil),
		},
		Visibility: probePeerVisibility{
			OK:           mode != "visibility_fail",
			Reads:        64,
			PartialReads: map[bool]int{true: 0, false: 1}[mode != "visibility_fail"],
		},
	}
	raw, _ := json.Marshal(result)
	fmt.Println(string(raw))
	os.Exit(0)
}

// TestMain doubles as the probe child/peer entry point. RunVolumeProbe spawns
// the current executable with "__probe-child" or "__probe-peer"; under `go
// test` that executable is this test binary, so the hidden argv modes must be
// handled before m.Run.
func TestMain(m *testing.M) {
	if len(os.Args) >= 4 && os.Args[1] == probeChildArg {
		payload, err := ProbeChild(os.Args[2], os.Args[3])
		if err != nil {
			raw, _ := json.Marshal(map[string]any{
				"format": ProbeChildFormat,
				"ok":     false,
				"error":  err.Message,
			})
			fmt.Println(string(raw))
			os.Exit(1)
		}
		raw, _ := json.Marshal(payload)
		fmt.Println(string(raw))
		os.Exit(0)
	}
	if len(os.Args) >= 4 && os.Args[1] == ProbePeerArg {
		payload, err := ProbePeer(os.Args[2], os.Args[3])
		if err != nil {
			raw, _ := json.Marshal(map[string]any{
				"format": ProbePeerResultFormat,
				"ok":     false,
				"error":  err.Message,
			})
			fmt.Println(string(raw))
			os.Exit(1)
		}
		raw, _ := json.Marshal(payload)
		fmt.Println(string(raw))
		os.Exit(0)
	}
	if len(os.Args) >= 4 && os.Args[1] == "__fake-peer" {
		runFakePeerCLI(os.Args[2], os.Args[3])
	}
	os.Exit(m.Run())
}

func TestProbePassesAndPersistsEvidence(t *testing.T) {
	stateDir := t.TempDir()
	result := RunProbeForStateDir(stateDir, "same-host")
	if result.Status != "PASS" {
		t.Fatalf("probe status = %s, checks = %+v", result.Status, result.Checks)
	}
	if result.Scope != "same-host" || result.Format != ProbeFormat || !result.Persisted {
		t.Fatalf("unexpected result: %+v", result)
	}
	if len(result.Checks) != len(probeCheckIDs) {
		t.Fatalf("check count = %d, want %d", len(result.Checks), len(probeCheckIDs))
	}
	seen := map[string]bool{}
	for _, entry := range result.Checks {
		if seen[entry.ID] {
			t.Fatalf("duplicate check %s", entry.ID)
		}
		seen[entry.ID] = true
	}
	for _, id := range requiredSameHostChecks {
		if !seen[id] {
			t.Fatalf("missing check %s", id)
		}
	}
	if err := CheckProbeGate(stateDir, "same-host"); err != nil {
		t.Fatalf("gate rejected a PASS probe: %+v", err)
	}
	if _, err := os.Stat(filepath.Join(sharedDir(stateDir), ProbeFile)); err != nil {
		t.Fatalf("probe evidence missing: %v", err)
	}
	entries, err := os.ReadDir(sharedDir(stateDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".probe-") {
			t.Fatalf("probe left a temporary file: %s", entry.Name())
		}
	}
}

func TestProbeFailsWhenSharedPathIsFile(t *testing.T) {
	stateDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stateDir, "shared"), []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	result := RunProbeForStateDir(stateDir, "same-host")
	if result.Status != "FAIL" || result.Persisted {
		t.Fatalf("probe should fail without persistence: %+v", result)
	}
	found := false
	for _, entry := range result.Checks {
		if entry.ID == "store_dir" {
			found = entry.Status == "FAIL"
		}
	}
	if !found {
		t.Fatal("store_dir check did not fail")
	}
	gateErr := CheckProbeGate(stateDir, "same-host")
	if gateErr == nil || gateErr.Code != "E_POLICY" || gateErr.Reason != "quota_store_unsupported" {
		t.Fatalf("unexpected gate error: %+v", gateErr)
	}
	config := testSharedConfig(1, 1)
	realm := testRealm
	if _, err := Init(stateDir, &realm, testT0, config, ""); err == nil ||
		err.Code != "E_POLICY" || err.Reason != "quota_store_unsupported" {
		t.Fatalf("shared init should refuse a failed probe: %+v", err)
	}
}

func TestProbeMultiHostIsNotRunAndDoesNotOverwriteSameHost(t *testing.T) {
	stateDir := t.TempDir()
	if result := RunProbeForStateDir(stateDir, "same-host"); result.Status != "PASS" {
		t.Fatalf("same-host probe failed: %+v", result)
	}
	multi := RunProbeForStateDir(stateDir, "multi-host")
	if multi.Scope != "multi-host" || multi.Status != "NOT_RUN" {
		t.Fatalf("multi-host probe should be NOT_RUN: %+v", multi)
	}
	for _, entry := range multi.Checks {
		if entry.ID == "cross_host_visibility" && entry.Status != "NOT_RUN" {
			t.Fatalf("cross_host_visibility = %s", entry.Status)
		}
	}
	raw, err := os.ReadFile(filepath.Join(sharedDir(stateDir), ProbeFile))
	if err != nil {
		t.Fatal(err)
	}
	var sameHost ProbeResult
	if err := json.Unmarshal(raw, &sameHost); err != nil {
		t.Fatal(err)
	}
	if sameHost.Status != "PASS" {
		t.Fatalf("same-host evidence was overwritten: %+v", sameHost)
	}
	multiRaw, err := os.ReadFile(filepath.Join(sharedDir(stateDir), ProbeMultiHostFile))
	if err != nil {
		t.Fatalf("multi-host evidence missing: %v", err)
	}
	var multiStored ProbeResult
	if err := json.Unmarshal(multiRaw, &multiStored); err != nil {
		t.Fatal(err)
	}
	if multiStored.Status != "NOT_RUN" {
		t.Fatalf("multi-host evidence status = %s", multiStored.Status)
	}
}

func selfExecutable(t *testing.T) string {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("cannot locate test binary: %v", err)
	}
	return executable
}

func probeCheckByID(result *ProbeResult, id string) *ProbeCheck {
	for index := range result.Checks {
		if result.Checks[index].ID == id {
			return &result.Checks[index]
		}
	}
	return nil
}

func TestProbePeerWorkerChecksSharedDirectory(t *testing.T) {
	dir := t.TempDir()
	shared := filepath.Join(dir, "shared")
	if err := os.MkdirAll(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	token := "worker-unit-token"
	paths, err := preparePeerProbe(shared, token, token+":peer-value")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(paths.staleLock, time.Now().Add(-10*time.Second), time.Now().Add(-10*time.Second))
	payload, peerErr := ProbePeer(shared, token)
	if peerErr != nil {
		t.Fatalf("ProbePeer failed: %+v", peerErr)
	}
	raw, _ := json.Marshal(payload)
	var result probePeerResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if result.Format != ProbePeerResultFormat || !result.OK || result.Token != token {
		t.Fatalf("unexpected peer result: %+v", result)
	}
	if !result.Visibility.OK || result.Visibility.Reads != 64 || result.Visibility.PartialReads != 0 || result.Visibility.Mismatches != 0 {
		t.Fatalf("unexpected visibility: %+v", result.Visibility)
	}
	caps := result.Capabilities
	if !caps.StoreDir.OK || !caps.ExclusiveCreate.OK || !caps.AtomicReplace.OK || !caps.FileFsync.OK ||
		!caps.ExclusiveLock.OK || !caps.StaleTakeover.OK {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	if caps.DirFsync.Status != "PASS" && caps.DirFsync.Status != "UNSUPPORTED" {
		t.Fatalf("unexpected dir_fsync status: %+v", caps.DirFsync)
	}
	if !result.Monotonic.OK || !result.WallMonotonic.OK {
		t.Fatalf("unexpected clock checks: %+v %+v", result.Monotonic, result.WallMonotonic)
	}
	staleRaw, err := os.ReadFile(paths.staleLock)
	if err != nil {
		t.Fatal(err)
	}
	var stale struct {
		Owner string `json:"owner"`
		Token string `json:"token"`
	}
	if json.Unmarshal(staleRaw, &stale) != nil || stale.Owner != "probe-peer" || stale.Token != token {
		t.Fatalf("stale lock was not taken over: %s", staleRaw)
	}
	if _, err := os.Stat(paths.childValue); err != nil {
		t.Fatalf("child value missing: %v", err)
	}
}

func TestProbeMultiHostPassesWithDistinctPeer(t *testing.T) {
	t.Setenv("MF_PROBE_PEER_FAKE", "pass")
	stateDir := t.TempDir()
	if same := RunProbeForStateDir(stateDir, "same-host"); same.Status != "PASS" {
		t.Fatalf("same-host probe failed: %+v", same)
	}
	options := ProbeOptions{
		Scope:   "multi-host",
		Peer:    "host-b",
		PeerCmd: []string{selfExecutable(t), "__fake-peer"},
	}
	result := RunProbeForStateDirWithOptions(stateDir, options)
	if result.Scope != "multi-host" || result.Status != "PASS" || !result.Persisted {
		t.Fatalf("multi-host probe should pass: %+v", result)
	}
	for _, id := range []string{"cross_host_visibility", "cross_host_clock_offset"} {
		entry := probeCheckByID(result, id)
		if entry == nil || entry.Status != "PASS" {
			t.Fatalf("%s = %+v", id, entry)
		}
		detail, _ := entry.Detail.(map[string]any)
		if detail["peer_host"] != "fixture-second-host.invalid" {
			t.Fatalf("%s detail = %+v", id, detail)
		}
	}
	entries, err := os.ReadDir(filepath.Join(stateDir, "shared"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".probe-") {
			t.Fatalf("probe left a temporary file: %s", entry.Name())
		}
	}
	if err := CheckProbeGate(stateDir, "multi-host"); err != nil {
		t.Fatalf("multi-host gate failed: %+v", err)
	}
	// Same-host evidence stays intact and authoritative for Shape B.
	if err := CheckProbeGate(stateDir, "same-host"); err != nil {
		t.Fatalf("same-host gate failed: %+v", err)
	}
}

func TestProbeMultiHostRejectsSameHost(t *testing.T) {
	stateDir := t.TempDir()
	result := RunProbeForStateDirWithOptions(stateDir, ProbeOptions{
		Scope:   "multi-host",
		Peer:    "host-b",
		PeerCmd: []string{selfExecutable(t), ProbePeerArg},
	})
	if result.Status != "FAIL" {
		t.Fatalf("same-host peer must fail: %+v", result)
	}
	for _, id := range []string{"cross_host_visibility", "cross_host_clock_offset"} {
		entry := probeCheckByID(result, id)
		if entry == nil || entry.Status != "FAIL" {
			t.Fatalf("%s = %+v", id, entry)
		}
		detail, _ := entry.Detail.(map[string]any)
		if detail["error"] != "peer is the same host" {
			t.Fatalf("%s detail = %+v", id, detail)
		}
	}
	raw, err := os.ReadFile(filepath.Join(sharedDir(stateDir), ProbeMultiHostFile))
	if err != nil {
		t.Fatal(err)
	}
	var stored ProbeResult
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.Status != "FAIL" {
		t.Fatalf("multi-host evidence status = %s", stored.Status)
	}
	entries, err := os.ReadDir(filepath.Join(stateDir, "shared"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".probe-") {
			t.Fatalf("probe left a temporary file: %s", entry.Name())
		}
	}
}

func TestProbeMultiHostPeerFaults(t *testing.T) {
	cases := []struct {
		mode           string
		wantVisibility string
		wantClock      string
	}{
		{"visibility_fail", "FAIL", "PASS"},
		{"capability_fail", "FAIL", "PASS"},
		{"no_child_value", "FAIL", "PASS"},
		{"stale_not_taken", "FAIL", "PASS"},
		{"clock_fail", "PASS", "FAIL"},
		{"wall_monotonic_fail", "PASS", "FAIL"},
		{"crash", "FAIL", "FAIL"},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv("MF_PROBE_PEER_FAKE", tc.mode)
			stateDir := t.TempDir()
			result := RunProbeForStateDirWithOptions(stateDir, ProbeOptions{
				Scope:   "multi-host",
				Peer:    "host-b",
				PeerCmd: []string{selfExecutable(t), "__fake-peer"},
			})
			if result.Status != "FAIL" {
				t.Fatalf("probe status = %s, checks = %+v", result.Status, result.Checks)
			}
			visibility := probeCheckByID(result, "cross_host_visibility")
			clock := probeCheckByID(result, "cross_host_clock_offset")
			if visibility == nil || visibility.Status != tc.wantVisibility {
				t.Fatalf("cross_host_visibility = %+v, want %s", visibility, tc.wantVisibility)
			}
			if clock == nil || clock.Status != tc.wantClock {
				t.Fatalf("cross_host_clock_offset = %+v, want %s", clock, tc.wantClock)
			}
		})
	}
}

func TestProbeGateFailsClosedWithoutPASSEvidence(t *testing.T) {
	stateDir := initTestStore(t, "", testSharedConfig(1, 1))
	request := Request{GrantID: testGrant, Limit: intPtr(1), RoleLease: testLeaseView()}
	evidence := filepath.Join(sharedDir(stateDir), ProbeFile)
	if err := os.Remove(evidence); err != nil {
		t.Fatal(err)
	}
	_, err := Check(stateDir, request, Options{Now: testT0})
	if err == nil || err.Code != "E_POLICY" || err.Reason != "quota_store_unsupported" {
		t.Fatalf("missing evidence should fail closed: %+v", err)
	}
	if reason, _ := err.Detail["reason"].(string); reason != "probe_missing" {
		t.Fatalf("detail reason = %v", err.Detail)
	}

	raw, _ := json.Marshal(RunProbeForStateDir(stateDir, "same-host"))
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	parsed["status"] = "FAIL"
	encoded, _ := json.Marshal(parsed)
	if err := os.WriteFile(evidence, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = Check(stateDir, request, Options{Now: testT0})
	if err == nil || err.Code != "E_POLICY" || err.Reason != "quota_store_unsupported" {
		t.Fatalf("failed evidence should fail closed: %+v", err)
	}
	if reason, _ := err.Detail["reason"].(string); reason != "probe_not_pass" {
		t.Fatalf("detail reason = %v", err.Detail)
	}
}

func TestProbeEvidenceIsBounded(t *testing.T) {
	stateDir := t.TempDir()
	result := RunProbeForStateDir(stateDir, "same-host")
	if len(result.Checks) < len(probeCheckIDs) || len(result.Checks) > 64 {
		t.Fatalf("unbounded checks: %d", len(result.Checks))
	}
	for _, entry := range result.Checks {
		switch entry.Status {
		case "PASS", "FAIL", "NOT_RUN", "UNSUPPORTED":
		default:
			t.Fatalf("invalid check status %q", entry.Status)
		}
	}
	if result.ElapsedMS < 0 {
		t.Fatalf("negative elapsed: %d", result.ElapsedMS)
	}
}
