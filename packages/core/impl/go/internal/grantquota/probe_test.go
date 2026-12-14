package grantquota

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain doubles as the probe child entry point. RunVolumeProbe spawns the
// current executable with "__probe-child"; under `go test` that executable is
// this test binary, so the hidden argv mode must be handled before m.Run.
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
