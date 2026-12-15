package grantquota

import (
	"os"
	"path/filepath"
	"testing"
)

func sharedConfigWithDeployment(shardCount int, deployment string) *Config {
	config := testSharedConfig(shardCount, 1)
	config.Shared.Deployment = deployment
	return config
}

func expectUnsupportedGate(t *testing.T, err *Error, scope, reason string, probeStatus any) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected E_POLICY/quota_store_unsupported, got nil")
	}
	if err.Code != "E_POLICY" || err.Reason != "quota_store_unsupported" {
		t.Fatalf("unexpected error: %+v", err)
	}
	if err.Detail == nil {
		t.Fatalf("missing detail: %+v", err)
	}
	if err.Detail["scope"] != scope {
		t.Fatalf("detail scope = %v, want %s (%+v)", err.Detail["scope"], scope, err.Detail)
	}
	if err.Detail["reason"] != reason {
		t.Fatalf("detail reason = %v, want %s (%+v)", err.Detail["reason"], reason, err.Detail)
	}
	if err.Detail["probe_status"] != probeStatus {
		t.Fatalf("detail probe_status = %v, want %v (%+v)", err.Detail["probe_status"], probeStatus, err.Detail)
	}
}

func TestSharedDeploymentConfigDefaultsAndValidation(t *testing.T) {
	legacy := testSharedConfig(2, 1)
	normalized, err := NormalizeConfig(legacy)
	if err != nil {
		t.Fatalf("normalize legacy config: %+v", err)
	}
	if normalized.Shared.Deployment != "same-host" {
		t.Fatalf("legacy deployment = %s, want same-host", normalized.Shared.Deployment)
	}
	if got := sharedConfigMap(normalized.Shared)["deployment"]; got != "same-host" {
		t.Fatalf("config map deployment = %v", got)
	}
	raw := []byte(`{
		"format":"mf-grant-quota-config/1",
		"mode":"enforce",
		"window_ms":60000,
		"absent":"unlimited",
		"default_limit":null,
		"store":{"kind":"shared"},
		"shared":{"shard_count":1,"lease_ttl_ms":5000,"renew_ms":1000,"reserve_block":0,"lock_timeout_ms":2000},
		"metrics":{"enabled":true}
	}`)
	parsed, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("parse legacy config: %+v", err)
	}
	if parsed.Shared.Deployment != "same-host" {
		t.Fatalf("parsed legacy deployment = %s", parsed.Shared.Deployment)
	}
	multi := sharedConfigWithDeployment(1, "multi-host")
	normalizedMulti, err := NormalizeConfig(multi)
	if err != nil || normalizedMulti.Shared.Deployment != "multi-host" {
		t.Fatalf("normalize multi-host config: %+v %+v", normalizedMulti, err)
	}
	invalid := sharedConfigWithDeployment(1, "global")
	if _, err := NormalizeConfig(invalid); err == nil ||
		err.Code != "E_POLICY" || err.Reason != "grant_quota_config_invalid" {
		t.Fatalf("invalid deployment accepted: %+v", err)
	}

	dir := t.TempDir()
	realm := testRealm
	legacyInit, initErr := Init(dir, &realm, testT0, legacy, "")
	if initErr != nil {
		t.Fatalf("legacy shared init failed: %+v", initErr)
	}
	if legacyInit["probe_scope"] != "same-host" || legacyInit["probe_status"] != "PASS" {
		t.Fatalf("unexpected legacy init output: %+v", legacyInit)
	}
}

func TestMultiHostDeploymentGateRequiresMultiHostPASS(t *testing.T) {
	t.Setenv("MF_PROBE_PEER_FAKE", "pass")
	dir := t.TempDir()
	realm := testRealm
	config := sharedConfigWithDeployment(1, "multi-host")

	_, initErr := Init(dir, &realm, testT0, config, "")
	expectUnsupportedGate(t, initErr, "multi-host", "probe_missing", nil)

	// A same-host PASS must never authorize a multi-host deployment.
	if probe := RunProbeForStateDir(dir, "same-host"); probe.Status != "PASS" {
		t.Fatalf("same-host probe: %+v", probe)
	}
	_, initErr = Init(dir, nil, testT0, nil, "")
	expectUnsupportedGate(t, initErr, "multi-host", "probe_missing", nil)

	// A multi-host probe without a second host stays NOT_RUN and visible.
	if probe := RunProbeForStateDir(dir, "multi-host"); probe.Status != "NOT_RUN" {
		t.Fatalf("multi-host probe without peer = %s", probe.Status)
	}
	_, initErr = Init(dir, nil, testT0, nil, "")
	expectUnsupportedGate(t, initErr, "multi-host", "probe_not_pass", "NOT_RUN")

	multiPass := RunProbeForStateDirWithOptions(dir, ProbeOptions{
		Scope:   "multi-host",
		Peer:    "host-b",
		PeerCmd: []string{selfExecutable(t), "__fake-peer"},
	})
	if multiPass.Status != "PASS" {
		t.Fatalf("multi-host probe with fixture peer failed: %+v", multiPass)
	}
	// Multi-host init does not require the same-host probe file.
	if err := os.Remove(filepath.Join(sharedDir(dir), ProbeFile)); err != nil {
		t.Fatal(err)
	}
	init, initErr := Init(dir, &realm, testT0, nil, "")
	if initErr != nil {
		t.Fatalf("multi-host init failed: %+v", initErr)
	}
	if init["probe_scope"] != "multi-host" || init["probe_status"] != "PASS" {
		t.Fatalf("unexpected init output: %+v", init)
	}
	request := Request{GrantID: testGrant, Limit: int64Ptr(1)}
	if decision, checkErr := Check(dir, request, Options{Now: testT0, BrokerID: "p"}); checkErr != nil ||
		!allowed(t, decision) {
		t.Fatalf("multi-host check failed: %+v %+v", decision, checkErr)
	}

	readPaths := []func() *Error{
		func() *Error {
			_, err := Check(dir, request, Options{Now: testT0, BrokerID: "p"})
			return err
		},
		func() *Error {
			_, err := Report(dir, testT0)
			return err
		},
		func() *Error {
			_, err := Show(dir, testT0)
			return err
		},
		func() *Error {
			_, err := Verify(dir)
			return err
		},
	}
	// A fresh same-host PASS must not authorize the multi-host read paths.
	if probe := RunProbeForStateDir(dir, "same-host"); probe.Status != "PASS" {
		t.Fatalf("same-host probe: %+v", probe)
	}
	if err := os.Remove(filepath.Join(sharedDir(dir), ProbeMultiHostFile)); err != nil {
		t.Fatal(err)
	}
	for _, read := range readPaths {
		expectUnsupportedGate(t, read(), "multi-host", "probe_missing", nil)
	}
	if probe := RunProbeForStateDir(dir, "multi-host"); probe.Status != "NOT_RUN" {
		t.Fatalf("multi-host probe without peer = %s", probe.Status)
	}
	for _, read := range readPaths {
		expectUnsupportedGate(t, read(), "multi-host", "probe_not_pass", "NOT_RUN")
	}
}

func TestSameHostDeploymentGateRejectsMultiHostEvidence(t *testing.T) {
	t.Setenv("MF_PROBE_PEER_FAKE", "pass")
	dir := initSharedTest(t, testSharedConfig(1, 1))
	multiPass := RunProbeForStateDirWithOptions(dir, ProbeOptions{
		Scope:   "multi-host",
		Peer:    "host-b",
		PeerCmd: []string{selfExecutable(t), "__fake-peer"},
	})
	if multiPass.Status != "PASS" {
		t.Fatalf("multi-host probe with fixture peer failed: %+v", multiPass)
	}
	if err := os.Remove(filepath.Join(sharedDir(dir), ProbeFile)); err != nil {
		t.Fatal(err)
	}
	request := Request{GrantID: testGrant, Limit: int64Ptr(1)}
	readPaths := []func() *Error{
		func() *Error {
			_, err := Check(dir, request, Options{Now: testT0, BrokerID: "p"})
			return err
		},
		func() *Error {
			_, err := Report(dir, testT0)
			return err
		},
		func() *Error {
			_, err := Show(dir, testT0)
			return err
		},
		func() *Error {
			_, err := Verify(dir)
			return err
		},
	}
	for _, read := range readPaths {
		expectUnsupportedGate(t, read(), "same-host", "probe_missing", nil)
	}
}
