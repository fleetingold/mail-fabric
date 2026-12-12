// CLI seam test: `transport-send` must apply the policy gate after hello and
// never put a denied envelope on the wire. Mirrors the Node policy-enforce CLI
// test using the real built binary, because argument parsing and exit codes are
// part of the contract.

package transport

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func goModuleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test source file")
	}
	// .../packages/core/impl/go/internal/transport/policy_cli_test.go
	return filepath.Join(filepath.Dir(file), "..", "..")
}

func buildBrokerBinary(t *testing.T) string {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "mf-broker-test.exe")
	command := exec.Command("go", "build", "-o", binary, "./cmd/mf-broker")
	command.Dir = goModuleRoot(t)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("go build mf-broker: %v\n%s", err, output)
	}
	return binary
}

func runBroker(t *testing.T, binary string, args ...string) (map[string]any, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Dir = goModuleRoot(t)
	output, err := command.Output()
	exitCode := 0
	if err != nil {
		var exit *exec.ExitError
		if !asExitError(err, &exit) {
			t.Fatalf("run mf-broker %v: %v", args, err)
		}
		exitCode = exit.ExitCode()
	}
	var decoded map[string]any
	if err := json.Unmarshal(output, &decoded); err != nil {
		t.Fatalf("mf-broker output is not JSON: %v\n%s", err, output)
	}
	return decoded, exitCode
}

func asExitError(err error, target **exec.ExitError) bool {
	exit, ok := err.(*exec.ExitError)
	if ok {
		*target = exit
	}
	return ok
}

func TestTransportPolicyModeCLIUsesPinnedRIK(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	document, err := json.Marshal(testTrustDocument(rik))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	trustFile := filepath.Join(dir, "trust.json")
	if err := os.WriteFile(trustFile, document, 0o600); err != nil {
		t.Fatal(err)
	}
	binary := buildBrokerBinary(t)
	run := func(mode string) map[string]any {
		result, code := runBroker(t, binary,
			"transport-policy-mode",
			"--state-dir", dir,
			"--realm", policyTestRealm,
			"--mode", mode,
			"--actor", rik.keyID,
			"--trust", trustFile,
			"--apply",
		)
		if code != 0 {
			t.Fatalf("policy-mode %s exit=%d %#v", mode, code, result)
		}
		return result
	}
	first := run("observe")
	if first["applied"] != true || first["to"] != "observe" || first["revision"] != float64(1) {
		t.Fatalf("unexpected first switch: %#v", first)
	}
	second := run("enforce")
	if second["from"] != "observe" || second["to"] != "enforce" || second["revision"] != float64(2) {
		t.Fatalf("unexpected second switch: %#v", second)
	}
	if _, err := os.Stat(filepath.Join(dir, "policy-mode.json")); err != nil {
		t.Fatalf("mode file was not persisted: %v", err)
	}
}

func TestTransportSendCLIPolicyGate(t *testing.T) {
	rik := newTestRik(t, policyTestRealm, "rik-win-a-1")
	identity := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", testIdentityOptions{})
	forged := newTestIdentity(t, rik, "session-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f71", testIdentityOptions{})
	trust := testTrust(t, rik)
	registryDir := seededPolicyRegistry(t, policyTestRole, identity.subjectID)
	server, endpoint := startPolicyServer(t, trust, registryDir, "enforce", nil)
	defer server.Close()

	valid := policyEnvelope(t, identity, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f73", true)
	forgedEnvelope := policyEnvelope(t, forged, "0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f74", true)
	dir := t.TempDir()
	validFile := filepath.Join(dir, "send-valid.json")
	forgedFile := filepath.Join(dir, "send-forged.json")
	if err := os.WriteFile(validFile, append(valid, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(forgedFile, append(forgedEnvelope, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	binary := buildBrokerBinary(t)
	sendArgs := func(file string) []string {
		return []string{
			"transport-send",
			"--endpoint", endpoint,
			"--envelope-file", file,
			"--state-dir", registryDir,
			"--policy-mode", "enforce",
			"--realm", policyTestRealm,
		}
	}
	allowed, code := runBroker(t, binary, sendArgs(validFile)...)
	if code != 0 || allowed["ok"] != true {
		t.Fatalf("allowed send failed: code=%d %#v", code, allowed)
	}
	if server.journal.Len() != 1 {
		t.Fatalf("the allowed envelope did not reach the journal: len=%d", server.journal.Len())
	}

	denied, code := runBroker(t, binary, sendArgs(forgedFile)...)
	if code != 2 {
		t.Fatalf("denied send exit code = %d, want 2 (%#v)", code, denied)
	}
	if denied["ok"] != false {
		t.Fatalf("denied send must report ok=false: %#v", denied)
	}
	policyResult, ok := denied["policy"].(map[string]any)
	if !ok || policyResult["mode"] != "enforce" {
		t.Fatalf("denied send policy block = %#v", denied["policy"])
	}
	errorInfo, ok := denied["error"].(map[string]any)
	if !ok || errorInfo["code"] != "E_ROLE_FORBIDDEN" {
		t.Fatalf("denied send error = %#v", denied["error"])
	}
	if server.journal.Len() != 1 {
		t.Fatalf("a locally denied envelope was sent: journal len=%d", server.journal.Len())
	}
}
