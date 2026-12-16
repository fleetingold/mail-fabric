// mf-quota is the local quota/rate-limit CLI for the Go implementation. It
// mirrors packages/core/impl/node/src/quota-cli.mjs and operates only on a
// local --state-dir (the grant layer reads a local registry passed explicitly
// for role-lease exclusivity); it never reads a mailbox, DSH credential or
// production path.
//
// Exit codes:
//
//	0  the operation completed; `check`/`grant-check` also return 0 for a clean
//	   reject (inspect `allowed` and `code` in the JSON line);
//	2  state/config was unavailable or invalid (fail-closed);
//	3  CLI usage error.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"mailfabric.local/impl-go/internal/grantquota"
	"mailfabric.local/impl-go/internal/quota"
	"mailfabric.local/impl-go/internal/registry"
)

type commandSpec struct {
	required []string
	allowed  []string
}

var commands = map[string]commandSpec{
	"init": {
		required: []string{"state-dir"},
		allowed:  []string{"state-dir", "realm", "now", "config"},
	},
	"check": {
		required: []string{"state-dir"},
		allowed: []string{"state-dir", "now", "dry-run", "peer", "realm", "role", "topic", "principal",
			"grant-state-dir", "grant-id", "grant-limit", "grant-role", "registry-state-dir", "broker-id",
			"lock-timeout-ms", "lock-stale-ms"},
	},
	"report": {required: []string{"state-dir"}, allowed: []string{"state-dir", "now"}},
	"show":   {required: []string{"state-dir"}, allowed: []string{"state-dir", "now"}},
	"verify": {required: []string{"state-dir"}, allowed: []string{"state-dir"}},
	"grant-init": {
		required: []string{"grant-state-dir"},
		allowed:  []string{"grant-state-dir", "realm", "now", "config", "mode"},
	},
	"grant-check": {
		required: []string{"grant-state-dir"},
		allowed: []string{"grant-state-dir", "grant-id", "grant-limit", "grant-role", "registry-state-dir", "broker-id",
			"now", "dry-run", "lock-timeout-ms", "lock-stale-ms"},
	},
	"grant-report": {required: []string{"grant-state-dir"}, allowed: []string{"grant-state-dir", "now"}},
	"grant-show":   {required: []string{"grant-state-dir"}, allowed: []string{"grant-state-dir", "now"}},
	"grant-verify": {required: []string{"grant-state-dir"}, allowed: []string{"grant-state-dir"}},
	"grant-probe": {
		required: []string{"grant-state-dir"},
		allowed:  []string{"grant-state-dir", "scope", "peer", "peer-dir", "peer-cmd", "now"},
	},
}

var boolFlags = map[string]bool{"dry-run": true}

var grantOnlyFlags = map[string]bool{
	"grant-state-dir":    true,
	"grant-id":           true,
	"grant-limit":        true,
	"grant-role":         true,
	"registry-state-dir": true,
	"broker-id":          true,
}

var rolePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)

func usage() {
	fmt.Fprintln(os.Stderr, `mf-quota (go)
  init --state-dir <dir> [--realm <realm>] [--now <RFC3339>] [--config <file>]
  check --state-dir <dir> [--peer <v>] [--realm <v>] [--role <v>] [--topic <v>]
        [--principal <v>] [--now <RFC3339>] [--dry-run]
  report|show --state-dir <dir> [--now <RFC3339>]
  verify --state-dir <dir>
  grant-init --grant-state-dir <dir> [--realm <realm>] [--now] [--config <file>]
             [--mode off|observe|enforce]
  grant-check --grant-state-dir <dir> [--grant-id <id>] [--grant-limit <n>]
              [--grant-role <role>] [--registry-state-dir <dir>] [--broker-id <id>]
              [--now] [--dry-run]
  grant-report|grant-show --grant-state-dir <dir> [--now <RFC3339>]
  grant-verify --grant-state-dir <dir>
  grant-probe --grant-state-dir <dir> [--scope same-host|multi-host] [--peer <host>]
              [--peer-dir <path-on-peer>] [--peer-cmd <json-argv-array>] [--now]
  --version

  dimensions: peer, realm, role, topic, principal
  grant window: 60000 ms fixed; modes: off, observe, enforce
  default lock timeout: 2000 ms (v1) / 2000 ms (grant)`)
}

func parseArgs(argv []string) (map[string]string, map[string]bool, string, error) {
	flags := map[string]string{}
	bools := map[string]bool{}
	positional := []string{}
	for index := 0; index < len(argv); index++ {
		arg := argv[index]
		if arg == "--help" || arg == "-h" {
			return nil, nil, "help", nil
		}
		if arg == "--version" {
			return nil, nil, "version", nil
		}
		if !strings.HasPrefix(arg, "--") {
			positional = append(positional, arg)
			if len(positional) > 1 {
				return nil, nil, "", fmt.Errorf("unexpected argument: %s", arg)
			}
			continue
		}
		name := strings.TrimPrefix(arg, "--")
		if name == "" {
			return nil, nil, "", fmt.Errorf("empty flag name")
		}
		if _, exists := flags[name]; exists {
			return nil, nil, "", fmt.Errorf("duplicate flag: --%s", name)
		}
		if boolFlags[name] {
			bools[name] = true
			continue
		}
		if index+1 >= len(argv) {
			return nil, nil, "", fmt.Errorf("missing value for --%s", name)
		}
		flags[name] = argv[index+1]
		index++
	}
	command := ""
	if len(positional) > 0 {
		command = positional[0]
	}
	return flags, bools, command, nil
}

func writeJSON(value any) {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(value)
}

func failure(code, reason, message string, retryable bool, detail map[string]any) {
	writeJSON(map[string]any{
		"ok": false,
		"error": map[string]any{
			"code":      code,
			"reason":    reason,
			"message":   message,
			"retryable": retryable,
			"detail":    detail,
		},
	})
}

func failGrant(err *grantquota.Error) {
	failure(err.Code, err.Reason, err.Message, err.Retryable, err.Detail)
}

func failQuota(err *quota.Error) {
	failure(err.Code, err.Reason, err.Message, err.Retryable, err.Detail)
}

func parseMaxFlag(name, value string) (int64, bool, error) {
	if value == "" {
		return 0, false, nil
	}
	if strings.HasPrefix(value, "-") {
		return 0, false, fmt.Errorf("--%s must be a non-negative integer", name)
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, false, fmt.Errorf("--%s must be a non-negative integer", name)
	}
	return parsed, true, nil
}

func parseGrantLimit(value string) (*int64, *grantquota.Error) {
	if value == "" {
		return nil, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return nil, &grantquota.Error{
			Code:    "E_POLICY",
			Reason:  "grant_quota_invalid",
			Message: "grant quota limit must be an integer in [1, 60000]",
		}
	}
	return &parsed, nil
}

func roleLeaseFromRegistry(registryStateDir, role string) (*grantquota.RoleLease, *grantquota.Error) {
	if !rolePattern.MatchString(role) {
		return nil, &grantquota.Error{
			Code:    "E_PROTO",
			Reason:  "invalid_role_lease",
			Message: "role lease role is invalid",
		}
	}
	store, regErr := registry.Load(registryStateDir)
	if regErr != nil {
		return nil, &grantquota.Error{
			Code:      "E_UNAVAILABLE",
			Reason:    "grant_role_registry_unavailable",
			Message:   "role lease registry is unavailable: " + regErr.Message,
			Retryable: true,
		}
	}
	record, ok := store.Roles[role]
	if !ok {
		return nil, nil
	}
	if record.Holder == nil || record.LeaseID == nil || record.ExpiresAt == nil {
		return nil, nil
	}
	return &grantquota.RoleLease{
		Role:      record.Role,
		RoleEpoch: record.RoleEpoch,
		Fence:     record.Fence,
		LeaseID:   *record.LeaseID,
		ExpiresAt: *record.ExpiresAt,
	}, nil
}

func resolveLease(flags map[string]string) (*grantquota.RoleLease, *grantquota.Error) {
	role := flags["grant-role"]
	registryStateDir := flags["registry-state-dir"]
	if (role == "") != (registryStateDir == "") {
		return nil, &grantquota.Error{
			Code:    "E_PROTO",
			Reason:  "invalid_grant_quota_request",
			Message: "--grant-role and --registry-state-dir must be supplied together",
		}
	}
	if role == "" {
		return nil, nil
	}
	return roleLeaseFromRegistry(registryStateDir, role)
}

func combinedDenial(grant map[string]any, dryRun bool) map[string]any {
	grantPart := grant["grant"]
	var limit any
	var grantID any
	if summary, ok := grantPart.(map[string]any); ok {
		limit = summary["limit"]
		if value, ok := summary["grant_id"].(string); ok && value != "" {
			grantID = "grant:" + value
		}
	}
	return map[string]any{
		"ok":                true,
		"allowed":           false,
		"decision":          "reject",
		"code":              grant["code"],
		"reason":            grant["reason"],
		"retryable":         grant["retryable"],
		"retry_after_ms":    grant["retry_after_ms"],
		"dimension":         "grant",
		"rule_id":           grantID,
		"key":               grantID,
		"window_ms":         grantquota.WindowMS,
		"limit":             limit,
		"burst":             int64(0),
		"denied_dimensions": []string{"grant"},
		"dry_run":           dryRun,
		"now":               grant["now"],
		"counted":           []any{},
		"grant":             grantPart,
	}
}

func parsePeerCommand(raw string) ([]string, error) {
	var parts []string
	if err := json.Unmarshal([]byte(raw), &parts); err != nil {
		return nil, fmt.Errorf("probe peer command must be a non-empty JSON array of strings")
	}
	if len(parts) < 1 || len(parts) > 64 {
		return nil, fmt.Errorf("probe peer command must be a non-empty JSON array of strings")
	}
	for _, part := range parts {
		if part == "" || len(part) > 4096 || strings.ContainsRune(part, '\x00') {
			return nil, fmt.Errorf("probe peer command must be a non-empty JSON array of strings")
		}
	}
	return parts, nil
}

func main() {
	if len(os.Args) >= 4 && os.Args[1] == "__probe-child" {
		payload, childErr := grantquota.ProbeChild(os.Args[2], os.Args[3])
		if childErr != nil {
			writeJSON(map[string]any{
				"format": grantquota.ProbeChildFormat,
				"ok":     false,
				"error":  childErr.Message,
			})
			os.Exit(1)
		}
		writeJSON(payload)
		return
	}
	if len(os.Args) >= 4 && os.Args[1] == "__probe-peer" {
		payload, peerErr := grantquota.ProbePeer(os.Args[2], os.Args[3])
		if peerErr != nil {
			writeJSON(map[string]any{
				"format": grantquota.ProbePeerResultFormat,
				"ok":     false,
				"error":  peerErr.Message,
			})
			os.Exit(1)
		}
		writeJSON(payload)
		return
	}
	flags, bools, command, err := parseArgs(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err.Error())
		usage()
		os.Exit(3)
	}
	switch command {
	case "help":
		usage()
		return
	case "version":
		fmt.Println("mf-quota 0.1.0")
		return
	}
	spec, ok := commands[command]
	if !ok {
		if command == "" {
			fmt.Fprintln(os.Stderr, "command is required")
		} else {
			fmt.Fprintf(os.Stderr, "unknown command: %s\n", command)
		}
		usage()
		os.Exit(3)
	}
	allowed := map[string]bool{}
	for _, name := range spec.allowed {
		allowed[name] = true
	}
	for name := range flags {
		if !allowed[name] {
			fmt.Fprintf(os.Stderr, "unknown flag for %s: --%s\n", command, name)
			usage()
			os.Exit(3)
		}
	}
	for name := range bools {
		if !allowed[name] {
			fmt.Fprintf(os.Stderr, "unknown flag for %s: --%s\n", command, name)
			usage()
			os.Exit(3)
		}
	}
	if command == "check" && flags["grant-state-dir"] == "" {
		for name := range flags {
			if grantOnlyFlags[name] {
				fmt.Fprintln(os.Stderr, "--grant-* flags require --grant-state-dir")
				usage()
				os.Exit(3)
			}
		}
	}
	for _, name := range spec.required {
		if flags[name] == "" {
			fmt.Fprintf(os.Stderr, "%s requires --%s\n", command, name)
			usage()
			os.Exit(3)
		}
	}
	stateDir := flags["state-dir"]
	now := flags["now"]
	if now == "" {
		now = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}

	lockTimeout, hasTimeout, timeoutErr := parseMaxFlag("lock-timeout-ms", flags["lock-timeout-ms"])
	if timeoutErr != nil {
		failure("E_PROTO", "invalid_grant_quota_request", timeoutErr.Error(), false, nil)
		os.Exit(2)
	}
	lockStale, hasStale, staleErr := parseMaxFlag("lock-stale-ms", flags["lock-stale-ms"])
	if staleErr != nil {
		failure("E_PROTO", "invalid_grant_quota_request", staleErr.Error(), false, nil)
		os.Exit(2)
	}

	var result map[string]any
	var quotaErr *quota.Error
	var grantErr *grantquota.Error
	switch command {
	case "init":
		var config *quota.Config
		if path := flags["config"]; path != "" {
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				failure("E_POLICY", "quota_config_invalid", "cannot read --config file: "+readErr.Error(), false, nil)
				os.Exit(2)
			}
			config, quotaErr = quota.ParseConfig(raw)
			if quotaErr != nil {
				break
			}
		}
		var realm *string
		if value, exists := flags["realm"]; exists && value != "" {
			realm = &value
		}
		result, quotaErr = quota.Init(stateDir, realm, now, config)
	case "check":
		if flags["grant-state-dir"] != "" {
			limit, limitErr := parseGrantLimit(flags["grant-limit"])
			if limitErr != nil {
				failGrant(limitErr)
				os.Exit(2)
			}
			lease, leaseErr := resolveLease(flags)
			if leaseErr != nil {
				failGrant(leaseErr)
				os.Exit(2)
			}
			grantOptions := grantquota.Options{Now: now, DryRun: bools["dry-run"], BrokerID: flags["broker-id"]}
			if hasTimeout {
				grantOptions.LockTimeoutMS = lockTimeout
			}
			if hasStale {
				grantOptions.LockStaleMS = lockStale
			}
			grantDecision, grantDecisionErr := grantquota.Check(flags["grant-state-dir"], grantquota.Request{
				GrantID:   flags["grant-id"],
				Limit:     limit,
				RoleLease: lease,
			}, grantOptions)
			grantquota.CloseSharedRuntime(flags["grant-state-dir"], flags["broker-id"], now)
			if grantDecisionErr != nil {
				failGrant(grantDecisionErr)
				os.Exit(2)
			}
			if allowedValue, ok := grantDecision["allowed"].(bool); ok && !allowedValue {
				writeJSON(combinedDenial(grantDecision, bools["dry-run"]))
				return
			}
			quotaRequest := quota.Request{
				Peer:      flags["peer"],
				Realm:     flags["realm"],
				Role:      flags["role"],
				Topic:     flags["topic"],
				Principal: flags["principal"],
			}
			quotaOptions := quota.Options{Now: now, DryRun: bools["dry-run"]}
			if hasTimeout {
				quotaOptions.LockTimeoutMS = lockTimeout
			}
			if hasStale {
				quotaOptions.LockStaleMS = lockStale
			}
			result, quotaErr = quota.Check(stateDir, quotaRequest, quotaOptions)
			if quotaErr == nil {
				result["grant"] = grantDecision["grant"]
			}
		} else {
			quotaRequest := quota.Request{
				Peer:      flags["peer"],
				Realm:     flags["realm"],
				Role:      flags["role"],
				Topic:     flags["topic"],
				Principal: flags["principal"],
			}
			quotaOptions := quota.Options{Now: now, DryRun: bools["dry-run"]}
			result, quotaErr = quota.Check(stateDir, quotaRequest, quotaOptions)
		}
	case "grant-init":
		var config *grantquota.Config
		if path := flags["config"]; path != "" {
			raw, readErr := os.ReadFile(path)
			if readErr != nil {
				failure("E_POLICY", "grant_quota_config_invalid", "cannot read --config file: "+readErr.Error(), false, nil)
				os.Exit(2)
			}
			config, grantErr = grantquota.ParseConfig(raw)
			if grantErr != nil {
				break
			}
		}
		var realm *string
		if value, exists := flags["realm"]; exists && value != "" {
			realm = &value
		}
		result, grantErr = grantquota.Init(flags["grant-state-dir"], realm, now, config, flags["mode"])
	case "grant-check":
		limit, limitErr := parseGrantLimit(flags["grant-limit"])
		if limitErr != nil {
			failGrant(limitErr)
			os.Exit(2)
		}
		lease, leaseErr := resolveLease(flags)
		if leaseErr != nil {
			failGrant(leaseErr)
			os.Exit(2)
		}
		options := grantquota.Options{Now: now, DryRun: bools["dry-run"], BrokerID: flags["broker-id"]}
		if hasTimeout {
			options.LockTimeoutMS = lockTimeout
		}
		if hasStale {
			options.LockStaleMS = lockStale
		}
		result, grantErr = grantquota.Check(flags["grant-state-dir"], grantquota.Request{
			GrantID:   flags["grant-id"],
			Limit:     limit,
			RoleLease: lease,
		}, options)
		grantquota.CloseSharedRuntime(flags["grant-state-dir"], flags["broker-id"], now)
	case "grant-report":
		result, grantErr = grantquota.Report(flags["grant-state-dir"], now)
	case "grant-show":
		result, grantErr = grantquota.Show(flags["grant-state-dir"], now)
	case "grant-verify":
		result, grantErr = grantquota.Verify(flags["grant-state-dir"])
	case "grant-probe":
		scope := flags["scope"]
		if scope == "" {
			scope = "same-host"
		}
		if scope != "same-host" && scope != "multi-host" {
			failure("E_PROTO", "invalid_probe_scope", "probe scope must be same-host or multi-host", false, nil)
			os.Exit(2)
		}
		var peerCmd []string
		if raw, present := flags["peer-cmd"]; present {
			parsed, parseErr := parsePeerCommand(raw)
			if parseErr != nil {
				failure("E_PROTO", "invalid_probe_peer_command", parseErr.Error(), false, nil)
				os.Exit(2)
			}
			peerCmd = parsed
		}
		if peerDir, present := flags["peer-dir"]; present {
			if peerDir == "" || len(peerDir) > 4096 || strings.ContainsRune(peerDir, '\x00') {
				failure("E_PROTO", "invalid_probe_peer_dir", "probe peer dir must be a non-empty path string", false, nil)
				os.Exit(2)
			}
		}
		probe := grantquota.RunProbeForStateDirWithOptions(flags["grant-state-dir"], grantquota.ProbeOptions{
			Scope:   scope,
			Peer:    flags["peer"],
			PeerDir: flags["peer-dir"],
			PeerCmd: peerCmd,
		})
		payload := probe.ToMap()
		payload["ok"] = probe.Status == "PASS"
		payload["op"] = "grant.probe"
		payload["scope"] = scope
		if peer := flags["peer"]; peer != "" {
			payload["peer"] = peer
		} else {
			payload["peer"] = nil
		}
		payload["now"] = now
		writeJSON(payload)
		if probe.Status != "PASS" {
			os.Exit(2)
		}
		return
	case "report":
		result, quotaErr = quota.Report(stateDir, now)
	case "show":
		result, quotaErr = quota.Show(stateDir, now)
	case "verify":
		result, quotaErr = quota.Verify(stateDir)
	}
	if grantErr != nil {
		failGrant(grantErr)
		os.Exit(2)
	}
	if quotaErr != nil {
		failQuota(quotaErr)
		os.Exit(2)
	}
	writeJSON(result)
}
