package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"mailfabric.local/impl-go/internal/manifest"
	"mailfabric.local/impl-go/internal/registry"
)

type commandSpec struct {
	required []string
	allowed  []string
}

var commands = map[string]commandSpec{
	"init": {
		required: []string{"state-dir", "realm"},
		allowed:  []string{"state-dir", "realm", "now"},
	},
	"show":   {required: []string{"state-dir"}, allowed: []string{"state-dir", "now"}},
	"verify": {required: []string{"state-dir"}, allowed: []string{"state-dir", "now"}},
	"role-list": {
		required: []string{"state-dir"}, allowed: []string{"state-dir", "now"},
	},
	"role-get": {
		required: []string{"state-dir", "role"}, allowed: []string{"state-dir", "role", "now"},
	},
	"lease-claim": {
		required: []string{"state-dir", "role", "holder", "expected-epoch"},
		allowed: []string{"state-dir", "role", "holder", "expected-epoch", "ttl-ms",
			"topics", "handover", "lease-id", "now", "dry-run"},
	},
	"lease-renew": {
		required: []string{"state-dir", "role", "lease-id", "role-epoch"},
		allowed: []string{"state-dir", "role", "lease-id", "role-epoch", "ttl-ms", "now", "dry-run"},
	},
	"lease-release": {
		required: []string{"state-dir", "role", "lease-id", "role-epoch"},
		allowed: []string{"state-dir", "role", "lease-id", "role-epoch", "now", "dry-run"},
	},
	"lease-transfer": {
		required: []string{"state-dir", "role", "lease-id", "role-epoch", "holder"},
		allowed: []string{"state-dir", "role", "lease-id", "role-epoch", "holder", "ttl-ms", "now", "dry-run"},
	},
	"lease-revoke": {
		required: []string{"state-dir", "role", "lease-id"},
		allowed: []string{"state-dir", "role", "lease-id", "role-epoch", "now", "dry-run"},
	},
	"grant-create": {
		required: []string{"state-dir", "from-realm", "to-realm", "from-role", "to-role",
			"topics", "valid-from", "valid-until"},
		allowed: []string{"state-dir", "from-realm", "to-realm", "from-role", "to-role",
			"topics", "valid-from", "valid-until", "grant-id", "now", "dry-run"},
	},
	"grant-revoke": {
		required: []string{"state-dir", "grant-id"}, allowed: []string{"state-dir", "grant-id", "now", "dry-run"},
	},
	"grant-list": {required: []string{"state-dir"}, allowed: []string{"state-dir", "now", "all"}},
	"grant-check": {
		required: []string{"state-dir", "grant-id", "to-realm", "to-role", "topic"},
		allowed:  []string{"state-dir", "grant-id", "to-realm", "to-role", "topic", "now"},
	},
	"report": {required: []string{"state-dir"}, allowed: []string{"state-dir", "now"}},
	"maintain": {
		required: []string{"state-dir"}, allowed: []string{"state-dir", "now", "apply", "dry-run"},
	},
	"audit": {required: []string{"state-dir"}, allowed: []string{"state-dir", "now", "limit"}},
}

var opNames = map[string]string{
	"show": "show", "verify": "verify", "role-list": "role-list", "role-get": "role-get",
	"lease-claim": "lease-claim", "lease-renew": "lease-renew", "lease-release": "lease-release",
	"lease-transfer": "lease-transfer", "lease-revoke": "lease-revoke",
	"grant-create": "grant-create", "grant-revoke": "grant-revoke",
	"grant-list": "grant-list", "grant-check": "grant-check", "report": "report",
	"maintain": "maintain", "audit": "audit",
}

var intFlags = map[string]bool{"expected-epoch": true, "role-epoch": true, "ttl-ms": true, "limit": true}
var boolFlags = map[string]bool{"dry-run": true, "apply": true, "all": true}

var keyMap = map[string]string{
	"state-dir": "state_dir", "expected-epoch": "expected_epoch", "ttl-ms": "ttl_ms",
	"lease-id": "lease_id", "role-epoch": "role_epoch", "from-realm": "from_realm",
	"to-realm": "to_realm", "from-role": "from_role", "to-role": "to_role",
	"valid-from": "valid_from", "valid-until": "valid_until", "grant-id": "grant_id",
	"dry-run": "dry_run",
}

func usage() {
	fmt.Fprintln(os.Stderr, `mf-registry (go)
  init --state-dir <dir> --realm <realm> [--now <RFC3339>]
  show|verify|role-list|grant-list|report|audit --state-dir <dir> [--now] [--all] [--limit N]
  role-get --state-dir <dir> --role <role> [--now]
  lease-claim --state-dir <dir> --role <role> --holder <principal> --expected-epoch <n>
              [--ttl-ms <ms>] [--topics a,b] [--handover pending|drop] [--lease-id <id>] [--now] [--dry-run]
  lease-renew --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> [--ttl-ms <ms>] [--now] [--dry-run]
  lease-release --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> [--now] [--dry-run]
  lease-transfer --state-dir <dir> --role <role> --lease-id <id> --role-epoch <n> --holder <principal>
              [--ttl-ms <ms>] [--now] [--dry-run]
  lease-revoke --state-dir <dir> --role <role> --lease-id <id> [--role-epoch <n>] [--now] [--dry-run]
  grant-create --state-dir <dir> --from-realm <realm> --to-realm <realm> --from-role <role>
              --to-role <role> --topics a,b --valid-from <ts> --valid-until <ts> [--grant-id <id>] [--now] [--dry-run]
  grant-revoke --state-dir <dir> --grant-id <id> [--now] [--dry-run]
  grant-check --state-dir <dir> --grant-id <id> --to-realm <realm> --to-role <role> --topic <topic> [--now]
  maintain --state-dir <dir> [--now] [--apply] [--dry-run]
  --version`)
}

func parseArgs(argv []string) (map[string]any, string, error) {
	flags := map[string]any{}
	command := ""
	for index := 0; index < len(argv); index++ {
		arg := argv[index]
		if arg == "--help" || arg == "-h" {
			return nil, "", errors.New("help")
		}
		if arg == "--version" {
			return nil, "", errors.New("version")
		}
		if !strings.HasPrefix(arg, "--") {
			if command != "" {
				return nil, "", fmt.Errorf("unexpected argument: %s", arg)
			}
			command = arg
			continue
		}
		name := strings.TrimPrefix(arg, "--")
		if name == "" {
			return nil, "", errors.New("empty flag name")
		}
		if _, exists := flags[name]; exists {
			return nil, "", fmt.Errorf("duplicate flag: --%s", name)
		}
		if boolFlags[name] {
			flags[name] = true
			continue
		}
		if index+1 >= len(argv) || strings.HasPrefix(argv[index+1], "--") {
			return nil, "", fmt.Errorf("missing value for --%s", name)
		}
		flags[name] = argv[index+1]
		index++
	}
	return flags, command, nil
}

func toParams(command string, flags map[string]any) (map[string]any, error) {
	spec, ok := commands[command]
	if !ok {
		return nil, fmt.Errorf("unknown command: %s", command)
	}
	allowed := map[string]bool{}
	for _, name := range spec.allowed {
		allowed[name] = true
	}
	for name := range flags {
		if !allowed[name] {
			return nil, fmt.Errorf("unknown flag for %s: --%s", command, name)
		}
	}
	for _, name := range spec.required {
		value, ok := flags[name]
		if !ok || value == "" {
			return nil, fmt.Errorf("%s requires --%s", command, name)
		}
	}
	params := map[string]any{}
	for rawName, rawValue := range flags {
		if rawName == "state-dir" || rawName == "realm" {
			continue
		}
		key, ok := keyMap[rawName]
		if !ok {
			key = strings.ReplaceAll(rawName, "-", "_")
		}
		if intFlags[rawName] {
			text, ok := rawValue.(string)
			if !ok {
				return nil, fmt.Errorf("--%s must be an integer", rawName)
			}
			parsed, err := strconv.ParseInt(text, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("--%s must be an integer", rawName)
			}
			params[key] = parsed
			continue
		}
		if boolFlags[rawName] {
			params[key] = true
			continue
		}
		if rawName == "topics" {
			text, _ := rawValue.(string)
			topics := []string{}
			for _, part := range strings.Split(text, ",") {
				part = strings.TrimSpace(part)
				if part != "" {
					topics = append(topics, part)
				}
			}
			if len(topics) == 0 {
				return nil, errors.New("--topics requires at least one topic")
			}
			params[key] = topics
			continue
		}
		params[key] = rawValue
	}
	return params, nil
}

func printJSON(value any) {
	data, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot encode JSON: %v\n", err)
		os.Exit(3)
	}
	fmt.Println(string(data))
}

func fail(err error) {
	code := registry.CodeOf(err)
	payload := map[string]any{"ok": false, "error": map[string]any{
		"code": code, "message": err.Error(), "retryable": false,
	}}
	var regErr *registry.Error
	if errors.As(err, &regErr) {
		payload["error"] = map[string]any{
			"code": regErr.Code, "message": regErr.Message, "retryable": regErr.Retryable,
		}
		if regErr.Reason != "" {
			payload["error"].(map[string]any)["reason"] = regErr.Reason
		}
		if regErr.Detail != nil {
			payload["error"].(map[string]any)["detail"] = regErr.Detail
		}
	}
	printJSON(payload)
	os.Exit(2)
}

func main() {
	argv := os.Args[1:]
	flags, command, err := parseArgs(argv)
	if err != nil {
		switch err.Error() {
		case "help":
			usage()
			os.Exit(0)
		case "version":
			fmt.Println(manifest.Get().Impl.Version)
			os.Exit(0)
		default:
			fmt.Fprintln(os.Stderr, err)
			usage()
			os.Exit(3)
		}
	}
	if command == "" {
		fmt.Fprintln(os.Stderr, "missing command")
		usage()
		os.Exit(3)
	}
	if _, ok := commands[command]; !ok {
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", command)
		usage()
		os.Exit(3)
	}
	stateDir, _ := flags["state-dir"].(string)
	if stateDir == "" {
		fmt.Fprintln(os.Stderr, "--state-dir is required")
		usage()
		os.Exit(3)
	}
	if command == "init" {
		allowed := map[string]bool{"state-dir": true, "realm": true, "now": true}
		for name := range flags {
			if !allowed[name] {
				fmt.Fprintf(os.Stderr, "unknown flag for init: --%s\n", name)
				usage()
				os.Exit(3)
			}
		}
		realm, _ := flags["realm"].(string)
		if realm == "" {
			fmt.Fprintln(os.Stderr, "init requires --realm")
			usage()
			os.Exit(3)
		}
		now, _ := flags["now"].(string)
		if now == "" {
			now = timeNowUTC()
		}
		result, regErr := registry.Init(stateDir, realm, now)
		if regErr != nil {
			fail(regErr)
		}
		printJSON(withOK(result))
		return
	}
	params, err := toParams(command, flags)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		usage()
		os.Exit(3)
	}
	result, regErr := registry.Run(stateDir, opNames[command], params)
	if regErr != nil {
		fail(regErr)
	}
	printJSON(result)
}

func withOK(result map[string]any) map[string]any {
	out := map[string]any{"ok": true}
	for key, value := range result {
		out[key] = value
	}
	return out
}

func timeNowUTC() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}
