// mf-quota is the local quota/rate-limit CLI for the Go implementation. It
// mirrors packages/core/impl/node/src/quota-cli.mjs and operates only on a
// local --state-dir; it never reads mailbox, DSH, credential, registry or
// production state.
//
// Exit codes:
//
//	0  the operation completed; `check` also returns 0 for a clean reject
//	   (inspect `allowed` and `code` in the JSON line);
//	2  quota state/config was unavailable or invalid (fail-closed);
//	3  CLI usage error.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"mailfabric.local/impl-go/internal/quota"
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
		allowed:  []string{"state-dir", "now", "dry-run", "peer", "realm", "role", "topic", "principal"},
	},
	"report": {required: []string{"state-dir"}, allowed: []string{"state-dir", "now"}},
	"show":   {required: []string{"state-dir"}, allowed: []string{"state-dir", "now"}},
	"verify": {required: []string{"state-dir"}, allowed: []string{"state-dir"}},
}

var boolFlags = map[string]bool{"dry-run": true}

func usage() {
	fmt.Fprintln(os.Stderr, `mf-quota (go)
  init --state-dir <dir> [--realm <realm>] [--now <RFC3339>] [--config <file>]
  check --state-dir <dir> [--peer <v>] [--realm <v>] [--role <v>] [--topic <v>]
        [--principal <v>] [--now <RFC3339>] [--dry-run]
  report|show --state-dir <dir> [--now <RFC3339>]
  verify --state-dir <dir>
  --version

  dimensions: peer, realm, role, topic, principal
  default lock timeout: 2000 ms`)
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

func main() {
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

	var result map[string]any
	var quotaErr *quota.Error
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
		request := quota.Request{
			Peer:      flags["peer"],
			Realm:     flags["realm"],
			Role:      flags["role"],
			Topic:     flags["topic"],
			Principal: flags["principal"],
		}
		result, quotaErr = quota.Check(stateDir, request, quota.Options{Now: now, DryRun: bools["dry-run"]})
	case "report":
		result, quotaErr = quota.Report(stateDir, now)
	case "show":
		result, quotaErr = quota.Show(stateDir, now)
	case "verify":
		result, quotaErr = quota.Verify(stateDir)
	}
	if quotaErr != nil {
		failure(quotaErr.Code, quotaErr.Reason, quotaErr.Message, quotaErr.Retryable, quotaErr.Detail)
		os.Exit(2)
	}
	writeJSON(result)
}
