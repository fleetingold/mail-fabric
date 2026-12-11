package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mailfabric.local/impl-go/internal/boundary"
	"mailfabric.local/impl-go/internal/control"
	"mailfabric.local/impl-go/internal/manifest"
	"mailfabric.local/impl-go/internal/transport"
)

func usage() {
	fmt.Fprintln(os.Stderr, `mf-broker (go skeleton)
  manifest
  conformance
  boundary-check --config <file>
  transport-serve --listen tcp://127.0.0.1:<port>|pipe://<name>|unix://<path> --public-key <b64url> --state-dir <dir> [--realm <realm>] [--tls]
  transport-send --endpoint tcp://127.0.0.1:<port>|pipe://<name>|unix://<path> --envelope-file <file> [--handshake-only] [--tls]
  transport-status
  transport-spool --state-dir <dir>
  --version`)
}

func argValue(args []string, name, fallback string) string {
	for i, arg := range args {
		if arg == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return fallback
}

func hasFlag(args []string, name string) bool {
	for _, arg := range args {
		if arg == name {
			return true
		}
	}
	return false
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		usage()
		os.Exit(0)
	}
	switch args[0] {
	case "manifest":
		data, _ := json.MarshalIndent(manifest.Get(), "", "  ")
		fmt.Println(string(data))
	case "conformance":
		os.Exit(control.Run())
	case "boundary-check":
		idx := -1
		for i, a := range args {
			if a == "--config" && i+1 < len(args) {
				idx = i + 1
				break
			}
		}
		if idx < 0 {
			fmt.Fprintln(os.Stderr, "boundary-check requires --config <file>")
			os.Exit(3)
		}
		data, err := os.ReadFile(args[idx])
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read config: %v\n", err)
			os.Exit(3)
		}
		var cfg boundary.Config
		if err := json.Unmarshal(data, &cfg); err != nil {
			fmt.Fprintf(os.Stderr, "invalid config JSON: %v\n", err)
			os.Exit(3)
		}
		result, err := boundary.CheckConfig(cfg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
			os.Exit(2)
		}
		out, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(out))
		if !result.OK {
			os.Exit(2)
		}
	case "transport-serve":
		serve(args[1:])
	case "transport-send":
		send(args[1:])
	case "transport-status":
		printJSON(transport.Status())
	case "transport-spool":
		spool(args[1:])
	case "--version", "version":
		fmt.Println(manifest.Get().Impl.Version)
	case "--help", "-h":
		usage()
	default:
		usage()
		os.Exit(3)
	}
}

func printJSON(value any) {
	data, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot encode JSON: %v\n", err)
		os.Exit(3)
	}
	fmt.Println(string(data))
}

func serve(args []string) {
	server, endpoint, err := transport.StartServer(transport.ServerOptions{
		Listen:       argValue(args, "--listen", "tcp://127.0.0.1:0"),
		PublicKeyB64: argValue(args, "--public-key", ""),
		StateDir:     argValue(args, "--state-dir", ""),
		Realm:        argValue(args, "--realm", "local"),
		TLS:          hasFlag(args, "--tls"),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-serve: %v\n", err)
		os.Exit(3)
	}
	ready, _ := json.Marshal(map[string]any{"impl": "go", "endpoint": endpoint, "pid": os.Getpid()})
	fmt.Printf("MF_TRANSPORT_READY %s\n", ready)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	<-signals
	_ = server.Close()
}

func send(args []string) {
	endpoint := argValue(args, "--endpoint", "")
	envelopeFile := argValue(args, "--envelope-file", "")
	if endpoint == "" {
		fmt.Fprintln(os.Stderr, "transport-send requires --endpoint")
		os.Exit(3)
	}
	if hasFlag(args, "--tls") {
		fmt.Fprintln(os.Stderr, "transport-send: tls is NOT_IMPLEMENTED in this slice")
		os.Exit(3)
	}
	var envelope json.RawMessage
	if !hasFlag(args, "--handshake-only") {
		if envelopeFile == "" {
			fmt.Fprintln(os.Stderr, "transport-send requires --envelope-file or --handshake-only")
			os.Exit(3)
		}
		data, err := os.ReadFile(envelopeFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cannot read envelope: %v\n", err)
			os.Exit(3)
		}
		if !json.Valid(data) {
			fmt.Fprintln(os.Stderr, "envelope file is not valid JSON")
			os.Exit(3)
		}
		envelope = json.RawMessage(data)
	}
	client, err := transport.ConnectClient(endpoint, 0, 0, 10*time.Second)
	if err != nil {
		printJSON(map[string]any{"ok": false, "error": map[string]any{"code": errorCode(err), "message": err.Error()}})
		os.Exit(2)
	}
	defer client.Close()
	if envelope == nil {
		printJSON(map[string]any{"ok": true, "hello": client.Hello})
		return
	}
	ack, err := client.SendEnvelope(envelope)
	if err != nil {
		printJSON(map[string]any{"ok": false, "error": map[string]any{"code": errorCode(err), "message": err.Error()}, "frame": ack})
		os.Exit(2)
	}
	printJSON(map[string]any{"ok": true, "hello": client.Hello, "ack": ack})
}

func errorCode(err error) string {
	var transportErr *transport.Error
	if ok := asTransportError(err, &transportErr); ok {
		return transportErr.Code
	}
	return "E_INTERNAL"
}

func asTransportError(err error, target **transport.Error) bool {
	if typed, ok := err.(*transport.Error); ok {
		*target = typed
		return true
	}
	return false
}

func spool(args []string) {
	stateDir := argValue(args, "--state-dir", "")
	if stateDir == "" {
		fmt.Fprintln(os.Stderr, "transport-spool requires --state-dir")
		os.Exit(3)
	}
	journal, err := transport.OpenJournal(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "transport-spool: %v\n", err)
		os.Exit(3)
	}
	printJSON(map[string]any{"items": journal.List()})
}
