package main

import (
	"encoding/json"
	"fmt"
	"os"

	"mailfabric.local/impl-go/internal/boundary"
	"mailfabric.local/impl-go/internal/control"
	"mailfabric.local/impl-go/internal/manifest"
)

func usage() {
	fmt.Fprintln(os.Stderr, `mf-broker (go skeleton)
  manifest
  conformance
  boundary-check --config <file>
  --version`)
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
	case "--version", "version":
		fmt.Println(manifest.Get().Impl.Version)
	case "--help", "-h":
		usage()
	default:
		usage()
		os.Exit(3)
	}
}
