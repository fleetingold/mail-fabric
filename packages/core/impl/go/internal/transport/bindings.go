package transport

import (
	"errors"
	"fmt"
	"runtime"
)

// ErrNotImplemented marks a transport binding that exists only as a skeleton or
// is not available on this platform.
var ErrNotImplemented = errors.New("NOT_IMPLEMENTED")

// BindingInfo is one row of the transport binding matrix. Status is platform
// aware: a binding this runtime cannot open is NOT_IMPLEMENTED rather than a
// claim. Skeleton marks the QUIC entry that only fails closed.
type BindingInfo struct {
	Status   string
	Endpoint string
	Skeleton bool
	TLS      string
	Note     string
}

const tlsNote = "TLS over loopback TCP using Go's crypto/tls; the client pins a CA file " +
	"and verifies the server certificate. Opt-in mTLS via --tls-client-ca; without it no " +
	"client certificate is requested."

// bindingMatrix is the single source for the status output and the factory.
func bindingMatrix() map[string]BindingInfo {
	matrix := map[string]BindingInfo{
		"loopback-ipc": {
			Status:   "IMPLEMENTED",
			Endpoint: "tcp://127.0.0.1:<port>",
			TLS:      "off",
			Note:     "same-host loopback binding used by L3 interop and the transport bench",
		},
		"loopback-tls": {
			Status:   "IMPLEMENTED",
			Endpoint: "tls://127.0.0.1:<port>",
			TLS:      "on",
			Note:     tlsNote,
		},
		"unix-socket": {
			Status:   "IMPLEMENTED",
			Endpoint: "unix://<path>",
			TLS:      "off",
			Note: "AF_UNIX local socket; Go↔Go measured on Windows 10 AF_UNIX, and Node↔Go " +
				"both directions measured in WSL Ubuntu 24.04 on 2026-12-11 " +
				"(docs/wsl-unix-interop-20261211.md). TLS over a Unix socket is not defined.",
		},
		"named-pipe": {
			Status: "NOT_IMPLEMENTED",
			TLS:    "off",
			Note:   "Windows-only binding; this binary targets " + runtime.GOOS + ". TLS over a named pipe is not defined.",
		},
		"ws": {
			Status:   "IMPLEMENTED",
			Endpoint: "ws://127.0.0.1:<port>/mf",
			TLS:      "off",
			Note:     "RFC 6455 WebSocket over loopback TCP; binary messages carry the mf/0 frame stream.",
		},
		"wss": {
			Status:   "IMPLEMENTED",
			Endpoint: "wss://127.0.0.1:<port>/mf",
			TLS:      "on",
			Note:     "RFC 6455 WebSocket over TLS; same CA pin and hostname verification as loopback-tls.",
		},
		"quic": {
			Status:   "IMPLEMENTED",
			Endpoint: "quic://127.0.0.1:<port>",
			TLS:      "on (TLSv1.3, ALPN mf/0, pinned CA)",
			Note: "quic-go (QUIC v1 over loopback UDP); one client-opened bidirectional stream carries " +
				"the mf/0 frame stream. TLS 1.3 with ALPN mf/0, client pins the server CA. " +
				"Go↔Rust interop is covered by tests/quic-interop.mjs; no 0-RTT, migration, datagrams " +
				"or stream multiplexing.",
		},
	}
	if runtime.GOOS == "windows" {
		matrix["named-pipe"] = BindingInfo{
			Status:   "IMPLEMENTED",
			Endpoint: "pipe://<name>",
			TLS:      "off",
			Note: "Windows named pipe; L3 interop and the 1/100-connection bench run on this host. " +
				"Every instance is created with a protected DACL for the current user + LOCAL SYSTEM " +
				"(PIPE_REJECT_REMOTE_CLIENTS). Windows caps one pipe name at 255 concurrent instances, " +
				"so 1000 is not run. TLS is not layered over a named pipe.",
		}
	}
	return matrix
}

// NewServer is the transport abstraction factory. Only IMPLEMENTED bindings on
// this platform resolve; every other binding fails closed with ErrNotImplemented
// so a caller cannot silently believe QUIC ran.
func NewServer(binding string, opts ServerOptions) (*Server, string, error) {
	if binding == "" {
		binding = "loopback-ipc"
	}
	info, ok := bindingMatrix()[binding]
	if !ok {
		return nil, "", fmt.Errorf("%w: unknown binding %s", ErrNotImplemented, binding)
	}
	if info.Status != "IMPLEMENTED" {
		return nil, "", fmt.Errorf("%w: %s", ErrNotImplemented, binding)
	}
	if opts.Listen == "" {
		if binding != "loopback-ipc" {
			return nil, "", fmt.Errorf("--listen is required for binding %s", binding)
		}
		opts.Listen = "tcp://127.0.0.1:0"
	}
	upgraded, err := applyTLSFlag(opts.Listen, opts.TLS)
	if err != nil {
		return nil, "", err
	}
	parsed, err := parseEndpoint(upgraded)
	if err != nil {
		return nil, "", err
	}
	if parsed.Binding != binding {
		return nil, "", fmt.Errorf("endpoint %s is %s, not %s", opts.Listen, parsed.Binding, binding)
	}
	return StartServer(opts)
}
