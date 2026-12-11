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
// claim. Skeleton marks QUIC/WSS/TLS entries that only fail closed.
type BindingInfo struct {
	Status   string
	Endpoint string
	Skeleton bool
	Note     string
}

// bindingMatrix is the single source for the status output and the factory.
func bindingMatrix() map[string]BindingInfo {
	matrix := map[string]BindingInfo{
		"loopback-ipc": {
			Status:   "IMPLEMENTED",
			Endpoint: "tcp://127.0.0.1:<port>",
			Note:     "same-host loopback binding used by L3 interop and the transport bench",
		},
		"unix-socket": {
			Status:   "IMPLEMENTED",
			Endpoint: "unix://<path>",
			Note: "AF_UNIX local socket; Go↔Go measured on Windows 10 AF_UNIX, and Node↔Go " +
				"both directions measured in WSL Ubuntu 24.04 on 2026-12-11 " +
				"(docs/wsl-unix-interop-20261211.md).",
		},
		"named-pipe": {
			Status: "NOT_IMPLEMENTED",
			Note:   "Windows-only binding; this binary targets " + runtime.GOOS,
		},
		"quic": {
			Status:   "NOT_IMPLEMENTED",
			Skeleton: true,
			Note:     "skeleton only; no QUIC stack is wired",
		},
		"wss": {
			Status:   "NOT_IMPLEMENTED",
			Skeleton: true,
			Note:     "skeleton only; no WebSocket/TLS stack is wired",
		},
		"tls": {
			Status:   "NOT_IMPLEMENTED",
			Skeleton: true,
			Note:     "no TLS stack is wired in this slice; --tls fails closed",
		},
	}
	if runtime.GOOS == "windows" {
		matrix["named-pipe"] = BindingInfo{
			Status:   "IMPLEMENTED",
			Endpoint: "pipe://<name>",
			Note: "Windows named pipe; L3 interop and the 1/100-connection bench run on this host. " +
				"Windows caps one pipe name at 255 concurrent instances, so 1000 is not run.",
		}
	}
	return matrix
}

// NewServer is the transport abstraction factory. Only IMPLEMENTED bindings on
// this platform resolve; every other binding fails closed with ErrNotImplemented
// so a caller cannot silently believe QUIC/WSS/TLS ran.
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
	parsed, err := parseEndpoint(opts.Listen)
	if err != nil {
		return nil, "", err
	}
	if parsed.Binding != binding {
		return nil, "", fmt.Errorf("endpoint %s is %s, not %s", opts.Listen, parsed.Binding, binding)
	}
	return StartServer(opts)
}
