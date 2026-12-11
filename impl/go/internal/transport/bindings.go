package transport

import (
	"errors"
	"fmt"
)

// ErrNotImplemented marks a transport binding that exists only as a skeleton.
var ErrNotImplemented = errors.New("NOT_IMPLEMENTED")

// BindingInfo is one row of the transport binding matrix.
type BindingInfo struct {
	Status   string
	Endpoint string
	Note     string
}

// Bindings is the single source for the status matrix and the factory.
var Bindings = map[string]BindingInfo{
	"loopback-ipc": {
		Status:   "IMPLEMENTED",
		Endpoint: "tcp://127.0.0.1:<port>",
		Note:     "same-host loopback binding used by L3 interop and the transport bench",
	},
	"unix-socket": {
		Status: "NOT_IMPLEMENTED",
		Note:   "POSIX local API binding; this host is Windows",
	},
	"named-pipe": {
		Status: "NOT_IMPLEMENTED",
		Note:   "Windows local API binding; not implemented in this slice",
	},
	"quic": {Status: "NOT_IMPLEMENTED", Note: "skeleton only"},
	"wss":  {Status: "NOT_IMPLEMENTED", Note: "skeleton only"},
	"tls":  {Status: "NOT_IMPLEMENTED", Note: "no TLS stack is wired in this slice"},
}

// NewServer is the transport abstraction factory. Only loopback-ipc resolves;
// every other binding fails closed with ErrNotImplemented so a caller cannot
// silently believe QUIC/WSS ran.
func NewServer(binding string, opts ServerOptions) (*Server, string, error) {
	if binding == "" {
		binding = "loopback-ipc"
	}
	if binding != "loopback-ipc" {
		return nil, "", fmt.Errorf("%w: %s", ErrNotImplemented, binding)
	}
	return StartServer(opts)
}
