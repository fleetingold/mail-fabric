//go:build !windows

package transport

import (
	"errors"
	"net"
	"time"
)

var errNamedPipeUnsupported = errors.New("NOT_IMPLEMENTED: named-pipe is a Windows-only binding")

func listenNamedPipe(string) (net.Listener, error) { return nil, errNamedPipeUnsupported }

func dialNamedPipe(string, time.Duration) (net.Conn, error) { return nil, errNamedPipeUnsupported }
