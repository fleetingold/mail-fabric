package transport

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// The transport endpoint grammar is documented in docs/transport-v0.md. It is a
// P2 profile concern, not a change to the frozen mf/1.0.0 wire.

var pipeNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}$`)

type endpointInfo struct {
	Binding  string
	Kind     string
	Host     string
	Port     int
	Path     string
	Endpoint string
}

func notImplemented(binding, detail string) error {
	return fmt.Errorf("%w: %s %s", ErrNotImplemented, binding, detail)
}

func parseEndpoint(endpoint string) (endpointInfo, error) {
	if endpoint == "" {
		return endpointInfo{}, errors.New("transport endpoint is required")
	}
	switch {
	case strings.HasPrefix(endpoint, "tcp://"):
		return parseTCPEndpoint(endpoint)
	case strings.HasPrefix(endpoint, "pipe://"):
		return parsePipeEndpoint(endpoint)
	case strings.HasPrefix(endpoint, "unix://"):
		return parseUnixEndpoint(endpoint)
	case strings.HasPrefix(endpoint, "quic://"):
		return endpointInfo{}, notImplemented("quic", "has no QUIC stack in this slice")
	case strings.HasPrefix(endpoint, "wss://"):
		return endpointInfo{}, notImplemented("wss", "has no WebSocket/TLS stack in this slice")
	case strings.HasPrefix(endpoint, "tls://"):
		return endpointInfo{}, notImplemented("tls", "has no TLS stack in this slice")
	default:
		return endpointInfo{}, fmt.Errorf("unsupported endpoint scheme in %s; expected tcp://, pipe:// or unix://", endpoint)
	}
}

func parseTCPEndpoint(endpoint string) (endpointInfo, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return endpointInfo{}, fmt.Errorf("invalid endpoint: %s", endpoint)
	}
	if parsed.Hostname() != "127.0.0.1" {
		return endpointInfo{}, errors.New("TCP binding must be 127.0.0.1 (refusing wildcard/public bind)")
	}
	if parsed.Port() == "" {
		return endpointInfo{}, errors.New("TCP endpoint must carry a port")
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 0 || port > 65535 {
		return endpointInfo{}, errors.New("invalid TCP port")
	}
	return endpointInfo{
		Binding: "loopback-ipc",
		Kind:    "tcp",
		Host:    "127.0.0.1",
		Port:    port,
	}, nil
}

func parsePipeEndpoint(endpoint string) (endpointInfo, error) {
	name := strings.TrimPrefix(endpoint, "pipe://")
	name = strings.ReplaceAll(name, `\`, "/")
	for _, prefix := range []string{"//./pipe/", "/./pipe/", "./pipe/"} {
		if strings.HasPrefix(strings.ToLower(name), prefix) {
			name = name[len(prefix):]
			break
		}
	}
	if !pipeNamePattern.MatchString(name) {
		return endpointInfo{}, errors.New("named pipe name must match [A-Za-z0-9._-]{1,200}")
	}
	if runtime.GOOS != "windows" {
		return endpointInfo{}, notImplemented("named-pipe", "is a Windows-only binding")
	}
	return endpointInfo{
		Binding:  "named-pipe",
		Kind:     "pipe",
		Path:     name,
		Endpoint: "pipe://" + name,
	}, nil
}

func parseUnixEndpoint(endpoint string) (endpointInfo, error) {
	raw := strings.TrimPrefix(endpoint, "unix://")
	if raw == "" {
		return endpointInfo{}, errors.New("unix endpoint requires a path, e.g. unix:///tmp/mf.sock")
	}
	if strings.ContainsRune(raw, 0) {
		return endpointInfo{}, errors.New("unix socket path contains a NUL byte")
	}
	native := filepath.FromSlash(raw)
	if !filepath.IsAbs(native) {
		return endpointInfo{}, errors.New("unix socket path must be absolute")
	}
	return endpointInfo{
		Binding:  "unix-socket",
		Kind:     "unix",
		Path:     native,
		Endpoint: "unix://" + filepath.ToSlash(native),
	}, nil
}

func prepareUnixSocketPath(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("unix socket path exists and is not a socket: %s", path)
	}
	return os.Remove(path)
}

// openListener resolves an endpoint into a real listener and its canonical
// endpoint. Only tcp://, pipe:// and unix:// resolve; skeleton schemes fail
// closed with ErrNotImplemented.
func openListener(endpoint string) (net.Listener, string, error) {
	info, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, "", err
	}
	switch info.Kind {
	case "tcp":
		listener, err := net.Listen("tcp", net.JoinHostPort(info.Host, strconv.Itoa(info.Port)))
		if err != nil {
			return nil, "", err
		}
		addr, ok := listener.Addr().(*net.TCPAddr)
		if !ok || addr.IP == nil || !addr.IP.IsLoopback() {
			_ = listener.Close()
			return nil, "", errors.New("listener is not loopback")
		}
		return listener, fmt.Sprintf("tcp://127.0.0.1:%d", addr.Port), nil
	case "unix":
		if err := prepareUnixSocketPath(info.Path); err != nil {
			return nil, "", err
		}
		listener, err := net.Listen("unix", info.Path)
		if err != nil {
			return nil, "", err
		}
		return listener, info.Endpoint, nil
	case "pipe":
		listener, err := listenNamedPipe(info.Path)
		if err != nil {
			return nil, "", err
		}
		return listener, info.Endpoint, nil
	default:
		return nil, "", fmt.Errorf("unsupported endpoint kind %q", info.Kind)
	}
}

// dialEndpoint connects to a tcp://, pipe:// or unix:// endpoint.
func dialEndpoint(endpoint string, timeout time.Duration) (net.Conn, error) {
	info, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	switch info.Kind {
	case "tcp":
		if info.Port == 0 {
			return nil, errors.New("connect endpoint must use a nonzero port")
		}
		return net.DialTimeout("tcp", net.JoinHostPort(info.Host, strconv.Itoa(info.Port)), timeout)
	case "unix":
		return net.DialTimeout("unix", info.Path, timeout)
	case "pipe":
		return dialNamedPipe(info.Path, timeout)
	default:
		return nil, fmt.Errorf("unsupported endpoint kind %q", info.Kind)
	}
}
