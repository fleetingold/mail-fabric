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
//
//   tcp://127.0.0.1:<port>       loopback IPC, TLS off
//   tls://127.0.0.1:<port>       raw TLS over loopback TCP
//   ws://127.0.0.1:<port>/mf     WebSocket, TLS off
//   wss://127.0.0.1:<port>/mf    WebSocket over TLS
//   pipe://<name>                Windows named pipe (TLS not layered)
//   unix://<absolute-path>       Unix socket (TLS not layered)
//   quic://127.0.0.1:<port>      QUIC v1 over UDP, TLS 1.3 ALPN mf/0 (always TLS)

const defaultWSPath = "/mf"

var pipeNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,200}$`)

type endpointInfo struct {
	Binding  string
	Kind     string
	Host     string
	Port     int
	Path     string
	Endpoint string
	Secure   bool
	WS       bool
	// QUIC marks a quic:// endpoint. It is always Secure (TLS 1.3 is part of
	// the QUIC handshake), so the TLS layer must not be applied a second time by
	// the generic serveConn/ConnectClientOpts paths.
	QUIC bool
}

func notImplemented(binding, detail string) error {
	return fmt.Errorf("%w: %s %s", ErrNotImplemented, binding, detail)
}

func isTCPKind(kind string) bool {
	return kind == "tcp" || kind == "tls" || kind == "ws" || kind == "wss"
}

func parseEndpoint(endpoint string) (endpointInfo, error) {
	if endpoint == "" {
		return endpointInfo{}, errors.New("transport endpoint is required")
	}
	switch {
	case strings.HasPrefix(endpoint, "tcp://"):
		return parseTCPEndpoint(endpoint, "tcp")
	case strings.HasPrefix(endpoint, "tls://"):
		return parseTCPEndpoint(endpoint, "tls")
	case strings.HasPrefix(endpoint, "ws://"):
		return parseWSEndpoint(endpoint, "ws")
	case strings.HasPrefix(endpoint, "wss://"):
		return parseWSEndpoint(endpoint, "wss")
	case strings.HasPrefix(endpoint, "pipe://"):
		return parsePipeEndpoint(endpoint)
	case strings.HasPrefix(endpoint, "unix://"):
		return parseUnixEndpoint(endpoint)
	case strings.HasPrefix(endpoint, "quic://"):
		return parseQUICEndpoint(endpoint)
	default:
		return endpointInfo{}, fmt.Errorf(
			"unsupported endpoint scheme in %s; expected tcp://, tls://, ws://, wss://, quic://, pipe:// or unix://",
			endpoint,
		)
	}
}

func parseHostPort(endpoint, kind string) (endpointInfo, error) {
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
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return endpointInfo{}, fmt.Errorf("invalid %s endpoint; expected %s://127.0.0.1:<port>", kind, kind)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 0 || port > 65535 {
		return endpointInfo{}, errors.New("invalid TCP port")
	}
	info := endpointInfo{
		Kind:     kind,
		Host:     "127.0.0.1",
		Port:     port,
		Secure:   kind == "tls",
		Endpoint: fmt.Sprintf("%s://127.0.0.1:%d", kind, port),
	}
	if kind == "tls" {
		info.Binding = "loopback-tls"
	} else {
		info.Binding = "loopback-ipc"
	}
	return info, nil
}

func parseTCPEndpoint(endpoint, kind string) (endpointInfo, error) {
	return parseHostPort(endpoint, kind)
}

// parseQUICEndpoint enforces the same loopback-only grammar as the TCP
// bindings: quic://127.0.0.1:<port>, no userinfo, query, fragment or path.
func parseQUICEndpoint(endpoint string) (endpointInfo, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return endpointInfo{}, fmt.Errorf("invalid endpoint: %s", endpoint)
	}
	if parsed.Hostname() != "127.0.0.1" {
		return endpointInfo{}, errors.New("QUIC binding must be 127.0.0.1 (refusing wildcard/public bind)")
	}
	if parsed.Port() == "" {
		return endpointInfo{}, errors.New("QUIC endpoint must carry a port")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return endpointInfo{}, errors.New("invalid quic endpoint; expected quic://127.0.0.1:<port>")
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 0 || port > 65535 {
		return endpointInfo{}, errors.New("invalid QUIC port")
	}
	return endpointInfo{
		Binding:  "quic",
		Kind:     "quic",
		Host:     "127.0.0.1",
		Port:     port,
		Endpoint: fmt.Sprintf("quic://127.0.0.1:%d", port),
		Secure:   true,
		QUIC:     true,
	}, nil
}

func parseWSEndpoint(endpoint, kind string) (endpointInfo, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return endpointInfo{}, fmt.Errorf("invalid endpoint: %s", endpoint)
	}
	if parsed.Hostname() != "127.0.0.1" {
		return endpointInfo{}, errors.New("WebSocket binding must be 127.0.0.1 (refusing wildcard/public bind)")
	}
	if parsed.Port() == "" {
		return endpointInfo{}, errors.New("WebSocket endpoint must carry a port")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return endpointInfo{}, fmt.Errorf("invalid %s endpoint; expected %s://127.0.0.1:<port>/mf", kind, kind)
	}
	requestPath := parsed.Path
	if requestPath == "" {
		requestPath = defaultWSPath
	}
	if requestPath != defaultWSPath {
		return endpointInfo{}, fmt.Errorf("%s endpoint path must be %s, got %s", kind, defaultWSPath, requestPath)
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 0 || port > 65535 {
		return endpointInfo{}, errors.New("invalid TCP port")
	}
	return endpointInfo{
		Binding:  kind,
		Kind:     kind,
		Host:     "127.0.0.1",
		Port:     port,
		Path:     requestPath,
		Secure:   kind == "wss",
		WS:       true,
		Endpoint: fmt.Sprintf("%s://127.0.0.1:%d%s", kind, port, requestPath),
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

func canonicalEndpoint(info endpointInfo, port int) string {
	switch info.Kind {
	case "tcp", "tls":
		return fmt.Sprintf("%s://127.0.0.1:%d", info.Kind, port)
	case "ws", "wss":
		return fmt.Sprintf("%s://127.0.0.1:%d%s", info.Kind, port, info.Path)
	default:
		return info.Endpoint
	}
}

// openListener resolves a TCP/pipe/unix endpoint into a real listener and its
// canonical endpoint. TLS and WebSocket are layered on the TCP connection by the
// server accept loop. QUIC is opened by listenQUIC in StartServer because the
// UDP listener and the TLS 1.3 config are part of the same QUIC stack.
func openListener(endpoint string) (net.Listener, string, endpointInfo, error) {
	info, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, "", endpointInfo{}, err
	}
	switch info.Kind {
	case "tcp", "tls", "ws", "wss":
		listener, err := net.Listen("tcp", net.JoinHostPort(info.Host, strconv.Itoa(info.Port)))
		if err != nil {
			return nil, "", endpointInfo{}, err
		}
		addr, ok := listener.Addr().(*net.TCPAddr)
		if !ok || addr.IP == nil || !addr.IP.IsLoopback() {
			_ = listener.Close()
			return nil, "", endpointInfo{}, errors.New("listener is not loopback")
		}
		return listener, canonicalEndpoint(info, addr.Port), info, nil
	case "unix":
		if err := prepareUnixSocketPath(info.Path); err != nil {
			return nil, "", endpointInfo{}, err
		}
		listener, err := net.Listen("unix", info.Path)
		if err != nil {
			return nil, "", endpointInfo{}, err
		}
		return listener, info.Endpoint, info, nil
	case "pipe":
		listener, err := listenNamedPipe(info.Path)
		if err != nil {
			return nil, "", endpointInfo{}, err
		}
		return listener, info.Endpoint, info, nil
	default:
		return nil, "", endpointInfo{}, fmt.Errorf("unsupported endpoint kind %q", info.Kind)
	}
}

// dialEndpoint connects to the raw transport for an endpoint. TLS and WebSocket
// wrapping happens in ConnectClientOpts so the negotiated TLS state can be
// reported.
func dialEndpoint(endpoint string, timeout time.Duration) (net.Conn, endpointInfo, error) {
	info, err := parseEndpoint(endpoint)
	if err != nil {
		return nil, endpointInfo{}, err
	}
	switch info.Kind {
	case "tcp", "tls", "ws", "wss":
		if info.Port == 0 {
			return nil, endpointInfo{}, errors.New("connect endpoint must use a nonzero port")
		}
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(info.Host, strconv.Itoa(info.Port)), timeout)
		return conn, info, err
	case "unix":
		conn, err := net.DialTimeout("unix", info.Path, timeout)
		return conn, info, err
	case "pipe":
		conn, err := dialNamedPipe(info.Path, timeout)
		return conn, info, err
	default:
		return nil, endpointInfo{}, fmt.Errorf("unsupported endpoint kind %q", info.Kind)
	}
}

// UpgradeTLSEndpoint is the CLI-facing form of --tls: tcp:// becomes tls://,
// ws:// becomes wss://, and quic:// stays quic:// (TLS 1.3 is intrinsic).
func UpgradeTLSEndpoint(endpoint string) (string, error) {
	return applyTLSFlag(endpoint, true)
}

// applyTLSFlag upgrades tcp:// to tls:// and ws:// to wss://. quic:// is always
// TLS 1.3, so --tls is a no-op there. TLS over a named pipe or Unix socket is
// not defined; refuse instead of pretending.
func applyTLSFlag(endpoint string, enabled bool) (string, error) {
	if !enabled {
		return endpoint, nil
	}
	switch {
	case strings.HasPrefix(endpoint, "tls://"), strings.HasPrefix(endpoint, "wss://"), strings.HasPrefix(endpoint, "quic://"):
		return endpoint, nil
	case strings.HasPrefix(endpoint, "tcp://"):
		return "tls://" + strings.TrimPrefix(endpoint, "tcp://"), nil
	case strings.HasPrefix(endpoint, "ws://"):
		return "wss://" + strings.TrimPrefix(endpoint, "ws://"), nil
	default:
		scheme := endpoint
		if index := strings.Index(endpoint, "://"); index >= 0 {
			scheme = endpoint[:index]
		}
		return "", tlsSchemeError(scheme)
	}
}
