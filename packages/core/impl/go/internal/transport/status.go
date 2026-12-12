package transport

import "runtime"

// Status returns the platform-aware binding matrix. Only bindings this build can
// actually open are IMPLEMENTED; every unimplemented binding is explicit, so no
// bench number can imply it was run.
func Status() map[string]any {
	matrix := bindingMatrix()
	bindings := make(map[string]any, len(matrix))
	for name, info := range matrix {
		entry := map[string]any{
			"status":   info.Status,
			"skeleton": info.Skeleton,
			"tls":      info.TLS,
			"note":     info.Note,
		}
		if info.Endpoint == "" {
			entry["endpoint"] = nil
		} else {
			entry["endpoint"] = info.Endpoint
		}
		bindings[name] = entry
	}
	return map[string]any{
		"protocol": "mf/0",
		"impl":     "go",
		"platform": runtime.GOOS,
		"tls": map[string]any{
			"status":           "IMPLEMENTED",
			"provider":         "crypto/tls",
			"min_version":      tlsVersionName(minTLSVersion),
			"client_auth":      "none (server certificate only)",
			"client_trust":     "pinned CA file (--tls-ca); system trust store is not used",
			"server_auth":      "certificate + private key files (--tls-cert/--tls-key)",
			"hostname_check":   "IP SAN 127.0.0.1 or explicit --tls-server-name",
			"quic_min_version": "TLSv1.3",
			"quic_alpn":        "mf/0",
		},
		"bindings": bindings,
		"note": "P2 transport slice: loopback IPC, raw TLS, WebSocket (ws/wss), QUIC (quic-go), " +
			"Windows named pipe and unix socket; control channel remains test-only",
	}
}

// L2Info is the legacy probe shape consumed by the L2 harness.
func L2Info() map[string]any {
	matrix := bindingMatrix()
	state := func(name string) string {
		if matrix[name].Status == "IMPLEMENTED" {
			return "IMPLEMENTED"
		}
		return "NOT_IMPLEMENTED"
	}
	return map[string]any{
		"local_ipc":   "IMPLEMENTED",
		"quic":        state("quic"),
		"wss":         state("wss"),
		"binding":     "loopback-ipc",
		"unix_socket": state("unix-socket"),
		"named_pipe":  state("named-pipe"),
		"ws":          state("ws"),
		"tls":         state("loopback-tls"),
		"note": "P2/WSS transport slice: loopback IPC, raw TLS, WebSocket (ws/wss), QUIC (quic-go), " +
			"platform-local socket/named pipe",
	}
}
