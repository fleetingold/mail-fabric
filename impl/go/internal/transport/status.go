package transport

import "runtime"

// Status returns the platform-aware binding matrix. Only bindings this build can
// actually open are IMPLEMENTED; QUIC/WSS/TLS are marked as skeletons and every
// unimplemented binding is explicit, so no bench number can imply it was run.
func Status() map[string]any {
	matrix := bindingMatrix()
	bindings := make(map[string]any, len(matrix))
	for name, info := range matrix {
		entry := map[string]any{
			"status":   info.Status,
			"skeleton": info.Skeleton,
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
		"bindings": bindings,
		"note": "P2 transport slice: loopback IPC, Windows named pipe and unix socket; " +
			"QUIC/WSS/TLS are NOT_IMPLEMENTED skeletons; control channel remains test-only",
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
		"quic":        "NOT_IMPLEMENTED",
		"wss":         "NOT_IMPLEMENTED",
		"binding":     "loopback-ipc",
		"unix_socket": state("unix-socket"),
		"named_pipe":  state("named-pipe"),
		"tls":         "NOT_IMPLEMENTED",
		"note":        "P2 transport slice: loopback IPC plus platform-local socket/named pipe; QUIC/WSS/TLS NOT_IMPLEMENTED",
	}
}
