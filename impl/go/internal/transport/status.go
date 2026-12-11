package transport

// Status returns the binding matrix. Only loopback TCP is real; every other
// binding is explicit NOT_IMPLEMENTED so no number can imply it was measured.
func Status() map[string]any {
	bindings := make(map[string]any, len(Bindings))
	for name, info := range Bindings {
		entry := map[string]any{
			"status": info.Status,
			"note":   info.Note,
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
		"bindings": bindings,
		"note":     "P2 transport slice: loopback IPC only; control channel remains test-only",
	}
}

// L2Info is the legacy probe shape consumed by the L2 harness.
func L2Info() map[string]any {
	return map[string]any{
		"local_ipc":   "IMPLEMENTED",
		"quic":        "NOT_IMPLEMENTED",
		"wss":         "NOT_IMPLEMENTED",
		"binding":     "loopback-ipc",
		"unix_socket": "NOT_IMPLEMENTED",
		"named_pipe":  "NOT_IMPLEMENTED",
		"tls":         "NOT_IMPLEMENTED",
		"note":        "P2 transport slice: loopback IPC only; control channel remains test-only",
	}
}
