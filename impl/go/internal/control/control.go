package control

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"time"

	"mailfabric.local/impl-go/internal/boundary"
	"mailfabric.local/impl-go/internal/manifest"
)

type request struct {
	ID      json.RawMessage `json:"id"`
	Op      string          `json:"op"`
	Payload json.RawMessage `json:"payload"`
}

type controlError struct {
	Code      string `json:"code"`
	Num       int    `json:"num"`
	Message   string `json:"message"`
	Retryable bool   `json:"retryable"`
}

type response struct {
	ID     json.RawMessage `json:"id"`
	OK     bool            `json:"ok"`
	Result any             `json:"result,omitempty"`
	Error  *controlError   `json:"error,omitempty"`
}

type errorMeta struct {
	num       int
	retryable bool
}

var errorTable = map[string]errorMeta{
	"E_PROTO":       {1000, false},
	"E_UNSUPPORTED": {1002, false},
	"E_TOO_LARGE":   {1003, false},
	"E_POLICY":      {3000, false},
	"E_INTERNAL":    {5000, true},
}

func write(enc *json.Encoder, id json.RawMessage, ok bool, result any, code string, message string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	resp := response{ID: id, OK: ok}
	if ok {
		resp.Result = result
	} else {
		meta := errorTable[code]
		if meta.num == 0 {
			meta = errorTable["E_INTERNAL"]
		}
		resp.Error = &controlError{Code: code, Num: meta.num, Message: message, Retryable: meta.retryable}
	}
	_ = enc.Encode(resp)
}


func Run() int {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)

	for scanner.Scan() {
		line := scanner.Text()
		if len(line) > 1024*1024 {
			write(enc, nil, false, nil, "E_TOO_LARGE", "control line exceeds 1 MiB")
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		var req request
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			write(enc, nil, false, nil, "E_PROTO", "invalid JSON")
			continue
		}
		if req.ID == nil {
			req.ID = json.RawMessage("null")
		}
		switch req.Op {
		case "manifest":
			write(enc, req.ID, true, manifest.Get(), "", "")
		case "hello":
			write(enc, req.ID, true, map[string]any{
				"protocol":     "mf/0",
				"impl":         "go",
				"capabilities": []string{},
				"realm":        nil,
				"time":         time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			}, "", "")
		case "conformance.info":
			write(enc, req.ID, true, map[string]any{
				"scenarios": []string{
					"control.manifest",
					"control.hello",
					"control.info",
					"control.unknown-op",
					"control.malformed-json",
					"control.boundary.*",
					"control.shutdown",
				},
				"pending": []string{"L2-behavior", "L3-interop", "L4-chaos"},
			}, "", "")
		case "boundary.check":
			var payload struct {
				Config json.RawMessage `json:"config"`
			}
			if err := json.Unmarshal(req.Payload, &payload); err != nil {
				write(enc, req.ID, false, nil, "E_PROTO", "boundary.check requires payload.config")
				continue
			}
			var cfg boundary.Config
			if err := json.Unmarshal(payload.Config, &cfg); err != nil {
				write(enc, req.ID, false, nil, "E_PROTO", "invalid boundary config: "+err.Error())
				continue
			}
			result, err := boundary.CheckConfig(cfg)
			if err != nil {
				write(enc, req.ID, false, nil, "E_PROTO", err.Error())
				continue
			}
			write(enc, req.ID, true, result, "", "")
		case "shutdown":
			write(enc, req.ID, true, map[string]any{"ok": true}, "", "")
			return 0
		default:
			write(enc, req.ID, false, nil, "E_UNSUPPORTED", "unsupported operation: "+req.Op)
		}
	}
	if err := scanner.Err(); err != nil {
		write(enc, nil, false, nil, "E_TOO_LARGE", "stdin read failed: "+err.Error())
		return 2
	}
	return 0
}


