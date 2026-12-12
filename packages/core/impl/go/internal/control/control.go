package control

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"mailfabric.local/impl-go/internal/boundary"
	"mailfabric.local/impl-go/internal/l2"
	"mailfabric.local/impl-go/internal/manifest"
	"mailfabric.local/impl-go/internal/policy"
	"mailfabric.local/impl-go/internal/transport"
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

// writeL2 reports one L2 operation outcome. L2 failures carry a control error
// code (E_PROTO or E_INTERNAL); anything unexpected falls back to E_INTERNAL.
func writeL2(enc *json.Encoder, id json.RawMessage, result any, err error) {
	if err == nil {
		write(enc, id, true, result, "", "")
		return
	}
	code := "E_INTERNAL"
	message := err.Error()
	var l2Error *l2.Error
	if errors.As(err, &l2Error) {
		if l2Error.Code != "" {
			code = l2Error.Code
		}
		message = l2Error.Message
	}
	write(enc, id, false, nil, code, message)
}

// writePolicy reports one l2.policy.* outcome. Policy denials are structured
// results, so only malformed payloads become control errors (E_PROTO).
func writePolicy(enc *json.Encoder, id json.RawMessage, result any, err error) {
	if err == nil {
		write(enc, id, true, result, "", "")
		return
	}
	var input *policy.InputError
	if errors.As(err, &input) {
		write(enc, id, false, nil, input.Code, input.Message)
		return
	}
	write(enc, id, false, nil, "E_INTERNAL", err.Error())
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
				"capabilities": []string{"policy/1"},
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
				"pending": []string{"L2-full", "L3-quic-wss", "L4-chaos"},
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
		case "l2.envelope.verify":
			result, err := l2.VerifyEnvelope(req.Payload)
			writeL2(enc, req.ID, result, err)
		case "l2.dedup.check":
			result, err := l2.CheckDedup(req.Payload)
			writeL2(enc, req.ID, result, err)
		case "l2.spool.append":
			result, err := l2.AppendSpool(req.Payload)
			writeL2(enc, req.ID, result, err)
		case "l2.spool.list":
			result, err := l2.ListSpool(req.Payload)
			writeL2(enc, req.ID, result, err)
		case "l2.transport.info":
			write(enc, req.ID, true, transport.L2Info(), "", "")
		case "l2.policy.info":
			write(enc, req.ID, true, policy.Info(), "", "")
		case "l2.policy.evaluate":
			result, err := policy.Evaluate(req.Payload)
			writePolicy(enc, req.ID, result, err)
		case "l3.transport.status":
			write(enc, req.ID, true, transport.Status(), "", "")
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
