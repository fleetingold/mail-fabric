// Package transport is the P2 transport slice: frame codec, hello/version
// handshake, envelope admission, ack/error frames and a durable dedup+spool
// journal. It is not a frozen-spec change and not a production transport. The
// bindings this build can open (loopback TCP, raw TLS, WebSocket ws/wss, QUIC,
// Windows named pipe, Unix socket) and the platform-aware NOT_IMPLEMENTED rows
// are reported by status.go; no binding is claimed without a working path.
package transport

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// MaxFrameBytes is the frozen frame bound from protocol §4.1.
const MaxFrameBytes = 1024 * 1024

// Error is a transport-frame error with a frozen error code.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

func protoError(format string, args ...any) error {
	return &Error{Code: "E_PROTO", Message: fmt.Sprintf(format, args...)}
}

func tooLargeError(format string, args ...any) error {
	return &Error{Code: "E_TOO_LARGE", Message: fmt.Sprintf(format, args...)}
}

// WriteFrame writes one 4-byte big-endian length header plus compact JSON.
func WriteFrame(w io.Writer, value any) error {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("encode frame: %w", err)
	}
	body := bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))
	if len(body) == 0 {
		return protoError("frame payload is empty")
	}
	if len(body) > MaxFrameBytes {
		return tooLargeError("frame payload is %d bytes, limit %d", len(body), MaxFrameBytes)
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(body)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err := w.Write(body)
	return err
}

// ReadFrame reads one frame and returns its raw JSON body. A zero or oversized
// length, invalid JSON, or a non-object body is a transport Error.
func ReadFrame(r io.Reader) (json.RawMessage, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[:])
	if length == 0 {
		return nil, protoError("frame length 0 is invalid")
	}
	if length > MaxFrameBytes {
		return nil, tooLargeError("frame length %d exceeds %d", length, MaxFrameBytes)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	if !json.Valid(body) {
		return nil, protoError("frame body is not valid UTF-8 JSON")
	}
	if err := ValidateStrictJSON(body, MaxJSONDepth); err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil || fields == nil {
		return nil, protoError("frame body must be one JSON object")
	}
	return json.RawMessage(body), nil
}

// FrameEnvelope extracts the envelope bytes and stream id from an envelope frame.
func FrameEnvelope(raw json.RawMessage) (json.RawMessage, int, error) {
	var frame struct {
		Type     string          `json:"type"`
		V        int             `json:"v"`
		StreamID int             `json:"stream_id"`
		Envelope json.RawMessage `json:"envelope"`
	}
	if err := json.Unmarshal(raw, &frame); err != nil {
		return nil, 0, protoError("frame must be a JSON object")
	}
	if frame.Type != "envelope" {
		return nil, 0, &Error{Code: "E_UNSUPPORTED", Message: "unsupported frame type: " + frame.Type}
	}
	if len(frame.Envelope) == 0 {
		return nil, 0, protoError("envelope frame is missing envelope")
	}
	return frame.Envelope, frame.StreamID, nil
}

// FrameType returns the frame type without validating the rest.
func FrameType(raw json.RawMessage) string {
	var frame struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(raw, &frame); err != nil {
		return ""
	}
	return frame.Type
}

// IsClosedError reports whether err is an ordinary peer disconnect.
func IsClosedError(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}
