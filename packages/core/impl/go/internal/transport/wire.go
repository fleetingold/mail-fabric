package transport

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// Error metadata is the subset of spec/errors.v0.json that this slice can emit.
var errorTable = map[string]struct {
	Num       int
	Retryable bool
}{
	"E_PROTO":           {1000, false},
	"E_VERSION":         {1001, false},
	"E_UNSUPPORTED":     {1002, false},
	"E_TOO_LARGE":       {1003, false},
	"E_REALM_UNKNOWN":   {2001, false},
	"E_SIGNATURE":       {2004, false},
	"E_KEY_EXPIRED":     {2005, false},
	"E_KEY_REVOKED":     {2006, false},
	"E_REPLAY":          {2007, false},
	"E_CLOCK":           {2008, false},
	"E_POLICY":          {3000, false},
	"E_RATE_LIMIT":      {3002, true},
	"E_TTL_EXPIRED":     {3003, false},
	"E_DELIVERY_FAILED": {4002, false},
	"E_INTERNAL":        {5000, true},
	"E_UNAVAILABLE":     {5001, true},
	"E_SHUTDOWN":        {5002, true},
}

// RetryableErrorCode reports whether the frozen error table classifies a code
// as automatically retryable.
func RetryableErrorCode(code string) bool {
	meta, ok := errorTable[code]
	return ok && meta.Retryable
}

func timestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func newUUIDv7() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	ms := uint64(time.Now().UnixMilli())
	b[0] = byte(ms >> 40)
	b[1] = byte(ms >> 32)
	b[2] = byte(ms >> 24)
	b[3] = byte(ms >> 16)
	b[4] = byte(ms >> 8)
	b[5] = byte(ms)
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func newConnectionID() string {
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	sum := sha256.Sum256(nonce[:])
	return "sha256:" + hex.EncodeToString(sum[:])
}

type ackBy struct {
	Realm  string `json:"realm"`
	Broker string `json:"broker"`
}

// AckFrame builds the frozen §6 ack frame. code may be "" (null on the wire).
func AckFrame(envelopeID, state, code, realm, broker string, streamID int) map[string]any {
	now := time.Now().UTC()
	at := timestamp(now)
	var wireCode any
	if code != "" {
		wireCode = code
	}
	return map[string]any{
		"type":      "ack",
		"v":         0,
		"id":        "ack-" + newUUIDv7(),
		"ts":        at,
		"stream_id": streamID,
		"payload": map[string]any{
			"ack_for": envelopeID,
			"state":   state,
			"code":    wireCode,
			"detail":  nil,
			"at":      at,
			"by":      ackBy{Realm: realm, Broker: broker},
		},
	}
}

// AckFrameDetail is AckFrame with the optional §6 detail object (control-plane
// metadata only; never the body or key material).
func AckFrameDetail(envelopeID, state, code, realm, broker string, streamID int, detail map[string]any) map[string]any {
	frame := AckFrame(envelopeID, state, code, realm, broker, streamID)
	if payload, ok := frame["payload"].(map[string]any); ok {
		if detail == nil {
			payload["detail"] = nil
		} else {
			payload["detail"] = detail
		}
	}
	return frame
}

// ErrorFrame builds the frozen §9 error frame with the table's num/retryable.
func ErrorFrame(code, message, connectionID string) map[string]any {
	return ErrorFrameRetryAfter(code, message, connectionID, nil)
}

// ErrorFrameRetryAfter builds an §9 error frame with an explicit
// retry_after_ms. §9 only allows the field for retryable errors, so a
// non-retryable code or a nil/negative hint still emits null.
func ErrorFrameRetryAfter(code, message, connectionID string, retryAfterMS *int64) map[string]any {
	meta, ok := errorTable[code]
	if !ok {
		code = "E_INTERNAL"
		meta = errorTable[code]
	}
	var retryAfter any
	if meta.Retryable && retryAfterMS != nil && *retryAfterMS >= 0 {
		retryAfter = *retryAfterMS
	}
	return map[string]any{
		"type": "error",
		"v":    0,
		"ts":   timestamp(time.Now()),
		"payload": map[string]any{
			"code":           code,
			"num":            meta.Num,
			"message":        message,
			"retryable":      meta.Retryable,
			"retry_after_ms": retryAfter,
			"detail":         nil,
			"connection_id":  connectionID,
		},
	}
}
