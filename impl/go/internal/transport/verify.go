package transport

import (
	"encoding/json"
	"errors"
	"regexp"

	"mailfabric.local/impl-go/internal/l2"
)

var (
	uuidV7Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	realmPattern  = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
)

// Admission is the result of checking one envelope frame.
// Kind "frame" means the caller must send an error frame (no usable ack);
// Kind "ack" means the envelope id is usable and the caller must send a
// rejected ack with Code.
type Admission struct {
	OK          bool
	Kind        string
	Code        string
	Message     string
	MsgID       string
	OriginRealm string
}

func frameReject(code, message string) Admission {
	return Admission{Kind: "frame", Code: code, Message: message}
}

func ackReject(code, message string) Admission {
	return Admission{Kind: "ack", Code: code, Message: message}
}

// Admit verifies the frozen envelope signature. Timestamps, certificate/SAK
// chain and policy are deliberately out of scope for this transport slice.
func Admit(envelopeRaw json.RawMessage, publicKeyB64 string) Admission {
	var meta struct {
		V    int    `json:"v"`
		ID   string `json:"id"`
		From struct {
			Realm string `json:"realm"`
			ID    string `json:"id"`
			Kind  string `json:"kind"`
		} `json:"from"`
	}
	if err := json.Unmarshal(envelopeRaw, &meta); err != nil {
		return frameReject("E_PROTO", "envelope must be a JSON object")
	}
	if !uuidV7Pattern.MatchString(meta.ID) {
		return frameReject("E_PROTO", "envelope.id must be a UUIDv7")
	}
	if meta.V != 0 {
		rejection := ackReject("E_VERSION", "unsupported envelope version")
		rejection.MsgID = meta.ID
		rejection.OriginRealm = meta.From.Realm
		return rejection
	}
	if !realmPattern.MatchString(meta.From.Realm) {
		return frameReject("E_PROTO", "envelope.from.realm must be a valid realm")
	}
	if meta.From.ID == "" {
		return frameReject("E_PROTO", "envelope.from.id is required")
	}

	payload, err := json.Marshal(map[string]any{
		"envelope":   json.RawMessage(envelopeRaw),
		"public_key": publicKeyB64,
	})
	if err != nil {
		return frameReject("E_INTERNAL", "cannot build verify payload")
	}
	result, err := l2.VerifyEnvelope(payload)
	if err != nil {
		var l2Error *l2.Error
		if errors.As(err, &l2Error) && l2Error.Code == "E_PROTO" {
			return frameReject("E_PROTO", l2Error.Message)
		}
		return frameReject("E_INTERNAL", err.Error())
	}
	fields, ok := result.(map[string]any)
	if !ok {
		return frameReject("E_INTERNAL", "unexpected verify result")
	}
	if fields["valid"] == true {
		return Admission{OK: true, MsgID: meta.ID, OriginRealm: meta.From.Realm}
	}
	code := "E_SIGNATURE"
	if value, ok := fields["code"].(string); ok && value != "" {
		code = value
	}
	message, _ := fields["message"].(string)
	if message == "" {
		message = "signature verification failed"
	}
	rejection := ackReject(code, message)
	rejection.MsgID = meta.ID
	rejection.OriginRealm = meta.From.Realm
	return rejection
}

// ValidRealm reports whether a configured realm satisfies protocol §3.
func ValidRealm(realm string) bool {
	return realmPattern.MatchString(realm)
}
