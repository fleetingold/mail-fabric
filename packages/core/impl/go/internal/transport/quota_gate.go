// Transport quota gate: applies the local quota/rate-limit policy
// (internal/quota) to the transport direction.
//
// It is shared by the three seams so they use one extraction and one store:
//   - accept path (server.go): after signature/trust admission and before the
//     journal append, so a rate-limited envelope is neither persisted nor
//     delivered;
//   - one-shot send (cmd/mf-broker transport-send): after hello, before the
//     envelope is written to the wire;
//   - outbox deliver (outbox.go): the same gate instance, before each wire
//     write, so a retry cannot bypass the local limit.
//
// Dimensions are extracted from the admitted envelope and the negotiated hello:
//
//	peer      from.id on receive, to.id on send
//	realm     from.realm on receive, to.realm on send (hello.realm fallback)
//	role      to.id when to.kind=="role", else envelope.policy.role
//	topic     envelope.topic
//	principal envelope issuer: from.id
//
// A value that is not a valid quota identifier is skipped (the envelope was
// already admitted; a bad identity is not turned into a quota rejection).
//
// Fail-closed: in enforce mode the local quota store (quota.json /
// quota-config.json) is required; missing/corrupt state or a live lock is
// E_UNAVAILABLE, never "allow". Rate exhaustion is E_RATE_LIMIT with
// retry_after_ms. Mode `off` is inert. No wire change: the decision travels in
// the existing §9 error frame (retryable + retry_after_ms) or the sender's local
// result JSON.
package transport

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"

	mfquota "mailfabric.local/impl-go/internal/quota"
)

const (
	QuotaModeOff     = "off"
	QuotaModeEnforce = "enforce"
)

var quotaValuePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,255}$`)

// QuotaGateOptions configures one local quota gate.
type QuotaGateOptions struct {
	Mode          string
	StateDir      string
	Realm         string
	LockTimeoutMS int64
	LockStaleMS   int64
	Now           func() time.Time
}

// QuotaGate applies the local quota policy to one transport direction.
type QuotaGate struct {
	mode          string
	stateDir      string
	realm         string
	lockTimeoutMS int64
	lockStaleMS   int64
	now           func() time.Time
}

// NewQuotaGate validates the options. Mode off is always valid; mode enforce
// requires a state directory.
func NewQuotaGate(opts QuotaGateOptions) (*QuotaGate, error) {
	mode := opts.Mode
	if mode == "" {
		mode = QuotaModeOff
	}
	if mode != QuotaModeOff && mode != QuotaModeEnforce {
		return nil, errors.New("quota mode must be off or enforce")
	}
	if mode == QuotaModeEnforce && opts.StateDir == "" {
		return nil, errors.New("quota mode enforce requires a quota state directory")
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &QuotaGate{
		mode:          mode,
		stateDir:      opts.StateDir,
		realm:         opts.Realm,
		lockTimeoutMS: opts.LockTimeoutMS,
		lockStaleMS:   opts.LockStaleMS,
		now:           now,
	}, nil
}

// Mode returns the configured quota mode.
func (g *QuotaGate) Mode() string {
	if g == nil {
		return QuotaModeOff
	}
	return g.mode
}

// StateDir returns the quota store directory (empty in mode off).
func (g *QuotaGate) StateDir() string {
	if g == nil {
		return ""
	}
	return g.stateDir
}

type quotaEnvelopeView struct {
	From struct {
		Realm string `json:"realm"`
		ID    string `json:"id"`
	} `json:"from"`
	To struct {
		Realm string `json:"realm"`
		Kind  string `json:"kind"`
		ID    string `json:"id"`
	} `json:"to"`
	Topic  string `json:"topic"`
	Policy struct {
		Role string `json:"role"`
	} `json:"policy"`
}

// extractQuotaRequest builds the dimension map for one admitted envelope. Only
// values that satisfy the quota identifier grammar are included.
func extractQuotaRequest(envelope json.RawMessage, direction, helloRealm string) map[string]string {
	var view quotaEnvelopeView
	_ = json.Unmarshal(envelope, &view)
	request := map[string]string{}
	add := func(dimension, value string) {
		if quotaValuePattern.MatchString(value) {
			request[dimension] = value
		}
	}
	remoteID, remoteRealm := view.From.ID, view.From.Realm
	if direction == "send" {
		remoteID, remoteRealm = view.To.ID, view.To.Realm
	}
	add("peer", remoteID)
	if remoteRealm == "" {
		remoteRealm = helloRealm
	}
	add("realm", remoteRealm)
	if view.To.Kind == "role" {
		add("role", view.To.ID)
	} else {
		add("role", view.Policy.Role)
	}
	add("topic", view.Topic)
	add("principal", view.From.ID)
	return request
}

func quotaRequestFromMap(values map[string]string) mfquota.Request {
	return mfquota.Request{
		Peer:      values["peer"],
		Realm:     values["realm"],
		Role:      values["role"],
		Topic:     values["topic"],
		Principal: values["principal"],
	}
}

func quotaRetryAfter(detail map[string]any) int64 {
	if detail == nil {
		return 0
	}
	switch value := detail["retry_after_ms"].(type) {
	case int:
		return int64(value)
	case int64:
		return value
	case float64:
		return int64(value)
	default:
		return 0
	}
}

func quotaAllowed(reason string) map[string]any {
	return map[string]any{
		"allowed":        true,
		"decision":       "allow",
		"code":           nil,
		"reason":         reason,
		"retryable":      false,
		"retry_after_ms": int64(0),
	}
}

// Evaluate runs one quota check for an admitted envelope. direction is
// "receive" (accept path) or "send" (send/outbox seams); helloRealm is the
// negotiated peer realm when known. It never panics and never returns
// "allowed" for an unavailable store.
func (g *QuotaGate) Evaluate(envelope json.RawMessage, direction, helloRealm string) map[string]any {
	if g == nil || g.mode == QuotaModeOff {
		return quotaAllowed("quota_off")
	}
	request := extractQuotaRequest(envelope, direction, helloRealm)
	values := quotaRequestFromMap(request)
	decision := quotaAllowed("allow")
	decision["request"] = request
	if request["peer"] == "" && request["realm"] == "" && request["role"] == "" &&
		request["topic"] == "" && request["principal"] == "" {
		decision["reason"] = "no_dimensions"
		return decision
	}
	payload, quotaErr := mfquota.Check(g.stateDir, values, mfquota.Options{
		Now:           g.now().UTC().Format("2006-01-02T15:04:05.000Z"),
		LockTimeoutMS: g.lockTimeoutMS,
		LockStaleMS:   g.lockStaleMS,
	})
	if quotaErr != nil {
		code := "E_UNAVAILABLE"
		if quotaErr.Code == "E_POLICY" {
			code = "E_POLICY"
		}
		retryAfter := quotaRetryAfter(quotaErr.Detail)
		if retryAfter <= 0 && code == "E_UNAVAILABLE" {
			retryAfter = 1000
		}
		return map[string]any{
			"allowed":        false,
			"decision":       "reject",
			"code":           code,
			"reason":         quotaErr.Reason,
			"retryable":      code == "E_UNAVAILABLE",
			"retry_after_ms": retryAfter,
			"message":        quotaErr.Message,
			"request":        request,
		}
	}
	if payload["allowed"] == true {
		decision["counted"] = payload["counted"]
		decision["now"] = payload["now"]
		return decision
	}
	return map[string]any{
		"allowed":           false,
		"decision":          "reject",
		"code":              "E_RATE_LIMIT",
		"reason":            payload["reason"],
		"retryable":         true,
		"retry_after_ms":    payload["retry_after_ms"],
		"dimension":         payload["dimension"],
		"rule_id":           payload["rule_id"],
		"denied_dimensions": payload["denied_dimensions"],
		"request":           request,
		"now":               payload["now"],
	}
}

// quotaRetryAfterPointer exposes the decision's retry_after_ms for the §9 error
// frame. A decision without a retry hint returns nil (the field stays null).
func quotaRetryAfterPointer(decision map[string]any) *int64 {
	switch value := decision["retry_after_ms"].(type) {
	case int64:
		return &value
	case int:
		converted := int64(value)
		return &converted
	case float64:
		converted := int64(value)
		return &converted
	}
	return nil
}

// quotaDecisionMessage is the stable English short phrase for the error frame.
func quotaDecisionMessage(decision map[string]any) string {
	reason, _ := decision["reason"].(string)
	if reason == "" {
		reason = "quota"
	}
	switch decision["code"] {
	case "E_RATE_LIMIT":
		return "rate limited: " + reason
	case "E_UNAVAILABLE":
		return "quota unavailable: " + reason
	case "E_POLICY":
		return "quota config invalid: " + reason
	}
	return "quota rejected: " + reason
}
