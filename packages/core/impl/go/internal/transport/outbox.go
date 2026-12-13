package transport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"

	mfpolicy "mailfabric.local/impl-go/internal/policy"
)

// OutboxDir is the per-envelope sender state directory.
const OutboxDir = "outbox"

var outboxDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

var terminalOK = map[string]struct{}{"accepted": {}, "duplicate": {}}
var terminalFail = map[string]struct{}{"rejected": {}, "timeout": {}, "expired": {}, "failed": {}}

var legalOutboxTransitions = map[string]map[string]struct{}{
	"pending":   {"sending": {}, "expired": {}, "timeout": {}, "failed": {}},
	"sending":   {"pending": {}, "accepted": {}, "duplicate": {}, "rejected": {}, "expired": {}, "timeout": {}, "failed": {}},
	"accepted":  {},
	"duplicate": {},
	"rejected":  {},
	"timeout":   {},
	"expired":   {},
	"failed":    {},
}

// OutboxErrorInfo is the redacted last error kept in an outbox record.
type OutboxErrorInfo struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// OutboxRecord is the durable per-envelope state document.
type OutboxRecord struct {
	V              int              `json:"v"`
	Type           string           `json:"type"`
	EnvelopeID     string           `json:"envelope_id"`
	EnvelopeSHA256 string           `json:"envelope_sha256"`
	State          string           `json:"state"`
	Attempts       int              `json:"attempts"`
	CreatedAt      string           `json:"created_at"`
	UpdatedAt      string           `json:"updated_at"`
	DeadlineAt     string           `json:"deadline_at"`
	NextAttemptAt  *string          `json:"next_attempt_at"`
	LastAttemptAt  *string          `json:"last_attempt_at"`
	LastAckID      *string          `json:"last_ack_id"`
	LastAckState   *string          `json:"last_ack_state"`
	LastAckCode    *string          `json:"last_ack_code"`
	LastError      *OutboxErrorInfo `json:"last_error"`
	Envelope       json.RawMessage  `json:"envelope"`
}

// Outbox is one envelope-id-keyed state directory.
type Outbox struct {
	stateDir string
	dir      string
}

// NewOutbox creates an outbox rooted at stateDir.
func NewOutbox(stateDir string) (*Outbox, error) {
	if stateDir == "" {
		return nil, &Error{Code: "E_PROTO", Message: "outbox state directory is required"}
	}
	return &Outbox{stateDir: stateDir, dir: filepath.Join(stateDir, OutboxDir)}, nil
}

func (o *Outbox) fileFor(envelopeID string) (string, error) {
	if !uuidV7Pattern.MatchString(envelopeID) {
		return "", &Error{Code: "E_PROTO", Message: "invalid envelope id"}
	}
	return filepath.Join(o.dir, envelopeID+".json"), nil
}

func nowISO(now time.Time) string {
	return now.UTC().Format("2006-01-02T15:04:05.000Z")
}

func parseOutboxTimestamp(value, label string) (time.Time, error) {
	if !timestampPattern.MatchString(value) {
		return time.Time{}, &Error{Code: "E_PROTO", Message: label + " must be a UTC timestamp with milliseconds"}
	}
	parsed, err := time.Parse("2006-01-02T15:04:05.000Z", value)
	if err != nil {
		return time.Time{}, &Error{Code: "E_PROTO", Message: label + " is not a valid UTC timestamp"}
	}
	return parsed, nil
}

func canonicalEnvelopeBytes(envelope json.RawMessage) ([]byte, error) {
	if err := ValidateStrictJSON(envelope, MaxJSONDepth); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(envelope))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, protoError("envelope is not valid JSON")
	}
	return CanonicalizeJSON(value)
}

func envelopeDigest(envelope json.RawMessage) (string, error) {
	canonical, err := canonicalEnvelopeBytes(envelope)
	if err != nil {
		return "", &Error{Code: "E_PROTO", Message: "envelope cannot be canonicalized: " + err.Error()}
	}
	sum := sha256.Sum256(canonical)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func validateOutboxEnvelope(envelope json.RawMessage) error {
	var meta struct {
		ID        string `json:"id"`
		ExpiresAt string `json:"expires_at"`
		From      struct {
			Realm string `json:"realm"`
			ID    string `json:"id"`
		} `json:"from"`
	}
	if err := json.Unmarshal(envelope, &meta); err != nil || meta.ID == "" || meta.From.Realm == "" || meta.From.ID == "" {
		return &Error{Code: "E_PROTO", Message: "envelope.id/from/expires_at is required"}
	}
	if !uuidV7Pattern.MatchString(meta.ID) {
		return &Error{Code: "E_PROTO", Message: "envelope.id must be a UUIDv7"}
	}
	if _, err := parseOutboxTimestamp(meta.ExpiresAt, "envelope.expires_at"); err != nil {
		return err
	}
	return nil
}

func (o *Outbox) validateRecord(record *OutboxRecord) error {
	if record.V != 0 || record.Type != "outbox" {
		return &Error{Code: "E_INTERNAL", Message: "unsupported outbox record"}
	}
	if !uuidV7Pattern.MatchString(record.EnvelopeID) {
		return &Error{Code: "E_INTERNAL", Message: "outbox record has an invalid envelope_id"}
	}
	if _, ok := legalOutboxTransitions[record.State]; !ok {
		return &Error{Code: "E_INTERNAL", Message: "outbox record has an invalid state"}
	}
	if record.Attempts < 0 {
		return &Error{Code: "E_INTERNAL", Message: "outbox record has an invalid attempts count"}
	}
	if err := validateOutboxEnvelope(record.Envelope); err != nil {
		return err
	}
	var envelopeMeta struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(record.Envelope, &envelopeMeta); err != nil || envelopeMeta.ID != record.EnvelopeID {
		return &Error{Code: "E_INTERNAL", Message: "outbox record envelope_id does not match envelope.id"}
	}
	if !outboxDigestPattern.MatchString(record.EnvelopeSHA256) {
		return &Error{Code: "E_INTERNAL", Message: "outbox record has an invalid envelope digest"}
	}
	digest, err := envelopeDigest(record.Envelope)
	if err != nil || digest != record.EnvelopeSHA256 {
		return &Error{Code: "E_INTERNAL", Message: "outbox record envelope digest does not match its content"}
	}
	if _, err := parseOutboxTimestamp(record.CreatedAt, "outbox.created_at"); err != nil {
		return err
	}
	if _, err := parseOutboxTimestamp(record.UpdatedAt, "outbox.updated_at"); err != nil {
		return err
	}
	if _, err := parseOutboxTimestamp(record.DeadlineAt, "outbox.deadline_at"); err != nil {
		return err
	}
	return nil
}

func (o *Outbox) loadFile(file string) (*OutboxRecord, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if err := ValidateStrictJSON(data, MaxJSONDepth); err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "outbox record is corrupt: " + err.Error()}
	}
	var record OutboxRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "outbox record is corrupt: " + err.Error()}
	}
	if err := o.validateRecord(&record); err != nil {
		return nil, err
	}
	return &record, nil
}

// Load returns one record or nil when it does not exist.
func (o *Outbox) Load(envelopeID string) (*OutboxRecord, error) {
	file, err := o.fileFor(envelopeID)
	if err != nil {
		return nil, err
	}
	record, err := o.loadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return record, err
}

// List returns records sorted by creation time.
func (o *Outbox) List() ([]*OutboxRecord, error) {
	if err := os.MkdirAll(o.dir, 0o700); err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot create outbox directory: " + err.Error()}
	}
	entries, err := os.ReadDir(o.dir)
	if err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot list outbox: " + err.Error()}
	}
	records := make([]*OutboxRecord, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".json" {
			continue
		}
		id := entry.Name()[:len(entry.Name())-len(".json")]
		if !uuidV7Pattern.MatchString(id) {
			continue
		}
		record, err := o.Load(id)
		if err != nil {
			return nil, err
		}
		if record != nil {
			records = append(records, record)
		}
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].CreatedAt < records[j].CreatedAt
	})
	return records, nil
}

func (o *Outbox) save(record *OutboxRecord, now time.Time) (*OutboxRecord, error) {
	record.UpdatedAt = nowISO(now)
	if err := o.validateRecord(record); err != nil {
		return nil, err
	}
	file, err := o.fileFor(record.EnvelopeID)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot create outbox directory: " + err.Error()}
	}
	data, err := json.Marshal(record)
	if err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot encode outbox record: " + err.Error()}
	}
	data = append(data, '\n')
	tmp := file + fmt.Sprintf(".%d.tmp", os.Getpid())
	handle, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot open outbox tmp file: " + err.Error()}
	}
	writeErr := writeAll(handle, data)
	if writeErr == nil {
		writeErr = handle.Sync()
	}
	if closeErr := handle.Close(); writeErr == nil && closeErr != nil {
		writeErr = closeErr
	}
	if writeErr != nil {
		_ = os.Remove(tmp)
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot write outbox record: " + writeErr.Error()}
	}
	if err := os.Rename(tmp, file); err != nil {
		_ = os.Remove(tmp)
		return nil, &Error{Code: "E_INTERNAL", Message: "cannot rename outbox record: " + err.Error()}
	}
	syncDir(filepath.Dir(file))
	return record, nil
}

func writeAll(file *os.File, data []byte) error {
	for len(data) > 0 {
		written, err := file.Write(data)
		if err != nil {
			return err
		}
		data = data[written:]
	}
	return nil
}

func (o *Outbox) transition(record *OutboxRecord, state string, now time.Time, mutate func(*OutboxRecord)) (*OutboxRecord, error) {
	allowed, ok := legalOutboxTransitions[record.State]
	if !ok {
		return nil, &Error{Code: "E_INTERNAL", Message: "outbox record has an invalid state"}
	}
	if _, ok := allowed[state]; !ok {
		return nil, &Error{Code: "E_PROTO", Message: fmt.Sprintf("illegal outbox transition %s -> %s", record.State, state)}
	}
	next := *record
	next.State = state
	if mutate != nil {
		mutate(&next)
	}
	return o.save(&next, now)
}

// Prepare creates or returns the durable outbox record for an envelope.
func (o *Outbox) Prepare(envelope json.RawMessage, now time.Time, retryWindow time.Duration) (*OutboxRecord, error) {
	if err := validateOutboxEnvelope(envelope); err != nil {
		return nil, err
	}
	var meta struct {
		ID        string `json:"id"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.Unmarshal(envelope, &meta); err != nil {
		return nil, &Error{Code: "E_PROTO", Message: "envelope is invalid"}
	}
	existing, err := o.Load(meta.ID)
	if err != nil {
		return nil, err
	}
	digest, err := envelopeDigest(envelope)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		if existing.EnvelopeSHA256 != digest {
			return nil, &Error{Code: "E_PROTO", Message: "envelope id was reused with different content"}
		}
		return existing, nil
	}
	expiresAt, err := parseOutboxTimestamp(meta.ExpiresAt, "envelope.expires_at")
	if err != nil {
		return nil, err
	}
	deadline := now.Add(retryWindow)
	if expiresAt.Add(-time.Millisecond).Before(deadline) {
		deadline = expiresAt.Add(-time.Millisecond)
	}
	if !deadline.After(now) {
		return nil, &Error{Code: "E_TTL_EXPIRED", Message: "envelope is already expired"}
	}
	created := nowISO(now)
	next := nowISO(now)
	record := &OutboxRecord{
		V:              0,
		Type:           "outbox",
		EnvelopeID:     meta.ID,
		EnvelopeSHA256: digest,
		State:          "pending",
		Attempts:       0,
		CreatedAt:      created,
		UpdatedAt:      created,
		DeadlineAt:     nowISO(deadline),
		NextAttemptAt:  &next,
		Envelope:       envelope,
	}
	return o.save(record, now)
}

func isTerminal(state string) bool {
	_, ok := terminalOK[state]
	if ok {
		return true
	}
	_, ok = terminalFail[state]
	return ok
}

func isTerminalOK(state string) bool {
	_, ok := terminalOK[state]
	return ok
}

// DeliverOptions configures one delivery run.
type DeliverOptions struct {
	Endpoint    string
	Timeout     time.Duration
	MaxAttempts int
	RetryWindow time.Duration
	Backoff     []time.Duration
	Now         func() time.Time
	Sleep       func(time.Duration)
	Connect     func(endpoint string, timeout time.Duration) (*Client, error)
	// PolicyGate, when non-nil and not in `off`, is applied after the target's
	// hello and before the envelope is written (R4 send door).
	PolicyGate *mfpolicy.Gate
	// QuotaGate is the shared local quota gate used by the accept path and the
	// one-shot send. It runs after hello and before the wire write, so a retry
	// cannot bypass the local limit and a denied envelope is never lost: the
	// record stays pending with the quota error for a retryable decision.
	QuotaGate *QuotaGate
}

func (o *DeliverOptions) defaults() {
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Second
	}
	if o.MaxAttempts <= 0 {
		o.MaxAttempts = 8
	}
	if o.RetryWindow <= 0 {
		o.RetryWindow = time.Hour
	}
	if len(o.Backoff) == 0 {
		o.Backoff = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 15 * time.Second, time.Minute}
	}
	if o.Now == nil {
		o.Now = func() time.Time { return time.Now().UTC() }
	}
	if o.Sleep == nil {
		o.Sleep = time.Sleep
	}
	if o.Connect == nil {
		o.Connect = func(endpoint string, timeout time.Duration) (*Client, error) {
			return ConnectClient(endpoint, 0, 0, timeout)
		}
	}
}

type classifiedAck struct {
	state string
	code  string
	ackID string
}

func classifyAck(frame map[string]any, envelopeID string) (classifiedAck, error) {
	if frame == nil || frame["type"] != "ack" {
		return classifiedAck{}, protoError("response is not an ack frame")
	}
	payload, ok := frame["payload"].(map[string]any)
	if !ok {
		return classifiedAck{}, protoError("ack.payload must be an object")
	}
	ackFor, _ := payload["ack_for"].(string)
	if ackFor != envelopeID {
		return classifiedAck{}, protoError("ack_for does not match envelope.id")
	}
	state, _ := payload["state"].(string)
	if state != "accepted" && state != "duplicate" && state != "rejected" {
		return classifiedAck{}, protoError("unknown ack.state")
	}
	code, hasCode := payload["code"].(string)
	if state == "accepted" || state == "duplicate" {
		if hasCode && code != "" {
			return classifiedAck{}, protoError("accepted/duplicate ack must carry code=null")
		}
		return classifiedAck{state: state, ackID: stringField(frame, "id")}, nil
	}
	if !hasCode || code == "" {
		return classifiedAck{}, protoError("rejected ack must carry a non-null code")
	}
	return classifiedAck{state: state, code: code, ackID: stringField(frame, "id")}, nil
}

func stringField(value map[string]any, field string) string {
	result, _ := value[field].(string)
	return result
}

func classifyDeliveryError(err error) (code string, message string, retryable bool) {
	var transportErr *Error
	if errors.As(err, &transportErr) {
		return transportErr.Code, transportErr.Message, RetryableErrorCode(transportErr.Code) || transportErr.Code == "E_INTERNAL"
	}
	return "E_INTERNAL", err.Error(), true
}

// Deliver drives the outbox state machine for one envelope. It reuses the
// stored envelope bytes on every attempt, so resends are idempotent by id.
func Deliver(outbox *Outbox, envelope json.RawMessage, options DeliverOptions) (*OutboxRecord, error) {
	options.defaults()
	if options.Endpoint == "" {
		return nil, &Error{Code: "E_PROTO", Message: "deliver requires an endpoint"}
	}
	record, err := outbox.Prepare(envelope, options.Now(), options.RetryWindow)
	if err != nil {
		return nil, err
	}
	if isTerminal(record.State) {
		return record, nil
	}
	if record.State == "sending" {
		record, err = outbox.transition(record, "pending", options.Now(), nil)
		if err != nil {
			return nil, err
		}
	}
	for attempt := 0; attempt < options.MaxAttempts; attempt++ {
		at := options.Now()
		deadline, err := parseOutboxTimestamp(record.DeadlineAt, "outbox.deadline_at")
		if err != nil {
			return nil, err
		}
		if !deadline.After(at) {
			return outbox.transition(record, "timeout", at, func(next *OutboxRecord) {
				next.LastError = &OutboxErrorInfo{Code: "E_TTL_EXPIRED", Message: "outbox retry deadline elapsed"}
			})
		}
		var envelopeMeta struct {
			ExpiresAt string `json:"expires_at"`
		}
		_ = json.Unmarshal(record.Envelope, &envelopeMeta)
		expiresAt, err := parseOutboxTimestamp(envelopeMeta.ExpiresAt, "envelope.expires_at")
		if err != nil {
			return nil, err
		}
		if !expiresAt.After(at) {
			return outbox.transition(record, "expired", at, func(next *OutboxRecord) {
				next.LastError = &OutboxErrorInfo{Code: "E_TTL_EXPIRED", Message: "envelope TTL elapsed"}
			})
		}
		record, err = outbox.transition(record, "sending", at, func(next *OutboxRecord) {
			next.Attempts++
			lastAttempt := nowISO(at)
			next.LastAttemptAt = &lastAttempt
			next.NextAttemptAt = nil
		})
		if err != nil {
			return nil, err
		}

		ack, sendErr := func() (map[string]any, error) {
			client, err := options.Connect(options.Endpoint, options.Timeout)
			if err != nil {
				return nil, err
			}
			defer client.Close()
			// R4 send door: the target's capabilities are only known after its
			// hello, so the check runs locally between hello and the envelope. A
			// v0-only target is refused here instead of being handed a policy
			// envelope it would silently ignore.
			if options.PolicyGate != nil && options.PolicyGate.Mode() != "off" {
				decision, err := options.PolicyGate.EvaluateRaw(record.Envelope, "send", client.HelloCapabilities())
				if err != nil {
					return nil, &Error{Code: "E_INTERNAL", Message: "policy evaluation failed: " + err.Error()}
				}
				if decision["allowed"] != true {
					return nil, policyDenial(decision)
				}
			}
			if options.QuotaGate != nil && options.QuotaGate.Mode() != QuotaModeOff {
				decision := options.QuotaGate.Evaluate(record.Envelope, "send", clientHelloRealm(client))
				if decision["allowed"] != true {
					return nil, quotaDenial(decision)
				}
			}
			return client.SendEnvelope(record.Envelope)
		}()
		if sendErr != nil {
			var quotaDenied *quotaDeniedError
			if errors.As(sendErr, &quotaDenied) {
				if !quotaDenied.Retryable {
					return outbox.transition(record, "rejected", options.Now(), func(next *OutboxRecord) {
						next.LastAckState = stringPtr("rejected")
						next.LastAckCode = stringPtr(quotaDenied.Code)
						next.LastError = &OutboxErrorInfo{Code: quotaDenied.Code, Message: quotaDenied.Message}
					})
				}
				// Not silently dropped: stay retryable with the quota decision.
				record, err = outbox.transition(record, "pending", options.Now(), func(next *OutboxRecord) {
					next.LastAckState = nil
					next.LastAckCode = nil
					next.LastError = &OutboxErrorInfo{Code: quotaDenied.Code, Message: quotaDenied.Message}
					next.NextAttemptAt = nil
				})
				if err != nil {
					return nil, err
				}
				if attempt+1 < options.MaxAttempts {
					wait := options.Backoff[len(options.Backoff)-1]
					if attempt < len(options.Backoff) {
						wait = options.Backoff[attempt]
					}
					if quotaDenied.RetryAfterMS > 0 {
						wait = time.Duration(quotaDenied.RetryAfterMS) * time.Millisecond
					}
					options.Sleep(wait)
				}
				continue
			}
			var denied *policyDeniedError
			if errors.As(sendErr, &denied) {
				return outbox.transition(record, "rejected", options.Now(), func(next *OutboxRecord) {
					next.LastAckState = stringPtr("rejected")
					next.LastAckCode = stringPtr(denied.Code)
					next.LastError = &OutboxErrorInfo{Code: denied.Code, Message: denied.Message}
				})
			}
			code, message, retryable := classifyDeliveryError(sendErr)
			if !retryable {
				return outbox.transition(record, "rejected", options.Now(), func(next *OutboxRecord) {
					next.LastAckState = stringPtr("rejected")
					next.LastAckCode = stringPtr(code)
					next.LastError = &OutboxErrorInfo{Code: code, Message: message}
				})
			}
			record, err = outbox.transition(record, "pending", options.Now(), func(next *OutboxRecord) {
				next.LastError = &OutboxErrorInfo{Code: code, Message: message}
				next.NextAttemptAt = nil
			})
			if err != nil {
				return nil, err
			}
			if attempt+1 < options.MaxAttempts {
				backoff := options.Backoff[len(options.Backoff)-1]
				if attempt < len(options.Backoff) {
					backoff = options.Backoff[attempt]
				}
				options.Sleep(backoff)
			}
			continue
		}
		classified, ackErr := classifyAck(ack, record.EnvelopeID)
		if ackErr != nil {
			record, err = outbox.transition(record, "pending", options.Now(), func(next *OutboxRecord) {
				next.LastError = &OutboxErrorInfo{Code: "E_INTERNAL", Message: ackErr.Error()}
			})
			if err != nil {
				return nil, err
			}
			continue
		}
		if classified.state == "accepted" || classified.state == "duplicate" {
			return outbox.transition(record, classified.state, options.Now(), func(next *OutboxRecord) {
				next.LastAckID = stringPtr(classified.ackID)
				next.LastAckState = stringPtr(classified.state)
				next.LastAckCode = nil
				next.LastError = nil
			})
		}
		return outbox.transition(record, "rejected", options.Now(), func(next *OutboxRecord) {
			next.LastAckID = stringPtr(classified.ackID)
			next.LastAckState = stringPtr("rejected")
			next.LastAckCode = stringPtr(classified.code)
			next.LastError = &OutboxErrorInfo{Code: classified.code, Message: "ack rejected: " + classified.code}
		})
	}
	return record, nil
}

// policyDeniedError marks a locally enforced send denial: it is terminal and is
// never retried through the transport backoff loop.
type policyDeniedError struct {
	Code    string
	Reason  string
	Message string
}

func (e *policyDeniedError) Error() string { return e.Message }

func policyDenial(decision map[string]any) *policyDeniedError {
	code, _ := decision["code"].(string)
	if code == "" {
		code = "E_POLICY"
	}
	reason := "policy"
	if detail, ok := decision["detail"].(map[string]any); ok {
		if text, ok := detail["reason"].(string); ok && text != "" {
			reason = text
		}
	}
	return &policyDeniedError{Code: code, Reason: reason, Message: "policy denied at send: " + reason}
}

// clientHelloRealm reads the target realm from the negotiated hello.
func clientHelloRealm(client *Client) string {
	if client == nil || client.Hello == nil {
		return ""
	}
	realm, _ := client.Hello["realm"].(string)
	return realm
}

// quotaDeniedError marks a local quota decision on the send path. Retryable
// decisions keep the outbox record pending; a non-retryable one is terminal.
type quotaDeniedError struct {
	Code         string
	Reason       string
	Message      string
	Retryable    bool
	RetryAfterMS int64
}

func (e *quotaDeniedError) Error() string { return e.Message }

func quotaDenial(decision map[string]any) *quotaDeniedError {
	code, _ := decision["code"].(string)
	if code == "" {
		code = "E_UNAVAILABLE"
	}
	reason, _ := decision["reason"].(string)
	if reason == "" {
		reason = "quota"
	}
	retryable, _ := decision["retryable"].(bool)
	message := "quota denied at send: " + reason
	var retryAfter int64
	if pointer := quotaRetryAfterPointer(decision); pointer != nil {
		retryAfter = *pointer
		message += " (retry_after_ms=" + strconv.FormatInt(retryAfter, 10) + ")"
	}
	return &quotaDeniedError{Code: code, Reason: reason, Message: message, Retryable: retryable, RetryAfterMS: retryAfter}
}

func stringPtr(value string) *string {
	return &value
}

// Summarize returns the stable CLI view of an outbox record.
func Summarize(record *OutboxRecord) map[string]any {
	return map[string]any{
		"envelope_id":    record.EnvelopeID,
		"state":          record.State,
		"attempts":       record.Attempts,
		"terminal":       isTerminal(record.State),
		"success":        isTerminalOK(record.State),
		"last_ack_state": record.LastAckState,
		"last_ack_code":  record.LastAckCode,
		"last_error":     record.LastError,
		"deadline_at":    record.DeadlineAt,
		"created_at":     record.CreatedAt,
		"updated_at":     record.UpdatedAt,
	}
}
