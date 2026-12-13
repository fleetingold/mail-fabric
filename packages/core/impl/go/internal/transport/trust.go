package transport

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"time"
)

const (
	defaultClockSkewSeconds = 300
	defaultMaxTTLSeconds    = 30 * 24 * 60 * 60
	defaultReplayTTLSeconds = 24 * 60 * 60
	defaultReplayCapacity   = 10000

	// MaxEnvelopeBytes and MaxBodyBytes are the frozen admission sizes from
	// protocol §5.7 (default profile). They are checked before parsing/trust/
	// signature work and before any journal/spool write.
	MaxEnvelopeBytes = 262144
	MaxBodyBytes     = 65536
)

var (
	uuidV7Pattern      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	realmPattern       = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
	b64URLPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	fingerprintPattern = regexp.MustCompile(`^SHA256:[0-9a-f]{64}$`)
	timestampPattern   = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)
	noncePattern       = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
)

var validKinds = map[string]struct{}{"session": {}, "device": {}, "legacy": {}}
var validCapabilities = map[string]struct{}{
	"send": {}, "receive": {}, "role.claim": {}, "role.transfer": {}, "import": {},
}

// TrustDefaults are the per-process defaults used when the trust file does not
// override them.
type TrustDefaults struct {
	ClockSkewSeconds int `json:"clock_skew_seconds"`
	MaxTTLSeconds    int `json:"max_ttl_seconds"`
	ReplayTTLSeconds int `json:"replay_ttl_seconds"`
	ReplayCapacity   int `json:"replay_capacity"`
}

// TrustRealm is one pinned peer RIK entry.
type TrustRealm struct {
	RikKeyID       string   `json:"rik_key_id"`
	RikPub         string   `json:"rik_pub"`
	RikFingerprint string   `json:"rik_fingerprint"`
	RevokedKeyIDs  []string `json:"revoked_key_ids"`
	RevokedSakPubs []string `json:"revoked_sak_pubs"`
}

// TrustDocument is the JSON trust file shape.
type TrustDocument struct {
	V        int                   `json:"v"`
	Defaults *TrustDefaults        `json:"defaults"`
	Realms   map[string]TrustRealm `json:"realms"`
}

type realmTrust struct {
	realm          string
	rikKeyID       string
	rikPub         ed25519.PublicKey
	rikFingerprint string
	revokedKeyIDs  map[string]struct{}
	revokedSakPubs map[string]struct{}
}

// TrustStore is the validated, immutable trust configuration.
type TrustStore struct {
	Defaults TrustDefaults
	realms   map[string]*realmTrust
}

// LoadTrustFile reads and validates a trust file. The file is out-of-band test
// configuration; no key store, DPAPI or credential file is read.
func LoadTrustFile(file string) (*TrustStore, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, &Error{Code: "E_PROTO", Message: fmt.Sprintf("cannot read trust file: %v", err)}
	}
	if err := ValidateStrictJSON(data, MaxJSONDepth); err != nil {
		return nil, err
	}
	var document TrustDocument
	if err := json.Unmarshal(data, &document); err != nil {
		return nil, &Error{Code: "E_PROTO", Message: fmt.Sprintf("trust file is not valid JSON: %v", err)}
	}
	return NewTrustStore(document)
}

// NewTrustStore validates a trust document and derives the RIK key bytes.
func NewTrustStore(document TrustDocument) (*TrustStore, error) {
	if document.V != 0 {
		return nil, protoError("trust.v must be 0")
	}
	defaults := TrustDefaults{
		ClockSkewSeconds: defaultClockSkewSeconds,
		MaxTTLSeconds:    defaultMaxTTLSeconds,
		ReplayTTLSeconds: defaultReplayTTLSeconds,
		ReplayCapacity:   defaultReplayCapacity,
	}
	if document.Defaults != nil {
		if document.Defaults.ClockSkewSeconds > 0 {
			defaults.ClockSkewSeconds = document.Defaults.ClockSkewSeconds
		}
		if document.Defaults.MaxTTLSeconds > 0 {
			defaults.MaxTTLSeconds = document.Defaults.MaxTTLSeconds
		}
		if document.Defaults.ReplayTTLSeconds > 0 {
			defaults.ReplayTTLSeconds = document.Defaults.ReplayTTLSeconds
		}
		if document.Defaults.ReplayCapacity > 0 {
			defaults.ReplayCapacity = document.Defaults.ReplayCapacity
		}
	}
	if len(document.Realms) == 0 {
		return nil, protoError("trust.realms must be a non-empty object")
	}
	store := &TrustStore{Defaults: defaults, realms: map[string]*realmTrust{}}
	for realm, entry := range document.Realms {
		if !realmPattern.MatchString(realm) {
			return nil, protoError("invalid trusted realm %q", realm)
		}
		if entry.RikKeyID == "" || entry.RikPub == "" || entry.RikFingerprint == "" {
			return nil, protoError("trust.realms.%s is missing RIK fields", realm)
		}
		publicKey, err := decodeBase64URL(entry.RikPub, ed25519.PublicKeySize)
		if err != nil {
			return nil, protoError("trust.realms.%s.rik_pub: %v", realm, err)
		}
		actual := fingerprintOf(publicKey)
		if entry.RikFingerprint != actual {
			return nil, protoError("trust.realms.%s.rik_fingerprint does not match rik_pub (%s)", realm, actual)
		}
		trusted := &realmTrust{
			realm:          realm,
			rikKeyID:       entry.RikKeyID,
			rikPub:         ed25519.PublicKey(publicKey),
			rikFingerprint: entry.RikFingerprint,
			revokedKeyIDs:  map[string]struct{}{},
			revokedSakPubs: map[string]struct{}{},
		}
		for _, id := range entry.RevokedKeyIDs {
			trusted.revokedKeyIDs[id] = struct{}{}
		}
		for _, pub := range entry.RevokedSakPubs {
			if !b64URLPattern.MatchString(pub) {
				return nil, protoError("trust.realms.%s.revoked_sak_pubs must be base64url", realm)
			}
			trusted.revokedSakPubs[pub] = struct{}{}
		}
		store.realms[realm] = trusted
	}
	return store, nil
}

// Realms returns the sorted trusted realm names (for the ready line).
func (t *TrustStore) Realms() []string {
	names := make([]string, 0, len(t.realms))
	for name := range t.realms {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// RealmAuthority returns the pinned RIK key id for realm. The policy mode switch
// (O10) uses it as the only accepted realm authority actor.
func (t *TrustStore) RealmAuthority(realm string) (string, bool) {
	entry := t.realm(realm)
	if entry == nil || entry.rikKeyID == "" {
		return "", false
	}
	return entry.rikKeyID, true
}

func (t *TrustStore) realm(name string) *realmTrust {
	return t.realms[name]
}

// OptionsFor returns the effective limits for one origin realm.
func (t *TrustStore) OptionsFor(realm string) TrustDefaults {
	return t.Defaults
}

func fingerprintOf(publicKey []byte) string {
	sum := sha256.Sum256(publicKey)
	return "SHA256:" + hex.EncodeToString(sum[:])
}

func decodeBase64URL(text string, expected int) ([]byte, error) {
	if text == "" || !b64URLPattern.MatchString(text) {
		return nil, errors.New("must be unpadded base64url")
	}
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(text)
		if err != nil {
			return nil, errors.New("must be unpadded base64url")
		}
	}
	if expected >= 0 && len(raw) != expected {
		return nil, fmt.Errorf("must decode to %d bytes, got %d", expected, len(raw))
	}
	return raw, nil
}

func parseTrustTimestamp(value, label string) (time.Time, error) {
	if !timestampPattern.MatchString(value) {
		return time.Time{}, protoError("%s must be a UTC timestamp with milliseconds", label)
	}
	parsed, err := time.Parse("2006-01-02T15:04:05.000Z", value)
	if err != nil {
		return time.Time{}, protoError("%s is not a valid UTC timestamp", label)
	}
	return parsed, nil
}

type sakCertSubject struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}

type sakCertSig struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Value string `json:"value"`
}

type sakCert struct {
	V            int            `json:"v"`
	Type         string         `json:"type"`
	Realm        string         `json:"realm"`
	Subject      sakCertSubject `json:"subject"`
	SakPub       string         `json:"sak_pub"`
	Capabilities []string       `json:"capabilities"`
	ValidFrom    string         `json:"valid_from"`
	ValidUntil   string         `json:"valid_until"`
	RikKeyID     string         `json:"rik_key_id"`
	Sig          sakCertSig     `json:"sig"`
}

func hasExactKeys(raw map[string]json.RawMessage, allowed []string) bool {
	if len(raw) != len(allowed) {
		return false
	}
	set := map[string]struct{}{}
	for _, key := range allowed {
		set[key] = struct{}{}
	}
	for key := range raw {
		if _, ok := set[key]; !ok {
			return false
		}
	}
	return true
}

func parseSakCert(certB64 string) (*sakCert, []byte, []byte, error) {
	if certB64 == "" {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sak_cert is required"}
	}
	raw, err := decodeBase64URL(certB64, -1)
	if err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sak_cert: " + err.Error()}
	}
	if err := ValidateStrictJSON(raw, MaxJSONDepth); err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sak_cert is not strict JSON: " + err.Error()}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sak_cert must be a JSON object"}
	}
	if !hasExactKeys(fields, []string{"v", "type", "realm", "subject", "sak_pub", "capabilities", "valid_from", "valid_until", "rik_key_id", "sig"}) {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sak_cert has unknown or missing fields"}
	}
	var cert sakCert
	if err := json.Unmarshal(raw, &cert); err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sak_cert shape is invalid: " + err.Error()}
	}
	var subjectFields map[string]json.RawMessage
	if err := json.Unmarshal(fields["subject"], &subjectFields); err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.subject shape is invalid"}
	}
	if !hasExactKeys(subjectFields, []string{"kind", "id"}) {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.subject has unknown fields"}
	}
	var sigFields map[string]json.RawMessage
	if err := json.Unmarshal(fields["sig"], &sigFields); err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sig shape is invalid"}
	}
	if !hasExactKeys(sigFields, []string{"alg", "key_id", "value"}) {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sig has unknown fields"}
	}
	if cert.V != 0 || cert.Type != "sak-cert" {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sak_cert is not a v0 sak-cert"}
	}
	if !realmPattern.MatchString(cert.Realm) {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.realm is invalid"}
	}
	if _, ok := validKinds[cert.Subject.Kind]; !ok || cert.Subject.ID == "" {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.subject is invalid"}
	}
	sakPub, err := decodeBase64URL(cert.SakPub, ed25519.PublicKeySize)
	if err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sak_pub: " + err.Error()}
	}
	if len(cert.Capabilities) == 0 {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.capabilities must be non-empty"}
	}
	seen := map[string]struct{}{}
	for _, capability := range cert.Capabilities {
		if _, ok := validCapabilities[capability]; !ok {
			return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.capabilities is invalid"}
		}
		if _, duplicate := seen[capability]; duplicate {
			return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.capabilities contains a duplicate"}
		}
		seen[capability] = struct{}{}
	}
	validFrom, err := parseTrustTimestamp(cert.ValidFrom, "cert.valid_from")
	if err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: err.Error()}
	}
	validUntil, err := parseTrustTimestamp(cert.ValidUntil, "cert.valid_until")
	if err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: err.Error()}
	}
	if !validUntil.After(validFrom) {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.valid_until must be after cert.valid_from"}
	}
	if cert.RikKeyID == "" || cert.Sig.Alg != "Ed25519" || cert.Sig.KeyID != cert.RikKeyID {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sig is invalid"}
	}
	certSignature, err := decodeBase64URL(cert.Sig.Value, ed25519.SignatureSize)
	if err != nil {
		return nil, nil, nil, &Error{Code: "E_SIGNATURE", Message: "cert.sig.value: " + err.Error()}
	}
	return &cert, sakPub, certSignature, nil
}

func certBody(cert *sakCert) map[string]any {
	capabilities := make([]any, len(cert.Capabilities))
	for i, capability := range cert.Capabilities {
		capabilities[i] = capability
	}
	return map[string]any{
		"v":            cert.V,
		"type":         cert.Type,
		"realm":        cert.Realm,
		"subject":      map[string]any{"kind": cert.Subject.Kind, "id": cert.Subject.ID},
		"sak_pub":      cert.SakPub,
		"capabilities": capabilities,
		"valid_from":   cert.ValidFrom,
		"valid_until":  cert.ValidUntil,
		"rik_key_id":   cert.RikKeyID,
	}
}

// ValidateEnvelopeChain validates certificate/SAK chain, time window, replay
// identity and the envelope signature. Replay-cache insertion itself happens
// atomically in the journal.
func ValidateEnvelopeChain(envelopeRaw json.RawMessage, trust *TrustStore, now time.Time) Admission {
	// Size admission is first and raw-byte exact: it needs no JSON parse,
	// signature, trust lookup or journal/spool write. Messages report lengths
	// only, never body content.
	if len(envelopeRaw) > MaxEnvelopeBytes {
		return frameReject("E_PROTO", fmt.Sprintf(
			"envelope is %d bytes, limit %d", len(envelopeRaw), MaxEnvelopeBytes))
	}
	envelope, err := DecodeStrictObject(envelopeRaw)
	if err != nil {
		return frameReject("E_PROTO", err.Error())
	}
	if body, ok := envelope["body"].(string); ok && len(body) > MaxBodyBytes {
		return frameReject("E_PROTO", fmt.Sprintf(
			"envelope.body is %d bytes, limit %d", len(body), MaxBodyBytes))
	}
	from, ok := envelope["from"].(map[string]any)
	if !ok {
		return frameReject("E_PROTO", "envelope.from must be an object")
	}
	fromRealm, _ := from["realm"].(string)
	fromID, _ := from["id"].(string)
	fromKeyID, _ := from["key_id"].(string)
	fromKind, _ := from["kind"].(string)
	if !realmPattern.MatchString(fromRealm) {
		return frameReject("E_PROTO", "envelope.from.realm must be a valid realm")
	}
	if fromID == "" {
		return frameReject("E_PROTO", "envelope.from.id is required")
	}
	if fromKeyID == "" {
		return frameReject("E_PROTO", "envelope.from.key_id is required")
	}
	if _, ok := validKinds[fromKind]; !ok {
		return frameReject("E_PROTO", "envelope.from.kind is invalid")
	}
	trusted := trust.realm(fromRealm)
	if trusted == nil {
		return ackReject("E_REALM_UNKNOWN", "realm "+fromRealm+" is not trusted")
	}
	id, _ := envelope["id"].(string)
	if !uuidV7Pattern.MatchString(id) {
		return frameReject("E_PROTO", "envelope.id must be a UUIDv7")
	}
	certRaw, ok := envelope["cert"].(map[string]any)
	if !ok {
		return ackReject("E_SIGNATURE", "envelope.cert is required")
	}
	fingerprint, _ := certRaw["rik_fingerprint"].(string)
	if fingerprint != trusted.rikFingerprint {
		return ackReject("E_SIGNATURE", "cert.rik_fingerprint does not match the pinned RIK")
	}
	certB64, _ := certRaw["sak_cert"].(string)
	cert, sakPub, certSignature, err := parseSakCert(certB64)
	if err != nil {
		var transportErr *Error
		if errors.As(err, &transportErr) {
			return ackReject(transportErr.Code, transportErr.Message)
		}
		return ackReject("E_SIGNATURE", err.Error())
	}
	if equalBytes(sakPub, trusted.rikPub) {
		return ackReject("E_SIGNATURE", "self-signed SAK certificate (sak_pub equals RIK key)")
	}
	if cert.RikKeyID != trusted.rikKeyID || cert.Sig.KeyID != trusted.rikKeyID {
		return ackReject("E_SIGNATURE", "SAK certificate is not signed by the pinned RIK key id")
	}
	certMessage, err := CanonicalizeJSON(certBody(cert))
	if err != nil {
		return ackReject("E_SIGNATURE", "SAK certificate canonicalization failed: "+err.Error())
	}
	if !ed25519.Verify(trusted.rikPub, certMessage, certSignature) {
		return ackReject("E_SIGNATURE", "SAK certificate signature verification failed")
	}
	if _, revoked := trusted.revokedKeyIDs[fromKeyID]; revoked {
		return ackReject("E_KEY_REVOKED", "key "+fromKeyID+" is revoked")
	}
	if _, revoked := trusted.revokedKeyIDs[trusted.rikKeyID]; revoked {
		return ackReject("E_KEY_REVOKED", "RIK key is revoked")
	}
	if _, revoked := trusted.revokedSakPubs[cert.SakPub]; revoked {
		return ackReject("E_KEY_REVOKED", "SAK public key is revoked")
	}
	if cert.Realm != fromRealm || cert.Subject.Kind != fromKind || cert.Subject.ID != fromID {
		return ackReject("E_SIGNATURE", "certificate subject does not match envelope.from")
	}
	if fromKind == "legacy" {
		to, _ := envelope["to"].(map[string]any)
		toRealm, _ := to["realm"].(string)
		headers, _ := envelope["headers"].(map[string]any)
		classification, _ := headers["classification"].(string)
		if fromKeyID != "legacy-import" {
			return ackReject("E_SIGNATURE", "legacy envelopes require key_id legacy-import")
		}
		if toRealm != fromRealm {
			return ackReject("E_POLICY", "legacy envelopes must stay inside one realm")
		}
		if classification != "legacy" {
			return ackReject("E_POLICY", "legacy envelopes require headers.classification=legacy")
		}
		if !contains(cert.Capabilities, "import") {
			return ackReject("E_POLICY", "legacy SAK certificate lacks the import capability")
		}
	} else if !contains(cert.Capabilities, "send") {
		return ackReject("E_POLICY", "SAK certificate lacks the send capability")
	}

	issuedText, _ := envelope["issued_at"].(string)
	expiresText, _ := envelope["expires_at"].(string)
	issuedAt, err := parseTrustTimestamp(issuedText, "envelope.issued_at")
	if err != nil {
		return ackReject("E_PROTO", err.Error())
	}
	expiresAt, err := parseTrustTimestamp(expiresText, "envelope.expires_at")
	if err != nil {
		return ackReject("E_PROTO", err.Error())
	}
	options := trust.OptionsFor(fromRealm)
	if !expiresAt.After(issuedAt) {
		return ackReject("E_PROTO", "envelope.expires_at must be after issued_at")
	}
	if expiresAt.Sub(issuedAt) > time.Duration(options.MaxTTLSeconds)*time.Second {
		return ackReject("E_PROTO", "envelope TTL exceeds the configured maximum")
	}
	skew := time.Duration(options.ClockSkewSeconds) * time.Second
	if absDuration(now.Sub(issuedAt)) > skew {
		return ackReject("E_CLOCK", "envelope issued_at is outside the clock-skew window")
	}
	if !expiresAt.After(now) {
		return ackReject("E_TTL_EXPIRED", "envelope has expired")
	}
	if issuedAt.Before(validFromTime(cert)) || issuedAt.After(validUntilTime(cert)) {
		return ackReject("E_KEY_EXPIRED", "SAK certificate validity does not cover issued_at")
	}
	if now.Before(validFromTime(cert)) || !now.Before(validUntilTime(cert)) {
		return ackReject("E_KEY_EXPIRED", "SAK certificate is not valid now")
	}
	nonce, _ := envelope["nonce"].(string)
	if !noncePattern.MatchString(nonce) {
		return ackReject("E_PROTO", "envelope.nonce must be 22 base64url characters")
	}
	sigRaw, ok := envelope["sig"].(map[string]any)
	if !ok {
		return ackReject("E_SIGNATURE", "envelope.sig is required")
	}
	sigKeyID, _ := sigRaw["key_id"].(string)
	if sigKeyID != fromKeyID {
		return ackReject("E_SIGNATURE", "envelope sig.key_id must equal from.key_id")
	}
	if alg, _ := sigRaw["alg"].(string); alg != "Ed25519" {
		return ackReject("E_SIGNATURE", "envelope sig.alg must be Ed25519")
	}
	sigValue, _ := sigRaw["value"].(string)
	signature, err := decodeBase64URL(sigValue, ed25519.SignatureSize)
	if err != nil {
		return ackReject("E_SIGNATURE", "envelope sig.value: "+err.Error())
	}
	canonical, err := canonicalSignedSet(envelope)
	if err != nil {
		return ackReject("E_SIGNATURE", "envelope canonicalization failed: "+err.Error())
	}
	if !ed25519.Verify(ed25519.PublicKey(sakPub), canonical, signature) {
		return ackReject("E_SIGNATURE", "envelope signature verification failed")
	}
	return Admission{OK: true, MsgID: id, OriginRealm: fromRealm, KeyID: fromKeyID, Nonce: nonce}
}

func validFromTime(cert *sakCert) time.Time {
	parsed, _ := time.Parse("2006-01-02T15:04:05.000Z", cert.ValidFrom)
	return parsed
}

func validUntilTime(cert *sakCert) time.Time {
	parsed, _ := time.Parse("2006-01-02T15:04:05.000Z", cert.ValidUntil)
	return parsed
}

func absDuration(value time.Duration) time.Duration {
	if value < 0 {
		return -value
	}
	return value
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func equalBytes(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// canonicalSignedSet returns JCS bytes of the frozen signed field set.
func canonicalSignedSet(envelope map[string]any) ([]byte, error) {
	signedFields := []string{
		"v", "id", "issued_at", "expires_at", "from", "to", "topic", "body",
		"body_type", "reply_to", "expect", "seq", "nonce", "headers", "ext",
		// policy/1 additive field: authorization material must be
		// signature-covered, or an on-path party could rewrite role/lease/epoch/
		// topic_scope after the sender signed it. Envelopes without `policy`
		// canonicalize unchanged, so frozen mf/0 vectors keep verifying.
		"policy",
	}
	signed := make(map[string]any, len(signedFields))
	for _, field := range signedFields {
		if value, ok := envelope[field]; ok {
			signed[field] = value
		}
	}
	return CanonicalizeJSON(signed)
}
