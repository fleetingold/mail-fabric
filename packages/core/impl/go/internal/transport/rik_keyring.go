package transport

// RIK rotation records and the per-realm rotation keyring (Go receiver side).
//
// Mirrors node/src/rik/keyring.mjs: the trust file pins the root RIK, a
// dual-signed `mf-rik-rotation/1` record proves old->new continuity, and
// `mf-rik-keyring/1` chains those records. A retired key stays acceptable only
// inside the overlap window of the rotation that retired it. This slice does
// not rewrite the trust file and does not hold a private key.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"regexp"
	"time"
)

const (
	// KeyringFormat and RotationFormat are the M1.3 sidecar/document formats.
	KeyringFormat  = "mf-rik-keyring/1"
	RotationFormat = "mf-rik-rotation/1"
	// KeyringFile is the default sidecar name inside a state/announce directory.
	KeyringFile = "rik-keyring.json"

	minRotationOverlap = time.Hour
	maxRotationOverlap = 30 * 24 * time.Hour
	maxRotations       = 1024
)

var rotationTimestampRE = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$`)

var rikKeyringKeys = []string{"format", "v", "realms", "updated_at"}
var rikKeyringRealmKeys = []string{"root_key_id", "active_key_id", "keys", "rotations"}
var rikKeyringEntryKeys = []string{"rik_pub", "rik_fingerprint"}
var rikRotationKeys = []string{
	"format", "v", "realm",
	"old_key_id", "old_pub", "old_fingerprint",
	"new_key_id", "new_pub", "new_fingerprint",
	"rotated_at", "overlap_until", "sig_old", "sig_new",
}
var rikRotationBodyKeys = rikRotationKeys[:11]

type rikRotation struct {
	Realm          string
	OldKeyID       string
	OldPub         string
	OldFingerprint string
	NewKeyID       string
	NewPub         string
	NewFingerprint string
	RotatedAt      string
	OverlapUntil   string
	SigOld         map[string]any
	SigNew         map[string]any
}

type rikKey struct {
	KeyID       string
	PublicKey   ed25519.PublicKey
	Fingerprint string
}

type rikKeyringRealm struct {
	RootKeyID   string
	ActiveKeyID string
	Keys        map[string]*rikKey
	Rotations   []*rikRotation
}

type rikKeyring struct {
	Realms    map[string]*rikKeyringRealm
	UpdatedAt string
}

func wireTimestamp(value any) (string, bool) {
	text, ok := value.(string)
	if !ok || !rotationTimestampRE.MatchString(text) {
		return "", false
	}
	parsed, err := time.Parse("2006-01-02T15:04:05.000Z", text)
	if err != nil || parsed.UTC().Format("2006-01-02T15:04:05.000Z") != text {
		return "", false
	}
	return text, true
}

func rikPublicKey(text any, label string) (ed25519.PublicKey, *rikWireError) {
	value, ok := wireString(text)
	if !ok {
		return nil, wireProto("rotation_key_invalid", label+" must be a base64url string")
	}
	decoded, err := decodeBase64URL(value, ed25519.PublicKeySize)
	if err != nil {
		return nil, wireProto("rotation_key_invalid", label+": "+err.Error())
	}
	return ed25519.PublicKey(decoded), nil
}

func rikFingerprintMatches(publicKey ed25519.PublicKey, text string, label string) *rikWireError {
	if !fingerprintPattern.MatchString(text) {
		return wireProto("rotation_key_invalid", label+" is not a SHA256 fingerprint")
	}
	actual := fingerprintOf(publicKey)
	if actual != text {
		return wireProto("rotation_key_invalid", label+" does not match the public key ("+actual+")")
	}
	return nil
}

func rikKeyID(value any) (string, bool) {
	text, ok := wireString(value)
	return text, ok && len(text) > 0 && len(text) <= 128
}

func parseRikRotation(record map[string]any, now time.Time) (*rikRotation, *rikWireError) {
	if !exactKeys(record, rikRotationKeys) {
		return nil, wireProto("rotation_shape", "rotation record has unknown or missing fields")
	}
	format, _ := wireString(record["format"])
	if format != RotationFormat {
		return nil, wireProto("rotation_format", "rotation.format must be "+RotationFormat)
	}
	version, ok := wireInt(record["v"])
	if !ok || version != 0 {
		return nil, wireProto("rotation_version", "rotation.v must be 0")
	}
	realm, _ := wireString(record["realm"])
	if !ValidRealm(realm) {
		return nil, wireProto("rotation_realm", "rotation.realm is invalid")
	}
	oldKeyID, okOld := rikKeyID(record["old_key_id"])
	newKeyID, okNew := rikKeyID(record["new_key_id"])
	if !okOld || !okNew {
		return nil, wireProto("rotation_key_invalid", "rotation key ids must be 1..=128 characters")
	}
	if oldKeyID == newKeyID {
		return nil, wireProto("rotation_key_same", "a rotation must change the key id")
	}
	oldPub, err := rikPublicKey(record["old_pub"], "rotation.old_pub")
	if err != nil {
		return nil, err
	}
	newPub, err := rikPublicKey(record["new_pub"], "rotation.new_pub")
	if err != nil {
		return nil, err
	}
	oldFingerprint, _ := wireString(record["old_fingerprint"])
	newFingerprint, _ := wireString(record["new_fingerprint"])
	if err := rikFingerprintMatches(oldPub, oldFingerprint, "rotation.old_fingerprint"); err != nil {
		return nil, err
	}
	if err := rikFingerprintMatches(newPub, newFingerprint, "rotation.new_fingerprint"); err != nil {
		return nil, err
	}
	if bytes.Equal(oldPub, newPub) {
		return nil, wireProto("rotation_key_same", "a rotation must change the public key")
	}
	rotatedAt, ok := wireTimestamp(record["rotated_at"])
	if !ok {
		return nil, wireProto("rotation_timestamp", "rotation.rotated_at is not canonical")
	}
	overlapUntil, ok := wireTimestamp(record["overlap_until"])
	if !ok {
		return nil, wireProto("rotation_timestamp", "rotation.overlap_until is not canonical")
	}
	rotatedTime, _ := time.Parse("2006-01-02T15:04:05.000Z", rotatedAt)
	overlapTime, _ := time.Parse("2006-01-02T15:04:05.000Z", overlapUntil)
	if overlapTime.Before(rotatedTime) {
		return nil, wireProto("rotation_timestamp", "rotation.rotated_at is after overlap_until")
	}
	overlap := overlapTime.Sub(rotatedTime)
	if overlap < minRotationOverlap || overlap > maxRotationOverlap {
		return nil, wireProto("rotation_timestamp", "rotation overlap must be between 1 hour and 30 days")
	}
	if rotatedTime.After(now.Add(5 * time.Minute)) {
		return nil, wirePolicy("rotation_not_yet_valid", "rotation.rotated_at is in the future")
	}

	body := make(map[string]any, len(rikRotationBodyKeys))
	for _, key := range rikRotationBodyKeys {
		body[key] = record[key]
	}
	canonical, canonicalErr := CanonicalizeJSON(body)
	if canonicalErr != nil {
		return nil, wireProto("rotation_shape", "rotation record cannot be canonicalized")
	}
	if err := verifyRotationSignature(record["sig_old"], oldKeyID, canonical, oldPub, "rotation.sig_old"); err != nil {
		return nil, err
	}
	if err := verifyRotationSignature(record["sig_new"], newKeyID, canonical, newPub, "rotation.sig_new"); err != nil {
		return nil, err
	}
	sigOld, _ := wireMap(record["sig_old"])
	sigNew, _ := wireMap(record["sig_new"])
	return &rikRotation{
		Realm:          realm,
		OldKeyID:       oldKeyID,
		OldPub:         oldPubBase64(oldPub),
		OldFingerprint: oldFingerprint,
		NewKeyID:       newKeyID,
		NewPub:         oldPubBase64(newPub),
		NewFingerprint: newFingerprint,
		RotatedAt:      rotatedAt,
		OverlapUntil:   overlapUntil,
		SigOld:         sigOld,
		SigNew:         sigNew,
	}, nil
}

func oldPubBase64(publicKey ed25519.PublicKey) string {
	return base64.RawURLEncoding.EncodeToString(publicKey)
}

func verifyRotationSignature(value any, expectedKeyID string, message []byte, publicKey ed25519.PublicKey, label string) *rikWireError {
	sig, ok := wireMap(value)
	if !ok || !exactKeys(sig, peerSigKeys) {
		return wireProto("rotation_signature_invalid", label+" must be an Ed25519 signature object")
	}
	alg, _ := wireString(sig["alg"])
	keyID, _ := wireString(sig["key_id"])
	signatureText, _ := wireString(sig["value"])
	if alg != "Ed25519" || keyID != expectedKeyID {
		return wireProto("rotation_signature_invalid", label+" is not signed by "+expectedKeyID)
	}
	signature, err := decodeBase64URL(signatureText, ed25519.SignatureSize)
	if err != nil {
		return wireProto("rotation_signature_invalid", label+" value is not a 64-byte signature")
	}
	if !ed25519.Verify(publicKey, message, signature) {
		return wireDenied("rotation_signature_invalid", label+" Ed25519 verification failed")
	}
	return nil
}

func sameRikPublicKey(text string, publicKey ed25519.PublicKey) bool {
	decoded, err := decodeBase64URL(text, ed25519.PublicKeySize)
	return err == nil && bytes.Equal(decoded, publicKey)
}

func validateRikKeyringRealm(realm string, entry map[string]any, trust *TrustStore, now time.Time) (*rikKeyringRealm, *rikWireError) {
	if !exactKeys(entry, rikKeyringRealmKeys) {
		return nil, wireProto("keyring_realm_shape", "keyring.realms."+realm+" has unknown or missing fields")
	}
	rootKeyID, okRoot := rikKeyID(entry["root_key_id"])
	activeKeyID, okActive := rikKeyID(entry["active_key_id"])
	if !okRoot || !okActive {
		return nil, wireProto("keyring_realm_shape", "keyring.realms."+realm+" key ids are invalid")
	}
	rawKeys, ok := wireMap(entry["keys"])
	if !ok || len(rawKeys) == 0 {
		return nil, wireProto("keyring_realm_shape", "keyring.realms."+realm+".keys must be a non-empty object")
	}
	rawRotations, ok := wireArray(entry["rotations"])
	if !ok || len(rawRotations) > maxRotations {
		return nil, wireProto("keyring_realm_shape", "keyring.realms."+realm+".rotations must be an array")
	}
	pinned := trust.realm(realm)
	if pinned == nil {
		return nil, wireDenied("keyring_realm_unpinned", "realm "+realm+" is not pinned in the trust store")
	}
	keys := map[string]*rikKey{}
	for keyID, raw := range rawKeys {
		if !rikKeyIDValid(keyID) {
			return nil, wireProto("keyring_key_invalid", "keyring key id is invalid")
		}
		keyEntry, ok := wireMap(raw)
		if !ok || !exactKeys(keyEntry, rikKeyringEntryKeys) {
			return nil, wireProto("keyring_key_shape", "keyring.realms."+realm+".keys."+keyID+" has unknown or missing fields")
		}
		publicKey, err := rikPublicKey(keyEntry["rik_pub"], "keyring.realms."+realm+".keys."+keyID)
		if err != nil {
			return nil, err
		}
		fingerprint, _ := wireString(keyEntry["rik_fingerprint"])
		if err := rikFingerprintMatches(publicKey, fingerprint, "keyring.realms."+realm+".keys."+keyID+".rik_fingerprint"); err != nil {
			return nil, err
		}
		keys[keyID] = &rikKey{KeyID: keyID, PublicKey: publicKey, Fingerprint: fingerprint}
	}
	root := keys[rootKeyID]
	if root == nil {
		return nil, wireProto("keyring_root_missing", "the root key is missing from the keyring")
	}
	if rootKeyID != pinned.rikKeyID || !root.PublicKey.Equal(pinned.rikPub) {
		return nil, wireDenied("keyring_pin_mismatch", "keyring root does not match the trust-pinned RIK")
	}
	if root.Fingerprint != pinned.rikFingerprint {
		return nil, wireDenied("keyring_pin_mismatch", "keyring root fingerprint does not match the trust pin")
	}

	rotations := make([]*rikRotation, 0, len(rawRotations))
	previousKeyID := rootKeyID
	var previousTime time.Time
	for _, raw := range rawRotations {
		record, ok := wireMap(raw)
		if !ok {
			return nil, wireProto("rotation_shape", "rotation record must be an object")
		}
		rotation, err := parseRikRotation(record, now)
		if err != nil {
			return nil, err
		}
		if rotation.Realm != realm {
			return nil, wireProto("keyring_rotation_realm", "a rotation record targets another realm")
		}
		if rotation.OldKeyID != previousKeyID {
			return nil, wireDenied("keyring_chain_broken", "rotation chain does not continue from the previous key")
		}
		oldKey := keys[rotation.OldKeyID]
		newKey := keys[rotation.NewKeyID]
		if oldKey == nil || newKey == nil {
			return nil, wireProto("keyring_chain_broken", "a rotation references a key missing from the keyring")
		}
		if !sameRikPublicKey(rotation.OldPub, oldKey.PublicKey) || !sameRikPublicKey(rotation.NewPub, newKey.PublicKey) {
			return nil, wireProto("keyring_chain_broken", "a rotation public key does not match the keyring entry")
		}
		if rotation.OldFingerprint != oldKey.Fingerprint || rotation.NewFingerprint != newKey.Fingerprint {
			return nil, wireProto("keyring_chain_broken", "a rotation fingerprint does not match the keyring entry")
		}
		rotatedTime, _ := time.Parse("2006-01-02T15:04:05.000Z", rotation.RotatedAt)
		if !previousTime.IsZero() && rotatedTime.Before(previousTime) {
			return nil, wireProto("keyring_chain_order", "rotation history is not monotonic")
		}
		previousTime = rotatedTime
		previousKeyID = rotation.NewKeyID
		rotations = append(rotations, rotation)
	}
	if activeKeyID != previousKeyID {
		return nil, wireDenied("keyring_active_mismatch", "active_key_id must equal the last rotation target")
	}
	expected := map[string]bool{rootKeyID: true}
	for _, rotation := range rotations {
		expected[rotation.NewKeyID] = true
	}
	if len(expected) != len(keys) {
		return nil, wireProto("keyring_key_unused", "keyring contains a key not linked by the rotation history")
	}
	for keyID := range keys {
		if !expected[keyID] {
			return nil, wireProto("keyring_key_unused", "keyring contains an unlinked key")
		}
	}
	return &rikKeyringRealm{RootKeyID: rootKeyID, ActiveKeyID: activeKeyID, Keys: keys, Rotations: rotations}, nil
}

func rikKeyIDValid(value string) bool {
	return len(value) > 0 && len(value) <= 128
}

// ParseRikKeyring validates one `mf-rik-keyring/1` document against a trust
// store. Exported for tests and the broker startup path.
func ParseRikKeyring(raw []byte, trust *TrustStore, now time.Time) (*rikKeyring, *rikWireError) {
	root, err := DecodeStrictObject(raw)
	if err != nil {
		return nil, wireProto("keyring_json", "keyring is not strict JSON")
	}
	if !exactKeys(root, rikKeyringKeys) {
		return nil, wireProto("keyring_shape", "keyring has unknown or missing fields")
	}
	format, _ := wireString(root["format"])
	if format != KeyringFormat {
		return nil, wireProto("keyring_format", "keyring.format must be "+KeyringFormat)
	}
	version, ok := wireInt(root["v"])
	if !ok || version != 0 {
		return nil, wireProto("keyring_version", "keyring.v must be 0")
	}
	updatedAt, ok := wireTimestamp(root["updated_at"])
	if !ok {
		return nil, wireProto("keyring_timestamp", "keyring.updated_at is not canonical")
	}
	rawRealms, ok := wireMap(root["realms"])
	if !ok {
		return nil, wireProto("keyring_shape", "keyring.realms must be an object")
	}
	realms := map[string]*rikKeyringRealm{}
	var latest time.Time
	for realm, raw := range rawRealms {
		if !ValidRealm(realm) {
			return nil, wireProto("keyring_realm", "keyring realm is invalid")
		}
		entry, ok := wireMap(raw)
		if !ok {
			return nil, wireProto("keyring_realm_shape", "keyring.realms."+realm+" must be an object")
		}
		validated, err := validateRikKeyringRealm(realm, entry, trust, now)
		if err != nil {
			return nil, err
		}
		realms[realm] = validated
		if len(validated.Rotations) > 0 {
			last := validated.Rotations[len(validated.Rotations)-1]
			lastTime, _ := time.Parse("2006-01-02T15:04:05.000Z", last.RotatedAt)
			if lastTime.After(latest) {
				latest = lastTime
			}
		}
	}
	updatedTime, _ := time.Parse("2006-01-02T15:04:05.000Z", updatedAt)
	if !latest.IsZero() && updatedTime.Before(latest) {
		return nil, wireProto("keyring_timestamp", "keyring.updated_at predates its last rotation")
	}
	return &rikKeyring{Realms: realms, UpdatedAt: updatedAt}, nil
}

// LoadRikKeyringFile reads and validates a keyring sidecar.
func LoadRikKeyringFile(file string, trust *TrustStore, now time.Time) (*rikKeyring, *rikWireError) {
	raw, err := os.ReadFile(file)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, wireUnavailable("keyring_missing", "keyring file does not exist")
		}
		return nil, wireUnavailable("keyring_unreadable", "cannot read keyring file: "+err.Error())
	}
	return ParseRikKeyring(raw, trust, now)
}

// acceptedRikKeys returns the signature keys accepted for one realm at `now`.
// A nil keyring (or a keyring without this realm) is exactly the trust pin.
func acceptedRikKeys(keyring *rikKeyring, trust *TrustStore, realm string, now time.Time) (map[string]*rikKey, *rikWireError) {
	pinned := trust.realm(realm)
	if pinned == nil {
		return nil, wireDenied("keyring_realm_unpinned", "realm "+realm+" is not pinned in the trust store")
	}
	entry := (*rikKeyringRealm)(nil)
	if keyring != nil {
		entry = keyring.Realms[realm]
	}
	if entry == nil {
		return map[string]*rikKey{
			pinned.rikKeyID: {KeyID: pinned.rikKeyID, PublicKey: pinned.rikPub, Fingerprint: pinned.rikFingerprint},
		}, nil
	}
	if entry.RootKeyID != pinned.rikKeyID {
		return nil, wireDenied("keyring_pin_mismatch", "keyring root does not match the trust-pinned RIK")
	}
	retiredUntil := map[string]time.Time{}
	for _, rotation := range entry.Rotations {
		until, _ := time.Parse("2006-01-02T15:04:05.000Z", rotation.OverlapUntil)
		retiredUntil[rotation.OldKeyID] = until
	}
	accepted := map[string]*rikKey{}
	for keyID, key := range entry.Keys {
		if keyID == entry.ActiveKeyID {
			accepted[keyID] = key
			continue
		}
		if until, ok := retiredUntil[keyID]; ok && !now.After(until) {
			accepted[keyID] = key
		}
	}
	return accepted, nil
}

func knownRikKeys(keyring *rikKeyring, trust *TrustStore, realm string) map[string]*rikKey {
	pinned := trust.realm(realm)
	if pinned == nil {
		return map[string]*rikKey{}
	}
	known := map[string]*rikKey{
		pinned.rikKeyID: {KeyID: pinned.rikKeyID, PublicKey: pinned.rikPub, Fingerprint: pinned.rikFingerprint},
	}
	if keyring != nil {
		if entry := keyring.Realms[realm]; entry != nil {
			for keyID, key := range entry.Keys {
				known[keyID] = key
			}
		}
	}
	return known
}

// rikSignatureProblem returns "" when the record signature verifies under an
// accepted key; otherwise it returns the reason to deny.
func rikSignatureProblem(accepted, known map[string]*rikKey, record map[string]any, bodyKeys []string, missingReason, retiredReason, invalidReason string) string {
	sig, ok := wireMap(record["sig"])
	if !ok || !exactKeys(sig, peerSigKeys) {
		return invalidReason
	}
	keyID, _ := wireString(sig["key_id"])
	key := accepted[keyID]
	if key == nil {
		if known[keyID] != nil {
			return retiredReason
		}
		return missingReason
	}
	value, _ := wireString(sig["value"])
	signature, err := decodeBase64URL(value, ed25519.SignatureSize)
	if err != nil {
		return invalidReason
	}
	body := make(map[string]any, len(bodyKeys))
	for _, name := range bodyKeys {
		body[name] = record[name]
	}
	canonical, err := CanonicalizeJSON(body)
	if err != nil || !ed25519.Verify(key.PublicKey, canonical, signature) {
		return invalidReason
	}
	return ""
}

// MarshalRikKeyring is the deterministic test/serialization helper for Go
// callers that need a keyring fixture (sorted keys + 2-space indent).
func MarshalRikKeyring(document map[string]any) ([]byte, error) {
	raw, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
