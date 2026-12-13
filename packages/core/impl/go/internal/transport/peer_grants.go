package transport

// Inbound cross-realm grants: RIK-signed records confirmed by this realm.
//
// Mirrors node/src/transport/peer-grants.mjs. The wire only carries a proof
// reference (envelope.policy.grant_id); the grant record itself is issued by the
// sending realm's RIK and confirmed out of band into
// `<stateDir>/peer-grants.json`. Every inbound decision re-verifies the Ed25519
// signature against the peer RIK pinned in the trust store, then the realm /
// role / principal / grant / epoch / expiry / topic binding.
//
// Fail-closed rules (docs/policy-design-20261213.md §2.4, O7):
//   - a missing, corrupt or foreign store never authorizes anything;
//   - an unpinned issuer realm, a key id that is not the pinned RIK, a bad
//     signature and any binding mismatch deny with E_REALM_DENIED;
//   - a stale role/registry epoch denies with E_FENCE_STALE;
//   - revokes are separate RIK-signed records and are sticky: once a valid
//     revoke is in the store, replaying the old signed grant stays denied.
//
// This file never holds a private key, never signs, and never reads a mailbox,
// DSH state, credentials or a production path.

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"mailfabric.local/impl-go/internal/policy"
	"mailfabric.local/impl-go/internal/registry"
	"mailfabric.local/impl-go/internal/strictjson"
)

// PeerGrantsFormat and PeerGrantsFile name the confirmed peer-grant store.
const (
	PeerGrantsFormat = "mf-peer-grants/1"
	PeerGrantsFile   = "peer-grants.json"
	// PeerGrantsAuditFile is the append-only import audit (same shape as Node).
	PeerGrantsAuditFile = "peer-grants-audit.jsonl"
)

var (
	peerGrantIDRE = regexp.MustCompile(`^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	peerRoleRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	peerPrinRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

var peerGrantStoreKeys = []string{"format", "realm", "updated_at", "grants", "revokes"}

var peerGrantBodyKeys = []string{
	"type", "v", "grant_id", "from_realm", "to_realm", "from_role", "to_role",
	"topics", "role_epoch", "registry_epoch", "from_principal",
	"valid_from", "valid_until", "issued_at",
}

var peerRevokeBodyKeys = []string{
	"type", "v", "grant_id", "from_realm", "to_realm", "from_role", "to_role",
	"revoked_at",
}

var peerSigKeys = []string{"alg", "key_id", "value"}

type peerGrantStore struct {
	grants  map[string]map[string]any
	revokes map[string]map[string]any
}

func exactKeys(object map[string]any, keys []string) bool {
	if object == nil {
		return false
	}
	allowed := make(map[string]bool, len(keys))
	for _, key := range keys {
		allowed[key] = true
	}
	if len(object) != len(keys) {
		return false
	}
	for key := range object {
		if !allowed[key] {
			return false
		}
	}
	return true
}

func canonicalTimestamp(value any) (string, bool) {
	text, ok := value.(string)
	if !ok {
		return "", false
	}
	normalized, err := registry.NormalizeTimestamp(text, "timestamp")
	if err != nil || normalized != text {
		return "", false
	}
	return text, true
}

func safeEpoch(value any) (int64, bool) {
	number, ok := asInt64(value)
	return number, ok && number >= 1
}

func asInt64(value any) (int64, bool) {
	switch typed := value.(type) {
	case json.Number:
		number, err := typed.Int64()
		return number, err == nil
	case int64:
		return typed, true
	case int:
		return int64(typed), true
	case float64:
		number := int64(typed)
		return number, float64(number) == typed
	default:
		return 0, false
	}
}

func validPeerName(value any, pattern *regexp.Regexp) bool {
	text, ok := value.(string)
	return ok && pattern.MatchString(text)
}

func validPeerTopics(value any) bool {
	topics, ok := value.([]any)
	if !ok || len(topics) == 0 || len(topics) > registry.MaxTopics {
		return false
	}
	seen := map[string]bool{}
	for _, item := range topics {
		topic, ok := item.(string)
		if !ok || !registry.IsValidTopic(topic) || seen[topic] {
			return false
		}
		seen[topic] = true
	}
	return true
}

func validatePeerSignatureShape(value any) bool {
	sig, ok := value.(map[string]any)
	if !ok || !exactKeys(sig, peerSigKeys) {
		return false
	}
	if alg, _ := sig["alg"].(string); alg != "Ed25519" {
		return false
	}
	keyID, ok := sig["key_id"].(string)
	if !ok || keyID == "" || len(keyID) > 128 {
		return false
	}
	text, ok := sig["value"].(string)
	if !ok {
		return false
	}
	decoded, err := decodeBase64URL(text, ed25519.SignatureSize)
	return err == nil && len(decoded) == ed25519.SignatureSize
}

// validatePeerGrantRecord is structural validation only; it says nothing about
// who signed the record.
func validatePeerGrantRecord(record map[string]any) bool {
	if !exactKeys(record, append(append([]string{}, peerGrantBodyKeys...), "sig")) {
		return false
	}
	if record["type"] != "role-grant" {
		return false
	}
	if version, ok := asInt64(record["v"]); !ok || version != 0 {
		return false
	}
	if !validPeerName(record["grant_id"], peerGrantIDRE) {
		return false
	}
	fromRealm, okFrom := record["from_realm"].(string)
	toRealm, okTo := record["to_realm"].(string)
	if !okFrom || !okTo || !ValidRealm(fromRealm) || !ValidRealm(toRealm) || fromRealm == toRealm {
		return false
	}
	if !validPeerName(record["from_role"], peerRoleRE) || !validPeerName(record["to_role"], peerRoleRE) {
		return false
	}
	if _, ok := safeEpoch(record["role_epoch"]); !ok {
		return false
	}
	if _, ok := safeEpoch(record["registry_epoch"]); !ok {
		return false
	}
	if principal := record["from_principal"]; principal != nil {
		if !validPeerName(principal, peerPrinRE) {
			return false
		}
	}
	if !validPeerTopics(record["topics"]) {
		return false
	}
	validFrom, ok := canonicalTimestamp(record["valid_from"])
	if !ok {
		return false
	}
	validUntil, ok := canonicalTimestamp(record["valid_until"])
	if !ok {
		return false
	}
	issuedAt, ok := canonicalTimestamp(record["issued_at"])
	if !ok {
		return false
	}
	if validFrom > validUntil || issuedAt > validUntil {
		return false
	}
	return validatePeerSignatureShape(record["sig"])
}

func validatePeerRevokeRecord(record map[string]any) bool {
	if !exactKeys(record, append(append([]string{}, peerRevokeBodyKeys...), "sig")) {
		return false
	}
	if record["type"] != "role-grant-revoke" {
		return false
	}
	if version, ok := asInt64(record["v"]); !ok || version != 0 {
		return false
	}
	if !validPeerName(record["grant_id"], peerGrantIDRE) {
		return false
	}
	fromRealm, okFrom := record["from_realm"].(string)
	toRealm, okTo := record["to_realm"].(string)
	if !okFrom || !okTo || !ValidRealm(fromRealm) || !ValidRealm(toRealm) {
		return false
	}
	if !validPeerName(record["from_role"], peerRoleRE) || !validPeerName(record["to_role"], peerRoleRE) {
		return false
	}
	if _, ok := canonicalTimestamp(record["revoked_at"]); !ok {
		return false
	}
	return validatePeerSignatureShape(record["sig"])
}

// TrustRealm is intentionally not exported: trust internals stay in this
// package and the verifier is built here.

// loadPeerGrantStore strictly loads the confirmed peer-grant store. The second
// return is "missing" or "invalid" on failure; both fail closed.
func loadPeerGrantStore(stateDir, realm string) (*peerGrantStore, string) {
	raw, err := os.ReadFile(filepath.Join(stateDir, PeerGrantsFile))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, "missing"
		}
		return nil, "invalid"
	}
	return parsePeerGrantStore(raw, realm)
}

// parsePeerGrantStore validates store bytes. The Node and Go fixture replays
// both feed the same committed records through their respective parsers.
func parsePeerGrantStore(raw []byte, realm string) (*peerGrantStore, string) {
	root, err := strictjson.DecodeObject(raw)
	if err != nil || !exactKeys(root, peerGrantStoreKeys) {
		return nil, "invalid"
	}
	if root["format"] != PeerGrantsFormat || root["realm"] != realm {
		return nil, "invalid"
	}
	if _, ok := canonicalTimestamp(root["updated_at"]); !ok {
		return nil, "invalid"
	}
	rawGrants, okGrants := root["grants"].(map[string]any)
	rawRevokes, okRevokes := root["revokes"].(map[string]any)
	if !okGrants || !okRevokes {
		return nil, "invalid"
	}
	store := &peerGrantStore{grants: map[string]map[string]any{}, revokes: map[string]map[string]any{}}
	for key, value := range rawGrants {
		record, ok := value.(map[string]any)
		if !ok || !validatePeerGrantRecord(record) {
			return nil, "invalid"
		}
		if id, _ := record["grant_id"].(string); id != key {
			return nil, "invalid"
		}
		store.grants[key] = record
	}
	for key, value := range rawRevokes {
		record, ok := value.(map[string]any)
		if !ok || !validatePeerRevokeRecord(record) {
			return nil, "invalid"
		}
		if id, _ := record["grant_id"].(string); id != key {
			return nil, "invalid"
		}
		store.revokes[key] = record
	}
	return store, ""
}

// savePeerGrantStore atomically persists the confirmed store. The byte shape
// matches Node: sorted keys, two-space indent, trailing newline, 0600.
func savePeerGrantStore(stateDir, realm string, store *peerGrantStore, updatedAt string) *rikWireError {
	if !ValidRealm(realm) {
		return wirePolicy("peer_grant_store_invalid", "peer grant store realm is invalid")
	}
	if _, ok := canonicalTimestamp(updatedAt); !ok {
		return wirePolicy("peer_grant_store_invalid", "peer grant store updated_at is not canonical")
	}
	grants := map[string]any{}
	for key, record := range store.grants {
		if !validatePeerGrantRecord(record) {
			return wirePolicy("peer_grant_store_invalid", "peer grant store contains an invalid grant")
		}
		if id, _ := record["grant_id"].(string); id != key {
			return wirePolicy("peer_grant_store_invalid", "peer grant store grant key mismatch")
		}
		grants[key] = record
	}
	revokes := map[string]any{}
	for key, record := range store.revokes {
		if !validatePeerRevokeRecord(record) {
			return wirePolicy("peer_grant_store_invalid", "peer grant store contains an invalid revoke")
		}
		if id, _ := record["grant_id"].(string); id != key {
			return wirePolicy("peer_grant_store_invalid", "peer grant store revoke key mismatch")
		}
		revokes[key] = record
	}
	document := map[string]any{
		"format":     PeerGrantsFormat,
		"realm":      realm,
		"updated_at": updatedAt,
		"grants":     grants,
		"revokes":    revokes,
	}
	raw, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return wireUnavailable("peer_grant_store_write_failed", "cannot encode peer grant store")
	}
	raw = append(raw, '\n')
	if err := writeFileAtomic0600(filepath.Join(stateDir, PeerGrantsFile), raw); err != nil {
		return wireUnavailable("peer_grant_store_write_failed", "cannot write peer grant store: "+err.Error())
	}
	return nil
}

// appendPeerGrantAudit appends one compact, sorted JSON line and fsyncs it.
func appendPeerGrantAudit(stateDir string, entry map[string]any) *rikWireError {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return wireUnavailable("audit_write_failed", "cannot create audit directory: "+err.Error())
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return wireUnavailable("audit_write_failed", "cannot encode audit line")
	}
	raw = append(raw, '\n')
	file, err := os.OpenFile(filepath.Join(stateDir, PeerGrantsAuditFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return wireUnavailable("audit_write_failed", "cannot open audit file: "+err.Error())
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return wireUnavailable("audit_write_failed", "cannot write audit line: "+err.Error())
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return wireUnavailable("audit_write_failed", "cannot fsync audit line: "+err.Error())
	}
	if err := file.Close(); err != nil {
		return wireUnavailable("audit_write_failed", "cannot close audit file: "+err.Error())
	}
	return nil
}

func peerDeny(code, reason string) map[string]any {
	return map[string]any{"allowed": false, "code": code, "reason": reason}
}

func revokeBindsGrant(grant, revoke map[string]any) bool {
	for _, key := range []string{"from_realm", "to_realm", "from_role", "to_role"} {
		if grant[key] != revoke[key] {
			return false
		}
	}
	return true
}

func peerTopics(record map[string]any) map[string]bool {
	topics := map[string]bool{}
	if list, ok := record["topics"].([]any); ok {
		for _, item := range list {
			if topic, ok := item.(string); ok {
				topics[topic] = true
			}
		}
	}
	return topics
}

// verifyInboundGrant verifies one inbound cross-realm envelope against the
// confirmed store. A nil return means "no grant reference": the evaluator keeps
// its historical cross-realm default-deny reason.
func verifyInboundGrant(envelope map[string]any, store *peerGrantStore, storeErr string, trust *TrustStore, keyring *rikKeyring, localRealm, now string) map[string]any {
	policyBlock, ok := envelope["policy"].(map[string]any)
	if !ok {
		return nil
	}
	grantID, ok := policyBlock["grant_id"].(string)
	if !ok || grantID == "" {
		return nil
	}

	if store == nil {
		if storeErr == "invalid" {
			return peerDeny("E_REALM_DENIED", "grant_store_invalid")
		}
		return peerDeny("E_REALM_DENIED", "grant_unknown")
	}
	record := store.grants[grantID]
	if record == nil {
		return peerDeny("E_REALM_DENIED", "grant_unknown")
	}

	from, _ := envelope["from"].(map[string]any)
	to, _ := envelope["to"].(map[string]any)
	fromRealm, _ := from["realm"].(string)
	fromID, _ := from["id"].(string)
	var pinned *realmTrust
	if trust != nil && ValidRealm(fromRealm) {
		pinned = trust.realm(fromRealm)
	}
	var accepted, known map[string]*rikKey
	if pinned != nil {
		nowTime, err := time.Parse("2006-01-02T15:04:05.000Z", now)
		if err != nil {
			return peerDeny("E_REALM_DENIED", "keyring_invalid")
		}
		var keyringErr *rikWireError
		accepted, keyringErr = acceptedRikKeys(keyring, trust, fromRealm, nowTime)
		if keyringErr != nil {
			return peerDeny("E_REALM_DENIED", "keyring_invalid")
		}
		known = knownRikKeys(keyring, trust, fromRealm)
	}

	// Sticky revoke: a valid RIK-signed revoke beats any still-valid grant. A
	// revoke record that fails validation also denies (never ignored).
	if revoke := store.revokes[grantID]; revoke != nil {
		if pinned == nil {
			return peerDeny("E_REALM_DENIED", "grant_revoke_invalid")
		}
		problem := rikSignatureProblem(accepted, known, revoke, peerRevokeBodyKeys, "grant_revoke_invalid", "grant_revoke_invalid", "grant_revoke_invalid")
		if !revokeBindsGrant(record, revoke) || problem != "" {
			return peerDeny("E_REALM_DENIED", "grant_revoke_invalid")
		}
		return peerDeny("E_REALM_DENIED", "grant_revoked")
	}

	// Realm binding: the grant must have been issued by the envelope's realm and
	// target this realm; a record copied to another realm authorizes nothing.
	if record["from_realm"] != fromRealm {
		return peerDeny("E_REALM_DENIED", "grant_issuer_mismatch")
	}
	toRealm, _ := to["realm"].(string)
	if record["to_realm"] != localRealm || toRealm != localRealm {
		return peerDeny("E_REALM_DENIED", "grant_target_mismatch")
	}
	if pinned == nil {
		return peerDeny("E_REALM_DENIED", "grant_issuer_unpinned")
	}
	if problem := rikSignatureProblem(accepted, known, record, peerGrantBodyKeys, "grant_signature_invalid", "grant_key_retired", "grant_signature_invalid"); problem != "" {
		return peerDeny("E_REALM_DENIED", problem)
	}

	// Role/principal binding: the claimed sending role must be the granted role,
	// and an optional principal binding must match the authenticated sender.
	if claimedRole, _ := policyBlock["role"].(string); claimedRole != record["from_role"] {
		return peerDeny("E_REALM_DENIED", "grant_role_mismatch")
	}
	if principal := record["from_principal"]; principal != nil && principal != fromID {
		return peerDeny("E_REALM_DENIED", "grant_principal_mismatch")
	}
	toKind, _ := to["kind"].(string)
	toID, _ := to["id"].(string)
	if toKind != "role" || toID != record["to_role"] {
		return peerDeny("E_REALM_DENIED", "grant_target_mismatch")
	}

	// Epoch binding: the sender's policy block must be at the granted role epoch
	// and must not roll the issuer registry back below grant issuance.
	roleEpoch, okRole := safeEpoch(policyBlock["role_epoch"])
	grantRoleEpoch, _ := safeEpoch(record["role_epoch"])
	if !okRole || roleEpoch != grantRoleEpoch {
		return peerDeny("E_FENCE_STALE", "grant_role_epoch_stale")
	}
	registryEpoch, okRegistry := safeEpoch(policyBlock["registry_epoch"])
	grantRegistryEpoch, _ := safeEpoch(record["registry_epoch"])
	if !okRegistry || registryEpoch < grantRegistryEpoch {
		return peerDeny("E_FENCE_STALE", "grant_registry_epoch_stale")
	}

	// Topic binding: the grant's topic set is the authority. An explicit
	// topic_scope must be a subset of it; a denial never echoes the topic.
	topics := peerTopics(record)
	topic, _ := envelope["topic"].(string)
	if !topics[topic] {
		return peerDeny("E_REALM_DENIED", "grant_topic_denied")
	}
	if scope, ok := policyBlock["topic_scope"].([]any); ok {
		for _, item := range scope {
			scoped, _ := item.(string)
			if !topics[scoped] {
				return peerDeny("E_REALM_DENIED", "grant_topic_scope_denied")
			}
		}
		allowed := false
		for _, item := range scope {
			if scoped, _ := item.(string); scoped == topic {
				allowed = true
				break
			}
		}
		if !allowed {
			return peerDeny("E_REALM_DENIED", "grant_topic_denied")
		}
	}

	// Expiry: the grant window is independent of the envelope TTL.
	validFrom, _ := canonicalTimestamp(record["valid_from"])
	validUntil, _ := canonicalTimestamp(record["valid_until"])
	if now < validFrom {
		return peerDeny("E_REALM_DENIED", "grant_not_yet_valid")
	}
	if now > validUntil {
		return peerDeny("E_REALM_DENIED", "grant_expired")
	}

	return map[string]any{"allowed": true}
}

// newInboundGrantVerifier builds the gate-side verifier. A missing/corrupt store
// is fail-closed: the returned decision is a denial, never nil-as-allow.
func newInboundGrantVerifier(stateDir, realm string, trust *TrustStore, keyring *rikKeyring) policy.InboundGrantVerifier {
	return func(envelope map[string]any, at string) (map[string]any, error) {
		store, storeErr := loadPeerGrantStore(stateDir, realm)
		return verifyInboundGrant(envelope, store, storeErr, trust, keyring, realm, at), nil
	}
}
