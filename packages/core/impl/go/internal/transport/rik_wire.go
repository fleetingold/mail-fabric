package transport

// RIK wire receive side: `topic=peer` announcements (observe / enforce-revoke).
// Mirrors node/src/rik/wire.mjs.
//
// A control message is a normal mf/0 envelope whose `body` is the JSON text of
// either `mf-rik-bundle/1` or `mf-rik-sync/1`. The envelope signature only
// proves "this SAK belongs to realm A"; the bundle/sync signature proves the
// RIK authority. This file verifies both (the envelope is already admitted by
// the transport) and then:
//
//   - dedupes at three layers: envelope (journal, by the caller), bundle
//     (`peer-announce.json` seen_bundles) and record (confirmed store plan);
//   - in observe mode writes only the sidecar and the audit line, never the
//     confirmed `peer-grants.json`;
//   - in enforce-revoke mode applies verified REVOKE records atomically to
//     `peer-grants.json` + `local_denies`; grants stay would-apply;
//   - rejects relay bundles (signer_realm != record issuer) and every wire
//     document over the 512 KiB / 256-record wire limits;
//   - verifies RIK signatures against the trust pin plus the optional
//     `mf-rik-keyring/1` rotation chain (old keys only inside their overlap);
//   - handles the minimal `mf-rik-sync/1` digest/manifest/request/complete set.
//
// It does not send anything, does not import grants into the store, never holds
// a private key and never reads a mailbox, DSH state, credential or production
// path.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// Wire announcement constants (docs/rik-wire-design-20261213.md §3.1, §4, §8).
const (
	AnnounceFormat    = "mf-peer-announce/1"
	AnnounceFile      = "peer-announce.json"
	AnnounceAuditFile = "peer-announce-audit.jsonl"
	SyncFormat        = "mf-rik-sync/1"
	WireMaxBundle     = 512 * 1024
	WireMaxRecords    = 256
	AuthorityRole     = "mf-authority"
	SeenBundlesLimit  = 100000
)

// AnnounceModes are the modes this slice implements. `enforce-revoke` applies
// verified revoke records only; grants stay observe-only (full enforce is S3).
var AnnounceModes = []string{"off", "observe", "enforce-revoke"}

var (
	wireBundleIDRE = regexp.MustCompile(`^bundle-[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	wireSyncIDRE   = regexp.MustCompile(`^sync-[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	wireSHA256RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	wireSHA256PRE  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

const wireRetainAfterExpiry = 7 * 24 * time.Hour

type rikWireError struct {
	Code    string
	Reason  string
	Message string
}

func (e *rikWireError) Error() string { return e.Message }

func wireProto(reason, message string) *rikWireError {
	return &rikWireError{Code: "E_PROTO", Reason: reason, Message: message}
}

func wirePolicy(reason, message string) *rikWireError {
	return &rikWireError{Code: "E_POLICY", Reason: reason, Message: message}
}

func wireDenied(reason, message string) *rikWireError {
	return &rikWireError{Code: "E_REALM_DENIED", Reason: reason, Message: message}
}

func wireUnavailable(reason, message string) *rikWireError {
	return &rikWireError{Code: "E_UNAVAILABLE", Reason: reason, Message: message}
}

func wireSHA256Hex(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func wireMap(value any) (map[string]any, bool) {
	object, ok := value.(map[string]any)
	return object, ok
}

func wireString(value any) (string, bool) {
	text, ok := value.(string)
	return text, ok
}

func wireArray(value any) ([]any, bool) {
	array, ok := value.([]any)
	return array, ok
}

func wireInt(value any) (int64, bool) {
	return asInt64(value)
}

// ---------------------------------------------------------------------------
// Sidecar mf-peer-announce/1
// ---------------------------------------------------------------------------

type announceSidecar struct {
	Format    string                     `json:"format"`
	Realm     string                     `json:"realm"`
	UpdatedAt string                     `json:"updated_at"`
	Issuers   map[string]*announceIssuer `json:"issuers"`
}

type announceIssuer struct {
	LastDigest  *string                `json:"last_digest"`
	SeenBundles map[string]*seenBundle `json:"seen_bundles"`
	PendingSets map[string]*pendingSet `json:"pending_sets"`
	LocalDenies map[string]*localDeny  `json:"local_denies"`
}

type seenBundle struct {
	At        string `json:"at"`
	ExpiresAt string `json:"expires_at"`
	Kind      string `json:"kind"`
	Records   int    `json:"records"`
	SHA256    string `json:"sha256"`
}

type pendingSet struct {
	Seen      []string `json:"seen"`
	Expected  int      `json:"expected"`
	ExpiresAt string   `json:"expires_at"`
}

type localDeny struct {
	At     string `json:"at"`
	Reason string `json:"reason"`
}

func emptyAnnounceSidecar(realm, now string) *announceSidecar {
	return &announceSidecar{
		Format:    AnnounceFormat,
		Realm:     realm,
		UpdatedAt: now,
		Issuers:   map[string]*announceIssuer{},
	}
}

func validateAnnounceSidecarMap(document map[string]any, realm string) bool {
	if !exactKeys(document, []string{"format", "realm", "updated_at", "issuers"}) {
		return false
	}
	if format, _ := wireString(document["format"]); format != AnnounceFormat {
		return false
	}
	if storedRealm, _ := wireString(document["realm"]); storedRealm != realm {
		return false
	}
	if _, ok := canonicalTimestamp(document["updated_at"]); !ok {
		return false
	}
	issuers, ok := wireMap(document["issuers"])
	if !ok {
		return false
	}
	for issuerRealm, rawIssuer := range issuers {
		if !ValidRealm(issuerRealm) {
			return false
		}
		issuer, ok := wireMap(rawIssuer)
		if !ok || !exactKeys(issuer, []string{"last_digest", "seen_bundles", "pending_sets", "local_denies"}) {
			return false
		}
		if last := issuer["last_digest"]; last != nil {
			text, ok := wireString(last)
			if !ok || !wireSHA256PRE.MatchString(text) {
				return false
			}
		}
		seen, ok := wireMap(issuer["seen_bundles"])
		if !ok {
			return false
		}
		for bundleID, rawEntry := range seen {
			if !wireBundleIDRE.MatchString(bundleID) {
				return false
			}
			entry, ok := wireMap(rawEntry)
			if !ok || !exactKeys(entry, []string{"at", "expires_at", "kind", "records", "sha256"}) {
				return false
			}
			if _, ok := canonicalTimestamp(entry["at"]); !ok {
				return false
			}
			if _, ok := canonicalTimestamp(entry["expires_at"]); !ok {
				return false
			}
			kind, _ := wireString(entry["kind"])
			if kind != "grant" && kind != "revoke" {
				return false
			}
			records, ok := wireInt(entry["records"])
			if !ok || records < 1 || records > WireMaxRecords {
				return false
			}
			hash, _ := wireString(entry["sha256"])
			if !wireSHA256RE.MatchString(hash) {
				return false
			}
		}
		pending, ok := wireMap(issuer["pending_sets"])
		if !ok {
			return false
		}
		for syncID, rawPending := range pending {
			if !wireSyncIDRE.MatchString(syncID) {
				return false
			}
			entry, ok := wireMap(rawPending)
			if !ok || !exactKeys(entry, []string{"seen", "expected", "expires_at"}) {
				return false
			}
			items, ok := wireArray(entry["seen"])
			if !ok {
				return false
			}
			for _, item := range items {
				text, ok := wireString(item)
				if !ok || !wireBundleIDRE.MatchString(text) {
					return false
				}
			}
			expected, ok := wireInt(entry["expected"])
			if !ok || expected < 0 {
				return false
			}
			if _, ok := canonicalTimestamp(entry["expires_at"]); !ok {
				return false
			}
		}
		denies, ok := wireMap(issuer["local_denies"])
		if !ok {
			return false
		}
		for grantID, rawDeny := range denies {
			if _, ok := wireString(grantID); !ok {
				return false
			}
			deny, ok := wireMap(rawDeny)
			if !ok || !exactKeys(deny, []string{"at", "reason"}) {
				return false
			}
			if _, ok := canonicalTimestamp(deny["at"]); !ok {
				return false
			}
			if _, ok := wireString(deny["reason"]); !ok {
				return false
			}
		}
	}
	return true
}

func loadAnnounceSidecar(stateDir, realm, now string) (*announceSidecar, string) {
	raw, err := os.ReadFile(filepath.Join(stateDir, AnnounceFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return emptyAnnounceSidecar(realm, now), "missing"
		}
		return emptyAnnounceSidecar(realm, now), "invalid"
	}
	document, err := DecodeStrictObject(raw)
	if err != nil || !validateAnnounceSidecarMap(document, realm) {
		return emptyAnnounceSidecar(realm, now), "invalid"
	}
	encoded, err := json.Marshal(document)
	if err != nil {
		return emptyAnnounceSidecar(realm, now), "invalid"
	}
	var sidecar announceSidecar
	if err := json.Unmarshal(encoded, &sidecar); err != nil {
		return emptyAnnounceSidecar(realm, now), "invalid"
	}
	if sidecar.Issuers == nil {
		sidecar.Issuers = map[string]*announceIssuer{}
	}
	return &sidecar, ""
}

func announceIssuerEntry(sidecar *announceSidecar, realm string) *announceIssuer {
	entry := sidecar.Issuers[realm]
	if entry == nil {
		entry = &announceIssuer{
			SeenBundles: map[string]*seenBundle{},
			PendingSets: map[string]*pendingSet{},
			LocalDenies: map[string]*localDeny{},
		}
		sidecar.Issuers[realm] = entry
	}
	if entry.SeenBundles == nil {
		entry.SeenBundles = map[string]*seenBundle{}
	}
	if entry.PendingSets == nil {
		entry.PendingSets = map[string]*pendingSet{}
	}
	if entry.LocalDenies == nil {
		entry.LocalDenies = map[string]*localDeny{}
	}
	return entry
}

func seenBundleCount(sidecar *announceSidecar) int {
	count := 0
	for _, issuer := range sidecar.Issuers {
		count += len(issuer.SeenBundles)
	}
	return count
}

func pruneAnnounceSidecar(sidecar *announceSidecar, now time.Time) {
	for _, issuer := range sidecar.Issuers {
		for bundleID, entry := range issuer.SeenBundles {
			expires, ok := canonicalTimestamp(entry.ExpiresAt)
			if !ok {
				continue
			}
			parsed, err := time.Parse("2006-01-02T15:04:05.000Z", expires)
			if err == nil && parsed.Add(wireRetainAfterExpiry).Before(now) {
				delete(issuer.SeenBundles, bundleID)
			}
		}
		for syncID, pending := range issuer.PendingSets {
			expires, ok := canonicalTimestamp(pending.ExpiresAt)
			if !ok {
				continue
			}
			parsed, err := time.Parse("2006-01-02T15:04:05.000Z", expires)
			if err == nil && parsed.Before(now) {
				delete(issuer.PendingSets, syncID)
			}
		}
	}
}

func writeFileAtomic0600(file string, raw []byte) error {
	directory := filepath.Dir(file)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return err
	}
	temp, err := os.CreateTemp(directory, filepath.Base(file)+".*.tmp")
	if err != nil {
		return err
	}
	name := temp.Name()
	cleanup := func() {
		_ = temp.Close()
		_ = os.Remove(name)
	}
	if err := temp.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	if _, err := temp.Write(raw); err != nil {
		cleanup()
		return err
	}
	if err := temp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := temp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, file); err != nil {
		_ = os.Remove(name)
		return err
	}
	syncDir(directory)
	return nil
}

func saveAnnounceSidecar(stateDir, realm string, sidecar *announceSidecar, now time.Time) error {
	pruneAnnounceSidecar(sidecar, now)
	if seenBundleCount(sidecar) > SeenBundlesLimit {
		return wireUnavailable("announce_cache_full", "the seen-bundle cache is full and nothing is prunable")
	}
	sidecar.Format = AnnounceFormat
	sidecar.Realm = realm
	sidecar.UpdatedAt = timestamp(now)
	if sidecar.Issuers == nil {
		sidecar.Issuers = map[string]*announceIssuer{}
	}
	raw, err := json.MarshalIndent(sidecar, "", "  ")
	if err != nil {
		return wireUnavailable("announce_persist_failed", "cannot marshal the announce sidecar")
	}
	raw = append(raw, '\n')
	if err := writeFileAtomic0600(filepath.Join(stateDir, AnnounceFile), raw); err != nil {
		return wireUnavailable("announce_persist_failed", "cannot write the announce sidecar: "+err.Error())
	}
	return nil
}

func appendAnnounceAudit(stateDir string, entry map[string]any) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return wireUnavailable("audit_write_failed", "cannot create the announce state directory")
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return wireUnavailable("audit_write_failed", "cannot marshal the announce audit line")
	}
	file, err := os.OpenFile(filepath.Join(stateDir, AnnounceAuditFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return wireUnavailable("audit_write_failed", "cannot open the announce audit file")
	}
	defer file.Close()
	if _, err := file.Write(append(line, '\n')); err != nil {
		return wireUnavailable("audit_write_failed", "cannot append the announce audit line")
	}
	if err := file.Sync(); err != nil {
		return wireUnavailable("audit_write_failed", "cannot fsync the announce audit line")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Bundle parsing
// ---------------------------------------------------------------------------

var wireBundleKeys = []string{"format", "bundle_id", "signer_realm", "realm", "created_at", "expires_at", "grants", "revokes", "sig"}
var wireBundleBodyKeys = wireBundleKeys[:8]

type wireBundle struct {
	BundleID    string
	Kind        string
	SignerRealm string
	Realm       string
	CreatedAt   string
	ExpiresAt   string
	Grants      []map[string]any
	Revokes     []map[string]any
	GrantDup    int
	RevokeDup   int
}

func wireBundleArray(root map[string]any, key string) ([]any, *rikWireError) {
	value, ok := wireArray(root[key])
	if !ok {
		return nil, wireProto("bundle_shape", "bundle."+key+" must be an array")
	}
	if len(value) > WireMaxRecords {
		return nil, wireProto("bundle_too_many_records", "bundle."+key+" has too many records")
	}
	return value, nil
}

func parseWireBundle(raw []byte, localRealm string, trust *TrustStore, keyring *rikKeyring, now time.Time) (*wireBundle, *rikWireError) {
	if len(raw) > WireMaxBundle {
		return nil, wireProto("bundle_too_large", "bundle is larger than the wire limit")
	}
	root, err := DecodeStrictObject(raw)
	if err != nil {
		return nil, wireProto("bundle_json", "bundle is not strict JSON: "+err.Error())
	}
	if !exactKeys(root, wireBundleKeys) {
		return nil, wireProto("bundle_shape", "bundle has unknown or missing top-level fields")
	}
	format, _ := wireString(root["format"])
	if format != "mf-rik-bundle/1" {
		return nil, wireProto("bundle_format", "bundle.format must be mf-rik-bundle/1")
	}
	bundleID, _ := wireString(root["bundle_id"])
	if !wireBundleIDRE.MatchString(bundleID) {
		return nil, wireProto("bundle_id", "bundle.bundle_id must be bundle-<uuidv7>")
	}
	signerRealm, _ := wireString(root["signer_realm"])
	realm, _ := wireString(root["realm"])
	if !ValidRealm(signerRealm) {
		return nil, wireProto("bundle_signer_realm", "bundle.signer_realm is not a valid realm")
	}
	if !ValidRealm(realm) {
		return nil, wireProto("bundle_realm", "bundle.realm is not a valid realm")
	}
	if realm != localRealm {
		return nil, wirePolicy("bundle_realm_mismatch", "bundle targets another realm")
	}
	createdAt, ok := canonicalTimestamp(root["created_at"])
	if !ok {
		return nil, wireProto("bundle_timestamp", "bundle.created_at is not canonical")
	}
	expiresAt, ok := canonicalTimestamp(root["expires_at"])
	if !ok {
		return nil, wireProto("bundle_timestamp", "bundle.expires_at is not canonical")
	}
	created, errCreated := time.Parse("2006-01-02T15:04:05.000Z", createdAt)
	expires, errExpires := time.Parse("2006-01-02T15:04:05.000Z", expiresAt)
	if errCreated != nil || errExpires != nil || created.After(expires) {
		return nil, wireProto("bundle_timestamp", "bundle timestamps are invalid")
	}
	if expires.Sub(created) > 30*24*time.Hour {
		return nil, wirePolicy("bundle_expired", "bundle window exceeds 30 days")
	}
	if now.Before(created) {
		return nil, wirePolicy("bundle_not_yet_valid", "bundle.created_at is in the future")
	}
	if now.After(expires) {
		return nil, wirePolicy("bundle_expired", "bundle has expired")
	}

	grantsRaw, wireErr := wireBundleArray(root, "grants")
	if wireErr != nil {
		return nil, wireErr
	}
	revokesRaw, wireErr := wireBundleArray(root, "revokes")
	if wireErr != nil {
		return nil, wireErr
	}
	if len(grantsRaw)+len(revokesRaw) > WireMaxRecords {
		return nil, wireProto("bundle_too_many_records", "bundle carries too many records")
	}
	if len(grantsRaw)+len(revokesRaw) == 0 {
		return nil, wireProto("bundle_empty", "bundle carries no records")
	}
	if len(grantsRaw) > 0 && len(revokesRaw) > 0 {
		return nil, wireProto("bundle_scope", "a wire bundle carries grants or revokes, never both")
	}
	kind := "grant"
	if len(revokesRaw) > 0 {
		kind = "revoke"
	}

	sig, ok := wireMap(root["sig"])
	if !ok || !exactKeys(sig, peerSigKeys) {
		return nil, wireProto("bundle_signature_shape", "bundle.sig must be an object")
	}
	alg, _ := wireString(sig["alg"])
	if alg != "Ed25519" {
		return nil, wireProto("bundle_signature_shape", "bundle.sig.alg must be Ed25519")
	}
	signer := trust.realm(signerRealm)
	if signer == nil {
		return nil, wireDenied("bundle_signer_unpinned", "bundle signer realm is not pinned")
	}
	signerAccepted, keyringErr := acceptedRikKeys(keyring, trust, signerRealm, now)
	if keyringErr != nil {
		return nil, keyringErr
	}
	signerKnown := knownRikKeys(keyring, trust, signerRealm)
	if problem := rikSignatureProblem(signerAccepted, signerKnown, root, wireBundleBodyKeys, "bundle_key_mismatch", "bundle_key_retired", "bundle_signature_invalid"); problem != "" {
		return nil, wireDenied(problem, "bundle signature key is not accepted")
	}

	bundle := &wireBundle{
		BundleID:    bundleID,
		Kind:        kind,
		SignerRealm: signerRealm,
		Realm:       realm,
		CreatedAt:   createdAt,
		ExpiresAt:   expiresAt,
	}
	grantSeen := map[string][]byte{}
	for _, item := range grantsRaw {
		record, ok := wireMap(item)
		if !ok || !validatePeerGrantRecord(record) {
			return nil, wireProto("grant_invalid", "grant record is invalid")
		}
		if toRealm, _ := wireString(record["to_realm"]); toRealm != localRealm {
			return nil, wireDenied("grant_target_mismatch", "grant record targets another realm")
		}
		fromRealm, _ := wireString(record["from_realm"])
		if fromRealm != signerRealm {
			return nil, wirePolicy("bundle_relay_unsupported", "wire bundles require signer_realm == every record issuer")
		}
		pinned := trust.realm(fromRealm)
		if pinned == nil {
			return nil, wireDenied("grant_issuer_unpinned", "grant issuer realm is not pinned")
		}
		grantAccepted, keyringErr := acceptedRikKeys(keyring, trust, fromRealm, now)
		if keyringErr != nil {
			return nil, keyringErr
		}
		grantKnown := knownRikKeys(keyring, trust, fromRealm)
		if problem := rikSignatureProblem(grantAccepted, grantKnown, record, peerGrantBodyKeys, "grant_signature_invalid", "grant_key_retired", "grant_signature_invalid"); problem != "" {
			return nil, wireDenied(problem, "grant record signature is not accepted")
		}
		validUntil, ok := canonicalTimestamp(record["valid_until"])
		if !ok {
			return nil, wireProto("grant_invalid", "grant.valid_until is not canonical")
		}
		validUntilTime, err := time.Parse("2006-01-02T15:04:05.000Z", validUntil)
		if err != nil || now.After(validUntilTime) {
			return nil, wirePolicy("grant_expired", "grant window has ended")
		}
		canonical, err := CanonicalizeJSON(record)
		if err != nil {
			return nil, wireProto("grant_invalid", "grant record cannot be canonicalized")
		}
		grantID, _ := wireString(record["grant_id"])
		if existing, seen := grantSeen[grantID]; seen {
			if bytes.Equal(existing, canonical) {
				bundle.GrantDup++
				continue
			}
			return nil, wireProto("bundle_duplicate_conflict", "bundle carries conflicting grant records")
		}
		grantSeen[grantID] = canonical
		bundle.Grants = append(bundle.Grants, record)
	}

	revokeSeen := map[string][]byte{}
	for _, item := range revokesRaw {
		record, ok := wireMap(item)
		if !ok || !validatePeerRevokeRecord(record) {
			return nil, wireProto("revoke_invalid", "revoke record is invalid")
		}
		if toRealm, _ := wireString(record["to_realm"]); toRealm != localRealm {
			return nil, wireDenied("revoke_target_mismatch", "revoke record targets another realm")
		}
		fromRealm, _ := wireString(record["from_realm"])
		if fromRealm != signerRealm {
			return nil, wirePolicy("bundle_relay_unsupported", "wire bundles require signer_realm == every record issuer")
		}
		pinned := trust.realm(fromRealm)
		if pinned == nil {
			return nil, wireDenied("revoke_issuer_unpinned", "revoke issuer realm is not pinned")
		}
		revokeAccepted, keyringErr := acceptedRikKeys(keyring, trust, fromRealm, now)
		if keyringErr != nil {
			return nil, keyringErr
		}
		revokeKnown := knownRikKeys(keyring, trust, fromRealm)
		if problem := rikSignatureProblem(revokeAccepted, revokeKnown, record, peerRevokeBodyKeys, "revoke_signature_invalid", "revoke_key_retired", "revoke_signature_invalid"); problem != "" {
			return nil, wireDenied(problem, "revoke record signature is not accepted")
		}
		revokedAt, ok := canonicalTimestamp(record["revoked_at"])
		if !ok {
			return nil, wireProto("revoke_invalid", "revoke.revoked_at is not canonical")
		}
		revokedTime, err := time.Parse("2006-01-02T15:04:05.000Z", revokedAt)
		if err != nil || revokedTime.After(now) {
			return nil, wirePolicy("revoke_not_yet_valid", "revoke.revoked_at is in the future")
		}
		canonical, err := CanonicalizeJSON(record)
		if err != nil {
			return nil, wireProto("revoke_invalid", "revoke record cannot be canonicalized")
		}
		grantID, _ := wireString(record["grant_id"])
		if existing, seen := revokeSeen[grantID]; seen {
			if bytes.Equal(existing, canonical) {
				bundle.RevokeDup++
				continue
			}
			return nil, wireProto("bundle_duplicate_conflict", "bundle carries conflicting revoke records")
		}
		revokeSeen[grantID] = canonical
		bundle.Revokes = append(bundle.Revokes, record)
	}
	return bundle, nil
}

// ---------------------------------------------------------------------------
// Import planning (no writes)
// ---------------------------------------------------------------------------

type wireCounts struct {
	GrantsAdded      int
	GrantsUpdated    int
	GrantsUnchanged  int
	GrantsDuplicate  int
	RevokesAdded     int
	RevokesUnchanged int
	RevokesDuplicate int
}

type wirePlanRecord struct {
	Kind    string
	GrantID string
	Action  string
	Revoked bool
}

func grantRevokeBindsWire(grant, revoke map[string]any) bool {
	for _, key := range []string{"from_realm", "to_realm", "from_role", "to_role"} {
		left, _ := wireString(grant[key])
		right, _ := wireString(revoke[key])
		if left != right {
			return false
		}
	}
	return true
}

func wireEpoch(record map[string]any, key string) int64 {
	value, ok := wireInt(record[key])
	if !ok {
		return 0
	}
	return value
}

func planWireBundle(bundle *wireBundle, stateDir, realm string) (*peerGrantStore, wireCounts, []wirePlanRecord, bool, *rikWireError) {
	store, storeErr := loadPeerGrantStore(stateDir, realm)
	if store == nil {
		if storeErr == "missing" {
			store = &peerGrantStore{grants: map[string]map[string]any{}, revokes: map[string]map[string]any{}}
		} else {
			return nil, wireCounts{}, nil, false, wireUnavailable("peer_grant_store_invalid", "peer grant store exists but is invalid")
		}
	}
	counts := wireCounts{GrantsDuplicate: bundle.GrantDup, RevokesDuplicate: bundle.RevokeDup}
	plan := make([]wirePlanRecord, 0, len(bundle.Grants)+len(bundle.Revokes))

	for _, record := range bundle.Grants {
		grantID, _ := wireString(record["grant_id"])
		revoked := false
		if _, ok := store.revokes[grantID]; ok {
			revoked = true
			if !grantRevokeBindsWire(record, store.revokes[grantID]) {
				return nil, wireCounts{}, nil, false, wirePolicy("grant_revoke_binding_mismatch", "grant does not bind the revoke already on file")
			}
		}
		action := "add"
		existing := store.grants[grantID]
		if existing == nil {
			counts.GrantsAdded++
		} else {
			existingBytes, errExisting := CanonicalizeJSON(existing)
			incomingBytes, errIncoming := CanonicalizeJSON(record)
			if errExisting == nil && errIncoming == nil && bytes.Equal(existingBytes, incomingBytes) {
				counts.GrantsUnchanged++
				action = "unchanged"
			} else {
				existingRole := wireEpoch(existing, "role_epoch")
				existingRegistry := wireEpoch(existing, "registry_epoch")
				incomingRole := wireEpoch(record, "role_epoch")
				incomingRegistry := wireEpoch(record, "registry_epoch")
				if incomingRole < existingRole || incomingRegistry < existingRegistry {
					return nil, wireCounts{}, nil, false, &rikWireError{Code: "E_FENCE_STALE", Reason: "grant_epoch_rollback", Message: "incoming grant would roll an epoch back"}
				}
				if incomingRole == existingRole && incomingRegistry == existingRegistry {
					return nil, wireCounts{}, nil, false, &rikWireError{Code: "E_FENCE_STALE", Reason: "grant_epoch_conflict", Message: "a changed grant needs a higher epoch"}
				}
				counts.GrantsUpdated++
				action = "update"
			}
		}
		if action != "unchanged" {
			store.grants[grantID] = record
		}
		plan = append(plan, wirePlanRecord{Kind: "grant", GrantID: grantID, Action: action, Revoked: revoked})
	}

	for _, record := range bundle.Revokes {
		grantID, _ := wireString(record["grant_id"])
		if existing := store.grants[grantID]; existing != nil && !grantRevokeBindsWire(existing, record) {
			return nil, wireCounts{}, nil, false, wirePolicy("revoke_binding_mismatch", "revoke does not bind the confirmed grant")
		}
		action := "add"
		existing := store.revokes[grantID]
		if existing == nil {
			counts.RevokesAdded++
		} else {
			existingBytes, errExisting := CanonicalizeJSON(existing)
			incomingBytes, errIncoming := CanonicalizeJSON(record)
			same := errExisting == nil && errIncoming == nil && bytes.Equal(existingBytes, incomingBytes)
			binds := grantRevokeBindsWire(existing, record) && grantRevokeBindsWire(record, existing)
			if same || binds {
				counts.RevokesUnchanged++
				action = "unchanged"
			} else {
				return nil, wireCounts{}, nil, false, wirePolicy("revoke_conflict", "a different revoke is already on file")
			}
		}
		if action != "unchanged" {
			store.revokes[grantID] = record
		}
		plan = append(plan, wirePlanRecord{Kind: "revoke", GrantID: grantID, Action: action})
	}
	changed := counts.GrantsAdded+counts.GrantsUpdated+counts.RevokesAdded > 0
	return store, counts, plan, changed, nil
}

func storeStateDigestWire(store *peerGrantStore) (string, *rikWireError) {
	grantIDs := make([]string, 0, len(store.grants))
	for grantID := range store.grants {
		grantIDs = append(grantIDs, grantID)
	}
	sort.Strings(grantIDs)
	grants := make([]any, 0, len(grantIDs))
	for _, grantID := range grantIDs {
		record := store.grants[grantID]
		raw, err := CanonicalizeJSON(record)
		if err != nil {
			return "", wireUnavailable("peer_grant_store_invalid", "grant record cannot be canonicalized")
		}
		grants = append(grants, map[string]any{
			"grant_id":       grantID,
			"role_epoch":     record["role_epoch"],
			"registry_epoch": record["registry_epoch"],
			"sha256":         wireSHA256Hex(raw),
		})
	}
	revokeIDs := make([]string, 0, len(store.revokes))
	for grantID := range store.revokes {
		revokeIDs = append(revokeIDs, grantID)
	}
	sort.Strings(revokeIDs)
	revokes := make([]any, 0, len(revokeIDs))
	for _, grantID := range revokeIDs {
		raw, err := CanonicalizeJSON(store.revokes[grantID])
		if err != nil {
			return "", wireUnavailable("peer_grant_store_invalid", "revoke record cannot be canonicalized")
		}
		revokes = append(revokes, map[string]any{"grant_id": grantID, "sha256": wireSHA256Hex(raw)})
	}
	canonical, err := CanonicalizeJSON(map[string]any{"grants": grants, "revokes": revokes})
	if err != nil {
		return "", wireUnavailable("peer_grant_store_invalid", "state digest cannot be canonicalized")
	}
	return "sha256:" + wireSHA256Hex(canonical), nil
}

func storeStateDigestAtWire(stateDir, realm string) (string, *rikWireError) {
	store, storeErr := loadPeerGrantStore(stateDir, realm)
	if store == nil {
		if storeErr == "missing" {
			store = &peerGrantStore{grants: map[string]map[string]any{}, revokes: map[string]map[string]any{}}
		} else {
			return "", wireUnavailable("peer_grant_store_invalid", "peer grant store is invalid")
		}
	}
	return storeStateDigestWire(store)
}

// ---------------------------------------------------------------------------
// mf-rik-sync/1
// ---------------------------------------------------------------------------

var wireSyncKeys = []string{"format", "sync_id", "signer_realm", "realm", "op", "created_at", "expires_at", "state_digest", "bundles", "sig"}
var wireSyncBodyKeys = wireSyncKeys[:9]
var wireSyncBundleKeys = []string{"bundle_id", "sha256", "kind", "records"}

type wireSyncBundle struct {
	BundleID string
	SHA256   string
	Kind     string
	Records  int
}

type wireSync struct {
	SyncID      string
	SignerRealm string
	Realm       string
	Op          string
	CreatedAt   string
	ExpiresAt   string
	StateDigest *string
	Bundles     []wireSyncBundle
}

func parseWireSyncDocument(raw []byte, localRealm string, trust *TrustStore, keyring *rikKeyring, now time.Time) (*wireSync, *rikWireError) {
	if len(raw) > WireMaxBundle {
		return nil, wireProto("announce_too_large", "sync document is too large")
	}
	root, err := DecodeStrictObject(raw)
	if err != nil {
		return nil, wireProto("announce_json", "sync document is not strict JSON: "+err.Error())
	}
	if !exactKeys(root, wireSyncKeys) {
		return nil, wireProto("announce_shape", "sync document has unknown or missing fields")
	}
	format, _ := wireString(root["format"])
	if format != SyncFormat {
		return nil, wireProto("announce_format", "sync format must be "+SyncFormat)
	}
	syncID, _ := wireString(root["sync_id"])
	if !wireSyncIDRE.MatchString(syncID) {
		return nil, wireProto("announce_sync_id", "sync_id must be sync-<uuidv7>")
	}
	signerRealm, _ := wireString(root["signer_realm"])
	realm, _ := wireString(root["realm"])
	if !ValidRealm(signerRealm) || !ValidRealm(realm) {
		return nil, wireProto("announce_realm", "sync realms are invalid")
	}
	if realm != localRealm {
		return nil, wirePolicy("announce_wrong_realm", "sync targets another realm")
	}
	op, _ := wireString(root["op"])
	switch op {
	case "digest", "manifest", "request", "complete":
	default:
		return nil, wireProto("announce_op", "sync op is invalid")
	}
	createdAt, ok := canonicalTimestamp(root["created_at"])
	if !ok {
		return nil, wireProto("announce_timestamp", "sync.created_at is not canonical")
	}
	expiresAt, ok := canonicalTimestamp(root["expires_at"])
	if !ok {
		return nil, wireProto("announce_timestamp", "sync.expires_at is not canonical")
	}
	created, errCreated := time.Parse("2006-01-02T15:04:05.000Z", createdAt)
	expires, errExpires := time.Parse("2006-01-02T15:04:05.000Z", expiresAt)
	if errCreated != nil || errExpires != nil || created.After(expires) {
		return nil, wireProto("announce_timestamp", "sync timestamps are invalid")
	}
	if now.Before(created) {
		return nil, wirePolicy("announce_not_yet_valid", "sync document is not yet valid")
	}
	if now.After(expires) {
		return nil, wirePolicy("announce_expired", "sync document has expired")
	}

	var stateDigest *string
	if value := root["state_digest"]; value != nil {
		text, ok := wireString(value)
		if !ok || !wireSHA256PRE.MatchString(text) {
			return nil, wireProto("announce_digest", "state_digest must be sha256:<64 hex> or null")
		}
		stateDigest = &text
	} else if op == "digest" || op == "manifest" {
		return nil, wireProto("announce_digest", op+" requires state_digest")
	}

	bundlesRaw, ok := wireArray(root["bundles"])
	if !ok || len(bundlesRaw) > WireMaxRecords {
		return nil, wireProto("announce_bundles", "bundles must be an array of at most 256 entries")
	}
	seenIDs := map[string]bool{}
	bundles := make([]wireSyncBundle, 0, len(bundlesRaw))
	for _, item := range bundlesRaw {
		entry, ok := wireMap(item)
		if !ok || !exactKeys(entry, wireSyncBundleKeys) {
			return nil, wireProto("announce_bundles", "bundle entry has wrong fields")
		}
		bundleID, _ := wireString(entry["bundle_id"])
		if !wireBundleIDRE.MatchString(bundleID) || seenIDs[bundleID] {
			return nil, wireProto("announce_bundles", "bundle entry id is invalid or duplicated")
		}
		seenIDs[bundleID] = true
		hash, _ := wireString(entry["sha256"])
		if !wireSHA256RE.MatchString(hash) {
			return nil, wireProto("announce_bundles", "bundle entry sha256 is invalid")
		}
		kind, _ := wireString(entry["kind"])
		if kind != "grant" && kind != "revoke" {
			return nil, wireProto("announce_bundles", "bundle entry kind is invalid")
		}
		records, ok := wireInt(entry["records"])
		if !ok || records < 1 || records > WireMaxRecords {
			return nil, wireProto("announce_bundles", "bundle entry records is invalid")
		}
		bundles = append(bundles, wireSyncBundle{BundleID: bundleID, SHA256: hash, Kind: kind, Records: int(records)})
	}

	sig, ok := wireMap(root["sig"])
	if !ok || !exactKeys(sig, peerSigKeys) {
		return nil, wireDenied("announce_signature_invalid", "sync sig must be an object")
	}
	if alg, _ := wireString(sig["alg"]); alg != "Ed25519" {
		return nil, wireDenied("announce_signature_invalid", "sync sig.alg must be Ed25519")
	}
	signer := trust.realm(signerRealm)
	if signer == nil {
		return nil, wireDenied("announce_signer_unpinned", "sync signer realm is not pinned")
	}
	signerAccepted, keyringErr := acceptedRikKeys(keyring, trust, signerRealm, now)
	if keyringErr != nil {
		return nil, keyringErr
	}
	signerKnown := knownRikKeys(keyring, trust, signerRealm)
	if problem := rikSignatureProblem(signerAccepted, signerKnown, root, wireSyncBodyKeys, "announce_signature_invalid", "announce_key_retired", "announce_signature_invalid"); problem != "" {
		return nil, wireDenied(problem, "sync signature key is not accepted")
	}
	return &wireSync{
		SyncID:      syncID,
		SignerRealm: signerRealm,
		Realm:       realm,
		Op:          op,
		CreatedAt:   createdAt,
		ExpiresAt:   expiresAt,
		StateDigest: stateDigest,
		Bundles:     bundles,
	}, nil
}

// ---------------------------------------------------------------------------
// Error mapping + handler
// ---------------------------------------------------------------------------

var wireProtoReasons = map[string]bool{
	"bundle_json": true, "bundle_shape": true, "bundle_format": true, "bundle_id": true,
	"bundle_signature_shape": true, "bundle_timestamp": true, "bundle_empty": true,
	"bundle_too_large": true, "bundle_too_many_records": true,
	"grant_invalid": true, "revoke_invalid": true, "timestamp_invalid": true,
}

var wirePolicyReasons = map[string]bool{
	"bundle_expired": true, "bundle_not_yet_valid": true, "bundle_id_conflict": true,
	"bundle_relay_unsupported": true, "bundle_scope": true, "grant_expired": true,
	"grant_revoked": true, "revoke_not_yet_valid": true, "grant_revoke_binding_mismatch": true,
	"revoke_binding_mismatch": true, "revoke_conflict": true, "rotation_not_yet_valid": true,
}

var wireDeniedReasons = map[string]bool{
	"bundle_signer_unpinned": true, "bundle_key_mismatch": true, "bundle_key_retired": true,
	"bundle_realm_mismatch": true,
	"grant_issuer_unpinned": true, "grant_key_retired": true,
	"revoke_issuer_unpinned": true, "revoke_key_retired": true,
	"grant_target_mismatch": true, "revoke_target_mismatch": true,
	"announce_signer_unpinned": true, "announce_key_retired": true,
	"keyring_pin_mismatch": true, "keyring_chain_broken": true,
	"keyring_active_mismatch": true, "keyring_realm_unpinned": true,
}

func mapWireError(err *rikWireError) (string, string) {
	code := err.Code
	reason := err.Reason
	if reason == "grant_signature_invalid" || reason == "revoke_signature_invalid" {
		reason = "record_signature_invalid"
	}
	switch {
	case reason == "bundle_signature_invalid" || reason == "announce_signature_invalid" || reason == "record_signature_invalid" || reason == "rotation_signature_invalid":
		code = "E_SIGNATURE"
	case wireDeniedReasons[reason]:
		code = "E_REALM_DENIED"
	case wirePolicyReasons[reason]:
		code = "E_POLICY"
	case wireProtoReasons[reason]:
		code = "E_PROTO"
	case reason == "peer_grant_store_invalid" || reason == "keyring_invalid" || reason == "keyring_unreadable":
		code = "E_UNAVAILABLE"
	}
	return code, reason
}

// AnnounceResult is the outcome of one control message.
type AnnounceResult struct {
	State  string
	Code   string
	Detail map[string]any
}

// IsAnnounceEnvelope reports whether an admitted envelope is the reserved
// announcement control message.
func IsAnnounceEnvelope(envelope map[string]any) bool {
	if topic, _ := wireString(envelope["topic"]); topic != "peer" {
		return false
	}
	if bodyType, _ := wireString(envelope["body_type"]); bodyType != "application/json" {
		return false
	}
	if _, ok := wireString(envelope["body"]); !ok {
		return false
	}
	to, ok := wireMap(envelope["to"])
	if !ok {
		return false
	}
	kind, _ := wireString(to["kind"])
	id, _ := wireString(to["id"])
	return kind == "role" && id == AuthorityRole
}

func announceCapabilityList(mode string) []string {
	if mode == "off" || mode == "" {
		return nil
	}
	return []string{"rik-bundle/1", "rik-sync/1"}
}

func wireCountsMap(counts wireCounts) map[string]any {
	return map[string]any{
		"grants_added":      counts.GrantsAdded,
		"grants_updated":    counts.GrantsUpdated,
		"grants_unchanged":  counts.GrantsUnchanged,
		"grants_duplicate":  counts.GrantsDuplicate,
		"revokes_added":     counts.RevokesAdded,
		"revokes_unchanged": counts.RevokesUnchanged,
		"revokes_duplicate": counts.RevokesDuplicate,
	}
}

func wirePlanMaps(plan []wirePlanRecord) []any {
	out := make([]any, 0, len(plan))
	for _, item := range plan {
		record := map[string]any{"kind": item.Kind, "grant_id": item.GrantID, "action": item.Action}
		if item.Kind == "grant" {
			record["revoked"] = item.Revoked
		}
		out = append(out, record)
	}
	return out
}

func wireReject(code, reason, message string, extra map[string]any) *AnnounceResult {
	detail := map[string]any{"reason": reason}
	for key, value := range extra {
		detail[key] = value
	}
	return &AnnounceResult{State: "rejected", Code: code, Detail: detail}
}

func auditAnnounceRejected(announceStateDir, realm, mode, now string, envelope map[string]any, result *AnnounceResult) {
	entry := map[string]any{
		"at":          now,
		"op":          "peer-announce.received",
		"realm":       realm,
		"mode":        mode,
		"envelope_id": envelope["id"],
		"decision":    "rejected",
		"code":        result.Code,
		"reason":      result.Detail["reason"],
	}
	if from, ok := wireMap(envelope["from"]); ok {
		entry["signer_realm"] = from["realm"]
	}
	_ = appendAnnounceAudit(announceStateDir, entry)
}

// HandleAnnounceEnvelope handles one announcement envelope. The caller has
// already admitted the envelope and recorded its dedup key; this function does
// not write the confirmed store in observe mode.
func HandleAnnounceEnvelope(envelope map[string]any, stateDir, announceStateDir, realm string, trust *TrustStore, keyring *rikKeyring, mode string, now time.Time) *AnnounceResult {
	at := timestamp(now)
	validMode := false
	for _, candidate := range AnnounceModes {
		if mode == candidate {
			validMode = true
			break
		}
	}
	if !validMode {
		result := wireReject("E_UNSUPPORTED", "announce_mode", "unknown announcement mode", nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	if mode == "off" {
		result := wireReject("E_UNSUPPORTED", "announce_disabled", "announcements are disabled in this realm", nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	if !IsAnnounceEnvelope(envelope) {
		result := wireReject("E_UNSUPPORTED", "announce_unsupported", "not an announcement control message", nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	to, _ := wireMap(envelope["to"])
	if toRealm, _ := wireString(to["realm"]); toRealm != realm {
		result := wireReject("E_REALM_DENIED", "announce_wrong_realm", "control message targets another realm", nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}

	sidecar, sidecarErr := loadAnnounceSidecar(announceStateDir, realm, at)
	body, _ := wireString(envelope["body"])
	bytes := []byte(body)
	root, err := DecodeStrictObject(bytes)
	if err != nil {
		result := wireReject("E_PROTO", "bundle_json", "announcement body is not strict JSON", nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	format, _ := wireString(root["format"])
	if format != "mf-rik-bundle/1" && format != SyncFormat {
		result := wireReject("E_UNSUPPORTED", "announce_version", "unsupported announcement format", nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}

	if format == SyncFormat {
		parsed, wireErr := parseWireSyncDocument(bytes, realm, trust, keyring, now)
		if wireErr != nil {
			code, reason := mapWireError(wireErr)
			result := wireReject(code, reason, wireErr.Message, nil)
			auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
			return result
		}
		return handleAnnounceSync(envelope, parsed, stateDir, announceStateDir, realm, mode, at, now, sidecar, sidecarErr)
	}

	bundle, wireErr := parseWireBundle(bytes, realm, trust, keyring, now)
	if wireErr != nil {
		code, reason := mapWireError(wireErr)
		result := wireReject(code, reason, wireErr.Message, nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	from, _ := wireMap(envelope["from"])
	fromRealm, _ := wireString(from["realm"])
	if bundle.SignerRealm != fromRealm {
		result := wireReject("E_REALM_DENIED", "announce_signer_mismatch", "bundle.signer_realm must equal envelope.from.realm (no relay)", nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	hash := wireSHA256Hex(bytes)
	issuer := announceIssuerEntry(sidecar, bundle.SignerRealm)
	if seen := issuer.SeenBundles[bundle.BundleID]; seen != nil {
		if seen.SHA256 != hash {
			result := wireReject("E_POLICY", "bundle_id_conflict", "the same bundle_id was seen with different bytes", nil)
			auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
			return result
		}
		if sidecarErr == "invalid" {
			if err := saveAnnounceSidecar(announceStateDir, realm, sidecar, now); err != nil {
				code, reason := mapWireError(err.(*rikWireError))
				return wireReject(code, reason, err.Error(), nil)
			}
		}
		entry := map[string]any{
			"at": at, "op": "peer-announce.received", "realm": realm, "mode": mode,
			"envelope_id": envelope["id"], "signer_realm": fromRealm,
			"decision": "duplicate", "bundle_id": bundle.BundleID, "sha256": hash,
		}
		if err := appendAnnounceAudit(announceStateDir, entry); err != nil {
			code, reason := mapWireError(err.(*rikWireError))
			return wireReject(code, reason, err.Error(), nil)
		}
		return &AnnounceResult{State: "accepted", Detail: map[string]any{
			"mode": mode, "decision": "duplicate", "duplicate": true,
			"bundle_id": bundle.BundleID, "signer_realm": bundle.SignerRealm, "sha256": hash,
		}}
	}

	store, counts, plan, changed, planErr := planWireBundle(bundle, stateDir, realm)
	if planErr != nil {
		code, reason := mapWireError(planErr)
		result := wireReject(code, reason, planErr.Message, nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	applyRevokes := mode == "enforce-revoke" && bundle.Kind == "revoke"
	if applyRevokes {
		if changed {
			if err := savePeerGrantStore(stateDir, realm, store, at); err != nil {
				code, reason := mapWireError(err)
				result := wireReject(code, reason, err.Message, nil)
				auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
				return result
			}
		}
		for _, record := range bundle.Revokes {
			grantID, _ := wireString(record["grant_id"])
			issuer.LocalDenies[grantID] = &localDeny{At: at, Reason: "revoked"}
		}
		peerAudit := map[string]any{
			"at": at, "op": "peer-grants.revoke-import", "realm": realm, "source": "wire",
			"bundle_id": bundle.BundleID, "signer_realm": bundle.SignerRealm,
			"bundle_created_at": bundle.CreatedAt, "bundle_expires_at": bundle.ExpiresAt,
			"dry_run": false, "changed": changed,
			"counts": wireCountsMap(counts), "records": wirePlanMaps(plan),
		}
		if err := appendPeerGrantAudit(stateDir, peerAudit); err != nil {
			code, reason := mapWireError(err)
			result := wireReject(code, reason, err.Message, nil)
			auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
			return result
		}
	}
	issuer.SeenBundles[bundle.BundleID] = &seenBundle{
		At:        at,
		ExpiresAt: bundle.ExpiresAt,
		Kind:      bundle.Kind,
		Records:   len(bundle.Grants) + len(bundle.Revokes),
		SHA256:    hash,
	}
	if err := saveAnnounceSidecar(announceStateDir, realm, sidecar, now); err != nil {
		code, reason := mapWireError(err.(*rikWireError))
		result := wireReject(code, reason, err.Error(), nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	decision := "would-apply"
	if applyRevokes {
		decision = "applied"
	}
	entry := map[string]any{
		"at": at, "op": "peer-announce.received", "realm": realm, "mode": mode,
		"envelope_id": envelope["id"], "signer_realm": fromRealm,
		"decision": decision, "bundle_id": bundle.BundleID, "bundle_kind": bundle.Kind,
		"bundle_expires_at": bundle.ExpiresAt, "sha256": hash, "changed": changed,
		"counts": wireCountsMap(counts), "records": wirePlanMaps(plan),
	}
	if applyRevokes {
		entry["applied"] = changed
	}
	if sidecarErr == "invalid" {
		entry["warning"] = "announce_sidecar_corrupt"
	}
	if err := appendAnnounceAudit(announceStateDir, entry); err != nil {
		code, reason := mapWireError(err.(*rikWireError))
		return wireReject(code, reason, err.Error(), nil)
	}
	detail := map[string]any{
		"mode": mode, "decision": decision, "duplicate": false,
		"bundle_id": bundle.BundleID, "signer_realm": bundle.SignerRealm, "sha256": hash,
		"changed": changed, "counts": wireCountsMap(counts), "records": wirePlanMaps(plan),
	}
	if applyRevokes {
		detail["applied"] = changed
	}
	return &AnnounceResult{State: "accepted", Detail: detail}
}

func handleAnnounceSync(envelope map[string]any, parsed *wireSync, stateDir, announceStateDir, realm, mode, at string, now time.Time, sidecar *announceSidecar, sidecarErr string) *AnnounceResult {
	from, _ := wireMap(envelope["from"])
	fromRealm, _ := wireString(from["realm"])
	if parsed.SignerRealm != fromRealm {
		result := wireReject("E_REALM_DENIED", "announce_signer_mismatch", "sync signer must equal envelope.from.realm", nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	issuer := announceIssuerEntry(sidecar, parsed.SignerRealm)
	audit := map[string]any{
		"at": at, "op": "peer-announce.received", "realm": realm, "mode": mode,
		"envelope_id": envelope["id"], "signer_realm": parsed.SignerRealm,
		"decision": "sync-" + parsed.Op, "sync_id": parsed.SyncID,
	}
	detail := map[string]any{"mode": mode, "decision": "sync-" + parsed.Op, "sync_id": parsed.SyncID}

	switch parsed.Op {
	case "digest":
		localDigest, digestErr := storeStateDigestAtWire(stateDir, realm)
		if digestErr != nil {
			code, reason := mapWireError(digestErr)
			result := wireReject(code, reason, digestErr.Message, nil)
			auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
			return result
		}
		match := parsed.StateDigest != nil && localDigest == *parsed.StateDigest
		issuer.LastDigest = parsed.StateDigest
		detail["match"] = match
		if parsed.StateDigest != nil {
			detail["state_digest"] = *parsed.StateDigest
			audit["state_digest"] = *parsed.StateDigest
		} else {
			detail["state_digest"] = nil
		}
		detail["local_digest"] = localDigest
		audit["local_digest"] = localDigest
		audit["match"] = match
		if !match {
			audit["warning"] = "announce_digest_mismatch"
		}
	case "manifest":
		localDigest, digestErr := storeStateDigestAtWire(stateDir, realm)
		if digestErr != nil {
			code, reason := mapWireError(digestErr)
			result := wireReject(code, reason, digestErr.Message, nil)
			auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
			return result
		}
		match := parsed.StateDigest != nil && localDigest == *parsed.StateDigest
		seen := make([]string, 0, len(parsed.Bundles))
		missing := make([]string, 0, len(parsed.Bundles))
		for _, item := range parsed.Bundles {
			if entry := issuer.SeenBundles[item.BundleID]; entry != nil && entry.SHA256 == item.SHA256 {
				seen = append(seen, item.BundleID)
			} else {
				missing = append(missing, item.BundleID)
			}
		}
		issuer.LastDigest = parsed.StateDigest
		issuer.PendingSets[parsed.SyncID] = &pendingSet{Seen: seen, Expected: len(parsed.Bundles), ExpiresAt: parsed.ExpiresAt}
		detail["match"] = match
		detail["total"] = len(parsed.Bundles)
		detail["seen"] = seen
		detail["missing"] = missing
		detail["complete"] = len(missing) == 0
		audit["total"] = len(parsed.Bundles)
		audit["seen_count"] = len(seen)
		audit["missing"] = missing
		if len(missing) > 0 {
			audit["warning"] = "announce_sync_incomplete"
		}
	case "request":
		requested := make([]string, 0, len(parsed.Bundles))
		for _, item := range parsed.Bundles {
			requested = append(requested, item.BundleID)
		}
		issuer.PendingSets[parsed.SyncID] = &pendingSet{Seen: []string{}, Expected: len(requested), ExpiresAt: parsed.ExpiresAt}
		detail["requested"] = requested
		audit["requested"] = requested
	default: // complete
		_, existed := issuer.PendingSets[parsed.SyncID]
		delete(issuer.PendingSets, parsed.SyncID)
		detail["cleared"] = existed
		audit["cleared"] = existed
	}

	if err := saveAnnounceSidecar(announceStateDir, realm, sidecar, now); err != nil {
		code, reason := mapWireError(err.(*rikWireError))
		result := wireReject(code, reason, err.Error(), nil)
		auditAnnounceRejected(announceStateDir, realm, mode, at, envelope, result)
		return result
	}
	if sidecarErr == "invalid" {
		audit["warning"] = "announce_sidecar_corrupt"
	}
	if err := appendAnnounceAudit(announceStateDir, audit); err != nil {
		code, reason := mapWireError(err.(*rikWireError))
		return wireReject(code, reason, err.Error(), nil)
	}
	return &AnnounceResult{State: "accepted", Detail: detail}
}

// AnnounceCapabilities returns the capability names this receiver advertises.
func AnnounceCapabilities(mode string) []string {
	return announceCapabilityList(mode)
}

// WireFixtureStateDigest is exported for the shared fixture test helper.
func WireFixtureStateDigest(stateDir, realm string) (string, error) {
	digest, err := storeStateDigestAtWire(stateDir, realm)
	if err != nil {
		return "", err
	}
	return digest, nil
}
