// Persisted policy mode + enforcement audit (O10: realm authority + audit).
//
// Mirrors the Node implementation (node/src/policy-state.mjs) so both impls agree
// on the on-disk format and the refusal reasons. The off/observe/enforce switch
// is realm-level: a reconnecting peer cannot talk its way into observe and a
// restart cannot silently fall back to the permissive mode.
//
// Authority: the caller must name the local realm and present the realm authority
// actor, which is the RIK key id pinned for that realm in the trust store. This is
// an operator/control-plane check; it does not verify a signature over the switch
// request, so the caller is assumed to be an authenticated local control channel.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// ModeFormat is the on-disk policy-mode format id.
const ModeFormat = "mf-policy-mode/1"

// ModeFile is the persisted mode file name inside the state directory.
const ModeFile = "policy-mode.json"

// AuditFile is the append-only enforcement audit log name.
const AuditFile = "policy-audit.jsonl"

// MaxAudit is the advisory cap mirrored from the Node implementation.
const MaxAudit = 10000

var stateRealmRE = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)

// StateError is a refused or failed mode/state operation.
type StateError struct {
	Code    string
	Reason  string
	Message string
}

func (e *StateError) Error() string { return e.Message }

func newStateError(code, reason, message string) *StateError {
	return &StateError{Code: code, Reason: reason, Message: message}
}

// ModeState is the loaded mode plus its provenance.
type ModeState struct {
	Available bool
	Mode      string
	Realm     string
	Revision  int64
	Actor     string
	UpdatedAt string
	Persisted bool
}

// ModePath is the mode file path for a state directory.
func ModePath(stateDir string) string { return filepath.Join(stateDir, ModeFile) }

// AuditPath is the audit log path for a state directory.
func AuditPath(stateDir string) string { return filepath.Join(stateDir, AuditFile) }

type modeRecord struct {
	Format    string `json:"format"`
	Realm     string `json:"realm"`
	Mode      string `json:"mode"`
	Revision  int64  `json:"revision"`
	UpdatedAt string `json:"updated_at"`
	Actor     string `json:"actor"`
}

// LoadMode reads the persisted mode. A missing file is not an error: it means no
// switch has been applied and the caller's fallback is used. A present but
// unreadable file is an error, because silently falling back would be a downgrade.
func LoadMode(stateDir, fallback string) (ModeState, error) {
	if !ValidMode(fallback) {
		return ModeState{}, newStateError("E_PROTO", "invalid_policy_mode", "mode must be off, observe or enforce")
	}
	raw, err := os.ReadFile(ModePath(stateDir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return ModeState{Available: true, Mode: fallback}, nil
		}
		return ModeState{}, newStateError("E_POLICY", "policy_mode_corrupt", "policy mode file is unreadable")
	}
	var record modeRecord
	if err := json.Unmarshal(raw, &record); err != nil || record.Format != ModeFormat {
		return ModeState{}, newStateError("E_POLICY", "policy_mode_corrupt", "policy mode file has an unknown format")
	}
	if !ValidMode(record.Mode) {
		return ModeState{}, newStateError("E_POLICY", "policy_mode_corrupt", "policy mode file has an invalid mode")
	}
	return ModeState{
		Available: true,
		Mode:      record.Mode,
		Realm:     record.Realm,
		Revision:  record.Revision,
		Actor:     record.Actor,
		UpdatedAt: record.UpdatedAt,
		Persisted: true,
	}, nil
}

// SetModeOptions is the mode switch request.
type SetModeOptions struct {
	StateDir    string
	Realm       string
	Mode        string
	Actor       string
	Now         string
	LocalRealm  string
	RIKKeyID    string
	CurrentMode string
	Apply       bool
}

// SetMode switches the realm-level policy mode after the O10 authority check and
// appends an audit entry. apply=false previews without writing.
func SetMode(opts SetModeOptions) (map[string]any, error) {
	if !stateRealmRE.MatchString(opts.Realm) {
		return nil, newStateError("E_PROTO", "invalid_realm", "realm is invalid")
	}
	if !ValidMode(opts.Mode) {
		return nil, newStateError("E_PROTO", "invalid_policy_mode", "mode must be off, observe or enforce")
	}
	if opts.Actor == "" || len(opts.Actor) > 128 {
		return nil, newStateError("E_POLICY", "mode_switch_actor_missing", "an actor is required to switch the policy mode")
	}
	servedRealm := opts.LocalRealm
	if servedRealm == "" {
		servedRealm = opts.Realm
	} else if !stateRealmRE.MatchString(servedRealm) {
		return nil, newStateError("E_PROTO", "invalid_realm", "realm is invalid")
	}
	if opts.Realm != servedRealm {
		return nil, newStateError("E_REALM_DENIED", "mode_switch_foreign_realm",
			"only the local realm authority can switch the policy mode")
	}
	if opts.RIKKeyID == "" {
		return nil, newStateError("E_POLICY", "mode_switch_authority_unknown",
			"no realm authority key is pinned for this realm")
	}
	if opts.Actor != opts.RIKKeyID {
		return nil, newStateError("E_POLICY", "mode_switch_not_authorized",
			"the actor is not the realm authority for this realm")
	}

	currentMode := opts.CurrentMode
	if currentMode == "" {
		currentMode = DefaultMode
	}
	current, err := LoadMode(opts.StateDir, currentMode)
	if err != nil {
		return nil, err
	}
	from := current.Mode
	revision := current.Revision + 1
	at := opts.Now
	if at == "" {
		at = time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
	}
	record := modeRecord{
		Format:    ModeFormat,
		Realm:     opts.Realm,
		Mode:      opts.Mode,
		Revision:  revision,
		UpdatedAt: at,
		Actor:     opts.Actor,
	}
	auditEntry := map[string]any{
		"seq":   revision,
		"at":    at,
		"op":    "policy.set-mode",
		"realm": opts.Realm,
		"actor": opts.Actor,
		"from":  from,
		"to":    opts.Mode,
	}
	if opts.Apply {
		if err := writeModeRecord(opts.StateDir, record); err != nil {
			return nil, err
		}
		if err := AppendAudit(opts.StateDir, auditEntry); err != nil {
			return nil, err
		}
	}
	return map[string]any{
		"ok":       true,
		"op":       "policy.set-mode",
		"applied":  opts.Apply,
		"realm":    opts.Realm,
		"actor":    opts.Actor,
		"from":     from,
		"to":       opts.Mode,
		"changed":  from != opts.Mode,
		"revision": revision,
		"audit":    auditEntry,
	}, nil
}

func writeModeRecord(stateDir string, record modeRecord) error {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return newStateError("E_INTERNAL", "policy_mode_write_failed", err.Error())
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return newStateError("E_INTERNAL", "policy_mode_write_failed", err.Error())
	}
	data = append(data, '\n')
	tmp := ModePath(stateDir) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return newStateError("E_INTERNAL", "policy_mode_write_failed", err.Error())
	}
	if err := os.Rename(tmp, ModePath(stateDir)); err != nil {
		return newStateError("E_INTERNAL", "policy_mode_write_failed", err.Error())
	}
	return nil
}

// AppendAudit appends one JSON line to the enforcement audit log.
func AppendAudit(stateDir string, entry map[string]any) error {
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return newStateError("E_INTERNAL", "policy_audit_write_failed", err.Error())
	}
	data, err := json.Marshal(entry)
	if err != nil {
		return newStateError("E_INTERNAL", "policy_audit_write_failed", err.Error())
	}
	handle, err := os.OpenFile(AuditPath(stateDir), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return newStateError("E_INTERNAL", "policy_audit_write_failed", err.Error())
	}
	defer handle.Close()
	if _, err := handle.Write(append(data, '\n')); err != nil {
		return newStateError("E_INTERNAL", "policy_audit_write_failed", err.Error())
	}
	return nil
}

// RecordDecision writes one enforcement decision. Allows are not recorded, so the
// log is an enforcement trail rather than a request log.
func RecordDecision(stateDir string, entry map[string]any) error {
	if entry["decision"] == "allow" {
		return nil
	}
	record := map[string]any{"at": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), "op": "policy.decision"}
	for key, value := range entry {
		record[key] = value
	}
	return AppendAudit(stateDir, record)
}

// ReadAudit returns the last `limit` audit entries. A torn final line from a
// crash is skipped; earlier decisions stay valid.
func ReadAudit(stateDir string, limit int) ([]map[string]any, error) {
	raw, err := os.ReadFile(AuditPath(stateDir))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, newStateError("E_INTERNAL", "policy_audit_read_failed", err.Error())
	}
	entries := []map[string]any{}
	for _, line := range splitLines(raw) {
		if len(line) == 0 {
			continue
		}
		var entry map[string]any
		if err := json.Unmarshal(line, &entry); err != nil {
			continue
		}
		entries = append(entries, entry)
	}
	if limit >= 0 && len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	return entries, nil
}

func splitLines(raw []byte) [][]byte {
	out := [][]byte{}
	start := 0
	for i, b := range raw {
		if b == '\n' {
			out = append(out, raw[start:i])
			start = i + 1
		}
	}
	if start < len(raw) {
		out = append(out, raw[start:])
	}
	return out
}

// SortedAuditKeys is a small helper used by tests to keep map iteration stable.
func SortedAuditKeys(entries []map[string]any) []string {
	keys := make([]string, 0, len(entries))
	for _, entry := range entries {
		keys = append(keys, fmt.Sprint(entry["seq"]))
	}
	sort.Strings(keys)
	return keys
}
