// Package policy implements the policy/1 observe/additive layer for the P2
// test slice. It is not part of the frozen mf/0 wire spec and never reads
// mailbox, role, credential or production state. Grant/lease acquisition is
// deferred (O9); the evaluator is a pure function over a caller-supplied realm
// view, so this package does not implement a registry either.
//
// Rejection gates R1-R4 (docs/policy-design-20261213.md §2.3) are hard in every
// mode. Authorization decisions are would-deny in observe mode and deny in
// enforce mode. ext.policy and headers.role_epoch are never authorization inputs.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Version is the only policy semantics version this slice understands.
const Version = 1

// Capability is the capability name that gates the policy field.
const Capability = "policy/1"

// DefaultMode is the evaluator default when the caller does not name a mode.
const DefaultMode = "observe"

var (
	roleNameRE    = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	realmRE       = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)
	leaseRE       = regexp.MustCompile(`^lease-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	grantRE       = regexp.MustCompile(`^grant-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	customTopicRE = regexp.MustCompile(`^x-[a-z0-9]+-[a-z0-9-]{1,48}$`)
)

var builtinTopics = map[string]bool{
	"task": true, "info": true, "ack": true, "receipt": true, "blocker": true,
	"question-for-owner": true, "delivery-failed": true, "lease": true,
	"peer": true, "key": true, "audit": true,
}

// Info is the l2.policy.info result.
func Info() map[string]any {
	return map[string]any{
		"v":                   Version,
		"capability":          Capability,
		"modes":               []string{"off", "observe", "enforce"},
		"default_mode":        DefaultMode,
		"enforce":             "IMPLEMENTED",
		"grant":               "INBOUND_RIK_VERIFIED_LOCAL_OUTBOUND",
		"grant_rik_signature": "IMPLEMENTED",
		"lease":               "CALLER_PROVIDED_VIEW",
		"registry":            "CALLER_PROVIDED_VIEW",
		"note":                "policy/1 off/observe/enforce; R1-R4 always reject; inbound cross-realm grants require a confirmed peer-RIK-signed record; outbound grants are local authority records",
	}
}

// ValidMode reports whether mode is one of the three migration states.
func ValidMode(mode string) bool {
	return mode == "off" || mode == "observe" || mode == "enforce"
}

// InputError is a malformed control payload (E_PROTO). Policy-level denials are
// returned as structured decisions instead.
type InputError struct {
	Code    string
	Message string
}

func (e *InputError) Error() string { return e.Message }

type formatError struct {
	code   string
	reason string
}

type policyObject struct {
	role          string
	leaseID       string
	roleEpoch     int64
	registryEpoch int64
	topicScope    []string
	hasTopicScope bool
	grantID       string
}

// Evaluate implements l2.policy.evaluate. Payload: {envelope, context}.
func Evaluate(payload json.RawMessage) (any, error) {
	fields, err := decodePayloadObject(payload)
	if err != nil {
		return nil, err
	}
	envelopeRaw, ok := fields["envelope"]
	if !ok {
		return nil, &InputError{Code: "E_PROTO", Message: "payload.envelope is required"}
	}
	var envelope map[string]any
	if err := decodeJSONValue(envelopeRaw, &envelope); err != nil || envelope == nil {
		return nil, &InputError{Code: "E_PROTO", Message: "payload.envelope must be an object"}
	}
	context := map[string]any{}
	if contextRaw, ok := fields["context"]; ok {
		if err := decodeJSONValue(contextRaw, &context); err != nil || context == nil {
			return nil, &InputError{Code: "E_PROTO", Message: "payload.context must be an object"}
		}
	}
	return evaluate(envelope, context)
}

func evaluate(envelope, context map[string]any) (any, error) {
	mode := DefaultMode
	if raw, ok := context["mode"]; ok {
		text, ok := raw.(string)
		if !ok || !ValidMode(text) {
			return nil, &InputError{Code: "E_PROTO", Message: "context.mode must be off, observe or enforce"}
		}
		mode = text
	}
	direction := "receive"
	if raw, ok := context["direction"]; ok {
		text, ok := raw.(string)
		if !ok || (text != "receive" && text != "send") {
			return nil, &InputError{Code: "E_PROTO", Message: "context.direction must be receive or send"}
		}
		direction = text
	}
	from, ok := objectField(envelope, "from")
	if !ok {
		return nil, &InputError{Code: "E_PROTO", Message: "envelope.from must be an object"}
	}
	to, ok := objectField(envelope, "to")
	if !ok {
		return nil, &InputError{Code: "E_PROTO", Message: "envelope.to must be an object"}
	}
	// Mirror the JS evaluator: the fields must be present as strings, but an
	// empty string is a value, not a missing field. Treating "" as absent here
	// would turn a wire-level E_REALM_DENIED into a control-plane E_PROTO.
	fromRealm, fromRealmOK := from["realm"].(string)
	fromID, fromIDOK := from["id"].(string)
	toRealm, toRealmOK := to["realm"].(string)
	toKind, toKindOK := to["kind"].(string)
	if !fromRealmOK || !fromIDOK || !toRealmOK || !toKindOK {
		return nil, &InputError{Code: "E_PROTO", Message: "envelope.from/to are required for policy evaluation"}
	}

	checks := map[string]any{
		"policy_present": false,
		"version":        "not_present",
		"capability":     "not_checked",
		"role":           "not_checked",
		"epoch":          "not_checked",
		"lease":          "not_checked",
		"topic":          "not_checked",
		"realm":          "not_checked",
		"registry":       "not_checked",
	}
	audit := []any{}
	peer, _ := objectField(context, "peer")
	peerCaps := stringSet(peer["capabilities"])
	pinnedCaps := stringSet(peer["required_capabilities"])
	crossRealm := fromRealm != toRealm
	roleAddressed := toKind == "role"

	if ext, ok := objectField(envelope, "ext"); ok && hasKey(ext, "policy") {
		audit = append(audit, map[string]any{"kind": "ignored-authz-input", "source": "ext.policy"})
	}
	if headers, ok := objectField(envelope, "headers"); ok && hasKey(headers, "role_epoch") {
		audit = append(audit, map[string]any{"kind": "ignored-authz-input", "source": "headers.role_epoch"})
	}

	rawPolicy, policyPresent := envelope["policy"]
	checks["policy_present"] = policyPresent
	var parsed policyObject
	if policyPresent {
		var format *formatError
		parsed, format = parsePolicyObject(rawPolicy)
		if format != nil {
			if format.code == "E_UNSUPPORTED" {
				checks["version"] = "unsupported"
			} else {
				checks["version"] = "invalid"
			}
			return decide(mode, format.code, format.reason, checks, audit, true, false), nil
		}
		checks["version"] = "v1"
	}

	if policyPresent {
		if !peerCaps[Capability] {
			checks["capability"] = "missing"
			return decide(mode, "E_UNSUPPORTED", "peer_capability_missing", checks, audit, true, false), nil
		}
		checks["capability"] = "ok"
	}

	if pinnedCaps[Capability] && !peerCaps[Capability] {
		checks["capability"] = "pinned_missing"
		return decide(mode, "E_POLICY", "peer_pinned_capability_missing", checks, audit, true, false), nil
	}

	if direction == "send" && (roleAddressed || crossRealm) && !peerCaps[Capability] {
		checks["capability"] = "send_target_missing"
		return decide(mode, "E_UNSUPPORTED", "send_target_capability_missing", checks, audit, true, false), nil
	}

	if mode == "off" {
		audit = append(audit, map[string]any{"kind": "mode-off"})
		return decide(mode, "", "", checks, audit, false, false), nil
	}

	// Role addressing needs the realm registry even without a policy claim. Only
	// an explicit available:false is fail-closed here (O7); a registry object
	// with a missing flag is handled by the policy path below, matching the JS
	// `context.registry.available === false` test.
	if roleAddressed {
		if registry, ok := objectField(context, "registry"); ok {
			if available, isBool := registry["available"].(bool); isBool && !available {
				checks["registry"] = "unavailable"
				return decide(mode, "E_UNAVAILABLE", "registry_unavailable", checks, audit, true, true), nil
			}
		}
	}

	if !policyPresent {
		if roleAddressed {
			checks["role"] = "policy_missing"
			return decide(mode, "E_ROLE_FORBIDDEN", "role_policy_missing", checks, audit, false, false), nil
		}
		if crossRealm {
			checks["realm"] = "cross_realm_no_grant"
			return decide(mode, "E_REALM_DENIED", "cross_realm_no_grant", checks, audit, false, false), nil
		}
		topic := stringValue(envelope["topic"])
		if strings.HasPrefix(topic, "x-") {
			checks["topic"] = "custom_topic_no_scope"
			return decide(mode, "E_POLICY", "custom_topic_requires_scope", checks, audit, false, false), nil
		}
		checks["realm"] = "same_realm"
		checks["topic"] = "builtin"
		return decide(mode, "", "", checks, audit, false, false), nil
	}

	localRealm := stringValue(context["local_realm"])
	if !realmRE.MatchString(localRealm) {
		checks["realm"] = "local_realm_missing"
		return decide(mode, "E_POLICY", "local_realm_missing", checks, audit, true, false), nil
	}
	if crossRealm {
		if direction == "receive" {
			if fromRealm == localRealm {
				checks["realm"] = "foreign_realm"
				return decide(mode, "E_REALM_DENIED", "sender_realm_not_local", checks, audit, false, false), nil
			}
			grant, hasGrant := objectField(context, "grant")
			if !hasGrant {
				// Historical default-deny shape for inbound traffic that carries
				// no grant reference; a referenced but unchecked grant says so.
				if parsed.grantID == "" {
					checks["realm"] = "foreign_realm"
					return decide(mode, "E_REALM_DENIED", "sender_realm_not_local", checks, audit, false, false), nil
				}
				checks["realm"] = "cross_realm_grant_required"
				return decide(mode, "E_REALM_DENIED", "grant_unchecked", checks, audit, false, false), nil
			}
			if boolValue(grant["allowed"]) != true {
				checks["realm"] = "cross_realm_grant_denied"
				code := "E_REALM_DENIED"
				if text, ok := grant["code"].(string); ok && text != "" {
					code = text
				}
				reason := "grant_denied"
				if text, ok := grant["reason"].(string); ok && text != "" {
					reason = text
				}
				return decide(mode, code, reason, checks, audit, false, false), nil
			}
			checks["realm"] = "cross_realm_granted"
			return decide(mode, "", "", checks, audit, false, false), nil
		}
		// Outbound (send): only this realm may sign messages it sends.
		if fromRealm != localRealm {
			checks["realm"] = "foreign_realm"
			return decide(mode, "E_REALM_DENIED", "sender_realm_not_local", checks, audit, false, false), nil
		}
		// The grant is resolved by the caller from the local grant store
		// (registry.CheckGrant) and passed as a decision; a grant_id alone
		// proves nothing.
		grant, hasGrant := objectField(context, "grant")
		if !hasGrant {
			checks["realm"] = "cross_realm_grant_required"
			reason := "grant_missing"
			if parsed.grantID != "" {
				reason = "grant_unchecked"
			}
			return decide(mode, "E_REALM_DENIED", reason, checks, audit, false, false), nil
		}
		if boolValue(grant["allowed"]) != true {
			checks["realm"] = "cross_realm_grant_denied"
			code := "E_REALM_DENIED"
			if text, ok := grant["code"].(string); ok && text != "" {
				code = text
			}
			reason := "grant_denied"
			if text, ok := grant["reason"].(string); ok && text != "" {
				reason = text
			}
			return decide(mode, code, reason, checks, audit, false, false), nil
		}
		checks["realm"] = "cross_realm_granted"
		return decide(mode, "", "", checks, audit, false, false), nil
	}
	if fromRealm != localRealm {
		checks["realm"] = "foreign_realm"
		return decide(mode, "E_REALM_DENIED", "sender_realm_not_local", checks, audit, false, false), nil
	}
	checks["realm"] = "same_realm"

	registry, ok := objectField(context, "registry")
	if !ok || boolValue(registry["available"]) != true {
		checks["registry"] = "unavailable"
		return decide(mode, "E_UNAVAILABLE", "registry_unavailable", checks, audit, true, true), nil
	}
	checks["registry"] = "available"
	registryEpoch, ok := safeInt(registry["registry_epoch"])
	if !ok || registryEpoch < 1 {
		checks["registry"] = "epoch_missing"
		return decide(mode, "E_UNAVAILABLE", "registry_epoch_missing", checks, audit, true, true), nil
	}

	roles, _ := objectField(registry, "roles")
	record, recordOK := objectField(roles, parsed.role)
	// Unknown role and wrong holder deliberately share one code, reason and
	// check value so role probing cannot distinguish "does not exist" from
	// "not yours".
	if !recordOK || stringValue(record["holder"]) != fromID {
		checks["role"] = "not_bound"
		return decide(mode, "E_ROLE_FORBIDDEN", "role_not_bound", checks, audit, false, false), nil
	}
	checks["role"] = "ok"

	recordRoleEpoch, ok := safeInt(record["role_epoch"])
	if !ok || recordRoleEpoch != parsed.roleEpoch {
		checks["epoch"] = "role_epoch_stale"
		return decide(mode, "E_FENCE_STALE", "role_epoch_stale", checks, audit, false, false), nil
	}
	if registryEpoch != parsed.registryEpoch {
		checks["epoch"] = "registry_epoch_stale"
		return decide(mode, "E_FENCE_STALE", "registry_epoch_stale", checks, audit, false, false), nil
	}
	checks["epoch"] = "ok"

	if leaseID, ok := record["lease_id"]; ok {
		if stringValue(leaseID) != parsed.leaseID {
			checks["lease"] = "lease_mismatch"
			return decide(mode, "E_LEASE_EXPIRED", "lease_mismatch", checks, audit, false, false), nil
		}
	}
	if expiryRaw, ok := record["lease_expires_at"]; ok {
		expiry, parseErr := time.Parse(time.RFC3339Nano, stringValue(expiryRaw))
		now, nowErr := contextTime(context)
		if parseErr != nil || nowErr != nil || !now.Before(expiry) {
			checks["lease"] = "lease_expired"
			return decide(mode, "E_LEASE_EXPIRED", "lease_expired", checks, audit, false, false), nil
		}
	}
	checks["lease"] = "ok"

	topic := stringValue(envelope["topic"])
	if !isValidTopic(topic) {
		checks["topic"] = "invalid"
		return decide(mode, "E_POLICY", "invalid_topic", checks, audit, false, false), nil
	}
	roleTopics := stringSlice(record["topics"])
	if roleTopics == nil {
		roleTopics = []string{}
	}
	for _, item := range roleTopics {
		if !isValidTopic(item) {
			checks["topic"] = "registry_scope_invalid"
			return decide(mode, "E_POLICY", "registry_scope_invalid", checks, audit, true, false), nil
		}
	}
	effective := roleTopics
	if parsed.hasTopicScope {
		effective = intersect(roleTopics, parsed.topicScope)
	}
	if !contains(effective, topic) {
		// Same code/reason for "not registered" and "not in scope", and no
		// topic in the detail, so the response cannot enumerate topics.
		checks["topic"] = "denied"
		return decide(mode, "E_ROLE_FORBIDDEN", "topic_scope_denied", checks, audit, false, false), nil
	}
	checks["topic"] = "ok"

	if boolValue(record["revoked"]) {
		return decide(mode, "E_POLICY", "role_revoked", checks, audit, false, false), nil
	}

	return decide(mode, "", "", checks, audit, false, false), nil
}

func decide(mode, code, reason string, checks map[string]any, audit []any, hard, retryable bool) map[string]any {
	result := map[string]any{
		"policy":    Version,
		"mode":      mode,
		"checks":    checks,
		"audit":     audit,
		"code":      nil,
		"detail":    nil,
		"retryable": false,
	}
	if code == "" {
		result["decision"] = "allow"
		result["allowed"] = true
		return result
	}
	// `hard` failures (R1-R4, unknown version, malformed policy, registry
	// unavailable) deny in every mode. Authorization failures deny only in
	// enforce mode; in observe they are recorded as would-deny and pass.
	denied := hard || mode == "enforce"
	kind := "would-deny"
	if denied {
		kind = "deny"
	}
	records := append([]any{}, audit...)
	records = append(records, map[string]any{"kind": kind, "code": code, "reason": reason})
	result["audit"] = records
	result["decision"] = kind
	result["allowed"] = !denied
	result["code"] = code
	result["retryable"] = retryable
	result["detail"] = map[string]any{"reason": reason}
	return result
}

func parsePolicyObject(raw any) (policyObject, *formatError) {
	object, ok := raw.(map[string]any)
	if !ok {
		return policyObject{}, &formatError{"E_POLICY", "policy_not_an_object"}
	}
	// R1: the version gate runs before every other field so unknown future
	// policy semantics cannot be partially interpreted.
	versionRaw, ok := object["v"]
	if !ok {
		return policyObject{}, &formatError{"E_UNSUPPORTED", "policy_version_missing"}
	}
	version, ok := safeInt(versionRaw)
	if !ok || version != Version {
		return policyObject{}, &formatError{"E_UNSUPPORTED", "policy_version_unsupported"}
	}
	for key := range object {
		switch key {
		case "v", "role", "lease_id", "role_epoch", "registry_epoch", "topic_scope", "grant_id":
		default:
			return policyObject{}, &formatError{"E_POLICY", "unknown_policy_field"}
		}
	}
	role := stringValue(object["role"])
	if !roleNameRE.MatchString(role) {
		return policyObject{}, &formatError{"E_POLICY", "invalid_policy_role"}
	}
	leaseID := stringValue(object["lease_id"])
	if !leaseRE.MatchString(leaseID) {
		return policyObject{}, &formatError{"E_POLICY", "invalid_lease_id"}
	}
	roleEpoch, ok := safeInt(object["role_epoch"])
	if !ok || roleEpoch < 1 {
		return policyObject{}, &formatError{"E_POLICY", "invalid_role_epoch"}
	}
	registryEpoch, ok := safeInt(object["registry_epoch"])
	if !ok || registryEpoch < 1 {
		return policyObject{}, &formatError{"E_POLICY", "invalid_registry_epoch"}
	}
	parsed := policyObject{
		role:          role,
		leaseID:       leaseID,
		roleEpoch:     roleEpoch,
		registryEpoch: registryEpoch,
	}
	if rawScope, ok := object["topic_scope"]; ok {
		scope, ok := stringSliceStrict(rawScope)
		if !ok || len(scope) > 64 {
			return policyObject{}, &formatError{"E_POLICY", "invalid_topic_scope"}
		}
		seen := map[string]bool{}
		for _, topic := range scope {
			// No wildcards in v1: only exact built-in or x-<vendor>-<name>.
			if !isValidTopic(topic) || seen[topic] {
				return policyObject{}, &formatError{"E_POLICY", "invalid_topic_scope"}
			}
			seen[topic] = true
		}
		parsed.topicScope = scope
		parsed.hasTopicScope = true
	}
	if rawGrant, ok := object["grant_id"]; ok && rawGrant != nil {
		grant, ok := rawGrant.(string)
		if !ok || !grantRE.MatchString(grant) {
			return policyObject{}, &formatError{"E_POLICY", "invalid_grant_id"}
		}
		parsed.grantID = grant
	}
	return parsed, nil
}

func isValidTopic(topic string) bool {
	return builtinTopics[topic] || customTopicRE.MatchString(topic)
}

func contextTime(context map[string]any) (time.Time, error) {
	raw, ok := context["now"]
	if !ok {
		return time.Now().UTC(), nil
	}
	text, ok := raw.(string)
	if !ok {
		return time.Time{}, errors.New("context.now must be a timestamp")
	}
	return time.Parse(time.RFC3339Nano, text)
}

func stringSet(value any) map[string]bool {
	set := map[string]bool{}
	for _, item := range stringSlice(value) {
		set[item] = true
	}
	return set
}

func stringSlice(value any) []string {
	// A JSON-decoded view yields []any, but a Go caller (the transport gate with
	// registry.PolicyView) hands over []string. Accept both: silently reading nil
	// here would turn a populated topic scope into "everything denied".
	switch items := value.(type) {
	case []string:
		return append([]string{}, items...)
	case []any:
		out := make([]string, 0, len(items))
		for _, item := range items {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return out
	default:
		return nil
	}
}

func stringSliceStrict(value any) ([]string, bool) {
	switch items := value.(type) {
	case []string:
		return append([]string{}, items...), true
	case []any:
		out := make([]string, 0, len(items))
		for _, item := range items {
			text, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, text)
		}
		return out, true
	default:
		return nil, false
	}
}

func contains(items []string, want string) bool {
	for _, item := range items {
		if item == want {
			return true
		}
	}
	return false
}

func intersect(left, right []string) []string {
	out := make([]string, 0, len(left))
	for _, item := range left {
		if contains(right, item) {
			out = append(out, item)
		}
	}
	return out
}

func objectField(object map[string]any, key string) (map[string]any, bool) {
	value, ok := object[key]
	if !ok {
		return nil, false
	}
	nested, ok := value.(map[string]any)
	return nested, ok
}

func hasKey(object map[string]any, key string) bool {
	if object == nil {
		return false
	}
	_, ok := object[key]
	return ok
}

func stringValue(value any) string {
	text, _ := value.(string)
	return text
}

func boolValue(value any) bool {
	flag, _ := value.(bool)
	return flag
}

func safeInt(value any) (int64, bool) {
	switch number := value.(type) {
	case json.Number:
		parsed, err := number.Int64()
		if err != nil {
			return 0, false
		}
		return parsed, true
	case int:
		return int64(number), true
	case int64:
		return number, true
	default:
		return 0, false
	}
}

func decodePayloadObject(payload json.RawMessage) (map[string]json.RawMessage, error) {
	if len(bytes.TrimSpace(payload)) == 0 {
		return map[string]json.RawMessage{}, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(payload, &fields); err != nil || fields == nil {
		return nil, &InputError{Code: "E_PROTO", Message: "payload must be a JSON object"}
	}
	return fields, nil
}

func decodeJSONValue(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return fmt.Errorf("trailing data after JSON value")
	}
	return nil
}
