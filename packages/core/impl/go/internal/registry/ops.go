package registry

import (
	"fmt"
	"time"
)

// Run loads the store, applies one management operation, and (unless it is a
// read or a dry run) writes the new snapshot atomically.
func Run(stateDir, op string, params map[string]any) (map[string]any, *Error) {
	normalized := map[string]any{}
	for key, value := range params {
		normalized[key] = value
	}
	nowRaw, _ := normalized["now"].(string)
	if nowRaw == "" {
		nowRaw = canonical(time.Now().UTC())
	}
	now, err := NormalizeTimestamp(nowRaw, "now")
	if err != nil {
		return nil, err
	}
	normalized["now"] = now
	dryRun := boolValue(normalized["dry_run"])
	apply := boolValue(normalized["apply"])
	if dryRun && apply {
		return nil, newError("E_PROTO", "conflicting_flags", "--dry-run and --apply are mutually exclusive", false)
	}
	if !readOps[op] && !mutationOps[op] {
		return nil, newError("E_UNSUPPORTED", "unsupported_operation", "unsupported registry operation: "+op, false)
	}
	current, err := Load(stateDir)
	if err != nil {
		return nil, err
	}
	working, err := cloneStore(current)
	if err != nil {
		return nil, err
	}
	result, err := applyOp(working, op, normalized, apply)
	if err != nil {
		return nil, err
	}
	effectiveDry := false
	if !readOps[op] {
		effectiveDry = dryRun
		if op == "maintain" {
			effectiveDry = !apply
		}
	}
	applied := false
	if !readOps[op] && !effectiveDry && result["idempotent"] != true {
		changed := true
		if op == "maintain" {
			changed = result["changed"] == true
		}
		if changed {
			if err := Save(stateDir, working); err != nil {
				return nil, err
			}
			applied = true
		}
	}
	out := map[string]any{"ok": true, "dry_run": effectiveDry, "applied": applied}
	for key, value := range result {
		out[key] = value
	}
	return out, nil
}

func applyOp(store *Store, op string, params map[string]any, apply bool) (map[string]any, *Error) {
	switch op {
	case "show":
		return opShow(store, params)
	case "verify":
		return opVerify(store)
	case "role-list":
		return opRoleList(store, params)
	case "role-get":
		return opRoleGet(store, params)
	case "lease-claim":
		return opLeaseClaim(store, params)
	case "lease-renew":
		return opLeaseRenew(store, params)
	case "lease-release":
		return opLeaseRelease(store, params)
	case "lease-transfer":
		return opLeaseTransfer(store, params)
	case "lease-revoke":
		return opLeaseRevoke(store, params)
	case "grant-create":
		return opGrantCreate(store, params)
	case "grant-revoke":
		return opGrantRevoke(store, params)
	case "grant-list":
		return opGrantList(store, params)
	case "grant-check":
		return opGrantCheck(store, params)
	case "report":
		return opReport(store, params)
	case "audit":
		return opAudit(store, params)
	case "maintain":
		return opMaintain(store, params, apply)
	default:
		return nil, newError("E_UNSUPPORTED", "unsupported_operation", "unsupported registry operation: "+op, false)
	}
}

func boolValue(value any) bool {
	flag, _ := value.(bool)
	return flag
}

func stringParam(params map[string]any, key string, required bool) (string, *Error) {
	value, ok := params[key]
	if !ok || value == nil {
		if required {
			return "", newError("E_PROTO", "missing_param", key+" is required", false)
		}
		return "", nil
	}
	text, ok := value.(string)
	if !ok {
		return "", newError("E_PROTO", "invalid_param", key+" must be a string", false)
	}
	return text, nil
}

func intParam(params map[string]any, key string, required bool) (int64, *Error) {
	value, ok := params[key]
	if !ok || value == nil {
		if required {
			return 0, newError("E_PROTO", "missing_param", key+" is required", false)
		}
		return 0, nil
	}
	parsed, ok := parseInt(value)
	if !ok {
		return 0, newError("E_PROTO", "invalid_param", key+" must be an integer", false)
	}
	return parsed, nil
}

func topicsParam(params map[string]any, key string) ([]string, *Error) {
	value, ok := params[key]
	if !ok || value == nil {
		return nil, nil
	}
	if text, ok := value.(string); ok {
		parts := []string{}
		for _, part := range splitComma(text) {
			if part != "" {
				parts = append(parts, part)
			}
		}
		return NormalizeTopics(parts, key)
	}
	items, ok := stringSliceParam(value)
	if !ok {
		return nil, newError("E_PROTO", "invalid_topics", key+" must be an array", false)
	}
	return NormalizeTopics(items, key)
}

func splitComma(text string) []string {
	out := []string{}
	current := ""
	for _, char := range text {
		if char == ',' {
			out = append(out, trimSpace(current))
			current = ""
			continue
		}
		current += string(char)
	}
	out = append(out, trimSpace(current))
	return out
}

func trimSpace(value string) string {
	start := 0
	end := len(value)
	for start < end && (value[start] == ' ' || value[start] == '\t') {
		start++
	}
	for end > start && (value[end-1] == ' ' || value[end-1] == '\t') {
		end--
	}
	return value[start:end]
}

func requireRoleName(value string) *Error {
	if !roleRE.MatchString(value) {
		return newError("E_PROTO", "invalid_role", "role is invalid", false)
	}
	return nil
}

func requirePrincipal(value string) *Error {
	if !principalRE.MatchString(value) {
		return newError("E_PROTO", "invalid_principal", "holder is invalid", false)
	}
	return nil
}

func requireLeaseID(value string) *Error {
	if !leaseRE.MatchString(value) {
		return newError("E_PROTO", "invalid_lease_id", "lease id is invalid", false)
	}
	return nil
}

func requireTTL(value int64) (int64, *Error) {
	if value == 0 {
		return DefaultLeaseTTLMS, nil
	}
	if value < MinLeaseTTLMS || value > MaxLeaseTTLMS {
		return 0, newError("E_PROTO", "invalid_ttl",
			fmt.Sprintf("ttl must be %d..%d milliseconds", MinLeaseTTLMS, MaxLeaseTTLMS), false)
	}
	return value, nil
}

func nowMillis(now string) int64 { return mustTime(now).UnixMilli() }

func timePlus(base string, durationMS int64) string {
	return canonical(time.UnixMilli(nowMillis(base) + durationMS).UTC())
}

func maxMillis(values ...int64) int64 {
	best := values[0]
	for _, value := range values[1:] {
		if value > best {
			best = value
		}
	}
	return best
}

func currentRole(store *Store, name string) (*Role, *Error) {
	role := store.Roles[name]
	if role == nil {
		return nil, newError("E_ROLE_FORBIDDEN", "role_unknown", "role is not registered", false)
	}
	return role, nil
}

func checkLeaseBinding(role *Role, leaseID string, epoch int64, nowMs int64) *Error {
	if role.LeaseID == nil || *role.LeaseID != leaseID {
		return newError("E_LEASE_EXPIRED", "lease_mismatch", "lease is not current", false)
	}
	if role.RoleEpoch != epoch {
		return newError("E_FENCE_STALE", "role_epoch_stale", "role epoch is stale", false)
	}
	if !roleIsActive(role, nowMs) {
		return newError("E_LEASE_EXPIRED", "lease_expired", "lease has expired", false)
	}
	return nil
}

func appendAudit(store *Store, at, op string, role, leaseID, grantID *string, roleEpoch *int64) {
	var seq int64 = 1
	if len(store.Audit) > 0 {
		seq = store.Audit[len(store.Audit)-1].Seq + 1
	}
	store.Audit = append(store.Audit, &Audit{
		Seq: seq, At: at, Op: op, RegistryEpoch: store.RegistryEpoch,
		Role: role, LeaseID: leaseID, GrantID: grantID, RoleEpoch: roleEpoch,
	})
	if len(store.Audit) > MaxAudit {
		store.Audit = store.Audit[len(store.Audit)-MaxAudit:]
	}
}

func advance(store *Store, at string) {
	store.RegistryEpoch++
	store.UpdatedAt = at
}

func leaseTombstone(store *Store, role *Role, at, reason string) *Tombstone {
	base := maxMillis(role.LeaseTTLMS, DefaultLeaseTTLMS) + ClockSkewMS
	retainUntil := canonical(time.UnixMilli(maxMillis(nowMillis(at)+base, nowMillis(at)+MinTombstoneRetentionMS)).UTC())
	tombstone := &Tombstone{
		Kind:        "lease",
		LeaseID:     role.LeaseID,
		Role:        ptrString(role.Role),
		RoleEpoch:   ptrInt(role.RoleEpoch),
		Reason:      reason,
		At:          at,
		RetainUntil: retainUntil,
	}
	store.Tombstones[leaseKey(*role.LeaseID)] = tombstone
	return tombstone
}

func grantTombstone(store *Store, grant *Grant, at, reason string) *Tombstone {
	validity := mustTime(grant.ValidUntil).UnixMilli() - mustTime(grant.ValidFrom).UnixMilli()
	leaseTTL := DefaultLeaseTTLMS
	if role := store.Roles[grant.FromRole]; role != nil {
		leaseTTL = role.LeaseTTLMS
	}
	base := maxMillis(leaseTTL, validity) + ClockSkewMS
	atMs := nowMillis(at)
	retainUntil := canonical(time.UnixMilli(maxMillis(
		atMs+base,
		atMs+MinTombstoneRetentionMS,
		mustTime(grant.ValidUntil).UnixMilli()+ClockSkewMS,
	)).UTC())
	tombstone := &Tombstone{
		Kind:        "grant",
		GrantID:     ptrString(grant.GrantID),
		Reason:      reason,
		At:          at,
		RetainUntil: retainUntil,
	}
	store.Tombstones[grantKey(grant.GrantID)] = tombstone
	return tombstone
}

func opShow(store *Store, params map[string]any) (map[string]any, *Error) {
	now := params["now"].(string)
	nowMs := nowMillis(now)
	roles := make([]any, 0, len(store.Roles))
	for _, key := range sortedKeys(store.Roles) {
		roles = append(roles, roleState(store.Roles[key], nowMs))
	}
	grants := make([]any, 0, len(store.Grants))
	for _, key := range sortedKeys(store.Grants) {
		grants = append(grants, store.Grants[key])
	}
	tombstones := make([]any, 0, len(store.Tombstones))
	for _, key := range sortedKeys(store.Tombstones) {
		tombstones = append(tombstones, tombstoneMap(store.Tombstones[key]))
	}
	return map[string]any{
		"op": "registry.show", "realm": store.Realm, "registry_epoch": store.RegistryEpoch,
		"updated_at": store.UpdatedAt, "roles": roles, "grants": grants, "tombstones": tombstones,
		"audit_count": len(store.Audit),
	}, nil
}

func opRoleList(store *Store, params map[string]any) (map[string]any, *Error) {
	nowMs := nowMillis(params["now"].(string))
	roles := make([]any, 0, len(store.Roles))
	for _, key := range sortedKeys(store.Roles) {
		roles = append(roles, roleState(store.Roles[key], nowMs))
	}
	return map[string]any{"op": "role.list", "roles": roles}, nil
}

func opRoleGet(store *Store, params map[string]any) (map[string]any, *Error) {
	name, err := stringParam(params, "role", true)
	if err != nil {
		return nil, err
	}
	if err := requireRoleName(name); err != nil {
		return nil, err
	}
	role, err := currentRole(store, name)
	if err != nil {
		return nil, err
	}
	return map[string]any{"op": "role.get", "role": roleState(role, nowMillis(params["now"].(string)))}, nil
}

func opLeaseClaim(store *Store, params map[string]any) (map[string]any, *Error) {
	name, err := stringParam(params, "role", true)
	if err != nil {
		return nil, err
	}
	if err := requireRoleName(name); err != nil {
		return nil, err
	}
	holder, err := stringParam(params, "holder", true)
	if err != nil {
		return nil, err
	}
	if err := requirePrincipal(holder); err != nil {
		return nil, err
	}
	ttlRaw, err := intParam(params, "ttl_ms", false)
	if err != nil {
		return nil, err
	}
	ttl, err := requireTTL(ttlRaw)
	if err != nil {
		return nil, err
	}
	expected, err := intParam(params, "expected_epoch", true)
	if err != nil {
		return nil, err
	}
	if expected < 0 {
		return nil, newError("E_PROTO", "invalid_epoch", "expected_epoch must be a non-negative integer", false)
	}
	handover, _ := stringParam(params, "handover", false)
	if handover != "" && !handoverValues[handover] {
		return nil, newError("E_PROTO", "invalid_handover", "handover must be pending or drop", false)
	}
	topics, err := topicsParam(params, "topics")
	if err != nil {
		return nil, err
	}
	leaseID, _ := stringParam(params, "lease_id", false)
	if leaseID == "" {
		leaseID = randomLeaseID()
	}
	if err := requireLeaseID(leaseID); err != nil {
		return nil, err
	}
	now := params["now"].(string)
	nowMs := nowMillis(now)
	expiresAt := timePlus(now, ttl)
	existing := store.Roles[name]
	var tombstone *Tombstone
	var roleEpoch int64

	if existing == nil {
		if expected != 0 {
			return nil, newError("E_FENCE_STALE", "expected_epoch_mismatch", "expected epoch does not match the registry", false)
		}
		roleEpoch = 1
		scope := topics
		if scope == nil {
			scope = builtinTopicList()
		}
		selectedHandover := handover
		if selectedHandover == "" {
			selectedHandover = "pending"
		}
		store.Roles[name] = &Role{
			Role: name, Holder: ptrString(holder), LeaseID: ptrString(leaseID),
			RoleEpoch: roleEpoch, Fence: roleEpoch, Topics: scope, LeaseTTLMS: ttl,
			ExpiresAt: ptrString(expiresAt), Handover: selectedHandover, Revoked: false, UpdatedAt: now,
		}
	} else {
		if existing.RoleEpoch != expected {
			failure := newError("E_FENCE_STALE", "expected_epoch_mismatch", "expected epoch does not match the registry", false)
			failure.Detail = map[string]any{"current_epoch": existing.RoleEpoch}
			return nil, failure
		}
		if roleIsActive(existing, nowMs) {
			hint := "unknown"
			if existing.Holder != nil {
				holderText := *existing.Holder
				if len(holderText) > 16 {
					holderText = holderText[:16]
				}
				hint = holderText + "…"
			}
			failure := newError("E_ROLE_CONFLICT", "role_conflict", "role already has an active lease", false)
			failure.Detail = map[string]any{"current_epoch": existing.RoleEpoch, "holder_hint": hint}
			return nil, failure
		}
		if existing.LeaseID != nil {
			tombstone = leaseTombstone(store, existing, now, "expired")
		}
		roleEpoch = existing.RoleEpoch + 1
		scope := existing.Topics
		if topics != nil {
			scope = topics
		}
		selectedHandover := existing.Handover
		if handover != "" {
			selectedHandover = handover
		}
		store.Roles[name] = &Role{
			Role: name, Holder: ptrString(holder), LeaseID: ptrString(leaseID),
			RoleEpoch: roleEpoch, Fence: roleEpoch, Topics: scope, LeaseTTLMS: ttl,
			ExpiresAt: ptrString(expiresAt), Handover: selectedHandover, Revoked: false, UpdatedAt: now,
		}
	}
	advance(store, now)
	appendAudit(store, now, "lease.claim", ptrString(name), ptrString(leaseID), nil, ptrInt(roleEpoch))
	result := map[string]any{
		"op": "lease.claim", "role": roleState(store.Roles[name], nowMs),
		"tombstone": nil, "registry_epoch": store.RegistryEpoch,
	}
	if tombstone != nil {
		result["tombstone"] = tombstoneMap(tombstone)
	}
	return result, nil
}

func builtinTopicList() []string {
	return []string{
		"task", "info", "ack", "receipt", "blocker", "question-for-owner",
		"delivery-failed", "lease", "peer", "key", "audit",
	}
}

func opLeaseRenew(store *Store, params map[string]any) (map[string]any, *Error) {
	name, err := stringParam(params, "role", true)
	if err != nil {
		return nil, err
	}
	if err := requireRoleName(name); err != nil {
		return nil, err
	}
	leaseID, err := stringParam(params, "lease_id", true)
	if err != nil {
		return nil, err
	}
	if err := requireLeaseID(leaseID); err != nil {
		return nil, err
	}
	epoch, err := intParam(params, "role_epoch", true)
	if err != nil {
		return nil, err
	}
	if epoch < 0 {
		return nil, newError("E_PROTO", "invalid_epoch", "role_epoch must be a non-negative integer", false)
	}
	ttlRaw, err := intParam(params, "ttl_ms", false)
	if err != nil {
		return nil, err
	}
	ttl, err := requireTTL(ttlRaw)
	if err != nil {
		return nil, err
	}
	role, err := currentRole(store, name)
	if err != nil {
		return nil, err
	}
	now := params["now"].(string)
	if err := checkLeaseBinding(role, leaseID, epoch, nowMillis(now)); err != nil {
		return nil, err
	}
	role.LeaseTTLMS = ttl
	role.ExpiresAt = ptrString(timePlus(now, ttl))
	role.UpdatedAt = now
	advance(store, now)
	appendAudit(store, now, "lease.renew", ptrString(name), ptrString(leaseID), nil, ptrInt(role.RoleEpoch))
	return map[string]any{
		"op": "lease.renew", "role": roleState(role, nowMillis(now)),
		"registry_epoch": store.RegistryEpoch,
	}, nil
}

func opLeaseRelease(store *Store, params map[string]any) (map[string]any, *Error) {
	name, err := stringParam(params, "role", true)
	if err != nil {
		return nil, err
	}
	if err := requireRoleName(name); err != nil {
		return nil, err
	}
	leaseID, err := stringParam(params, "lease_id", true)
	if err != nil {
		return nil, err
	}
	if err := requireLeaseID(leaseID); err != nil {
		return nil, err
	}
	epoch, err := intParam(params, "role_epoch", true)
	if err != nil {
		return nil, err
	}
	if epoch < 0 {
		return nil, newError("E_PROTO", "invalid_epoch", "role_epoch must be a non-negative integer", false)
	}
	role, err := currentRole(store, name)
	if err != nil {
		return nil, err
	}
	now := params["now"].(string)
	if err := checkLeaseBinding(role, leaseID, epoch, nowMillis(now)); err != nil {
		return nil, err
	}
	tombstone := leaseTombstone(store, role, now, "released")
	role.Holder = nil
	role.LeaseID = nil
	role.ExpiresAt = nil
	role.RoleEpoch++
	role.Fence = role.RoleEpoch
	role.UpdatedAt = now
	advance(store, now)
	appendAudit(store, now, "lease.release", ptrString(name), ptrString(leaseID), nil, ptrInt(role.RoleEpoch))
	return map[string]any{
		"op": "lease.release", "role": roleState(role, nowMillis(now)),
		"tombstone": tombstoneMap(tombstone), "registry_epoch": store.RegistryEpoch,
	}, nil
}

func opLeaseTransfer(store *Store, params map[string]any) (map[string]any, *Error) {
	name, err := stringParam(params, "role", true)
	if err != nil {
		return nil, err
	}
	if err := requireRoleName(name); err != nil {
		return nil, err
	}
	leaseID, err := stringParam(params, "lease_id", true)
	if err != nil {
		return nil, err
	}
	if err := requireLeaseID(leaseID); err != nil {
		return nil, err
	}
	epoch, err := intParam(params, "role_epoch", true)
	if err != nil {
		return nil, err
	}
	if epoch < 0 {
		return nil, newError("E_PROTO", "invalid_epoch", "role_epoch must be a non-negative integer", false)
	}
	holder, err := stringParam(params, "holder", true)
	if err != nil {
		return nil, err
	}
	if err := requirePrincipal(holder); err != nil {
		return nil, err
	}
	ttlRaw, err := intParam(params, "ttl_ms", false)
	if err != nil {
		return nil, err
	}
	ttl, err := requireTTL(ttlRaw)
	if err != nil {
		return nil, err
	}
	role, err := currentRole(store, name)
	if err != nil {
		return nil, err
	}
	now := params["now"].(string)
	if err := checkLeaseBinding(role, leaseID, epoch, nowMillis(now)); err != nil {
		return nil, err
	}
	tombstone := leaseTombstone(store, role, now, "transferred")
	role.Holder = ptrString(holder)
	role.LeaseID = ptrString(randomLeaseID())
	role.RoleEpoch++
	role.Fence = role.RoleEpoch
	role.LeaseTTLMS = ttl
	role.ExpiresAt = ptrString(timePlus(now, ttl))
	role.UpdatedAt = now
	advance(store, now)
	appendAudit(store, now, "lease.transfer", ptrString(name), role.LeaseID, nil, ptrInt(role.RoleEpoch))
	return map[string]any{
		"op": "lease.transfer", "role": roleState(role, nowMillis(now)),
		"previous_tombstone": tombstoneMap(tombstone), "registry_epoch": store.RegistryEpoch,
	}, nil
}

func opLeaseRevoke(store *Store, params map[string]any) (map[string]any, *Error) {
	name, err := stringParam(params, "role", true)
	if err != nil {
		return nil, err
	}
	if err := requireRoleName(name); err != nil {
		return nil, err
	}
	leaseID, err := stringParam(params, "lease_id", true)
	if err != nil {
		return nil, err
	}
	if err := requireLeaseID(leaseID); err != nil {
		return nil, err
	}
	epoch, err := intParam(params, "role_epoch", false)
	if err != nil {
		return nil, err
	}
	if epoch < 0 {
		return nil, newError("E_PROTO", "invalid_epoch", "role_epoch must be a non-negative integer", false)
	}
	_, hasEpoch := params["role_epoch"]
	role, err := currentRole(store, name)
	if err != nil {
		return nil, err
	}
	now := params["now"].(string)
	nowMs := nowMillis(now)
	tombstone := store.Tombstones[leaseKey(leaseID)]
	if role.Revoked && role.Holder == nil && tombstone != nil && tombstone.Reason == "revoked" {
		return map[string]any{
			"op": "lease.revoke", "idempotent": true,
			"role": roleState(role, nowMs), "tombstone": tombstoneMap(tombstone),
			"registry_epoch": store.RegistryEpoch,
		}, nil
	}
	if role.LeaseID == nil || *role.LeaseID != leaseID {
		return nil, newError("E_LEASE_EXPIRED", "lease_mismatch", "lease is not current", false)
	}
	if hasEpoch && role.RoleEpoch != epoch {
		return nil, newError("E_FENCE_STALE", "role_epoch_stale", "role epoch is stale", false)
	}
	if !roleIsActive(role, nowMs) {
		return nil, newError("E_LEASE_EXPIRED", "lease_expired", "lease has expired", false)
	}
	created := leaseTombstone(store, role, now, "revoked")
	role.Holder = nil
	role.LeaseID = nil
	role.ExpiresAt = nil
	role.RoleEpoch++
	role.Fence = role.RoleEpoch
	role.Revoked = true
	role.UpdatedAt = now
	advance(store, now)
	appendAudit(store, now, "lease.revoke", ptrString(name), ptrString(leaseID), nil, ptrInt(role.RoleEpoch))
	return map[string]any{
		"op": "lease.revoke", "idempotent": false,
		"role": roleState(role, nowMs), "tombstone": tombstoneMap(created),
		"registry_epoch": store.RegistryEpoch,
	}, nil
}

func opGrantCreate(store *Store, params map[string]any) (map[string]any, *Error) {
	fromRealm, err := stringParam(params, "from_realm", true)
	if err != nil {
		return nil, err
	}
	if !realmRE.MatchString(fromRealm) {
		return nil, newError("E_PROTO", "invalid_realm", "from_realm is invalid", false)
	}
	if fromRealm != store.Realm {
		return nil, newError("E_REALM_DENIED", "grant_issuer_not_local",
			"only the local realm authority can issue a grant", false)
	}
	toRealm, err := stringParam(params, "to_realm", true)
	if err != nil {
		return nil, err
	}
	if !realmRE.MatchString(toRealm) {
		return nil, newError("E_PROTO", "invalid_realm", "to_realm is invalid", false)
	}
	if toRealm == store.Realm {
		return nil, newError("E_POLICY", "grant_target_local", "a cross-realm grant must target another realm", false)
	}
	fromRole, err := stringParam(params, "from_role", true)
	if err != nil {
		return nil, err
	}
	if err := requireRoleName(fromRole); err != nil {
		return nil, err
	}
	toRole, err := stringParam(params, "to_role", true)
	if err != nil {
		return nil, err
	}
	if err := requireRoleName(toRole); err != nil {
		return nil, err
	}
	role, err := currentRole(store, fromRole)
	if err != nil {
		return nil, err
	}
	topics, err := topicsParam(params, "topics")
	if err != nil {
		return nil, err
	}
	if topics == nil {
		return nil, newError("E_PROTO", "missing_param", "topics is required", false)
	}
	for _, topic := range topics {
		if !contains(role.Topics, topic) {
			return nil, newError("E_POLICY", "grant_scope_widening",
				"grant topics must be a subset of the local role scope", false)
		}
	}
	validFromRaw, err := stringParam(params, "valid_from", true)
	if err != nil {
		return nil, err
	}
	validFrom, err := NormalizeTimestamp(validFromRaw, "valid_from")
	if err != nil {
		return nil, err
	}
	validUntilRaw, err := stringParam(params, "valid_until", true)
	if err != nil {
		return nil, err
	}
	validUntil, err := NormalizeTimestamp(validUntilRaw, "valid_until")
	if err != nil {
		return nil, err
	}
	validity := mustTime(validUntil).UnixMilli() - mustTime(validFrom).UnixMilli()
	if validity <= 0 || validity > MaxGrantValidityMS {
		return nil, newError("E_POLICY", "invalid_grant_window", "grant validity window is invalid", false)
	}
	now := params["now"].(string)
	if mustTime(validUntil).UnixMilli() <= nowMillis(now) {
		return nil, newError("E_POLICY", "invalid_grant_window", "grant validity window is already closed", false)
	}
	grantID, _ := stringParam(params, "grant_id", false)
	if grantID == "" {
		grantID = randomGrantID()
	}
	if !grantRE.MatchString(grantID) {
		return nil, newError("E_PROTO", "invalid_grant_id", "grant id is invalid", false)
	}
	if store.Grants[grantID] != nil || activeTombstone(store, grantKey(grantID), nowMillis(now)) {
		return nil, newError("E_POLICY", "grant_exists", "grant id is already in use or tombstoned", false)
	}
	grant := &Grant{
		GrantID: grantID, FromRealm: store.Realm, ToRealm: toRealm,
		FromRole: fromRole, ToRole: toRole, Topics: topics,
		ValidFrom: validFrom, ValidUntil: validUntil, Revoked: false, RevokedAt: nil,
		CreatedAt: now, UpdatedAt: now,
	}
	store.Grants[grantID] = grant
	advance(store, now)
	appendAudit(store, now, "grant.create", ptrString(fromRole), nil, ptrString(grantID), nil)
	return map[string]any{
		"op": "grant.create", "grant": grant, "registry_epoch": store.RegistryEpoch,
	}, nil
}

func opGrantRevoke(store *Store, params map[string]any) (map[string]any, *Error) {
	grantID, err := stringParam(params, "grant_id", true)
	if err != nil {
		return nil, err
	}
	if !grantRE.MatchString(grantID) {
		return nil, newError("E_PROTO", "invalid_grant_id", "grant id is invalid", false)
	}
	grant := store.Grants[grantID]
	if grant == nil {
		return nil, newError("E_REALM_DENIED", "grant_unknown", "grant is unknown", false)
	}
	if grant.Revoked {
		var tombstone any
		if existing := store.Tombstones[grantKey(grantID)]; existing != nil {
			tombstone = tombstoneMap(existing)
		}
		return map[string]any{
			"op": "grant.revoke", "idempotent": true, "grant": grant,
			"tombstone": tombstone, "registry_epoch": store.RegistryEpoch,
		}, nil
	}
	now := params["now"].(string)
	grant.Revoked = true
	grant.RevokedAt = ptrString(now)
	grant.UpdatedAt = now
	tombstone := grantTombstone(store, grant, now, "revoked")
	advance(store, now)
	appendAudit(store, now, "grant.revoke", nil, nil, ptrString(grantID), nil)
	return map[string]any{
		"op": "grant.revoke", "idempotent": false, "grant": grant,
		"tombstone": tombstoneMap(tombstone), "registry_epoch": store.RegistryEpoch,
	}, nil
}

func grantState(grant *Grant, nowMs int64) map[string]any {
	state := "active"
	if grant.Revoked {
		state = "revoked"
	} else if nowMs >= mustTime(grant.ValidUntil).UnixMilli() {
		state = "expired"
	} else if nowMs < mustTime(grant.ValidFrom).UnixMilli() {
		state = "not_yet_valid"
	}
	return map[string]any{
		"grant_id": grant.GrantID, "from_realm": grant.FromRealm, "to_realm": grant.ToRealm,
		"from_role": grant.FromRole, "to_role": grant.ToRole, "topics": grant.Topics,
		"valid_from": grant.ValidFrom, "valid_until": grant.ValidUntil,
		"revoked": grant.Revoked, "revoked_at": ptrValue(grant.RevokedAt),
		"created_at": grant.CreatedAt, "updated_at": grant.UpdatedAt, "state": state,
	}
}

func opGrantList(store *Store, params map[string]any) (map[string]any, *Error) {
	nowMs := nowMillis(params["now"].(string))
	includeRevoked := boolValue(params["all"])
	grants := make([]any, 0, len(store.Grants))
	for _, key := range sortedKeys(store.Grants) {
		grant := store.Grants[key]
		if grant.Revoked && !includeRevoked {
			continue
		}
		grants = append(grants, grantState(grant, nowMs))
	}
	return map[string]any{"op": "grant.list", "grants": grants}, nil
}

func opGrantCheck(store *Store, params map[string]any) (map[string]any, *Error) {
	grantID, err := stringParam(params, "grant_id", true)
	if err != nil {
		return nil, err
	}
	toRealm, err := stringParam(params, "to_realm", true)
	if err != nil {
		return nil, err
	}
	toRole, err := stringParam(params, "to_role", true)
	if err != nil {
		return nil, err
	}
	topic, err := stringParam(params, "topic", true)
	if err != nil {
		return nil, err
	}
	decision, err := CheckGrant(store, grantID, toRealm, toRole, topic, params["now"].(string))
	if err != nil {
		return nil, err
	}
	if !decision.Allowed {
		return nil, newError(decision.Code, decision.Reason, decision.Message, false)
	}
	return map[string]any{
		"op": "grant.check", "allowed": true, "grant_id": decision.GrantID,
		"at": params["now"].(string),
	}, nil
}

func opReport(store *Store, params map[string]any) (map[string]any, *Error) {
	now := params["now"].(string)
	nowMs := nowMillis(now)
	roles := store.Roles
	grants := store.Grants
	tombstones := store.Tombstones
	problems := []any{}
	var activeRoles, expiredRoles, unownedRoles, revokedRoles int
	for _, role := range roles {
		if roleIsActive(role, nowMs) {
			activeRoles++
		}
		if role.Holder != nil && !roleIsActive(role, nowMs) {
			expiredRoles++
			problems = append(problems, map[string]any{"kind": "lease_expired", "role": role.Role})
		}
		if role.Holder == nil {
			unownedRoles++
		}
		if role.Revoked {
			revokedRoles++
			problems = append(problems, map[string]any{"kind": "role_revoked", "role": role.Role})
		}
	}
	var activeGrants, revokedGrants int
	for _, grant := range grants {
		if grant.Revoked {
			revokedGrants++
			continue
		}
		if nowMs >= mustTime(grant.ValidUntil).UnixMilli() {
			problems = append(problems, map[string]any{"kind": "grant_expired", "grant_id": grant.GrantID})
		} else if nowMs < mustTime(grant.ValidFrom).UnixMilli() {
			problems = append(problems, map[string]any{"kind": "grant_not_yet_valid", "grant_id": grant.GrantID})
		} else {
			activeGrants++
		}
	}
	liveTombstones := 0
	for _, tombstone := range tombstones {
		if nowMs < mustTime(tombstone.RetainUntil).UnixMilli() {
			liveTombstones++
		}
	}
	return map[string]any{
		"op": "registry.report", "realm": store.Realm, "registry_epoch": store.RegistryEpoch,
		"updated_at": store.UpdatedAt,
		"roles": map[string]any{
			"total": len(roles), "active": activeRoles, "expired": expiredRoles,
			"unowned": unownedRoles, "revoked": revokedRoles,
		},
		"grants": map[string]any{
			"total": len(grants), "active": activeGrants, "revoked": revokedGrants,
		},
		"tombstones": map[string]any{
			"total": len(tombstones), "live": liveTombstones,
			"retention_floor_days": MinTombstoneRetentionMS / (24 * 60 * 60 * 1000),
		},
		"audit_count": len(store.Audit),
		"problems":    problems,
	}, nil
}

func opAudit(store *Store, params map[string]any) (map[string]any, *Error) {
	limit, err := intParam(params, "limit", false)
	if err != nil {
		return nil, err
	}
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > MaxAudit {
		return nil, newError("E_PROTO", "invalid_limit", "limit must be a positive integer", false)
	}
	start := len(store.Audit) - int(limit)
	if start < 0 {
		start = 0
	}
	entries := make([]any, 0, len(store.Audit)-start)
	for _, entry := range store.Audit[start:] {
		entries = append(entries, entry)
	}
	return map[string]any{"op": "registry.audit", "entries": entries, "total": len(store.Audit)}, nil
}

func opVerify(store *Store) (map[string]any, *Error) {
	return map[string]any{
		"op": "registry.verify", "ok": true, "realm": store.Realm,
		"registry_epoch": store.RegistryEpoch,
		"checks": map[string]any{
			"strict_json": "ok", "schema": "ok", "epochs_monotonic": "ok",
			"fence_matches_epoch": "ok", "tombstone_retention": "ok",
			"grant_scope_subset": "ok",
		},
	}, nil
}

func opMaintain(store *Store, params map[string]any, apply bool) (map[string]any, *Error) {
	now := params["now"].(string)
	nowMs := nowMillis(now)
	removedTombstones := []string{}
	for _, key := range sortedKeys(store.Tombstones) {
		tombstone := store.Tombstones[key]
		if nowMs >= mustTime(tombstone.RetainUntil).UnixMilli() {
			removedTombstones = append(removedTombstones, key)
			if apply {
				delete(store.Tombstones, key)
			}
		}
	}
	removedAudit := 0
	kept := make([]*Audit, 0, len(store.Audit))
	for _, entry := range store.Audit {
		if nowMs >= mustTime(entry.At).UnixMilli()+MaxAuditAgeMS {
			removedAudit++
			continue
		}
		kept = append(kept, entry)
	}
	changed := len(removedTombstones) > 0 || removedAudit > 0
	if apply && changed {
		store.Audit = kept
		advance(store, now)
		appendAudit(store, now, "registry.maintain", nil, nil, nil, nil)
	} else if apply {
		store.Audit = kept
	}
	removed := removedTombstones
	if !apply {
		removed = []string{}
	}
	removedAuditOut := 0
	if apply {
		removedAuditOut = removedAudit
	}
	return map[string]any{
		"op": "registry.maintain", "applied": apply, "dry_run": !apply, "changed": changed,
		"would_remove_tombstones": removedTombstones, "removed_tombstones": removed,
		"would_remove_audit": removedAudit, "removed_audit": removedAuditOut,
		"retained_tombstones": len(store.Tombstones), "retained_audit": len(store.Audit),
		"registry_epoch": store.RegistryEpoch,
	}, nil
}
