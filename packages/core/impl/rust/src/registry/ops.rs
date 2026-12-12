// Registry operations: leases/epochs/fence, grants, tombstones, report and
// maintenance. Semantics mirror the Node implementation line by line; the
// transport policy gate reads the store directly through the pure
// `policy_view`/`check_grant` helpers.

use crate::registry::json::{
    canonical_timestamp_ms, normalize_timestamp as parse_normalized_timestamp, J,
};
use crate::registry::{
    audit_to_j, fail, grant_key, grant_tombstone_live, grant_to_j, is_active, is_realm,
    is_valid_topic, lease_key, load_registry, new_grant_id, new_lease_id, normalize_topics,
    require_epoch, require_grant_id, require_handover, require_lease_id, require_principal,
    require_role, require_ttl, role_state_to_j, save_registry, tombstone_live, tombstone_to_j,
    AuditEntry, Grant, Role, Store, Tombstone, CLOCK_SKEW_MS, DEFAULT_LEASE_TTL_MS, MAX_AUDIT,
    MAX_AUDIT_AGE_MS, MAX_GRANT_VALIDITY_MS, TOMBSTONE_MIN_RETENTION_MS,
};
use crate::transport::json::format_timestamp;

#[derive(Clone, Debug, Default)]
pub struct Params {
    pub now: Option<String>,
    pub dry_run: bool,
    pub apply: bool,
    pub role: Option<String>,
    pub holder: Option<String>,
    pub expected_epoch: Option<i64>,
    pub ttl_ms: Option<i64>,
    pub topics: Option<Vec<String>>,
    pub handover: Option<String>,
    pub lease_id: Option<String>,
    pub role_epoch: Option<i64>,
    pub grant_id: Option<String>,
    pub from_realm: Option<String>,
    pub to_realm: Option<String>,
    pub from_role: Option<String>,
    pub to_role: Option<String>,
    pub valid_from: Option<String>,
    pub valid_until: Option<String>,
    pub topic: Option<String>,
    pub limit: Option<i64>,
    pub all: bool,
}

const READ_OPS: [&str; 8] = [
    "show",
    "verify",
    "role-list",
    "role-get",
    "grant-list",
    "grant-check",
    "report",
    "audit",
];
const MUTATION_OPS: [&str; 8] = [
    "lease-claim",
    "lease-renew",
    "lease-release",
    "lease-transfer",
    "lease-revoke",
    "grant-create",
    "grant-revoke",
    "maintain",
];

pub fn run_registry_op(state_dir: &str, op: &str, params: &Params) -> Result<J, crate::registry::RegistryError> {
    let now = match params.now.as_deref() {
        Some(text) => normalize_param(text, "now")?,
        None => crate::registry::now_timestamp(),
    };
    if params.dry_run && params.apply {
        return Err(fail(
            "E_PROTO",
            "--dry-run and --apply are mutually exclusive",
            "conflicting_flags",
        ));
    }
    let read = READ_OPS.contains(&op);
    if !read && !MUTATION_OPS.contains(&op) {
        return Err(fail(
            "E_UNSUPPORTED",
            format!("unsupported registry operation: {op}"),
            "unsupported_operation",
        ));
    }
    let mut working = load_registry(state_dir)?;
    let outcome = apply_operation(&mut working, op, params, &now, params.apply)?;
    let effective_dry_run = if read {
        false
    } else if op == "maintain" {
        !params.apply
    } else {
        params.dry_run
    };
    let mut applied = false;
    if !read && !effective_dry_run && !outcome.idempotent {
        if op != "maintain" || outcome.changed {
            save_registry(state_dir, &working)?;
            applied = true;
        }
    }
    let head = J::obj(vec![
        ("ok", J::bool(true)),
        ("dry_run", J::bool(effective_dry_run)),
        ("applied", J::bool(applied)),
    ]);
    Ok(merge(head, outcome.result))
}

fn merge(head: J, result: J) -> J {
    match (head, result) {
        (J::Obj(mut left), J::Obj(right)) => {
            for (key, value) in right {
                if let Some(existing) = left.iter_mut().find(|(name, _)| *name == key) {
                    existing.1 = value;
                } else {
                    left.push((key, value));
                }
            }
            J::Obj(left)
        }
        (_, result) => result,
    }
}

struct Outcome {
    result: J,
    idempotent: bool,
    changed: bool,
}

impl Outcome {
    fn plain(result: J) -> Self {
        Self {
            result,
            idempotent: false,
            changed: false,
        }
    }
}

fn apply_operation(
    store: &mut Store,
    op: &str,
    params: &Params,
    now: &str,
    apply: bool,
) -> Result<Outcome, crate::registry::RegistryError> {
    match op {
        "show" => Ok(Outcome::plain(op_show(store, now))),
        "verify" => Ok(Outcome::plain(op_verify(store))),
        "role-list" => Ok(Outcome::plain(op_role_list(store, now))),
        "role-get" => Ok(Outcome::plain(op_role_get(store, params, now)?)),
        "lease-claim" => Ok(Outcome::plain(op_lease_claim(store, params, now)?)),
        "lease-renew" => Ok(Outcome::plain(op_lease_renew(store, params, now)?)),
        "lease-release" => Ok(Outcome::plain(op_lease_release(store, params, now)?)),
        "lease-transfer" => Ok(Outcome::plain(op_lease_transfer(store, params, now)?)),
        "lease-revoke" => op_lease_revoke(store, params, now),
        "grant-create" => Ok(Outcome::plain(op_grant_create(store, params, now)?)),
        "grant-revoke" => op_grant_revoke(store, params, now),
        "grant-list" => Ok(Outcome::plain(op_grant_list(store, params, now))),
        "grant-check" => Ok(Outcome::plain(op_grant_check(store, params, now)?)),
        "report" => Ok(Outcome::plain(op_report(store, now))),
        "audit" => Ok(Outcome::plain(op_audit(store, params)?)),
        "maintain" => op_maintain(store, now, apply),
        _ => Err(fail(
            "E_UNSUPPORTED",
            format!("unsupported registry operation: {op}"),
            "unsupported_operation",
        )),
    }
}

fn now_ms(now: &str) -> i64 {
    canonical_timestamp_ms(now).expect("normalized timestamp")
}

fn normalize_param(value: &str, label: &str) -> Result<String, crate::registry::RegistryError> {
    parse_normalized_timestamp(value).ok_or_else(|| {
        fail(
            "E_PROTO",
            format!("{label} must be an RFC 3339 timestamp"),
            "invalid_timestamp",
        )
    })
}

fn op_show(store: &Store, now: &str) -> J {
    let now_ms = now_ms(now);
    let roles = store
        .roles
        .values()
        .map(|role| role_state_to_j(role, now_ms))
        .collect();
    let grants = store.grants.values().map(grant_to_j).collect();
    let tombstones = store
        .tombstones
        .values()
        .map(tombstone_to_j)
        .collect();
    J::obj(vec![
        ("op", J::str("registry.show")),
        ("realm", J::str(store.realm.clone())),
        ("registry_epoch", J::int(store.registry_epoch)),
        ("updated_at", J::str(store.updated_at.clone())),
        ("roles", J::Arr(roles)),
        ("grants", J::Arr(grants)),
        ("tombstones", J::Arr(tombstones)),
        ("audit_count", J::int(store.audit.len() as i64)),
    ])
}

fn op_role_list(store: &Store, now: &str) -> J {
    let now_ms = now_ms(now);
    let roles = store
        .roles
        .values()
        .map(|role| role_state_to_j(role, now_ms))
        .collect();
    J::obj(vec![
        ("op", J::str("role.list")),
        ("roles", J::Arr(roles)),
    ])
}

fn op_role_get(
    store: &Store,
    params: &Params,
    now: &str,
) -> Result<J, crate::registry::RegistryError> {
    let role_name = require_role(params.role.as_deref())?;
    let role = current_role(store, &role_name)?;
    Ok(J::obj(vec![
        ("op", J::str("role.get")),
        ("role", role_state_to_j(&role, now_ms(now))),
    ]))
}

fn op_lease_claim(
    store: &mut Store,
    params: &Params,
    now: &str,
) -> Result<J, crate::registry::RegistryError> {
    let role_name = require_role(params.role.as_deref())?;
    let holder = require_principal(params.holder.as_deref(), "holder")?;
    let ttl = require_ttl(params.ttl_ms)?;
    let expected_epoch = require_epoch(params.expected_epoch, "expected_epoch")?;
    let handover = require_handover(params.handover.as_deref())?;
    let topics = match &params.topics {
        Some(items) => Some(normalize_topics(items)?),
        None => None,
    };
    let lease_id = match params.lease_id.as_deref() {
        Some(text) => require_lease_id(Some(text))?,
        None => new_lease_id()?,
    };
    let at_ms = now_ms(now);
    let expires_at = format_timestamp(at_ms + ttl);
    let existing = store.roles.get(&role_name).cloned();
    let mut tombstone = None;
    let role_epoch;

    if let Some(existing) = &existing {
        if existing.role_epoch != expected_epoch {
            return Err(fail(
                "E_FENCE_STALE",
                "expected epoch does not match the registry",
                "expected_epoch_mismatch",
            )
            .with_detail(J::obj(vec![(
                "current_epoch",
                J::int(existing.role_epoch),
            )])));
        }
        if is_active(existing, at_ms) {
            let hint = match &existing.holder {
                Some(name) => format!("{}…", safe_prefix(name, 16)),
                None => "unknown".to_string(),
            };
            return Err(fail(
                "E_ROLE_CONFLICT",
                "role already has an active lease",
                "role_conflict",
            )
            .with_detail(J::obj(vec![
                ("current_epoch", J::int(existing.role_epoch)),
                ("holder_hint", J::str(hint)),
            ])));
        }
        if existing.lease_id.is_some() {
            let created = lease_tombstone(existing, now, "expired");
            store.tombstones.insert(created.key(), created.clone());
            tombstone = Some(created);
        }
        role_epoch = existing.role_epoch + 1;
        let record = Role {
            role: role_name.clone(),
            holder: Some(holder),
            lease_id: Some(lease_id.clone()),
            role_epoch,
            fence: role_epoch,
            topics: topics.unwrap_or_else(|| existing.topics.clone()),
            lease_ttl_ms: ttl,
            expires_at: Some(expires_at),
            handover: handover.unwrap_or_else(|| existing.handover.clone()),
            revoked: false,
            updated_at: now.to_string(),
        };
        store.roles.insert(role_name.clone(), record);
    } else {
        if expected_epoch != 0 {
            return Err(fail(
                "E_FENCE_STALE",
                "expected epoch does not match the registry",
                "expected_epoch_mismatch",
            ));
        }
        role_epoch = 1;
        store.roles.insert(
            role_name.clone(),
            Role {
                role: role_name.clone(),
                holder: Some(holder),
                lease_id: Some(lease_id.clone()),
                role_epoch,
                fence: role_epoch,
                topics: topics.unwrap_or_else(|| {
                    crate::registry::BUILTIN_TOPICS
                        .iter()
                        .map(|topic| topic.to_string())
                        .collect()
                }),
                lease_ttl_ms: ttl,
                expires_at: Some(expires_at),
                handover: handover.unwrap_or_else(|| "pending".to_string()),
                revoked: false,
                updated_at: now.to_string(),
            },
        );
    }
    advance(store, now);
    append_audit(
        store,
        now,
        "lease.claim",
        Some(&role_name),
        Some(&lease_id),
        None,
        Some(role_epoch),
    );
    let role = store.roles.get(&role_name).cloned().expect("inserted role");
    Ok(J::obj(vec![
        ("op", J::str("lease.claim")),
        ("role", role_state_to_j(&role, at_ms)),
        (
            "tombstone",
            match tombstone {
                Some(item) => tombstone_to_j(&item),
                None => J::Null,
            },
        ),
        ("registry_epoch", J::int(store.registry_epoch)),
    ]))
}

fn safe_prefix(text: &str, length: usize) -> &str {
    if text.len() <= length {
        text
    } else {
        &text[..length]
    }
}

fn op_lease_renew(
    store: &mut Store,
    params: &Params,
    now: &str,
) -> Result<J, crate::registry::RegistryError> {
    let role_name = require_role(params.role.as_deref())?;
    let lease_id = require_lease_id(params.lease_id.as_deref())?;
    let epoch = require_epoch(params.role_epoch, "role_epoch")?;
    let ttl = require_ttl(params.ttl_ms)?;
    let mut role = current_role(store, &role_name)?;
    let at_ms = now_ms(now);
    check_lease_binding(&role, &lease_id, epoch, at_ms)?;
    role.lease_ttl_ms = ttl;
    role.expires_at = Some(format_timestamp(at_ms + ttl));
    role.updated_at = now.to_string();
    store.roles.insert(role_name.clone(), role.clone());
    advance(store, now);
    append_audit(
        store,
        now,
        "lease.renew",
        Some(&role_name),
        Some(&lease_id),
        None,
        Some(role.role_epoch),
    );
    Ok(J::obj(vec![
        ("op", J::str("lease.renew")),
        ("role", role_state_to_j(&role, at_ms)),
        ("registry_epoch", J::int(store.registry_epoch)),
    ]))
}

fn op_lease_release(
    store: &mut Store,
    params: &Params,
    now: &str,
) -> Result<J, crate::registry::RegistryError> {
    let role_name = require_role(params.role.as_deref())?;
    let lease_id = require_lease_id(params.lease_id.as_deref())?;
    let epoch = require_epoch(params.role_epoch, "role_epoch")?;
    let mut role = current_role(store, &role_name)?;
    let at_ms = now_ms(now);
    check_lease_binding(&role, &lease_id, epoch, at_ms)?;
    let tombstone = lease_tombstone(&role, now, "released");
    store.tombstones.insert(tombstone.key(), tombstone.clone());
    role.holder = None;
    role.lease_id = None;
    role.expires_at = None;
    role.role_epoch += 1;
    role.fence = role.role_epoch;
    role.updated_at = now.to_string();
    store.roles.insert(role_name.clone(), role.clone());
    advance(store, now);
    append_audit(
        store,
        now,
        "lease.release",
        Some(&role_name),
        Some(&lease_id),
        None,
        Some(role.role_epoch),
    );
    Ok(J::obj(vec![
        ("op", J::str("lease.release")),
        ("role", role_state_to_j(&role, at_ms)),
        ("tombstone", tombstone_to_j(&tombstone)),
        ("registry_epoch", J::int(store.registry_epoch)),
    ]))
}

fn op_lease_transfer(
    store: &mut Store,
    params: &Params,
    now: &str,
) -> Result<J, crate::registry::RegistryError> {
    let role_name = require_role(params.role.as_deref())?;
    let lease_id = require_lease_id(params.lease_id.as_deref())?;
    let epoch = require_epoch(params.role_epoch, "role_epoch")?;
    let holder = require_principal(params.holder.as_deref(), "holder")?;
    let ttl = require_ttl(params.ttl_ms)?;
    let mut role = current_role(store, &role_name)?;
    let at_ms = now_ms(now);
    check_lease_binding(&role, &lease_id, epoch, at_ms)?;
    let tombstone = lease_tombstone(&role, now, "transferred");
    store.tombstones.insert(tombstone.key(), tombstone.clone());
    role.holder = Some(holder);
    role.lease_id = Some(new_lease_id()?);
    role.role_epoch += 1;
    role.fence = role.role_epoch;
    role.lease_ttl_ms = ttl;
    role.expires_at = Some(format_timestamp(at_ms + ttl));
    role.updated_at = now.to_string();
    store.roles.insert(role_name.clone(), role.clone());
    advance(store, now);
    append_audit(
        store,
        now,
        "lease.transfer",
        Some(&role_name),
        role.lease_id.as_deref(),
        None,
        Some(role.role_epoch),
    );
    Ok(J::obj(vec![
        ("op", J::str("lease.transfer")),
        ("role", role_state_to_j(&role, at_ms)),
        ("previous_tombstone", tombstone_to_j(&tombstone)),
        ("registry_epoch", J::int(store.registry_epoch)),
    ]))
}

fn op_lease_revoke(
    store: &mut Store,
    params: &Params,
    now: &str,
) -> Result<Outcome, crate::registry::RegistryError> {
    let role_name = require_role(params.role.as_deref())?;
    let mut role = current_role(store, &role_name)?;
    let lease_id = require_lease_id(params.lease_id.as_deref())?;
    let epoch = match params.role_epoch {
        Some(value) => Some(require_epoch(Some(value), "role_epoch")?),
        None => None,
    };
    let at_ms = now_ms(now);
    let existing_tombstone = store.tombstones.get(&lease_key(&lease_id)).cloned();
    if role.revoked && role.holder.is_none() {
        if let Some(Tombstone::Lease { reason, .. }) = &existing_tombstone {
            if reason == "revoked" {
                return Ok(Outcome {
                    result: J::obj(vec![
                        ("op", J::str("lease.revoke")),
                        ("idempotent", J::bool(true)),
                        ("role", role_state_to_j(&role, at_ms)),
                        (
                            "tombstone",
                            existing_tombstone
                                .as_ref()
                                .map(tombstone_to_j)
                                .unwrap_or(J::Null),
                        ),
                        ("registry_epoch", J::int(store.registry_epoch)),
                    ]),
                    idempotent: true,
                    changed: false,
                });
            }
        }
    }
    if role.lease_id.as_deref() != Some(lease_id.as_str()) {
        return Err(fail(
            "E_LEASE_EXPIRED",
            "lease is not current",
            "lease_mismatch",
        ));
    }
    if let Some(expected) = epoch {
        if role.role_epoch != expected {
            return Err(fail("E_FENCE_STALE", "role epoch is stale", "role_epoch_stale"));
        }
    }
    if !is_active(&role, at_ms) {
        return Err(fail("E_LEASE_EXPIRED", "lease has expired", "lease_expired"));
    }
    let created = lease_tombstone(&role, now, "revoked");
    store.tombstones.insert(created.key(), created.clone());
    role.holder = None;
    role.lease_id = None;
    role.expires_at = None;
    role.role_epoch += 1;
    role.fence = role.role_epoch;
    role.revoked = true;
    role.updated_at = now.to_string();
    store.roles.insert(role_name.clone(), role.clone());
    advance(store, now);
    append_audit(
        store,
        now,
        "lease.revoke",
        Some(&role_name),
        Some(&lease_id),
        None,
        Some(role.role_epoch),
    );
    Ok(Outcome {
        result: J::obj(vec![
            ("op", J::str("lease.revoke")),
            ("idempotent", J::bool(false)),
            ("role", role_state_to_j(&role, at_ms)),
            ("tombstone", tombstone_to_j(&created)),
            ("registry_epoch", J::int(store.registry_epoch)),
        ]),
        idempotent: false,
        changed: true,
    })
}

fn op_grant_create(
    store: &mut Store,
    params: &Params,
    now: &str,
) -> Result<J, crate::registry::RegistryError> {
    let from_realm = match params.from_realm.as_deref() {
        Some(text) if is_realm(text) => text,
        _ => return Err(fail("E_PROTO", "from_realm is invalid", "invalid_realm")),
    };
    if from_realm != store.realm {
        return Err(fail(
            "E_REALM_DENIED",
            "only the local realm authority can issue a grant",
            "grant_issuer_not_local",
        ));
    }
    let to_realm = match params.to_realm.as_deref() {
        Some(text) if is_realm(text) => text,
        _ => return Err(fail("E_PROTO", "to_realm is invalid", "invalid_realm")),
    };
    if to_realm == store.realm {
        return Err(fail(
            "E_POLICY",
            "a cross-realm grant must target another realm",
            "grant_target_local",
        ));
    }
    let from_role = require_role(params.from_role.as_deref())?;
    let to_role = require_role(params.to_role.as_deref())?;
    let role = current_role(store, &from_role)?;
    let topics_input = params.topics.clone().unwrap_or_default();
    let topics = normalize_topics(&topics_input)?;
    for topic in &topics {
        if !role.topics.contains(topic) {
            return Err(fail(
                "E_POLICY",
                "grant topics must be a subset of the local role scope",
                "grant_scope_widening",
            ));
        }
    }
    let valid_from = normalize_param(
        params.valid_from.as_deref().unwrap_or(""),
        "valid_from",
    )?;
    let valid_until = normalize_param(
        params.valid_until.as_deref().unwrap_or(""),
        "valid_until",
    )?;
    let from_ms = canonical_timestamp_ms(&valid_from).expect("normalized");
    let until_ms = canonical_timestamp_ms(&valid_until).expect("normalized");
    let validity = until_ms - from_ms;
    if validity <= 0 || validity > MAX_GRANT_VALIDITY_MS {
        return Err(fail(
            "E_POLICY",
            "grant validity window is invalid",
            "invalid_grant_window",
        ));
    }
    if until_ms <= now_ms(now) {
        return Err(fail(
            "E_POLICY",
            "grant validity window is already closed",
            "invalid_grant_window",
        ));
    }
    let grant_id = match params.grant_id.as_deref() {
        Some(text) => require_grant_id(Some(text))?,
        None => new_grant_id()?,
    };
    if store.grants.contains_key(&grant_id)
        || grant_tombstone_live(store, &grant_id, now_ms(now))
    {
        return Err(fail(
            "E_POLICY",
            "grant id is already in use or tombstoned",
            "grant_exists",
        ));
    }
    let grant = Grant {
        grant_id: grant_id.clone(),
        from_realm: store.realm.clone(),
        to_realm: to_realm.to_string(),
        from_role: from_role.clone(),
        to_role: to_role.clone(),
        topics,
        valid_from,
        valid_until,
        revoked: false,
        revoked_at: None,
        created_at: now.to_string(),
        updated_at: now.to_string(),
    };
    store.grants.insert(grant_id.clone(), grant.clone());
    advance(store, now);
    append_audit(
        store,
        now,
        "grant.create",
        Some(&from_role),
        None,
        Some(&grant_id),
        None,
    );
    Ok(J::obj(vec![
        ("op", J::str("grant.create")),
        ("grant", grant_to_j(&grant)),
        ("registry_epoch", J::int(store.registry_epoch)),
    ]))
}

fn op_grant_revoke(
    store: &mut Store,
    params: &Params,
    now: &str,
) -> Result<Outcome, crate::registry::RegistryError> {
    let grant_id = require_grant_id(params.grant_id.as_deref())?;
    let Some(grant) = store.grants.get(&grant_id).cloned() else {
        return Err(fail("E_REALM_DENIED", "grant is unknown", "grant_unknown"));
    };
    if grant.revoked {
        return Ok(Outcome {
            result: J::obj(vec![
                ("op", J::str("grant.revoke")),
                ("idempotent", J::bool(true)),
                ("grant", grant_to_j(&grant)),
                (
                    "tombstone",
                    store
                        .tombstones
                        .get(&grant_key(&grant_id))
                        .map(tombstone_to_j)
                        .unwrap_or(J::Null),
                ),
                ("registry_epoch", J::int(store.registry_epoch)),
            ]),
            idempotent: true,
            changed: false,
        });
    }
    let mut revoked = grant;
    revoked.revoked = true;
    revoked.revoked_at = Some(now.to_string());
    revoked.updated_at = now.to_string();
    let tombstone = grant_tombstone(store, &revoked, now, "revoked");
    store.tombstones.insert(tombstone.key(), tombstone.clone());
    store.grants.insert(grant_id.clone(), revoked.clone());
    advance(store, now);
    append_audit(
        store,
        now,
        "grant.revoke",
        None,
        None,
        Some(&grant_id),
        None,
    );
    Ok(Outcome {
        result: J::obj(vec![
            ("op", J::str("grant.revoke")),
            ("idempotent", J::bool(false)),
            ("grant", grant_to_j(&revoked)),
            ("tombstone", tombstone_to_j(&tombstone)),
            ("registry_epoch", J::int(store.registry_epoch)),
        ]),
        idempotent: false,
        changed: true,
    })
}

fn op_grant_list(store: &Store, params: &Params, now: &str) -> J {
    let at_ms = now_ms(now);
    let include_revoked = params.all;
    let grants = store
        .grants
        .values()
        .filter(|grant| include_revoked || !grant.revoked)
        .map(|grant| {
            let from_ms = canonical_timestamp_ms(&grant.valid_from).unwrap_or(0);
            let until_ms = canonical_timestamp_ms(&grant.valid_until).unwrap_or(0);
            let state = if grant.revoked {
                "revoked"
            } else if at_ms >= until_ms {
                "expired"
            } else if at_ms < from_ms {
                "not_yet_valid"
            } else {
                "active"
            };
            let mut entries = match grant_to_j(grant) {
                J::Obj(entries) => entries,
                _ => Vec::new(),
            };
            entries.push(("state".to_string(), J::str(state)));
            J::Obj(entries)
        })
        .collect();
    J::obj(vec![
        ("op", J::str("grant.list")),
        ("grants", J::Arr(grants)),
    ])
}

fn op_grant_check(
    store: &Store,
    params: &Params,
    now: &str,
) -> Result<J, crate::registry::RegistryError> {
    let grant_id = require_grant_id(params.grant_id.as_deref())?;
    let to_realm = match params.to_realm.as_deref() {
        Some(text) if is_realm(text) => text,
        _ => return Err(fail("E_PROTO", "target realm is invalid", "invalid_realm")),
    };
    let to_role = require_role(params.to_role.as_deref())?;
    let Some(topic) = params.topic.as_deref() else {
        return Err(fail("E_PROTO", "topic is invalid", "invalid_topic"));
    };
    if !is_valid_topic(topic) {
        return Err(fail("E_PROTO", "topic is invalid", "invalid_topic"));
    }
    let at_ms = now_ms(now);
    let Some(grant) = store.grants.get(&grant_id) else {
        return Err(fail(
            "E_REALM_DENIED",
            "no usable cross-realm grant",
            "grant_unknown",
        ));
    };
    if grant.revoked || grant_tombstone_live(store, &grant_id, at_ms) {
        return Err(fail(
            "E_REALM_DENIED",
            "no usable cross-realm grant",
            "grant_revoked",
        ));
    }
    if grant.to_realm != to_realm || grant.to_role != to_role {
        return Err(fail(
            "E_REALM_DENIED",
            "no usable cross-realm grant",
            "grant_target_mismatch",
        ));
    }
    let from_ms = canonical_timestamp_ms(&grant.valid_from).unwrap_or(0);
    let until_ms = canonical_timestamp_ms(&grant.valid_until).unwrap_or(0);
    if at_ms < from_ms {
        return Err(fail(
            "E_REALM_DENIED",
            "no usable cross-realm grant",
            "grant_not_yet_valid",
        ));
    }
    if at_ms >= until_ms {
        return Err(fail(
            "E_REALM_DENIED",
            "no usable cross-realm grant",
            "grant_expired",
        ));
    }
    if !grant.topics.iter().any(|item| item == topic) {
        return Err(fail(
            "E_ROLE_FORBIDDEN",
            "topic is not authorized",
            "topic_scope_denied",
        ));
    }
    Ok(J::obj(vec![
        ("op", J::str("grant.check")),
        ("allowed", J::bool(true)),
        ("grant_id", J::str(grant_id)),
        ("at", J::str(now.to_string())),
    ]))
}

fn op_report(store: &Store, now: &str) -> J {
    let at_ms = now_ms(now);
    let roles: Vec<&Role> = store.roles.values().collect();
    let grants: Vec<&Grant> = store.grants.values().collect();
    let tombstones: Vec<&Tombstone> = store.tombstones.values().collect();
    let mut problems = Vec::new();
    for role in &roles {
        if role.holder.is_some() && !is_active(role, at_ms) {
            problems.push(J::obj(vec![
                ("kind", J::str("lease_expired")),
                ("role", J::str(role.role.clone())),
            ]));
        }
        if role.revoked {
            problems.push(J::obj(vec![
                ("kind", J::str("role_revoked")),
                ("role", J::str(role.role.clone())),
            ]));
        }
    }
    for grant in &grants {
        if grant.revoked {
            continue;
        }
        let from_ms = canonical_timestamp_ms(&grant.valid_from).unwrap_or(0);
        let until_ms = canonical_timestamp_ms(&grant.valid_until).unwrap_or(0);
        if at_ms >= until_ms {
            problems.push(J::obj(vec![
                ("kind", J::str("grant_expired")),
                ("grant_id", J::str(grant.grant_id.clone())),
            ]));
        }
        if at_ms < from_ms {
            problems.push(J::obj(vec![
                ("kind", J::str("grant_not_yet_valid")),
                ("grant_id", J::str(grant.grant_id.clone())),
            ]));
        }
    }
    let active_roles = roles.iter().filter(|role| is_active(role, at_ms)).count();
    let expired_roles = roles
        .iter()
        .filter(|role| role.holder.is_some() && !is_active(role, at_ms))
        .count();
    let unowned = roles.iter().filter(|role| role.holder.is_none()).count();
    let revoked_roles = roles.iter().filter(|role| role.revoked).count();
    let active_grants = grants
        .iter()
        .filter(|grant| {
            if grant.revoked {
                return false;
            }
            let from_ms = canonical_timestamp_ms(&grant.valid_from).unwrap_or(0);
            let until_ms = canonical_timestamp_ms(&grant.valid_until).unwrap_or(0);
            at_ms >= from_ms && at_ms < until_ms
        })
        .count();
    let revoked_grants = grants.iter().filter(|grant| grant.revoked).count();
    let live_tombstones = tombstones
        .iter()
        .filter(|tombstone| tombstone_live(tombstone, at_ms))
        .count();
    J::obj(vec![
        ("op", J::str("registry.report")),
        ("realm", J::str(store.realm.clone())),
        ("registry_epoch", J::int(store.registry_epoch)),
        ("updated_at", J::str(store.updated_at.clone())),
        (
            "roles",
            J::obj(vec![
                ("total", J::int(roles.len() as i64)),
                ("active", J::int(active_roles as i64)),
                ("expired", J::int(expired_roles as i64)),
                ("unowned", J::int(unowned as i64)),
                ("revoked", J::int(revoked_roles as i64)),
            ]),
        ),
        (
            "grants",
            J::obj(vec![
                ("total", J::int(grants.len() as i64)),
                ("active", J::int(active_grants as i64)),
                ("revoked", J::int(revoked_grants as i64)),
            ]),
        ),
        (
            "tombstones",
            J::obj(vec![
                ("total", J::int(tombstones.len() as i64)),
                ("live", J::int(live_tombstones as i64)),
                (
                    "retention_floor_days",
                    J::int(TOMBSTONE_MIN_RETENTION_MS / (24 * 60 * 60 * 1000)),
                ),
            ]),
        ),
        ("audit_count", J::int(store.audit.len() as i64)),
        ("problems", J::Arr(problems)),
    ])
}

fn op_audit(store: &Store, params: &Params) -> Result<J, crate::registry::RegistryError> {
    let limit = match params.limit {
        None => 100,
        Some(value) => value,
    };
    if limit < 1 || limit > MAX_AUDIT as i64 {
        return Err(fail(
            "E_PROTO",
            "limit must be a positive integer",
            "invalid_limit",
        ));
    }
    let start = store.audit.len().saturating_sub(limit as usize);
    let entries = store.audit[start..].iter().map(audit_to_j).collect();
    Ok(J::obj(vec![
        ("op", J::str("registry.audit")),
        ("entries", J::Arr(entries)),
        ("total", J::int(store.audit.len() as i64)),
    ]))
}

fn op_verify(store: &Store) -> J {
    J::obj(vec![
        ("op", J::str("registry.verify")),
        ("ok", J::bool(true)),
        ("realm", J::str(store.realm.clone())),
        ("registry_epoch", J::int(store.registry_epoch)),
        (
            "checks",
            J::obj(vec![
                ("strict_json", J::str("ok")),
                ("schema", J::str("ok")),
                ("epochs_monotonic", J::str("ok")),
                ("fence_matches_epoch", J::str("ok")),
                ("tombstone_retention", J::str("ok")),
                ("grant_scope_subset", J::str("ok")),
            ]),
        ),
    ])
}

fn op_maintain(
    store: &mut Store,
    now: &str,
    apply: bool,
) -> Result<Outcome, crate::registry::RegistryError> {
    let at_ms = now_ms(now);
    let mut removed_tombstones = Vec::new();
    for (key, tombstone) in &store.tombstones {
        if at_ms >= canonical_timestamp_ms(tombstone.retain_until()).unwrap_or(i64::MAX) {
            removed_tombstones.push(key.clone());
        }
    }
    if apply {
        for key in &removed_tombstones {
            store.tombstones.remove(key);
        }
    }
    let mut removed_audit = 0usize;
    let mut keep = Vec::new();
    for entry in &store.audit {
        let at = canonical_timestamp_ms(&entry.at).unwrap_or(i64::MAX);
        if at_ms >= at.saturating_add(MAX_AUDIT_AGE_MS) {
            removed_audit += 1;
        } else {
            keep.push(entry.clone());
        }
    }
    if apply && removed_audit > 0 {
        store.audit = keep;
    }
    let changed = !removed_tombstones.is_empty() || removed_audit > 0;
    if apply && changed {
        advance(store, now);
        append_audit(store, now, "registry.maintain", None, None, None, None);
    }
    let result = J::obj(vec![
        ("op", J::str("registry.maintain")),
        ("applied", J::bool(apply)),
        ("dry_run", J::bool(!apply)),
        ("changed", J::bool(changed)),
        (
            "would_remove_tombstones",
            J::Arr(removed_tombstones.iter().cloned().map(J::Str).collect()),
        ),
        (
            "removed_tombstones",
            if apply {
                J::Arr(removed_tombstones.iter().cloned().map(J::Str).collect())
            } else {
                J::Arr(Vec::new())
            },
        ),
        ("would_remove_audit", J::int(removed_audit as i64)),
        (
            "removed_audit",
            J::int(if apply { removed_audit as i64 } else { 0 }),
        ),
        (
            "retained_tombstones",
            J::int(store.tombstones.len() as i64),
        ),
        ("retained_audit", J::int(store.audit.len() as i64)),
        ("registry_epoch", J::int(store.registry_epoch)),
    ]);
    Ok(Outcome {
        result,
        idempotent: false,
        changed,
    })
}

// ---------------------------------------------------------------------------
// Mutation helpers
// ---------------------------------------------------------------------------

fn current_role(store: &Store, name: &str) -> Result<Role, crate::registry::RegistryError> {
    store.roles.get(name).cloned().ok_or_else(|| {
        fail(
            "E_ROLE_FORBIDDEN",
            "role is not registered",
            "role_unknown",
        )
    })
}

fn check_lease_binding(
    role: &Role,
    lease_id: &str,
    epoch: i64,
    at_ms: i64,
) -> Result<(), crate::registry::RegistryError> {
    if role.lease_id.as_deref() != Some(lease_id) {
        return Err(fail(
            "E_LEASE_EXPIRED",
            "lease is not current",
            "lease_mismatch",
        ));
    }
    if role.role_epoch != epoch {
        return Err(fail("E_FENCE_STALE", "role epoch is stale", "role_epoch_stale"));
    }
    if !is_active(role, at_ms) {
        return Err(fail("E_LEASE_EXPIRED", "lease has expired", "lease_expired"));
    }
    Ok(())
}

fn lease_tombstone(role: &Role, at: &str, reason: &str) -> Tombstone {
    let at_ms = canonical_timestamp_ms(at).expect("normalized timestamp");
    let base = role.lease_ttl_ms.max(DEFAULT_LEASE_TTL_MS) + CLOCK_SKEW_MS;
    let retain = (at_ms + base).max(at_ms + TOMBSTONE_MIN_RETENTION_MS);
    Tombstone::Lease {
        lease_id: role.lease_id.clone().expect("bound role lease"),
        role: role.role.clone(),
        role_epoch: role.role_epoch,
        reason: reason.to_string(),
        at: at.to_string(),
        retain_until: format_timestamp(retain),
    }
}

fn grant_tombstone(store: &Store, grant: &Grant, at: &str, reason: &str) -> Tombstone {
    let at_ms = canonical_timestamp_ms(at).expect("normalized timestamp");
    let from_ms = canonical_timestamp_ms(&grant.valid_from).expect("validated grant");
    let until_ms = canonical_timestamp_ms(&grant.valid_until).expect("validated grant");
    let validity = until_ms - from_ms;
    let lease_ttl = store
        .roles
        .get(&grant.from_role)
        .map(|role| role.lease_ttl_ms)
        .unwrap_or(DEFAULT_LEASE_TTL_MS);
    let base = lease_ttl.max(validity) + CLOCK_SKEW_MS;
    let retain = (at_ms + base)
        .max(at_ms + TOMBSTONE_MIN_RETENTION_MS)
        .max(until_ms + CLOCK_SKEW_MS);
    Tombstone::Grant {
        grant_id: grant.grant_id.clone(),
        reason: reason.to_string(),
        at: at.to_string(),
        retain_until: format_timestamp(retain),
    }
}

fn append_audit(
    store: &mut Store,
    at: &str,
    op: &str,
    role: Option<&str>,
    lease_id: Option<&str>,
    grant_id: Option<&str>,
    role_epoch: Option<i64>,
) {
    let seq = store.audit.last().map(|entry| entry.seq).unwrap_or(0) + 1;
    store.audit.push(AuditEntry {
        seq,
        at: at.to_string(),
        op: op.to_string(),
        registry_epoch: store.registry_epoch,
        role: role.map(str::to_string),
        lease_id: lease_id.map(str::to_string),
        grant_id: grant_id.map(str::to_string),
        role_epoch,
    });
    if store.audit.len() > MAX_AUDIT {
        let drain = store.audit.len() - MAX_AUDIT;
        store.audit.drain(0..drain);
    }
}

fn advance(store: &mut Store, at: &str) {
    store.registry_epoch += 1;
    store.updated_at = at.to_string();
}
