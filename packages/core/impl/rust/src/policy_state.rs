// Persisted policy mode + enforcement audit (O10: realm authority + audit).
//
// Mirrors node/src/policy-state.mjs and go/internal/policy/state.go. The
// off/observe/enforce switch is a realm-level decision, not a per-connection
// flag: a peer that reconnects must not be able to talk its way into observe,
// and a restart must not silently fall back to the permissive mode. The mode is
// persisted next to the registry and every transition is appended to the same
// directory's audit trail.
//
// Authority model: the caller must name the local realm *and* present the realm
// authority actor, which is the RIK key id pinned for that realm in the trust
// store (docs/policy-design-20261213.md O10). This is an operator/control-plane
// check; it does not verify a signature over the switch request itself, so the
// caller is assumed to be an authenticated local control channel.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::policy::{DEFAULT_POLICY_MODE, POLICY_MODES};
use crate::registry::is_realm;
use crate::transport::json::{format_timestamp, now_ms};

pub const POLICY_MODE_FORMAT: &str = "mf-policy-mode/1";
pub const POLICY_MODE_FILE: &str = "policy-mode.json";
pub const POLICY_AUDIT_FILE: &str = "policy-audit.jsonl";
pub const MAX_POLICY_AUDIT: usize = 10_000;

#[derive(Debug, Clone)]
pub struct PolicyStateError {
    pub code: &'static str,
    pub reason: &'static str,
    pub message: String,
}

impl PolicyStateError {
    fn new(code: &'static str, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for PolicyStateError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for PolicyStateError {}

pub type StateResult<T> = Result<T, PolicyStateError>;

#[derive(Debug, Clone)]
pub struct ModeState {
    pub available: bool,
    pub mode: String,
    pub realm: Option<String>,
    pub revision: i64,
    pub actor: Option<String>,
    pub updated_at: Option<String>,
    pub persisted: bool,
}

pub fn mode_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(POLICY_MODE_FILE)
}

pub fn audit_path(state_dir: &str) -> PathBuf {
    Path::new(state_dir).join(POLICY_AUDIT_FILE)
}

fn validate_mode(mode: &str) -> StateResult<()> {
    if POLICY_MODES.contains(&mode) {
        Ok(())
    } else {
        Err(PolicyStateError::new(
            "E_PROTO",
            "invalid_policy_mode",
            "mode must be off, observe or enforce",
        ))
    }
}

fn validate_realm(realm: &str) -> StateResult<()> {
    if is_realm(realm) {
        Ok(())
    } else {
        Err(PolicyStateError::new(
            "E_PROTO",
            "invalid_realm",
            "realm is invalid",
        ))
    }
}

fn normalize_now(now: Option<&str>) -> StateResult<String> {
    match now {
        None => Ok(format_timestamp(now_ms())),
        Some(text) => crate::registry::json::normalize_timestamp(text).ok_or_else(|| {
            PolicyStateError::new("E_PROTO", "invalid_timestamp", "now is not a valid timestamp")
        }),
    }
}

/// Load the persisted policy mode.
///
/// A missing file is not an error: it means "no switch has ever been applied"
/// and the caller's configured default is used. A present-but-unreadable file is
/// an error, because silently falling back to a default would be a downgrade.
pub fn load_mode(state_dir: &str, fallback: &str) -> StateResult<ModeState> {
    validate_mode(fallback)?;
    let file = mode_path(state_dir);
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ModeState {
                available: true,
                mode: fallback.to_string(),
                realm: None,
                revision: 0,
                actor: None,
                updated_at: None,
                persisted: false,
            })
        }
        Err(err) => {
            return Err(PolicyStateError::new(
                "E_POLICY",
                "policy_mode_corrupt",
                format!("policy mode file is unreadable: {err}"),
            ))
        }
    };
    let parsed: Value = serde_json::from_str(&text).map_err(|err| {
        PolicyStateError::new(
            "E_POLICY",
            "policy_mode_corrupt",
            format!("policy mode file is unreadable: {err}"),
        )
    })?;
    let Some(object) = parsed.as_object() else {
        return Err(PolicyStateError::new(
            "E_POLICY",
            "policy_mode_corrupt",
            "policy mode file has an unknown format",
        ));
    };
    if object.get("format").and_then(Value::as_str) != Some(POLICY_MODE_FORMAT) {
        return Err(PolicyStateError::new(
            "E_POLICY",
            "policy_mode_corrupt",
            "policy mode file has an unknown format",
        ));
    }
    let mode = object
        .get("mode")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            PolicyStateError::new(
                "E_POLICY",
                "policy_mode_corrupt",
                "policy mode file has an unknown format",
            )
        })?;
    validate_mode(mode)?;
    Ok(ModeState {
        available: true,
        mode: mode.to_string(),
        realm: object
            .get("realm")
            .and_then(Value::as_str)
            .map(str::to_string),
        revision: object
            .get("revision")
            .and_then(crate::registry::json::as_safe_int)
            .unwrap_or(0),
        actor: object
            .get("actor")
            .and_then(Value::as_str)
            .map(str::to_string),
        updated_at: object
            .get("updated_at")
            .and_then(Value::as_str)
            .map(str::to_string),
        persisted: true,
    })
}

#[derive(Debug, Clone, Default)]
pub struct SetModeOptions {
    pub realm: String,
    pub mode: String,
    pub actor: String,
    pub now: Option<String>,
    pub local_realm: Option<String>,
    pub rik_key_id: Option<String>,
    pub current_mode: Option<String>,
    pub apply: bool,
}

fn atomic_write_json(path: &Path, value: &Value) -> StateResult<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir).map_err(|err| {
        PolicyStateError::new(
            "E_INTERNAL",
            "policy_state_write",
            format!("cannot create policy state directory: {err}"),
        )
    })?;
    let mut nonce = [0u8; 8];
    let _ = getrandom::getrandom(&mut nonce);
    let suffix = u64::from_be_bytes(nonce);
    let mut tmp_os = path.as_os_str().to_owned();
    tmp_os.push(format!(".{}.{suffix}.tmp", std::process::id()));
    let tmp = PathBuf::from(tmp_os);
    let mut body = serde_json::to_vec_pretty(value).map_err(|err| {
        PolicyStateError::new(
            "E_INTERNAL",
            "policy_state_write",
            format!("cannot encode policy mode: {err}"),
        )
    })?;
    body.push(b'\n');
    let write = || -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut handle = options.open(&tmp)?;
        handle.write_all(&body)?;
        handle.sync_all()?;
        Ok(())
    };
    if let Err(err) = write() {
        let _ = fs::remove_file(&tmp);
        return Err(PolicyStateError::new(
            "E_INTERNAL",
            "policy_state_write",
            format!("cannot write policy mode: {err}"),
        ));
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(PolicyStateError::new(
            "E_INTERNAL",
            "policy_state_write",
            format!("cannot rename policy mode: {err}"),
        ));
    }
    Ok(())
}

/// Switch the realm-level policy mode. `apply = false` is a preview.
pub fn set_mode(state_dir: &str, options: &SetModeOptions) -> StateResult<Value> {
    validate_realm(&options.realm)?;
    validate_mode(&options.mode)?;
    if options.actor.is_empty() || options.actor.len() > 128 {
        return Err(PolicyStateError::new(
            "E_POLICY",
            "mode_switch_actor_missing",
            "an actor is required to switch the policy mode",
        ));
    }
    let served_realm = match options.local_realm.as_deref() {
        Some(realm) => {
            validate_realm(realm)?;
            realm
        }
        None => options.realm.as_str(),
    };
    if options.realm != served_realm {
        return Err(PolicyStateError::new(
            "E_REALM_DENIED",
            "mode_switch_foreign_realm",
            "only the local realm authority can switch the policy mode",
        ));
    }
    let Some(rik_key_id) = options
        .rik_key_id
        .as_deref()
        .filter(|value| !value.is_empty())
    else {
        return Err(PolicyStateError::new(
            "E_POLICY",
            "mode_switch_authority_unknown",
            "no realm authority key is pinned for this realm",
        ));
    };
    if options.actor != rik_key_id {
        return Err(PolicyStateError::new(
            "E_POLICY",
            "mode_switch_not_authorized",
            "the actor is not the realm authority for this realm",
        ));
    }

    let fallback = options
        .current_mode
        .as_deref()
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_POLICY_MODE);
    let current = load_mode(state_dir, fallback)?;
    let from = current.mode.clone();
    let revision = current.revision + 1;
    let at = normalize_now(options.now.as_deref())?;
    let record = json!({
        "format": POLICY_MODE_FORMAT,
        "realm": options.realm.clone(),
        "mode": options.mode.clone(),
        "revision": revision,
        "updated_at": at,
        "actor": options.actor.clone(),
    });
    let audit = json!({
        "seq": revision,
        "at": at,
        "op": "policy.set-mode",
        "realm": options.realm.clone(),
        "actor": options.actor.clone(),
        "from": from,
        "to": options.mode,
    });
    if options.apply {
        atomic_write_json(&mode_path(state_dir), &record)?;
        append_audit(state_dir, audit.clone())?;
    }
    Ok(json!({
        "ok": true,
        "op": "policy.set-mode",
        "applied": options.apply,
        "realm": options.realm,
        "actor": options.actor,
        "from": from,
        "to": options.mode,
        "changed": from != options.mode,
        "revision": revision,
        "audit": audit,
    }))
}

pub fn append_audit(state_dir: &str, entry: Value) -> StateResult<()> {
    let file = audit_path(state_dir);
    if let Some(dir) = file.parent() {
        fs::create_dir_all(dir).map_err(|err| {
            PolicyStateError::new(
                "E_INTERNAL",
                "policy_audit_write",
                format!("cannot create policy audit directory: {err}"),
            )
        })?;
    }
    let mut line = serde_json::to_string(&entry).map_err(|err| {
        PolicyStateError::new(
            "E_INTERNAL",
            "policy_audit_write",
            format!("cannot encode policy audit entry: {err}"),
        )
    })?;
    line.push('\n');
    let mut handle = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&file)
        .map_err(|err| {
            PolicyStateError::new(
                "E_INTERNAL",
                "policy_audit_write",
                format!("cannot open policy audit file: {err}"),
            )
        })?;
    handle.write_all(line.as_bytes()).map_err(|err| {
        PolicyStateError::new(
            "E_INTERNAL",
            "policy_audit_write",
            format!("cannot append policy audit entry: {err}"),
        )
    })
}

#[derive(Debug, Clone, Default)]
pub struct DecisionRecord {
    pub mode: String,
    pub decision: String,
    pub code: Option<String>,
    pub reason: Option<String>,
    pub direction: Option<String>,
    pub realm: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub topic: Option<String>,
}

/// Record one policy decision. Only non-allow decisions are recorded, so the
/// log is an enforcement trail rather than a request log.
pub fn record_decision(state_dir: &str, record: &DecisionRecord) -> StateResult<Option<Value>> {
    if record.decision == "allow" {
        return Ok(None);
    }
    let entry = json!({
        "at": format_timestamp(now_ms()),
        "op": "policy.decision",
        "mode": record.mode,
        "decision": record.decision,
        "code": record.code,
        "reason": record.reason,
        "direction": record.direction,
        "realm": record.realm,
        "from": record.from,
        "to": record.to,
        "topic": record.topic,
    });
    append_audit(state_dir, entry.clone())?;
    Ok(Some(entry))
}

pub fn read_audit(state_dir: &str, limit: Option<usize>) -> StateResult<Vec<Value>> {
    let file = audit_path(state_dir);
    let text = match fs::read_to_string(&file) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(PolicyStateError::new(
                "E_INTERNAL",
                "policy_audit_read",
                format!("cannot read policy audit file: {err}"),
            ))
        }
    };
    let mut entries = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        // A torn final line from a crash is skipped; earlier decisions stay valid.
        if let Ok(value) = serde_json::from_str::<Value>(line) {
            entries.push(value);
        }
    }
    if let Some(limit) = limit {
        if entries.len() > limit {
            entries.drain(0..entries.len() - limit);
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REALM: &str = "win-a";
    const RIK: &str = "rik-win-a-1";
    const T0: &str = "2026-12-13T04:00:00.000Z";

    fn temp_dir(label: &str) -> PathBuf {
        let mut nonce = [0u8; 8];
        let _ = getrandom::getrandom(&mut nonce);
        let dir = std::env::temp_dir().join(format!(
            "mf-policy-state-{label}-{}-{}",
            std::process::id(),
            u64::from_be_bytes(nonce)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn options(mode: &str, actor: &str) -> SetModeOptions {
        SetModeOptions {
            realm: REALM.to_string(),
            mode: mode.to_string(),
            actor: actor.to_string(),
            now: Some(T0.to_string()),
            local_realm: Some(REALM.to_string()),
            rik_key_id: Some(RIK.to_string()),
            current_mode: Some("off".to_string()),
            apply: true,
        }
    }

    #[test]
    fn mode_switch_requires_the_realm_authority() {
        let dir = temp_dir("authority");
        let dir_text = dir.to_str().unwrap();
        let err = set_mode(dir_text, &options("enforce", "someone")).unwrap_err();
        assert_eq!(err.code, "E_POLICY");
        assert_eq!(err.reason, "mode_switch_not_authorized");

        let mut unknown = options("enforce", RIK);
        unknown.rik_key_id = None;
        let err = set_mode(dir_text, &unknown).unwrap_err();
        assert_eq!(err.reason, "mode_switch_authority_unknown");

        let mut foreign = options("enforce", RIK);
        foreign.realm = "win-b".to_string();
        let err = set_mode(dir_text, &foreign).unwrap_err();
        assert_eq!(err.code, "E_REALM_DENIED");
        assert_eq!(err.reason, "mode_switch_foreign_realm");
        assert!(!load_mode(dir_text, "off").unwrap().persisted);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn authorized_switch_persists_and_audits_from_to() {
        let dir = temp_dir("switch");
        let dir_text = dir.to_str().unwrap();
        let preview = set_mode(dir_text, &options("observe", RIK)).unwrap();
        assert_eq!(preview["applied"], true);
        assert_eq!(preview["to"], "observe");
        let loaded = load_mode(dir_text, "off").unwrap();
        assert!(loaded.persisted);
        assert_eq!(loaded.mode, "observe");
        assert_eq!(loaded.revision, 1);
        assert_eq!(loaded.actor.as_deref(), Some(RIK));

        let mut enforce = options("enforce", RIK);
        enforce.current_mode = None;
        let applied = set_mode(dir_text, &enforce).unwrap();
        assert_eq!(applied["from"], "observe");
        assert_eq!(applied["to"], "enforce");
        assert_eq!(applied["revision"], 2);
        let audit = read_audit(dir_text, None).unwrap();
        let transitions: Vec<(String, String)> = audit
            .iter()
            .map(|entry| {
                (
                    entry["from"].as_str().unwrap_or("").to_string(),
                    entry["to"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        assert_eq!(
            transitions,
            vec![
                ("off".to_string(), "observe".to_string()),
                ("observe".to_string(), "enforce".to_string())
            ]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_mode_file_is_an_error() {
        let dir = temp_dir("corrupt");
        fs::write(mode_path(dir.to_str().unwrap()), "{not json").unwrap();
        let err = load_mode(dir.to_str().unwrap(), "off").unwrap_err();
        assert_eq!(err.code, "E_POLICY");
        assert_eq!(err.reason, "policy_mode_corrupt");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn only_non_allow_decisions_are_audited() {
        let dir = temp_dir("audit");
        let dir_text = dir.to_str().unwrap();
        let allow = DecisionRecord {
            mode: "observe".to_string(),
            decision: "allow".to_string(),
            ..DecisionRecord::default()
        };
        assert!(record_decision(dir_text, &allow).unwrap().is_none());
        let denied = DecisionRecord {
            mode: "observe".to_string(),
            decision: "would-deny".to_string(),
            code: Some("E_ROLE_FORBIDDEN".to_string()),
            reason: Some("role_not_bound".to_string()),
            direction: Some("receive".to_string()),
            realm: Some(REALM.to_string()),
            ..DecisionRecord::default()
        };
        let entry = record_decision(dir_text, &denied).unwrap().unwrap();
        assert_eq!(entry["op"], "policy.decision");
        assert_eq!(read_audit(dir_text, Some(10)).unwrap().len(), 1);
        let _ = fs::remove_dir_all(dir);
    }
}
