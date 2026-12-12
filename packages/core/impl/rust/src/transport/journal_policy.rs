// Journal retention/rotation policy for the P2 transport state directory.
//
// The policy is storage policy, not trust policy: it lives in its own strict
// JSON file (`--journal-policy <file>`) instead of the trust document. Every
// limit has an explicit accepted range; the defaults are conservative:
//
//   - rotation is bounded (64 MiB per segment by default);
//   - retention deletes nothing by default (`max_age_days`/`max_total_bytes` 0);
//   - an operator opts in to deletion by setting a limit, and maintenance is
//     still dry-run unless it is explicitly applied (`--apply` or
//     `retention.apply_on_open = true`).
//
// The journal format is internal state, not the frozen mf/1.0.0 protocol.

use std::fs;

use serde::{Deserialize, Serialize};

use super::json::strict_validate;
use super::{Error, Result};

pub const JOURNAL_POLICY_VERSION: i64 = 0;
pub const MIN_SEGMENT_MAX_BYTES: i64 = 1024; // 1 KiB (test/P2-grade layout)
pub const MAX_SEGMENT_MAX_BYTES: i64 = 1024 * 1024 * 1024; // 1 GiB
pub const MIN_TOTAL_BYTES: i64 = 1024; // 1 KiB
pub const MAX_TOTAL_BYTES: i64 = 1024 * 1024 * 1024 * 1024; // 1 TiB
pub const MAX_AGE_DAYS: i64 = 3650; // 10 years
pub const DEFAULT_SEGMENT_MAX_BYTES: i64 = 64 * 1024 * 1024; // 64 MiB

fn default_segment_max_bytes() -> i64 {
    DEFAULT_SEGMENT_MAX_BYTES
}

fn policy_error(message: impl Into<String>) -> Error {
    Error::new("E_CONFIG", message.into())
}

/// Age/size retention limits. Zero limits disable deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalRetentionPolicy {
    #[serde(default)]
    pub max_age_days: i64,
    #[serde(default)]
    pub max_total_bytes: i64,
    #[serde(default)]
    pub apply_on_open: bool,
}

impl Default for JournalRetentionPolicy {
    fn default() -> Self {
        Self {
            max_age_days: 0,
            max_total_bytes: 0,
            apply_on_open: false,
        }
    }
}

/// The validated rotation/retention policy consumed by the journal. Missing
/// fields take the conservative defaults; unknown fields are an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalPolicy {
    #[serde(default)]
    pub v: i64,
    #[serde(default = "default_segment_max_bytes")]
    pub segment_max_bytes: i64,
    #[serde(default)]
    pub retention: JournalRetentionPolicy,
}

impl Default for JournalPolicy {
    fn default() -> Self {
        Self {
            v: JOURNAL_POLICY_VERSION,
            segment_max_bytes: DEFAULT_SEGMENT_MAX_BYTES,
            retention: JournalRetentionPolicy::default(),
        }
    }
}

impl JournalPolicy {
    /// True when any deletion limit is configured.
    pub fn has_retention(&self) -> bool {
        self.retention.max_age_days > 0 || self.retention.max_total_bytes > 0
    }

    /// Rejects values outside the explicit accepted ranges. Applied both to a
    /// loaded file and to an in-process policy, so a caller cannot widen a
    /// limit by omitting a field.
    pub fn validate(&self) -> Result<()> {
        if self.v != JOURNAL_POLICY_VERSION {
            return Err(policy_error(format!(
                "journal-policy.v must be {JOURNAL_POLICY_VERSION}"
            )));
        }
        if self.segment_max_bytes < MIN_SEGMENT_MAX_BYTES
            || self.segment_max_bytes > MAX_SEGMENT_MAX_BYTES
        {
            return Err(policy_error(format!(
                "segment_max_bytes must be {MIN_SEGMENT_MAX_BYTES}..{MAX_SEGMENT_MAX_BYTES}, got {}",
                self.segment_max_bytes
            )));
        }
        if self.retention.max_age_days < 0 || self.retention.max_age_days > MAX_AGE_DAYS {
            return Err(policy_error(format!(
                "retention.max_age_days must be 0..{MAX_AGE_DAYS}, got {}",
                self.retention.max_age_days
            )));
        }
        if self.retention.max_total_bytes != 0
            && (self.retention.max_total_bytes < MIN_TOTAL_BYTES
                || self.retention.max_total_bytes > MAX_TOTAL_BYTES)
        {
            return Err(policy_error(format!(
                "retention.max_total_bytes must be 0 or {MIN_TOTAL_BYTES}..{MAX_TOTAL_BYTES}, got {}",
                self.retention.max_total_bytes
            )));
        }
        if self.retention.max_total_bytes != 0
            && self.retention.max_total_bytes < self.segment_max_bytes
        {
            return Err(policy_error(format!(
                "retention.max_total_bytes ({}) must be 0 or at least segment_max_bytes ({})",
                self.retention.max_total_bytes, self.segment_max_bytes
            )));
        }
        Ok(())
    }
}

/// Reads and validates a strict JSON journal policy. A missing field takes the
/// conservative default; an unknown field, duplicate key, wrong type or
/// out-of-range value is an error, never a silently widened limit.
pub fn load_journal_policy(file: &str) -> Result<JournalPolicy> {
    if file.is_empty() {
        return Err(policy_error("journal policy file path is required"));
    }
    let bytes = fs::read(file)
        .map_err(|err| policy_error(format!("cannot read journal policy: {err}")))?;
    strict_validate(&bytes)
        .map_err(|err| policy_error(format!("journal policy is not strict JSON: {err}")))?;
    let policy: JournalPolicy = serde_json::from_slice(&bytes)
        .map_err(|err| policy_error(format!("journal policy is invalid: {err}")))?;
    policy.validate()?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mf-rust-journal-policy-{}-{}-{tag}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn load_document(document: &str) -> Result<JournalPolicy> {
        let dir = temp_dir("document");
        let file = dir.join("journal-policy.json");
        fs::write(&file, document).expect("write policy");
        let policy = load_journal_policy(file.to_str().expect("utf8 path"));
        let _ = fs::remove_dir_all(&dir);
        policy
    }

    #[test]
    fn defaults_are_conservative() {
        let policy = JournalPolicy::default();
        assert_eq!(policy.v, 0);
        assert_eq!(policy.segment_max_bytes, 64 * 1024 * 1024);
        assert_eq!(policy.retention.max_age_days, 0);
        assert_eq!(policy.retention.max_total_bytes, 0);
        assert!(!policy.retention.apply_on_open);
        assert!(!policy.has_retention());
        assert!(policy.validate().is_ok());

        let empty = load_document("{}").expect("empty document uses defaults");
        assert_eq!(empty, JournalPolicy::default());
    }

    #[test]
    fn valid_document_round_trips() {
        let policy = load_document(
            r#"{"v":0,"segment_max_bytes":4096,"retention":{"max_age_days":7,"max_total_bytes":8192,"apply_on_open":true}}"#,
        )
        .expect("valid policy");
        assert_eq!(policy.segment_max_bytes, 4096);
        assert_eq!(policy.retention.max_age_days, 7);
        assert_eq!(policy.retention.max_total_bytes, 8192);
        assert!(policy.retention.apply_on_open);
        assert!(policy.has_retention());

        let text = serde_json::to_string(&policy).expect("serialize policy");
        let parsed: JournalPolicy = serde_json::from_str(&text).expect("parse policy");
        assert_eq!(parsed, policy);
    }

    #[test]
    fn out_of_range_structs_are_rejected() {
        let invalid = [
            JournalPolicy {
                v: 1,
                ..Default::default()
            },
            JournalPolicy {
                segment_max_bytes: MIN_SEGMENT_MAX_BYTES - 1,
                ..Default::default()
            },
            JournalPolicy {
                segment_max_bytes: MAX_SEGMENT_MAX_BYTES + 1,
                ..Default::default()
            },
            JournalPolicy {
                retention: JournalRetentionPolicy {
                    max_age_days: -1,
                    ..Default::default()
                },
                ..Default::default()
            },
            JournalPolicy {
                retention: JournalRetentionPolicy {
                    max_age_days: MAX_AGE_DAYS + 1,
                    ..Default::default()
                },
                ..Default::default()
            },
            JournalPolicy {
                segment_max_bytes: 4096,
                retention: JournalRetentionPolicy {
                    max_total_bytes: 4095,
                    ..Default::default()
                },
                ..Default::default()
            },
            JournalPolicy {
                retention: JournalRetentionPolicy {
                    max_total_bytes: MAX_TOTAL_BYTES + 1,
                    ..Default::default()
                },
                ..Default::default()
            },
        ];
        for candidate in invalid {
            assert!(candidate.validate().is_err(), "{candidate:?} must be rejected");
        }
    }

    #[test]
    fn invalid_documents_are_rejected() {
        let invalid = [
            r#"{"segment_max_bytes":4096,"unknown":1}"#,
            r#"{"segment_max_bytes":4096,"retention":{"unknown":1}}"#,
            r#"{"segment_max_bytes":4096,"retention":{"max_age_days":"seven"}}"#,
            r#"{"segment_max_bytes":4096,"segment_max_bytes":8192}"#,
            r#"{"segment_max_bytes":4096} {"segment_max_bytes":4096}"#,
            r#"{"segment_max_bytes":4096,"retention":{"max_total_bytes":2048}}"#,
            r#"{"segment_max_bytes":4096,"retention":4}"#,
            r#"[1,2,3]"#,
            r#"{"segment_max_bytes":4096.5}"#,
        ];
        for document in invalid {
            assert!(
                load_document(document).is_err(),
                "document must be rejected: {document}"
            );
        }
    }
}
