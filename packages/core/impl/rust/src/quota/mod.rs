// Local quota / rate-limit policy (Rust), mirroring the Node and Go
// implementations.
//
// Scope (docs/quota-rate-limit-20261213.md, docs/quota-rust-20261214.md): local
// CLI/policy only. No wire announcement, no protocol change, no transport gate,
// no registry read. The five dimensions are peer, realm, role, topic and
// principal; every present dimension is checked with a token bucket or a fixed
// window. One unit is consumed from all matching buckets atomically: if any
// denied, none is consumed.
//
// Fail-closed rules: missing/corrupt config or state is E_UNAVAILABLE, never
// "allow"; a live lock times out as E_UNAVAILABLE/quota_lock_timeout; a
// rejection is counted and written to a bounded audit trail, never dropped
// silently.
//
// Error codes are the frozen spec set. There is no E_LIMIT in
// spec/errors.v0.json; rate/window exhaustion is E_RATE_LIMIT (retryable,
// retry_after_ms) and quota state unavailability is E_UNAVAILABLE.

pub mod check;
pub mod cli;
pub mod config;
pub mod grant;
pub mod state;
pub mod store;

pub use check::{
    check_quota, init_quota, report_quota, show_quota, verify_quota, CheckOptions, Request,
};
pub use cli::run_cli;
pub use config::Config;

use crate::registry::json::J;

pub const QUOTA_FORMAT: &str = "mf-quota/1";
pub const CONFIG_FORMAT: &str = "mf-quota-config/1";
pub const QUOTA_FILE: &str = "quota.json";
pub const CONFIG_FILE: &str = "quota-config.json";
pub const LOCK_FILE: &str = "quota.lock";

pub const DIMENSIONS: [&str; 5] = ["peer", "realm", "role", "topic", "principal"];
pub const ALGORITHMS: [&str; 2] = ["token_bucket", "fixed_window"];

pub const MAX_LIMIT: i64 = 1_000_000;
pub const MAX_BURST: i64 = 1_000_000;
pub const MIN_WINDOW_MS: i64 = 1_000;
pub const MAX_WINDOW_MS: i64 = 24 * 60 * 60 * 1000;
pub const MAX_AUDIT: usize = 1_000;
pub const MAX_VALUE_LENGTH: usize = 256;

pub const DEFAULT_LOCK_TIMEOUT_MS: i64 = 2_000;
pub const DEFAULT_LOCK_STALE_MS: i64 = 30_000;
pub const LOCK_RETRY_MS: u64 = 20;

/// The default dimension rule written by `init`.
#[derive(Clone, Debug, PartialEq)]
pub struct DefaultRule {
    pub algorithm: &'static str,
    pub limit: i64,
    pub burst: i64,
    pub window_ms: i64,
    pub mode: &'static str,
}

pub const DEFAULT_DIMENSION: DefaultRule = DefaultRule {
    algorithm: "token_bucket",
    limit: 30,
    burst: 5,
    window_ms: 60_000,
    mode: "enforce",
};

/// A quota management error with a stable spec code and sanitized reason.
#[derive(Clone, Debug)]
pub struct QuotaError {
    pub code: &'static str,
    pub reason: &'static str,
    pub message: String,
    pub retryable: bool,
    pub detail: Option<J>,
}

impl QuotaError {
    pub fn new(code: &'static str, reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            reason,
            message: message.into(),
            retryable: false,
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: J) -> Self {
        self.detail = Some(detail);
        self
    }

    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    /// `{"ok":false,"error":{code,reason,message,retryable,detail}}`, the shape
    /// printed by the Node/Go CLIs.
    pub fn to_cli_json(&self) -> J {
        J::obj(vec![
            ("ok", J::bool(false)),
            (
                "error",
                J::obj(vec![
                    ("code", J::str(self.code)),
                    ("reason", J::str(self.reason)),
                    ("message", J::str(self.message.clone())),
                    ("retryable", J::bool(self.retryable)),
                    ("detail", self.detail.clone().unwrap_or(J::Null)),
                ]),
            ),
        ])
    }
}

pub(crate) fn protocol(reason: &'static str, message: impl Into<String>) -> QuotaError {
    QuotaError::new("E_PROTO", reason, message)
}

pub(crate) fn policy(reason: &'static str, message: impl Into<String>) -> QuotaError {
    QuotaError::new("E_POLICY", reason, message)
}

pub(crate) fn unavailable(
    reason: &'static str,
    message: impl Into<String>,
    detail: Option<J>,
) -> QuotaError {
    let error = QuotaError::new("E_UNAVAILABLE", reason, message).retryable();
    match detail {
        Some(detail) => error.with_detail(detail),
        None => error,
    }
}

pub(crate) fn invalid_config(message: impl Into<String>) -> QuotaError {
    policy(
        "quota_config_invalid",
        format!("quota config is invalid: {}", message.into()),
    )
}

pub(crate) fn corrupt_state(message: impl Into<String>) -> QuotaError {
    unavailable(
        "quota_state_corrupt",
        format!("quota state is corrupt: {}", message.into()),
        None,
    )
}

pub(crate) fn path_detail(path: &str) -> J {
    J::obj(vec![("path", J::str(path))])
}

pub(crate) fn retry_detail(retry_after_ms: i64) -> J {
    J::obj(vec![("retry_after_ms", J::int(retry_after_ms))])
}

/// Value identifier grammar: `[A-Za-z0-9][A-Za-z0-9._@-]{0,255}`.
pub(crate) fn is_value(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_VALUE_LENGTH {
        return false;
    }
    bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'@' | b'-'))
}

/// Rule identifier grammar: `[a-z0-9][a-z0-9._:-]{0,127}`.
pub(crate) fn is_rule_id(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'.' | b'_' | b':' | b'-')
        })
}

/// Parse and canonicalize an RFC 3339 timestamp to UTC milliseconds.
pub(crate) fn normalize_now(value: &str) -> Result<(String, i64), QuotaError> {
    let millis = crate::registry::json::parse_input_timestamp(value).ok_or_else(|| {
        protocol("invalid_timestamp", "now must be an RFC 3339 timestamp")
    })?;
    Ok((crate::transport::json::format_timestamp(millis), millis))
}

/// Current UTC timestamp in the canonical millisecond form.
pub(crate) fn now_timestamp() -> String {
    crate::transport::json::format_timestamp(crate::transport::json::now_ms())
}
