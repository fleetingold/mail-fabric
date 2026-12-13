// Evaluate and persist the local five-dimension quota policy.
//
// All-or-nothing: every present dimension is evaluated; if any denies, the first
// deny in fixed order is reported and no bucket is consumed. A real check loads
// config/state, evaluates and atomically writes while holding `quota.lock`.

use std::path::Path;

use serde_json::Value;

use crate::quota::config::{
    apply_realm, default_config, normalize_config, report_config, serialize_config, Config, Rule,
};
use crate::quota::state::{audit_to_j, AuditEntry, Bucket, DimensionCounter, State};
use crate::quota::store::{
    acquire_lock, config_exists, load_config, load_quota, quota_exists, save_config, save_quota,
};
use crate::quota::{
    invalid_config, is_value, normalize_now, now_timestamp, path_detail, policy, protocol,
    unavailable, QuotaError, DEFAULT_LOCK_STALE_MS, DEFAULT_LOCK_TIMEOUT_MS, DIMENSIONS,
    MAX_AUDIT, QUOTA_FORMAT,
};
use crate::registry::json::J;

/// Dimension values for one check. Empty/absent values are skipped.
#[derive(Clone, Debug, Default)]
pub struct Request {
    pub peer: Option<String>,
    pub realm: Option<String>,
    pub role: Option<String>,
    pub topic: Option<String>,
    pub principal: Option<String>,
}

impl Request {
    fn present(&self) -> Result<Vec<(&'static str, String)>, QuotaError> {
        let mut present = Vec::new();
        for dimension in DIMENSIONS {
            let value = match dimension {
                "peer" => self.peer.as_ref(),
                "realm" => self.realm.as_ref(),
                "role" => self.role.as_ref(),
                "topic" => self.topic.as_ref(),
                "principal" => self.principal.as_ref(),
                _ => None,
            };
            let Some(value) = value else {
                continue;
            };
            if value.is_empty() {
                continue;
            }
            if !is_value(value) {
                return Err(protocol(
                    "invalid_quota_request",
                    format!("quota request {dimension} is invalid"),
                ));
            }
            present.push((dimension, value.clone()));
        }
        if present.is_empty() {
            return Err(protocol(
                "invalid_quota_request",
                "quota request must carry at least one dimension",
            ));
        }
        Ok(present)
    }
}

/// Options for one check.
#[derive(Clone, Debug, Default)]
pub struct CheckOptions {
    pub now: Option<String>,
    pub dry_run: bool,
    pub lock_timeout_ms: Option<i64>,
    pub lock_stale_ms: Option<i64>,
}

struct Evaluation {
    dimension: String,
    value: String,
    key: String,
    rule: Rule,
    rule_id: String,
    allowed: bool,
    retry_after_ms: i64,
    remaining: i64,
    record: Bucket,
}

fn ceiling_div(numerator: i128, denominator: i128) -> i128 {
    (numerator + denominator - 1) / denominator
}

/// Refill a token bucket without consuming, using milli-token arithmetic.
fn project_token(
    burst: i64,
    limit: i64,
    window_ms: i64,
    tokens_in: i64,
    last_in: i64,
    now_ms: i64,
) -> (i64, i64) {
    let capacity = (burst as i128) * 1000;
    let mut tokens = tokens_in as i128;
    if tokens > capacity {
        tokens = capacity;
    }
    let mut last = last_in;
    if last > now_ms {
        last = now_ms;
    }
    let elapsed = now_ms as i128 - last as i128;
    if elapsed > 0 {
        let added = elapsed * (limit as i128) * 1000 / (window_ms as i128);
        if tokens + added >= capacity {
            tokens = capacity;
            last = now_ms;
        } else if added > 0 {
            tokens += added;
            let advanced = added * (window_ms as i128) / ((limit as i128) * 1000);
            let candidate = last as i128 + advanced;
            last = if candidate > now_ms as i128 {
                now_ms
            } else {
                candidate as i64
            };
        }
    }
    (tokens as i64, last)
}

fn evaluate_token(
    bucket: Option<&Bucket>,
    rule: &Rule,
    rule_id: &str,
    dimension: &str,
    value: &str,
    now_ms: i64,
    at: &str,
) -> Evaluation {
    let tokens_in = bucket
        .map(|bucket| bucket.tokens_milli)
        .unwrap_or(rule.burst * 1000);
    let last_in = bucket.map(|bucket| bucket.last_refill_ms).unwrap_or(now_ms);
    let (tokens, last) = project_token(
        rule.burst,
        rule.limit,
        rule.window_ms,
        tokens_in,
        last_in,
        now_ms,
    );
    let mut allowed = false;
    let mut retry_after_ms = 0i64;
    let mut next_tokens = tokens;
    if tokens >= 1000 {
        next_tokens = tokens - 1000;
        allowed = true;
    } else {
        let wait = ceiling_div(
            (1000 - tokens as i128) * (rule.window_ms as i128),
            (rule.limit as i128) * 1000,
        );
        retry_after_ms = if wait < 1 { 1 } else { wait as i64 };
    }
    Evaluation {
        dimension: dimension.to_string(),
        value: value.to_string(),
        key: format!("{dimension}:{value}"),
        rule: rule.clone(),
        rule_id: rule_id.to_string(),
        allowed,
        retry_after_ms,
        remaining: next_tokens / 1000,
        record: Bucket {
            dimension: dimension.to_string(),
            value: value.to_string(),
            rule_id: rule_id.to_string(),
            algorithm: rule.algorithm.clone(),
            limit: rule.limit,
            burst: rule.burst,
            window_ms: rule.window_ms,
            tokens_milli: next_tokens,
            last_refill_ms: last,
            window_start_ms: 0,
            count: 0,
            updated_at: at.to_string(),
        },
    }
}

struct FixedProjection {
    start: i64,
    count: i64,
    next_allowed_at: i64,
}

fn project_fixed(bucket: &Bucket, window_ms: i64, now_ms: i64) -> FixedProjection {
    let start = now_ms.div_euclid(window_ms) * window_ms;
    let window_start = bucket.window_start_ms;
    let mut count = bucket.count;
    let mut projected_start = window_start;
    if window_start.rem_euclid(window_ms) != 0 {
        // A config edit changed the window size; never persist an unaligned start.
        projected_start = start;
        count = 0;
    } else if now_ms >= window_start + window_ms {
        projected_start = start;
        count = 0;
    }
    FixedProjection {
        start: projected_start,
        count,
        next_allowed_at: projected_start + window_ms,
    }
}

fn evaluate_fixed(
    bucket: Option<&Bucket>,
    rule: &Rule,
    rule_id: &str,
    dimension: &str,
    value: &str,
    now_ms: i64,
    at: &str,
) -> Evaluation {
    let start = now_ms.div_euclid(rule.window_ms) * rule.window_ms;
    let (projected_start, count, next_allowed_at) = match bucket {
        None => (start, 0, start),
        Some(bucket) => {
            let projection = project_fixed(bucket, rule.window_ms, now_ms);
            (
                projection.start,
                projection.count,
                projection.next_allowed_at,
            )
        }
    };
    let mut allowed = false;
    let mut retry_after_ms = 0i64;
    let mut next_count = count;
    if count + 1 <= rule.limit {
        next_count = count + 1;
        allowed = true;
    } else {
        retry_after_ms = next_allowed_at - now_ms;
        if retry_after_ms < 1 {
            retry_after_ms = 1;
        }
    }
    Evaluation {
        dimension: dimension.to_string(),
        value: value.to_string(),
        key: format!("{dimension}:{value}"),
        rule: rule.clone(),
        rule_id: rule_id.to_string(),
        allowed,
        retry_after_ms,
        remaining: (rule.limit - next_count).max(0),
        record: Bucket {
            dimension: dimension.to_string(),
            value: value.to_string(),
            rule_id: rule_id.to_string(),
            algorithm: rule.algorithm.clone(),
            limit: rule.limit,
            burst: 0,
            window_ms: rule.window_ms,
            tokens_milli: 0,
            last_refill_ms: 0,
            window_start_ms: projected_start,
            count: next_count,
            updated_at: at.to_string(),
        },
    }
}

fn remember_rejection(state: &mut State, rejection: &Evaluation, at: &str) {
    state.counters.rejected += 1;
    if let Some(counter) = state.counters.by_dimension.get_mut(&rejection.dimension) {
        counter.rejected += 1;
    }
    *state
        .counters
        .by_rule
        .entry(rejection.rule_id.clone())
        .or_insert(0) += 1;
    *state
        .counters
        .by_code
        .entry("E_RATE_LIMIT".to_string())
        .or_insert(0) += 1;
    let seq = state.audit.last().map(|entry| entry.seq + 1).unwrap_or(1);
    state.audit.push(AuditEntry {
        seq,
        at: at.to_string(),
        op: "check".to_string(),
        decision: Some("reject".to_string()),
        code: Some("E_RATE_LIMIT".to_string()),
        reason: Some("rate_limit_exceeded".to_string()),
        dimension: Some(rejection.dimension.clone()),
        rule_id: Some(rejection.rule_id.clone()),
        key: Some(rejection.key.clone()),
        retry_after_ms: Some(rejection.retry_after_ms),
    });
    if state.audit.len() > MAX_AUDIT {
        let excess = state.audit.len() - MAX_AUDIT;
        state.audit.drain(0..excess);
    }
}

fn remember_acceptance(state: &mut State, evaluations: &[Evaluation]) {
    state.counters.accepted += 1;
    for item in evaluations {
        if let Some(counter) = state.counters.by_dimension.get_mut(&item.dimension) {
            counter.accepted += 1;
        }
        *state
            .counters
            .by_rule
            .entry(item.rule_id.clone())
            .or_insert(0) += 1;
    }
}

/// Evaluate one quota request.
pub fn check_quota(
    state_dir: &str,
    request: Request,
    options: CheckOptions,
) -> Result<J, QuotaError> {
    let now_text = options.now.unwrap_or_else(now_timestamp);
    let (now_iso, now_ms) = normalize_now(&now_text)?;
    let present = request.present()?;
    if state_dir.is_empty() {
        return Err(protocol(
            "invalid_state_dir",
            "quota state directory is required",
        ));
    }
    if !Path::new(state_dir).exists() {
        return Err(unavailable(
            "quota_not_initialized",
            "quota store is not initialized",
            Some(path_detail(state_dir)),
        ));
    }
    let timeout = options
        .lock_timeout_ms
        .unwrap_or(DEFAULT_LOCK_TIMEOUT_MS);
    let stale = options.lock_stale_ms.unwrap_or(DEFAULT_LOCK_STALE_MS);
    let _lock = acquire_lock(state_dir, timeout, stale)?;

    let config = load_config(state_dir)?;
    let mut state = load_quota(state_dir)?;
    let mut evaluations = Vec::new();
    for (dimension, value) in &present {
        let Some((rule, rule_id)) = config.resolve(dimension, value) else {
            return Err(invalid_config(format!("missing rule for {dimension}")));
        };
        if rule.mode == "off" {
            continue;
        }
        let evaluation = if rule.algorithm == "token_bucket" {
            evaluate_token(
                state.buckets.get(&format!("{dimension}:{value}")),
                &rule,
                &rule_id,
                dimension,
                value,
                now_ms,
                &now_iso,
            )
        } else {
            evaluate_fixed(
                state.buckets.get(&format!("{dimension}:{value}")),
                &rule,
                &rule_id,
                dimension,
                value,
                now_ms,
                &now_iso,
            )
        };
        evaluations.push(evaluation);
    }

    let denied: Vec<&Evaluation> = evaluations
        .iter()
        .filter(|item| !item.allowed)
        .collect();
    if let Some(rejection) = denied.first() {
        let denied_dimensions = J::Arr(
            denied
                .iter()
                .map(|item| J::str(item.dimension.clone()))
                .collect(),
        );
        if !options.dry_run {
            remember_rejection(&mut state, rejection, &now_iso);
            state.updated_at = now_iso.clone();
            save_quota(state_dir, &state)?;
        }
        return Ok(J::obj(vec![
            ("ok", J::bool(true)),
            ("allowed", J::bool(false)),
            ("decision", J::str("reject")),
            ("code", J::str("E_RATE_LIMIT")),
            ("reason", J::str("rate_limit_exceeded")),
            ("retryable", J::bool(true)),
            ("retry_after_ms", J::int(rejection.retry_after_ms)),
            ("dimension", J::str(rejection.dimension.clone())),
            ("rule_id", J::str(rejection.rule_id.clone())),
            ("key", J::str(rejection.key.clone())),
            ("window_ms", J::int(rejection.rule.window_ms)),
            ("limit", J::int(rejection.rule.limit)),
            ("burst", J::int(rejection.rule.burst)),
            ("denied_dimensions", denied_dimensions),
            ("dry_run", J::bool(options.dry_run)),
            ("now", J::str(now_iso)),
            ("counted", J::Arr(Vec::new())),
        ]));
    }

    let counted = J::Arr(
        evaluations
            .iter()
            .map(|item| {
                J::obj(vec![
                    ("dimension", J::str(item.dimension.clone())),
                    ("value", J::str(item.value.clone())),
                    ("rule_id", J::str(item.rule_id.clone())),
                    ("key", J::str(item.key.clone())),
                    ("algorithm", J::str(item.rule.algorithm.clone())),
                    ("limit", J::int(item.rule.limit)),
                    ("burst", J::int(item.rule.burst)),
                    ("window_ms", J::int(item.rule.window_ms)),
                    ("remaining", J::int(item.remaining)),
                ])
            })
            .collect(),
    );
    if !options.dry_run {
        for item in &evaluations {
            state.buckets.insert(item.key.clone(), item.record.clone());
        }
        remember_acceptance(&mut state, &evaluations);
        state.updated_at = now_iso.clone();
        save_quota(state_dir, &state)?;
    }
    Ok(J::obj(vec![
        ("ok", J::bool(true)),
        ("allowed", J::bool(true)),
        ("decision", J::str("allow")),
        ("code", J::Null),
        ("reason", J::Null),
        ("retryable", J::bool(false)),
        ("retry_after_ms", J::int(0)),
        ("dry_run", J::bool(options.dry_run)),
        ("now", J::str(now_iso)),
        ("counted", counted),
        ("denied_dimensions", J::Arr(Vec::new())),
    ]))
}

/// Create or initialize a local quota store. Refuses to clobber an existing
/// state file. If a config file already exists it is validated and reused unless
/// an explicit config is supplied.
pub fn init_quota(
    state_dir: &str,
    realm: Option<String>,
    now: Option<String>,
    config: Option<Value>,
) -> Result<J, QuotaError> {
    if state_dir.is_empty() {
        return Err(protocol(
            "invalid_state_dir",
            "quota state directory is required",
        ));
    }
    let now_text = now.unwrap_or_else(now_timestamp);
    let (at, _) = normalize_now(&now_text)?;
    if quota_exists(state_dir) {
        return Err(policy(
            "quota_exists",
            "quota store is already initialized",
        ));
    }
    let mut wrote_config = false;
    let normalized: Config = if let Some(raw) = config {
        if config_exists(state_dir) {
            return Err(policy(
                "quota_config_exists",
                "quota config is already initialized",
            ));
        }
        let config = normalize_config(&raw)?;
        let (config, _) = apply_realm(config, realm.as_deref())?;
        save_config(state_dir, &config)?;
        wrote_config = true;
        config
    } else if config_exists(state_dir) {
        let config = load_config(state_dir)?;
        let (config, changed) = apply_realm(config, realm.as_deref())?;
        if changed {
            save_config(state_dir, &config)?;
            wrote_config = true;
        }
        config
    } else {
        let config = default_config(realm);
        save_config(state_dir, &config)?;
        wrote_config = true;
        config
    };
    let state = State::new(normalized.realm.clone(), &at);
    save_quota(state_dir, &state)?;
    Ok(J::obj(vec![
        ("ok", J::bool(true)),
        ("op", J::str("quota.init")),
        ("realm", J::opt_str(&normalized.realm)),
        ("config_written", J::bool(wrote_config)),
        (
            "dimensions",
            J::Arr(DIMENSIONS.iter().map(|item| J::str(*item)).collect()),
        ),
        ("overrides", J::int(normalized.overrides.len() as i64)),
    ]))
}

fn bucket_summary(key: &str, bucket: &Bucket, now_ms: i64) -> J {
    let remaining = if bucket.algorithm == "token_bucket" {
        let (tokens, _) = project_token(
            bucket.burst,
            bucket.limit,
            bucket.window_ms,
            bucket.tokens_milli,
            bucket.last_refill_ms,
            now_ms,
        );
        tokens / 1000
    } else {
        let projection = project_fixed(bucket, bucket.window_ms, now_ms);
        (bucket.limit - projection.count).max(0)
    };
    J::obj(vec![
        ("key", J::str(key)),
        ("dimension", J::str(bucket.dimension.clone())),
        ("value", J::str(bucket.value.clone())),
        ("rule_id", J::str(bucket.rule_id.clone())),
        ("algorithm", J::str(bucket.algorithm.clone())),
        ("limit", J::int(bucket.limit)),
        ("burst", J::int(bucket.burst)),
        ("window_ms", J::int(bucket.window_ms)),
        ("remaining", J::int(remaining)),
        ("tokens_milli", J::int(bucket.tokens_milli)),
        ("last_refill_ms", J::int(bucket.last_refill_ms)),
        ("window_start_ms", J::int(bucket.window_start_ms)),
        ("count", J::int(bucket.count)),
        ("updated_at", J::str(bucket.updated_at.clone())),
    ])
}

fn counter_summary(state: &State) -> J {
    J::obj(vec![
        ("accepted", J::int(state.counters.accepted)),
        ("rejected", J::int(state.counters.rejected)),
        (
            "by_dimension",
            J::Obj(
                state
                    .counters
                    .by_dimension
                    .iter()
                    .map(|(dimension, counter): (&String, &DimensionCounter)| {
                        (
                            dimension.clone(),
                            J::obj(vec![
                                ("accepted", J::int(counter.accepted)),
                                ("rejected", J::int(counter.rejected)),
                            ]),
                        )
                    })
                    .collect(),
            ),
        ),
        (
            "by_rule",
            J::Obj(
                state
                    .counters
                    .by_rule
                    .iter()
                    .map(|(key, value)| (key.clone(), J::int(*value)))
                    .collect(),
            ),
        ),
        (
            "by_code",
            J::Obj(
                state
                    .counters
                    .by_code
                    .iter()
                    .map(|(key, value)| (key.clone(), J::int(*value)))
                    .collect(),
            ),
        ),
    ])
}

fn summary_entries(state: &State, now_ms: i64) -> Vec<(&'static str, J)> {
    let buckets = J::Arr(
        state
            .buckets
            .iter()
            .map(|(key, bucket)| bucket_summary(key, bucket, now_ms))
            .collect(),
    );
    let start = state.audit.len().saturating_sub(20);
    let audit = J::Arr(
        state.audit[start..]
            .iter()
            .map(audit_to_j)
            .collect(),
    );
    vec![
        ("quota", J::str(QUOTA_FORMAT)),
        ("realm", J::opt_str(&state.realm)),
        ("updated_at", J::str(state.updated_at.clone())),
        ("buckets", buckets),
        ("counters", counter_summary(state)),
        ("audit", audit),
    ]
}

fn summary(state: &State, now_ms: i64) -> J {
    J::Obj(
        summary_entries(state, now_ms)
            .into_iter()
            .map(|(key, value)| (key.to_string(), value))
            .collect(),
    )
}

/// Counters, bucket projections and the recent audit trail.
pub fn report_quota(state_dir: &str, now: Option<String>) -> Result<J, QuotaError> {
    let now_text = now.unwrap_or_else(now_timestamp);
    let (_, now_ms) = normalize_now(&now_text)?;
    let config = load_config(state_dir)?;
    let state = load_quota(state_dir)?;
    let mut entries = vec![("ok", J::bool(true))];
    entries.extend(summary_entries(&state, now_ms));
    entries.push(("config", report_config(&config)));
    Ok(J::obj(entries))
}

/// Normalized config and the full state summary.
pub fn show_quota(state_dir: &str, now: Option<String>) -> Result<J, QuotaError> {
    let now_text = now.unwrap_or_else(now_timestamp);
    let (_, now_ms) = normalize_now(&now_text)?;
    let config = load_config(state_dir)?;
    let state = load_quota(state_dir)?;
    Ok(J::obj(vec![
        ("ok", J::bool(true)),
        ("config", serialize_config(&config)),
        ("state", summary(&state, now_ms)),
    ]))
}

/// Validate config and state without mutating anything.
pub fn verify_quota(state_dir: &str) -> Result<J, QuotaError> {
    let config = load_config(state_dir)?;
    let state = load_quota(state_dir)?;
    Ok(J::obj(vec![
        ("ok", J::bool(true)),
        ("valid", J::bool(true)),
        ("realm", J::opt_str(&config.realm)),
        ("buckets", J::int(state.buckets.len() as i64)),
        ("overrides", J::int(config.overrides.len() as i64)),
        ("audit", J::int(state.audit.len() as i64)),
    ]))
}
