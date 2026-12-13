// `quota.json` (`mf-quota/1`): typed state, strict validation and ordered
// serialization. Persistence is the restart-recovery mechanism; a corrupt or
// missing store fails closed and is never reset to zero.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::quota::{
    corrupt_state, is_rule_id, is_value, ALGORITHMS, DIMENSIONS, MAX_AUDIT, MAX_BURST, MAX_LIMIT,
    MAX_WINDOW_MS, MIN_WINDOW_MS, QUOTA_FORMAT,
};
use crate::registry::json::{as_safe_int, canonical_timestamp_ms, J};

const BUCKET_KEYS: [&str; 12] = [
    "dimension",
    "value",
    "rule_id",
    "algorithm",
    "limit",
    "burst",
    "window_ms",
    "tokens_milli",
    "last_refill_ms",
    "window_start_ms",
    "count",
    "updated_at",
];
const COUNTER_KEYS: [&str; 5] = ["accepted", "rejected", "by_dimension", "by_rule", "by_code"];
const AUDIT_KEYS: [&str; 10] = [
    "seq",
    "at",
    "op",
    "decision",
    "code",
    "reason",
    "dimension",
    "rule_id",
    "key",
    "retry_after_ms",
];
const STATE_KEYS: [&str; 6] = ["quota", "realm", "updated_at", "buckets", "counters", "audit"];

/// One persisted bucket. Field order is the on-disk order.
#[derive(Clone, Debug, Default)]
pub struct Bucket {
    pub dimension: String,
    pub value: String,
    pub rule_id: String,
    pub algorithm: String,
    pub limit: i64,
    pub burst: i64,
    pub window_ms: i64,
    pub tokens_milli: i64,
    pub last_refill_ms: i64,
    pub window_start_ms: i64,
    pub count: i64,
    pub updated_at: String,
}

/// The accepted/rejected pair for one dimension.
#[derive(Clone, Debug, Default)]
pub struct DimensionCounter {
    pub accepted: i64,
    pub rejected: i64,
}

/// Persisted counts: accepted/rejected totals plus per dimension/rule/code.
#[derive(Clone, Debug, Default)]
pub struct Counters {
    pub accepted: i64,
    pub rejected: i64,
    pub by_dimension: BTreeMap<String, DimensionCounter>,
    pub by_rule: BTreeMap<String, i64>,
    pub by_code: BTreeMap<String, i64>,
}

/// One init or rejection audit record.
#[derive(Clone, Debug)]
pub struct AuditEntry {
    pub seq: i64,
    pub at: String,
    pub op: String,
    pub decision: Option<String>,
    pub code: Option<String>,
    pub reason: Option<String>,
    pub dimension: Option<String>,
    pub rule_id: Option<String>,
    pub key: Option<String>,
    pub retry_after_ms: Option<i64>,
}

/// A validated `quota.json`.
#[derive(Clone, Debug)]
pub struct State {
    pub quota: String,
    pub realm: Option<String>,
    pub updated_at: String,
    pub buckets: BTreeMap<String, Bucket>,
    pub counters: Counters,
    pub audit: Vec<AuditEntry>,
}

impl State {
    pub fn new(realm: Option<String>, at: &str) -> Self {
        let mut by_dimension = BTreeMap::new();
        for dimension in DIMENSIONS {
            by_dimension.insert(dimension.to_string(), DimensionCounter::default());
        }
        Self {
            quota: QUOTA_FORMAT.to_string(),
            realm,
            updated_at: at.to_string(),
            buckets: BTreeMap::new(),
            counters: Counters {
                accepted: 0,
                rejected: 0,
                by_dimension,
                by_rule: BTreeMap::new(),
                by_code: BTreeMap::new(),
            },
            audit: vec![AuditEntry {
                seq: 1,
                at: at.to_string(),
                op: "init".to_string(),
                decision: None,
                code: None,
                reason: None,
                dimension: None,
                rule_id: None,
                key: None,
                retry_after_ms: None,
            }],
        }
    }
}

fn require_object<'a>(
    value: &'a Value,
    label: &str,
) -> Result<&'a Map<String, Value>, crate::quota::QuotaError> {
    value
        .as_object()
        .ok_or_else(|| corrupt_state(format!("{label} must be an object")))
}

fn assert_exact_keys(
    map: &Map<String, Value>,
    allowed: &[&str],
    label: &str,
) -> Result<(), crate::quota::QuotaError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(corrupt_state(format!(
                "{label} has unknown field {}",
                serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
    }
    for key in allowed {
        if !map.contains_key(*key) {
            return Err(corrupt_state(format!(
                "{label} is missing field {}",
                serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
    }
    Ok(())
}

fn state_int(
    value: &Value,
    label: &str,
    min: i64,
    max: i64,
) -> Result<i64, crate::quota::QuotaError> {
    let Some(number) = as_safe_int(value) else {
        return Err(corrupt_state(format!(
            "{label} must be an integer in [{min}, {max}]"
        )));
    };
    if number < min || number > max {
        return Err(corrupt_state(format!(
            "{label} must be an integer in [{min}, {max}]"
        )));
    }
    Ok(number)
}

fn state_string<'a>(
    value: &'a Value,
    label: &str,
) -> Result<&'a str, crate::quota::QuotaError> {
    value
        .as_str()
        .ok_or_else(|| corrupt_state(format!("{label} must be a string")))
}

fn canonical_at(value: &Value, label: &str) -> Result<String, crate::quota::QuotaError> {
    let text = state_string(value, label)?;
    if canonical_timestamp_ms(text).is_none() {
        return Err(corrupt_state(format!("{label} is not canonical")));
    }
    Ok(text.to_string())
}

fn optional_string(value: &Value, label: &str) -> Result<Option<String>, crate::quota::QuotaError> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text.clone())),
        _ => Err(corrupt_state(format!("{label} is invalid"))),
    }
}

fn validate_bucket(
    key: &str,
    raw: &Value,
) -> Result<Bucket, crate::quota::QuotaError> {
    let map = require_object(raw, &format!("bucket {key}"))?;
    assert_exact_keys(map, &BUCKET_KEYS, &format!("bucket {key}"))?;
    let dimension = state_string(&map["dimension"], &format!("bucket {key}.dimension"))?;
    if !DIMENSIONS.contains(&dimension) {
        return Err(corrupt_state(format!(
            "bucket {key} has an invalid dimension"
        )));
    }
    let value = state_string(&map["value"], &format!("bucket {key}.value"))?;
    if !is_value(value) {
        return Err(corrupt_state(format!(
            "bucket {key} has an invalid value"
        )));
    }
    if key != format!("{dimension}:{value}") {
        return Err(corrupt_state(format!(
            "bucket key {key} does not match its record"
        )));
    }
    let rule_id = state_string(&map["rule_id"], &format!("bucket {key}.rule_id"))?;
    if !is_rule_id(rule_id) {
        return Err(corrupt_state(format!(
            "bucket {key} has an invalid rule_id"
        )));
    }
    let algorithm = state_string(&map["algorithm"], &format!("bucket {key}.algorithm"))?;
    if !ALGORITHMS.contains(&algorithm) {
        return Err(corrupt_state(format!(
            "bucket {key} has an invalid algorithm"
        )));
    }
    let limit = state_int(&map["limit"], &format!("bucket {key}.limit"), 1, MAX_LIMIT)?;
    let window_ms = state_int(
        &map["window_ms"],
        &format!("bucket {key}.window_ms"),
        MIN_WINDOW_MS,
        MAX_WINDOW_MS,
    )?;
    let burst = state_int(
        &map["burst"],
        &format!("bucket {key}.burst"),
        0,
        MAX_BURST,
    )?;
    let tokens_milli = state_int(
        &map["tokens_milli"],
        &format!("bucket {key}.tokens_milli"),
        0,
        burst.saturating_mul(1000),
    )?;
    let last_refill_ms = state_int(
        &map["last_refill_ms"],
        &format!("bucket {key}.last_refill_ms"),
        0,
        i64::MAX,
    )?;
    let window_start_ms = state_int(
        &map["window_start_ms"],
        &format!("bucket {key}.window_start_ms"),
        i64::MIN,
        i64::MAX,
    )?;
    let count = state_int(
        &map["count"],
        &format!("bucket {key}.count"),
        0,
        i64::MAX,
    )?;
    if algorithm == "token_bucket" {
        if burst < 1 {
            return Err(corrupt_state(format!(
                "bucket {key} burst must be positive for token_bucket"
            )));
        }
        if tokens_milli > burst * 1000 {
            return Err(corrupt_state(format!(
                "bucket {key} has invalid tokens_milli"
            )));
        }
        if window_start_ms != 0 || count != 0 {
            return Err(corrupt_state(format!(
                "bucket {key} has fixed-window fields set"
            )));
        }
    } else {
        if burst != 0 {
            return Err(corrupt_state(format!(
                "bucket {key} burst must be 0 for fixed_window"
            )));
        }
        if tokens_milli != 0 || last_refill_ms != 0 {
            return Err(corrupt_state(format!(
                "bucket {key} has token-bucket fields set"
            )));
        }
        if window_start_ms < 0 || window_start_ms % window_ms != 0 {
            return Err(corrupt_state(format!(
                "bucket {key} window_start_ms is not aligned"
            )));
        }
    }
    let updated_at = canonical_at(
        &map["updated_at"],
        &format!("bucket {key}.updated_at"),
    )?;
    Ok(Bucket {
        dimension: dimension.to_string(),
        value: value.to_string(),
        rule_id: rule_id.to_string(),
        algorithm: algorithm.to_string(),
        limit,
        burst,
        window_ms,
        tokens_milli,
        last_refill_ms,
        window_start_ms,
        count,
        updated_at,
    })
}

fn validate_counters(raw: &Value) -> Result<Counters, crate::quota::QuotaError> {
    let map = require_object(raw, "counters")?;
    assert_exact_keys(map, &COUNTER_KEYS, "counters")?;
    let accepted = state_int(&map["accepted"], "counters.accepted", 0, i64::MAX)?;
    let rejected = state_int(&map["rejected"], "counters.rejected", 0, i64::MAX)?;
    let by_dimension_raw = require_object(&map["by_dimension"], "counters.by_dimension")?;
    let mut by_dimension = BTreeMap::new();
    for key in by_dimension_raw.keys() {
        if !DIMENSIONS.contains(&key.as_str()) {
            return Err(corrupt_state(format!(
                "counters.by_dimension has unknown {}",
                serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
    }
    for dimension in DIMENSIONS {
        let Some(entry) = by_dimension_raw.get(dimension) else {
            return Err(corrupt_state(format!(
                "counters.by_dimension is missing {dimension}"
            )));
        };
        let entry = require_object(entry, &format!("counters.by_dimension.{dimension}"))?;
        assert_exact_keys(
            entry,
            &["accepted", "rejected"],
            &format!("counters.by_dimension.{dimension}"),
        )?;
        by_dimension.insert(
            dimension.to_string(),
            DimensionCounter {
                accepted: state_int(
                    &entry["accepted"],
                    &format!("counters.by_dimension.{dimension}.accepted"),
                    0,
                    i64::MAX,
                )?,
                rejected: state_int(
                    &entry["rejected"],
                    &format!("counters.by_dimension.{dimension}.rejected"),
                    0,
                    i64::MAX,
                )?,
            },
        );
    }
    let by_rule = validate_counter_map(&map["by_rule"], "counters.by_rule")?;
    let by_code = validate_counter_map(&map["by_code"], "counters.by_code")?;
    Ok(Counters {
        accepted,
        rejected,
        by_dimension,
        by_rule,
        by_code,
    })
}

fn validate_counter_map(
    raw: &Value,
    label: &str,
) -> Result<BTreeMap<String, i64>, crate::quota::QuotaError> {
    let map = require_object(raw, label)?;
    let mut out = BTreeMap::new();
    for (key, value) in map {
        if key.is_empty() || key.chars().count() > 256 {
            return Err(corrupt_state(format!("{label} has an invalid key")));
        }
        out.insert(
            key.clone(),
            state_int(value, &format!("{label}.{key}"), 0, i64::MAX)?,
        );
    }
    Ok(out)
}

fn validate_audit(raw: &Value) -> Result<Vec<AuditEntry>, crate::quota::QuotaError> {
    let Some(items) = raw.as_array() else {
        return Err(corrupt_state("quota audit must be a bounded array"));
    };
    if items.len() > MAX_AUDIT {
        return Err(corrupt_state("quota audit must be a bounded array"));
    }
    let mut entries = Vec::with_capacity(items.len());
    let mut previous = 0i64;
    for entry in items {
        let map = require_object(entry, "audit entry")?;
        assert_exact_keys(map, &AUDIT_KEYS, "audit entry")?;
        let seq = state_int(&map["seq"], "audit seq", 1, i64::MAX)?;
        if seq <= previous {
            return Err(corrupt_state("audit seq must be strictly increasing"));
        }
        previous = seq;
        let at = canonical_at(&map["at"], "audit at")?;
        let op = state_string(&map["op"], "audit op")?;
        if op != "init" && op != "check" {
            return Err(corrupt_state("audit op is invalid"));
        }
        let decision = optional_string(&map["decision"], "audit decision")?;
        if let Some(decision) = &decision {
            if decision != "reject" {
                return Err(corrupt_state("audit decision is invalid"));
            }
        }
        let code = optional_string(&map["code"], "audit code")?;
        if let Some(code) = &code {
            if code != "E_RATE_LIMIT" {
                return Err(corrupt_state("audit code is invalid"));
            }
        }
        let reason = optional_string(&map["reason"], "audit reason")?;
        let dimension = optional_string(&map["dimension"], "audit dimension")?;
        if let Some(dimension) = &dimension {
            if !DIMENSIONS.contains(&dimension.as_str()) {
                return Err(corrupt_state("audit dimension is invalid"));
            }
        }
        let rule_id = optional_string(&map["rule_id"], "audit rule_id")?;
        if let Some(rule_id) = &rule_id {
            if !is_rule_id(rule_id) {
                return Err(corrupt_state("audit rule_id is invalid"));
            }
        }
        let key = optional_string(&map["key"], "audit key")?;
        let retry_after_ms = match &map["retry_after_ms"] {
            Value::Null => None,
            value => Some(state_int(value, "audit retry_after_ms", 0, i64::MAX)?),
        };
        entries.push(AuditEntry {
            seq,
            at,
            op: op.to_string(),
            decision,
            code,
            reason,
            dimension,
            rule_id,
            key,
            retry_after_ms,
        });
    }
    Ok(entries)
}

/// Validate a raw `quota.json` value.
pub fn parse_state(raw: &Value) -> Result<State, crate::quota::QuotaError> {
    let map = require_object(raw, "quota state")?;
    assert_exact_keys(map, &STATE_KEYS, "quota state")?;
    let quota = state_string(&map["quota"], "quota")?;
    if quota != QUOTA_FORMAT {
        return Err(corrupt_state("unsupported quota format"));
    }
    let realm = match &map["realm"] {
        Value::Null => None,
        Value::String(text) if is_value(text) => Some(text.clone()),
        _ => return Err(corrupt_state("quota realm is invalid")),
    };
    let updated_at = canonical_at(&map["updated_at"], "quota updated_at")?;
    let buckets_raw = require_object(&map["buckets"], "buckets")?;
    let mut buckets = BTreeMap::new();
    for (key, value) in buckets_raw {
        buckets.insert(key.clone(), validate_bucket(key, value)?);
    }
    let counters = validate_counters(&map["counters"])?;
    let audit = validate_audit(&map["audit"])?;
    Ok(State {
        quota: quota.to_string(),
        realm,
        updated_at,
        buckets,
        counters,
        audit,
    })
}

fn bucket_to_j(bucket: &Bucket) -> J {
    J::obj(vec![
        ("dimension", J::str(bucket.dimension.clone())),
        ("value", J::str(bucket.value.clone())),
        ("rule_id", J::str(bucket.rule_id.clone())),
        ("algorithm", J::str(bucket.algorithm.clone())),
        ("limit", J::int(bucket.limit)),
        ("burst", J::int(bucket.burst)),
        ("window_ms", J::int(bucket.window_ms)),
        ("tokens_milli", J::int(bucket.tokens_milli)),
        ("last_refill_ms", J::int(bucket.last_refill_ms)),
        ("window_start_ms", J::int(bucket.window_start_ms)),
        ("count", J::int(bucket.count)),
        ("updated_at", J::str(bucket.updated_at.clone())),
    ])
}

fn counters_to_j(counters: &Counters) -> J {
    J::obj(vec![
        ("accepted", J::int(counters.accepted)),
        ("rejected", J::int(counters.rejected)),
        (
            "by_dimension",
            J::Obj(
                counters
                    .by_dimension
                    .iter()
                    .map(|(dimension, entry)| {
                        (
                            dimension.clone(),
                            J::obj(vec![
                                ("accepted", J::int(entry.accepted)),
                                ("rejected", J::int(entry.rejected)),
                            ]),
                        )
                    })
                    .collect(),
            ),
        ),
        (
            "by_rule",
            J::Obj(
                counters
                    .by_rule
                    .iter()
                    .map(|(key, value)| (key.clone(), J::int(*value)))
                    .collect(),
            ),
        ),
        (
            "by_code",
            J::Obj(
                counters
                    .by_code
                    .iter()
                    .map(|(key, value)| (key.clone(), J::int(*value)))
                    .collect(),
            ),
        ),
    ])
}

/// Ordered `audit` entry used by both disk writes and report/show summaries.
pub fn audit_to_j(entry: &AuditEntry) -> J {
    J::obj(vec![
        ("seq", J::int(entry.seq)),
        ("at", J::str(entry.at.clone())),
        ("op", J::str(entry.op.clone())),
        ("decision", J::opt_str(&entry.decision)),
        ("code", J::opt_str(&entry.code)),
        ("reason", J::opt_str(&entry.reason)),
        ("dimension", J::opt_str(&entry.dimension)),
        ("rule_id", J::opt_str(&entry.rule_id)),
        ("key", J::opt_str(&entry.key)),
        ("retry_after_ms", J::opt_int(entry.retry_after_ms)),
    ])
}

/// Ordered `quota.json` value for atomic writes.
pub fn serialize_state(state: &State) -> J {
    J::obj(vec![
        ("quota", J::str(state.quota.clone())),
        ("realm", J::opt_str(&state.realm)),
        ("updated_at", J::str(state.updated_at.clone())),
        (
            "buckets",
            J::Obj(
                state
                    .buckets
                    .iter()
                    .map(|(key, bucket)| (key.clone(), bucket_to_j(bucket)))
                    .collect(),
            ),
        ),
        ("counters", counters_to_j(&state.counters)),
        (
            "audit",
            J::Arr(state.audit.iter().map(audit_to_j).collect()),
        ),
    ])
}
