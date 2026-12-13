// `quota-config.json` (`mf-quota-config/1`): validation, defaults and ordered
// serialization. The field order and messages follow the Node reference so the
// committed Node fixture can be compared byte for byte.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::quota::{
    invalid_config, is_rule_id, is_value, policy, ALGORITHMS, CONFIG_FORMAT, DEFAULT_DIMENSION,
    DIMENSIONS, MAX_BURST, MAX_LIMIT, MAX_WINDOW_MS, MIN_WINDOW_MS,
};
use crate::registry::json::{as_safe_int, J};

const CONFIG_KEYS: [&str; 4] = ["quota", "realm", "dimensions", "overrides"];
const DIMENSION_RULE_KEYS: [&str; 5] = ["algorithm", "limit", "burst", "window_ms", "mode"];
const OVERRIDE_KEYS: [&str; 8] = [
    "id",
    "dimension",
    "value",
    "algorithm",
    "limit",
    "burst",
    "window_ms",
    "mode",
];

/// One effective rule: a dimension default or an exact-value override.
#[derive(Clone, Debug, PartialEq)]
pub struct Rule {
    pub algorithm: String,
    pub limit: i64,
    pub burst: i64,
    pub window_ms: i64,
    pub mode: String,
}

/// An exact-value override.
#[derive(Clone, Debug)]
pub struct Override {
    pub id: String,
    pub dimension: String,
    pub value: String,
    pub rule: Rule,
}

/// A validated `quota-config.json`.
#[derive(Clone, Debug)]
pub struct Config {
    pub realm: Option<String>,
    pub dimensions: BTreeMap<String, Rule>,
    pub overrides: Vec<Override>,
}

impl Config {
    /// Resolve the rule for one `(dimension, value)` pair and return the rule
    /// id used for counters/audit.
    pub fn resolve(&self, dimension: &str, value: &str) -> Option<(Rule, String)> {
        if let Some(over) = self
            .overrides
            .iter()
            .find(|item| item.dimension == dimension && item.value == value)
        {
            return Some((over.rule.clone(), over.id.clone()));
        }
        self.dimensions
            .get(dimension)
            .cloned()
            .map(|rule| (rule, format!("{dimension}:{value}")))
    }
}

fn require_object<'a>(
    value: &'a Value,
    label: &str,
) -> Result<&'a Map<String, Value>, crate::quota::QuotaError> {
    value
        .as_object()
        .ok_or_else(|| invalid_config(format!("{label} must be an object")))
}

fn assert_exact_keys(
    map: &Map<String, Value>,
    allowed: &[&str],
    label: &str,
) -> Result<(), crate::quota::QuotaError> {
    for key in map.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(invalid_config(format!(
                "{label} has unknown field {}",
                serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
    }
    for key in allowed {
        if !map.contains_key(*key) {
            return Err(invalid_config(format!(
                "{label} is missing field {}",
                serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
    }
    Ok(())
}

fn config_int(
    value: &Value,
    label: &str,
    min: i64,
    max: i64,
) -> Result<i64, crate::quota::QuotaError> {
    let Some(number) = as_safe_int(value) else {
        return Err(invalid_config(format!(
            "{label} must be an integer in [{min}, {max}]"
        )));
    };
    if number < min || number > max {
        return Err(invalid_config(format!(
            "{label} must be an integer in [{min}, {max}]"
        )));
    }
    Ok(number)
}

fn config_string<'a>(
    value: &'a Value,
    label: &str,
) -> Result<&'a str, crate::quota::QuotaError> {
    value
        .as_str()
        .ok_or_else(|| invalid_config(format!("{label} must be a string")))
}

fn normalize_rule(
    raw: &Value,
    label: &str,
) -> Result<Rule, crate::quota::QuotaError> {
    let map = require_object(raw, label)?;
    assert_exact_keys(map, &DIMENSION_RULE_KEYS, label)?;
    let algorithm = config_string(&map["algorithm"], &format!("{label}.algorithm"))?;
    if !ALGORITHMS.contains(&algorithm) {
        return Err(invalid_config(format!(
            "{label}.algorithm must be token_bucket or fixed_window"
        )));
    }
    let mode = config_string(&map["mode"], &format!("{label}.mode"))?;
    if mode != "enforce" && mode != "off" {
        return Err(invalid_config(format!(
            "{label}.mode must be enforce or off"
        )));
    }
    let limit = config_int(&map["limit"], &format!("{label}.limit"), 1, MAX_LIMIT)?;
    let window_ms = config_int(
        &map["window_ms"],
        &format!("{label}.window_ms"),
        MIN_WINDOW_MS,
        MAX_WINDOW_MS,
    )?;
    let burst = if algorithm == "token_bucket" {
        config_int(&map["burst"], &format!("{label}.burst"), 1, MAX_BURST)?
    } else {
        let burst = as_safe_int(&map["burst"]).ok_or_else(|| {
            invalid_config(format!("{label}.burst must be 0 for fixed_window"))
        })?;
        if burst != 0 {
            return Err(invalid_config(format!(
                "{label}.burst must be 0 for fixed_window"
            )));
        }
        0
    };
    Ok(Rule {
        algorithm: algorithm.to_string(),
        limit,
        burst,
        window_ms,
        mode: mode.to_string(),
    })
}

fn normalize_override(
    raw: &Value,
    index: usize,
) -> Result<Override, crate::quota::QuotaError> {
    let label = format!("overrides[{index}]");
    let map = require_object(raw, &label)?;
    assert_exact_keys(map, &OVERRIDE_KEYS, &label)?;
    let dimension = config_string(&map["dimension"], &format!("{label}.dimension"))?;
    if !DIMENSIONS.contains(&dimension) {
        return Err(invalid_config(format!("{label}.dimension is invalid")));
    }
    let value = config_string(&map["value"], &format!("{label}.value"))?;
    if !is_value(value) {
        return Err(invalid_config(format!("{label}.value is invalid")));
    }
    let id = match &map["id"] {
        Value::Null => format!("{dimension}:{value}"),
        Value::String(text) => text.clone(),
        _ => return Err(invalid_config(format!("{label}.id is invalid"))),
    };
    if !is_rule_id(&id) {
        return Err(invalid_config(format!("{label}.id is invalid")));
    }
    let rule = normalize_rule(
        &serde_json::json!({
            "algorithm": map["algorithm"],
            "limit": map["limit"],
            "burst": map["burst"],
            "window_ms": map["window_ms"],
            "mode": map["mode"],
        }),
        &label,
    )?;
    Ok(Override {
        id,
        dimension: dimension.to_string(),
        value: value.to_string(),
        rule,
    })
}

/// Validate and copy a raw `quota-config.json` value.
pub fn normalize_config(raw: &Value) -> Result<Config, crate::quota::QuotaError> {
    let map = require_object(raw, "config")?;
    assert_exact_keys(map, &CONFIG_KEYS, "config")?;
    let quota = config_string(&map["quota"], "config.quota")?;
    if quota != CONFIG_FORMAT {
        return Err(invalid_config(format!(
            "config.quota must be {CONFIG_FORMAT}"
        )));
    }
    let realm = match &map["realm"] {
        Value::Null => None,
        Value::String(text) if is_value(text) => Some(text.clone()),
        _ => {
            return Err(invalid_config(
                "realm must be null or a valid identifier",
            ))
        }
    };
    let dimensions_raw = require_object(&map["dimensions"], "config.dimensions")?;
    for key in dimensions_raw.keys() {
        if !DIMENSIONS.contains(&key.as_str()) {
            return Err(invalid_config(format!(
                "config.dimensions has unknown dimension {}",
                serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
    }
    let mut dimensions = BTreeMap::new();
    for dimension in DIMENSIONS {
        let Some(raw_rule) = dimensions_raw.get(dimension) else {
            return Err(invalid_config(format!(
                "config.dimensions is missing {dimension}"
            )));
        };
        let rule = normalize_rule(raw_rule, &format!("dimensions.{dimension}"))?;
        dimensions.insert(dimension.to_string(), rule);
    }
    let Some(overrides_raw) = map["overrides"].as_array() else {
        return Err(invalid_config("config.overrides must be an array"));
    };
    let mut overrides = Vec::with_capacity(overrides_raw.len());
    let mut ids: Vec<String> = Vec::new();
    let mut keys: Vec<String> = Vec::new();
    for (index, raw_override) in overrides_raw.iter().enumerate() {
        let over = normalize_override(raw_override, index)?;
        if ids.contains(&over.id) {
            return Err(invalid_config(format!(
                "duplicate override id {}",
                serde_json::to_string(&over.id).unwrap_or_else(|_| "\"\"".to_string())
            )));
        }
        ids.push(over.id.clone());
        let key = format!("{}:{}", over.dimension, over.value);
        if keys.contains(&key) {
            return Err(invalid_config(format!("duplicate override for {key}")));
        }
        keys.push(key);
        overrides.push(over);
    }
    Ok(Config {
        realm,
        dimensions,
        overrides,
    })
}

/// Parse a raw `quota-config.json` byte payload with the strict JSON scanner.
pub fn parse_config(
    raw: &[u8],
) -> Result<Config, crate::quota::QuotaError> {
    let value = parse_json(raw, true)?;
    normalize_config(&value)
}

pub(crate) fn parse_json(
    raw: &[u8],
    config: bool,
) -> Result<Value, crate::quota::QuotaError> {
    if let Err(error) = crate::transport::json::strict_validate(raw) {
        return Err(if config {
            invalid_config(format!("cannot parse quota-config.json: {}", error.message))
        } else {
            crate::quota::corrupt_state(format!(
                "cannot parse quota.json: {}",
                error.message
            ))
        });
    }
    serde_json::from_slice(raw).map_err(|error| {
        if config {
            invalid_config(format!("cannot parse quota-config.json: {error}"))
        } else {
            crate::quota::corrupt_state(format!("cannot parse quota.json: {error}"))
        }
    })
}

/// Conservative defaults written by `init`.
pub fn default_config(realm: Option<String>) -> Config {
    let mut dimensions = BTreeMap::new();
    for dimension in DIMENSIONS {
        dimensions.insert(dimension.to_string(), default_rule());
    }
    Config {
        realm,
        dimensions,
        overrides: Vec::new(),
    }
}

fn default_rule() -> Rule {
    Rule {
        algorithm: DEFAULT_DIMENSION.algorithm.to_string(),
        limit: DEFAULT_DIMENSION.limit,
        burst: DEFAULT_DIMENSION.burst,
        window_ms: DEFAULT_DIMENSION.window_ms,
        mode: DEFAULT_DIMENSION.mode.to_string(),
    }
}

fn rule_to_value(rule: &Rule) -> J {
    J::obj(vec![
        ("algorithm", J::str(rule.algorithm.clone())),
        ("limit", J::int(rule.limit)),
        ("burst", J::int(rule.burst)),
        ("window_ms", J::int(rule.window_ms)),
        ("mode", J::str(rule.mode.clone())),
    ])
}

fn override_to_j(over: &Override) -> J {
    J::obj(vec![
        ("id", J::str(over.id.clone())),
        ("dimension", J::str(over.dimension.clone())),
        ("value", J::str(over.value.clone())),
        ("algorithm", J::str(over.rule.algorithm.clone())),
        ("limit", J::int(over.rule.limit)),
        ("burst", J::int(over.rule.burst)),
        ("window_ms", J::int(over.rule.window_ms)),
        ("mode", J::str(over.rule.mode.clone())),
    ])
}

/// Ordered `serializeConfig` shape used by `init`, `show` and disk writes.
pub fn serialize_config(config: &Config) -> J {
    let dimensions = J::Obj(
        DIMENSIONS
            .iter()
            .filter_map(|dimension| {
                config
                    .dimensions
                    .get(*dimension)
                    .map(|rule| (dimension.to_string(), rule_to_value(rule)))
            })
            .collect(),
    );
    J::obj(vec![
        ("quota", J::str(CONFIG_FORMAT)),
        ("realm", J::opt_str(&config.realm)),
        ("dimensions", dimensions),
        (
            "overrides",
            J::Arr(config.overrides.iter().map(override_to_j).collect()),
        ),
    ])
}

/// `report.config` shape: dimensions sorted by name and overrides sorted by id.
pub fn report_config(config: &Config) -> J {
    let dimensions = J::Obj(
        config
            .dimensions
            .iter()
            .map(|(dimension, rule)| (dimension.clone(), rule_to_value(rule)))
            .collect(),
    );
    let mut overrides: Vec<&Override> = config.overrides.iter().collect();
    overrides.sort_by(|left, right| left.id.cmp(&right.id));
    J::obj(vec![
        ("realm", J::opt_str(&config.realm)),
        ("dimensions", dimensions),
        (
            "overrides",
            J::Arr(overrides.into_iter().map(override_to_j).collect()),
        ),
    ])
}

/// Re-apply a `--realm` flag, mirroring Node's mismatch rule.
pub fn apply_realm(
    mut config: Config,
    realm: Option<&str>,
) -> Result<(Config, bool), crate::quota::QuotaError> {
    let Some(realm) = realm else {
        return Ok((config, false));
    };
    if !is_value(realm) {
        return Err(invalid_config("realm must be null or a valid identifier"));
    }
    if let Some(existing) = &config.realm {
        if existing != realm {
            return Err(policy(
                "quota_realm_mismatch",
                "quota config realm does not match --realm",
            ));
        }
    }
    config.realm = Some(realm.to_string());
    Ok((config, true))
}
