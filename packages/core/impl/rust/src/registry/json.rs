// Ordered JSON output and timestamp helpers for the local registry store.
//
// The Node/Go management CLIs emit compact JSON with a stable field order and a
// pretty snapshot whose bytes are compared in tests. `serde_json::Map` sorts
// keys (no `preserve_order` feature here), so this module carries a tiny ordered
// JSON value instead of relying on the map implementation.

use serde_json::Value;

use crate::transport::json::{format_timestamp, parse_timestamp};

pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Clone, Debug, PartialEq)]
pub enum J {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(String, J)>),
}

impl J {
    pub fn obj(entries: Vec<(&str, J)>) -> Self {
        J::Obj(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_string(), value))
                .collect(),
        )
    }

    pub fn str(value: impl Into<String>) -> Self {
        J::Str(value.into())
    }

    pub fn int(value: i64) -> Self {
        J::Int(value)
    }

    pub fn bool(value: bool) -> Self {
        J::Bool(value)
    }

    pub fn opt_str(value: &Option<String>) -> Self {
        match value {
            Some(text) => J::Str(text.clone()),
            None => J::Null,
        }
    }

    pub fn opt_int(value: Option<i64>) -> Self {
        match value {
            Some(number) => J::Int(number),
            None => J::Null,
        }
    }

    pub fn compact(&self) -> String {
        let mut out = String::new();
        self.compact_into(&mut out);
        out
    }

    pub fn pretty(&self) -> String {
        let mut out = String::new();
        self.pretty_into(&mut out, 0);
        out
    }

    fn compact_into(&self, out: &mut String) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(true) => out.push_str("true"),
            J::Bool(false) => out.push_str("false"),
            J::Int(number) => out.push_str(&number.to_string()),
            J::Str(text) => write_string(out, text),
            J::Arr(items) => {
                out.push('[');
                for (index, item) in items.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    item.compact_into(out);
                }
                out.push(']');
            }
            J::Obj(entries) => {
                out.push('{');
                for (index, (key, value)) in entries.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    write_string(out, key);
                    out.push(':');
                    value.compact_into(out);
                }
                out.push('}');
            }
        }
    }

    fn pretty_into(&self, out: &mut String, level: usize) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(true) => out.push_str("true"),
            J::Bool(false) => out.push_str("false"),
            J::Int(number) => out.push_str(&number.to_string()),
            J::Str(text) => write_string(out, text),
            J::Arr(items) if items.is_empty() => out.push_str("[]"),
            J::Arr(items) => {
                out.push_str("[\n");
                for (index, item) in items.iter().enumerate() {
                    indent(out, level + 1);
                    item.pretty_into(out, level + 1);
                    if index + 1 < items.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                indent(out, level);
                out.push(']');
            }
            J::Obj(entries) if entries.is_empty() => out.push_str("{}"),
            J::Obj(entries) => {
                out.push_str("{\n");
                for (index, (key, value)) in entries.iter().enumerate() {
                    indent(out, level + 1);
                    write_string(out, key);
                    out.push_str(": ");
                    value.pretty_into(out, level + 1);
                    if index + 1 < entries.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                indent(out, level);
                out.push('}');
            }
        }
    }
}

fn indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("  ");
    }
}

fn write_string(out: &mut String, text: &str) {
    match serde_json::to_string(text) {
        Ok(encoded) => out.push_str(&encoded),
        Err(_) => out.push_str("\"\""),
    }
}

pub fn as_safe_int(value: &Value) -> Option<i64> {
    let number = value.as_number()?;
    if let Some(signed) = number.as_i64() {
        if (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&signed) {
            return Some(signed);
        }
        return None;
    }
    if let Some(unsigned) = number.as_u64() {
        if unsigned <= MAX_SAFE_INTEGER as u64 {
            return Some(unsigned as i64);
        }
        return None;
    }
    let float = number.as_f64()?;
    if float.is_finite()
        && float.fract() == 0.0
        && float >= -(MAX_SAFE_INTEGER as f64)
        && float <= MAX_SAFE_INTEGER as f64
    {
        return Some(float as i64);
    }
    None
}

/// Parse an RFC 3339 CLI timestamp (optional millisecond fraction, `Z` or a
/// numeric offset) and return canonical UTC text.
pub fn normalize_timestamp(value: &str) -> Option<String> {
    parse_input_timestamp(value).map(format_timestamp)
}

pub fn parse_input_timestamp(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let number = |start: usize, end: usize| -> Option<i64> {
        if end > value.len() {
            return None;
        }
        let slice = &value[start..end];
        if !slice.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        slice.parse::<i64>().ok()
    };
    let year = number(0, 4)?;
    let month = number(5, 7)?;
    let day = number(8, 10)?;
    let hour = number(11, 13)?;
    let minute = number(14, 16)?;
    let second = number(17, 19)?;
    let mut index = 19;
    let millis = if bytes.get(index) == Some(&b'.') {
        let value = number(index + 1, index + 4)?;
        index += 4;
        value
    } else {
        0
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
        || millis > 999
    {
        return None;
    }
    let offset_seconds = match bytes.get(index).copied()? {
        b'Z' => {
            index += 1;
            0
        }
        sign @ (b'+' | b'-') => {
            let offset_hour = number(index + 1, index + 3)?;
            if bytes.get(index + 3) != Some(&b':') {
                return None;
            }
            let offset_minute = number(index + 4, index + 6)?;
            index += 6;
            if offset_hour > 23 || offset_minute > 59 {
                return None;
            }
            let mut seconds = offset_hour * 3600 + offset_minute * 60;
            if sign == b'-' {
                seconds = -seconds;
            }
            seconds
        }
        _ => return None,
    };
    if index != bytes.len() {
        return None;
    }
    // Reuse the transport validator to reject impossible dates (2026-02-30).
    let canonical = format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    );
    let local_ms = parse_timestamp(&canonical)?;
    Some(local_ms - offset_seconds * 1000)
}

/// Canonical store timestamp: exactly `YYYY-MM-DDTHH:MM:SS.mmmZ` and a real
/// calendar instant.
pub fn canonical_timestamp_ms(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    if bytes.len() != 24
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[23] != b'Z'
    {
        return None;
    }
    if !bytes.iter().enumerate().all(|(index, byte)| {
        matches!(index, 4 | 7 | 10 | 13 | 16 | 19 | 23) || byte.is_ascii_digit()
    }) {
        return None;
    }
    let value = parse_timestamp(text)?;
    if format_timestamp(value) != text {
        return None;
    }
    Some(value)
}

pub fn now_ms() -> i64 {
    crate::transport::json::now_ms()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_inputs_normalize() {
        assert_eq!(
            normalize_timestamp("2026-12-13T12:00:00+08:00").as_deref(),
            Some("2026-12-13T04:00:00.000Z")
        );
        assert_eq!(
            normalize_timestamp("2026-12-13T04:00:00Z").as_deref(),
            Some("2026-12-13T04:00:00.000Z")
        );
        assert_eq!(
            normalize_timestamp("2026-12-13T04:00:00.123Z").as_deref(),
            Some("2026-12-13T04:00:00.123Z")
        );
        assert!(normalize_timestamp("2026-02-30T00:00:00Z").is_none());
        assert!(normalize_timestamp("2026-12-13T04:00:00").is_none());
        assert!(normalize_timestamp("2026-12-13T04:00:00.1Z").is_none());
        assert!(normalize_timestamp("2026-12-13 04:00:00Z").is_none());
    }

    #[test]
    fn ordered_json_matches_json_stringify_shape() {
        let value = J::obj(vec![
            ("b", J::Str("x\"y".into())),
            ("a", J::Arr(vec![J::Int(1), J::Null])),
        ]);
        assert_eq!(value.compact(), "{\"b\":\"x\\\"y\",\"a\":[1,null]}");
        assert_eq!(
            value.pretty(),
            "{\n  \"b\": \"x\\\"y\",\n  \"a\": [\n    1,\n    null\n  ]\n}"
        );
        assert_eq!(J::Arr(vec![]).pretty(), "[]");
        assert_eq!(J::Obj(vec![]).pretty(), "{}");
    }

    #[test]
    fn safe_integers_cover_float_forms() {
        assert_eq!(as_safe_int(&serde_json::json!(1.0)), Some(1));
        assert_eq!(as_safe_int(&serde_json::json!(-1)), Some(-1));
        assert_eq!(as_safe_int(&serde_json::json!(9_007_199_254_740_992i64)), None);
        assert_eq!(as_safe_int(&serde_json::json!(1.5)), None);
    }
}
