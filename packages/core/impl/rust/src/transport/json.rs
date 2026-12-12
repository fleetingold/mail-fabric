// Strict JSON, RFC 8785 JCS, timestamps, UUIDv7 and base64url helpers shared by
// the Rust transport. The strict parser mirrors the Node/Go transport rules:
// duplicate object keys, a BOM, invalid UTF-8, lone surrogates, non-finite
// numbers and nesting deeper than 32 are rejected before serde sees the bytes.

use std::collections::HashSet;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::{Error, Result};

pub const MAX_JSON_DEPTH: usize = 32;

// ---------------------------------------------------------------------------
// Strict JSON scanner
// ---------------------------------------------------------------------------

struct Scanner<'a> {
    text: &'a str,
    bytes: &'a [u8],
    index: usize,
}

pub fn strict_validate(raw: &[u8]) -> Result<()> {
    if raw.len() >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
        return Err(Error::proto("UTF-8 BOM is not allowed"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| Error::proto("input is not valid UTF-8"))?;
    let mut scanner = Scanner {
        text,
        bytes: raw,
        index: 0,
    };
    scanner.skip_ws();
    if scanner.index >= scanner.bytes.len() {
        return Err(Error::proto("invalid JSON: empty input"));
    }
    scanner.value(0)?;
    scanner.skip_ws();
    if scanner.index != scanner.bytes.len() {
        return Err(Error::proto("trailing data after JSON value"));
    }
    Ok(())
}

pub fn decode_strict_object(raw: &[u8]) -> Result<Map<String, Value>> {
    strict_validate(raw)?;
    let value: Value = serde_json::from_slice(raw)
        .map_err(|err| Error::proto(format!("invalid JSON: {err}")))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(Error::proto("JSON value must be an object")),
    }
}

impl<'a> Scanner<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.index).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(byte) = self.peek() {
            if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
                self.index += 1;
            } else {
                break;
            }
        }
    }

    fn expect(&mut self, expected: u8) -> Result<()> {
        if self.peek() == Some(expected) {
            self.index += 1;
            Ok(())
        } else {
            Err(Error::proto(format!(
                "invalid JSON: expected '{}' at byte {}",
                expected as char, self.index
            )))
        }
    }

    fn value(&mut self, depth: usize) -> Result<()> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => {
                self.string()?;
                Ok(())
            }
            Some(b't') => self.literal("true"),
            Some(b'f') => self.literal("false"),
            Some(b'n') => self.literal("null"),
            Some(b'-') | Some(b'0'..=b'9') => self.number(),
            Some(other) => Err(Error::proto(format!(
                "invalid JSON: unexpected byte 0x{other:02x} at byte {}",
                self.index
            ))),
            None => Err(Error::proto("invalid JSON: unexpected end of input")),
        }
    }

    fn literal(&mut self, literal: &str) -> Result<()> {
        if self.text[self.index..].starts_with(literal) {
            self.index += literal.len();
            Ok(())
        } else {
            Err(Error::proto("invalid JSON literal"))
        }
    }

    fn object(&mut self, depth: usize) -> Result<()> {
        if depth + 1 > MAX_JSON_DEPTH {
            return Err(Error::proto(format!(
                "JSON nesting exceeds {MAX_JSON_DEPTH}"
            )));
        }
        self.expect(b'{')?;
        let mut keys: HashSet<String> = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.index += 1;
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(Error::proto("object key must be a string"));
            }
            let key = self.string()?;
            if !keys.insert(key.clone()) {
                return Err(Error::proto(format!("duplicate object key {key:?}")));
            }
            self.skip_ws();
            self.expect(b':')?;
            self.value(depth + 1)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.index += 1;
                }
                Some(b'}') => {
                    self.index += 1;
                    return Ok(());
                }
                _ => return Err(Error::proto("unterminated JSON object")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<()> {
        if depth + 1 > MAX_JSON_DEPTH {
            return Err(Error::proto(format!(
                "JSON nesting exceeds {MAX_JSON_DEPTH}"
            )));
        }
        self.expect(b'[')?;
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.index += 1;
            return Ok(());
        }
        loop {
            self.value(depth + 1)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.index += 1;
                }
                Some(b']') => {
                    self.index += 1;
                    return Ok(());
                }
                _ => return Err(Error::proto("unterminated JSON array")),
            }
        }
    }

    fn number(&mut self) -> Result<()> {
        let start = self.index;
        if self.peek() == Some(b'-') {
            self.index += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.index += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(Error::proto("invalid JSON number: leading zero"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.index += 1;
                }
            }
            _ => return Err(Error::proto("invalid JSON number")),
        }
        if self.peek() == Some(b'.') {
            self.index += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Error::proto("invalid JSON number: missing fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.index += 1;
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.index += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.index += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(Error::proto("invalid JSON number: missing exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.index += 1;
            }
        }
        let token = &self.text[start..self.index];
        let number: f64 = token
            .parse()
            .map_err(|_| Error::proto(format!("invalid JSON number {token}")))?;
        if !number.is_finite() {
            return Err(Error::proto(format!("non-finite JSON number {token}")));
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u16> {
        let mut value: u16 = 0;
        for _ in 0..4 {
            let Some(byte) = self.peek() else {
                return Err(Error::proto("invalid JSON unicode escape"));
            };
            let digit = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                b'A'..=b'F' => byte - b'A' + 10,
                _ => return Err(Error::proto("invalid JSON unicode escape")),
            };
            value = (value << 4) | digit as u16;
            self.index += 1;
        }
        Ok(value)
    }

    fn string(&mut self) -> Result<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let Some(byte) = self.peek() else {
                return Err(Error::proto("unterminated JSON string"));
            };
            match byte {
                b'"' => {
                    self.index += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.index += 1;
                    let Some(escape) = self.peek() else {
                        return Err(Error::proto("unterminated JSON escape"));
                    };
                    self.index += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xd800..=0xdbff).contains(&first) {
                                if self.peek() != Some(b'\\') {
                                    return Err(Error::proto(
                                        "lone leading surrogate in JSON string",
                                    ));
                                }
                                self.index += 1;
                                if self.peek() != Some(b'u') {
                                    return Err(Error::proto(
                                        "lone leading surrogate in JSON string",
                                    ));
                                }
                                self.index += 1;
                                let second = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&second) {
                                    return Err(Error::proto(
                                        "invalid surrogate pair in JSON string",
                                    ));
                                }
                                0x10000
                                    + (((first - 0xd800) as u32) << 10)
                                    + (second - 0xdc00) as u32
                            } else if (0xdc00..=0xdfff).contains(&first) {
                                return Err(Error::proto(
                                    "lone trailing surrogate in JSON string",
                                ));
                            } else {
                                first as u32
                            };
                            let Some(ch) = char::from_u32(code) else {
                                return Err(Error::proto("invalid JSON unicode scalar"));
                            };
                            out.push(ch);
                        }
                        _ => return Err(Error::proto("invalid JSON escape")),
                    }
                }
                0x00..=0x1f => {
                    return Err(Error::proto("raw control character in JSON string"));
                }
                0x20..=0x7f => {
                    out.push(byte as char);
                    self.index += 1;
                }
                _ => {
                    let Some(ch) = self.text[self.index..].chars().next() else {
                        return Err(Error::proto("invalid UTF-8 in JSON string"));
                    };
                    out.push(ch);
                    self.index += ch.len_utf8();
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 8785 JCS
// ---------------------------------------------------------------------------

pub fn jcs(value: &Value) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    append_jcs(&mut out, value, 0)?;
    Ok(out)
}

fn append_jcs(out: &mut Vec<u8>, value: &Value, depth: usize) -> Result<()> {
    if depth > MAX_JSON_DEPTH {
        return Err(Error::proto("max JSON depth exceeded during canonicalization"));
    }
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::String(text) => append_jcs_string(out, text),
        Value::Number(number) => {
            let value = number
                .as_f64()
                .ok_or_else(|| Error::proto("JSON number is not finite"))?;
            append_jcs_float(out, value)?;
        }
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                append_jcs(out, item, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|left, right| compare_utf16(left, right));
            out.push(b'{');
            for (index, key) in keys.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                append_jcs_string(out, key);
                out.push(b':');
                append_jcs(out, &map[*key], depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn compare_utf16(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn append_jcs_string(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\u{000c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            ch if (ch as u32) < 0x20 => {
                let code = ch as u32;
                out.extend_from_slice(format!("\\u{code:04x}").as_bytes());
            }
            ch => {
                let mut buffer = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn append_jcs_float(out: &mut Vec<u8>, number: f64) -> Result<()> {
    if !number.is_finite() {
        return Err(Error::proto("non-finite JSON number"));
    }
    if number == 0.0 {
        out.push(b'0');
        return Ok(());
    }
    let negative = number < 0.0;
    let number = if negative { -number } else { number };
    // Rust's LowerExp formatting is shortest-round-trip; layout is applied by
    // the ECMAScript Number::toString rules from RFC 8785 section 3.2.2.3, the
    // same algorithm as the Go JCS encoder.
    let exponential = format!("{number:e}");
    let (mantissa, exponent_text) = exponential
        .split_once('e')
        .ok_or_else(|| Error::proto(format!("unexpected float form {exponential}")))?;
    let exponent: i32 = exponent_text
        .parse()
        .map_err(|_| Error::proto(format!("unexpected float exponent {exponent_text}")))?;
    let mut digits: String = mantissa.chars().filter(|ch| *ch != '.').collect();
    while digits.ends_with('0') && digits.len() > 1 {
        digits.pop();
    }
    if digits.is_empty() {
        digits.push('0');
    }
    let n = exponent + 1;
    let k = digits.len() as i32;
    if negative {
        out.push(b'-');
    }
    let byte_digits = digits.as_bytes();
    if k <= n && n <= 21 {
        out.extend_from_slice(byte_digits);
        for _ in 0..(n - k) {
            out.push(b'0');
        }
    } else if 0 < n && n <= 21 {
        out.extend_from_slice(&byte_digits[..n as usize]);
        out.push(b'.');
        out.extend_from_slice(&byte_digits[n as usize..]);
    } else if -6 < n && n <= 0 {
        out.extend_from_slice(b"0.");
        for _ in 0..(-n) {
            out.push(b'0');
        }
        out.extend_from_slice(byte_digits);
    } else {
        out.push(byte_digits[0]);
        if k > 1 {
            out.push(b'.');
            out.extend_from_slice(&byte_digits[1..]);
        }
        out.push(b'e');
        let adjusted = n - 1;
        if adjusted >= 0 {
            out.push(b'+');
        }
        out.extend_from_slice(adjusted.to_string().as_bytes());
    }
    Ok(())
}

/// JCS of exactly the frozen signed field set, copying only fields that are
/// present.
///
/// `policy` is the policy/1 additive field: authorization material must be
/// signature-covered, or an on-path party could rewrite role/lease/epoch/
/// topic_scope after the sender signed it. Envelopes without `policy`
/// canonicalize unchanged, so frozen mf/0 vectors keep verifying.
pub fn canonical_signed_set(envelope: &Map<String, Value>) -> Result<Vec<u8>> {
    const SIGNED_FIELDS: [&str; 16] = [
        "v",
        "id",
        "issued_at",
        "expires_at",
        "from",
        "to",
        "topic",
        "body",
        "body_type",
        "reply_to",
        "expect",
        "seq",
        "nonce",
        "headers",
        "ext",
        "policy",
    ];
    let mut signed = Map::new();
    for field in SIGNED_FIELDS {
        if let Some(value) = envelope.get(field) {
            signed.insert(field.to_string(), value.clone());
        }
    }
    jcs(&Value::Object(signed))
}

// ---------------------------------------------------------------------------
// Timestamps (UTC, millisecond precision)
// ---------------------------------------------------------------------------

pub fn now_ms() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(duration) => duration.as_millis() as i64,
        Err(err) => -(err.duration().as_millis() as i64),
    }
}

pub fn format_timestamp(ms: i64) -> String {
    let total_seconds = ms.div_euclid(1000);
    let millis = ms.rem_euclid(1000);
    let days = total_seconds.div_euclid(86_400);
    let seconds_of_day = total_seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = seconds_of_day / 3600;
    let minute = (seconds_of_day % 3600) / 60;
    let second = seconds_of_day % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

pub fn parse_timestamp(text: &str) -> Option<i64> {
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
    let number = |start: usize, end: usize| -> Option<i64> {
        let slice = &text[start..end];
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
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
    let millis = number(20, 23)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
        || millis > 999
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let (check_year, check_month, check_day) = civil_from_days(days);
    if (check_year, check_month, check_day) != (year, month, day) {
        return None;
    }
    Some((((days * 24 + hour) * 60 + minute) * 60 + second) * 1000 + millis)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = year - i64::from(month <= 2);
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let day_of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let days = days + 719_468;
    let era = if days >= 0 { days } else { days - 146_096 } / 146_097;
    let day_of_era = days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096)
            / 365;
    let year = year_of_era + era * 400;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month, day)
}

// ---------------------------------------------------------------------------
// UUIDv7, base64url and fingerprints
// ---------------------------------------------------------------------------

pub fn new_uuidv7(now: i64) -> String {
    let mut bytes = [0u8; 16];
    let _ = getrandom::getrandom(&mut bytes);
    let millis = now as u64;
    bytes[0] = (millis >> 40) as u8;
    bytes[1] = (millis >> 32) as u8;
    bytes[2] = (millis >> 24) as u8;
    bytes[3] = (millis >> 16) as u8;
    bytes[4] = (millis >> 8) as u8;
    bytes[5] = millis as u8;
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

pub fn is_uuidv7(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 36
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return false;
    }
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            continue;
        }
        if !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase() {
            return false;
        }
    }
    bytes[14] == b'7' && matches!(bytes[19], b'8' | b'9' | b'a' | b'b')
}

pub fn is_realm(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 3 || bytes.len() > 32 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

pub fn is_b64url(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub fn b64url_decode(text: &str, expected: Option<usize>, label: &str) -> Result<Vec<u8>> {
    if !is_b64url(text) {
        return Err(Error::proto(format!("{label} must be unpadded base64url")));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| Error::proto(format!("{label} is not valid base64url")))?;
    if let Some(expected) = expected {
        if bytes.len() != expected {
            return Err(Error::proto(format!(
                "{label} must decode to {expected} bytes, got {}",
                bytes.len()
            )));
        }
    }
    Ok(bytes)
}

pub fn fingerprint_of(public_key: &[u8]) -> String {
    let sum = Sha256::digest(public_key);
    let mut out = String::from("SHA256:");
    for byte in sum {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

#[allow(dead_code)]
pub fn is_fingerprint(text: &str) -> bool {
    text.len() == 71
        && text.starts_with("SHA256:")
        && text[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn is_nonce(text: &str) -> bool {
    text.len() == 22 && is_b64url(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jcs_of(value: Value) -> String {
        String::from_utf8(jcs(&value).expect("jcs")).expect("utf8")
    }

    #[test]
    fn jcs_float_formatting_matches_ecmascript() {
        let cases = [
            (1e-7, "1e-7"),
            (1e30, "1e+30"),
            (333333333.33333329, "333333333.3333333"),
            (-0.0, "0"),
            (4.5, "4.5"),
            (1e-27, "1e-27"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1e-6, "0.000001"),
            (2.5e-8, "2.5e-8"),
        ];
        for (number, expected) in cases {
            assert_eq!(
                jcs_of(Value::from(number)),
                expected,
                "number {number:?}"
            );
        }
    }

    #[test]
    fn jcs_sorts_keys_and_escapes_like_node() {
        let value = serde_json::json!({
            "z": "héllo\n\"x\"",
            "a": {"b": true, "a": null},
            "n": 42,
        });
        assert_eq!(
            jcs_of(value),
            r#"{"a":{"a":null,"b":true},"n":42,"z":"héllo\n\"x\""}"#
        );
    }

    #[test]
    fn strict_parser_rejects_duplicate_keys_and_bad_surrogates() {
        assert!(strict_validate(br#"{"a":1,"a":2}"#).is_err());
        assert!(strict_validate(br#"{"a":1,"\u0061":2}"#).is_err());
        assert!(strict_validate(br#"{"a":"\ud800"}"#).is_err());
        assert!(strict_validate(br#"{"a":"\udc00"}"#).is_err());
        assert!(strict_validate(br#"{"a":"\ud83d\ude00"}"#).is_ok());
        assert!(strict_validate(b"\xef\xbb\xbf{}").is_err());
        assert!(strict_validate(br#"{"a":1e400}"#).is_err());
        assert!(strict_validate(br#"{"a":1} trailing"#).is_err());
    }

    #[test]
    fn strict_parser_enforces_depth_32() {
        let mut deep = String::new();
        for _ in 0..32 {
            deep.push('[');
        }
        for _ in 0..32 {
            deep.push(']');
        }
        assert!(strict_validate(deep.as_bytes()).is_ok());
        let mut deeper = String::from("[");
        deeper.push_str(&deep);
        deeper.push(']');
        assert!(strict_validate(deeper.as_bytes()).is_err());
    }

    #[test]
    fn timestamps_round_trip_and_validate() {
        let value = parse_timestamp("2026-12-11T04:00:00.000Z").expect("parse");
        assert_eq!(format_timestamp(value), "2026-12-11T04:00:00.000Z");
        assert!(parse_timestamp("2026-12-11T04:00:00Z").is_none());
        assert!(parse_timestamp("2026-02-30T04:00:00.000Z").is_none());
        assert!(parse_timestamp("2026-12-11T24:00:00.000Z").is_none());
        assert_eq!(
            format_timestamp(0),
            "1970-01-01T00:00:00.000Z"
        );
    }

    #[test]
    fn uuidv7_shape_and_version() {
        let id = new_uuidv7(now_ms());
        assert!(is_uuidv7(&id), "{id}");
        assert!(!is_uuidv7("0193f1a2-7c4d-4e8f-9a01-2b3c4d5e6f70"));
        assert!(!is_uuidv7("0193F1A2-7C4D-7E8F-9A01-2B3C4D5E6F70"));
    }

    #[test]
    fn fingerprint_shape() {
        let fingerprint = fingerprint_of(&[7u8; 32]);
        assert!(is_fingerprint(&fingerprint), "{fingerprint}");
        assert!(!is_fingerprint(&fingerprint.to_uppercase()));
    }

    #[test]
    fn signed_set_covers_policy_and_only_present_fields() {
        use serde_json::json;
        let mut base = Map::new();
        base.insert("v".to_string(), json!(0));
        base.insert("id".to_string(), json!("0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70"));
        base.insert(
            "policy".to_string(),
            json!({"v": 1, "role": "main", "lease_id": "lease-0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70", "role_epoch": 1, "registry_epoch": 1}),
        );
        base.insert("sig".to_string(), json!({"value": "ignored"}));
        let canonical = String::from_utf8(canonical_signed_set(&base).unwrap()).unwrap();
        assert!(canonical.contains("\"policy\""));
        assert!(!canonical.contains("\"sig\""));

        // Without policy the canonical bytes are byte-identical to the frozen
        // v0 set, so pre-policy envelopes still verify.
        base.remove("policy");
        let canonical = String::from_utf8(canonical_signed_set(&base).unwrap()).unwrap();
        assert!(!canonical.contains("\"policy\""));
        assert_eq!(canonical, r#"{"id":"0193f1a2-7c4d-7e8f-9a01-2b3c4d5e6f70","v":0}"#);
    }
}
