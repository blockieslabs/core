//! BENC — Blockies canonical encoding.
//!
//! Pure deterministic functions implementing BENC N-1..N-9: type-directed canonical data
//! forms, RFC 8785 JCS bytes and definition digests. No I/O, time or randomness.

use std::fmt;

use blockies_bts::{BtsType, Primitive};
use serde::de::{self, Deserialize, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BencError(pub String);

impl fmt::Display for BencError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BencError {}

fn fail<T>(message: impl Into<String>) -> Result<T, BencError> {
    Err(BencError(message.into()))
}

// ---------- strict JSON parsing ----------

struct NoDupValue(Value);

struct NoDupVisitor;

impl<'de> Visitor<'de> for NoDupVisitor {
    type Value = NoDupValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate keys or non-finite numbers")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(NoDupValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(NoDupValue(Value::Number(Number::from(value))))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(NoDupValue(Value::Number(Number::from(value))))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !value.is_finite() {
            return Err(E::custom("non-finite number"));
        }
        Number::from_f64(value)
            .map(|n| NoDupValue(Value::Number(n)))
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(NoDupValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(NoDupValue(Value::String(value)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoDupValue(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(NoDupValue(Value::Null))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(NoDupValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(NoDupValue(Value::Array(items)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                return Err(de::Error::custom(format!("duplicate object key {key:?}")));
            }
            let NoDupValue(value) = map.next_value()?;
            out.insert(key, value);
        }
        Ok(NoDupValue(Value::Object(out)))
    }
}

impl<'de> Deserialize<'de> for NoDupValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(NoDupVisitor)
    }
}

/// Parse JSON strictly: duplicate keys, lone surrogates and non-finite numbers are rejected.
pub fn parse_json_strict(text: &str) -> Result<Value, BencError> {
    serde_json::from_str::<NoDupValue>(text)
        .map(|value| value.0)
        .map_err(|e| BencError(format!("invalid JSON: {e}")))
}

// ---------- scalar normalisation ----------

fn format_es_number(value: f64) -> Result<String, BencError> {
    if !value.is_finite() {
        return fail("non-finite number");
    }
    if value == 0.0 {
        return Ok("0".into());
    }
    let sign = if value < 0.0 { "-" } else { "" };
    // Ryu emits the shortest round-tripping decimal, matching ECMAScript digit choice.
    let mut buffer = ryu::Buffer::new();
    let text = buffer.format_finite(value.abs());
    let (mantissa, exp) = match text.split_once('e') {
        Some((mantissa, exp_text)) => (
            mantissa,
            exp_text
                .parse::<i32>()
                .map_err(|_| BencError("invalid float exponent".into()))?,
        ),
        None => (text, 0i32),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (mantissa, ""),
    };
    let mut digits: String = format!("{whole}{fraction}");
    let mut point = whole.len() as i32 + exp;
    while digits.len() > 1 && digits.starts_with('0') {
        digits.remove(0);
        point -= 1;
    }
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let k = digits.len() as i32;
    let n = point;
    if k <= n && n <= 21 {
        let mut out = String::from(sign);
        out.push_str(&digits);
        for _ in 0..(n - k) {
            out.push('0');
        }
        Ok(out)
    } else if 0 < n && n <= 21 {
        let (a, b) = digits.split_at(n as usize);
        Ok(format!("{sign}{a}.{b}"))
    } else if -6 < n && n <= 0 {
        let mut out = String::from(sign);
        out.push_str("0.");
        for _ in 0..(-n) {
            out.push('0');
        }
        out.push_str(&digits);
        Ok(out)
    } else {
        let exp_out = n - 1;
        let mut out = String::from(sign);
        if k == 1 {
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp_out >= 0 {
            out.push('+');
        } else {
            out.push('-');
        }
        out.push_str(&exp_out.abs().to_string());
        Ok(out)
    }
}

fn canonical_decimal(value: &Value) -> Result<String, BencError> {
    let Some(text) = value.as_str() else {
        return fail("invalid decimal string");
    };
    if text.is_empty() {
        return fail("invalid decimal string");
    }
    let (negative, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if body.is_empty() {
        return fail("invalid decimal string");
    }
    let (whole, fraction) = match body.split_once('.') {
        Some((whole, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return fail("invalid decimal string");
            }
            (whole, frac)
        }
        None => (body, ""),
    };
    if whole.is_empty() || !whole.bytes().all(|b| b.is_ascii_digit()) {
        return fail("invalid decimal string");
    }
    if whole.len() > 1 && whole.starts_with('0') {
        return fail("invalid decimal string");
    }
    let fraction = fraction.trim_end_matches('0');
    let whole = whole.trim_start_matches('0');
    let whole = if whole.is_empty() { "0" } else { whole };
    if whole == "0" && fraction.is_empty() {
        return Ok("0".into());
    }
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    out.push_str(whole);
    if !fraction.is_empty() {
        out.push('.');
        out.push_str(fraction);
    }
    Ok(out)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Result<i64, BencError> {
    if !(0..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
    {
        return fail("invalid calendar date");
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Ok(era * 146097 + doe - 719468)
}

fn civil_from_days(days: i64) -> Result<(i64, i64, i64), BencError> {
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    if !(0..=9999).contains(&year) {
        return fail("datetime out of canonical range 0000..9999");
    }
    Ok((year, month, day))
}

fn parse_fixed_digits(bytes: &[u8], start: usize, len: usize) -> Result<i64, BencError> {
    if start + len > bytes.len() {
        return fail("truncated number");
    }
    let mut value = 0i64;
    for &b in &bytes[start..start + len] {
        if !b.is_ascii_digit() {
            return fail("expected digit");
        }
        value = value * 10 + i64::from(b - b'0');
    }
    Ok(value)
}

fn parse_date_parts(text: &Value) -> Result<(i64, i64, i64), BencError> {
    let Some(s) = text.as_str() else {
        return fail("date must be a string");
    };
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return fail("invalid date");
    }
    let year = parse_fixed_digits(bytes, 0, 4)?;
    let month = parse_fixed_digits(bytes, 5, 2)?;
    let day = parse_fixed_digits(bytes, 8, 2)?;
    days_from_civil(year, month, day)?;
    Ok((year, month, day))
}

fn parse_zone(zone: &str, allow_lower_z: bool) -> Result<i64, BencError> {
    if zone == "Z" || (allow_lower_z && zone == "z") {
        return Ok(0);
    }
    let bytes = zone.as_bytes();
    if bytes.len() != 6 || (bytes[0] != b'+' && bytes[0] != b'-') || bytes[3] != b':' {
        return fail("invalid UTC offset");
    }
    let hours = parse_fixed_digits(bytes, 1, 2)?;
    let minutes = parse_fixed_digits(bytes, 4, 2)?;
    if hours > 23 || minutes > 59 {
        return fail("invalid UTC offset");
    }
    let sign = if bytes[0] == b'+' { 1 } else { -1 };
    Ok(sign * (hours * 3600 + minutes * 60))
}

fn parse_clock(bytes: &[u8], start: usize) -> Result<i64, BencError> {
    if start + 8 > bytes.len() || bytes[start + 2] != b':' || bytes[start + 5] != b':' {
        return fail("invalid clock time");
    }
    let hours = parse_fixed_digits(bytes, start, 2)?;
    let minutes = parse_fixed_digits(bytes, start + 3, 2)?;
    let seconds = parse_fixed_digits(bytes, start + 6, 2)?;
    if hours > 23 || minutes > 59 || seconds > 59 {
        return fail("invalid clock time");
    }
    Ok(hours * 3600 + minutes * 60 + seconds)
}

fn parse_time_and_zone(text: &str, allow_lower_z: bool) -> Result<(i64, String, i64), BencError> {
    let bytes = text.as_bytes();
    let seconds = parse_clock(bytes, 0)?;
    let mut index = 8;
    let fraction = if bytes.get(index) == Some(&b'.') {
        index += 1;
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if index == start {
            return fail("invalid fractional seconds");
        }
        text[start..index].to_owned()
    } else {
        String::new()
    };
    if index >= bytes.len() {
        return fail("time requires a UTC offset or Z");
    }
    let zone = parse_zone(&text[index..], allow_lower_z)?;
    Ok((seconds, fraction, zone))
}

fn normalise_fraction(fraction: &str) -> String {
    let trimmed = fraction.trim_end_matches('0');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!(".{trimmed}")
    }
}

pub fn canonical_date(value: &Value) -> Result<String, BencError> {
    let (year, month, day) = parse_date_parts(value)?;
    Ok(format!("{year:04}-{month:02}-{day:02}"))
}

pub fn canonical_time(value: &Value) -> Result<String, BencError> {
    let Some(text) = value.as_str() else {
        return fail("time must be a string");
    };
    let (seconds_of_day, fraction, zone) = parse_time_and_zone(text, false)?;
    let total = (seconds_of_day - zone).rem_euclid(86400);
    let hours = total / 3600;
    let minutes = (total % 3600) / 60;
    let seconds = total % 60;
    Ok(format!(
        "{hours:02}:{minutes:02}:{seconds:02}{}Z",
        normalise_fraction(&fraction)
    ))
}

pub fn canonical_datetime(value: &Value) -> Result<String, BencError> {
    let Some(text) = value.as_str() else {
        return fail("datetime must be a string");
    };
    let bytes = text.as_bytes();
    if bytes.len() < 20 || (bytes[10] != b'T' && bytes[10] != b't') {
        return fail("invalid datetime");
    }
    let date_part = Value::String(text[..10].to_owned());
    let (year, month, day) = parse_date_parts(&date_part)?;
    let days = days_from_civil(year, month, day)?;
    let (clock, fraction, zone) = parse_time_and_zone(&text[11..], true)?;
    let epoch = days * 86400 + clock - zone;
    let out_days = epoch.div_euclid(86400);
    let seconds_of_day = epoch.rem_euclid(86400);
    let (year, month, day) = civil_from_days(out_days)?;
    let hours = seconds_of_day / 3600;
    let minutes = (seconds_of_day % 3600) / 60;
    let seconds = seconds_of_day % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hours:02}:{minutes:02}:{seconds:02}{}Z",
        normalise_fraction(&fraction)
    ))
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn b64_value(byte: u8) -> Option<u32> {
    match byte {
        b'A'..=b'Z' => Some(u32::from(byte - b'A')),
        b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64url(value: &Value) -> Result<Vec<u8>, BencError> {
    let Some(text) = value.as_str() else {
        return fail("bytes must be a base64url string");
    };
    let raw: &str = if text.contains('=') {
        let stripped = text.trim_end_matches('=');
        let padding = text.len() - stripped.len();
        if stripped.contains('=') || padding > 2 || text.len() % 4 != 0 {
            return fail("invalid base64url padding");
        }
        stripped
    } else {
        text
    };
    if raw.len() % 4 == 1 {
        return fail("invalid base64url length");
    }
    let mut out = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for byte in raw.bytes() {
        let Some(value) = b64_value(byte) else {
            return fail("invalid base64url character");
        };
        buffer = (buffer << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
            buffer &= if bits == 0 { 0 } else { (1 << bits) - 1 };
        }
    }
    Ok(out)
}

fn encode_base64url(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut buffer = 0u32;
        for &byte in chunk {
            buffer = (buffer << 8) | u32::from(byte);
        }
        let bits = chunk.len() * 8;
        buffer <<= 24 - bits;
        let chars = bits.div_ceil(6);
        for j in 0..chars {
            let index = ((buffer >> (18 - 6 * j)) & 0x3f) as usize;
            out.push(B64URL[index] as char);
        }
    }
    out
}

pub fn canonical_bytes_value(value: &Value) -> Result<String, BencError> {
    Ok(encode_base64url(&decode_base64url(value)?))
}

// ---------- JCS serialisation ----------

fn write_quoted(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in text.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{08}' => out.extend_from_slice(b"\\b"),
            '\u{0c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn utf16_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn write_unknown(value: &Value, out: &mut Vec<u8>, path: &str) -> Result<(), BencError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::String(text) => write_quoted(text, out),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                out.extend_from_slice(integer.to_string().as_bytes());
            } else if let Some(integer) = number.as_u64() {
                out.extend_from_slice(integer.to_string().as_bytes());
            } else if let Some(float) = number.as_f64() {
                out.extend_from_slice(format_es_number(float)?.as_bytes());
            } else {
                return fail(format!("{path}: invalid number"));
            }
        }
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_unknown(item, out, &format!("{path}[{i}]"))?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| utf16_cmp(a, b));
            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_quoted(key, out);
                out.push(b':');
                write_unknown(item, out, &format!("{path}.{key}"))?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn encode_unknown(value: &Value) -> Result<Vec<u8>, BencError> {
    let mut out = Vec::new();
    write_unknown(value, &mut out, "$")?;
    Ok(out)
}

fn require_integer(value: &Value, what: &str) -> Result<i64, BencError> {
    match value {
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                Ok(integer)
            } else if let Some(integer) = number.as_u64() {
                i64::try_from(integer)
                    .map_err(|_| BencError(format!("{what} outside signed 64-bit range")))
            } else {
                fail(format!("{what} must be an integer"))
            }
        }
        _ => fail(format!("{what} must be an integer")),
    }
}

fn encode_primitive(
    name: Primitive,
    value: &Value,
    out: &mut Vec<u8>,
    path: &str,
) -> Result<(), BencError> {
    match name {
        Primitive::Null => {
            if !value.is_null() {
                return fail(format!("{path}: expected null"));
            }
            out.extend_from_slice(b"null");
        }
        Primitive::Boolean => match value.as_bool() {
            Some(true) => out.extend_from_slice(b"true"),
            Some(false) => out.extend_from_slice(b"false"),
            None => return fail(format!("{path}: expected boolean")),
        },
        Primitive::Integer => {
            let integer = require_integer(value, &format!("{path} (integer)"))?;
            out.extend_from_slice(integer.to_string().as_bytes());
        }
        Primitive::Number => {
            let Value::Number(number) = value else {
                return fail(format!("{path}: expected number"));
            };
            let as_float = if let Some(integer) = number.as_i64() {
                integer as f64
            } else if let Some(integer) = number.as_u64() {
                integer as f64
            } else if let Some(float) = number.as_f64() {
                float
            } else {
                return fail(format!("{path}: invalid number"));
            };
            if !as_float.is_finite() {
                return fail(format!("{path}: non-finite number"));
            }
            out.extend_from_slice(format_es_number(as_float)?.as_bytes());
        }
        Primitive::Decimal => {
            let decimal =
                canonical_decimal(value).map_err(|e| BencError(format!("{path}: {e}")))?;
            write_quoted(&decimal, out);
        }
        Primitive::String => {
            let Some(text) = value.as_str() else {
                return fail(format!("{path}: expected string"));
            };
            write_quoted(text, out);
        }
        Primitive::Bytes => {
            let encoded =
                canonical_bytes_value(value).map_err(|e| BencError(format!("{path}: {e}")))?;
            write_quoted(&encoded, out);
        }
        Primitive::Date => {
            let date = canonical_date(value).map_err(|e| BencError(format!("{path}: {e}")))?;
            write_quoted(&date, out);
        }
        Primitive::Time => {
            let time = canonical_time(value).map_err(|e| BencError(format!("{path}: {e}")))?;
            write_quoted(&time, out);
        }
        Primitive::Datetime => {
            let datetime =
                canonical_datetime(value).map_err(|e| BencError(format!("{path}: {e}")))?;
            write_quoted(&datetime, out);
        }
        Primitive::Duration => {
            let duration = require_integer(value, &format!("{path} (duration)"))?;
            out.extend_from_slice(duration.to_string().as_bytes());
        }
    }
    Ok(())
}

fn encode_typed(
    ty: &BtsType,
    value: &Value,
    out: &mut Vec<u8>,
    path: &str,
) -> Result<(), BencError> {
    match ty {
        BtsType::Unknown => write_unknown(value, out, path)?,
        BtsType::Primitive { name } => encode_primitive(*name, value, out, path)?,
        BtsType::Literal { value: literal } => {
            let literal_bytes = encode_unknown(literal)?;
            let value_bytes = encode_unknown(value)?;
            if value_bytes != literal_bytes {
                return fail(format!("{path}: value does not match literal"));
            }
            out.extend_from_slice(&value_bytes);
        }
        BtsType::Enum { values } => {
            let Some(text) = value.as_str() else {
                return fail(format!("{path}: value not in enum"));
            };
            if !values.iter().any(|candidate| candidate == text) {
                return fail(format!("{path}: value not in enum"));
            }
            write_quoted(text, out);
        }
        BtsType::Array { items } => {
            let Some(array) = value.as_array() else {
                return fail(format!("{path}: expected array"));
            };
            out.push(b'[');
            for (i, item) in array.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode_typed(items, item, out, &format!("{path}[{i}]"))?;
            }
            out.push(b']');
        }
        BtsType::Tuple { items } => {
            let Some(array) = value.as_array() else {
                return fail(format!("{path}: tuple length mismatch"));
            };
            if array.len() != items.len() {
                return fail(format!("{path}: tuple length mismatch"));
            }
            out.push(b'[');
            for (i, (item_type, item)) in items.iter().zip(array.iter()).enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode_typed(item_type, item, out, &format!("{path}[{i}]"))?;
            }
            out.push(b']');
        }
        BtsType::Record {
            properties,
            additional_properties,
        } => {
            let Some(object) = value.as_object() else {
                return fail(format!("{path}: expected record"));
            };
            if !additional_properties {
                for key in object.keys() {
                    if !properties.contains_key(key) {
                        return fail(format!("{path}: undeclared record property {key:?}"));
                    }
                }
            }
            let mut entries: Vec<(&String, &Value)> = object.iter().collect();
            entries.sort_by(|(a, _), (b, _)| utf16_cmp(a, b));
            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_quoted(key, out);
                out.push(b':');
                let prop_type = properties.get(key);
                match prop_type {
                    Some(prop_type) => {
                        encode_typed(prop_type, item, out, &format!("{path}.{key}"))?
                    }
                    None => write_unknown(item, out, &format!("{path}.{key}"))?,
                }
            }
            out.push(b'}');
        }
        BtsType::Map { values } => {
            let Some(object) = value.as_object() else {
                return fail(format!("{path}: expected map"));
            };
            let mut entries: Vec<(&String, &Value)> = object.iter().collect();
            entries.sort_by(|(a, _), (b, _)| utf16_cmp(a, b));
            out.push(b'{');
            for (i, (key, item)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_quoted(key, out);
                out.push(b':');
                encode_typed(values, item, out, &format!("{path}.{key}"))?;
            }
            out.push(b'}');
        }
        BtsType::Union { variants } => {
            let Some(object) = value.as_object() else {
                return fail(format!("{path}: union value must be {{variant, value}}"));
            };
            if object.len() != 2 || !object.contains_key("variant") || !object.contains_key("value")
            {
                return fail(format!("{path}: union value must be {{variant, value}}"));
            }
            let index =
                require_integer(object.get("variant").unwrap(), &format!("{path}.variant"))?;
            let index = usize::try_from(index)
                .ok()
                .filter(|idx| *idx < variants.len())
                .ok_or_else(|| BencError(format!("{path}: union variant index out of range")))?;
            out.extend_from_slice(br#"{"value":"#);
            encode_typed(
                &variants[index],
                object.get("value").unwrap(),
                out,
                &format!("{path}.value"),
            )?;
            out.extend_from_slice(format!(r#","variant":{index}}}"#).as_bytes());
        }
    }
    Ok(())
}

/// Canonical UTF-8 bytes of a typed BTS value (BENC N-1..N-6).
pub fn canonical_bytes(ty: &BtsType, value: &Value) -> Result<Vec<u8>, BencError> {
    let mut out = Vec::new();
    encode_typed(ty, value, &mut out, "$")?;
    Ok(out)
}

pub fn canonical_text(ty: &BtsType, value: &Value) -> Result<String, BencError> {
    let bytes = canonical_bytes(ty, value)?;
    String::from_utf8(bytes).map_err(|e| BencError(format!("canonical bytes are not UTF-8: {e}")))
}

/// BENC definition digest: SHA-256 over canonical JSON with own top-level `digest` omitted.
pub fn definition_digest(definition: &Value) -> Result<String, BencError> {
    let Some(object) = definition.as_object() else {
        return fail("definition must be an object");
    };
    let mut body = Map::new();
    for (key, value) in object {
        if key != "digest" {
            body.insert(key.clone(), value.clone());
        }
    }
    let preimage = encode_unknown(&Value::Object(body))?;
    let digest = Sha256::digest(&preimage);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(format!("sha256:{hex}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn es_number_formatting() {
        assert_eq!(format_es_number(1e21).unwrap(), "1e+21");
        assert_eq!(format_es_number(1e-7).unwrap(), "1e-7");
        assert_eq!(format_es_number(1e-6).unwrap(), "0.000001");
        assert_eq!(format_es_number(1e20).unwrap(), "100000000000000000000");
        assert_eq!(format_es_number(-0.0).unwrap(), "0");
    }

    #[test]
    fn decimals_normalise() {
        let value = Value::String("12.50".into());
        assert_eq!(canonical_decimal(&value).unwrap(), "12.5");
        let value = Value::String("-0.00".into());
        assert_eq!(canonical_decimal(&value).unwrap(), "0");
    }

    #[test]
    fn strict_parser_rejects_duplicate_keys() {
        assert!(parse_json_strict(r#"{"a":1,"a":2}"#).is_err());
    }
}
