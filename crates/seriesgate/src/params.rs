//! Prometheus HTTP parameter extraction, timestamp parsing, and form encoding.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::Method;
use seriesgate_core::PromDuration;

/// Ordered multi-value query/form parameter bag preserving duplicate keys (e.g. `match[]`).
#[derive(Debug, Clone, Default)]
pub struct ParamMap {
    pairs: Vec<(String, String)>,
}

impl ParamMap {
    /// Extract parameters from URL query string and (on POST) `application/x-www-form-urlencoded` body.
    pub fn from_request(method: &Method, raw_query: Option<&str>, body: &[u8]) -> Self {
        let mut pairs = Vec::new();
        if let Some(q) = raw_query {
            for (k, v) in url::form_urlencoded::parse(q.as_bytes()) {
                pairs.push((k.into_owned(), v.into_owned()));
            }
        }
        if method == Method::POST && !body.is_empty() {
            for (k, v) in url::form_urlencoded::parse(body) {
                pairs.push((k.into_owned(), v.into_owned()));
            }
        }
        Self { pairs }
    }

    pub fn get_first(&self, key: &str) -> Option<&str> {
        self.pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    pub fn get_all(&self, key: &str) -> Vec<String> {
        self.pairs.iter().filter(|(k, _)| k == key).map(|(_, v)| v.clone()).collect()
    }

    pub fn set_single(&mut self, key: &str, value: String) {
        self.pairs.retain(|(k, _)| k != key);
        self.pairs.push((key.to_owned(), value));
    }

    pub fn replace_all(&mut self, key: &str, values: Vec<String>) {
        self.pairs.retain(|(k, _)| k != key);
        for v in values {
            self.pairs.push((key.to_owned(), v));
        }
    }

    pub fn remove(&mut self, key: &str) {
        self.pairs.retain(|(k, _)| k != key);
    }

    pub fn remove_matching(&mut self, mut predicate: impl FnMut(&str) -> bool) {
        self.pairs.retain(|(k, _)| !predicate(k));
    }

    pub fn to_form_encoded(&self) -> String {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &self.pairs {
            ser.append_pair(k, v);
        }
        ser.finish()
    }
}

/// Current wall-clock time in Unix milliseconds.
pub fn now_unix_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

/// Parse a Prometheus timestamp (Unix seconds float/int OR RFC 3339 string) into Unix milliseconds.
pub fn parse_prom_timestamp_ms(raw: &str) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("timestamp must not be empty".to_owned());
    }

    // Fast path: Unix seconds integer or float.
    if let Ok(secs) = trimmed.parse::<f64>()
        && secs.is_finite()
    {
        return Ok((secs * 1000.0).round() as i64);
    }

    parse_rfc3339_ms(trimmed)
}

/// Parse a Prometheus duration/step parameter (float seconds OR Prometheus duration string like `15s`, `5m`).
pub fn parse_prom_duration_ms(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("duration must not be empty".to_owned());
    }
    if let Ok(secs) = trimmed.parse::<f64>() {
        if !secs.is_finite() || secs < 0.0 {
            return Err(format!("invalid negative or non-finite duration '{trimmed}'"));
        }
        return Ok((secs * 1000.0).round() as u64);
    }
    trimmed.parse::<PromDuration>().map(|d| d.as_millis()).map_err(|err| err.to_string())
}

/// Format Unix milliseconds as a Unix seconds string suitable for Prometheus `start`/`end` params.
pub fn format_unix_secs(ms: i64) -> String {
    if ms % 1000 == 0 { format!("{}", ms / 1000) } else { format!("{:.3}", (ms as f64) / 1000.0) }
}

/// Minimal, dependency-free RFC 3339 timestamp parser returning Unix milliseconds.
///
/// Supports `YYYY-MM-DD[T|t| ]HH:MM:SS[.fff...](Z|z|+HH:MM|-HH:MM)`.
fn parse_rfc3339_ms(s: &str) -> Result<i64, String> {
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return Err(format!("invalid timestamp '{s}'"));
    }

    let year: i64 = s.get(0..4).and_then(|v| v.parse().ok()).ok_or_else(|| format!("invalid year in '{s}'"))?;
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(format!("invalid date separator in '{s}'"));
    }
    let month: u32 = s.get(5..7).and_then(|v| v.parse().ok()).ok_or_else(|| format!("invalid month in '{s}'"))?;
    let day: u32 = s.get(8..10).and_then(|v| v.parse().ok()).ok_or_else(|| format!("invalid day in '{s}'"))?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(format!("out-of-range calendar date in '{s}'"));
    }
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return Err(format!("invalid date/time separator in '{s}'"));
    }

    let hour: i64 = s.get(11..13).and_then(|v| v.parse().ok()).ok_or_else(|| format!("invalid hour in '{s}'"))?;
    if bytes[13] != b':' || bytes[16] != b':' {
        return Err(format!("invalid time separator in '{s}'"));
    }
    let minute: i64 = s.get(14..16).and_then(|v| v.parse().ok()).ok_or_else(|| format!("invalid minute in '{s}'"))?;
    let second: i64 = s.get(17..19).and_then(|v| v.parse().ok()).ok_or_else(|| format!("invalid second in '{s}'"))?;
    if !(0..=23).contains(&hour) || !(0..=59).contains(&minute) || !(0..=60).contains(&second) {
        return Err(format!("out-of-range clock time in '{s}'"));
    }

    let mut rest = &s[19..];
    let mut millis: i64 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digits_len == 0 {
            return Err(format!("empty fractional seconds in '{s}'"));
        }
        let frac = &after_dot[..digits_len];
        let mut padded = [b'0'; 3];
        for (i, b) in frac.bytes().take(3).enumerate() {
            padded[i] = b;
        }
        millis = std::str::from_utf8(&padded).ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        rest = &after_dot[digits_len..];
    }

    let tz_offset_secs: i64 = if rest.eq_ignore_ascii_case("Z") {
        0
    } else if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) && rest.as_bytes()[3] == b':' {
        let sign: i64 = if rest.starts_with('+') { 1 } else { -1 };
        let tz_h: i64 = rest[1..3].parse().map_err(|_| format!("invalid timezone hour in '{s}'"))?;
        let tz_m: i64 = rest[4..6].parse().map_err(|_| format!("invalid timezone minute in '{s}'"))?;
        if tz_h > 23 || tz_m > 59 {
            return Err(format!("out-of-range timezone offset in '{s}'"));
        }
        sign * (tz_h * 3600 + tz_m * 60)
    } else {
        return Err(format!("invalid timezone suffix in '{s}'"));
    };

    let days = days_from_civil(year, month, day);
    let total_secs = days * 86_400 + hour * 3600 + minute * 60 + second - tz_offset_secs;
    Ok(total_secs * 1000 + millis)
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_unix_and_rfc3339_timestamps() {
        assert_eq!(parse_prom_timestamp_ms("1700000000").unwrap(), 1_700_000_000_000);
        assert_eq!(parse_prom_timestamp_ms("1700000000.250").unwrap(), 1_700_000_000_250);
        assert_eq!(parse_prom_timestamp_ms("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(parse_prom_timestamp_ms("2023-11-14T22:13:20Z").unwrap(), 1_700_000_000_000);
        assert_eq!(parse_prom_timestamp_ms("2023-11-14T23:13:20.500+01:00").unwrap(), 1_700_000_000_500);
    }

    #[test]
    fn parses_step_as_seconds_or_prom_duration() {
        assert_eq!(parse_prom_duration_ms("15").unwrap(), 15_000);
        assert_eq!(parse_prom_duration_ms("0.5").unwrap(), 500);
        assert_eq!(parse_prom_duration_ms("5m").unwrap(), 300_000);
    }
}
