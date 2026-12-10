//! Prometheus-compatible duration parsing (`ms`, `s`, `m`, `h`, `d`, `w`, `y`).

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use thiserror::Error;

const MS_PER_SECOND: u64 = 1_000;
const MS_PER_MINUTE: u64 = 60 * MS_PER_SECOND;
const MS_PER_HOUR: u64 = 60 * MS_PER_MINUTE;
const MS_PER_DAY: u64 = 24 * MS_PER_HOUR;
const MS_PER_WEEK: u64 = 7 * MS_PER_DAY;
const MS_PER_YEAR: u64 = 365 * MS_PER_DAY;

/// Error returned when parsing a Prometheus duration string fails.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DurationError {
    #[error("duration string must not be empty")]
    Empty,
    #[error("invalid duration '{input}': {reason}")]
    Invalid { input: String, reason: &'static str },
    #[error("duration '{input}' overflows u64 milliseconds")]
    Overflow { input: String },
}

/// Non-negative duration parsed from Prometheus syntax (e.g. `0s`, `500ms`, `15s`, `5m30s`, `9d`, `1y`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct PromDuration {
    millis: u64,
}

impl PromDuration {
    /// Construct a duration from milliseconds.
    pub const fn from_millis(millis: u64) -> Self {
        Self { millis }
    }

    /// Construct a duration from whole seconds.
    pub const fn from_secs(secs: u64) -> Self {
        Self { millis: secs * MS_PER_SECOND }
    }

    /// Return the total milliseconds.
    pub const fn as_millis(self) -> u64 {
        self.millis
    }

    /// Return the total milliseconds as signed `i64` (saturating at `i64::MAX`).
    pub const fn as_millis_i64(self) -> i64 {
        if self.millis > i64::MAX as u64 { i64::MAX } else { self.millis as i64 }
    }

    /// Convert to [`std::time::Duration`].
    pub const fn as_std(self) -> Duration {
        Duration::from_millis(self.millis)
    }

    /// Return true when the duration is zero.
    pub const fn is_zero(self) -> bool {
        self.millis == 0
    }
}

impl FromStr for PromDuration {
    type Err = DurationError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let s = input.trim();
        if s.is_empty() {
            return Err(DurationError::Empty);
        }

        let bytes = s.as_bytes();
        let mut idx = 0usize;
        let mut total_ms: u64 = 0;

        while idx < bytes.len() {
            let num_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == num_start {
                return Err(DurationError::Invalid { input: input.to_owned(), reason: "expected leading digits before unit" });
            }
            let value: u64 = s[num_start..idx].parse().map_err(|_| DurationError::Overflow { input: input.to_owned() })?;

            let unit_start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_alphabetic() {
                idx += 1;
            }
            let unit = &s[unit_start..idx];
            let multiplier = match unit {
                "ms" => 1,
                "s" => MS_PER_SECOND,
                "m" => MS_PER_MINUTE,
                "h" => MS_PER_HOUR,
                "d" => MS_PER_DAY,
                "w" => MS_PER_WEEK,
                "y" => MS_PER_YEAR,
                "" => {
                    return Err(DurationError::Invalid { input: input.to_owned(), reason: "missing duration unit (expected ms, s, m, h, d, w, or y)" });
                }
                _ => {
                    return Err(DurationError::Invalid { input: input.to_owned(), reason: "unknown duration unit (expected ms, s, m, h, d, w, or y)" });
                }
            };

            let part = value.checked_mul(multiplier).ok_or_else(|| DurationError::Overflow { input: input.to_owned() })?;
            total_ms = total_ms.checked_add(part).ok_or_else(|| DurationError::Overflow { input: input.to_owned() })?;
        }

        Ok(Self { millis: total_ms })
    }
}

impl fmt::Display for PromDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.millis == 0 {
            return f.write_str("0s");
        }
        let mut rem = self.millis;
        let units = [(MS_PER_YEAR, "y"), (MS_PER_WEEK, "w"), (MS_PER_DAY, "d"), (MS_PER_HOUR, "h"), (MS_PER_MINUTE, "m"), (MS_PER_SECOND, "s"), (1, "ms")];
        for (div, suffix) in units {
            if rem >= div {
                let qty = rem / div;
                rem %= div;
                write!(f, "{qty}{suffix}")?;
            }
        }
        Ok(())
    }
}

impl Serialize for PromDuration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PromDuration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        s.parse().map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_prometheus_durations() {
        assert_eq!("0s".parse::<PromDuration>().unwrap().as_millis(), 0);
        assert_eq!("500ms".parse::<PromDuration>().unwrap().as_millis(), 500);
        assert_eq!("15s".parse::<PromDuration>().unwrap().as_millis(), 15_000);
        assert_eq!("5m30s".parse::<PromDuration>().unwrap().as_millis(), 330_000);
        assert_eq!("9d".parse::<PromDuration>().unwrap().as_millis(), 9 * 86_400_000);
        assert_eq!("2w".parse::<PromDuration>().unwrap().as_millis(), 14 * 86_400_000);
        assert_eq!("1y".parse::<PromDuration>().unwrap().as_millis(), 365 * 86_400_000);
    }

    #[test]
    fn formats_and_roundtrips() {
        for raw in ["0s", "500ms", "15s", "5m30s", "24h", "9d", "1y"] {
            let parsed: PromDuration = raw.parse().unwrap();
            let rendered = parsed.to_string();
            assert_eq!(rendered.parse::<PromDuration>().unwrap(), parsed);
        }
    }

    #[test]
    fn rejects_invalid_durations() {
        assert!("".parse::<PromDuration>().is_err());
        assert!("10".parse::<PromDuration>().is_err());
        assert!("-5s".parse::<PromDuration>().is_err());
        assert!("10x".parse::<PromDuration>().is_err());
        assert!("999999999999y".parse::<PromDuration>().is_err());
    }
}
