//! Prometheus label matchers with compiled regex caching and exact contradiction checks.

use std::fmt;

use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Error returned when validating or compiling a [`LabelMatcher`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum MatcherError {
    #[error("label name must not be empty")]
    EmptyLabelName,
    #[error("invalid regex '{pattern}' for label '{label}': {reason}")]
    InvalidRegex { label: String, pattern: String, reason: String },
}

/// Prometheus label matching operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchOp {
    /// Exact equality (`=`).
    Eq,
    /// Exact inequality (`!=`).
    Neq,
    /// Full-string regex match (`=~`).
    Re,
    /// Full-string negative regex match (`!~`).
    Nre,
}

impl MatchOp {
    /// Return the PromQL operator token.
    pub const fn as_promql(self) -> &'static str {
        match self {
            Self::Eq => "=",
            Self::Neq => "!=",
            Self::Re => "=~",
            Self::Nre => "!~",
        }
    }

    /// Return the canonical numeric rank used for deterministic sorting.
    pub const fn sort_rank(self) -> u8 {
        match self {
            Self::Eq => 0,
            Self::Neq => 1,
            Self::Re => 2,
            Self::Nre => 3,
        }
    }
}

impl fmt::Display for MatchOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_promql())
    }
}

/// A single Prometheus label matcher (`name op value`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LabelMatcher {
    pub name: String,
    pub op: MatchOp,
    pub value: String,
}

impl LabelMatcher {
    /// Create a validated matcher.
    pub fn new(name: impl Into<String>, op: MatchOp, value: impl Into<String>) -> Result<Self, MatcherError> {
        let m = Self { name: name.into(), op, value: value.into() };
        m.validate()?;
        Ok(m)
    }

    /// Shorthand exact equality matcher (`label="value"`).
    pub fn eq(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self { name: name.into(), op: MatchOp::Eq, value: value.into() }
    }

    /// Shorthand exact inequality matcher (`label!="value"`).
    pub fn neq(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self { name: name.into(), op: MatchOp::Neq, value: value.into() }
    }

    /// Shorthand regex matcher (`label=~"pattern"`).
    pub fn re(name: impl Into<String>, pattern: impl Into<String>) -> Self {
        Self { name: name.into(), op: MatchOp::Re, value: pattern.into() }
    }

    /// Shorthand negative regex matcher (`label!~"pattern"`).
    pub fn nre(name: impl Into<String>, pattern: impl Into<String>) -> Self {
        Self { name: name.into(), op: MatchOp::Nre, value: pattern.into() }
    }

    /// Parse TOML policy shorthand (`"prod"`, `"=prod"`, `"!=prod"`, `"=~a|b"`, `"!~a|b"`).
    pub fn parse_shorthand(name: impl Into<String>, expr: &str) -> Result<Self, MatcherError> {
        let name = name.into();
        let (op, value) = if let Some(rest) = expr.strip_prefix("=~") {
            (MatchOp::Re, rest)
        } else if let Some(rest) = expr.strip_prefix("!~") {
            (MatchOp::Nre, rest)
        } else if let Some(rest) = expr.strip_prefix("!=") {
            (MatchOp::Neq, rest)
        } else if let Some(rest) = expr.strip_prefix('=') {
            (MatchOp::Eq, rest)
        } else {
            (MatchOp::Eq, expr)
        };
        Self::new(name, op, value)
    }

    /// Validate label name and compile regex if needed.
    pub fn validate(&self) -> Result<(), MatcherError> {
        if self.name.is_empty() {
            return Err(MatcherError::EmptyLabelName);
        }
        if matches!(self.op, MatchOp::Re | MatchOp::Nre) {
            compile_anchored_regex(&self.name, &self.value)?;
        }
        Ok(())
    }

    /// Compile this matcher for repeated evaluation.
    pub fn compile(&self) -> Result<CompiledMatcher, MatcherError> {
        if self.name.is_empty() {
            return Err(MatcherError::EmptyLabelName);
        }
        let regex = match self.op {
            MatchOp::Re | MatchOp::Nre => Some(compile_anchored_regex(&self.name, &self.value)?),
            MatchOp::Eq | MatchOp::Neq => None,
        };
        Ok(CompiledMatcher { matcher: self.clone(), regex })
    }

    /// Format as a PromQL label matcher snippet (e.g. `env="prod"`).
    pub fn to_promql(&self) -> String {
        let escaped_value = escape_promql_string(&self.value);
        if is_simple_label_name(&self.name) {
            format!("{}{}\"{}\"", self.name, self.op.as_promql(), escaped_value)
        } else {
            format!("\"{}\"{}\"{}\"", escape_promql_string(&self.name), self.op.as_promql(), escaped_value)
        }
    }
}

impl fmt::Display for LabelMatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_promql())
    }
}

/// A validated [`LabelMatcher`] with precompiled anchored regex.
#[derive(Debug, Clone)]
pub struct CompiledMatcher {
    matcher: LabelMatcher,
    regex: Option<Regex>,
}

impl CompiledMatcher {
    /// Access the underlying [`LabelMatcher`].
    pub fn matcher(&self) -> &LabelMatcher {
        &self.matcher
    }

    /// Evaluate whether `val` satisfies this matcher (missing labels pass `""`).
    pub fn matches(&self, val: &str) -> bool {
        match self.matcher.op {
            MatchOp::Eq => val == self.matcher.value,
            MatchOp::Neq => val != self.matcher.value,
            MatchOp::Re => self.regex.as_ref().is_some_and(|re| re.is_match(val)),
            MatchOp::Nre => self.regex.as_ref().is_none_or(|re| !re.is_match(val)),
        }
    }

    /// Conservative exact contradiction test between two matchers on the same label.
    ///
    /// Returns `true` only when no possible label value can simultaneously satisfy
    /// both `self` and `other`. Never produces a false positive.
    pub fn contradicts(&self, other: &Self) -> bool {
        if self.matcher.name != other.matcher.name {
            return false;
        }
        match (self.matcher.op, other.matcher.op) {
            (MatchOp::Eq, _) => !other.matches(&self.matcher.value),
            (_, MatchOp::Eq) => !self.matches(&other.matcher.value),
            (MatchOp::Re, MatchOp::Nre) | (MatchOp::Nre, MatchOp::Re) => self.matcher.value == other.matcher.value,
            _ => false,
        }
    }
}

/// Compile a Prometheus-anchored full-string regex (`\A(?:<pattern>)\z`).
pub fn compile_anchored_regex(label: &str, pattern: &str) -> Result<Regex, MatcherError> {
    let anchored = format!(r"\A(?:{pattern})\z");
    Regex::new(&anchored).map_err(|err| MatcherError::InvalidRegex { label: label.to_owned(), pattern: pattern.to_owned(), reason: err.to_string() })
}

fn is_simple_label_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn escape_promql_string(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str(r"\\"),
            '"' => out.push_str(r#"\""#),
            '\n' => out.push_str(r"\n"),
            '\t' => out.push_str(r"\t"),
            '\r' => out.push_str(r"\r"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_shorthand_operators() {
        assert_eq!(LabelMatcher::parse_shorthand("env", "prod").unwrap(), LabelMatcher::eq("env", "prod"));
        assert_eq!(LabelMatcher::parse_shorthand("env", "=prod").unwrap(), LabelMatcher::eq("env", "prod"));
        assert_eq!(LabelMatcher::parse_shorthand("env", "!=dev").unwrap(), LabelMatcher::neq("env", "dev"));
        assert_eq!(LabelMatcher::parse_shorthand("app", "=~a|b").unwrap(), LabelMatcher::re("app", "a|b"));
        assert_eq!(LabelMatcher::parse_shorthand("app", "!~tmp.*").unwrap(), LabelMatcher::nre("app", "tmp.*"));
    }

    #[test]
    fn enforces_anchored_prometheus_regex_semantics() {
        let m = LabelMatcher::re("env", "prod").compile().unwrap();
        assert!(m.matches("prod"));
        assert!(!m.matches("preprod"));
        assert!(!m.matches("prod-eu"));
    }

    #[test]
    fn detects_exact_contradictions() {
        let eq_prod = LabelMatcher::eq("env", "prod").compile().unwrap();
        let eq_dev = LabelMatcher::eq("env", "dev").compile().unwrap();
        let neq_prod = LabelMatcher::neq("env", "prod").compile().unwrap();
        let re_dev = LabelMatcher::re("env", "dev|stage").compile().unwrap();
        let nre_prod = LabelMatcher::nre("env", "prod.*").compile().unwrap();

        assert!(eq_prod.contradicts(&eq_dev));
        assert!(eq_prod.contradicts(&neq_prod));
        assert!(eq_prod.contradicts(&re_dev));
        assert!(eq_prod.contradicts(&nre_prod));
        assert!(!eq_prod.contradicts(&LabelMatcher::neq("env", "dev").compile().unwrap()));
    }

    #[test]
    fn formats_promql_with_escaping() {
        let m = LabelMatcher::eq("msg", "a\"b\\c");
        assert_eq!(m.to_promql(), r#"msg="a\"b\\c""#);
        let utf8 = LabelMatcher::eq("dc.area", "prod");
        assert_eq!(utf8.to_promql(), r#""dc.area"="prod""#);
    }
}
