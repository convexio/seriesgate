//! `match[]` selector parsing and exact DNF cross-product rewriting for metadata endpoints
//! (`/api/v1/series`, `/api/v1/labels`, `/api/v1/label/:name/values`).

use promql_parser::parser::Expr;
use seriesgate_core::DnfPolicy;

use crate::PromqlError;
use crate::rewrite::{extract_user_matchers, format_matchers_selector};

/// Result of enforcing a [`DnfPolicy`] on Prometheus `match[]` query parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchRewrite {
    /// Rewritten `match[]` strings to forward upstream (ORed natively by Prometheus/Thanos).
    pub matchers: Vec<String>,
    /// True when no combination of `match[]` and policy clauses is satisfiable.
    pub short_circuit_empty: bool,
}

/// Parse `raw_matchers` and compute exact `raw_matchers × dnf.clauses` intersections.
///
/// Fails closed if any `match[]` selector is malformed, uses unsupported inline `or` matchers,
/// or expands beyond `max_fanout`.
pub fn enforce_match_params(raw_matchers: &[String], dnf: &DnfPolicy, max_fanout: usize) -> Result<MatchRewrite, PromqlError> {
    if dnf.is_unrestricted() {
        // Still validate user match[] syntax so malformed inputs fail cleanly.
        for raw in raw_matchers {
            parse_selector_matchers(raw)?;
        }
        return Ok(MatchRewrite { matchers: raw_matchers.to_vec(), short_circuit_empty: false });
    }

    if dnf.is_deny_all() {
        return Ok(MatchRewrite { matchers: Vec::new(), short_circuit_empty: true });
    }

    if raw_matchers.is_empty() {
        let clauses = dnf.clauses();
        if clauses.len() > max_fanout {
            return Err(PromqlError::MatchFanoutExceeded { expanded: clauses.len(), max: max_fanout });
        }
        let mut out = Vec::with_capacity(clauses.len());
        for c in clauses {
            out.push(format_matchers_selector(c.matchers())?);
        }
        return Ok(MatchRewrite { matchers: out, short_circuit_empty: false });
    }

    let mut expanded: Vec<String> = Vec::new();
    for raw in raw_matchers {
        let user_matchers = parse_selector_matchers(raw)?;
        for clause in dnf.clauses() {
            if let Some(intersected) = clause.intersect(&user_matchers)? {
                let rendered = format_matchers_selector(intersected.matchers())?;
                if !expanded.contains(&rendered) {
                    expanded.push(rendered);
                    if expanded.len() > max_fanout {
                        return Err(PromqlError::MatchFanoutExceeded { expanded: expanded.len(), max: max_fanout });
                    }
                }
            }
        }
    }

    Ok(MatchRewrite { short_circuit_empty: expanded.is_empty(), matchers: expanded })
}

fn parse_selector_matchers(raw: &str) -> Result<Vec<seriesgate_core::LabelMatcher>, PromqlError> {
    let expr = promql_parser::parser::parse(raw).map_err(PromqlError::Parse)?;
    match expr {
        Expr::VectorSelector(vs) => {
            if !vs.matchers.or_matchers.is_empty() {
                return Err(PromqlError::UnsupportedSyntax("non-standard inline 'or' label matchers inside {} are not permitted".to_owned()));
            }
            extract_user_matchers(&vs)
        }
        _ => Err(PromqlError::InvalidMatchSelector(raw.to_owned())),
    }
}
