//! Pure query-tier route classification.

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{Config, RouteRule};
use crate::matcher::compile_anchored_regex;

/// High-level caller class used for route dispatching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallerClass {
    Interactive,
    Alerting,
}

/// Prometheus / Thanos HTTP API endpoint category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    Query,
    QueryRange,
    QueryExemplars,
    Series,
    Labels,
    LabelValues,
    Metadata,
    Rules,
    Alerts,
    Admin,
}

/// Inputs describing an incoming query for route classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryContext {
    pub caller: CallerClass,
    pub endpoint: EndpointKind,
    /// Current wall-clock time in Unix milliseconds.
    pub now_ms: i64,
    /// Earliest timestamp fetched by the query (including AST range/subquery/offset/`@`).
    pub effective_min_ms: i64,
    /// Latest timestamp fetched by the query.
    pub effective_max_ms: i64,
    /// Optional target tenant identifiers inferred from the caller's policy or query.
    pub tenants: Vec<String>,
}

impl QueryContext {
    /// Age of the oldest requested sample relative to `now_ms` (clamped at 0 for future queries).
    pub fn effective_age_ms(&self) -> u64 {
        self.now_ms.saturating_sub(self.effective_min_ms).max(0) as u64
    }

    /// Total effective span in milliseconds (clamped at 0).
    pub fn effective_span_ms(&self) -> u64 {
        self.effective_max_ms.saturating_sub(self.effective_min_ms).max(0) as u64
    }
}

/// Error returned when no configured route matches an incoming query.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RouteError {
    #[error("no route rule matched caller={caller:?} endpoint={endpoint:?} age_ms={age_ms} span_ms={span_ms}")]
    NoMatchingRoute { caller: CallerClass, endpoint: EndpointKind, age_ms: u64, span_ms: u64 },
}

/// Match `ctx` against `cfg.routes` in declaration order (fail-closed if none matches).
pub fn classify_route<'a>(cfg: &'a Config, ctx: &QueryContext) -> Result<&'a RouteRule, RouteError> {
    let age_ms = ctx.effective_age_ms();
    let span_ms = ctx.effective_span_ms();

    for rule in &cfg.routes {
        let pred = &rule.when;

        if let Some(expected_caller) = pred.caller
            && expected_caller != ctx.caller
        {
            continue;
        }
        if !pred.endpoints.is_empty() && !pred.endpoints.contains(&ctx.endpoint) {
            continue;
        }
        if let Some(max_age) = pred.max_age
            && age_ms > max_age.as_millis()
        {
            continue;
        }
        if let Some(min_age) = pred.min_age
            && age_ms < min_age.as_millis()
        {
            continue;
        }
        if let Some(max_span) = pred.max_span
            && span_ms > max_span.as_millis()
        {
            continue;
        }
        if let Some(min_span) = pred.min_span
            && span_ms < min_span.as_millis()
        {
            continue;
        }
        if !pred.tenant_regexes.is_empty() {
            let matched = !ctx.tenants.is_empty()
                && ctx
                    .tenants
                    .iter()
                    .all(|tenant| pred.tenant_regexes.iter().any(|pat| compile_anchored_regex("tenant", pat).is_ok_and(|re| re.is_match(tenant))));
            if !matched {
                continue;
            }
        }
        return Ok(rule);
    }

    Err(RouteError::NoMatchingRoute { caller: ctx.caller, endpoint: ctx.endpoint, age_ms, span_ms })
}
