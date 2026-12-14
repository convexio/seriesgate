//! Pure query-tier route classification.

use crate::{DnfPolicy, MatchOp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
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

/// Extract deterministic tenant values from a caller's DNF policy for `tenant_regexes` routing.
pub fn extract_policy_tenants(dnf: &DnfPolicy) -> Vec<String> {
    let mut tenants = BTreeSet::new();
    for clause in dnf.clauses() {
        for m in clause.matchers() {
            if matches!(m.name.as_str(), "tenant_id" | "tenant") {
                match m.op {
                    MatchOp::Eq => {
                        tenants.insert(m.value.clone());
                    }
                    MatchOp::Re => {
                        for part in m.value.split('|') {
                            if !part.is_empty() {
                                tenants.insert(part.to_owned());
                            }
                        }
                    }
                    MatchOp::Neq | MatchOp::Nre => {}
                }
            }
        }
    }
    tenants.into_iter().collect()
}

/// First predicate that rejects this request, in dispatch order.
pub fn route_mismatch(rule: &RouteRule, ctx: &QueryContext) -> Option<&'static str> {
    let age_ms = ctx.effective_age_ms();
    let span_ms = ctx.effective_span_ms();
    let pred = &rule.when;

    if let Some(expected_caller) = pred.caller
        && expected_caller != ctx.caller
    {
        return Some("caller");
    }
    if !pred.endpoints.is_empty() && !pred.endpoints.contains(&ctx.endpoint) {
        return Some("endpoints");
    }
    if let Some(max_age) = pred.max_age
        && age_ms > max_age.as_millis()
    {
        return Some("max_age");
    }
    if let Some(min_age) = pred.min_age
        && age_ms < min_age.as_millis()
    {
        return Some("min_age");
    }
    if let Some(max_span) = pred.max_span
        && span_ms > max_span.as_millis()
    {
        return Some("max_span");
    }
    if let Some(min_span) = pred.min_span
        && span_ms < min_span.as_millis()
    {
        return Some("min_span");
    }
    if !pred.tenant_regexes.is_empty() {
        let matched = !ctx.tenants.is_empty()
            && ctx.tenants.iter().all(|tenant| pred.tenant_regexes.iter().any(|pat| compile_anchored_regex("tenant", pat).is_ok_and(|re| re.is_match(tenant))));
        if !matched {
            return Some("tenant_regexes");
        }
    }
    None
}

impl crate::PoolConfig {
    /// Enumerate enforced upstream parameters after sanitizing client overrides.
    pub fn for_each_override(&self, endpoint: EndpointKind, mut set: impl FnMut(&'static str, String)) {
        let is_query_endpoint = matches!(endpoint, EndpointKind::Query | EndpointKind::QueryRange | EndpointKind::QueryExemplars);
        let is_thanos_param_endpoint = is_query_endpoint || matches!(endpoint, EndpointKind::Series | EndpointKind::Labels | EndpointKind::LabelValues);

        if is_thanos_param_endpoint {
            if let Some(res) = &self.max_source_resolution {
                set("max_source_resolution", res.clone());
            }
            if let Some(partial) = self.partial_response {
                set("partial_response", partial.to_string());
            }
            if self.enforce_dedup {
                set("dedup", "true".to_owned());
            }
        }
        if is_query_endpoint && let Some(engine) = &self.engine {
            set("engine", engine.clone());
        }
    }
}

/// Match `ctx` against `cfg.routes` in declaration order (fail-closed if none matches).
pub fn classify_route<'a>(cfg: &'a Config, ctx: &QueryContext) -> Result<&'a RouteRule, RouteError> {
    let age_ms = ctx.effective_age_ms();
    let span_ms = ctx.effective_span_ms();

    cfg.routes.iter().find(|rule| route_mismatch(rule, ctx).is_none()).ok_or(RouteError::NoMatchingRoute {
        caller: ctx.caller,
        endpoint: ctx.endpoint,
        age_ms,
        span_ms,
    })
}
