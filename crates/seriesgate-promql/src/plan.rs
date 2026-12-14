//! Network-free planning shared by the proxy and offline configuration reviewers.
use crate::{EffectiveWindow, EnforceOptions, PromqlError, analyze_promql, enforce_promql};
use serde::Serialize;
use seriesgate_core::{CallerClass, Config, EndpointKind, QueryContext, ResolvedAccess, RouteError, RouteRule, classify_route, extract_policy_tenants};
use thiserror::Error;

/// Parsed endpoint parameters. For an instant query, end is the evaluation time.
#[derive(Debug, Clone, Copy)]
pub struct QueryInput {
    pub caller: CallerClass,
    pub endpoint: EndpointKind,
    pub now_ms: i64,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub step_ms: Option<u64>,
    pub lookback_ms: Option<i64>,
}

#[derive(Debug, Error)]
pub enum PlanError {
    #[error("{0}")]
    BadData(String),
    #[error("{0}")]
    Limit(String),
    #[error(transparent)]
    Enforcement(PromqlError),
}

#[derive(Debug)]
pub struct QueryPlan<'a> {
    pub context: QueryContext,
    pub window: EffectiveWindow,
    pub rewritten_query: Option<String>,
    pub dispatch: Dispatch<'a>,
}

/// Only Single and Split permit an upstream request.
#[derive(Debug)]
pub enum Dispatch<'a> {
    Rejected(PromqlError),
    Empty,
    Single(&'a RouteRule),
    Split(SplitPlan),
    NoRoute(RouteError),
}

/// Plan a request after authentication and access resolution, with an explicit clock.
pub fn plan_query<'a>(cfg: &'a Config, access: &ResolvedAccess, query: &str, input: QueryInput) -> Result<QueryPlan<'a>, PlanError> {
    let QueryInput { caller, endpoint, now_ms, start_ms, end_ms, step_ms, lookback_ms } = input;
    let end = end_ms.unwrap_or(now_ms);
    let lookback = lookback_ms.unwrap_or(300_000);
    if lookback < 0 {
        return Err(PlanError::BadData("invalid lookback_delta".into()));
    }
    let start = match endpoint {
        EndpointKind::Query => end,
        EndpointKind::QueryExemplars => start_ms.unwrap_or_else(|| end.saturating_sub(cfg.guardrails.default_metadata_lookback.as_millis() as i64)),
        EndpointKind::QueryRange => {
            let start = start_ms.ok_or_else(|| PlanError::BadData("missing required 'start' parameter".into()))?;
            let end = end_ms.ok_or_else(|| PlanError::BadData("missing required 'end' parameter".into()))?;
            let span = end
                .checked_sub(start)
                .filter(|v| *v >= 0)
                .ok_or_else(|| PlanError::BadData("end timestamp must not be earlier than start timestamp".into()))?;
            let step = step_ms.ok_or_else(|| PlanError::BadData("missing required 'step' parameter".into()))?;
            if step == 0 {
                return Err(PlanError::BadData("step must be greater than zero".into()));
            }
            let max_points = cfg.guardrails.max_query_points;
            let points = span as u64 / step + 1;
            if max_points > 0 && points > max_points {
                return Err(PlanError::Limit(format!("exceeded maximum resolution of {max_points} points per timeseries (requested {points})")));
            }
            start
        }
        _ => return Err(PlanError::BadData("unsupported PromQL endpoint".into())),
    };
    let window = analyze_promql(query, start, end, lookback).map_err(|e| PlanError::BadData(e.to_string()))?;
    if cfg.guardrails.reject_unbounded_metric_regex && window.has_unbounded_metric_regex {
        return Err(PlanError::Limit("unbounded __name__ regex selector rejected by guardrail".into()));
    }
    let opts = EnforceOptions { allow_or_rewrite: cfg.guardrails.allow_or_rewrite, max_or_clauses: cfg.guardrails.max_or_clauses };
    let context = QueryContext {
        caller,
        endpoint,
        now_ms,
        effective_min_ms: window.min_time_ms,
        effective_max_ms: window.max_time_ms,
        tenants: extract_policy_tenants(&access.dnf),
    };
    let (rewritten_query, dispatch) = match enforce_promql(query, &access.dnf, opts) {
        Err(err @ PromqlError::AmbiguousMultiScope { .. }) => (None, Dispatch::Rejected(err)),
        Err(err) => return Err(PlanError::Enforcement(err)),
        Ok(result) if result.short_circuit_empty => (Some(result.query), Dispatch::Empty),
        Ok(result) => {
            let target = if let Some(plan) = plan_range_split(cfg, caller, endpoint, start, end, step_ms.unwrap_or_default(), now_ms, &window) {
                Dispatch::Split(plan)
            } else {
                match classify_route(cfg, &context) {
                    Ok(rule) => Dispatch::Single(rule),
                    Err(err) => Dispatch::NoRoute(err),
                }
            };
            (Some(result.query), target)
        }
    };
    Ok(QueryPlan { context, window, rewritten_query, dispatch })
}

/// Concrete step-aligned cold/hot split plan for a single `/api/v1/query_range` request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SplitPlan {
    pub cold_pool: String,
    pub cold_start_ms: i64,
    pub cold_end_ms: i64,
    pub hot_pool: String,
    pub hot_start_ms: i64,
    pub hot_end_ms: i64,
    pub step_ms: u64,
}

/// Decide whether a `/api/v1/query_range` request should be split across `cold_pool` and `hot_pool`.
///
/// Safety invariants:
/// - Only splits interactive `query_range` queries (`FromAlert` stays pinned to alerting SLO pool).
/// - Never splits if `window.max_range_ms` exceeds `boundary_age` (hot pool wouldn't hold full lookback).
/// - Snaps the split point to the exact `[start + k * step]` evaluation grid so neither tier
///   duplicates nor skips any grid timestamp.
pub fn plan_range_split(
    cfg: &Config,
    caller: CallerClass,
    endpoint: EndpointKind,
    q_start_ms: i64,
    q_end_ms: i64,
    step_ms: u64,
    now_ms: i64,
    window: &EffectiveWindow,
) -> Option<SplitPlan> {
    let split = cfg.split.as_ref()?;
    if !split.enabled || caller != CallerClass::Interactive || endpoint != EndpointKind::QueryRange || step_ms == 0 {
        return None;
    }
    let span_ms = q_end_ms.checked_sub(q_start_ms)?;
    if span_ms < split.min_split_span.as_millis() as i64 {
        return None;
    }
    let boundary_age_ms = split.boundary_age.as_millis();
    // Ensure the hot tier has enough retention before the split boundary to evaluate the query's range vectors.
    if window.max_range_ms >= boundary_age_ms {
        return None;
    }
    // Leave margin of `max_range_ms` inside the hot tier so `rate(...[R])` at `hot_start_ms` has full data.
    let effective_boundary_age_ms = boundary_age_ms.saturating_sub(window.max_range_ms);
    let boundary_ms = now_ms.saturating_sub(effective_boundary_age_ms as i64);

    if q_start_ms >= boundary_ms || q_end_ms <= boundary_ms {
        return None;
    }

    let delta_ms = (boundary_ms - q_start_ms) as u64;
    let hot_step_idx = delta_ms.div_ceil(step_ms);
    let hot_start_ms = q_start_ms.checked_add((hot_step_idx.checked_mul(step_ms)?) as i64)?;
    let cold_end_ms = hot_start_ms.checked_sub(step_ms as i64)?;

    if cold_end_ms < q_start_ms || hot_start_ms > q_end_ms {
        return None;
    }

    Some(SplitPlan {
        cold_pool: split.cold_pool.clone(),
        cold_start_ms: q_start_ms,
        cold_end_ms,
        hot_pool: split.hot_pool.clone(),
        hot_start_ms,
        hot_end_ms: q_end_ms,
        step_ms,
    })
}
