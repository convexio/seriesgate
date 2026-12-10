//! PromQL query endpoint handlers (`/api/v1/query`, `/api/v1/query_range`, `/api/v1/query_exemplars`).

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use seriesgate_core::{EndpointKind, QueryContext, RoutePredicate, RouteRule, classify_route};
use seriesgate_identity::PeerIdentity;
use seriesgate_promql::{EnforceOptions, PromqlError, analyze_promql, enforce_promql};

use crate::api::{
    authenticate_and_resolve, empty_array_response, empty_query_response, endpoint_label, extract_policy_tenants, prom_error, send_to_pool,
    upstream_to_response,
};
use crate::params::{ParamMap, now_unix_ms, parse_prom_duration_ms, parse_prom_timestamp_ms};
use crate::split::{format_prom_ts_ms, plan_range_split, stitch_matrix_responses};
use crate::state::AppState;

const DEFAULT_LOOKBACK_DELTA_MS: i64 = 300_000;

pub async fn handle_query(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerIdentity>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_promql_endpoint(state, peer.map(|Extension(p)| p), method, uri, headers, body, EndpointKind::Query, "/api/v1/query").await
}

pub async fn handle_query_range(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerIdentity>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_promql_endpoint(state, peer.map(|Extension(p)| p), method, uri, headers, body, EndpointKind::QueryRange, "/api/v1/query_range").await
}

pub async fn handle_query_exemplars(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerIdentity>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_promql_endpoint(state, peer.map(|Extension(p)| p), method, uri, headers, body, EndpointKind::QueryExemplars, "/api/v1/query_exemplars").await
}

async fn handle_promql_endpoint(
    state: Arc<AppState>,
    peer: Option<PeerIdentity>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    endpoint: EndpointKind,
    path: &str,
) -> Response {
    let started = Instant::now();
    let runtime = state.runtime();

    let caller = match authenticate_and_resolve(&state, &runtime, &headers, peer.as_ref()).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    let mut params = ParamMap::from_request(&method, uri.query(), &body);
    let Some(raw_query) = params.get_first("query").map(ToOwned::to_owned) else {
        return prom_error(StatusCode::BAD_REQUEST, "bad_data", "missing required 'query' parameter");
    };

    let now_ms = now_unix_ms();
    let lookback_ms = match params.get_first("lookback_delta") {
        Some(raw) => match parse_prom_duration_ms(raw) {
            Ok(ms) => ms as i64,
            Err(err) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid lookback_delta: {err}")),
        },
        None => DEFAULT_LOOKBACK_DELTA_MS,
    };

    let mut range_step_ms = 0u64;
    let (q_start_ms, q_end_ms) = match endpoint {
        EndpointKind::Query => {
            let t = match params.get_first("time") {
                Some(raw) => match parse_prom_timestamp_ms(raw) {
                    Ok(ms) => ms,
                    Err(err) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid time: {err}")),
                },
                None => now_ms,
            };
            (t, t)
        }
        EndpointKind::QueryRange => {
            let start_ms = match params.get_first("start").map(parse_prom_timestamp_ms) {
                Some(Ok(ms)) => ms,
                Some(Err(err)) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid start: {err}")),
                None => return prom_error(StatusCode::BAD_REQUEST, "bad_data", "missing required 'start' parameter"),
            };
            let end_ms = match params.get_first("end").map(parse_prom_timestamp_ms) {
                Some(Ok(ms)) => ms,
                Some(Err(err)) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid end: {err}")),
                None => return prom_error(StatusCode::BAD_REQUEST, "bad_data", "missing required 'end' parameter"),
            };
            if end_ms < start_ms {
                return prom_error(StatusCode::BAD_REQUEST, "bad_data", "end timestamp must not be earlier than start timestamp");
            }
            let step_ms = match params.get_first("step").map(parse_prom_duration_ms) {
                Some(Ok(ms)) if ms > 0 => ms,
                Some(Ok(_)) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", "step must be greater than zero"),
                Some(Err(err)) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid step: {err}")),
                None => return prom_error(StatusCode::BAD_REQUEST, "bad_data", "missing required 'step' parameter"),
            };
            range_step_ms = step_ms;

            let max_points = runtime.config.guardrails.max_query_points;
            if max_points > 0 {
                let points = ((end_ms - start_ms) as u64) / step_ms + 1;
                if points > max_points {
                    return prom_error(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        "bad_data",
                        format!("exceeded maximum resolution of {max_points} points per timeseries (requested {points})"),
                    );
                }
            }
            (start_ms, end_ms)
        }
        EndpointKind::QueryExemplars => {
            let end_ms = match params.get_first("end") {
                Some(raw) => match parse_prom_timestamp_ms(raw) {
                    Ok(ms) => ms,
                    Err(err) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid end: {err}")),
                },
                None => now_ms,
            };
            let start_ms = match params.get_first("start") {
                Some(raw) => match parse_prom_timestamp_ms(raw) {
                    Ok(ms) => ms,
                    Err(err) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid start: {err}")),
                },
                None => end_ms - runtime.config.guardrails.default_metadata_lookback.as_millis() as i64,
            };
            (start_ms, end_ms)
        }
        _ => (now_ms, now_ms),
    };

    // AST effective time-range analysis & unbounded regex guardrail.
    let window = match analyze_promql(&raw_query, q_start_ms, q_end_ms, lookback_ms) {
        Ok(w) => w,
        Err(err) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", err.to_string()),
    };
    if runtime.config.guardrails.reject_unbounded_metric_regex && window.has_unbounded_metric_regex {
        return prom_error(StatusCode::UNPROCESSABLE_ENTITY, "bad_data", "unbounded __name__ regex selector rejected by guardrail");
    }

    // DNF LBAC enforcement.
    let opts = EnforceOptions { allow_or_rewrite: runtime.config.guardrails.allow_or_rewrite, max_or_clauses: runtime.config.guardrails.max_or_clauses };
    let enforced = match enforce_promql(&raw_query, &caller.access.dnf, opts) {
        Ok(res) => res,
        Err(PromqlError::AmbiguousMultiScope { distinguishing_labels }) => {
            state.metrics.inc_rbac("ambiguous");
            return prom_error(
                StatusCode::FORBIDDEN,
                "forbidden",
                format!("query spans multiple incompatible access policies; add a selector on one of: {}", distinguishing_labels.join(", ")),
            );
        }
        Err(err) => {
            state.metrics.inc_rbac("deny");
            return prom_error(StatusCode::BAD_REQUEST, "bad_data", err.to_string());
        }
    };

    if enforced.short_circuit_empty {
        state.metrics.inc_rbac("short_circuit");
        state.metrics.observe_request(endpoint_label(endpoint), "short_circuit", StatusCode::OK, started.elapsed().as_secs_f64());
        return match endpoint {
            EndpointKind::Query => empty_query_response("vector"),
            EndpointKind::QueryRange => empty_query_response("matrix"),
            EndpointKind::QueryExemplars => empty_array_response(),
            _ => empty_array_response(),
        };
    }

    state.metrics.inc_rbac("allow");
    params.set_single("query", enforced.query);

    let ctx = QueryContext {
        caller: caller.caller_class,
        endpoint,
        now_ms,
        effective_min_ms: window.min_time_ms,
        effective_max_ms: window.max_time_ms,
        tenants: extract_policy_tenants(&caller.access.dnf),
    };

    // Cross-tier range-query splitting & matrix stitching when spanning the hot/cold retention boundary.
    if let Some(plan) = plan_range_split(&runtime.config, caller.caller_class, endpoint, q_start_ms, q_end_ms, range_step_ms, now_ms, &window) {
        let mut cold_params = params.clone();
        cold_params.set_single("start", format_prom_ts_ms(plan.cold_start_ms));
        cold_params.set_single("end", format_prom_ts_ms(plan.cold_end_ms));

        let mut hot_params = params;
        hot_params.set_single("start", format_prom_ts_ms(plan.hot_start_ms));
        hot_params.set_single("end", format_prom_ts_ms(plan.hot_end_ms));

        let cold_route = RouteRule { name: "split:cold".to_owned(), when: RoutePredicate::default(), pool: plan.cold_pool.clone() };
        let hot_route = RouteRule { name: "split:hot".to_owned(), when: RoutePredicate::default(), pool: plan.hot_pool.clone() };

        let (cold_res, hot_res) = tokio::join!(
            send_to_pool(
                &state,
                &runtime,
                &method,
                path,
                cold_params,
                endpoint,
                &cold_route,
                &caller,
                ctx.effective_age_ms(),
                ctx.effective_span_ms(),
                started
            ),
            send_to_pool(&state, &runtime, &method, path, hot_params, endpoint, &hot_route, &caller, ctx.effective_age_ms(), ctx.effective_span_ms(), started),
        );

        let cold_resp = match cold_res {
            Ok(r) if r.status.is_success() => r,
            Ok(r) => {
                state.metrics.inc_split_query("error");
                return upstream_to_response(r);
            }
            Err(resp) => {
                state.metrics.inc_split_query("error");
                return resp;
            }
        };
        let hot_resp = match hot_res {
            Ok(r) if r.status.is_success() => r,
            Ok(r) => {
                state.metrics.inc_split_query("error");
                return upstream_to_response(r);
            }
            Err(resp) => {
                state.metrics.inc_split_query("error");
                return resp;
            }
        };

        return match stitch_matrix_responses(&cold_resp.body, &hot_resp.body) {
            Ok(stitched) => {
                state.metrics.inc_split_query("ok");
                (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], stitched).into_response()
            }
            Err(err) => {
                state.metrics.inc_split_query("error");
                prom_error(StatusCode::BAD_GATEWAY, "execution", format!("failed stitching split range responses: {err}"))
            }
        };
    }

    let route = match classify_route(&runtime.config, &ctx) {
        Ok(r) => r,
        Err(err) => return prom_error(StatusCode::SERVICE_UNAVAILABLE, "execution", err.to_string()),
    };

    match send_to_pool(&state, &runtime, &method, path, params, endpoint, route, &caller, ctx.effective_age_ms(), ctx.effective_span_ms(), started).await {
        Ok(resp) => upstream_to_response(resp),
        Err(resp) => resp,
    }
}
