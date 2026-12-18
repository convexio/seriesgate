//! PromQL query endpoint handlers (`/api/v1/query`, `/api/v1/query_range`, `/api/v1/query_exemplars`).

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use seriesgate_core::{EndpointKind, RoutePredicate, RouteRule};
use seriesgate_identity::{CallerKind, PeerIdentity};
use seriesgate_promql::{Dispatch, PlanError, PromqlError, QueryInput, extract_query_demand, plan_query};

use crate::api::{authenticate_and_resolve, empty_array_response, empty_query_response, endpoint_label, prom_error, send_to_pool, upstream_to_response};
use crate::params::{ParamMap, now_unix_ms, parse_prom_duration_ms, parse_prom_timestamp_ms};
use crate::split::{format_prom_ts_ms, stitch_matrix_responses};
use crate::state::AppState;
use crate::usage::is_empty_prom_result;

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

    let parse_input = || -> Result<QueryInput, String> {
        let timestamp = |key: &str| params.get_first(key).map(parse_prom_timestamp_ms).transpose().map_err(|e| format!("invalid {key}: {e}"));
        let duration = |key: &str| params.get_first(key).map(parse_prom_duration_ms).transpose().map_err(|e| format!("invalid {key}: {e}"));
        Ok(QueryInput {
            caller: caller.caller_class,
            endpoint,
            now_ms: now_unix_ms(),
            start_ms: if endpoint == EndpointKind::Query { None } else { timestamp("start")? },
            end_ms: timestamp(if endpoint == EndpointKind::Query { "time" } else { "end" })?,
            step_ms: if endpoint == EndpointKind::QueryRange { duration("step")? } else { None },
            lookback_ms: duration("lookback_delta")?.map(|v| v as i64),
        })
    };
    let input = match parse_input() {
        Ok(input) => input,
        Err(err) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", err),
    };
    let plan = match plan_query(&runtime.config, &caller.access, &raw_query, input) {
        Ok(plan) => plan,
        Err(PlanError::Limit(err)) => return prom_error(StatusCode::UNPROCESSABLE_ENTITY, "bad_data", err),
        Err(PlanError::BadData(err)) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", err),
        Err(PlanError::Enforcement(err)) => {
            state.metrics.inc_rbac("deny");
            return prom_error(StatusCode::BAD_REQUEST, "bad_data", err.to_string());
        }
    };
    if let Dispatch::Rejected(err) = &plan.dispatch {
        state.metrics.inc_rbac("ambiguous");
        let message = match err {
            PromqlError::AmbiguousMultiScope { distinguishing_labels } => {
                format!("query spans multiple incompatible access policies; add a selector on one of: {}", distinguishing_labels.join(", "))
            }
            other => other.to_string(),
        };
        return prom_error(StatusCode::FORBIDDEN, "forbidden", message);
    }
    if matches!(plan.dispatch, Dispatch::Empty) {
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
    let demand = if runtime.config.usage.enabled { extract_query_demand(&raw_query).ok() } else { None };
    let dashboard_uid = headers.get("X-Dashboard-UID").or_else(|| headers.get("x-dashboard-uid")).and_then(|v| v.to_str().ok()).map(str::trim);
    let rule_ref = match &caller.identity.kind {
        CallerKind::Alerting { rule_uid, rule_folder } => rule_uid.as_deref().or(rule_folder.as_deref()),
        _ => None,
    };
    let step_secs = input.step_ms.map(|ms| ms / 1_000);
    let Some(query) = plan.rewritten_query else {
        return prom_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", "missing enforced query");
    };
    params.set_single("query", query);
    let ctx = plan.context;
    let route = match plan.dispatch {
        Dispatch::Single(route) => route,
        Dispatch::NoRoute(err) => return prom_error(StatusCode::SERVICE_UNAVAILABLE, "execution", err.to_string()),
        Dispatch::Rejected(_) | Dispatch::Empty => unreachable!("handled before forwarding"),
        Dispatch::Split(plan) => {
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
                send_to_pool(
                    &state,
                    &runtime,
                    &method,
                    path,
                    hot_params,
                    endpoint,
                    &hot_route,
                    &caller,
                    ctx.effective_age_ms(),
                    ctx.effective_span_ms(),
                    started
                ),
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
                    if let Some(d) = &demand {
                        let qhits = state.usage.record_query(
                            &runtime.config.usage,
                            &plan.hot_pool,
                            caller.caller_class,
                            d,
                            ctx.effective_age_ms() / 1_000,
                            step_secs,
                            is_empty_prom_result(&stitched),
                            dashboard_uid,
                            rule_ref,
                        );
                        state.metrics.inc_quarantine_hits(qhits);
                    }
                    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], stitched).into_response()
                }
                Err(err) => {
                    state.metrics.inc_split_query("error");
                    prom_error(StatusCode::BAD_GATEWAY, "execution", format!("failed stitching split range responses: {err}"))
                }
            };
        }
    };

    match send_to_pool(&state, &runtime, &method, path, params, endpoint, route, &caller, ctx.effective_age_ms(), ctx.effective_span_ms(), started).await {
        Ok(resp) => {
            if let Some(d) = &demand {
                let qhits = state.usage.record_query(
                    &runtime.config.usage,
                    &route.pool,
                    caller.caller_class,
                    d,
                    ctx.effective_age_ms() / 1_000,
                    step_secs,
                    is_empty_prom_result(&resp.body),
                    dashboard_uid,
                    rule_ref,
                );
                state.metrics.inc_quarantine_hits(qhits);
            }
            upstream_to_response(resp)
        }
        Err(resp) => resp,
    }
}
