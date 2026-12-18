//! Metadata discovery endpoints (`/api/v1/series`, `/api/v1/labels`, `/api/v1/label/{name}/values`).

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use seriesgate_core::{EndpointKind, QueryContext, classify_route};
use seriesgate_identity::PeerIdentity;
use seriesgate_promql::{PromqlError, enforce_match_params, extract_match_demand};

use crate::api::{authenticate_and_resolve, empty_array_response, endpoint_label, extract_policy_tenants, prom_error, send_to_pool, upstream_to_response};
use crate::params::{ParamMap, format_unix_secs, now_unix_ms, parse_prom_timestamp_ms};
use crate::state::AppState;

pub async fn handle_series(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerIdentity>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_match_endpoint(state, peer.map(|Extension(p)| p), method, uri, headers, body, EndpointKind::Series, "/api/v1/series").await
}

pub async fn handle_labels(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerIdentity>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_match_endpoint(state, peer.map(|Extension(p)| p), method, uri, headers, body, EndpointKind::Labels, "/api/v1/labels").await
}

pub async fn handle_label_values(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerIdentity>>,
    Path(label_name): Path<String>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if label_name.is_empty() || !label_name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid label name '{label_name}'"));
    }
    let path = format!("/api/v1/label/{label_name}/values");
    handle_match_endpoint(state, peer.map(|Extension(p)| p), method, uri, headers, body, EndpointKind::LabelValues, &path).await
}

async fn handle_match_endpoint(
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
    let now_ms = now_unix_ms();

    let end_ms = match params.get_first("end") {
        Some(raw) => match parse_prom_timestamp_ms(raw) {
            Ok(ms) => ms,
            Err(err) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid end: {err}")),
        },
        None => now_ms,
    };

    let default_lookback_ms = runtime.config.guardrails.default_metadata_lookback.as_millis() as i64;
    let max_lookback_ms = runtime.config.guardrails.max_metadata_lookback.as_millis() as i64;

    let start_ms = match params.get_first("start") {
        Some(raw) => match parse_prom_timestamp_ms(raw) {
            Ok(ms) => ms,
            Err(err) => return prom_error(StatusCode::BAD_REQUEST, "bad_data", format!("invalid start: {err}")),
        },
        None => {
            let injected = end_ms.saturating_sub(default_lookback_ms);
            params.set_single("start", format_unix_secs(injected));
            if params.get_first("end").is_none() {
                params.set_single("end", format_unix_secs(end_ms));
            }
            injected
        }
    };

    if end_ms < start_ms {
        return prom_error(StatusCode::BAD_REQUEST, "bad_data", "end timestamp must not be earlier than start timestamp");
    }
    if max_lookback_ms > 0 && (end_ms - start_ms) > max_lookback_ms {
        return prom_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "bad_data",
            format!("metadata lookback window exceeds configured maximum ({}ms)", max_lookback_ms),
        );
    }

    let user_matches = params.get_all("match[]");
    let metadata_demand = if runtime.config.usage.enabled && !user_matches.is_empty() {
        let queried_label = path.strip_prefix("/api/v1/label/").and_then(|rest| rest.strip_suffix("/values"));
        Some(extract_match_demand(&user_matches, queried_label))
    } else {
        None
    };
    let rewritten = match enforce_match_params(&user_matches, &caller.access.dnf, runtime.config.guardrails.max_dnf_match_fanout) {
        Ok(r) => r,
        Err(PromqlError::MatchFanoutExceeded { expanded, max }) => {
            state.metrics.inc_rbac("deny");
            return prom_error(StatusCode::UNPROCESSABLE_ENTITY, "bad_data", format!("match[] fan-out ({expanded}) exceeds limit ({max})"));
        }
        Err(err) => {
            return prom_error(StatusCode::BAD_REQUEST, "bad_data", err.to_string());
        }
    };

    if rewritten.short_circuit_empty {
        state.metrics.inc_rbac("short_circuit");
        state.metrics.observe_request(endpoint_label(endpoint), "short_circuit", StatusCode::OK, started.elapsed().as_secs_f64());
        return empty_array_response();
    }

    state.metrics.inc_rbac("allow");
    if !rewritten.matchers.is_empty() {
        params.replace_all("match[]", rewritten.matchers);
    }

    let ctx = QueryContext {
        caller: caller.caller_class,
        endpoint,
        now_ms,
        effective_min_ms: start_ms,
        effective_max_ms: end_ms,
        tenants: extract_policy_tenants(&caller.access.dnf),
    };
    let route = match classify_route(&runtime.config, &ctx) {
        Ok(r) => r,
        Err(err) => return prom_error(StatusCode::SERVICE_UNAVAILABLE, "execution", err.to_string()),
    };

    match send_to_pool(&state, &runtime, &method, path, params, endpoint, route, &caller, ctx.effective_age_ms(), ctx.effective_span_ms(), started).await {
        Ok(resp) => {
            if let Some(d) = &metadata_demand {
                let qhits = state.usage.record_query(
                    &runtime.config.usage,
                    &route.pool,
                    caller.caller_class,
                    d,
                    ctx.effective_age_ms() / 1_000,
                    None,
                    false,
                    None,
                    None,
                );
                state.metrics.inc_quarantine_hits(qhits);
            }
            upstream_to_response(resp)
        }
        Err(resp) => resp,
    }
}
