//! Admin-only operational endpoints (`/api/v1/stores`, `/targets`, `/status/tsdb`, `/query*_explain`).

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Extension, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::Response;
use seriesgate_core::{EndpointKind, QueryContext, classify_route};
use seriesgate_identity::PeerIdentity;

use crate::api::{authenticate_and_resolve, extract_policy_tenants, prom_error, send_to_pool, upstream_to_response};
use crate::params::{ParamMap, now_unix_ms};
use crate::state::AppState;

pub async fn handle_stores(State(state): State<Arc<AppState>>, peer: Option<Extension<PeerIdentity>>, uri: Uri, headers: HeaderMap) -> Response {
    handle_admin_endpoint(state, peer.map(|Extension(p)| p), Method::GET, uri, headers, Bytes::new(), "/api/v1/stores").await
}

pub async fn handle_targets(State(state): State<Arc<AppState>>, peer: Option<Extension<PeerIdentity>>, uri: Uri, headers: HeaderMap) -> Response {
    handle_admin_endpoint(state, peer.map(|Extension(p)| p), Method::GET, uri, headers, Bytes::new(), "/api/v1/targets").await
}

pub async fn handle_status_tsdb(State(state): State<Arc<AppState>>, peer: Option<Extension<PeerIdentity>>, uri: Uri, headers: HeaderMap) -> Response {
    handle_admin_endpoint(state, peer.map(|Extension(p)| p), Method::GET, uri, headers, Bytes::new(), "/api/v1/status/tsdb").await
}

pub async fn handle_query_explain(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerIdentity>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_admin_endpoint(state, peer.map(|Extension(p)| p), method, uri, headers, body, "/api/v1/query_explain").await
}

pub async fn handle_query_range_explain(
    State(state): State<Arc<AppState>>,
    peer: Option<Extension<PeerIdentity>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    handle_admin_endpoint(state, peer.map(|Extension(p)| p), method, uri, headers, body, "/api/v1/query_range_explain").await
}

async fn handle_admin_endpoint(
    state: Arc<AppState>,
    peer: Option<PeerIdentity>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
    path: &str,
) -> Response {
    let started = Instant::now();
    let runtime = state.runtime();

    let caller = match authenticate_and_resolve(&state, &runtime, &headers, peer.as_ref()).await {
        Ok(c) => c,
        Err(resp) => return resp,
    };

    if !caller.access.admin_endpoints {
        state.metrics.inc_rbac("deny");
        return prom_error(StatusCode::FORBIDDEN, "forbidden", format!("endpoint '{path}' requires an admin policy (admin_endpoints = true)"));
    }

    state.metrics.inc_rbac("allow");
    let now_ms = now_unix_ms();
    let ctx = QueryContext {
        caller: caller.caller_class,
        endpoint: EndpointKind::Admin,
        now_ms,
        effective_min_ms: now_ms,
        effective_max_ms: now_ms,
        tenants: extract_policy_tenants(&caller.access.dnf),
    };
    let route = match classify_route(&runtime.config, &ctx) {
        Ok(r) => r,
        Err(err) => return prom_error(StatusCode::SERVICE_UNAVAILABLE, "execution", err.to_string()),
    };

    let params = ParamMap::from_request(&method, uri.query(), &body);
    match send_to_pool(&state, &runtime, &method, path, params, EndpointKind::Admin, route, &caller, 0, 0, started).await {
        Ok(resp) => upstream_to_response(resp),
        Err(resp) => resp,
    }
}
