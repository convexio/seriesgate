//! Default-deny Prometheus / Thanos HTTP proxy API router and upstream dispatcher.

pub mod admin;
pub mod backfeed;
pub mod filtered;
pub mod metadata;
pub mod query;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::json;
use seriesgate_core::{CallerClass, DnfPolicy, EndpointKind, MatchOp, PoolConfig, ResolvedAccess, RouteRule};
use seriesgate_identity::{CallerIdentity, CallerKind, IdentityError, PeerIdentity};
use tracing::info;

use crate::params::ParamMap;
use crate::state::{AppState, RuntimeState};
use crate::trace::TraceContext;

/// Authenticated and policy-resolved caller context for a single HTTP request.
#[derive(Debug, Clone)]
pub struct AuthorizedCaller {
    pub identity: CallerIdentity,
    pub caller_class: CallerClass,
    pub access: ResolvedAccess,
    pub trace: TraceContext,
}

/// Build the main Prometheus / Thanos HTTP proxy router (`listen`).
///
/// Follows strict default-deny: any endpoint not explicitly listed returns `404`.
pub fn proxy_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/api/v1/query", get(query::handle_query).post(query::handle_query))
        .route("/api/v1/query_range", get(query::handle_query_range).post(query::handle_query_range))
        .route("/api/v1/query_exemplars", get(query::handle_query_exemplars).post(query::handle_query_exemplars))
        .route("/api/v1/series", get(metadata::handle_series).post(metadata::handle_series))
        .route("/api/v1/labels", get(metadata::handle_labels).post(metadata::handle_labels))
        .route("/api/v1/label/{name}/values", get(metadata::handle_label_values).post(metadata::handle_label_values))
        .route("/api/v1/metadata", get(filtered::handle_metadata))
        .route("/api/v1/rules", get(filtered::handle_rules))
        .route("/api/v1/alerts", get(filtered::handle_alerts))
        .route("/api/v1/stores", get(admin::handle_stores))
        .route("/api/v1/targets", get(admin::handle_targets))
        .route("/api/v1/status/tsdb", get(admin::handle_status_tsdb))
        .route("/api/v1/query_explain", get(admin::handle_query_explain).post(admin::handle_query_explain))
        .route("/api/v1/query_range_explain", get(admin::handle_query_range_explain).post(admin::handle_query_range_explain))
        .route("/api/v1/write", post(backfeed::handle_write))
        .route("/api/v1/push", post(backfeed::handle_push))
        .fallback(handle_default_deny)
        .with_state(state)
}

async fn handle_default_deny() -> Response {
    prom_error(StatusCode::NOT_FOUND, "not_found", "endpoint is not exposed by seriesgate")
}

/// Authenticate caller headers (and optional verified mTLS peer certificate) and resolve effective DNF LBAC access.
pub async fn authenticate_and_resolve(
    state: &AppState,
    runtime: &RuntimeState,
    headers: &HeaderMap,
    peer: Option<&PeerIdentity>,
) -> Result<AuthorizedCaller, Response> {
    let identity = match runtime.verifier.verify_read_caller(headers, peer).await {
        Ok(id) => id,
        Err(err) => {
            state.metrics.inc_rbac("unauthenticated");
            return Err(prom_error(StatusCode::UNAUTHORIZED, "unauthorized", err.to_string()));
        }
    };

    let trace = TraceContext::from_headers_or_new(headers);

    match &identity.kind {
        CallerKind::Interactive => {
            let groups = match &identity.token_groups {
                Some(g) => g.clone(),
                None => {
                    let ldap_started = Instant::now();
                    match runtime.group_resolver.resolve_groups_with_meta(&identity.principal).await {
                        Ok(lookup) => {
                            let result_label = if lookup.cache_hit { "cache_hit" } else { "ok" };
                            state.metrics.observe_ldap_lookup(result_label, lookup.cache_hit, ldap_started.elapsed().as_secs_f64());
                            lookup.groups
                        }
                        Err(IdentityError::Ldap(msg)) => {
                            state.metrics.observe_ldap_lookup("error", false, ldap_started.elapsed().as_secs_f64());
                            state.metrics.inc_rbac("ldap_error");
                            return Err(prom_error(StatusCode::SERVICE_UNAVAILABLE, "internal", format!("group resolution failed: {msg}")));
                        }
                        Err(err) => {
                            state.metrics.observe_ldap_lookup("error", false, ldap_started.elapsed().as_secs_f64());
                            state.metrics.inc_rbac("ldap_error");
                            return Err(prom_error(StatusCode::SERVICE_UNAVAILABLE, "internal", err.to_string()));
                        }
                    }
                }
            };

            let access =
                runtime.config.resolve_access_for_groups(&groups).map_err(|err| prom_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", err.to_string()))?;

            Ok(AuthorizedCaller { identity, caller_class: CallerClass::Interactive, access, trace })
        }
        CallerKind::Alerting { rule_folder, .. } => {
            let access = if let Some(folder) = rule_folder {
                runtime.config.resolve_access_for_folder(folder).map_err(|err| prom_error(StatusCode::INTERNAL_SERVER_ERROR, "internal", err.to_string()))?
            } else if runtime.config.auth.alerting.allow_unscoped {
                ResolvedAccess { matched_policy_names: vec!["<alerting-unscoped>".to_owned()], dnf: DnfPolicy::unrestricted(), admin_endpoints: false }
            } else {
                state.metrics.inc_rbac("deny");
                return Err(prom_error(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    format!("alerting request missing required '{}' folder header", runtime.config.auth.alerting.folder_header),
                ));
            };

            Ok(AuthorizedCaller { identity, caller_class: CallerClass::Alerting, access, trace })
        }
        CallerKind::WriteClient { .. } => {
            state.metrics.inc_rbac("deny");
            Err(prom_error(StatusCode::FORBIDDEN, "forbidden", "write credentials are not permitted on query endpoints"))
        }
    }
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

/// Sanitize client query/form parameters and apply upstream Thanos pool overrides.
pub fn apply_pool_param_hygiene(params: &mut ParamMap, pool: &PoolConfig, endpoint: EndpointKind) {
    // Strip client-supplied cache-bypass and store-selection overrides.
    params.remove_matching(|k| matches!(k, "storeMatch[]" | "storeMatch"));
    if pool.enforce_dedup {
        params.remove_matching(|k| matches!(k, "replicaLabels[]" | "replicaLabels"));
    }

    let is_query_endpoint = matches!(endpoint, EndpointKind::Query | EndpointKind::QueryRange | EndpointKind::QueryExemplars);
    let is_thanos_param_endpoint = is_query_endpoint || matches!(endpoint, EndpointKind::Series | EndpointKind::Labels | EndpointKind::LabelValues);

    if is_thanos_param_endpoint {
        if let Some(res) = &pool.max_source_resolution {
            params.set_single("max_source_resolution", res.clone());
        }
        if let Some(partial) = pool.partial_response {
            params.set_single("partial_response", partial.to_string());
        }
        if pool.enforce_dedup {
            params.set_single("dedup", "true".to_owned());
        }
    }
    if is_query_endpoint && let Some(engine) = &pool.engine {
        params.set_single("engine", engine.clone());
    }
}

/// Raw upstream response returned by [`send_to_pool`].
pub struct UpstreamResponse {
    pub status: StatusCode,
    pub content_type: String,
    pub body: Bytes,
}

/// Forward a sanitized request to the selected Thanos pool with `THANOS-TENANT` cache isolation.
pub async fn send_to_pool(
    state: &AppState,
    runtime: &RuntimeState,
    method: &Method,
    path: &str,
    mut params: ParamMap,
    endpoint: EndpointKind,
    route: &RouteRule,
    caller: &AuthorizedCaller,
    age_ms: u64,
    span_ms: u64,
    started: Instant,
) -> Result<UpstreamResponse, Response> {
    let pool = runtime
        .config
        .pools
        .get(&route.pool)
        .ok_or_else(|| prom_error(StatusCode::BAD_GATEWAY, "internal", format!("pool '{}' missing from runtime", route.pool)))?;
    let client = runtime
        .pool_clients
        .get(&route.pool)
        .ok_or_else(|| prom_error(StatusCode::BAD_GATEWAY, "internal", format!("HTTP client for pool '{}' missing", route.pool)))?;

    apply_pool_param_hygiene(&mut params, pool, endpoint);

    let encoded = params.to_form_encoded();
    let base = pool.url.trim_end_matches('/');
    let lbac_hash = caller.access.dnf.canonical_hash();

    let req_builder = if *method == Method::POST {
        client.post(format!("{base}{path}")).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded").body(encoded)
    } else {
        let full_url = if encoded.is_empty() { format!("{base}{path}") } else { format!("{base}{path}?{encoded}") };
        client.get(full_url)
    };

    let mut req_builder =
        req_builder.header("THANOS-TENANT", &lbac_hash).header(header::ACCEPT, "application/json").header("traceparent", &caller.trace.traceparent);
    if let Some(ts) = &caller.trace.tracestate {
        req_builder = req_builder.header("tracestate", ts);
    }

    state.metrics.inc_dispatch(&route.name, &route.pool);

    let resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            let kind = if err.is_timeout() { "timeout" } else { "connect" };
            state.metrics.inc_upstream_error(&route.pool, kind);
            let status = if err.is_timeout() { StatusCode::GATEWAY_TIMEOUT } else { StatusCode::BAD_GATEWAY };
            state.metrics.observe_request(endpoint_label(endpoint), &route.pool, status, started.elapsed().as_secs_f64());
            return Err(prom_error(status, "execution", format!("upstream pool '{}' error: {err}", route.pool)));
        }
    };

    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = resp.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("application/json").to_owned();

    let body = match resp.bytes().await {
        Ok(b) => b,
        Err(err) => {
            state.metrics.inc_upstream_error(&route.pool, "read_body");
            state.metrics.observe_request(endpoint_label(endpoint), &route.pool, StatusCode::BAD_GATEWAY, started.elapsed().as_secs_f64());
            return Err(prom_error(StatusCode::BAD_GATEWAY, "execution", format!("failed reading upstream body: {err}")));
        }
    };

    let elapsed = started.elapsed();
    state.metrics.observe_request(endpoint_label(endpoint), &route.pool, status, elapsed.as_secs_f64());

    info!(
        trace_id = %caller.trace.trace_id,
        principal = %caller.identity.principal,
        caller_class = ?caller.caller_class,
        endpoint = endpoint_label(endpoint),
        policies = ?caller.access.matched_policy_names,
        lbac_hash = %lbac_hash,
        route = %route.name,
        pool = %route.pool,
        effective_age_ms = age_ms,
        effective_span_ms = span_ms,
        status = status.as_u16(),
        latency_ms = elapsed.as_millis() as u64,
        "seriesgate_request"
    );

    Ok(UpstreamResponse { status, content_type, body })
}

/// Convert an [`UpstreamResponse`] into an Axum HTTP [`Response`].
pub fn upstream_to_response(resp: UpstreamResponse) -> Response {
    let mut headers = HeaderMap::new();
    if let Ok(ct) = HeaderValue::from_str(&resp.content_type) {
        headers.insert(HeaderName::from_static("content-type"), ct);
    }
    (resp.status, headers, resp.body).into_response()
}

/// Standard Prometheus JSON error envelope.
pub fn prom_error(status: StatusCode, error_type: &str, error: impl Into<String>) -> Response {
    let body = json!({
        "status": "error",
        "errorType": error_type,
        "error": error.into(),
    })
    .to_string();
    (status, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Short-circuit empty Prometheus query response (`vector` or `matrix`).
pub fn empty_query_response(result_type: &str) -> Response {
    let body = json!({
        "status": "success",
        "data": {
            "resultType": result_type,
            "result": [],
        }
    })
    .to_string();
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Short-circuit empty Prometheus JSON array response (`/series`, `/labels`, `/label/*/values`, `/query_exemplars`).
pub fn empty_array_response() -> Response {
    let body = json!({
        "status": "success",
        "data": [],
    })
    .to_string();
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

/// Short-circuit empty Prometheus JSON object response (`/metadata`).
pub fn empty_object_response() -> Response {
    let body = json!({
        "status": "success",
        "data": {},
    })
    .to_string();
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body).into_response()
}

pub const fn endpoint_label(endpoint: EndpointKind) -> &'static str {
    match endpoint {
        EndpointKind::Query => "query",
        EndpointKind::QueryRange => "query_range",
        EndpointKind::QueryExemplars => "query_exemplars",
        EndpointKind::Series => "series",
        EndpointKind::Labels => "labels",
        EndpointKind::LabelValues => "label_values",
        EndpointKind::Metadata => "metadata",
        EndpointKind::Rules => "rules",
        EndpointKind::Alerts => "alerts",
        EndpointKind::Admin => "admin",
    }
}
