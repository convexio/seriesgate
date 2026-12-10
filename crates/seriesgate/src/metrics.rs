//! Prometheus self-metrics and health/readiness endpoints.

use std::sync::Arc;

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use prometheus_client::encoding::EncodeLabelSet;
use prometheus_client::encoding::text::encode;
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::histogram::{Histogram, exponential_buckets};
use prometheus_client::registry::Registry;
use serde_json::json;

use crate::state::AppState;

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RequestLabels {
    pub endpoint: String,
    pub pool: String,
    pub status: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct LatencyLabels {
    pub endpoint: String,
    pub pool: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct RbacLabels {
    pub outcome: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct DispatchLabels {
    pub route: String,
    pub pool: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct UpstreamErrorLabels {
    pub pool: String,
    pub kind: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct ReloadLabels {
    pub result: String,
}

/// Prometheus metrics registry for Seriesgate.
pub struct Metrics {
    registry: Registry,
    pub requests_total: Family<RequestLabels, Counter>,
    pub request_duration_seconds: Family<LatencyLabels, Histogram>,
    pub rbac_decisions_total: Family<RbacLabels, Counter>,
    pub pool_dispatches_total: Family<DispatchLabels, Counter>,
    pub upstream_errors_total: Family<UpstreamErrorLabels, Counter>,
    pub config_reloads_total: Family<ReloadLabels, Counter>,
}

impl Metrics {
    /// Construct and register all Seriesgate self-metrics.
    pub fn new() -> Self {
        let mut registry = Registry::default();

        let requests_total = Family::<RequestLabels, Counter>::default();
        registry.register("seriesgate_requests", "Total HTTP requests processed by Seriesgate", requests_total.clone());

        let request_duration_seconds = Family::<LatencyLabels, Histogram>::new_with_constructor(|| Histogram::new(exponential_buckets(0.005, 2.0, 14)));
        registry.register("seriesgate_request_duration_seconds", "End-to-end request latency in seconds", request_duration_seconds.clone());

        let rbac_decisions_total = Family::<RbacLabels, Counter>::default();
        registry.register("seriesgate_rbac_decisions", "LBAC/RBAC authorization outcomes", rbac_decisions_total.clone());

        let pool_dispatches_total = Family::<DispatchLabels, Counter>::default();
        registry.register("seriesgate_pool_dispatches", "Queries dispatched to each upstream Thanos pool", pool_dispatches_total.clone());

        let upstream_errors_total = Family::<UpstreamErrorLabels, Counter>::default();
        registry.register("seriesgate_upstream_errors", "Upstream transport or protocol errors", upstream_errors_total.clone());

        let config_reloads_total = Family::<ReloadLabels, Counter>::default();
        registry.register("seriesgate_config_reloads", "SIGHUP configuration reload outcomes", config_reloads_total.clone());

        Self { registry, requests_total, request_duration_seconds, rbac_decisions_total, pool_dispatches_total, upstream_errors_total, config_reloads_total }
    }

    /// Encode all registered metrics in OpenMetrics text format.
    pub fn encode_text(&self) -> Result<String, std::fmt::Error> {
        let mut buf = String::new();
        encode(&mut buf, &self.registry)?;
        Ok(buf)
    }

    pub fn inc_rbac(&self, outcome: &str) {
        self.rbac_decisions_total.get_or_create(&RbacLabels { outcome: outcome.to_owned() }).inc();
    }

    pub fn inc_dispatch(&self, route: &str, pool: &str) {
        self.pool_dispatches_total.get_or_create(&DispatchLabels { route: route.to_owned(), pool: pool.to_owned() }).inc();
    }

    pub fn inc_upstream_error(&self, pool: &str, kind: &str) {
        self.upstream_errors_total.get_or_create(&UpstreamErrorLabels { pool: pool.to_owned(), kind: kind.to_owned() }).inc();
    }

    pub fn inc_reload(&self, result: &str) {
        self.config_reloads_total.get_or_create(&ReloadLabels { result: result.to_owned() }).inc();
    }

    pub fn observe_request(&self, endpoint: &str, pool: &str, status: StatusCode, duration_secs: f64) {
        self.requests_total.get_or_create(&RequestLabels { endpoint: endpoint.to_owned(), pool: pool.to_owned(), status: status.as_u16().to_string() }).inc();
        self.request_duration_seconds.get_or_create(&LatencyLabels { endpoint: endpoint.to_owned(), pool: pool.to_owned() }).observe(duration_secs);
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

/// Build the dedicated self-metrics and health router (`metrics_listen`).
pub fn metrics_router(state: Arc<AppState>) -> Router {
    Router::new().route("/metrics", get(handle_metrics)).route("/healthz", get(handle_healthz)).route("/readyz", get(handle_readyz)).with_state(state)
}

async fn handle_metrics(State(state): State<Arc<AppState>>) -> Response {
    match state.metrics.encode_text() {
        Ok(body) => (StatusCode::OK, [(header::CONTENT_TYPE, "application/openmetrics-text; version=1.0.0; charset=utf-8")], body).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to encode metrics: {err}")).into_response(),
    }
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], json!({"status": "ok"}).to_string())
}

async fn handle_readyz(State(state): State<Arc<AppState>>) -> Response {
    let runtime = state.runtime();
    let pool_count = runtime.config.pools.len();
    if pool_count == 0 {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "application/json")],
            json!({"status": "not_ready", "reason": "no upstream pools configured"}).to_string(),
        )
            .into_response();
    }
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], json!({"status": "ready", "pools": pool_count}).to_string()).into_response()
}
