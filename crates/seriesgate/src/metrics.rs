//! Prometheus self-metrics and health/readiness endpoints.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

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
use seriesgate_remote::HeartbeatCounters;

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

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct BackfeedStatusLabels {
    pub endpoint: String,
    pub status: String,
}

#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
pub struct AggregatorActionLabels {
    pub action: String,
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
    pub tls_reloads_total: Family<ReloadLabels, Counter>,
    pub backfeed_requests_total: Family<BackfeedStatusLabels, Counter>,
    pub backfeed_series_total: Counter,
    pub backfeed_duplicates_suppressed_total: Counter,
    pub remote_polls_total: Family<ReloadLabels, Counter>,
    pub remote_heartbeats_total: Family<ReloadLabels, Counter>,
    pub ldap_lookups_total: Family<ReloadLabels, Counter>,
    pub ldap_cache_hits_total: Counter,
    pub ldap_lookup_duration_seconds: Histogram,
    pub split_queries_total: Family<ReloadLabels, Counter>,
    pub remote_usage_flushes_total: Family<ReloadLabels, Counter>,
    pub quarantine_hits_total: Counter,
    pub aggregator_samples_total: Family<AggregatorActionLabels, Counter>,
    pub aggregator_flushed_series_total: Counter,
    total_requests_atomic: AtomicU64,
    total_rbac_denied_atomic: AtomicU64,
    total_upstream_errors_atomic: AtomicU64,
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

        let tls_reloads_total = Family::<ReloadLabels, Counter>::default();
        registry.register("seriesgate_tls_reloads", "Live TLS certificate, key, and client-CA reload outcomes", tls_reloads_total.clone());

        let backfeed_requests_total = Family::<BackfeedStatusLabels, Counter>::default();
        registry.register("seriesgate_backfeed_requests", "Total Grafana Remote Write backfeed requests", backfeed_requests_total.clone());

        let backfeed_series_total = Counter::default();
        registry.register("seriesgate_backfeed_series", "Total time series accepted via Remote Write backfeed", backfeed_series_total.clone());

        let backfeed_duplicates_suppressed_total = Counter::default();
        registry.register(
            "seriesgate_backfeed_duplicates_suppressed",
            "Total HA duplicate samples or conflicts suppressed on backfeed",
            backfeed_duplicates_suppressed_total.clone(),
        );

        let remote_polls_total = Family::<ReloadLabels, Counter>::default();
        registry.register("seriesgate_remote_polls", "Remote control-plane configuration poll outcomes", remote_polls_total.clone());

        let remote_heartbeats_total = Family::<ReloadLabels, Counter>::default();
        registry.register("seriesgate_remote_heartbeats", "Remote control-plane heartbeat outcomes", remote_heartbeats_total.clone());

        let ldap_lookups_total = Family::<ReloadLabels, Counter>::default();
        registry.register("seriesgate_ldap_lookups", "Directory group lookup outcomes (ok, cache_hit, error)", ldap_lookups_total.clone());

        let ldap_cache_hits_total = Counter::default();
        registry.register("seriesgate_ldap_cache_hits", "Directory group lookups served from local cache", ldap_cache_hits_total.clone());

        let ldap_lookup_duration_seconds = Histogram::new(exponential_buckets(0.001, 2.0, 14));
        registry.register("seriesgate_ldap_lookup_duration_seconds", "Directory group lookup latency in seconds", ldap_lookup_duration_seconds.clone());

        let split_queries_total = Family::<ReloadLabels, Counter>::default();
        registry.register("seriesgate_split_queries", "Cross-tier range-query split & stitch outcomes", split_queries_total.clone());

        let remote_usage_flushes_total = Family::<ReloadLabels, Counter>::default();
        registry.register("seriesgate_remote_usage_flushes", "Adaptive Metrics usage delta flush outcomes", remote_usage_flushes_total.clone());

        let quarantine_hits_total = Counter::default();
        registry.register("seriesgate_quarantine_hits", "Queries touching metrics currently marked quarantined", quarantine_hits_total.clone());

        let aggregator_samples_total = Family::<AggregatorActionLabels, Counter>::default();
        registry.register("seriesgate_aggregator_samples", "Adaptive aggregator ingest samples by disposition", aggregator_samples_total.clone());

        let aggregator_flushed_series_total = Counter::default();
        registry.register("seriesgate_aggregator_flushed_series", "Aggregated time series flushed upstream", aggregator_flushed_series_total.clone());

        Self {
            registry,
            requests_total,
            request_duration_seconds,
            rbac_decisions_total,
            pool_dispatches_total,
            upstream_errors_total,
            config_reloads_total,
            tls_reloads_total,
            backfeed_requests_total,
            backfeed_series_total,
            backfeed_duplicates_suppressed_total,
            remote_polls_total,
            remote_heartbeats_total,
            ldap_lookups_total,
            ldap_cache_hits_total,
            ldap_lookup_duration_seconds,
            split_queries_total,
            remote_usage_flushes_total,
            quarantine_hits_total,
            aggregator_samples_total,
            aggregator_flushed_series_total,
            total_requests_atomic: AtomicU64::new(0),
            total_rbac_denied_atomic: AtomicU64::new(0),
            total_upstream_errors_atomic: AtomicU64::new(0),
        }
    }

    pub fn inc_split_query(&self, result: &str) {
        self.split_queries_total.get_or_create(&ReloadLabels { result: result.to_owned() }).inc();
    }

    pub fn observe_ldap_lookup(&self, result: &str, cache_hit: bool, duration_secs: f64) {
        self.ldap_lookups_total.get_or_create(&ReloadLabels { result: result.to_owned() }).inc();
        if cache_hit {
            self.ldap_cache_hits_total.inc();
        } else {
            self.ldap_lookup_duration_seconds.observe(duration_secs);
        }
    }

    pub fn observe_backfeed(&self, endpoint: &str, status: StatusCode, series: u64, duplicates: u64) {
        self.backfeed_requests_total.get_or_create(&BackfeedStatusLabels { endpoint: endpoint.to_owned(), status: status.as_u16().to_string() }).inc();
        self.backfeed_series_total.inc_by(series);
        self.backfeed_duplicates_suppressed_total.inc_by(duplicates);
    }

    pub fn inc_remote_poll(&self, result: &str) {
        self.remote_polls_total.get_or_create(&ReloadLabels { result: result.to_owned() }).inc();
    }

    pub fn inc_remote_heartbeat(&self, result: &str) {
        self.remote_heartbeats_total.get_or_create(&ReloadLabels { result: result.to_owned() }).inc();
    }

    pub fn inc_remote_usage_flush(&self, result: &str) {
        self.remote_usage_flushes_total.get_or_create(&ReloadLabels { result: result.to_owned() }).inc();
    }

    pub fn inc_quarantine_hits(&self, n: u64) {
        if n > 0 {
            self.quarantine_hits_total.inc_by(n);
        }
    }

    pub fn observe_aggregator_ingest(&self, kept: u64, dropped: u64, quarantined: u64, aggregated: u64, boosted: u64) {
        if kept > 0 {
            self.aggregator_samples_total.get_or_create(&AggregatorActionLabels { action: "keep".into() }).inc_by(kept);
        }
        if dropped > 0 {
            self.aggregator_samples_total.get_or_create(&AggregatorActionLabels { action: "drop".into() }).inc_by(dropped);
        }
        if quarantined > 0 {
            self.aggregator_samples_total.get_or_create(&AggregatorActionLabels { action: "quarantine".into() }).inc_by(quarantined);
        }
        if aggregated > 0 {
            self.aggregator_samples_total.get_or_create(&AggregatorActionLabels { action: "aggregate".into() }).inc_by(aggregated);
        }
        if boosted > 0 {
            self.aggregator_samples_total.get_or_create(&AggregatorActionLabels { action: "boost".into() }).inc_by(boosted);
        }
    }

    pub fn inc_aggregator_flushed(&self, series: u64) {
        if series > 0 {
            self.aggregator_flushed_series_total.inc_by(series);
        }
    }

    pub fn snapshot_counters(&self) -> HeartbeatCounters {
        HeartbeatCounters {
            requests_total: self.total_requests_atomic.load(Ordering::Relaxed),
            rbac_denied_total: self.total_rbac_denied_atomic.load(Ordering::Relaxed),
            upstream_errors_total: self.total_upstream_errors_atomic.load(Ordering::Relaxed),
            backfeed_series_total: self.backfeed_series_total.get(),
        }
    }

    /// Encode all registered metrics in OpenMetrics text format.
    pub fn encode_text(&self) -> Result<String, std::fmt::Error> {
        let mut buf = String::new();
        encode(&mut buf, &self.registry)?;
        Ok(buf)
    }

    pub fn inc_rbac(&self, outcome: &str) {
        self.rbac_decisions_total.get_or_create(&RbacLabels { outcome: outcome.to_owned() }).inc();
        if matches!(outcome, "deny" | "ambiguous" | "unauthenticated") {
            self.total_rbac_denied_atomic.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn inc_dispatch(&self, route: &str, pool: &str) {
        self.pool_dispatches_total.get_or_create(&DispatchLabels { route: route.to_owned(), pool: pool.to_owned() }).inc();
    }

    pub fn inc_upstream_error(&self, pool: &str, kind: &str) {
        self.upstream_errors_total.get_or_create(&UpstreamErrorLabels { pool: pool.to_owned(), kind: kind.to_owned() }).inc();
        self.total_upstream_errors_atomic.fetch_add(1, Ordering::Relaxed);
    }

    pub fn inc_reload(&self, result: &str) {
        self.config_reloads_total.get_or_create(&ReloadLabels { result: result.to_owned() }).inc();
    }

    pub fn inc_tls_reload(&self, result: &str) {
        self.tls_reloads_total.get_or_create(&ReloadLabels { result: result.to_owned() }).inc();
    }

    pub fn observe_request(&self, endpoint: &str, pool: &str, status: StatusCode, duration_secs: f64) {
        self.total_requests_atomic.fetch_add(1, Ordering::Relaxed);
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
    Router::new()
        .route("/metrics", get(handle_metrics))
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/admin/v1/usage", get(handle_admin_usage))
        .with_state(state)
}

async fn handle_admin_usage(State(state): State<Arc<AppState>>) -> Response {
    let supply = state.aggregator().map(|eng| eng.peek_supply_deltas("default")).unwrap_or_default();
    let snapshot = state.usage.peek_payload(state.instance_id(), env!("CARGO_PKG_VERSION"), supply);
    match serde_json::to_string(&snapshot) {
        Ok(body) => (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, format!("failed to serialize usage: {err}")).into_response(),
    }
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
    let mode = state.serving_mode();
    let pool_count = state.runtime().config.pools.len();
    if mode.requires_http_pools() && pool_count == 0 {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "application/json")],
            json!({"status": "not_ready", "reason": "no upstream pools configured"}).to_string(),
        )
            .into_response();
    }
    if mode.requires_store_filter() && !state.is_store_filter_ready() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CONTENT_TYPE, "application/json")],
            json!({"status": "not_ready", "reason": "store_filter listener not initialized"}).to_string(),
        )
            .into_response();
    }
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], json!({"status": "ready", "pools": pool_count}).to_string()).into_response()
}
