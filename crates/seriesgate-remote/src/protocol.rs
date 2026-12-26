//! Wire types and headers for Seriesgate's open HTTP remote-config pull & heartbeat protocol.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use seriesgate_core::RemoteConfig;

/// HTTP header reporting the SHA-256 hex digest of the currently applied configuration artifact.
pub const ARTIFACT_HEADER: &str = "X-Seriesgate-Artifact-Hash";

/// HTTP header reporting the proxy's stable instance identifier.
pub const INSTANCE_HEADER: &str = "X-Seriesgate-Instance-Id";

/// Reported synchronization status in heartbeat payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteStatus {
    Healthy,
    ReloadFailed,
    Degraded,
}

/// Bounded operational counters reported in heartbeat payloads for control-plane rollout guardrails.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatCounters {
    pub requests_total: u64,
    pub rbac_denied_total: u64,
    pub upstream_errors_total: u64,
    pub backfeed_series_total: u64,
}

/// JSON payload posted to `POST <heartbeat_url>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeartbeatPayload {
    pub instance_id: String,
    pub version: String,
    pub applied_hash: Option<String>,
    pub desired_hash: Option<String>,
    pub status: RemoteStatus,
    pub last_error: Option<String>,
    /// True when the latest desired revision changed startup-bound listener or transport settings
    /// and was rejected fail-closed pending a process restart.
    #[serde(default)]
    pub restart_required: bool,
    /// Canonical list of startup-bound listener or transport fields requiring a process restart.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_restart_fields: Vec<String>,
    pub uptime_secs: u64,
    pub pools: usize,
    pub policies: usize,
    pub counters: HeartbeatCounters,
}

/// Read-path PromQL demand delta for a single exact metric name within a flush window.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricDemandDelta {
    pub metric: String,
    /// Pool / tenant scope key (e.g. `"operational"` or `"default"`).
    #[serde(default)]
    pub scope: String,
    pub query_hits: u64,
    pub interactive_hits: u64,
    pub alerting_hits: u64,
    pub empty_hits: u64,
    pub quarantine_hits: u64,
    /// True if any query in this window required raw/unbounded labels (cannot safely strip labels).
    pub requires_raw_labels: bool,
    /// Bitmask of observed `AGG_*` flags from `seriesgate-promql`.
    pub aggregations_mask: u32,
    /// Union of label keys referenced in matchers, `by(...)`, binary matching, or metadata lookups.
    #[serde(default)]
    pub used_labels: BTreeSet<String>,
    /// Maximum effective lookback age (seconds) queried in this window.
    #[serde(default)]
    pub max_age_secs: u64,
    /// Minimum range-query step (seconds) queried in this window (`None` if only instant queries).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_step_secs: Option<u64>,
    /// Non-PII Grafana dashboard UIDs (`X-Dashboard-UID`) observed querying this metric.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub dashboards: BTreeSet<String>,
    /// Grafana alerting rule UIDs / folders (`X-Rule-Uid` / `X-Rule-Folder`) observed querying this metric.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub rules: BTreeSet<String>,
}

/// Write-path supply and cardinality delta reported by `[aggregator]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricSupplyDelta {
    pub metric: String,
    #[serde(default)]
    pub scope: String,
    pub active_series_in: u64,
    pub active_series_out: u64,
    pub samples_in: u64,
    pub samples_out: u64,
    pub samples_dropped: u64,
    pub samples_quarantined: u64,
    pub samples_aggregated: u64,
    pub samples_boosted: u64,
    /// Approximate distinct value count per label key (bounded).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub label_cardinality: BTreeMap<String, u64>,
}

/// Observed `__name__=~"..."` regex pattern delta (protects matching metrics from false unused flags).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegexUsageDelta {
    pub pattern: String,
    #[serde(default)]
    pub scope: String,
    pub hits: u64,
}

/// Firing alert signal observed on backfeed (`GRAFANA_ALERTS` / `ALERTS`) for optional Auto-Boost.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertTriggerDelta {
    pub alert_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metric: Option<String>,
    pub firing_count: u64,
}

/// Bounded Adaptive Metrics demand & supply delta payload posted to `POST <usage_url>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsagePayload {
    pub instance_id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_hash: Option<String>,
    pub window_start_unix: i64,
    pub window_end_unix: i64,
    /// Number of distinct metrics dropped due to `max_metrics` memory cap.
    #[serde(default)]
    pub overflow_metrics: u64,
    /// Number of queries containing selectors with no `__name__` constraint.
    #[serde(default)]
    pub unbounded_queries: u64,
    #[serde(default)]
    pub demand: Vec<MetricDemandDelta>,
    #[serde(default)]
    pub supply: Vec<MetricSupplyDelta>,
    #[serde(default)]
    pub regexes: Vec<RegexUsageDelta>,
    #[serde(default)]
    pub alert_triggers: Vec<AlertTriggerDelta>,
}

/// Determine the heartbeat endpoint URL from [`RemoteConfig`].
///
/// If `heartbeat_url` is omitted and `url` ends with `/config`, derives `<prefix>/heartbeat`.
pub fn derive_heartbeat_url(cfg: &RemoteConfig) -> Option<String> {
    if cfg.disable_heartbeat {
        return None;
    }
    if let Some(explicit) = &cfg.heartbeat_url {
        return Some(explicit.clone());
    }
    let trimmed = cfg.url.trim_end_matches('/');
    trimmed.strip_suffix("/config").map(|prefix| format!("{prefix}/heartbeat"))
}

/// Determine the Adaptive Metrics usage endpoint URL from [`RemoteConfig`].
///
/// If `usage_url` is omitted and `url` ends with `/config`, derives `<prefix>/usage`.
pub fn derive_usage_url(cfg: &RemoteConfig) -> Option<String> {
    if cfg.disable_usage {
        return None;
    }
    if let Some(explicit) = &cfg.usage_url {
        return Some(explicit.clone());
    }
    let trimmed = cfg.url.trim_end_matches('/');
    trimmed.strip_suffix("/config").map(|prefix| format!("{prefix}/usage"))
}
