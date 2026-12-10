//! Wire types and headers for Seriesgate's open HTTP remote-config pull & heartbeat protocol.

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
    pub uptime_secs: u64,
    pub pools: usize,
    pub policies: usize,
    pub counters: HeartbeatCounters,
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
