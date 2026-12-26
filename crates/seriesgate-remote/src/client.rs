//! HTTP pull & heartbeat client with atomic validation, rollback-safe retention, and disk cache.

use std::fs;
use std::time::Instant;

use http::{StatusCode, header};
use secrecy::{ExposeSecret, SecretString};
use seriesgate_core::{Config, ListenerSettings, RemoteConfig};
use seriesgate_identity::tls::build_reqwest_client_with_mtls;
use tokio::sync::RwLock;
use tracing::{info, warn};

use crate::RemoteError;
use crate::cache::{DiskCache, sha256_hex};
use crate::protocol::{
    ARTIFACT_HEADER, HeartbeatCounters, HeartbeatPayload, INSTANCE_HEADER, RemoteStatus, UsagePayload, derive_heartbeat_url, derive_usage_url,
};

/// Outcome of a single configuration pull attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollOutcome {
    /// Control plane returned `304 Not Modified` or body digest matched currently applied config.
    NotModified,
    /// Fetched, validated, and applied a new configuration atomically.
    Applied { sha256: String },
    /// Fetched configuration modified startup-bound listener or transport settings that require
    /// a process restart; rejected fail-closed and last-known-good retained.
    RestartRequired { sha256: String, fields: Vec<String>, error: String },
    /// Fetched configuration failed parsing, validation, or runtime initialization; last-known-good retained.
    ValidationFailed { sha256: String, error: String },
    /// Control plane was unreachable or returned a non-2xx/304 status; last-known-good retained.
    FetchFailed { error: String },
}

/// Outcome of attempting to bootstrap from the local remote-configuration disk cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CachedStartupOutcome {
    /// No disk cache is configured or no valid cached file is present on disk.
    None,
    /// Cached configuration parsed, passed `apply_fn`, and committed its digest and ETag.
    Applied { sha256: String },
    /// Cached configuration disagrees with the startup-bound bootstrap listener settings and
    /// requires updating bootstrap config and restarting; `applied_hash` and `etag` remain uncommitted.
    RestartRequired { sha256: String, fields: Vec<String>, error: String },
    /// Reading, parsing, validating, or initializing the cached configuration failed;
    /// `applied_hash` and `etag` remain uncommitted so subsequent polls can retry recovery.
    Failed { sha256: Option<String>, error: String },
}

fn sanitize_config_error(err: seriesgate_core::ConfigError) -> String {
    // TOML parser errors can quote the offending line, including credentials.
    match err {
        seriesgate_core::ConfigError::ParseToml(error) => {
            let offset = error.span().map_or(0, |span| span.start);
            format!("invalid remote TOML near byte {offset}")
        }
        seriesgate_core::ConfigError::Matcher(_) => "invalid remote label matcher".to_owned(),
        seriesgate_core::ConfigError::Validation(_) => "remote configuration failed validation".to_owned(),
    }
}

#[derive(Debug, Clone)]
struct SyncState {
    etag: Option<String>,
    applied_hash: Option<String>,
    desired_hash: Option<String>,
    status: RemoteStatus,
    last_error: Option<String>,
    restart_required: bool,
    pending_restart_fields: Vec<String>,
}

/// Open HTTP remote-configuration pull and heartbeat client.
pub struct RemoteClient {
    cfg: RemoteConfig,
    heartbeat_url: Option<String>,
    usage_url: Option<String>,
    instance_id: String,
    version: String,
    client: reqwest::Client,
    disk_cache: Option<DiskCache>,
    bound_listeners: Option<ListenerSettings>,
    started_at: Instant,
    state: RwLock<SyncState>,
}

impl RemoteClient {
    /// Construct a new [`RemoteClient`] from [`RemoteConfig`].
    pub fn new(cfg: RemoteConfig, version: impl Into<String>) -> Result<Self, RemoteError> {
        let client = build_reqwest_client_with_mtls(cfg.ca_file.as_deref(), cfg.client_cert_file.as_deref(), cfg.client_key_file.as_deref(), 15)
            .map_err(|err| RemoteError::Tls(err.to_string()))?;

        let heartbeat_url = derive_heartbeat_url(&cfg);
        let usage_url = derive_usage_url(&cfg);
        let instance_id = cfg
            .instance_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "seriesgate-0".to_owned());
        let disk_cache = cfg.cache_dir.as_deref().map(DiskCache::new);

        Ok(Self {
            cfg,
            heartbeat_url,
            usage_url,
            instance_id,
            version: version.into(),
            client,
            disk_cache,
            bound_listeners: None,
            started_at: Instant::now(),
            state: RwLock::new(SyncState {
                etag: None,
                applied_hash: None,
                desired_hash: None,
                status: RemoteStatus::Healthy,
                last_error: None,
                restart_required: false,
                pending_restart_fields: Vec::new(),
            }),
        })
    }

    /// Enforce startup-bound listener settings against cached and pulled remote configurations.
    ///
    /// Any revision that changes startup-bound listener or transport settings is rejected
    /// fail-closed with `restart_required = true` rather than falsely acknowledged as applied.
    pub fn with_bound_listeners(mut self, bound_listeners: ListenerSettings) -> Self {
        self.bound_listeners = Some(bound_listeners);
        self
    }

    pub fn config(&self) -> &RemoteConfig {
        &self.cfg
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    pub fn heartbeat_url(&self) -> Option<&str> {
        self.heartbeat_url.as_deref()
    }

    pub fn usage_url(&self) -> Option<&str> {
        self.usage_url.as_deref()
    }

    /// Load a candidate configuration from disk cache on startup and commit its digest and ETag
    /// only after `apply_fn` succeeds.
    ///
    /// Disk-cache bytes are preserved even when parsing or runtime initialization fails so offline
    /// cold restarts retain last-known-good state, while `applied_hash` and `etag` stay unset so
    /// subsequent polls can fetch and retry the same revision once missing startup dependencies recover.
    pub async fn apply_cached_startup<F>(&self, apply_fn: F) -> CachedStartupOutcome
    where
        F: FnOnce(Config) -> Result<(), String>,
    {
        let Some(cache) = self.disk_cache.as_ref() else {
            return CachedStartupOutcome::None;
        };
        let cached = match cache.load() {
            Ok(Some(c)) => c,
            Ok(None) => return CachedStartupOutcome::None,
            Err(err) => {
                let msg = format!("failed to read remote config disk cache: {err}");
                warn!(error = %err, "failed to read remote config disk cache");
                self.record_fetch_error(msg.clone()).await;
                return CachedStartupOutcome::Failed { sha256: None, error: msg };
            }
        };

        let mut parsed = match Config::from_toml_str(&cached.toml) {
            Ok(c) => c,
            Err(err) => {
                let msg = sanitize_config_error(err);
                warn!(sha256 = %cached.sha256, error = %msg, "ignoring invalid cached remote config on disk");
                self.record_validation_error(cached.sha256.clone(), msg.clone()).await;
                return CachedStartupOutcome::Failed { sha256: Some(cached.sha256), error: msg };
            }
        };

        // Preserve bootstrap `[remote]` block if the cached artifact omits it so we never orphan the proxy.
        if parsed.remote.is_none() {
            parsed.remote = Some(self.cfg.clone());
        }

        if let Some(bound) = &self.bound_listeners {
            let changed = bound.diff(&parsed);
            if !changed.is_empty() {
                let msg = format!("restart required: listener settings changed ({})", changed.join(", "));
                warn!(sha256 = %cached.sha256, fields = ?changed, "ignoring cached remote config with restart-required listener changes");
                self.record_restart_required(cached.sha256.clone(), changed.clone(), msg.clone()).await;
                return CachedStartupOutcome::RestartRequired { sha256: cached.sha256, fields: changed, error: msg };
            }
        }

        if let Err(err) = apply_fn(parsed) {
            self.record_validation_error(cached.sha256.clone(), err.clone()).await;
            return CachedStartupOutcome::Failed { sha256: Some(cached.sha256), error: err };
        }

        {
            let mut guard = self.state.write().await;
            guard.applied_hash = Some(cached.sha256.clone());
            guard.desired_hash = Some(cached.sha256.clone());
            guard.etag = Some(cached.sha256.clone());
            guard.status = RemoteStatus::Healthy;
            guard.last_error = None;
            guard.restart_required = false;
            guard.pending_restart_fields.clear();
        }

        CachedStartupOutcome::Applied { sha256: cached.sha256 }
    }

    /// Perform one conditional `GET <remote.url>`, validate in memory, and invoke `apply_fn` on change.
    ///
    /// Invalid configurations or control-plane errors NEVER displace the currently running config.
    pub async fn poll_once<F>(&self, apply_fn: F) -> PollOutcome
    where
        F: FnOnce(Config) -> Result<(), String>,
    {
        let (etag, applied_hash) = {
            let guard = self.state.read().await;
            (guard.etag.clone(), guard.applied_hash.clone())
        };

        let mut req = self
            .client
            .get(&self.cfg.url)
            .header(header::ACCEPT, "application/toml")
            .header(header::USER_AGENT, format!("seriesgate/{}", self.version))
            .header(INSTANCE_HEADER, &self.instance_id);

        if let Some(tok) = self.load_bearer_token() {
            req = req.bearer_auth(tok.expose_secret());
        }
        if let Some(tag) = &etag {
            req = req.header(header::IF_NONE_MATCH, format!("\"{tag}\""));
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                let msg = format!("control-plane fetch failed: {err}");
                self.record_fetch_error(msg.clone()).await;
                return PollOutcome::FetchFailed { error: msg };
            }
        };

        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        if status == StatusCode::NOT_MODIFIED {
            // The retained ETag belongs to the applied revision. A rollback to that
            // revision can therefore acknowledge recovery without a response body.
            if etag.is_none() || applied_hash.is_none() {
                let error = "unexpected 304 without an applied revision".to_owned();
                self.record_fetch_error(error.clone()).await;
                return PollOutcome::FetchFailed { error };
            }
            let mut guard = self.state.write().await;
            guard.desired_hash = applied_hash;
            guard.status = RemoteStatus::Healthy;
            guard.last_error = None;
            guard.restart_required = false;
            guard.pending_restart_fields.clear();
            return PollOutcome::NotModified;
        }
        if !status.is_success() {
            let msg = format!("control plane returned HTTP {status}");
            self.record_fetch_error(msg.clone()).await;
            return PollOutcome::FetchFailed { error: msg };
        }

        let resp_etag = resp.headers().get(header::ETAG).and_then(|v| v.to_str().ok()).map(|s| s.trim().trim_matches('"').to_owned());

        let body = match resp.text().await {
            Ok(t) => t,
            Err(err) => {
                let msg = format!("failed reading remote config body: {err}");
                self.record_fetch_error(msg.clone()).await;
                return PollOutcome::FetchFailed { error: msg };
            }
        };

        let sha = sha256_hex(body.as_bytes());
        if applied_hash.as_deref() == Some(sha.as_str()) {
            let mut guard = self.state.write().await;
            guard.desired_hash = Some(sha.clone());
            guard.etag = resp_etag.or(Some(sha));
            if guard.status != RemoteStatus::Healthy || guard.restart_required {
                guard.status = RemoteStatus::Healthy;
                guard.last_error = None;
                guard.restart_required = false;
                guard.pending_restart_fields.clear();
            }
            return PollOutcome::NotModified;
        }

        let mut parsed = match Config::from_toml_str(&body) {
            Ok(c) => c,
            Err(err) => {
                let msg = sanitize_config_error(err);
                self.record_validation_error(sha.clone(), msg.clone()).await;
                return PollOutcome::ValidationFailed { sha256: sha, error: msg };
            }
        };

        // Preserve bootstrap `[remote]` block if the delivered artifact omits it so we never orphan the proxy.
        if parsed.remote.is_none() {
            parsed.remote = Some(self.cfg.clone());
        }

        if let Some(bound) = &self.bound_listeners {
            let changed = bound.diff(&parsed);
            if !changed.is_empty() {
                let msg = format!("restart required: listener settings changed ({})", changed.join(", "));
                warn!(sha256 = %sha, fields = ?changed, "rejecting remote config with restart-required listener changes");
                self.record_restart_required(sha.clone(), changed.clone(), msg.clone()).await;
                return PollOutcome::RestartRequired { sha256: sha, fields: changed, error: msg };
            }
        }

        if let Err(err) = apply_fn(parsed) {
            self.record_validation_error(sha.clone(), err.clone()).await;
            return PollOutcome::ValidationFailed { sha256: sha, error: err };
        }

        if let Some(cache) = &self.disk_cache
            && let Err(err) = cache.save(&body, &sha)
        {
            warn!(error = %err, "failed to persist remote config to disk cache");
        }

        {
            let mut guard = self.state.write().await;
            guard.applied_hash = Some(sha.clone());
            guard.desired_hash = Some(sha.clone());
            guard.etag = resp_etag.or_else(|| Some(sha.clone()));
            guard.status = RemoteStatus::Healthy;
            guard.last_error = None;
            guard.restart_required = false;
            guard.pending_restart_fields.clear();
        }

        info!(sha256 = %sha, instance_id = %self.instance_id, "applied remote seriesgate configuration");
        PollOutcome::Applied { sha256: sha }
    }

    /// Send a status & telemetry heartbeat to the control plane (`POST <heartbeat_url>`).
    pub async fn send_heartbeat(&self, pools: usize, policies: usize, counters: HeartbeatCounters) -> Result<(), RemoteError> {
        let Some(url) = &self.heartbeat_url else {
            return Ok(());
        };

        let snapshot = self.state.read().await.clone();
        let payload = HeartbeatPayload {
            instance_id: self.instance_id.clone(),
            version: self.version.clone(),
            applied_hash: snapshot.applied_hash.clone(),
            desired_hash: snapshot.desired_hash.clone(),
            status: snapshot.status,
            last_error: snapshot.last_error,
            restart_required: snapshot.restart_required,
            pending_restart_fields: snapshot.pending_restart_fields,
            uptime_secs: self.started_at.elapsed().as_secs(),
            pools,
            policies,
            counters,
        };

        let mut req =
            self.client.post(url).header(header::USER_AGENT, format!("seriesgate/{}", self.version)).header(INSTANCE_HEADER, &self.instance_id).json(&payload);

        if let Some(hash) = &snapshot.applied_hash {
            req = req.header(ARTIFACT_HEADER, hash);
        }
        if let Some(tok) = self.load_bearer_token() {
            req = req.bearer_auth(tok.expose_secret());
        }

        let resp = req.send().await.map_err(|err| RemoteError::Http(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(RemoteError::Http(format!("heartbeat endpoint returned HTTP {}", resp.status())));
        }
        Ok(())
    }

    /// Send a bounded Adaptive Metrics demand & supply delta report (`POST <usage_url>`).
    pub async fn send_usage(&self, mut payload: UsagePayload) -> Result<(), RemoteError> {
        let Some(url) = &self.usage_url else {
            return Ok(());
        };
        let snapshot = self.state.read().await.clone();
        payload.instance_id = self.instance_id.clone();
        payload.version = self.version.clone();
        payload.applied_hash = snapshot.applied_hash.clone();

        let mut req =
            self.client.post(url).header(header::USER_AGENT, format!("seriesgate/{}", self.version)).header(INSTANCE_HEADER, &self.instance_id).json(&payload);

        if let Some(hash) = &snapshot.applied_hash {
            req = req.header(ARTIFACT_HEADER, hash);
        }
        if let Some(tok) = self.load_bearer_token() {
            req = req.bearer_auth(tok.expose_secret());
        }

        let resp = req.send().await.map_err(|err| RemoteError::Http(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(RemoteError::Http(format!("usage endpoint returned HTTP {}", resp.status())));
        }
        Ok(())
    }

    /// Snapshot current applied hash and sync status (useful for tests & diagnostics).
    pub async fn status_snapshot(&self) -> (Option<String>, RemoteStatus, Option<String>) {
        let guard = self.state.read().await;
        (guard.applied_hash.clone(), guard.status, guard.last_error.clone())
    }

    /// Snapshot current `restart_required` flag and pending restart field list.
    pub async fn restart_status(&self) -> (bool, Vec<String>) {
        let guard = self.state.read().await;
        (guard.restart_required, guard.pending_restart_fields.clone())
    }

    fn load_bearer_token(&self) -> Option<SecretString> {
        if let Some(path) = &self.cfg.bearer_token_file
            && let Ok(raw) = fs::read_to_string(path)
        {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(SecretString::from(trimmed.to_owned()));
            }
        }
        self.cfg.bearer_token.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|s| SecretString::from(s.to_owned()))
    }

    async fn record_fetch_error(&self, error: String) {
        let mut guard = self.state.write().await;
        guard.status = RemoteStatus::Degraded;
        guard.last_error = Some(error);
    }

    async fn record_validation_error(&self, desired_hash: String, error: String) {
        let mut guard = self.state.write().await;
        guard.desired_hash = Some(desired_hash);
        guard.status = RemoteStatus::ReloadFailed;
        guard.last_error = Some(error);
        guard.restart_required = false;
        guard.pending_restart_fields.clear();
    }

    async fn record_restart_required(&self, desired_hash: String, fields: Vec<String>, error: String) {
        let mut guard = self.state.write().await;
        guard.desired_hash = Some(desired_hash);
        guard.status = RemoteStatus::ReloadFailed;
        guard.last_error = Some(error);
        guard.restart_required = true;
        guard.pending_restart_fields = fields;
    }
}
