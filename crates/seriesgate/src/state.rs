//! Hot-reloadable runtime state (`ArcSwap`) for Seriesgate.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use arc_swap::{ArcSwap, Guard};
use seriesgate_aggregate::AggregateEngine;
use seriesgate_backfeed::BackfeedBridge;
use seriesgate_core::{Config, ListenerSettings};
use seriesgate_identity::tls::build_reqwest_client;
use seriesgate_identity::{CallerVerifier, GroupResolver, LdapGroupResolver, NoopGroupResolver};

use crate::metrics::Metrics;
use crate::usage::UsageTracker;

/// Immutable runtime snapshot swapped atomically on SIGHUP or remote config reload.
pub struct RuntimeState {
    pub config: Config,
    pub verifier: CallerVerifier,
    pub group_resolver: Arc<dyn GroupResolver>,
    pub pool_clients: BTreeMap<String, reqwest::Client>,
    pub backfeed: Option<Arc<BackfeedBridge>>,
}

impl RuntimeState {
    /// Build runtime state from a validated [`Config`], resolving secret references and initializing LDAPS if configured.
    pub fn from_config(mut config: Config) -> Result<Self, String> {
        config.resolve_secrets().map_err(|err| err.to_string())?;
        let group_resolver: Arc<dyn GroupResolver> = match &config.ldap {
            Some(ldap_cfg) => Arc::new(LdapGroupResolver::new(ldap_cfg.clone()).map_err(|err| err.to_string())?),
            None => Arc::new(NoopGroupResolver),
        };
        Self::from_config_with_resolver(config, group_resolver)
    }

    /// Build runtime state with a caller-supplied [`GroupResolver`] (useful for deterministic tests).
    pub fn from_config_with_resolver(mut config: Config, group_resolver: Arc<dyn GroupResolver>) -> Result<Self, String> {
        config.resolve_secrets().map_err(|err| err.to_string())?;
        config.validate().map_err(|err| err.to_string())?;
        let verifier = CallerVerifier::from_config(config.auth.clone(), &config.backfeed).map_err(|err| err.to_string())?;

        let mut pool_clients = BTreeMap::new();
        for (name, pool) in &config.pools {
            let timeout_secs = (pool.effective_timeout().as_millis() / 1000).max(1);
            let client = build_reqwest_client(pool.ca_file.as_deref(), timeout_secs).map_err(|err| format!("pool '{name}' HTTP client: {err}"))?;
            pool_clients.insert(name.clone(), client);
        }

        let backfeed = if config.backfeed.enabled {
            Some(Arc::new(BackfeedBridge::new(config.backfeed.clone()).map_err(|err| format!("backfeed init: {err}"))?))
        } else {
            None
        };

        Ok(Self { config, verifier, group_resolver, pool_clients, backfeed })
    }
}

/// Active serving topology configured at process startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServingMode {
    /// HTTP/HTTPS Prometheus query proxy only (`--mode proxy` with `[store_filter]` disabled).
    #[default]
    Proxy,
    /// HTTP/HTTPS proxy co-hosted with the Thanos StoreAPI gRPC filter (`--mode proxy` with `[store_filter].enabled = true`).
    ProxyAndStoreFilter,
    /// Dedicated Thanos StoreAPI gRPC filter only (`--mode store-filter`).
    StoreFilter,
}

impl ServingMode {
    /// Whether this serving topology requires configured HTTP upstream query pools.
    pub const fn requires_http_pools(self) -> bool {
        matches!(self, Self::Proxy | Self::ProxyAndStoreFilter)
    }

    /// Whether this serving topology requires an initialized Thanos StoreAPI listener.
    pub const fn requires_store_filter(self) -> bool {
        matches!(self, Self::ProxyAndStoreFilter | Self::StoreFilter)
    }
}

/// Top-level shared application state passed to Axum handlers.
pub struct AppState {
    runtime: ArcSwap<RuntimeState>,
    store_config: Arc<ArcSwap<Config>>,
    bound_listeners: ListenerSettings,
    pub metrics: Arc<Metrics>,
    pub usage: Arc<UsageTracker>,
    aggregator: RwLock<Option<Arc<AggregateEngine>>>,
    instance_id: String,
    config_path: Option<PathBuf>,
    serving_mode: ServingMode,
    store_filter_ready: AtomicBool,
}

impl AppState {
    /// Create a new [`AppState`] backed by an optional on-disk config path for SIGHUP reload.
    pub fn new(initial: RuntimeState, config_path: Option<PathBuf>) -> Self {
        let bound_listeners = ListenerSettings::from_config(&initial.config);
        let store_config = Arc::new(ArcSwap::from_pointee(initial.config.clone()));
        let instance_id = initial
            .config
            .remote
            .as_ref()
            .and_then(|r| r.instance_id.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "seriesgate-0".to_owned());
        let agg = if initial.config.aggregator.enabled {
            AggregateEngine::new(initial.config.aggregator.clone(), instance_id.clone()).ok().map(Arc::new)
        } else {
            None
        };
        Self {
            runtime: ArcSwap::from_pointee(initial),
            store_config,
            bound_listeners,
            metrics: Arc::new(Metrics::new()),
            usage: Arc::new(UsageTracker::new()),
            aggregator: RwLock::new(agg),
            instance_id,
            config_path,
            serving_mode: ServingMode::Proxy,
            store_filter_ready: AtomicBool::new(false),
        }
    }

    /// Return the startup-bound listener settings captured at process initialization.
    pub fn bound_listeners(&self) -> &ListenerSettings {
        &self.bound_listeners
    }

    /// Return a shared hot-reloaded [`Config`] handle updated atomically on every [`Self::swap_runtime`],
    /// used by the co-hosted or standalone Thanos StoreAPI gRPC LBAC filter.
    pub fn store_config_handle(&self) -> Arc<ArcSwap<Config>> {
        Arc::clone(&self.store_config)
    }

    /// Configure the active startup [`ServingMode`] evaluated by `/readyz`.
    pub fn with_serving_mode(mut self, mode: ServingMode) -> Self {
        self.serving_mode = mode;
        self
    }

    /// Return the active startup [`ServingMode`].
    pub fn serving_mode(&self) -> ServingMode {
        self.serving_mode
    }

    /// Return whether the Thanos StoreAPI gRPC listener is currently bound and initialized.
    pub fn is_store_filter_ready(&self) -> bool {
        self.store_filter_ready.load(Ordering::Acquire)
    }

    /// Update the readiness state of the Thanos StoreAPI gRPC listener.
    pub fn set_store_filter_ready(&self, ready: bool) {
        self.store_filter_ready.store(ready, Ordering::Release);
    }

    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Load a snapshot of the active [`RuntimeState`] lock-free.
    pub fn runtime(&self) -> Guard<Arc<RuntimeState>> {
        self.runtime.load()
    }

    /// Return the active [`AggregateEngine`] when `[aggregator].enabled = true`.
    pub fn aggregator(&self) -> Option<Arc<AggregateEngine>> {
        self.aggregator.read().expect("aggregator lock poisoned").clone()
    }

    /// Atomically replace the active [`RuntimeState`] and hot-reload [`AggregateEngine`] in place
    /// so cumulative counter accumulators are preserved across config updates.
    pub fn swap_runtime(&self, next: RuntimeState) {
        let agg_cfg = next.config.aggregator.clone();
        {
            let mut guard = self.aggregator.write().expect("aggregator lock poisoned");
            if agg_cfg.enabled {
                if let Some(existing) = guard.as_ref() {
                    if let Err(err) = existing.update_config(agg_cfg) {
                        tracing::warn!(error = %err, "failed to update aggregator config in place");
                    }
                } else if let Ok(engine) = AggregateEngine::new(agg_cfg, self.instance_id.clone()) {
                    *guard = Some(Arc::new(engine));
                }
            } else {
                *guard = None;
            }
        }
        let next_store_cfg = Arc::new(next.config.clone());
        self.runtime.store(Arc::new(next));
        self.store_config.store(next_store_cfg);
        // Wake usage flush loop so updated `usage.flush_interval` / `enabled` takes effect immediately.
        self.usage.urgent_notifier().notify_one();
    }

    /// Reload configuration from disk, preserving the last-known-good state on any error
    /// or restart-required listener setting change.
    pub fn reload_from_disk(&self) -> Result<(), String> {
        let Some(path) = self.config_path.as_deref() else {
            return Err("no config path configured for reload".to_owned());
        };
        let next = load_config_file(path).and_then(|cfg| {
            let changed = self.bound_listeners.diff(&cfg);
            if !changed.is_empty() {
                return Err(format!("restart required: listener settings changed ({})", changed.join(", ")));
            }
            RuntimeState::from_config(cfg)
        });
        match next {
            Ok(next) => {
                self.swap_runtime(next);
                self.metrics.inc_reload("ok");
                Ok(())
            }
            Err(err) => {
                self.metrics.inc_reload("error");
                Err(err)
            }
        }
    }
}

/// Read, parse, and validate a Seriesgate TOML configuration file from disk.
pub fn load_config_file(path: &Path) -> Result<Config, String> {
    let raw = fs::read_to_string(path).map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    Config::from_toml_str(&raw).map_err(|err| err.to_string())
}
