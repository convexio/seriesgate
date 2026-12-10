//! Hot-reloadable runtime state (`ArcSwap`) for Seriesgate.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use arc_swap::{ArcSwap, Guard};
use seriesgate_backfeed::BackfeedBridge;
use seriesgate_core::Config;
use seriesgate_identity::tls::build_reqwest_client;
use seriesgate_identity::{CallerVerifier, GroupResolver, LdapGroupResolver, NoopGroupResolver};

use crate::metrics::Metrics;

/// Immutable runtime snapshot swapped atomically on SIGHUP config reload.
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

/// Top-level shared application state passed to Axum handlers.
pub struct AppState {
    runtime: ArcSwap<RuntimeState>,
    pub metrics: Arc<Metrics>,
    config_path: Option<PathBuf>,
}

impl AppState {
    /// Create a new [`AppState`] backed by an optional on-disk config path for SIGHUP reload.
    pub fn new(initial: RuntimeState, config_path: Option<PathBuf>) -> Self {
        Self { runtime: ArcSwap::from_pointee(initial), metrics: Arc::new(Metrics::new()), config_path }
    }

    /// Load a snapshot of the active [`RuntimeState`] lock-free.
    pub fn runtime(&self) -> Guard<Arc<RuntimeState>> {
        self.runtime.load()
    }

    /// Atomically replace the active [`RuntimeState`].
    pub fn swap_runtime(&self, next: RuntimeState) {
        self.runtime.store(Arc::new(next));
    }

    /// Reload configuration from disk, preserving the last-known-good state on any error.
    pub fn reload_from_disk(&self) -> Result<(), String> {
        let Some(path) = self.config_path.as_deref() else {
            return Err("no config path configured for reload".to_owned());
        };
        match load_config_file(path).and_then(RuntimeState::from_config) {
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
