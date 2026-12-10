//! Core configuration schema, policy model, and validation for Seriesgate.
//!
//! This crate intentionally stays pure and runtime-free so external control planes
//! (such as Strataplane) can validate rendered Seriesgate configurations offline.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Validation error returned when a Seriesgate configuration is malformed.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to parse TOML configuration: {0}")]
    ParseToml(#[from] toml::de::Error),

    #[error("configuration validation failed: {0}")]
    Validation(String),
}

/// Top-level Seriesgate configuration document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// Listen address for the Prometheus-compatible HTTP proxy (e.g. `0.0.0.0:9090`).
    #[serde(default = "default_listen")]
    pub listen: String,

    /// Listen address for Seriesgate self-metrics and health endpoints (e.g. `0.0.0.0:9091`).
    #[serde(default = "default_metrics_listen")]
    pub metrics_listen: String,

    /// Named upstream Thanos Query / Query Frontend pools.
    #[serde(default)]
    pub pools: BTreeMap<String, PoolConfig>,
}

/// Upstream query pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Base HTTP(S) URL of the upstream Thanos Query Frontend or Query endpoint.
    pub url: String,

    /// Optional query timeout in seconds for this pool.
    #[serde(default = "default_pool_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_listen() -> String {
    "0.0.0.0:9090".to_owned()
}

fn default_metrics_listen() -> String {
    "0.0.0.0:9091".to_owned()
}

fn default_pool_timeout_secs() -> u64 {
    30
}

impl Config {
    /// Parse and validate a Seriesgate TOML configuration string.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate structural invariants on the configuration.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.listen.trim().is_empty() {
            return Err(ConfigError::Validation("listen address must not be empty".to_owned()));
        }
        if self.metrics_listen.trim().is_empty() {
            return Err(ConfigError::Validation("metrics_listen address must not be empty".to_owned()));
        }
        for (name, pool) in &self.pools {
            if name.trim().is_empty() {
                return Err(ConfigError::Validation("pool name must not be empty".to_owned()));
            }
            if !(pool.url.starts_with("http://") || pool.url.starts_with("https://")) {
                return Err(ConfigError::Validation(format!("pool '{name}' url must start with http:// or https://")));
            }
            if pool.timeout_secs == 0 {
                return Err(ConfigError::Validation(format!("pool '{name}' timeout_secs must be greater than zero")));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_minimal_config() {
        let raw = r#"
listen = "127.0.0.1:9090"

[pools.operational]
url = "http://thanos-qfe-ops.example.internal:9090"
timeout_secs = 15

[pools.analytical]
url = "http://thanos-qfe-ana.example.internal:9090"
timeout_secs = 120
"#;
        let cfg = Config::from_toml_str(raw).expect("valid config should parse");
        assert_eq!(cfg.pools.len(), 2);
        assert_eq!(cfg.pools["operational"].timeout_secs, 15);
    }

    #[test]
    fn rejects_invalid_pool_url() {
        let raw = r#"
[pools.bad]
url = "ftp://invalid.example.internal"
"#;
        let err = Config::from_toml_str(raw).expect_err("invalid scheme must fail validation");
        assert!(err.to_string().contains("http:// or https://"));
    }
}
