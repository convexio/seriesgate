//! Declarative TOML configuration schema and offline validation for Seriesgate.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::dnf::{ConjunctiveClause, DnfPolicy};
use crate::duration::PromDuration;
use crate::matcher::{LabelMatcher, MatcherError, compile_anchored_regex};
use crate::routing::{CallerClass, EndpointKind};

/// Validation error returned when a Seriesgate configuration is malformed.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to parse TOML configuration: {0}")]
    ParseToml(#[from] toml::de::Error),

    #[error("invalid matcher in configuration: {0}")]
    Matcher(#[from] MatcherError),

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

    /// Optional inbound TLS / mTLS server configuration for the proxy listener.
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,

    /// Authentication settings for interactive users and Grafana alerting.
    #[serde(default)]
    pub auth: AuthConfig,

    /// Optional LDAPS group resolution settings.
    #[serde(default)]
    pub ldap: Option<LdapConfig>,

    /// Named upstream Thanos Query / Query Frontend pools.
    #[serde(default)]
    pub pools: BTreeMap<String, PoolConfig>,

    /// Ordered query dispatching rules (first match wins; fail-closed if none matches).
    #[serde(default)]
    pub routes: Vec<RouteRule>,

    /// Optional cross-tier range-query splitting & matrix stitching across hot/cold pools.
    #[serde(default)]
    pub split: Option<SplitConfig>,

    /// Optional Thanos StoreAPI gRPC LBAC filter (`--mode store-filter` or co-hosted).
    #[serde(default)]
    pub store_filter: Option<StoreFilterConfig>,

    /// Global deny matchers intersected into every non-admin access policy.
    #[serde(default)]
    pub global_deny: BTreeMap<String, String>,

    /// Group- or folder-bound LBAC access policies.
    #[serde(default)]
    pub policies: Vec<AccessPolicy>,

    /// Query cost and safety guardrails.
    #[serde(default)]
    pub guardrails: GuardrailsConfig,

    /// Grafana Remote Write backfeed bridge to Thanos Receive.
    #[serde(default)]
    pub backfeed: BackfeedConfig,

    /// Optional remote-configuration pull and heartbeat settings (Phase 2).
    #[serde(default)]
    pub remote: Option<RemoteConfig>,
}

/// Default periodic TLS certificate/key/CA reload interval (`30s`).
pub const DEFAULT_TLS_RELOAD_INTERVAL_SECS: u64 = 30;

/// Optional inbound TLS / mTLS server configuration for the proxy or StoreAPI listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerTlsConfig {
    /// Path to PEM-encoded server certificate chain.
    pub cert_file: String,
    /// Path to PEM-encoded server private key (PKCS#8, RSA, or EC).
    pub key_file: String,
    /// Optional PEM-encoded client CA bundle for mTLS verification.
    #[serde(default)]
    pub client_ca_file: Option<String>,
    /// Require a verified client certificate on every TLS connection (requires `client_ca_file`).
    #[serde(default)]
    pub require_client_cert: bool,
    /// Periodic interval for polling TLS PEM files on disk for zero-downtime hot-reload.
    /// Defaults to `30s` when unset; set to `0s` to disable periodic polling (SIGHUP still reloads).
    #[serde(default)]
    pub reload_interval: Option<PromDuration>,
}

impl ServerTlsConfig {
    /// Effective certificate/key/client-CA reload polling interval (`None` when disabled via `0s`).
    pub fn effective_reload_interval(&self) -> Option<std::time::Duration> {
        match self.reload_interval {
            Some(d) if d.is_zero() => None,
            Some(d) => Some(d.as_std()),
            None => Some(std::time::Duration::from_secs(DEFAULT_TLS_RELOAD_INTERVAL_SECS)),
        }
    }
}

/// Optional outbound TLS / mTLS client configuration for upstream connections (e.g. StoreAPI gRPC).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UpstreamTlsConfig {
    /// Optional PEM-encoded CA bundle for verifying the upstream server certificate.
    #[serde(default)]
    pub ca_file: Option<String>,
    /// Optional PEM-encoded client certificate chain for upstream mTLS authentication.
    #[serde(default)]
    pub client_cert_file: Option<String>,
    /// Optional PEM-encoded client private key for upstream mTLS authentication.
    #[serde(default)]
    pub client_key_file: Option<String>,
    /// Optional TLS SNI / server hostname override when verifying the upstream certificate.
    #[serde(default)]
    pub server_name: Option<String>,
}

/// Supported interactive caller authentication modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    /// Require verified OIDC JWT (`Authorization: Bearer` / `X-ID-Token`).
    Oidc,
    /// Require signed `X-Grafana-Id` JWT.
    GrafanaId,
    /// Require transport-authenticated `X-Grafana-User` (mTLS or bearer secret).
    #[default]
    TrustedHeader,
    /// Accept OIDC JWT first, falling back to transport-authenticated `X-Grafana-User`.
    OidcOrTrustedHeader,
}

/// Authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default)]
    pub mode: AuthMode,
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    #[serde(default)]
    pub grafana_id: Option<OidcConfig>,
    #[serde(default)]
    pub trusted_header: TrustedHeaderConfig,
    #[serde(default)]
    pub alerting: AlertingAuthConfig,
}

/// OIDC / JWKS JWT verification settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcConfig {
    pub jwks_url: String,
    pub issuer: String,
    #[serde(default)]
    pub audience: Option<String>,
    #[serde(default = "default_username_claim")]
    pub username_claim: String,
    #[serde(default)]
    pub groups_claim: Option<String>,
    #[serde(default)]
    pub ca_file: Option<String>,
}

/// Transport-authenticated `X-Grafana-User` configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedHeaderConfig {
    #[serde(default = "default_user_header")]
    pub user_header: String,
    #[serde(default)]
    pub require_mtls: bool,
    #[serde(default)]
    pub bearer_tokens: Vec<String>,
}

impl Default for TrustedHeaderConfig {
    fn default() -> Self {
        Self { user_header: default_user_header(), require_mtls: false, bearer_tokens: Vec::new() }
    }
}

/// Grafana Unified Alerting (`FromAlert: true`) authentication and scoping settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertingAuthConfig {
    #[serde(default)]
    pub bearer_tokens: Vec<String>,
    #[serde(default = "default_folder_header")]
    pub folder_header: String,
    #[serde(default)]
    pub allow_unscoped: bool,
}

impl Default for AlertingAuthConfig {
    fn default() -> Self {
        Self { bearer_tokens: Vec::new(), folder_header: default_folder_header(), allow_unscoped: false }
    }
}

/// Enterprise LDAP directory flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LdapSchema {
    /// NetIQ eDirectory (`groupMembership` DNs on the user entry).
    #[default]
    Edirectory,
    /// Microsoft Active Directory (`memberOf` / optional nested chain).
    ActiveDirectory,
    /// OpenLDAP (`groupOfNames` reverse lookup or `memberOf`).
    Openldap,
}

/// LDAPS group resolver configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LdapConfig {
    pub url: String,
    #[serde(default)]
    pub ca_file: Option<String>,
    pub bind_dn: String,
    pub bind_password: String,
    #[serde(default)]
    pub schema: LdapSchema,
    pub user_base_dn: String,
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    #[serde(default)]
    pub group_base_dn: Option<String>,
    #[serde(default)]
    pub group_filter: Option<String>,
    #[serde(default = "default_group_attr")]
    pub group_attr: String,
    #[serde(default)]
    pub nested_groups: bool,
    #[serde(default = "default_ldap_cache_ttl")]
    pub cache_ttl: PromDuration,
    #[serde(default = "default_ldap_neg_cache_ttl")]
    pub negative_cache_ttl: PromDuration,
    #[serde(default = "default_true")]
    pub fail_closed: bool,
}

/// Upstream Thanos Query / Query Frontend pool settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Base HTTP(S) URL of the upstream Thanos Query Frontend or Query endpoint.
    pub url: String,

    /// Query timeout (supports Prometheus duration syntax e.g. `15s`, `2m`).
    #[serde(default = "default_pool_timeout")]
    pub timeout: PromDuration,

    /// Legacy seconds alias accepted for backwards compatibility.
    #[serde(default)]
    pub timeout_secs: Option<u64>,

    /// Optional Thanos `max_source_resolution` override (`0s`, `5m`, `1h`, `auto`).
    #[serde(default)]
    pub max_source_resolution: Option<String>,

    /// Optional Thanos `partial_response` override.
    #[serde(default)]
    pub partial_response: Option<bool>,

    /// Optional Thanos `engine` override (`thanos` or `prometheus`).
    #[serde(default)]
    pub engine: Option<String>,

    /// Enforce `dedup=true` and strip client-supplied `replicaLabels[]`.
    #[serde(default = "default_true")]
    pub enforce_dedup: bool,

    /// Optional custom CA bundle path for upstream TLS verification.
    #[serde(default)]
    pub ca_file: Option<String>,
}

impl PoolConfig {
    /// Effective timeout duration, honoring `timeout_secs` if explicitly provided.
    pub fn effective_timeout(&self) -> PromDuration {
        if let Some(secs) = self.timeout_secs { PromDuration::from_secs(secs) } else { self.timeout }
    }
}

/// Ordered query routing rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteRule {
    pub name: String,
    #[serde(default)]
    pub when: RoutePredicate,
    pub pool: String,
}

/// Matching predicate for a [`RouteRule`]. All specified fields are ANDed.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RoutePredicate {
    #[serde(default)]
    pub caller: Option<CallerClass>,
    #[serde(default)]
    pub endpoints: Vec<EndpointKind>,
    #[serde(default)]
    pub max_age: Option<PromDuration>,
    #[serde(default)]
    pub min_age: Option<PromDuration>,
    #[serde(default)]
    pub max_span: Option<PromDuration>,
    #[serde(default)]
    pub min_span: Option<PromDuration>,
    #[serde(default)]
    pub tenant_regexes: Vec<String>,
}

/// Group- or folder-bound LBAC policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessPolicy {
    pub name: String,
    /// LDAP group DNs / CNs or OIDC group names that grant this policy.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Grafana alerting folders (`X-Rule-Folder`) that grant this policy during `FromAlert` evaluation.
    #[serde(default)]
    pub folders: Vec<String>,
    /// Allowed conjunctive label-matcher clauses (unioned together). An empty map `{}` grants unrestricted access.
    #[serde(default)]
    pub allow: Vec<BTreeMap<String, String>>,
    /// Explicit deny matchers intersected into every `allow` clause of this policy.
    #[serde(default)]
    pub deny: BTreeMap<String, String>,
    /// Permit access to admin-only endpoints (`/api/v1/stores`, `/targets`, `/status/tsdb`, `/query*_explain`).
    #[serde(default)]
    pub admin_endpoints: bool,
}

/// Query safety and cardinality guardrails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailsConfig {
    /// Maximum `(end - start) / step` data points per range query (`0` disables).
    #[serde(default = "default_max_query_points")]
    pub max_query_points: u64,
    /// Default lookback window injected on `/series`, `/labels`, `/label/*/values` when omitted.
    #[serde(default = "default_metadata_lookback")]
    pub default_metadata_lookback: PromDuration,
    /// Hard cap on metadata endpoint lookback window.
    #[serde(default = "default_max_metadata_lookback")]
    pub max_metadata_lookback: PromDuration,
    /// Reject selectors matching `__name__=~".*"` or `.+` with no other selective matcher.
    #[serde(default = "default_true")]
    pub reject_unbounded_metric_regex: bool,
    /// Maximum expanded `match[]` parameters before rejecting a metadata query.
    #[serde(default = "default_max_dnf_match_fanout")]
    pub max_dnf_match_fanout: usize,
    /// Opt-in bounded `(sel{c1} or sel{c2})` rewriting for bare instant-vector multi-scope queries.
    /// Defaults to `false` (strict fail-closed on ambiguous multi-dimensional DNF).
    #[serde(default)]
    pub allow_or_rewrite: bool,
    /// Maximum OR clauses allowed when `allow_or_rewrite = true`.
    #[serde(default = "default_max_or_clauses")]
    pub max_or_clauses: usize,
}

impl Default for GuardrailsConfig {
    fn default() -> Self {
        Self {
            max_query_points: default_max_query_points(),
            default_metadata_lookback: default_metadata_lookback(),
            max_metadata_lookback: default_max_metadata_lookback(),
            reject_unbounded_metric_regex: true,
            max_dnf_match_fanout: default_max_dnf_match_fanout(),
            allow_or_rewrite: false,
            max_or_clauses: default_max_or_clauses(),
        }
    }
}

/// HA Grafana deduplication mode for remote-write backfeeding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackfeedDedupMode {
    /// Stamp `replica_label` so Thanos Query deduplicates natively (stateless, recommended).
    #[default]
    ReplicaStamp,
    /// Sliding-window deduplication on `(series_fingerprint, quantized_ts)` plus idempotent `409`.
    Coalesce,
}

/// Grafana Remote Write backfeed configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfeedConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_backfeed_endpoints")]
    pub endpoints: Vec<String>,
    #[serde(default)]
    pub bearer_tokens: Vec<String>,
    #[serde(default)]
    pub allowed_metrics: Vec<String>,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_max_labels_per_series")]
    pub max_labels_per_series: usize,
    #[serde(default = "default_max_label_value_len")]
    pub max_label_value_len: usize,
    #[serde(default = "default_replica_label")]
    pub replica_label: String,
    #[serde(default)]
    pub dedup_mode: BackfeedDedupMode,
    #[serde(default = "default_coalesce_window")]
    pub coalesce_window: PromDuration,
    #[serde(default = "default_tenant_header")]
    pub tenant_header: String,
    #[serde(default)]
    pub default_tenant: Option<String>,
    #[serde(default)]
    pub routes: Vec<BackfeedRoute>,
    /// Synthesize Prometheus-compatible `ALERTS_FOR_STATE` time series from accepted
    /// `GRAFANA_ALERTS` / `ALERTS` state transitions (first-seen firing Unix epoch seconds).
    #[serde(default)]
    pub synthesize_alerts_for_state: bool,
    /// TTL for cached `ALERTS_FOR_STATE` first-seen firing timestamps (defaults to `24h`).
    #[serde(default)]
    pub alerts_for_state_ttl: Option<PromDuration>,
}

/// Default TTL for synthetic `ALERTS_FOR_STATE` state tracking (`24h`).
pub const DEFAULT_ALERTS_FOR_STATE_TTL_SECS: u64 = 86_400;

impl BackfeedConfig {
    /// Effective TTL for synthetic `ALERTS_FOR_STATE` first-seen timestamps (`24h` when unset).
    pub fn effective_alerts_for_state_ttl(&self) -> PromDuration {
        self.alerts_for_state_ttl.unwrap_or_else(|| PromDuration::from_secs(DEFAULT_ALERTS_FOR_STATE_TTL_SECS))
    }
}

impl Default for BackfeedConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoints: default_backfeed_endpoints(),
            bearer_tokens: Vec::new(),
            allowed_metrics: Vec::new(),
            max_body_bytes: default_max_body_bytes(),
            max_labels_per_series: default_max_labels_per_series(),
            max_label_value_len: default_max_label_value_len(),
            replica_label: default_replica_label(),
            dedup_mode: BackfeedDedupMode::ReplicaStamp,
            coalesce_window: default_coalesce_window(),
            tenant_header: default_tenant_header(),
            default_tenant: None,
            routes: Vec::new(),
            synthesize_alerts_for_state: false,
            alerts_for_state_ttl: None,
        }
    }
}

/// Routing rule partitioning remote-write series to a Thanos Receive ring and tenant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackfeedRoute {
    #[serde(default, rename = "match")]
    pub match_labels: BTreeMap<String, String>,
    pub receive_url: String,
    pub tenant: String,
}

/// Cross-tier range-query splitting & matrix stitching configuration (`[split]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitConfig {
    /// Enable cross-tier splitting for `/api/v1/query_range` spanning `boundary_age`.
    #[serde(default)]
    pub enabled: bool,
    /// Age relative to `now` separating `cold_pool` (older) and `hot_pool` (recent), e.g. `24h` or `9d`.
    pub boundary_age: PromDuration,
    /// Pool serving timestamps `>= split_ts` (e.g. Receive-only operational tier).
    pub hot_pool: String,
    /// Pool serving timestamps `< split_ts` (e.g. Store Gateway analytical tier).
    pub cold_pool: String,
    /// Minimum requested `[start, end]` span before splitting triggers (default `1h`).
    #[serde(default = "default_min_split_span")]
    pub min_split_span: PromDuration,
}

fn default_min_split_span() -> PromDuration {
    PromDuration::from_secs(3_600)
}

/// Optional Thanos StoreAPI gRPC LBAC filter configuration (`[store_filter]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreFilterConfig {
    /// Enable the Thanos StoreAPI gRPC LBAC filter server.
    #[serde(default)]
    pub enabled: bool,
    /// gRPC HTTP/2 listen address (e.g. `0.0.0.0:10901`).
    #[serde(default = "default_store_filter_listen")]
    pub listen: String,
    /// Upstream Thanos StoreAPI HTTP/2 endpoint URL (e.g. `http://thanos-store:10901` or `https://thanos-store:10901`).
    pub upstream_url: String,
    /// gRPC metadata header carrying caller group DNs/names (comma- or semicolon-separated, or repeated).
    #[serde(default = "default_store_groups_header")]
    pub groups_header: String,
    /// gRPC metadata header carrying Grafana alerting folder (`X-Rule-Folder`).
    #[serde(default = "default_store_folder_header")]
    pub folder_header: String,
    /// Optional static group list for a dedicated single-scope StoreAPI filter sidecar.
    #[serde(default)]
    pub static_groups: Vec<String>,
    /// Optional inbound TLS / mTLS configuration for the StoreAPI HTTP/2 listener (with live hot-reload).
    #[serde(default)]
    pub tls: Option<ServerTlsConfig>,
    /// Optional outbound TLS / mTLS client configuration for the upstream StoreAPI endpoint.
    #[serde(default)]
    pub upstream_tls: Option<UpstreamTlsConfig>,
}

fn default_store_filter_listen() -> String {
    "0.0.0.0:10901".to_owned()
}

fn default_store_groups_header() -> String {
    "x-seriesgate-groups".to_owned()
}

fn default_store_folder_header() -> String {
    "x-seriesgate-folder".to_owned()
}

/// Optional open HTTP remote-config pull & heartbeat settings (Phase 2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteConfig {
    /// Config pull URL (e.g. `https://control-plane.example.internal/agent/v1/seriesgate/config`).
    pub url: String,
    /// Optional heartbeat POST URL (derived by replacing trailing `/config` with `/heartbeat` when omitted).
    #[serde(default)]
    pub heartbeat_url: Option<String>,
    /// Disable periodic heartbeat reporting.
    #[serde(default)]
    pub disable_heartbeat: bool,
    /// Optional inline bearer token for control-plane authentication.
    #[serde(default)]
    pub bearer_token: Option<String>,
    /// Optional path to a file containing the bearer token.
    #[serde(default)]
    pub bearer_token_file: Option<String>,
    /// Optional stable instance identifier reported in headers and heartbeats.
    #[serde(default)]
    pub instance_id: Option<String>,
    #[serde(default = "default_poll_interval")]
    pub poll_interval: PromDuration,
    #[serde(default = "default_poll_interval")]
    pub heartbeat_interval: PromDuration,
    #[serde(default)]
    pub cache_dir: Option<String>,
    #[serde(default)]
    pub ca_file: Option<String>,
    #[serde(default)]
    pub client_cert_file: Option<String>,
    #[serde(default)]
    pub client_key_file: Option<String>,
}

/// Resolved effective access decision for a caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAccess {
    pub matched_policy_names: Vec<String>,
    pub dnf: DnfPolicy,
    pub admin_endpoints: bool,
}

impl Config {
    /// Parse and validate a Seriesgate TOML configuration string.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = toml::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Validate structural invariants, regexes, pool references, and policy matchers.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.listen.trim().is_empty() {
            return Err(ConfigError::Validation("listen address must not be empty".to_owned()));
        }
        if self.metrics_listen.trim().is_empty() {
            return Err(ConfigError::Validation("metrics_listen address must not be empty".to_owned()));
        }

        if let Some(tls) = &self.tls {
            validate_server_tls_config("tls", tls)?;
        }

        // Validate auth config.
        match self.auth.mode {
            AuthMode::Oidc => {
                if self.auth.oidc.is_none() {
                    return Err(ConfigError::Validation("auth.mode = 'oidc' requires [auth.oidc]".to_owned()));
                }
            }
            AuthMode::GrafanaId => {
                if self.auth.grafana_id.is_none() {
                    return Err(ConfigError::Validation("auth.mode = 'grafana_id' requires [auth.grafana_id]".to_owned()));
                }
            }
            AuthMode::OidcOrTrustedHeader => {
                if self.auth.oidc.is_none() {
                    return Err(ConfigError::Validation("auth.mode = 'oidc_or_trusted_header' requires [auth.oidc]".to_owned()));
                }
            }
            AuthMode::TrustedHeader => {}
        }
        if let Some(oidc) = &self.auth.oidc {
            validate_http_url("auth.oidc.jwks_url", &oidc.jwks_url)?;
        }
        if let Some(gid) = &self.auth.grafana_id {
            validate_http_url("auth.grafana_id.jwks_url", &gid.jwks_url)?;
        }

        // Validate LDAP config.
        if let Some(ldap) = &self.ldap {
            if !(ldap.url.starts_with("ldaps://") || ldap.url.starts_with("ldap://")) {
                return Err(ConfigError::Validation("ldap.url must start with ldaps:// or ldap://".to_owned()));
            }
            if ldap.bind_dn.trim().is_empty() || ldap.user_base_dn.trim().is_empty() {
                return Err(ConfigError::Validation("ldap.bind_dn and ldap.user_base_dn must not be empty".to_owned()));
            }
            if !ldap.user_filter.contains("{username}") {
                return Err(ConfigError::Validation("ldap.user_filter must contain the {username} placeholder".to_owned()));
            }
        }

        // Validate pools.
        for (name, pool) in &self.pools {
            if name.trim().is_empty() {
                return Err(ConfigError::Validation("pool name must not be empty".to_owned()));
            }
            validate_http_url(&format!("pools.{name}.url"), &pool.url)?;
            if pool.effective_timeout().is_zero() {
                return Err(ConfigError::Validation(format!("pool '{name}' timeout must be greater than zero")));
            }
            if let Some(engine) = &pool.engine
                && !matches!(engine.as_str(), "thanos" | "prometheus")
            {
                return Err(ConfigError::Validation(format!("pool '{name}' engine must be 'thanos' or 'prometheus'")));
            }
        }

        if let Some(split) = &self.split
            && split.enabled
        {
            if split.boundary_age.is_zero() {
                return Err(ConfigError::Validation("split.boundary_age must be greater than zero".to_owned()));
            }
            if !self.pools.contains_key(&split.hot_pool) {
                return Err(ConfigError::Validation(format!("split.hot_pool references unknown pool '{}'", split.hot_pool)));
            }
            if !self.pools.contains_key(&split.cold_pool) {
                return Err(ConfigError::Validation(format!("split.cold_pool references unknown pool '{}'", split.cold_pool)));
            }
            if split.hot_pool == split.cold_pool {
                return Err(ConfigError::Validation("split.hot_pool and split.cold_pool must refer to different pools".to_owned()));
            }
        }

        if let Some(sf) = &self.store_filter
            && sf.enabled
        {
            if sf.listen.trim().is_empty() {
                return Err(ConfigError::Validation("store_filter.listen must not be empty".to_owned()));
            }
            validate_http_url("store_filter.upstream_url", &sf.upstream_url)?;
            if let Some(tls) = &sf.tls {
                validate_server_tls_config("store_filter.tls", tls)?;
            }
            if let Some(up_tls) = &sf.upstream_tls {
                validate_upstream_tls_config("store_filter.upstream_tls", up_tls)?;
            }
        }

        // Validate routes.
        let mut route_names = BTreeSet::new();
        for route in &self.routes {
            if route.name.trim().is_empty() {
                return Err(ConfigError::Validation("route name must not be empty".to_owned()));
            }
            if !route_names.insert(route.name.as_str()) {
                return Err(ConfigError::Validation(format!("duplicate route name '{}'", route.name)));
            }
            if !self.pools.contains_key(&route.pool) {
                return Err(ConfigError::Validation(format!("route '{}' references unknown pool '{}'", route.name, route.pool)));
            }
            for pat in &route.when.tenant_regexes {
                compile_anchored_regex(&format!("routes.{}.tenant_regexes", route.name), pat)?;
            }
        }

        // Validate global deny matchers.
        parse_matcher_map(&self.global_deny)?;

        // Validate policies.
        let mut policy_names = BTreeSet::new();
        for policy in &self.policies {
            if policy.name.trim().is_empty() {
                return Err(ConfigError::Validation("policy name must not be empty".to_owned()));
            }
            if !policy_names.insert(policy.name.as_str()) {
                return Err(ConfigError::Validation(format!("duplicate policy name '{}'", policy.name)));
            }
            if policy.groups.is_empty() && policy.folders.is_empty() {
                return Err(ConfigError::Validation(format!("policy '{}' must bind at least one group or alerting folder", policy.name)));
            }
            for allow_map in &policy.allow {
                parse_matcher_map(allow_map)?;
            }
            parse_matcher_map(&policy.deny)?;
        }

        // Validate guardrails.
        if self.guardrails.max_dnf_match_fanout == 0 {
            return Err(ConfigError::Validation("guardrails.max_dnf_match_fanout must be greater than zero".to_owned()));
        }

        // Validate backfeed.
        if self.backfeed.enabled {
            if self.backfeed.allowed_metrics.is_empty() {
                return Err(ConfigError::Validation("backfeed.allowed_metrics must not be empty when backfeed is enabled".to_owned()));
            }
            for pat in &self.backfeed.allowed_metrics {
                compile_anchored_regex("backfeed.allowed_metrics", pat)?;
            }
            if self.backfeed.routes.is_empty() {
                return Err(ConfigError::Validation("backfeed.routes must contain at least one route when backfeed is enabled".to_owned()));
            }
            for (idx, route) in self.backfeed.routes.iter().enumerate() {
                validate_http_url(&format!("backfeed.routes[{idx}].receive_url"), &route.receive_url)?;
                if route.tenant.trim().is_empty() {
                    return Err(ConfigError::Validation(format!("backfeed.routes[{idx}].tenant must not be empty")));
                }
                parse_matcher_map(&route.match_labels)?;
            }
            if let Some(ttl) = self.backfeed.alerts_for_state_ttl
                && ttl.is_zero()
            {
                return Err(ConfigError::Validation("backfeed.alerts_for_state_ttl must be greater than zero".to_owned()));
            }
        }

        // Validate optional remote config.
        if let Some(remote) = &self.remote {
            validate_http_url("remote.url", &remote.url)?;
            if let Some(hb) = &remote.heartbeat_url {
                validate_http_url("remote.heartbeat_url", hb)?;
            }
            if remote.poll_interval.is_zero() {
                return Err(ConfigError::Validation("remote.poll_interval must be greater than zero".to_owned()));
            }
            if remote.heartbeat_interval.is_zero() {
                return Err(ConfigError::Validation("remote.heartbeat_interval must be greater than zero".to_owned()));
            }
            if remote.client_cert_file.is_some() != remote.client_key_file.is_some() {
                return Err(ConfigError::Validation("remote.client_cert_file and remote.client_key_file must both be set for mTLS".to_owned()));
            }
        }

        Ok(())
    }

    /// Resolve effective LBAC access for a set of interactive user groups.
    pub fn resolve_access_for_groups(&self, groups: &[String]) -> Result<ResolvedAccess, ConfigError> {
        let group_set: BTreeSet<&str> = groups.iter().map(String::as_str).collect();
        let matched: Vec<&AccessPolicy> = self.policies.iter().filter(|p| p.groups.iter().any(|g| group_set.contains(g.as_str()))).collect();
        self.compile_resolved_access(&matched)
    }

    /// Resolve an authenticated alert request. A missing required folder is forbidden.
    pub fn resolve_alert_access(&self, folder: Option<&str>) -> Result<Option<ResolvedAccess>, ConfigError> {
        if let Some(folder) = folder {
            return self.resolve_access_for_folder(folder).map(Some);
        }
        Ok(self.auth.alerting.allow_unscoped.then(|| ResolvedAccess {
            matched_policy_names: vec!["<alerting-unscoped>".to_owned()],
            dnf: DnfPolicy::unrestricted(),
            admin_endpoints: false,
        }))
    }

    /// Resolve effective LBAC access for a Grafana alerting folder (`X-Rule-Folder`).
    pub fn resolve_access_for_folder(&self, folder: &str) -> Result<ResolvedAccess, ConfigError> {
        let matched: Vec<&AccessPolicy> = self.policies.iter().filter(|p| p.folders.iter().any(|f| f == folder)).collect();
        self.compile_resolved_access(&matched)
    }

    fn compile_resolved_access(&self, matched: &[&AccessPolicy]) -> Result<ResolvedAccess, ConfigError> {
        let matched_policy_names = matched.iter().map(|p| p.name.clone()).collect();
        let admin_endpoints = matched.iter().any(|p| p.admin_endpoints);

        let global_deny = parse_matcher_map(&self.global_deny)?;
        let mut clauses = Vec::new();
        for policy in matched {
            let policy_deny = parse_matcher_map(&policy.deny)?;
            for allow_map in &policy.allow {
                let mut matchers = parse_matcher_map(allow_map)?;
                matchers.extend(policy_deny.iter().cloned());
                if !policy.admin_endpoints {
                    matchers.extend(global_deny.iter().cloned());
                }
                let clause = ConjunctiveClause::new(matchers)?;
                clauses.push(clause);
            }
        }

        let dnf = DnfPolicy::from_clauses(clauses)?;
        Ok(ResolvedAccess { matched_policy_names, dnf, admin_endpoints })
    }
}

fn parse_matcher_map(map: &BTreeMap<String, String>) -> Result<Vec<LabelMatcher>, MatcherError> {
    let mut out = Vec::with_capacity(map.len());
    for (label, expr) in map {
        out.push(LabelMatcher::parse_shorthand(label.as_str(), expr)?);
    }
    Ok(out)
}

fn validate_server_tls_config(prefix: &str, tls: &ServerTlsConfig) -> Result<(), ConfigError> {
    if tls.cert_file.trim().is_empty() || tls.key_file.trim().is_empty() {
        return Err(ConfigError::Validation(format!("{prefix}.cert_file and {prefix}.key_file must not be empty")));
    }
    if let Some(ca) = &tls.client_ca_file
        && ca.trim().is_empty()
    {
        return Err(ConfigError::Validation(format!("{prefix}.client_ca_file must not be empty when set")));
    }
    if tls.require_client_cert && tls.client_ca_file.as_deref().is_none_or(|p| p.trim().is_empty()) {
        return Err(ConfigError::Validation(format!("{prefix}.require_client_cert = true requires {prefix}.client_ca_file")));
    }
    Ok(())
}

fn validate_upstream_tls_config(prefix: &str, tls: &UpstreamTlsConfig) -> Result<(), ConfigError> {
    if let Some(ca) = &tls.ca_file
        && ca.trim().is_empty()
    {
        return Err(ConfigError::Validation(format!("{prefix}.ca_file must not be empty when set")));
    }
    if let Some(cert) = &tls.client_cert_file
        && cert.trim().is_empty()
    {
        return Err(ConfigError::Validation(format!("{prefix}.client_cert_file must not be empty when set")));
    }
    if let Some(key) = &tls.client_key_file
        && key.trim().is_empty()
    {
        return Err(ConfigError::Validation(format!("{prefix}.client_key_file must not be empty when set")));
    }
    if tls.client_cert_file.is_some() != tls.client_key_file.is_some() {
        return Err(ConfigError::Validation(format!("{prefix}.client_cert_file and {prefix}.client_key_file must both be set for mTLS")));
    }
    if let Some(sn) = &tls.server_name
        && sn.trim().is_empty()
    {
        return Err(ConfigError::Validation(format!("{prefix}.server_name must not be empty when set")));
    }
    Ok(())
}

fn validate_http_url(field: &str, url: &str) -> Result<(), ConfigError> {
    let rest = if let Some(r) = url.strip_prefix("http://") {
        r
    } else if let Some(r) = url.strip_prefix("https://") {
        r
    } else {
        return Err(ConfigError::Validation(format!("{field} must start with http:// or https://")));
    };
    let host_port = rest.split('/').next().unwrap_or("");
    if host_port.trim().is_empty() {
        return Err(ConfigError::Validation(format!("{field} must include a non-empty host")));
    }
    Ok(())
}

fn default_listen() -> String {
    "0.0.0.0:9090".to_owned()
}

fn default_metrics_listen() -> String {
    "0.0.0.0:9091".to_owned()
}

fn default_username_claim() -> String {
    "preferred_username".to_owned()
}

fn default_user_header() -> String {
    "X-Grafana-User".to_owned()
}

fn default_folder_header() -> String {
    "X-Rule-Folder".to_owned()
}

fn default_user_filter() -> String {
    "(cn={username})".to_owned()
}

fn default_group_attr() -> String {
    "groupMembership".to_owned()
}

fn default_ldap_cache_ttl() -> PromDuration {
    PromDuration::from_secs(120)
}

fn default_ldap_neg_cache_ttl() -> PromDuration {
    PromDuration::from_secs(30)
}

fn default_pool_timeout() -> PromDuration {
    PromDuration::from_secs(30)
}

fn default_max_query_points() -> u64 {
    11_000
}

fn default_metadata_lookback() -> PromDuration {
    PromDuration::from_secs(24 * 3600)
}

fn default_max_metadata_lookback() -> PromDuration {
    PromDuration::from_secs(30 * 24 * 3600)
}

fn default_max_dnf_match_fanout() -> usize {
    64
}

fn default_max_or_clauses() -> usize {
    8
}

fn default_backfeed_endpoints() -> Vec<String> {
    vec!["/api/v1/write".to_owned(), "/api/v1/push".to_owned()]
}

fn default_max_body_bytes() -> usize {
    16 * 1024 * 1024
}

fn default_max_labels_per_series() -> usize {
    64
}

fn default_max_label_value_len() -> usize {
    1024
}

fn default_replica_label() -> String {
    "rule_replica".to_owned()
}

fn default_coalesce_window() -> PromDuration {
    PromDuration::from_secs(15)
}

fn default_tenant_header() -> String {
    "X-Scope-OrgID".to_owned()
}

fn default_poll_interval() -> PromDuration {
    PromDuration::from_secs(30)
}

const fn default_true() -> bool {
    true
}
