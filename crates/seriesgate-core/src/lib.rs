//! Core configuration schema, DNF LBAC policy engine, and route classifier for Seriesgate.
//!
//! This crate intentionally stays pure and network-free so external control planes
//! (such as Strataplane) can validate rendered Seriesgate configurations offline.

pub mod config;
pub mod dnf;
pub mod duration;
pub mod matcher;
pub mod routing;
pub mod secrets;

pub use config::{
    AccessPolicy, AggregateAction, AggregateRule, AggregationOp, AggregatorConfig, AlertingAuthConfig, AuthConfig, AuthMode, BackfeedConfig, BackfeedDedupMode,
    BackfeedRoute, Config, ConfigError, DEFAULT_TLS_RELOAD_INTERVAL_SECS, GuardrailsConfig, LdapConfig, LdapSchema, MetricType, OidcConfig, PoolConfig,
    RemoteConfig, ResolvedAccess, RoutePredicate, RouteRule, ServerTlsConfig, SplitConfig, StoreFilterConfig, TrustedHeaderConfig, UpstreamTlsConfig,
    UsageConfig,
};
pub use dnf::{ConjunctiveClause, DnfPolicy, PruneOutcome};
pub use duration::{DurationError, PromDuration};
pub use matcher::{CompiledMatcher, LabelMatcher, MatchOp, MatcherError};
pub use routing::{CallerClass, EndpointKind, QueryContext, RouteError, classify_route, extract_policy_tenants, route_mismatch};
pub use secrets::resolve_secret_value;

#[cfg(test)]
mod tests {
    use super::*;

    const FULL_EXAMPLE: &str = r#"
listen = "127.0.0.1:9090"
metrics_listen = "127.0.0.1:9091"

[auth]
mode = "oidc_or_trusted_header"

[auth.oidc]
jwks_url = "https://idp.example.internal/realms/main/protocol/openid-connect/certs"
issuer = "https://idp.example.internal/realms/main"
audience = "grafana"

[ldap]
url = "ldaps://ldap.example.internal:636"
bind_dn = "cn=seriesgate-ro,ou=service,dc=example,dc=org"
bind_password = "@{secret:ldap_bind_password}"
schema = "edirectory"
user_base_dn = "ou=users,dc=example,dc=org"
user_filter = "(cn={username})"
group_attr = "groupMembership"
cache_ttl = "2m"

[pools.operational]
url = "http://thanos-qfe-ops.example.internal:9090"
timeout = "15s"
max_source_resolution = "0s"
partial_response = false

[pools.alerting]
url = "http://thanos-qfe-alert.example.internal:9090"
timeout = "10s"
max_source_resolution = "0s"
partial_response = false

[pools.analytical]
url = "http://thanos-qfe-ana.example.internal:9090"
timeout = "2m"
max_source_resolution = "auto"
partial_response = true

[[routes]]
name = "alert-evals"
when = { caller = "alerting" }
pool = "alerting"

[[routes]]
name = "recent-operational"
when = { max_age = "9d", max_span = "24h" }
pool = "operational"

[[routes]]
name = "analytical-default"
when = {}
pool = "analytical"

[[policies]]
name = "platform-admin"
groups = ["cn=g-obs-admin,ou=groups,dc=example,dc=org"]
allow = [{}]
admin_endpoints = true

[[policies]]
name = "billing-team"
groups = ["cn=g-billing,ou=groups,dc=example,dc=org"]
folders = ["Billing"]
allow = [
  { env = "prod", app = "billing" },
  { env = "nonprod", app = "billing" },
]
deny = { __name__ = "!~internal_secret_.*" }

[backfeed]
enabled = true
allowed_metrics = ["GRAFANA_ALERTS", "ALERTS", "record:.*"]
replica_label = "rule_replica"
tenant_header = "X-Scope-OrgID"

[[backfeed.routes]]
match = { severity = "critical" }
receive_url = "http://thanos-receive-high.example.internal:19291/api/v1/receive"
tenant = "grafana_alerts_1y_crit_high"

[[backfeed.routes]]
match = {}
receive_url = "http://thanos-receive-med.example.internal:19291/api/v1/receive"
tenant = "grafana_alerts_180d_crit_med"
"#;

    #[test]
    fn parses_full_enterprise_config_and_routes() {
        let cfg = Config::from_toml_str(FULL_EXAMPLE).expect("full config must parse cleanly");
        assert_eq!(cfg.pools.len(), 3);
        assert_eq!(cfg.routes.len(), 3);
        assert_eq!(cfg.policies.len(), 2);

        let now = 1_700_000_000_000i64;
        // Operational query (2h window ending now) -> operational pool
        let ops_ctx = QueryContext {
            caller: CallerClass::Interactive,
            endpoint: EndpointKind::QueryRange,
            now_ms: now,
            effective_min_ms: now - 2 * 3_600_000,
            effective_max_ms: now,
            tenants: vec![],
        };
        assert_eq!(classify_route(&cfg, &ops_ctx).unwrap().pool, "operational");

        // Analytical query (30d window) -> analytical pool
        let ana_ctx = QueryContext {
            caller: CallerClass::Interactive,
            endpoint: EndpointKind::QueryRange,
            now_ms: now,
            effective_min_ms: now - 30 * 86_400_000,
            effective_max_ms: now,
            tenants: vec![],
        };
        assert_eq!(classify_route(&cfg, &ana_ctx).unwrap().pool, "analytical");

        // Alerting query -> dedicated alerting pool
        let alert_ctx = QueryContext {
            caller: CallerClass::Alerting,
            endpoint: EndpointKind::Query,
            now_ms: now,
            effective_min_ms: now - 300_000,
            effective_max_ms: now,
            tenants: vec![],
        };
        assert_eq!(classify_route(&cfg, &alert_ctx).unwrap().pool, "alerting");
    }

    #[test]
    fn resolves_group_and_folder_access_with_dnf_simplification() {
        let cfg = Config::from_toml_str(FULL_EXAMPLE).unwrap();

        let access = cfg.resolve_access_for_groups(&["cn=g-billing,ou=groups,dc=example,dc=org".to_owned()]).unwrap();
        assert!(!access.admin_endpoints);
        assert_eq!(access.dnf.clauses().len(), 1);
        assert_eq!(access.dnf.clauses()[0].to_promql_selector(), r#"{__name__!~"internal_secret_.*", app="billing", env=~"nonprod|prod"}"#);

        let folder_access = cfg.resolve_access_for_folder("Billing").unwrap();
        assert_eq!(folder_access.dnf.canonical_hash(), access.dnf.canonical_hash());

        let unknown = cfg.resolve_access_for_groups(&["cn=g-none".to_owned()]).unwrap();
        assert!(unknown.dnf.is_deny_all());
        assert_eq!(unknown.dnf.canonical_hash(), "lbac-denyall");
    }

    #[test]
    fn rejects_route_pointing_to_unknown_pool() {
        let bad = r#"
[pools.ops]
url = "http://ops.example.internal:9090"

[[routes]]
name = "broken"
pool = "missing"
"#;
        let err = Config::from_toml_str(bad).expect_err("unknown pool must fail");
        assert!(err.to_string().contains("unknown pool 'missing'"));
    }

    #[test]
    fn rejects_backfeed_without_allowed_metrics() {
        let bad = r#"
[backfeed]
enabled = true

[[backfeed.routes]]
receive_url = "http://recv.example.internal:19291/api/v1/receive"
tenant = "alerts"
"#;
        let err = Config::from_toml_str(bad).expect_err("empty allowed_metrics must fail");
        assert!(err.to_string().contains("allowed_metrics"));
    }

    #[test]
    fn validates_tls_reload_interval_and_store_filter_tls() {
        let valid = r#"
[tls]
cert_file = "/etc/tls/server.crt"
key_file = "/etc/tls/server.key"

[store_filter]
enabled = true
listen = "127.0.0.1:10901"
upstream_url = "https://thanos-store.example.internal:10901"

[store_filter.tls]
cert_file = "/etc/tls/store.crt"
key_file = "/etc/tls/store.key"
client_ca_file = "/etc/tls/ca.crt"
require_client_cert = true
reload_interval = "0s"

[store_filter.upstream_tls]
ca_file = "/etc/tls/ca.crt"
client_cert_file = "/etc/tls/client.crt"
client_key_file = "/etc/tls/client.key"
server_name = "thanos-store.example.internal"
"#;
        let cfg = Config::from_toml_str(valid).expect("valid store_filter TLS config");
        assert_eq!(cfg.tls.as_ref().unwrap().effective_reload_interval(), Some(std::time::Duration::from_secs(30)));
        assert_eq!(cfg.store_filter.as_ref().unwrap().tls.as_ref().unwrap().effective_reload_interval(), None);

        let mismatched = r#"
[store_filter]
enabled = true
upstream_url = "https://thanos-store.example.internal:10901"

[store_filter.upstream_tls]
client_cert_file = "/etc/tls/client.crt"
"#;
        let err = Config::from_toml_str(mismatched).expect_err("half-configured mTLS must fail");
        assert!(err.to_string().contains("client_cert_file and store_filter.upstream_tls.client_key_file"));

        let missing_ca = r#"
[store_filter]
enabled = true
upstream_url = "https://thanos-store.example.internal:10901"

[store_filter.tls]
cert_file = "/etc/tls/store.crt"
key_file = "/etc/tls/store.key"
require_client_cert = true
"#;
        let err = Config::from_toml_str(missing_ca).expect_err("require_client_cert without CA must fail");
        assert!(err.to_string().contains("store_filter.tls.client_ca_file"));
    }
}
