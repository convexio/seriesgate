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
    BackfeedRoute, Config, ConfigError, DEFAULT_TLS_RELOAD_INTERVAL_SECS, GuardrailsConfig, LdapConfig, LdapSchema, ListenerSettings, MetricType, OidcConfig,
    PoolConfig, RemoteConfig, ResolvedAccess, RoutePredicate, RouteRule, ServerTlsConfig, SplitConfig, StoreFilterConfig, TrustedHeaderConfig,
    UpstreamTlsConfig, UsageConfig,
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

    #[test]
    fn listener_settings_diff_allows_hot_reloadable_changes_and_flags_restart_required_fields() {
        let base = Config::from_toml_str(FULL_EXAMPLE).unwrap();
        let bound = ListenerSettings::from_config(&base);
        assert!(bound.diff(&base).is_empty());

        // Hot-reloadable fields (pools, routes, policies, auth, ldap, backfeed, usage, aggregator, disabled store_filter)
        // must produce an empty restart-required diff.
        let mut hot = base.clone();
        hot.pools.get_mut("operational").unwrap().url = "http://thanos-qfe-ops-v2.example.internal:9090".to_owned();
        hot.policies.pop();
        hot.global_deny.insert("secret".to_owned(), "!=true".to_owned());
        hot.backfeed.enabled = false;
        hot.usage.enabled = true;
        hot.store_filter = Some(StoreFilterConfig {
            enabled: false,
            listen: "127.0.0.1:19999".to_owned(),
            upstream_url: "http://unused.example.internal:10901".to_owned(),
            groups_header: "x-seriesgate-groups".to_owned(),
            folder_header: "x-seriesgate-folder".to_owned(),
            static_groups: Vec::new(),
            tls: None,
            upstream_tls: None,
        });
        assert!(base.restart_required_diff(&hot).is_empty(), "hot-reloadable changes must not require restart");

        // Changing listen, metrics_listen, toggling [tls], and enabling [store_filter] must be flagged.
        let mut changed = base.clone();
        changed.listen = "0.0.0.0:9990".to_owned();
        changed.metrics_listen = "0.0.0.0:9991".to_owned();
        changed.tls = Some(ServerTlsConfig {
            cert_file: "/etc/tls/server.crt".to_owned(),
            key_file: "/etc/tls/server.key".to_owned(),
            client_ca_file: None,
            require_client_cert: false,
            reload_interval: None,
        });
        changed.store_filter = Some(StoreFilterConfig {
            enabled: true,
            listen: "0.0.0.0:10901".to_owned(),
            upstream_url: "http://thanos-store.example.internal:10901".to_owned(),
            groups_header: "x-seriesgate-groups".to_owned(),
            folder_header: "x-seriesgate-folder".to_owned(),
            static_groups: Vec::new(),
            tls: None,
            upstream_tls: None,
        });
        assert_eq!(base.restart_required_diff(&changed), vec!["listen", "metrics_listen", "tls", "store_filter.enabled"]);

        // Equivalent default TLS reload_interval (None vs explicit 30s) must NOT trigger drift,
        // while structural TLS and enabled StoreAPI listener/transport changes must all be flagged.
        let mut tls_equiv = changed.clone();
        tls_equiv.tls.as_mut().unwrap().reload_interval = Some(PromDuration::from_secs(DEFAULT_TLS_RELOAD_INTERVAL_SECS));
        assert!(changed.restart_required_diff(&tls_equiv).is_empty());

        let mut structural = changed.clone();
        let tls = structural.tls.as_mut().unwrap();
        tls.cert_file = "/etc/tls/new.crt".to_owned();
        tls.require_client_cert = true;
        tls.client_ca_file = Some("/etc/tls/ca.crt".to_owned());
        tls.reload_interval = Some(PromDuration::from_secs(60));
        let sf = structural.store_filter.as_mut().unwrap();
        sf.listen = "0.0.0.0:10902".to_owned();
        sf.upstream_url = "https://thanos-store-2.example.internal:10901".to_owned();
        sf.groups_header = "x-custom-groups".to_owned();
        sf.folder_header = "x-custom-folder".to_owned();
        sf.static_groups = vec!["cn=g-ops".to_owned()];
        sf.tls = Some(ServerTlsConfig {
            cert_file: "/etc/tls/store.crt".to_owned(),
            key_file: "/etc/tls/store.key".to_owned(),
            client_ca_file: None,
            require_client_cert: false,
            reload_interval: None,
        });
        sf.upstream_tls = Some(UpstreamTlsConfig {
            ca_file: Some("/etc/tls/ca.crt".to_owned()),
            client_cert_file: None,
            client_key_file: None,
            server_name: Some("thanos-store-2.example.internal".to_owned()),
        });
        assert_eq!(
            changed.restart_required_diff(&structural),
            vec![
                "tls.cert_file",
                "tls.client_ca_file",
                "tls.require_client_cert",
                "tls.reload_interval",
                "store_filter.listen",
                "store_filter.upstream_url",
                "store_filter.groups_header",
                "store_filter.folder_header",
                "store_filter.static_groups",
                "store_filter.tls",
                "store_filter.upstream_tls",
            ]
        );
    }
}
