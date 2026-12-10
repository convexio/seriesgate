//! Caller authentication (OIDC/JWKS, `X-Grafana-Id`, transport-gated `X-Grafana-User`,
//! `FromAlert` isolation) and LDAPS group resolution (NetIQ eDirectory, Active Directory, OpenLDAP).

pub mod caller;
pub mod ldap;
pub mod tls;

use thiserror::Error;

pub use caller::{CallerIdentity, CallerKind, CallerVerifier, JwksVerifier, PeerIdentity};
pub use ldap::{GroupLookup, GroupResolver, LdapGroupResolver, NoopGroupResolver, StaticGroupResolver, escape_ldap_filter};

/// Error returned during caller verification or directory group resolution.
#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("invalid JWT: {0}")]
    InvalidToken(String),

    #[error("failed to fetch JWKS: {0}")]
    JwksFetch(String),

    #[error("LDAP resolution failed: {0}")]
    Ldap(String),

    #[error("TLS configuration error: {0}")]
    Tls(String),

    #[error("identity provider misconfigured: {0}")]
    Misconfigured(String),
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};
    use seriesgate_core::{AlertingAuthConfig, AuthConfig, AuthMode, BackfeedConfig, TrustedHeaderConfig};

    use super::*;

    fn test_verifier() -> CallerVerifier {
        let auth = AuthConfig {
            mode: AuthMode::TrustedHeader,
            oidc: None,
            grafana_id: None,
            trusted_header: TrustedHeaderConfig {
                user_header: "X-Grafana-User".to_owned(),
                require_mtls: false,
                bearer_tokens: vec!["proxy-read-secret".to_owned()],
            },
            alerting: AlertingAuthConfig {
                bearer_tokens: vec!["grafana-alert-secret".to_owned()],
                folder_header: "X-Rule-Folder".to_owned(),
                allow_unscoped: false,
            },
        };
        let backfeed = BackfeedConfig { enabled: true, bearer_tokens: vec!["grafana-write-secret".to_owned()], ..BackfeedConfig::default() };
        CallerVerifier::from_config(auth, &backfeed).unwrap()
    }

    #[tokio::test]
    async fn rejects_unauthenticated_x_grafana_user() {
        let v = test_verifier();
        let mut headers = HeaderMap::new();
        headers.insert("X-Grafana-User", HeaderValue::from_static("alice"));

        let err = v.verify_read_caller(&headers, None).await.expect_err("must reject without bearer");
        assert!(matches!(err, IdentityError::Unauthorized(_)));
    }

    #[tokio::test]
    async fn accepts_authenticated_trusted_header_user() {
        let v = test_verifier();
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", HeaderValue::from_static("Bearer proxy-read-secret"));
        headers.insert("X-Grafana-User", HeaderValue::from_static("alice"));

        let id = v.verify_read_caller(&headers, None).await.unwrap();
        assert_eq!(id.principal, "alice");
        assert_eq!(id.kind, CallerKind::Interactive);
    }

    #[tokio::test]
    async fn prevents_from_alert_privilege_escalation_when_user_header_present() {
        let v = test_verifier();
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", HeaderValue::from_static("Bearer proxy-read-secret"));
        headers.insert("X-Grafana-User", HeaderValue::from_static("alice"));
        headers.insert("FromAlert", HeaderValue::from_static("true"));
        headers.insert("X-Rule-Folder", HeaderValue::from_static("AdminFolder"));

        let id = v.verify_read_caller(&headers, None).await.unwrap();
        assert_eq!(id.principal, "alice");
        assert_eq!(id.kind, CallerKind::Interactive);
    }

    #[tokio::test]
    async fn authenticates_dedicated_alerting_caller_with_folder_context() {
        let v = test_verifier();
        let mut headers = HeaderMap::new();
        headers.insert("Authorization", HeaderValue::from_static("Bearer grafana-alert-secret"));
        headers.insert("FromAlert", HeaderValue::from_static("true"));
        headers.insert("X-Rule-Uid", HeaderValue::from_static("rule-123"));
        headers.insert("X-Rule-Folder", HeaderValue::from_static("Billing"));

        let id = v.verify_read_caller(&headers, None).await.unwrap();
        assert_eq!(id.kind, CallerKind::Alerting { rule_uid: Some("rule-123".to_owned()), rule_folder: Some("Billing".to_owned()) });
    }

    #[test]
    fn separates_read_and_write_credentials() {
        let v = test_verifier();

        // Read token rejected on write path
        let mut read_headers = HeaderMap::new();
        read_headers.insert("Authorization", HeaderValue::from_static("Bearer proxy-read-secret"));
        assert!(v.verify_write_caller(&read_headers, None).is_err());

        // Write token accepted on write path
        let mut write_headers = HeaderMap::new();
        write_headers.insert("Authorization", HeaderValue::from_static("Bearer grafana-write-secret"));
        write_headers.insert("X-Grafana-Replica", HeaderValue::from_static("grafana-0"));
        let id = v.verify_write_caller(&write_headers, None).unwrap();
        assert_eq!(id.kind, CallerKind::WriteClient { replica_hint: Some("grafana-0".to_owned()) });
    }

    #[test]
    fn escapes_rfc4515_ldap_injection_payloads() {
        let payload = "admin)(|(cn=*\\00";
        let escaped = escape_ldap_filter(payload);
        assert_eq!(escaped, r"admin\29\28|\28cn=\2a\5c00");
        assert!(!escaped.contains('*'));
        assert!(!escaped.contains('('));
        assert!(!escaped.contains(')'));
    }
}
