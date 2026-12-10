//! Caller authentication for interactive Grafana users, Unified Alerting, and Remote Write.
//!
//! Enforces strict fail-closed verification and prevents `FromAlert` privilege escalation
//! whenever interactive user credentials are present on the same request.

use std::sync::Arc;
use std::time::{Duration, Instant};

use http::HeaderMap;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use seriesgate_core::{AuthConfig, AuthMode, BackfeedConfig, OidcConfig};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;

use crate::IdentityError;
use crate::tls::build_reqwest_client;

/// Allowed asymmetric JWT algorithms (symmetric HS* algorithms are deliberately excluded
/// to eliminate algorithm-confusion attacks).
const ALLOWED_JWT_ALGS: &[Algorithm] = &[Algorithm::RS256, Algorithm::RS384, Algorithm::RS512, Algorithm::ES256, Algorithm::ES384, Algorithm::EdDSA];

/// Verified caller classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallerKind {
    /// Interactive browser/API user authenticated via OIDC, signed Grafana ID, or trusted header.
    Interactive,
    /// Background Grafana Unified Alerting rule evaluation (`FromAlert: true`).
    Alerting { rule_uid: Option<String>, rule_folder: Option<String> },
    /// Authenticated Grafana Remote Write backfeed writer.
    WriteClient {
        /// Optional replica identifier for HA deduplication stamping.
        replica_hint: Option<String>,
    },
}

/// Verified principal returned by [`CallerVerifier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerIdentity {
    /// Username, OIDC subject, or service identifier.
    pub principal: String,
    /// Groups already carried by a verified JWT (when `groups_claim` is configured).
    pub token_groups: Option<Vec<String>>,
    /// Classification governing RBAC resolution and route dispatching.
    pub kind: CallerKind,
}

/// Optional verified mTLS client identity extracted from the TLS peer certificate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PeerIdentity {
    pub common_name: Option<String>,
}

/// Cached JWKS verifier for OIDC or `X-Grafana-Id` tokens.
pub struct JwksVerifier {
    cfg: OidcConfig,
    client: reqwest::Client,
    cache: RwLock<Option<(Instant, JwkSet)>>,
    refresh_ttl: Duration,
}

impl JwksVerifier {
    /// Create a JWKS verifier fetching keys from `cfg.jwks_url`.
    pub fn new(cfg: OidcConfig) -> Result<Self, IdentityError> {
        let client = build_reqwest_client(cfg.ca_file.as_deref(), 10)?;
        Ok(Self { cfg, client, cache: RwLock::new(None), refresh_ttl: Duration::from_secs(300) })
    }

    /// Create a JWKS verifier preloaded with a static `JwkSet` (useful for tests & air-gapped fixtures).
    pub fn with_static_jwks(cfg: OidcConfig, jwks: JwkSet) -> Result<Self, IdentityError> {
        let client = build_reqwest_client(cfg.ca_file.as_deref(), 10)?;
        Ok(Self { cfg, client, cache: RwLock::new(Some((Instant::now() + Duration::from_secs(86_400 * 365), jwks))), refresh_ttl: Duration::from_secs(300) })
    }

    /// Verify a compact JWT and extract principal + optional groups claim.
    pub async fn verify_jwt(&self, token: &str) -> Result<(String, Option<Vec<String>>), IdentityError> {
        let header = decode_header(token).map_err(|err| IdentityError::InvalidToken(err.to_string()))?;
        if !ALLOWED_JWT_ALGS.contains(&header.alg) {
            return Err(IdentityError::InvalidToken(format!("unsupported JWT algorithm {:?}", header.alg)));
        }

        let jwk = self.resolve_jwk(header.kid.as_deref()).await?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|err| IdentityError::InvalidToken(err.to_string()))?;

        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[&self.cfg.issuer]);
        if let Some(aud) = &self.cfg.audience {
            validation.set_audience(&[aud]);
        } else {
            validation.validate_aud = false;
        }

        let data = decode::<serde_json::Map<String, Value>>(token, &key, &validation).map_err(|err| IdentityError::InvalidToken(err.to_string()))?;
        let claims = data.claims;

        let principal = claims
            .get(&self.cfg.username_claim)
            .or_else(|| claims.get("sub"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| IdentityError::InvalidToken(format!("missing principal claim '{}'", self.cfg.username_claim)))?
            .to_owned();

        let groups = self.cfg.groups_claim.as_deref().and_then(|claim_name| {
            claims.get(claim_name).and_then(Value::as_array).map(|arr| arr.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect::<Vec<_>>())
        });

        Ok((principal, groups))
    }

    async fn resolve_jwk(&self, kid: Option<&str>) -> Result<jsonwebtoken::jwk::Jwk, IdentityError> {
        {
            let guard = self.cache.read().await;
            if let Some((fetched_at, set)) = guard.as_ref()
                && fetched_at.elapsed() < self.refresh_ttl
                && let Some(jwk) = find_jwk(set, kid)
            {
                return Ok(jwk);
            }
        }

        let fresh = self.fetch_jwks().await?;
        let found = find_jwk(&fresh, kid).ok_or_else(|| IdentityError::InvalidToken("matching JWK not found in JWKS".to_owned()))?;
        *self.cache.write().await = Some((Instant::now(), fresh));
        Ok(found)
    }

    async fn fetch_jwks(&self) -> Result<JwkSet, IdentityError> {
        let resp = self.client.get(&self.cfg.jwks_url).send().await.map_err(|err| IdentityError::JwksFetch(err.to_string()))?;
        if !resp.status().is_success() {
            return Err(IdentityError::JwksFetch(format!("JWKS endpoint returned HTTP {}", resp.status())));
        }
        resp.json::<JwkSet>().await.map_err(|err| IdentityError::JwksFetch(err.to_string()))
    }
}

fn find_jwk(set: &JwkSet, kid: Option<&str>) -> Option<jsonwebtoken::jwk::Jwk> {
    if let Some(kid) = kid {
        set.find(kid).cloned()
    } else if set.keys.len() == 1 {
        set.keys.first().cloned()
    } else {
        None
    }
}

/// Verifies read-path (interactive / alerting) and write-path (backfeed) callers.
pub struct CallerVerifier {
    auth: AuthConfig,
    oidc: Option<Arc<JwksVerifier>>,
    grafana_id: Option<Arc<JwksVerifier>>,
    trusted_tokens: Vec<SecretString>,
    alerting_tokens: Vec<SecretString>,
    write_tokens: Vec<SecretString>,
}

impl CallerVerifier {
    /// Build a verifier from Seriesgate's `[auth]` and `[backfeed]` configurations.
    pub fn from_config(auth: AuthConfig, backfeed: &BackfeedConfig) -> Result<Self, IdentityError> {
        let oidc = auth.oidc.clone().map(JwksVerifier::new).transpose()?.map(Arc::new);
        let grafana_id = auth.grafana_id.clone().map(JwksVerifier::new).transpose()?.map(Arc::new);
        let trusted_tokens = auth.trusted_header.bearer_tokens.iter().cloned().map(SecretString::from).collect();
        let alerting_tokens = auth.alerting.bearer_tokens.iter().cloned().map(SecretString::from).collect();
        let write_tokens = backfeed.bearer_tokens.iter().cloned().map(SecretString::from).collect();

        Ok(Self { auth, oidc, grafana_id, trusted_tokens, alerting_tokens, write_tokens })
    }

    /// Override the OIDC [`JwksVerifier`] (e.g. for deterministic tests with static JWKS).
    pub fn with_oidc_verifier(mut self, verifier: Arc<JwksVerifier>) -> Self {
        self.oidc = Some(verifier);
        self
    }

    /// Verify a query/metadata caller on the read path.
    pub async fn verify_read_caller(&self, headers: &HeaderMap, peer: Option<&PeerIdentity>) -> Result<CallerIdentity, IdentityError> {
        let bearer = extract_bearer_token(headers);
        let user_header = header_str(headers, &self.auth.trusted_header.user_header);
        let from_alert = header_str(headers, "FromAlert").or_else(|| header_str(headers, "fromalert")).is_some_and(|v| v.eq_ignore_ascii_case("true"));

        // Non-escalation rule: if a request carries interactive user credentials (`X-Grafana-User`
        // or a non-alerting OIDC bearer token), NEVER elevate it to Alerting even if `FromAlert: true`
        // was spoofed.
        let has_dedicated_alerting_token = bearer.is_some_and(|tok| matches_any_secret(tok, &self.alerting_tokens));
        if from_alert && has_dedicated_alerting_token && user_header.is_none() {
            let rule_uid = header_str(headers, "X-Rule-Uid").map(ToOwned::to_owned);
            let rule_folder = header_str(headers, &self.auth.alerting.folder_header).map(ToOwned::to_owned);
            return Ok(CallerIdentity {
                principal: rule_uid.clone().unwrap_or_else(|| "grafana-alerting".to_owned()),
                token_groups: None,
                kind: CallerKind::Alerting { rule_uid, rule_folder },
            });
        }

        // Interactive authentication path according to configured AuthMode.
        match self.auth.mode {
            AuthMode::Oidc => self.verify_oidc_interactive(headers).await,
            AuthMode::GrafanaId => self.verify_grafana_id(headers).await,
            AuthMode::TrustedHeader => self.verify_trusted_header(headers, peer),
            AuthMode::OidcOrTrustedHeader => {
                // If an OIDC token (not a shared trusted_header token) is presented, verify OIDC first.
                let is_shared_trusted_token = bearer.is_some_and(|tok| matches_any_secret(tok, &self.trusted_tokens));
                if (bearer.is_some() && !is_shared_trusted_token) || header_str(headers, "X-ID-Token").is_some() {
                    return self.verify_oidc_interactive(headers).await;
                }
                self.verify_trusted_header(headers, peer)
            }
        }
    }

    /// Verify a Grafana Remote Write caller on `/api/v1/write` or `/api/v1/push`.
    ///
    /// Strictly separated from interactive read credentials.
    pub fn verify_write_caller(&self, headers: &HeaderMap, peer: Option<&PeerIdentity>) -> Result<CallerIdentity, IdentityError> {
        let bearer = extract_bearer_token(headers);
        let token_ok = bearer.is_some_and(|tok| matches_any_secret(tok, &self.write_tokens));
        let mtls_cn = peer.and_then(|p| p.common_name.clone());

        if !token_ok && mtls_cn.is_none() {
            return Err(IdentityError::Unauthorized("remote-write requires a dedicated backfeed bearer token or verified mTLS client certificate".to_owned()));
        }
        if !self.write_tokens.is_empty() && !token_ok {
            return Err(IdentityError::Unauthorized("invalid backfeed bearer token".to_owned()));
        }

        let replica_hint = header_str(headers, "X-Grafana-Replica").map(ToOwned::to_owned).or_else(|| mtls_cn.clone());

        Ok(CallerIdentity {
            principal: mtls_cn.unwrap_or_else(|| "grafana-backfeed".to_owned()),
            token_groups: None,
            kind: CallerKind::WriteClient { replica_hint },
        })
    }

    async fn verify_oidc_interactive(&self, headers: &HeaderMap) -> Result<CallerIdentity, IdentityError> {
        let verifier = self.oidc.as_ref().ok_or_else(|| IdentityError::Misconfigured("OIDC verifier not configured".to_owned()))?;
        let token = header_str(headers, "X-ID-Token")
            .or_else(|| extract_bearer_token(headers))
            .ok_or_else(|| IdentityError::Unauthorized("missing OIDC Authorization Bearer or X-ID-Token header".to_owned()))?;

        let (principal, token_groups) = verifier.verify_jwt(token).await?;
        Ok(CallerIdentity { principal, token_groups, kind: CallerKind::Interactive })
    }

    async fn verify_grafana_id(&self, headers: &HeaderMap) -> Result<CallerIdentity, IdentityError> {
        let verifier = self.grafana_id.as_ref().ok_or_else(|| IdentityError::Misconfigured("X-Grafana-Id verifier not configured".to_owned()))?;
        let token = header_str(headers, "X-Grafana-Id").ok_or_else(|| IdentityError::Unauthorized("missing X-Grafana-Id header".to_owned()))?;

        let (principal, token_groups) = verifier.verify_jwt(token).await?;
        Ok(CallerIdentity { principal, token_groups, kind: CallerKind::Interactive })
    }

    fn verify_trusted_header(&self, headers: &HeaderMap, peer: Option<&PeerIdentity>) -> Result<CallerIdentity, IdentityError> {
        let mtls_ok = peer.and_then(|p| p.common_name.as_deref()).is_some();
        let bearer_ok = extract_bearer_token(headers).is_some_and(|tok| matches_any_secret(tok, &self.trusted_tokens));

        if self.auth.trusted_header.require_mtls && !mtls_ok {
            return Err(IdentityError::Unauthorized("trusted_header mode requires verified mTLS client certificate".to_owned()));
        }
        if !self.trusted_tokens.is_empty() && !bearer_ok {
            return Err(IdentityError::Unauthorized("missing or invalid trusted proxy bearer token".to_owned()));
        }
        if !self.auth.trusted_header.require_mtls && self.trusted_tokens.is_empty() {
            return Err(IdentityError::Unauthorized(
                "trusted_header mode requires either require_mtls = true or configured bearer_tokens (fail-closed)".to_owned(),
            ));
        }

        let user = header_str(headers, &self.auth.trusted_header.user_header)
            .filter(|u| !u.trim().is_empty())
            .ok_or_else(|| IdentityError::Unauthorized(format!("missing '{}' header", self.auth.trusted_header.user_header)))?;

        Ok(CallerIdentity { principal: user.to_owned(), token_groups: None, kind: CallerKind::Interactive })
    }
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim).filter(|s| !s.is_empty())
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = header_str(headers, "authorization")?;
    raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")).map(str::trim).filter(|s| !s.is_empty())
}

/// Constant-time comparison against any configured secret by comparing SHA-256 digests.
fn matches_any_secret(candidate: &str, secrets: &[SecretString]) -> bool {
    let cand_digest = Sha256::digest(candidate.as_bytes());
    let mut matched = false;
    for secret in secrets {
        let sec_digest = Sha256::digest(secret.expose_secret().as_bytes());
        let mut diff = 0u8;
        for (a, b) in cand_digest.iter().zip(sec_digest.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            matched = true;
        }
    }
    matched
}
