//! LDAPS group resolution with NetIQ eDirectory, Active Directory, and OpenLDAP support.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry};
use moka::future::Cache;
use secrecy::{ExposeSecret, SecretString};
use seriesgate_core::{LdapConfig, LdapSchema};
use tokio::sync::Mutex;

use crate::IdentityError;
use crate::tls::build_rustls_client_config;

/// Result of resolving group memberships for a principal, including cache hit telemetry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupLookup {
    pub groups: Vec<String>,
    pub cache_hit: bool,
}

/// Resolves group memberships for an authenticated principal.
#[async_trait]
pub trait GroupResolver: Send + Sync {
    async fn resolve_groups(&self, principal: &str) -> Result<Vec<String>, IdentityError>;

    /// Resolve group memberships and report whether the result was served from cache.
    async fn resolve_groups_with_meta(&self, principal: &str) -> Result<GroupLookup, IdentityError> {
        let groups = self.resolve_groups(principal).await?;
        Ok(GroupLookup { groups, cache_hit: false })
    }
}

/// Resolver returning no groups (used when groups come exclusively from JWT claims).
#[derive(Debug, Default)]
pub struct NoopGroupResolver;

#[async_trait]
impl GroupResolver for NoopGroupResolver {
    async fn resolve_groups(&self, _principal: &str) -> Result<Vec<String>, IdentityError> {
        Ok(Vec::new())
    }
}

/// In-memory static map resolver for deterministic tests and CLI simulation.
#[derive(Debug, Default, Clone)]
pub struct StaticGroupResolver {
    map: BTreeMap<String, Vec<String>>,
}

impl StaticGroupResolver {
    pub fn new(map: BTreeMap<String, Vec<String>>) -> Self {
        Self { map }
    }
}

#[async_trait]
impl GroupResolver for StaticGroupResolver {
    async fn resolve_groups(&self, principal: &str) -> Result<Vec<String>, IdentityError> {
        Ok(self.map.get(principal).cloned().unwrap_or_default())
    }
}

#[derive(Debug, Clone)]
struct CachedEntry {
    groups: Vec<String>,
    expires_at: Instant,
}

/// Cached LDAPS group resolver supporting NetIQ eDirectory, Active Directory, and OpenLDAP.
pub struct LdapGroupResolver {
    cfg: LdapConfig,
    bind_password: SecretString,
    rustls_config: Arc<rustls::ClientConfig>,
    cache: Cache<String, CachedEntry>,
    /// Serializes concurrent cache misses for the same key via `moka` and bounds LDAP binds.
    bind_gate: Arc<Mutex<()>>,
}

impl LdapGroupResolver {
    /// Create an LDAPS group resolver from [`LdapConfig`].
    pub fn new(cfg: LdapConfig) -> Result<Self, IdentityError> {
        let rustls_config = build_rustls_client_config(cfg.ca_file.as_deref())?;
        let bind_password = SecretString::from(cfg.bind_password.clone());
        let max_ttl = cfg.cache_ttl.as_std().max(cfg.negative_cache_ttl.as_std()).max(Duration::from_secs(1));
        let cache = Cache::builder().max_capacity(50_000).time_to_live(max_ttl).build();

        Ok(Self { cfg, bind_password, rustls_config, cache, bind_gate: Arc::new(Mutex::new(())) })
    }

    async fn query_directory(&self, principal: &str) -> Result<Vec<String>, IdentityError> {
        let _guard = self.bind_gate.lock().await;

        let settings = LdapConnSettings::new().set_config(Arc::clone(&self.rustls_config)).set_conn_timeout(Duration::from_secs(10));

        let (conn, mut ldap) =
            LdapConnAsync::with_settings(settings, &self.cfg.url).await.map_err(|err| IdentityError::Ldap(format!("connect failed: {err}")))?;
        ldap3::drive!(conn);

        ldap.simple_bind(&self.cfg.bind_dn, self.bind_password.expose_secret())
            .await
            .map_err(|err| IdentityError::Ldap(format!("bind failed: {err}")))?
            .success()
            .map_err(|err| IdentityError::Ldap(format!("bind rejected: {err}")))?;

        let user_filter = build_user_filter(&self.cfg.user_filter, principal);

        let result = match self.cfg.schema {
            LdapSchema::Edirectory => {
                // NetIQ eDirectory stores full group DNs in `groupMembership` directly on the user entry.
                let attrs = [self.cfg.group_attr.as_str()];
                let (entries, _) = ldap
                    .search(&self.cfg.user_base_dn, Scope::Subtree, &user_filter, &attrs)
                    .await
                    .map_err(|err| IdentityError::Ldap(format!("eDirectory user search failed: {err}")))?
                    .success()
                    .map_err(|err| IdentityError::Ldap(format!("eDirectory user search error: {err}")))?;

                let mut groups = Vec::new();
                if let Some(entry) = entries.into_iter().next() {
                    let se = SearchEntry::construct(entry);
                    if let Some(vals) = se.attrs.get(&self.cfg.group_attr) {
                        groups.extend(vals.iter().cloned());
                    }
                }
                Ok(groups)
            }
            LdapSchema::ActiveDirectory => {
                let attrs = [self.cfg.group_attr.as_str()];
                let (entries, _) = ldap
                    .search(&self.cfg.user_base_dn, Scope::Subtree, &user_filter, &attrs)
                    .await
                    .map_err(|err| IdentityError::Ldap(format!("AD user search failed: {err}")))?
                    .success()
                    .map_err(|err| IdentityError::Ldap(format!("AD user search error: {err}")))?;

                let Some(entry) = entries.into_iter().next() else {
                    let _ = ldap.unbind().await;
                    return Ok(Vec::new());
                };
                let se = SearchEntry::construct(entry);

                if self.cfg.nested_groups {
                    let group_base = self.cfg.group_base_dn.as_deref().unwrap_or(&self.cfg.user_base_dn);
                    let filter = build_ad_nested_group_filter(&se.dn);
                    let (group_entries, _) = ldap
                        .search(group_base, Scope::Subtree, &filter, ["dn"])
                        .await
                        .map_err(|err| IdentityError::Ldap(format!("AD nested group search failed: {err}")))?
                        .success()
                        .map_err(|err| IdentityError::Ldap(format!("AD nested group search error: {err}")))?;
                    Ok(group_entries.into_iter().map(|e| SearchEntry::construct(e).dn).collect())
                } else {
                    Ok(se.attrs.get(&self.cfg.group_attr).cloned().unwrap_or_default())
                }
            }
            LdapSchema::Openldap => {
                let attrs = [self.cfg.group_attr.as_str()];
                let (entries, _) = ldap
                    .search(&self.cfg.user_base_dn, Scope::Subtree, &user_filter, &attrs)
                    .await
                    .map_err(|err| IdentityError::Ldap(format!("OpenLDAP user search failed: {err}")))?
                    .success()
                    .map_err(|err| IdentityError::Ldap(format!("OpenLDAP user search error: {err}")))?;

                let Some(entry) = entries.into_iter().next() else {
                    let _ = ldap.unbind().await;
                    return Ok(Vec::new());
                };
                let se = SearchEntry::construct(entry);

                if let Some(group_base) = self.cfg.group_base_dn.as_deref() {
                    let filter = build_openldap_group_filter(self.cfg.group_filter.as_deref(), &se.dn, principal);
                    let (group_entries, _) = ldap
                        .search(group_base, Scope::Subtree, &filter, ["dn", "cn"])
                        .await
                        .map_err(|err| IdentityError::Ldap(format!("OpenLDAP group search failed: {err}")))?
                        .success()
                        .map_err(|err| IdentityError::Ldap(format!("OpenLDAP group search error: {err}")))?;
                    Ok(group_entries.into_iter().map(|e| SearchEntry::construct(e).dn).collect())
                } else {
                    Ok(se.attrs.get(&self.cfg.group_attr).cloned().unwrap_or_default())
                }
            }
        };

        let _ = ldap.unbind().await;
        result
    }
}

#[async_trait]
impl GroupResolver for LdapGroupResolver {
    async fn resolve_groups(&self, principal: &str) -> Result<Vec<String>, IdentityError> {
        Ok(self.resolve_groups_with_meta(principal).await?.groups)
    }

    async fn resolve_groups_with_meta(&self, principal: &str) -> Result<GroupLookup, IdentityError> {
        let now = Instant::now();
        if let Some(entry) = self.cache.get(principal).await
            && entry.expires_at > now
        {
            return Ok(GroupLookup { groups: entry.groups, cache_hit: true });
        }

        match self.query_directory(principal).await {
            Ok(mut groups) => {
                groups.sort();
                groups.dedup();
                let ttl = if groups.is_empty() { self.cfg.negative_cache_ttl.as_std() } else { self.cfg.cache_ttl.as_std() };
                self.cache.insert(principal.to_owned(), CachedEntry { groups: groups.clone(), expires_at: Instant::now() + ttl }).await;
                Ok(GroupLookup { groups, cache_hit: false })
            }
            Err(err) => {
                if self.cfg.fail_closed {
                    Err(err)
                } else {
                    tracing::warn!(principal, error = %err, "LDAP lookup failed; fail_closed=false returning empty group list");
                    Ok(GroupLookup { groups: Vec::new(), cache_hit: false })
                }
            }
        }
    }
}

const DEFAULT_OPENLDAP_GROUP_FILTER: &str = "(&(objectClass=groupOfNames)(member={user_dn}))";

fn build_user_filter(template: &str, principal: &str) -> String {
    let escaped_user = escape_ldap_filter(principal);
    template.replace("{username}", &escaped_user)
}

fn build_ad_nested_group_filter(user_dn: &str) -> String {
    let escaped_dn = escape_ldap_filter(user_dn);
    format!("(&(objectClass=group)(member:1.2.840.113556.1.4.1941:={escaped_dn}))")
}

fn build_openldap_group_filter(template: Option<&str>, user_dn: &str, principal: &str) -> String {
    let escaped_dn = escape_ldap_filter(user_dn);
    let escaped_user = escape_ldap_filter(principal);
    let tpl = template.unwrap_or(DEFAULT_OPENLDAP_GROUP_FILTER);
    tpl.replace("{user_dn}", &escaped_dn).replace("{username}", &escaped_user)
}

/// Escape an untrusted string per RFC 4515 §3 for safe interpolation into an LDAP search filter,
/// preserving ordinary Unicode characters while escaping the five reserved filter characters.
pub fn escape_ldap_filter(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str(r"\5c"),
            '*' => out.push_str(r"\2a"),
            '(' => out.push_str(r"\28"),
            ')' => out.push_str(r"\29"),
            '\0' => out.push_str(r"\00"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_unicode_principals_in_filter_escaping_and_user_filter() {
        assert_eq!(escape_ldap_filter("Renée"), "Renée");
        assert_ne!(escape_ldap_filter("Renée"), "RenÃ©e");
        assert_eq!(escape_ldap_filter("Müller"), "Müller");
        assert_eq!(escape_ldap_filter("山田太郎"), "山田太郎");
        assert_eq!(escape_ldap_filter("Αλέξης"), "Αλέξης");

        assert_eq!(build_user_filter("(cn={username})", "Renée"), "(cn=Renée)");
        assert_eq!(build_user_filter("(sAMAccountName={username})", "Müller"), "(sAMAccountName=Müller)");
        assert_eq!(build_user_filter("(uid={username})", "山田太郎"), "(uid=山田太郎)");
    }

    #[test]
    fn preserves_unicode_dns_in_ad_nested_and_openldap_group_filters() {
        let renee_dn = "cn=Renée,ou=users,dc=example,dc=org";
        assert_eq!(build_ad_nested_group_filter(renee_dn), "(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=cn=Renée,ou=users,dc=example,dc=org))");

        let mueller_dn = "cn=Müller (Ops),ou=users,dc=example,dc=org";
        assert_eq!(
            build_ad_nested_group_filter(mueller_dn),
            r"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=cn=Müller \28Ops\29,ou=users,dc=example,dc=org))"
        );

        assert_eq!(build_openldap_group_filter(None, renee_dn, "Renée"), "(&(objectClass=groupOfNames)(member=cn=Renée,ou=users,dc=example,dc=org))");

        let cjk_dn = "cn=山田太郎,ou=users,dc=example,dc=org";
        let custom_tpl = "(&(objectClass=groupOfNames)(|(member={user_dn})(memberUid={username})))";
        assert_eq!(
            build_openldap_group_filter(Some(custom_tpl), cjk_dn, "山田太郎"),
            "(&(objectClass=groupOfNames)(|(member=cn=山田太郎,ou=users,dc=example,dc=org)(memberUid=山田太郎)))"
        );

        assert_eq!(
            build_openldap_group_filter(Some("(&(objectClass=posixGroup)(memberUid={username}))"), mueller_dn, "Müller"),
            "(&(objectClass=posixGroup)(memberUid=Müller))"
        );
    }

    #[test]
    fn escapes_reserved_chars_and_injection_payloads_while_preserving_unicode() {
        let mixed = "Renée\\*(Müller)\0";
        let escaped_mixed = escape_ldap_filter(mixed);
        assert_eq!(escaped_mixed, r"Renée\5c\2a\28Müller\29\00");
        assert!(!escaped_mixed.contains('*'));
        assert!(!escaped_mixed.contains('('));
        assert!(!escaped_mixed.contains(')'));
        assert!(!escaped_mixed.contains('\0'));

        let cjk_injection = "山田*)(uid=*";
        assert_eq!(escape_ldap_filter(cjk_injection), r"山田\2a\29\28uid=\2a");

        let injection = "*)(uid=*";
        assert_eq!(escape_ldap_filter(injection), r"\2a\29\28uid=\2a");
        assert_eq!(build_user_filter("(uid={username})", injection), r"(uid=\2a\29\28uid=\2a)");

        let hostile_dn = "cn=Renée\\*,(ou=users)\0,dc=example,dc=org";
        assert_eq!(
            build_ad_nested_group_filter(hostile_dn),
            r"(&(objectClass=group)(member:1.2.840.113556.1.4.1941:=cn=Renée\5c\2a,\28ou=users\29\00,dc=example,dc=org))"
        );
        assert_eq!(
            build_openldap_group_filter(None, hostile_dn, "Renée"),
            r"(&(objectClass=groupOfNames)(member=cn=Renée\5c\2a,\28ou=users\29\00,dc=example,dc=org))"
        );
    }
}
