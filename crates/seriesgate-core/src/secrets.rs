//! Standalone secret reference resolution (`file://...` and `${ENV_VAR}`).
//!
//! Allows standalone Seriesgate deployments to keep LDAP bind passwords,
//! proxy shared secrets, and remote-write tokens outside `config.toml`.

use std::env;
use std::fs;

use crate::config::{Config, ConfigError};

/// Resolve a single secret value supporting `file:///path` and `${ENV_VAR}` references.
///
/// Fails closed if the referenced file cannot be read, the environment variable is unset,
/// or the resolved value is empty.
pub fn resolve_secret_value(raw: &str) -> Result<String, ConfigError> {
    if let Some(path) = raw.strip_prefix("file://") {
        if path.trim().is_empty() {
            return Err(ConfigError::Validation("secret file:// reference must specify a path".to_owned()));
        }
        let content = fs::read_to_string(path).map_err(|err| ConfigError::Validation(format!("failed to read secret file '{path}': {err}")))?;
        let trimmed = content.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Err(ConfigError::Validation(format!("secret file '{path}' is empty")));
        }
        return Ok(trimmed.to_owned());
    }

    if let Some(inner) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        let var_name = inner.trim();
        if var_name.is_empty() || !var_name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(ConfigError::Validation(format!("invalid environment secret reference '{raw}'")));
        }
        let val = env::var(var_name).map_err(|_| ConfigError::Validation(format!("environment variable '{var_name}' referenced in config is not set")))?;
        if val.is_empty() {
            return Err(ConfigError::Validation(format!("environment variable '{var_name}' referenced in config is empty")));
        }
        return Ok(val);
    }

    Ok(raw.to_owned())
}

impl Config {
    /// Resolve all `file://` and `${ENV_VAR}` secret references in-place.
    pub fn resolve_secrets(&mut self) -> Result<(), ConfigError> {
        for tok in &mut self.auth.trusted_header.bearer_tokens {
            *tok = resolve_secret_value(tok)?;
        }
        for tok in &mut self.auth.alerting.bearer_tokens {
            *tok = resolve_secret_value(tok)?;
        }
        if let Some(ldap) = &mut self.ldap {
            ldap.bind_password = resolve_secret_value(&ldap.bind_password)?;
        }
        for tok in &mut self.backfeed.bearer_tokens {
            *tok = resolve_secret_value(tok)?;
        }
        for tok in &mut self.aggregator.bearer_tokens {
            *tok = resolve_secret_value(tok)?;
        }
        if let Some(remote) = &mut self.remote
            && let Some(tok) = &mut remote.bearer_token
        {
            *tok = resolve_secret_value(tok)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_literal_and_file_secrets_and_fails_closed_on_missing() {
        assert_eq!(resolve_secret_value("plain-value").unwrap(), "plain-value");

        let tmp = std::env::temp_dir().join(format!("seriesgate-secret-test-{}.txt", std::process::id()));
        fs::write(&tmp, "top-secret-token\n").unwrap();
        let resolved = resolve_secret_value(&format!("file://{}", tmp.display())).unwrap();
        assert_eq!(resolved, "top-secret-token");
        let _ = fs::remove_file(&tmp);

        assert!(resolve_secret_value("file:///nonexistent/seriesgate/secret.txt").is_err());
        assert!(resolve_secret_value("${SERIESGATE_UNSET_TEST_VAR_XYZ}").is_err());
    }
}
