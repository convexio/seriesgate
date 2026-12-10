//! Shared rustls + custom enterprise CA builder using `aws-lc-rs`.

use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use crate::IdentityError;

/// Build a `rustls::ClientConfig` backed by `aws-lc-rs`, loading an optional custom CA PEM bundle.
pub fn build_rustls_client_config(ca_file: Option<&str>) -> Result<Arc<rustls::ClientConfig>, IdentityError> {
    let mut roots = RootCertStore::empty();

    if let Some(path) = ca_file {
        let certs = load_pem_certs(Path::new(path))?;
        if certs.is_empty() {
            return Err(IdentityError::Tls(format!("CA bundle '{path}' contains no certificates")));
        }
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(IdentityError::Tls(format!("CA bundle '{path}' contains no valid X.509 certificates")));
        }
    } else {
        // Load system trust store if available (Linux /etc/ssl/certs/ca-certificates.crt).
        for default_path in ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"] {
            let p = Path::new(default_path);
            if p.exists()
                && let Ok(certs) = load_pem_certs(p)
            {
                roots.add_parsable_certificates(certs);
                break;
            }
        }
    }

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| IdentityError::Tls(err.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    Ok(Arc::new(cfg))
}

/// Build a `reqwest::Client` configured with optional custom CA PEM bundle.
pub fn build_reqwest_client(ca_file: Option<&str>, timeout_secs: u64) -> Result<reqwest::Client, IdentityError> {
    build_reqwest_client_with_mtls(ca_file, None, None, timeout_secs)
}

/// Build a `reqwest::Client` configured with optional custom CA PEM bundle and optional mTLS client identity.
pub fn build_reqwest_client_with_mtls(
    ca_file: Option<&str>,
    client_cert_file: Option<&str>,
    client_key_file: Option<&str>,
    timeout_secs: u64,
) -> Result<reqwest::Client, IdentityError> {
    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(timeout_secs));
    if let Some(path) = ca_file {
        let pem = fs::read(path).map_err(|err| IdentityError::Tls(format!("failed to read CA file '{path}': {err}")))?;
        let cert = reqwest::Certificate::from_pem(&pem).map_err(|err| IdentityError::Tls(format!("invalid CA PEM '{path}': {err}")))?;
        builder = builder.add_root_certificate(cert);
    }
    if let (Some(cert_path), Some(key_path)) = (client_cert_file, client_key_file) {
        let mut combined = fs::read(cert_path).map_err(|err| IdentityError::Tls(format!("failed to read client cert '{cert_path}': {err}")))?;
        combined.push(b'\n');
        let key_bytes = fs::read(key_path).map_err(|err| IdentityError::Tls(format!("failed to read client key '{key_path}': {err}")))?;
        combined.extend_from_slice(&key_bytes);
        let identity = reqwest::Identity::from_pem(&combined).map_err(|err| IdentityError::Tls(format!("invalid mTLS client identity PEM: {err}")))?;
        builder = builder.identity(identity);
    }
    builder.build().map_err(|err| IdentityError::Tls(err.to_string()))
}

fn load_pem_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, IdentityError> {
    let file = fs::File::open(path).map_err(|err| IdentityError::Tls(format!("failed to open CA file '{}': {err}", path.display())))?;
    let mut reader = BufReader::new(file);
    let mut certs = Vec::new();
    for item in CertificateDer::pem_reader_iter(&mut reader) {
        let cert = item.map_err(|err| IdentityError::Tls(format!("failed to parse PEM certificate '{}': {err}", path.display())))?;
        certs.push(cert);
    }
    Ok(certs)
}
