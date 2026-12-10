//! Shared rustls + custom enterprise CA builder using `aws-lc-rs`.

use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;

use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use seriesgate_core::ServerTlsConfig;

use crate::{IdentityError, PeerIdentity};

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

/// Build an inbound `rustls::ServerConfig` backed by `aws-lc-rs`, with optional mTLS verification.
pub fn build_rustls_server_config(cfg: &ServerTlsConfig) -> Result<Arc<rustls::ServerConfig>, IdentityError> {
    let certs = load_pem_certs(Path::new(&cfg.cert_file))?;
    if certs.is_empty() {
        return Err(IdentityError::Tls(format!("server certificate '{}' contains no certificates", cfg.cert_file)));
    }
    let key = PrivateKeyDer::from_pem_file(&cfg.key_file)
        .map_err(|err| IdentityError::Tls(format!("failed to load server private key '{}': {err}", cfg.key_file)))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|err| IdentityError::Tls(err.to_string()))?;

    let server_cfg = if let Some(ca_path) = &cfg.client_ca_file {
        let mut client_roots = RootCertStore::empty();
        let ca_certs = load_pem_certs(Path::new(ca_path))?;
        let (added, _) = client_roots.add_parsable_certificates(ca_certs);
        if added == 0 {
            return Err(IdentityError::Tls(format!("client CA bundle '{ca_path}' contains no valid certificates")));
        }
        let mut verifier_builder = WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider);
        if !cfg.require_client_cert {
            verifier_builder = verifier_builder.allow_unauthenticated();
        }
        let verifier = verifier_builder.build().map_err(|err| IdentityError::Tls(format!("failed to build mTLS verifier: {err}")))?;
        builder.with_client_cert_verifier(verifier).with_single_cert(certs, key).map_err(|err| IdentityError::Tls(err.to_string()))?
    } else {
        builder.with_no_client_auth().with_single_cert(certs, key).map_err(|err| IdentityError::Tls(err.to_string()))?
    };

    Ok(Arc::new(server_cfg))
}

/// Extract the verified leaf certificate's Subject Common Name (`CN`, OID `2.5.4.3`) into [`PeerIdentity`].
pub fn extract_peer_identity(peer_certs: Option<&[CertificateDer<'_>]>) -> Option<PeerIdentity> {
    let leaf = peer_certs?.first()?;
    let common_name = parse_x509_subject_cn(leaf.as_ref());
    Some(PeerIdentity { common_name })
}

/// Minimal DER walker extracting `commonName` (OID `2.5.4.3`) strictly from `TBSCertificate.subject`
/// (skipping `issuer` so a CA CN is never confused with the client CN).
fn parse_x509_subject_cn(der: &[u8]) -> Option<String> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (tag, cert_body, _) = read_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    // tbsCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, ... }
    let (tbs_tag, mut tbs, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional explicit [0] version
    if tbs.first() == Some(&0xA0) {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity (4 elements)
    for _ in 0..4 {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // 5th element is Subject Name ::= SEQUENCE OF RelativeDistinguishedName (SET)
    let (subj_tag, mut subj, _) = read_tlv(tbs)?;
    if subj_tag != 0x30 {
        return None;
    }
    const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
    while !subj.is_empty() {
        let (set_tag, mut rdn, rest) = read_tlv(subj)?;
        subj = rest;
        if set_tag != 0x31 {
            continue;
        }
        while !rdn.is_empty() {
            let (seq_tag, atv, rdn_rest) = read_tlv(rdn)?;
            rdn = rdn_rest;
            if seq_tag != 0x30 {
                continue;
            }
            let (oid_tag, oid_val, after_oid) = read_tlv(atv)?;
            if oid_tag == 0x06 && oid_val == OID_COMMON_NAME {
                let (val_tag, val_bytes, _) = read_tlv(after_oid)?;
                if matches!(val_tag, 0x0C | 0x13 | 0x14 | 0x16) {
                    return std::str::from_utf8(val_bytes).ok().map(ToOwned::to_owned);
                }
            }
        }
    }
    None
}

fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7F) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[header_len..end], &input[end..]))
}
