//! `rustls` Opportunistic `STARTTLS` Server Configuration & Self-Signed Certificate Provisioning.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

/// Loads an explicit PEM certificate chain + private key, or auto-generates a persistent 10-year
/// self-signed certificate under `<base_dir>/.state/tls/` via `openssl` for Opportunistic `STARTTLS`.
#[must_use]
pub fn build_starttls_server_config(
    base_dir: &Path,
    tls_enabled: bool,
    cert_path: &str,
    key_path: &str,
    hostname: &str,
) -> Option<Arc<ServerConfig>> {
    if !tls_enabled {
        return None;
    }

    let (resolved_cert, resolved_key) =
        if !cert_path.trim().is_empty() && !key_path.trim().is_empty() {
            (
                PathBuf::from(cert_path.trim()),
                PathBuf::from(key_path.trim()),
            )
        } else {
            ensure_auto_self_signed_pem(base_dir, hostname)?
        };

    match load_server_config_from_pem(&resolved_cert, &resolved_key) {
        Ok(cfg) => Some(Arc::new(cfg)),
        Err(e) => {
            eprintln!(
                "[email-multi-domain] Warning: could not load STARTTLS PEM ({}): {e}",
                resolved_cert.display()
            );
            None
        }
    }
}

/// Parses PEM certificate chain and private key files into a `rustls::ServerConfig`.
///
/// # Errors
/// Returns a descriptive error string if PEM reading, parsing, or TLS config construction fails.
pub fn load_server_config_from_pem(
    cert_file: &Path,
    key_file: &Path,
) -> Result<ServerConfig, String> {
    let cert_bytes = fs::read(cert_file)
        .map_err(|e| format!("read cert PEM {} failed: {e}", cert_file.display()))?;
    let key_bytes = fs::read(key_file)
        .map_err(|e| format!("read key PEM {} failed: {e}", key_file.display()))?;

    let mut certs: Vec<CertificateDer<'static>> = Vec::new();
    for item in CertificateDer::pem_slice_iter(&cert_bytes) {
        let cert = item.map_err(|e| format!("invalid certificate PEM block: {e}"))?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err("certificate PEM file contains zero certificates".to_string());
    }

    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("invalid private key PEM: {e}"))?;

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("rustls protocol version setup failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("rustls ServerConfig build failed: {e}"))
}

fn sanitize_cn_hostname(raw: &str) -> String {
    let filtered: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .take(64)
        .collect();
    if filtered.is_empty() {
        "mx.local".to_string()
    } else {
        filtered
    }
}

fn ensure_auto_self_signed_pem(base_dir: &Path, hostname: &str) -> Option<(PathBuf, PathBuf)> {
    let tls_dir = base_dir.join(".state").join("tls");
    if let Err(e) = fs::create_dir_all(&tls_dir) {
        eprintln!("[email-multi-domain] Warning: create tls state dir failed: {e}");
        return None;
    }
    let cert_path = tls_dir.join("smtp_cert.pem");
    let key_path = tls_dir.join("smtp_key.pem");
    if cert_path.is_file() && key_path.is_file() {
        return Some((cert_path, key_path));
    }

    let cn = sanitize_cn_hostname(hostname);
    let subj = format!("/CN={cn}");
    let status = Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-keyout"])
        .arg(&key_path)
        .arg("-out")
        .arg(&cert_path)
        .args(["-days", "3650", "-nodes", "-subj", &subj])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();

    match status {
        Ok(st) if st.success() && cert_path.is_file() && key_path.is_file() => {
            restrict_private_key_permissions(&key_path);
            Some((cert_path, key_path))
        }
        Ok(st) => {
            eprintln!(
                "[email-multi-domain] Warning: openssl self-signed cert exited with {st}; running SMTP without STARTTLS"
            );
            None
        }
        Err(e) => {
            eprintln!(
                "[email-multi-domain] Warning: openssl unavailable ({e}); running SMTP without STARTTLS"
            );
            None
        }
    }
}

#[cfg(unix)]
fn restrict_private_key_permissions(key_path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = fs::set_permissions(key_path, fs::Permissions::from_mode(0o600)) {
        eprintln!("[email-multi-domain] Warning: chmod 0600 on TLS key failed: {e}");
    }
}

#[cfg(not(unix))]
fn restrict_private_key_permissions(_key_path: &Path) {}
