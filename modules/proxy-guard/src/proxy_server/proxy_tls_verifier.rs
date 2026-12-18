//! Raw-IP-Aware WebPKI TLS Server Certificate Verifier for `https://` Upstream Proxies.
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::proxy_tls_verifier`).
//!
//! Static-IP HTTPS proxy providers (such as Windscribe static-IP nodes dialed via
//! `https://<ipv4>:443`) present Let's Encrypt leaf certificates chaining to Mozilla WebPKI
//! roots (`ISRG Root X1`) whose X.509 Subject Alternative Names (SANs) list the provider's DNS
//! hostnames (e.g. `us-west-084.windscribe.com`, `us-west-084.totallyacdn.com`) rather than the
//! customer-assigned raw IPv4 literal.
//!
//! `RawIpAwareProxyCertVerifier` wraps `rustls::client::WebPkiServerVerifier` without ever
//! forging `ServerCertVerified::assertion()`:
//! 1. Full WebPKI Root CA chain validation, intermediate signatures, certificate expiration,
//!    Extended Key Usage (`ServerAuth`), and TLS 1.2/1.3 handshake key-possession signature
//!    checks are ALWAYS executed by `WebPkiServerVerifier`.
//! 2. DNS-named upstream proxies (`https://proxy.example.com:443`) require an exact RFC 6125
//!    DNS SAN match (mismatched DNS names still fail).
//! 3. Only when `server_name` is an `IpAddress` literal AND `WebPkiServerVerifier` returns
//!    `CertificateError::NotValidForNameContext` (meaning the Root CA chain and validity window
//!    already passed), the verifier re-invokes `WebPkiServerVerifier::verify_server_cert` against
//!    a verifiable DNS SAN presented by the certificate.
//! 4. Destination HTTPS websites (`UpstreamStream::connect_tls` / `connect_tls_stream`) do NOT
//!    use this verifier and remain strictly bound to exact target host/IP SAN matching.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
};
use std::sync::{Arc, OnceLock};

/// Extracts a concrete `ServerName::DnsName` from a `rustls` `NotValidForNameContext::presented`
/// entry (e.g. `DnsName("us-west-084.windscribe.com")` or `DnsName("*.windscribe.com")`) so it
/// can be re-verified through `WebPkiServerVerifier`.
#[must_use]
pub fn extract_verifiable_dns_server_name(raw_presented: &str) -> Option<ServerName<'static>> {
    let trimmed = raw_presented.trim();
    if trimmed.is_empty() || trimmed.starts_with("IpAddress(") {
        return None;
    }
    let unwrapped = trimmed
        .strip_prefix("DnsName(\"")
        .and_then(|s| s.strip_suffix("\")"))
        .or_else(|| {
            trimmed
                .strip_prefix("WildcardDnsName(\"")
                .and_then(|s| s.strip_suffix("\")"))
        })
        .unwrap_or(trimmed)
        .trim()
        .trim_matches('"');
    if unwrapped.is_empty() {
        return None;
    }
    let concrete = if let Some(rest) = unwrapped.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || !rest.contains('.') {
            return None;
        }
        format!("proxy.{rest}")
    } else if unwrapped.contains('*') {
        return None;
    } else {
        unwrapped.to_string()
    };
    let parsed = ServerName::try_from(concrete).ok()?;
    matches!(parsed, ServerName::DnsName(_)).then_some(parsed)
}

#[derive(Debug)]
pub(super) struct RawIpAwareProxyCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl RawIpAwareProxyCertVerifier {
    pub(super) fn new(inner: Arc<WebPkiServerVerifier>) -> Self {
        Self { inner }
    }
}

impl ServerCertVerifier for RawIpAwareProxyCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(Error::InvalidCertificate(CertificateError::NotValidForNameContext {
                ref expected,
                ref presented,
            })) if matches!(server_name, ServerName::IpAddress(_)) => {
                for candidate in presented {
                    if let Some(fallback_dns) = extract_verifiable_dns_server_name(candidate) {
                        if let Ok(verified) = self.inner.verify_server_cert(
                            end_entity,
                            intermediates,
                            &fallback_dns,
                            ocsp_response,
                            now,
                        ) {
                            return Ok(verified);
                        }
                    }
                }
                Err(Error::InvalidCertificate(
                    CertificateError::NotValidForNameContext {
                        expected: expected.clone(),
                        presented: presented.clone(),
                    },
                ))
            }
            Err(other) => Err(other),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Builds a `rustls::ClientConfig` for `https://` upstream proxy transport connections against
/// the supplied `RootCertStore`.
pub fn build_proxy_tls_config_with_roots(
    roots: Arc<RootCertStore>,
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let inner = WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(&provider))
        .build()
        .map_err(|e| format!("Failed to build WebPKI proxy certificate verifier: {e}"))?;
    let verifier = Arc::new(RawIpAwareProxyCertVerifier::new(inner));
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to configure proxy TLS protocol versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

pub(super) fn shared_proxy_tls_config() -> Result<Arc<ClientConfig>, String> {
    static PROXY_CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
    PROXY_CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            build_proxy_tls_config_with_roots(Arc::new(roots))
        })
        .clone()
}
