//! Verifiable DNS `ServerName` Extraction Helper for `rustls` X.509 SAN Diagnostics.
//!
//! Clean Architecture: Infrastructure Adapter Submodule (`proxy_server::proxy_tls_verifier`).

use rustls::pki_types::ServerName;

/// Extracts a concrete `ServerName::DnsName` from a `rustls` `NotValidForNameContext::presented`
/// entry (e.g. `DnsName("us-west-084.windscribe.com")` or `DnsName("*.windscribe.com")`).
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
