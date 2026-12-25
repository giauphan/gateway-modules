//! Configuration Patching, Domain Token Parsing, and Webhook Payload Normalization Helpers.

use crate::domain::{DomainError, DomainName, EmailAddress, MailHubConfig};
use serde_json::Value;
use std::collections::HashSet;

pub(super) fn apply_env_overrides(cfg: &mut MailHubConfig) {
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_SMTP_HOST", "SMTP_HOST"]) {
        cfg.smtp_host = v;
    }
    if let Some(p) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_SMTP_PORT", "SMTP_PORT"])
        .and_then(|s| s.parse().ok())
    {
        cfg.smtp_port = p;
    }
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_SMTP_HOSTNAME", "SMTP_HOSTNAME"]) {
        cfg.smtp_hostname = v;
    }
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_PUBLIC_IP", "PUBLIC_SERVER_IP"]) {
        cfg.public_server_ip = v;
    }
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_HTTP_HOST"]) {
        cfg.http_host = v;
    }
    if let Some(p) =
        first_non_empty_env(&["EMAIL_MULTI_DOMAIN_HTTP_PORT"]).and_then(|s| s.parse().ok())
    {
        cfg.http_port = p;
    }
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_API_KEY", "API_KEY"]) {
        cfg.api_key = v;
    }
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_INBOUND_KEY", "INBOUND_KEY"]) {
        cfg.inbound_key = v;
    }
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_STRICT_DOMAINS"]) {
        cfg.strict_domain_allowlist =
            matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes");
    }
    if let Some(h) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_RETENTION_HOURS", "RETENTION_HOURS"])
        .and_then(|s| s.parse().ok())
    {
        cfg.retention_hours = h;
    }
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_TLS_CERT", "TLS_CERT"]) {
        cfg.tls_cert_path = v;
    }
    if let Some(v) = first_non_empty_env(&["EMAIL_MULTI_DOMAIN_TLS_KEY", "TLS_KEY"]) {
        cfg.tls_key_path = v;
    }
}

fn first_non_empty_env(keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Ok(val) = std::env::var(key) {
            let t = val.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

pub(super) fn apply_json_config_patch(
    cfg: &mut MailHubConfig,
    obj: &serde_json::Map<String, Value>,
) -> Result<(), DomainError> {
    if let Some(s) = obj.get("smtp_host").and_then(Value::as_str) {
        let t = s.trim();
        if !t.is_empty() {
            cfg.smtp_host = t.to_string();
        }
    }
    if let Some(p) = obj.get("smtp_port").and_then(Value::as_u64) {
        cfg.smtp_port = u16::try_from(p)
            .map_err(|_| DomainError::Validation("smtp_port out of u16 range".to_string()))?;
    }
    if let Some(s) = obj.get("smtp_hostname").and_then(Value::as_str) {
        let t = s.trim();
        if !t.is_empty() {
            cfg.smtp_hostname = t.to_string();
        }
    }
    if let Some(s) = obj.get("public_server_ip").and_then(Value::as_str) {
        cfg.public_server_ip = s.trim().to_string();
    }
    if let Some(s) = obj.get("http_host").and_then(Value::as_str) {
        let t = s.trim();
        if !t.is_empty() {
            cfg.http_host = t.to_string();
        }
    }
    if let Some(p) = obj.get("http_port").and_then(Value::as_u64) {
        cfg.http_port = u16::try_from(p)
            .map_err(|_| DomainError::Validation("http_port out of u16 range".to_string()))?;
    }
    if let Some(b) = obj.get("strict_domain_allowlist").and_then(Value::as_bool) {
        cfg.strict_domain_allowlist = b;
    }
    if let Some(h) = obj.get("retention_hours").and_then(Value::as_u64) {
        cfg.retention_hours = h.min(8760);
    }
    if let Some(s) = obj.get("api_key").and_then(Value::as_str) {
        if !s.trim().is_empty() {
            cfg.api_key = s.trim().to_string();
        }
    }
    if let Some(s) = obj.get("inbound_key").and_then(Value::as_str) {
        if !s.trim().is_empty() {
            cfg.inbound_key = s.trim().to_string();
        }
    }
    if let Some(b) = obj.get("tls_enabled").and_then(Value::as_bool) {
        cfg.tls_enabled = b;
    }
    if let Some(s) = obj.get("tls_cert_path").and_then(Value::as_str) {
        cfg.tls_cert_path = s.trim().to_string();
    }
    if let Some(s) = obj.get("tls_key_path").and_then(Value::as_str) {
        cfg.tls_key_path = s.trim().to_string();
    }
    Ok(())
}

#[must_use]
pub fn parse_domain_tokens(raw: &str) -> Vec<DomainName> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for token in raw.split([',', '\n', '\r', ';', ' ', '\t']) {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            if let Ok(dom) = DomainName::parse(trimmed) {
                if seen.insert(dom.as_str().to_string()) {
                    out.push(dom);
                }
            }
        }
    }
    out
}

/// Parses domain names from a JSON array or delimited string, failing closed on invalid entries.
///
/// # Errors
/// Returns `DomainError::Validation` if any domain entry is invalid.
pub fn extract_domains_from_json_value(val: &Value) -> Result<Vec<DomainName>, DomainError> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Some(arr) = val.as_array() {
        for item in arr {
            let Some(raw) = item.as_str() else {
                return Err(DomainError::Validation(
                    "domain entries must be strings".to_string(),
                ));
            };
            for tok in raw.split([',', '\n', '\r', ';']) {
                let t = tok.trim();
                if !t.is_empty() {
                    let dom = DomainName::parse(t)?;
                    if seen.insert(dom.as_str().to_string()) {
                        out.push(dom);
                    }
                }
            }
        }
    } else if let Some(s) = val.as_str() {
        for tok in s.split([',', '\n', '\r', ';', ' ', '\t']) {
            let t = tok.trim();
            if !t.is_empty() {
                let dom = DomainName::parse(t)?;
                if seen.insert(dom.as_str().to_string()) {
                    out.push(dom);
                }
            }
        }
    }
    Ok(out)
}

pub(super) fn encode_alnum_slug(entropy_bytes: &[u8], len: usize) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(len);
    for idx in 0..len {
        let b = entropy_bytes
            .get(idx % entropy_bytes.len())
            .copied()
            .unwrap_or(0);
        let mapped = ALPHABET[usize::from(b) % ALPHABET.len()] as char;
        out.push(mapped);
    }
    out
}

fn push_raw_recipients(raw: &str, seen: &mut HashSet<String>, out: &mut Vec<EmailAddress>) {
    for part in raw.split(',') {
        if let Ok(addr) = EmailAddress::parse(part) {
            if seen.insert(addr.as_str().to_string()) {
                out.push(addr);
            }
        }
    }
}

pub(super) fn collect_json_recipients(val: &Value, fallback_to: Option<&str>) -> Vec<EmailAddress> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    if let Some(arr) = val.get("recipients").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str() {
                push_raw_recipients(s, &mut seen, &mut out);
            } else if let Some(s) = item.get("address").and_then(Value::as_str) {
                push_raw_recipients(s, &mut seen, &mut out);
            }
        }
    }
    for key in ["to", "recipient", "envelope_to"] {
        if let Some(v) = val.get(key) {
            if let Some(s) = v.as_str() {
                push_raw_recipients(s, &mut seen, &mut out);
            } else if let Some(s) = v.get("text").and_then(Value::as_str) {
                push_raw_recipients(s, &mut seen, &mut out);
            } else if let Some(arr) = v.get("value").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.get("address").and_then(Value::as_str) {
                        push_raw_recipients(s, &mut seen, &mut out);
                    }
                }
            }
        }
    }
    if out.is_empty() {
        if let Some(fb) = fallback_to {
            push_raw_recipients(fb, &mut seen, &mut out);
        }
    }
    out
}

pub(super) fn extract_json_from_field(val: &Value) -> String {
    if let Some(from_val) = val.get("from").or_else(|| val.get("sender")) {
        if let Some(s) = from_val.as_str() {
            return s.to_string();
        }
        if let Some(s) = from_val.get("text").and_then(Value::as_str) {
            return s.to_string();
        }
        if let Some(arr) = from_val.get("value").and_then(Value::as_array) {
            if let Some(first) = arr.first() {
                let addr = first.get("address").and_then(Value::as_str).unwrap_or("");
                let name = first.get("name").and_then(Value::as_str).unwrap_or("");
                if !name.is_empty() && !addr.is_empty() {
                    return format!("{name} <{addr}>");
                }
                return addr.to_string();
            }
        }
    }
    String::new()
}
