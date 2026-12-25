//! Enterprise Business Rules: Domain Entities, Value Objects, Errors, and Security Primitives.

pub mod extract;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

pub const MODULE_ID: &str = "email-multi-domain";
pub const TABLE_EMAIL: &str = "email";
pub const PHYSICAL_TABLE_EMAIL: &str = "mod_email_multi_domain__email";
pub const TABLE_DOMAIN: &str = "domain";
pub const PHYSICAL_TABLE_DOMAIN: &str = "mod_email_multi_domain__domain";
pub const PHYSICAL_TABLE_CONFIG: &str = "mod_email_multi_domain__config";

pub const MAX_BODY_CHARS: usize = 64_000;
pub const MAX_SMTP_MESSAGE_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_STDIO_WAIT_SECS: u64 = 25;
pub const MAX_DIRECT_WAIT_SECS: u64 = 60;

#[derive(Debug, Error)]
pub enum DomainError {
    #[error("validation error: {0}")]
    Validation(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("{kind} '{id}' not found")]
    NotFound { kind: &'static str, id: String },
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("relay access denied for domain '{0}'")]
    RelayDenied(String),
    #[error("payload too large: {0}")]
    PayloadTooLarge(String),
    #[error("storage error: {0}")]
    Storage(String),
}

/// Validated, canonicalized DNS domain name (`lowercase`, no trailing dot).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DomainName(String);

impl DomainName {
    /// Parses and validates an internet domain name according to RFC 1035 / 1123 rules.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if the domain is empty, malformed, or lacks a valid TLD.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if trimmed.is_empty() || trimmed.len() > 253 {
            return Err(DomainError::Validation(format!(
                "invalid domain length '{raw}'"
            )));
        }
        let mut label_count = 0_usize;
        let mut last_label = "";
        for label in trimmed.split('.') {
            if label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return Err(DomainError::Validation(format!(
                    "invalid domain label in '{raw}'"
                )));
            }
            label_count += 1;
            last_label = label;
        }
        if label_count < 2 || last_label.len() < 2 || last_label.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(DomainError::Validation(format!(
                "domain '{raw}' must have at least two labels and a valid TLD"
            )));
        }
        Ok(Self(trimmed))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated, canonicalized email address (`local@domain`, lowercased).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EmailAddress(String);

impl EmailAddress {
    /// Parses an email address (accepting bare `user@domain` or `Display Name <user@domain>`).
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if the local part or domain is invalid.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let candidate = extract_angle_address(raw).trim();
        let Some((local_raw, domain_raw)) = candidate.rsplit_once('@') else {
            return Err(DomainError::Validation(format!(
                "missing '@' in email address '{raw}'"
            )));
        };
        let local = local_raw.trim().to_ascii_lowercase();
        if local.is_empty()
            || local.len() > 64
            || local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
            || !local.bytes().all(is_valid_local_byte)
        {
            return Err(DomainError::Validation(format!(
                "invalid email local-part in '{raw}'"
            )));
        }
        let domain = DomainName::parse(domain_raw)?;
        let mut full = String::with_capacity(local.len() + 1 + domain.as_str().len());
        full.push_str(&local);
        full.push('@');
        full.push_str(domain.as_str());
        Ok(Self(full))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn domain_str(&self) -> &str {
        self.0.rsplit_once('@').map_or("", |(_, dom)| dom)
    }

    /// Extracts the validated `DomainName` portion of this address.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` only if internal representation is corrupted.
    pub fn domain(&self) -> Result<DomainName, DomainError> {
        DomainName::parse(self.domain_str())
    }
}

const fn is_valid_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'.' | b'_'
                | b'-'
                | b'+'
                | b'='
                | b'%'
                | b'!'
                | b'#'
                | b'$'
                | b'&'
                | b'*'
                | b'/'
                | b'?'
                | b'^'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

#[must_use]
pub fn extract_angle_address(raw: &str) -> &str {
    if let Some(start) = raw.find('<') {
        if let Some(end_rel) = raw[start + 1..].find('>') {
            return raw[start + 1..start + 1 + end_rel].trim();
        }
    }
    raw.split_whitespace().next().unwrap_or("")
}

/// Validated message identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MessageId(String);

impl MessageId {
    /// Parses and validates a message ID.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if empty, over 64 chars, or containing unsafe characters.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DomainError::Validation(format!(
                "invalid message id '{raw}'"
            )));
        }
        Ok(Self(trimmed.to_string()))
    }

    #[must_use]
    pub fn new_v4() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredEmail {
    pub id: String,
    pub recipient: String,
    pub domain: String,
    pub sender: String,
    pub sender_name: String,
    pub subject: String,
    pub otp: Option<String>,
    pub verify_link: Option<String>,
    pub links: Vec<String>,
    pub text_body: String,
    pub html_body: String,
    pub is_read: bool,
    pub source: String,
    pub received_at: i64,
}

impl StoredEmail {
    #[must_use]
    pub fn to_api_json(&self, include_html: bool) -> Value {
        let mut obj = json!({
            "id": self.id,
            "to": self.recipient,
            "domain": self.domain,
            "from": self.sender,
            "from_name": self.sender_name,
            "subject": self.subject,
            "otp": self.otp,
            "verify_link": self.verify_link,
            "links": self.links,
            "text": self.text_body,
            "is_read": self.is_read,
            "source": self.source,
            "received_at": self.received_at,
        });
        if include_html {
            if let Some(map) = obj.as_object_mut() {
                map.insert("html".to_string(), Value::String(self.html_body.clone()));
            }
        }
        obj
    }

    #[must_use]
    pub fn to_otp_json(&self) -> Value {
        json!({
            "ok": true,
            "found": true,
            "id": self.id,
            "to": self.recipient,
            "domain": self.domain,
            "from": self.sender,
            "from_name": self.sender_name,
            "subject": self.subject,
            "otp": self.otp,
            "verify_link": self.verify_link,
            "text": self.text_body,
            "received_at": self.received_at,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedDomain {
    pub domain: String,
    pub enabled: bool,
    pub catch_all: bool,
    pub note: String,
    pub emails_received: usize,
    pub unread_count: usize,
    pub last_received_at: Option<i64>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecordRow {
    pub record_type: String,
    pub name: String,
    pub value: String,
    pub priority: Option<u16>,
    pub ttl: String,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsRecordGuide {
    pub domain: String,
    pub mx_host: String,
    pub server_ip: String,
    pub uses_shared_mx: bool,
    pub a_record: String,
    pub mx_record: String,
    pub dedicated_a_record: String,
    pub dedicated_mx_record: String,
    pub spf_txt_record: String,
    pub records: Vec<DnsRecordRow>,
}

impl DnsRecordGuide {
    #[must_use]
    pub fn for_domain(domain: &str, smtp_hostname: &str, public_ip: &str) -> Self {
        let ip_display = if public_ip.trim().is_empty() {
            "<YOUR_SERVER_IPV4>"
        } else {
            public_ip.trim()
        };
        let custom_host = smtp_hostname
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        let has_custom = !custom_host.is_empty()
            && custom_host != "mx.local"
            && custom_host != "localhost"
            && custom_host.contains('.');
        let suffix = format!(".{domain}");
        let is_own_sub = has_custom && custom_host.ends_with(&suffix);
        let uses_shared_mx = has_custom && !is_own_sub && custom_host != domain;

        let dedicated_sub = if is_own_sub {
            custom_host.strip_suffix(&suffix).unwrap_or("mail")
        } else {
            "mail"
        };
        let dedicated_mx_target = format!("{dedicated_sub}.{domain}.");
        let mx_target = if has_custom {
            format!("{custom_host}.")
        } else {
            dedicated_mx_target.clone()
        };
        let dedicated_a = format!("Type: A  | Name: {dedicated_sub} | Value: {ip_display}");
        let dedicated_mx =
            format!("Type: MX | Name: @    | Priority: 10 | Value: {dedicated_mx_target}");
        let primary_a = if uses_shared_mx {
            format!("# Optional when using shared MX ({mx_target}); otherwise: {dedicated_a}")
        } else {
            dedicated_a.clone()
        };
        let primary_mx = format!("Type: MX | Name: @    | Priority: 10 | Value: {mx_target}");
        let spf_val = format!("v=spf1 ip4:{ip_display} -all");
        let spf_txt = format!("Type: TXT | Name: @ | Value: \"{spf_val}\"");

        let mut records = Vec::with_capacity(4);
        if uses_shared_mx {
            records.push(DnsRecordRow {
                record_type: "MX".to_string(),
                name: "@".to_string(),
                value: mx_target.clone(),
                priority: Some(10),
                ttl: "300".to_string(),
                mode: "quick_shared_mx".to_string(),
            });
        }
        records.push(DnsRecordRow {
            record_type: "A".to_string(),
            name: dedicated_sub.to_string(),
            value: ip_display.to_string(),
            priority: None,
            ttl: "300".to_string(),
            mode: "dedicated_subdomain".to_string(),
        });
        records.push(DnsRecordRow {
            record_type: "MX".to_string(),
            name: "@".to_string(),
            value: dedicated_mx_target,
            priority: Some(10),
            ttl: "300".to_string(),
            mode: "dedicated_subdomain".to_string(),
        });
        records.push(DnsRecordRow {
            record_type: "TXT".to_string(),
            name: "@".to_string(),
            value: spf_val,
            priority: None,
            ttl: "300".to_string(),
            mode: "optional_spf".to_string(),
        });

        Self {
            domain: domain.to_string(),
            mx_host: mx_target,
            server_ip: ip_display.to_string(),
            uses_shared_mx,
            a_record: primary_a,
            mx_record: primary_mx,
            dedicated_a_record: dedicated_a,
            dedicated_mx_record: dedicated_mx,
            spf_txt_record: spf_txt,
            records,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct MailHubConfig {
    pub smtp_host: String,
    pub smtp_port: u16,
    pub smtp_hostname: String,
    pub public_server_ip: String,
    pub http_host: String,
    pub http_port: u16,
    pub strict_domain_allowlist: bool,
    pub retention_hours: u64,
    pub api_key: String,
    pub inbound_key: String,
    pub tls_enabled: bool,
    pub tls_cert_path: String,
    pub tls_key_path: String,
}

impl Default for MailHubConfig {
    fn default() -> Self {
        Self {
            smtp_host: "0.0.0.0".to_string(),
            smtp_port: 0,
            smtp_hostname: "mx.local".to_string(),
            public_server_ip: String::new(),
            http_host: "127.0.0.1".to_string(),
            http_port: 0,
            strict_domain_allowlist: false,
            retention_hours: 24,
            api_key: String::new(),
            inbound_key: String::new(),
            tls_enabled: true,
            tls_cert_path: String::new(),
            tls_key_path: String::new(),
        }
    }
}

impl MailHubConfig {
    #[must_use]
    pub fn to_public_view(&self) -> Value {
        json!({
            "smtp_host": self.smtp_host,
            "smtp_port": self.smtp_port,
            "smtp_hostname": self.smtp_hostname,
            "public_server_ip": self.public_server_ip,
            "http_host": self.http_host,
            "http_port": self.http_port,
            "strict_domain_allowlist": self.strict_domain_allowlist,
            "retention_hours": self.retention_hours,
            "has_api_key": !self.api_key.trim().is_empty(),
            "has_inbound_key": !self.inbound_key.trim().is_empty(),
            "tls_enabled": self.tls_enabled,
            "tls_cert_path": self.tls_cert_path,
            "tls_key_path": self.tls_key_path,
        })
    }
}

/// Fixed-iteration bitwise constant-time comparison with folded length XOR.
/// Rejects empty secrets (`expected.is_empty()`).
#[must_use]
pub fn constant_time_eq(provided: &str, expected: &str) -> bool {
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for idx in 0..max_len {
        let byte_a = a.get(idx).copied().unwrap_or(0);
        let byte_b = b.get(idx).copied().unwrap_or(0);
        diff |= usize::from(byte_a ^ byte_b);
    }
    diff == 0
}

#[must_use]
pub fn now_epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
