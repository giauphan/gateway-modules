//! Application Business Rules: `EmailMultiDomainService` Orchestrator.

pub mod diagnostics;
pub mod parsing;

pub use parsing::{extract_domains_from_json_value, parse_domain_tokens};

use crate::domain::extract::{extract_links, extract_otp, strip_html};
use crate::domain::{
    constant_time_eq, now_epoch_ms, DnsRecordGuide, DomainError, DomainName, EmailAddress,
    MailHubConfig, ManagedDomain, MessageId, StoredEmail, MAX_BODY_CHARS, MODULE_ID,
    PHYSICAL_TABLE_DOMAIN, PHYSICAL_TABLE_EMAIL,
};
use crate::mime::{parse_display_and_email, parse_raw_mime, truncate_chars};
use crate::ports::{
    DeleteTarget, EmailListFilter, MailStoragePort, MailWaitHub, NewInboundEmail, OtpLookupQuery,
};
use parsing::{
    apply_env_overrides, apply_json_config_patch, collect_json_recipients, encode_alnum_slug,
    extract_json_from_field,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

pub struct EmailMultiDomainService {
    storage: Arc<dyn MailStoragePort>,
    wait_hub: MailWaitHub,
    config_cache: RwLock<MailHubConfig>,
    active_smtp_port: AtomicU16,
    active_http_port: AtomicU16,
    starttls_active: AtomicBool,
}

impl EmailMultiDomainService {
    /// Initializes the application service, loading persisted configuration and environment overrides.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if initial configuration load fails.
    pub fn new(storage: Arc<dyn MailStoragePort>) -> Result<Self, DomainError> {
        let mut cfg = storage.load_config()?.unwrap_or_default();
        apply_env_overrides(&mut cfg);

        let svc = Self {
            storage,
            wait_hub: MailWaitHub::new(),
            config_cache: RwLock::new(cfg),
            active_smtp_port: AtomicU16::new(0),
            active_http_port: AtomicU16::new(0),
            starttls_active: AtomicBool::new(false),
        };
        svc.seed_env_domains();
        Ok(svc)
    }

    fn seed_env_domains(&self) {
        for key in ["EMAIL_MULTI_DOMAIN_DOMAINS", "DOMAINS"] {
            if let Ok(raw) = std::env::var(key) {
                let parsed = parse_domain_tokens(&raw);
                if !parsed.is_empty() {
                    if let Err(e) = self.storage.upsert_domains(&parsed, true, true, "env") {
                        eprintln!("[email-multi-domain] Warning: failed to seed {key}: {e}");
                    }
                }
            }
        }
    }

    pub fn set_runtime_smtp_status(&self, bound_port: u16, has_starttls: bool) {
        self.active_smtp_port.store(bound_port, Ordering::Release);
        self.starttls_active.store(has_starttls, Ordering::Release);
    }

    pub fn set_runtime_http_port(&self, bound_port: u16) {
        self.active_http_port.store(bound_port, Ordering::Release);
    }

    #[must_use]
    pub fn active_smtp_port(&self) -> u16 {
        self.active_smtp_port.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn active_http_port(&self) -> u16 {
        self.active_http_port.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn is_starttls_active(&self) -> bool {
        self.starttls_active.load(Ordering::Acquire)
    }

    /// Reads the active in-memory configuration snapshot.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` if the configuration lock is poisoned.
    pub fn get_config(&self) -> Result<MailHubConfig, DomainError> {
        self.config_cache
            .read()
            .map(|g| g.clone())
            .map_err(|_| DomainError::Storage("config lock poisoned".to_string()))
    }

    /// Updates and persists module configuration from a partial JSON payload.
    ///
    /// # Errors
    /// Returns `DomainError` if validation or persistence fails.
    pub fn update_config(&self, patch: &Value) -> Result<MailHubConfig, DomainError> {
        let Some(obj) = patch.as_object() else {
            return Err(DomainError::Validation(
                "config update payload must be a JSON object".to_string(),
            ));
        };
        let mut cfg = self.get_config()?;
        apply_json_config_patch(&mut cfg, obj)?;
        self.storage.save_config(&cfg)?;
        {
            let mut guard = self
                .config_cache
                .write()
                .map_err(|_| DomainError::Storage("config lock poisoned".to_string()))?;
            *guard = cfg.clone();
        }

        if let Some(dom_val) = obj.get("domains") {
            let domains = extract_domains_from_json_value(dom_val)?;
            if !domains.is_empty() {
                self.storage
                    .upsert_domains(&domains, true, true, "config")?;
            }
        }
        Ok(cfg)
    }

    /// Verifies admin/read token (`api_key`) in constant time.
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` if missing or invalid.
    pub fn authorize_admin_token(&self, token: Option<&str>) -> Result<(), DomainError> {
        let cfg = self.get_config()?;
        if cfg.api_key.trim().is_empty() {
            return Err(DomainError::Unauthorized(
                "API key is not configured for direct HTTP access".to_string(),
            ));
        }
        let provided = token.map_or("", str::trim);
        if constant_time_eq(provided, cfg.api_key.trim()) {
            Ok(())
        } else {
            Err(DomainError::Unauthorized(
                "invalid or missing admin API key".to_string(),
            ))
        }
    }

    /// Verifies write-only webhook token (`inbound_key` OR `api_key`) in constant time.
    ///
    /// # Errors
    /// Returns `DomainError::Unauthorized` if neither configured key matches.
    pub fn authorize_inbound_token(
        &self,
        token: Option<&str>,
        require_when_direct: bool,
    ) -> Result<(), DomainError> {
        let cfg = self.get_config()?;
        let has_inbound = !cfg.inbound_key.trim().is_empty();
        let has_api = !cfg.api_key.trim().is_empty();
        if !has_inbound && !has_api {
            if require_when_direct {
                return Err(DomainError::Unauthorized(
                    "configure inbound_key or api_key before accepting direct webhooks".to_string(),
                ));
            }
            return Ok(());
        }
        let provided = token.map_or("", str::trim);
        if (has_inbound && constant_time_eq(provided, cfg.inbound_key.trim()))
            || (has_api && constant_time_eq(provided, cfg.api_key.trim()))
        {
            Ok(())
        } else {
            Err(DomainError::Unauthorized(
                "invalid or missing inbound webhook token".to_string(),
            ))
        }
    }

    /// Queries registration state (`None`, `Some(false)`, or `Some(true)`) for `domain`.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on lookup failure.
    pub fn domain_registration_state(
        &self,
        domain: &DomainName,
    ) -> Result<Option<bool>, DomainError> {
        self.storage.domain_registration_state(domain)
    }

    /// Determines whether an inbound SMTP `RCPT TO` domain is accepted.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on lookup failure.
    pub fn is_rcpt_domain_accepted(&self, domain: &DomainName) -> Result<bool, DomainError> {
        let cfg = self.get_config()?;
        match self.storage.domain_registration_state(domain)? {
            Some(true) => Ok(true),
            Some(false) => Ok(false),
            None => Ok(!cfg.strict_domain_allowlist),
        }
    }

    /// Runs a 3-stage DNS (`MX`/`A`) and live loopback ESMTP/OTP roundtrip diagnostic for `raw_domain`.
    ///
    /// # Errors
    /// Returns `DomainError` if domain parsing or storage operations fail.
    pub fn test_domain(
        &self,
        raw_domain: &str,
        cleanup: bool,
        resolver_override: Option<SocketAddr>,
    ) -> Result<Value, DomainError> {
        diagnostics::run_domain_self_test(self, raw_domain, cleanup, resolver_override)
    }

    /// Generates a new random catch-all email address across active or requested domains.
    ///
    /// # Errors
    /// Returns `DomainError::Validation` if no valid domains are configured or provided.
    pub fn generate_email(
        &self,
        requested_domain_csv: Option<&str>,
        prefix: Option<&str>,
    ) -> Result<(EmailAddress, DomainName), DomainError> {
        let mut pool = Vec::new();
        if let Some(raw) = requested_domain_csv
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            for part in raw.split([',', ';', ' ']) {
                let t = part.trim();
                if !t.is_empty() {
                    pool.push(DomainName::parse(t)?);
                }
            }
        }
        if pool.is_empty() {
            pool = self.storage.candidate_domains()?;
        }
        if pool.is_empty() {
            return Err(DomainError::Validation(
                "no domains registered yet; add domains via POST /domains or pass ?domain=example.com"
                    .to_string(),
            ));
        }

        let entropy = uuid::Uuid::new_v4();
        let bytes = entropy.as_bytes();
        let pick_idx = (usize::from(bytes[0]) << 8 | usize::from(bytes[1])) % pool.len();
        let chosen = pool[pick_idx].clone();

        let clean_prefix: String = prefix
            .unwrap_or("")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .take(24)
            .collect::<String>()
            .to_ascii_lowercase();

        let slug = encode_alnum_slug(&bytes[2..], if clean_prefix.is_empty() { 10 } else { 6 });
        let local = if clean_prefix.is_empty() {
            slug
        } else {
            format!("{clean_prefix}_{slug}")
        };
        let addr = EmailAddress::parse(&format!("{local}@{}", chosen.as_str()))?;
        Ok((addr, chosen))
    }

    /// Parses and stores an inbound RFC 5322 MIME message for one or more envelope recipients.
    ///
    /// # Errors
    /// Returns `DomainError` if recipient validation or persistence fails.
    pub fn ingest_raw_mime(
        &self,
        envelope_recipients: &[EmailAddress],
        mail_from: &str,
        raw_bytes: &[u8],
        source: &str,
    ) -> Result<Vec<StoredEmail>, DomainError> {
        let parsed = parse_raw_mime(raw_bytes, mail_from);
        let recipients: Vec<EmailAddress> = if envelope_recipients.is_empty() {
            parsed.header_recipients
        } else {
            envelope_recipients.to_vec()
        };
        if recipients.is_empty() {
            return Err(DomainError::Validation(
                "no valid recipient address found in envelope or MIME headers".to_string(),
            ));
        }

        let now = now_epoch_ms();
        let mut seen = HashSet::with_capacity(recipients.len());
        let mut batch = Vec::with_capacity(recipients.len());
        let mut auto_domains = Vec::new();

        for rcpt in recipients {
            if !seen.insert(rcpt.as_str().to_string()) {
                continue;
            }
            if let Ok(dom) = rcpt.domain() {
                if self.storage.domain_registration_state(&dom)?.is_none() {
                    auto_domains.push(dom);
                }
            }
            batch.push(NewInboundEmail {
                recipient: rcpt,
                sender: parsed.sender.clone(),
                sender_name: parsed.sender_name.clone(),
                subject: parsed.subject.clone(),
                otp: parsed.otp.clone(),
                verify_link: parsed.verify_link.clone(),
                links: parsed.links.clone(),
                text_body: parsed.text_body.clone(),
                html_body: parsed.html_body.clone(),
                source: source.to_string(),
                received_at: now,
            });
        }

        self.auto_register_observed_domains(&auto_domains);
        let stored = self.storage.insert_emails(&batch)?;
        if !stored.is_empty() {
            self.wait_hub.notify_new_mail();
        }
        Ok(stored)
    }

    /// Ingests an HTTP webhook (`POST /inbound`) from JSON or raw `message/rfc822` MIME bytes.
    ///
    /// # Errors
    /// Returns `DomainError` if payload parsing or storage fails.
    pub fn ingest_webhook(
        &self,
        raw_body: &[u8],
        content_type: &str,
        fallback_to: Option<&str>,
    ) -> Result<Vec<StoredEmail>, DomainError> {
        let ct_lower = content_type.to_ascii_lowercase();
        let trimmed_start = raw_body.iter().copied().find(|b| !b.is_ascii_whitespace());

        if ct_lower.contains("application/json") || trimmed_start == Some(b'{') {
            if let Ok(val) = serde_json::from_slice::<Value>(raw_body) {
                return self.ingest_json_webhook(&val, fallback_to);
            }
        }

        let mut fallback_rcpts = Vec::new();
        if let Some(raw_to) = fallback_to {
            for token in raw_to.split(',') {
                if let Ok(addr) = EmailAddress::parse(token) {
                    fallback_rcpts.push(addr);
                }
            }
        }
        self.ingest_raw_mime(&fallback_rcpts, "", raw_body, "webhook")
    }

    fn ingest_json_webhook(
        &self,
        val: &Value,
        fallback_to: Option<&str>,
    ) -> Result<Vec<StoredEmail>, DomainError> {
        let recipients = collect_json_recipients(val, fallback_to);
        if let Some(raw_mime) = val
            .get("raw")
            .or_else(|| val.get("raw_mime"))
            .or_else(|| val.get("mime"))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            return self.ingest_raw_mime(&recipients, "", raw_mime.as_bytes(), "webhook");
        }
        if recipients.is_empty() {
            return Ok(Vec::new());
        }

        let raw_from = extract_json_from_field(val);
        let (parsed_name, parsed_addr) = parse_display_and_email(&raw_from);
        let subject = val
            .get("subject")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let html_raw = val
            .get("html")
            .or_else(|| val.get("html_body"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let text_raw = val
            .get("text")
            .or_else(|| val.get("text_body"))
            .and_then(Value::as_str)
            .unwrap_or("");

        let html_body = truncate_chars(html_raw.trim(), MAX_BODY_CHARS);
        let resolved_text = if text_raw.trim().is_empty() {
            strip_html(&html_body).into_owned()
        } else {
            text_raw.trim().to_string()
        };
        let text_body = truncate_chars(&resolved_text, MAX_BODY_CHARS);
        let otp = extract_otp(&subject, &text_body);
        let (verify_link, links) = extract_links(&text_body, &html_body);
        let now = now_epoch_ms();

        let mut auto_domains = Vec::new();
        let mut batch = Vec::with_capacity(recipients.len());
        for rcpt in recipients {
            if let Ok(dom) = rcpt.domain() {
                if self.storage.domain_registration_state(&dom)?.is_none() {
                    auto_domains.push(dom);
                }
            }
            batch.push(NewInboundEmail {
                recipient: rcpt,
                sender: parsed_addr.clone(),
                sender_name: parsed_name.clone(),
                subject: subject.clone(),
                otp: otp.clone(),
                verify_link: verify_link.clone(),
                links: links.clone(),
                text_body: text_body.clone(),
                html_body: html_body.clone(),
                source: "webhook".to_string(),
                received_at: now,
            });
        }

        self.auto_register_observed_domains(&auto_domains);
        let stored = self.storage.insert_emails(&batch)?;
        if !stored.is_empty() {
            self.wait_hub.notify_new_mail();
        }
        Ok(stored)
    }

    fn auto_register_observed_domains(&self, domains: &[DomainName]) {
        if !domains.is_empty() {
            if let Err(e) = self
                .storage
                .upsert_domains(domains, true, true, "auto-discovered")
            {
                eprintln!("[email-multi-domain] Warning: auto-register domain failed: {e}");
            }
        }
    }

    /// Queries or long-polls for the latest matching email/OTP, atomically marking it read when `consume` is true.
    ///
    /// # Errors
    /// Returns `DomainError` if query execution fails.
    pub fn wait_for_otp(
        &self,
        query: &OtpLookupQuery,
        max_wait_cap_secs: u64,
    ) -> Result<Option<StoredEmail>, DomainError> {
        let wait_secs = query.wait_secs.min(max_wait_cap_secs);
        self.wait_hub
            .wait_for_match(Duration::from_secs(wait_secs), || {
                self.storage.find_and_maybe_consume_latest(query)
            })
    }

    /// Lists emails matching `filter`, optionally long-polling until at least one arrives.
    ///
    /// # Errors
    /// Returns `DomainError` if query execution fails.
    pub fn list_emails_with_wait(
        &self,
        filter: &EmailListFilter,
        wait_secs: u64,
        max_wait_cap_secs: u64,
    ) -> Result<Vec<StoredEmail>, DomainError> {
        let capped = wait_secs.min(max_wait_cap_secs);
        let res = self
            .wait_hub
            .wait_for_match(Duration::from_secs(capped), || {
                let rows = self.storage.list_emails(filter)?;
                if rows.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(rows))
                }
            })?;
        Ok(res.unwrap_or_default())
    }

    /// Retrieves a single email by ID.
    ///
    /// # Errors
    /// Returns `DomainError` if ID validation or storage lookup fails.
    pub fn get_email(&self, raw_id: &str) -> Result<Option<StoredEmail>, DomainError> {
        let id = MessageId::parse(raw_id)?;
        self.storage.get_email(&id)
    }

    /// Deletes emails matching `target`.
    ///
    /// # Errors
    /// Returns `DomainError` on storage failure.
    pub fn delete_emails(&self, target: &DeleteTarget) -> Result<usize, DomainError> {
        self.storage.delete_emails(target)
    }

    /// Purges emails older than `retention_hours`.
    ///
    /// # Errors
    /// Returns `DomainError` on storage failure.
    pub fn run_retention_cleanup(&self) -> Result<usize, DomainError> {
        let cfg = self.get_config()?;
        if cfg.retention_hours == 0 {
            return Ok(0);
        }
        let window_ms =
            i64::try_from(cfg.retention_hours.saturating_mul(3_600_000)).unwrap_or(86_400_000);
        let cutoff = now_epoch_ms().saturating_sub(window_ms);
        self.storage
            .delete_emails(&DeleteTarget::ExpiredBefore(cutoff))
    }

    /// Registers or updates domains in bulk and attaches DNS MX setup guides.
    ///
    /// # Errors
    /// Returns `DomainError` if any domain name is invalid or storage fails.
    pub fn add_domains(
        &self,
        domains: &[DomainName],
        enabled: bool,
        note: &str,
    ) -> Result<Vec<(ManagedDomain, DnsRecordGuide)>, DomainError> {
        if domains.is_empty() {
            return Err(DomainError::Validation(
                "at least one valid domain is required".to_string(),
            ));
        }
        let all = self.storage.upsert_domains(domains, enabled, true, note)?;
        let cfg = self.get_config()?;
        Ok(all
            .into_iter()
            .map(|d| {
                let guide = DnsRecordGuide::for_domain(
                    &d.domain,
                    &cfg.smtp_hostname,
                    &cfg.public_server_ip,
                );
                (d, guide)
            })
            .collect())
    }

    /// Lists managed domains paired with their DNS MX setup guides.
    ///
    /// # Errors
    /// Returns `DomainError` on storage failure.
    pub fn list_domains_with_guides(
        &self,
        enabled_only: bool,
    ) -> Result<Vec<(ManagedDomain, DnsRecordGuide)>, DomainError> {
        let list = self.storage.list_domains(enabled_only)?;
        let cfg = self.get_config()?;
        Ok(list
            .into_iter()
            .map(|d| {
                let guide = DnsRecordGuide::for_domain(
                    &d.domain,
                    &cfg.smtp_hostname,
                    &cfg.public_server_ip,
                );
                (d, guide)
            })
            .collect())
    }

    /// Removes a domain from the managed pool.
    ///
    /// # Errors
    /// Returns `DomainError` if domain validation or storage removal fails.
    pub fn remove_domain(&self, raw_domain: &str, purge_emails: bool) -> Result<bool, DomainError> {
        let dom = DomainName::parse(raw_domain)?;
        self.storage.remove_domain(&dom, purge_emails)
    }

    /// Builds a comprehensive health and status JSON snapshot.
    ///
    /// # Errors
    /// Returns `DomainError` on storage failure.
    pub fn status_snapshot(&self) -> Result<Value, DomainError> {
        let cfg = self.get_config()?;
        let st = self.storage.stats()?;
        let smtp_live = self.active_smtp_port();
        let http_live = self.active_http_port();
        Ok(json!({
            "status": "healthy",
            "ok": true,
            "healthy": true,
            "module": MODULE_ID,
            "version": env!("CARGO_PKG_VERSION"),
            "table": PHYSICAL_TABLE_EMAIL,
            "domain_table": PHYSICAL_TABLE_DOMAIN,
            "smtp_configured_port": cfg.smtp_port,
            "smtp_port": if smtp_live > 0 { smtp_live } else { cfg.smtp_port },
            "smtp_listening": smtp_live > 0,
            "starttls": self.is_starttls_active(),
            "http_port": if http_live > 0 { http_live } else { cfg.http_port },
            "strict_domain_allowlist": cfg.strict_domain_allowlist,
            "retention_hours": cfg.retention_hours,
            "email_count": st.total_emails,
            "unread_count": st.unread_emails,
            "domain_count": st.managed_domains,
            "enabled_domain_count": st.enabled_domains,
            "inbound_webhook": true,
            "timestamp": now_epoch_ms(),
        }))
    }
}
