//! Application Ports: Storage Trait Contracts and Zero-Latency `Condvar` Notification Hub.

use crate::domain::{
    DomainError, DomainName, EmailAddress, MailHubConfig, ManagedDomain, MessageId, StoredEmail,
};
use serde::{Deserialize, Serialize};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct NewInboundEmail {
    pub recipient: EmailAddress,
    pub sender: String,
    pub sender_name: String,
    pub subject: String,
    pub otp: Option<String>,
    pub verify_link: Option<String>,
    pub links: Vec<String>,
    pub text_body: String,
    pub html_body: String,
    pub source: String,
    pub received_at: i64,
}

impl NewInboundEmail {
    #[must_use]
    pub fn to_stored_email(&self, id: String) -> StoredEmail {
        StoredEmail {
            id,
            recipient: self.recipient.as_str().to_string(),
            domain: self.recipient.domain_str().to_string(),
            sender: self.sender.clone(),
            sender_name: self.sender_name.clone(),
            subject: self.subject.clone(),
            otp: self.otp.clone(),
            verify_link: self.verify_link.clone(),
            links: self.links.clone(),
            text_body: self.text_body.clone(),
            html_body: self.html_body.clone(),
            is_read: false,
            source: self.source.clone(),
            received_at: self.received_at,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct OtpLookupQuery {
    pub recipient: Option<EmailAddress>,
    pub domain: Option<DomainName>,
    pub unread_only: bool,
    pub consume: bool,
    pub since_ms: i64,
    pub sender_filter: Option<String>,
    pub wait_secs: u64,
}

#[derive(Debug, Clone)]
pub struct EmailListFilter {
    pub recipient: Option<EmailAddress>,
    pub domain: Option<DomainName>,
    pub sender_filter: Option<String>,
    pub unread_only: bool,
    pub since_ms: i64,
    pub limit: usize,
}

impl Default for EmailListFilter {
    fn default() -> Self {
        Self {
            recipient: None,
            domain: None,
            sender_filter: None,
            unread_only: false,
            since_ms: 0,
            limit: 20,
        }
    }
}

#[derive(Debug, Clone)]
pub enum DeleteTarget {
    ById(MessageId),
    ByRecipient(EmailAddress),
    ByDomain(DomainName),
    ExpiredBefore(i64),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MailHubStats {
    pub total_emails: usize,
    pub unread_emails: usize,
    pub managed_domains: usize,
    pub enabled_domains: usize,
    pub distinct_email_domains: usize,
}

pub trait MailStoragePort: Send + Sync {
    /// Inserts one or more inbound emails atomically.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on persistence failure.
    fn insert_emails(&self, batch: &[NewInboundEmail]) -> Result<Vec<StoredEmail>, DomainError>;

    /// Finds the latest email matching `query` (optionally marking it read atomically when `query.consume` is true).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on query failure.
    fn find_and_maybe_consume_latest(
        &self,
        query: &OtpLookupQuery,
    ) -> Result<Option<StoredEmail>, DomainError>;

    /// Fetches a single email by ID.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on query failure.
    fn get_email(&self, id: &MessageId) -> Result<Option<StoredEmail>, DomainError>;

    /// Lists emails matching `filter`, ordered newest-first.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on query failure.
    fn list_emails(&self, filter: &EmailListFilter) -> Result<Vec<StoredEmail>, DomainError>;

    /// Deletes emails matching `target` and returns the number of deleted rows.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on deletion failure.
    fn delete_emails(&self, target: &DeleteTarget) -> Result<usize, DomainError>;

    /// Registers or updates a batch of managed domains.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on persistence failure.
    fn upsert_domains(
        &self,
        domains: &[DomainName],
        enabled: bool,
        catch_all: bool,
        note: &str,
    ) -> Result<Vec<ManagedDomain>, DomainError>;

    /// Lists managed domains enriched with per-domain message and unread statistics.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on query failure.
    fn list_domains(&self, enabled_only: bool) -> Result<Vec<ManagedDomain>, DomainError>;

    /// Removes a domain from the managed table (and optionally deletes its stored emails).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on deletion failure.
    fn remove_domain(&self, domain: &DomainName, purge_emails: bool) -> Result<bool, DomainError>;

    /// Checks explicit domain status: `Some(true)` if enabled, `Some(false)` if disabled, `None` if unregistered.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on query failure.
    fn domain_registration_state(&self, domain: &DomainName) -> Result<Option<bool>, DomainError>;

    /// Returns candidate domains for `/new` address generation (enabled managed domains, falling back to observed domains).
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on query failure.
    fn candidate_domains(&self) -> Result<Vec<DomainName>, DomainError>;

    /// Loads persisted module configuration, if saved.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on read failure.
    fn load_config(&self) -> Result<Option<MailHubConfig>, DomainError>;

    /// Persists module configuration.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on write failure.
    fn save_config(&self, cfg: &MailHubConfig) -> Result<(), DomainError>;

    /// Computes live storage statistics.
    ///
    /// # Errors
    /// Returns `DomainError::Storage` on query failure.
    fn stats(&self) -> Result<MailHubStats, DomainError>;
}

/// Thread-safe, zero-polling generation counter waking concurrent `/otp` and `/mail` waiters in < 1ms.
#[derive(Default)]
pub struct MailWaitHub {
    generation: Mutex<u64>,
    cvar: Condvar,
}

impl MailWaitHub {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn notify_new_mail(&self) {
        if let Ok(mut gen_guard) = self.generation.lock() {
            *gen_guard = gen_guard.wrapping_add(1);
            drop(gen_guard);
            self.cvar.notify_all();
        }
    }

    /// Evaluates `try_fetch` immediately, and if `None`, blocks on `Condvar` (also waking every 750ms
    /// to observe external multi-process SQLite writes) until `deadline` or a match arrives.
    ///
    /// # Errors
    /// Propagates any `DomainError` returned by `try_fetch`.
    pub fn wait_for_match<T, F>(
        &self,
        wait_duration: Duration,
        mut try_fetch: F,
    ) -> Result<Option<T>, DomainError>
    where
        F: FnMut() -> Result<Option<T>, DomainError>,
    {
        if let Some(found) = try_fetch()? {
            return Ok(Some(found));
        }
        if wait_duration.is_zero() {
            return Ok(None);
        }
        let deadline = Instant::now() + wait_duration;
        loop {
            let observed_gen = self.generation.lock().map_or(0, |g| *g);
            if let Some(found) = try_fetch()? {
                return Ok(Some(found));
            }
            let now = Instant::now();
            if now >= deadline {
                return Ok(None);
            }
            let step = (deadline - now).min(Duration::from_millis(750));
            if let Ok(guard) = self.generation.lock() {
                if *guard == observed_gen {
                    if let Err(e) = self.cvar.wait_timeout(guard, step) {
                        eprintln!("[email-multi-domain] Warning: wait_timeout poisoned: {e}");
                        return try_fetch();
                    }
                }
            } else {
                std::thread::sleep(step);
            }
        }
    }
}
