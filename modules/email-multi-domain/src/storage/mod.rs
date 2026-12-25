//! Storage Layer: Gateway `SQLite` Path Resolution and Zero-Panic In-Memory Fallback Store.

pub mod sqlite;

pub use sqlite::SqliteMailStorage;

use crate::domain::{
    now_epoch_ms, DomainError, DomainName, EmailAddress, MailHubConfig, ManagedDomain, MessageId,
    StoredEmail,
};
use crate::ports::{
    DeleteTarget, EmailListFilter, MailHubStats, MailStoragePort, NewInboundEmail, OtpLookupQuery,
};
use serde_json::Value;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const DB_PATH_ENV_VARS: &[&str] = &[
    "EMAIL_MULTI_DOMAIN_DB_PATH",
    "GW_MODULE_DB_PATH",
    "GATEWAY_DB_PATH",
    "TOOLCASE_GATEWAY_DB",
];

#[must_use]
pub fn resolve_gateway_db_path(base_dir: &Path) -> PathBuf {
    resolve_gateway_db_path_with_env(base_dir, |k| std::env::var(k).ok())
}

pub fn resolve_gateway_db_path_with_env(
    base_dir: &Path,
    mut get_env: impl FnMut(&str) -> Option<String>,
) -> PathBuf {
    if let Some(env_db) = resolve_db_from_env(&mut get_env) {
        return env_db;
    }
    if let Some(cfg_db) = resolve_db_from_local_config(base_dir) {
        return cfg_db;
    }
    if let Some(discovered) = discover_ancestor_gateway_db(base_dir) {
        return discovered;
    }
    base_dir.join(".state").join("email-multi-domain.db")
}

fn resolve_db_from_env(get_env: &mut impl FnMut(&str) -> Option<String>) -> Option<PathBuf> {
    for &var_name in DB_PATH_ENV_VARS {
        if let Some(raw) = get_env(var_name) {
            let clean = raw.trim();
            if !clean.is_empty() {
                return Some(PathBuf::from(clean));
            }
        }
    }
    let state_dir = get_env("GW_STATE_DIR")?;
    let clean_dir = state_dir.trim();
    (!clean_dir.is_empty()).then(|| PathBuf::from(clean_dir).join("gateway.db"))
}

fn resolve_db_from_local_config(base_dir: &Path) -> Option<PathBuf> {
    let raw = fs::read_to_string(base_dir.join("config.json")).ok()?;
    let val = serde_json::from_str::<Value>(&raw).ok()?;
    let db_str = val.get("db_path")?.as_str()?.trim();
    if db_str.is_empty() {
        return None;
    }
    let candidate = PathBuf::from(db_str);
    Some(if candidate.is_absolute() {
        candidate
    } else {
        base_dir.join(candidate)
    })
}

fn discover_ancestor_gateway_db(base_dir: &Path) -> Option<PathBuf> {
    let is_ephemeral = base_dir.starts_with(std::env::temp_dir());
    let mut search_roots = vec![base_dir.to_path_buf()];
    if !is_ephemeral {
        if let Ok(cwd) = std::env::current_dir() {
            search_roots.push(cwd);
        }
    }
    let relative_probes: &[&str] = if is_ephemeral {
        &["gateway.db", ".gw_state/gateway.db"]
    } else {
        &[
            "gateway.db",
            ".gw_state/gateway.db",
            "toolcase-gateway-rs/.gw_state/gateway.db",
        ]
    };

    for start in search_roots {
        for anc in start.ancestors().take(5) {
            for rel in relative_probes {
                let candidate = anc.join(rel);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[derive(Default)]
struct InMemoryState {
    emails: Vec<StoredEmail>,
    domains: BTreeMap<String, (bool, bool, String, i64)>,
    config: Option<MailHubConfig>,
}

/// Thread-safe in-memory storage adapter used for unit tests and read-only disk fallback.
#[derive(Default)]
pub struct InMemoryMailStorage {
    state: Mutex<InMemoryState>,
}

impl InMemoryMailStorage {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

fn email_matches_criteria(
    email: &StoredEmail,
    recipient: Option<&str>,
    domain: Option<&str>,
    unread_only: bool,
    since_ms: i64,
    sender_lower: &str,
) -> bool {
    email.received_at >= since_ms
        && (!unread_only || !email.is_read)
        && recipient.is_none_or(|r| email.recipient == r)
        && domain.is_none_or(|d| email.domain == d)
        && (sender_lower.is_empty() || email.sender.to_ascii_lowercase().contains(sender_lower))
}

impl MailStoragePort for InMemoryMailStorage {
    fn insert_emails(&self, batch: &[NewInboundEmail]) -> Result<Vec<StoredEmail>, DomainError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        let mut inserted = Vec::with_capacity(batch.len());
        for item in batch {
            let stored = item.to_stored_email(MessageId::new_v4().as_str().to_string());
            guard.emails.push(stored.clone());
            inserted.push(stored);
        }
        Ok(inserted)
    }

    fn find_and_maybe_consume_latest(
        &self,
        query: &OtpLookupQuery,
    ) -> Result<Option<StoredEmail>, DomainError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        let sender_needle = query
            .sender_filter
            .as_deref()
            .map_or_else(String::new, str::to_ascii_lowercase);
        let rec_opt = query.recipient.as_ref().map(EmailAddress::as_str);
        let dom_opt = query.domain.as_ref().map(DomainName::as_str);

        let best_idx = guard
            .emails
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                email_matches_criteria(
                    e,
                    rec_opt,
                    dom_opt,
                    query.unread_only,
                    query.since_ms,
                    &sender_needle,
                )
            })
            .max_by_key(|(_, e)| e.received_at)
            .map(|(idx, _)| idx);

        let Some(idx) = best_idx else {
            return Ok(None);
        };
        let snapshot = guard.emails[idx].clone();
        if query.consume && !guard.emails[idx].is_read {
            guard.emails[idx].is_read = true;
        }
        Ok(Some(snapshot))
    }

    fn get_email(&self, id: &MessageId) -> Result<Option<StoredEmail>, DomainError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        Ok(guard.emails.iter().find(|e| e.id == id.as_str()).cloned())
    }

    fn list_emails(&self, filter: &EmailListFilter) -> Result<Vec<StoredEmail>, DomainError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        let sender_needle = filter
            .sender_filter
            .as_deref()
            .map_or_else(String::new, str::to_ascii_lowercase);
        let rec_opt = filter.recipient.as_ref().map(EmailAddress::as_str);
        let dom_opt = filter.domain.as_ref().map(DomainName::as_str);

        let mut matched: Vec<StoredEmail> = guard
            .emails
            .iter()
            .filter(|e| {
                email_matches_criteria(
                    e,
                    rec_opt,
                    dom_opt,
                    filter.unread_only,
                    filter.since_ms,
                    &sender_needle,
                )
            })
            .cloned()
            .collect();
        matched.sort_by_key(|a| Reverse(a.received_at));
        matched.truncate(filter.limit.clamp(1, 100));
        Ok(matched)
    }

    fn delete_emails(&self, target: &DeleteTarget) -> Result<usize, DomainError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        let before = guard.emails.len();
        match target {
            DeleteTarget::ById(id) => guard.emails.retain(|e| e.id != id.as_str()),
            DeleteTarget::ByRecipient(to) => guard.emails.retain(|e| e.recipient != to.as_str()),
            DeleteTarget::ByDomain(dom) => guard.emails.retain(|e| e.domain != dom.as_str()),
            DeleteTarget::ExpiredBefore(cutoff) => {
                guard.emails.retain(|e| e.received_at >= *cutoff);
            }
        }
        Ok(before.saturating_sub(guard.emails.len()))
    }

    fn upsert_domains(
        &self,
        domains: &[DomainName],
        enabled: bool,
        catch_all: bool,
        note: &str,
    ) -> Result<Vec<ManagedDomain>, DomainError> {
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
            let now = now_epoch_ms();
            for dom in domains {
                let entry = guard.domains.entry(dom.as_str().to_string()).or_insert((
                    enabled,
                    catch_all,
                    note.to_string(),
                    now,
                ));
                entry.0 = enabled;
                entry.1 = catch_all;
                if !note.trim().is_empty() {
                    entry.2 = note.to_string();
                }
            }
        }
        self.list_domains(false)
    }

    fn list_domains(&self, enabled_only: bool) -> Result<Vec<ManagedDomain>, DomainError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        let mut out = Vec::with_capacity(guard.domains.len());
        for (dom, (enabled, catch_all, note, created_at)) in &guard.domains {
            if enabled_only && !enabled {
                continue;
            }
            let (count, unread, last_ts) = summarize_domain_emails(&guard.emails, dom);
            out.push(ManagedDomain {
                domain: dom.clone(),
                enabled: *enabled,
                catch_all: *catch_all,
                note: note.clone(),
                emails_received: count,
                unread_count: unread,
                last_received_at: last_ts,
                created_at: *created_at,
            });
        }
        Ok(out)
    }

    fn remove_domain(&self, domain: &DomainName, purge_emails: bool) -> Result<bool, DomainError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        let existed = guard.domains.remove(domain.as_str()).is_some();
        if purge_emails {
            guard.emails.retain(|e| e.domain != domain.as_str());
        }
        Ok(existed)
    }

    fn domain_registration_state(&self, domain: &DomainName) -> Result<Option<bool>, DomainError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        Ok(guard.domains.get(domain.as_str()).map(|v| v.0))
    }

    fn candidate_domains(&self) -> Result<Vec<DomainName>, DomainError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        let mut pool: Vec<DomainName> = guard
            .domains
            .iter()
            .filter(|(_, (enabled, _, _, _))| *enabled)
            .filter_map(|(d, _)| DomainName::parse(d).ok())
            .collect();
        if pool.is_empty() {
            let mut seen = HashSet::new();
            for e in &guard.emails {
                if seen.insert(e.domain.as_str()) {
                    if let Ok(parsed) = DomainName::parse(&e.domain) {
                        pool.push(parsed);
                    }
                }
            }
        }
        Ok(pool)
    }

    fn load_config(&self) -> Result<Option<MailHubConfig>, DomainError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        Ok(guard.config.clone())
    }

    fn save_config(&self, cfg: &MailHubConfig) -> Result<(), DomainError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        guard.config = Some(cfg.clone());
        Ok(())
    }

    fn stats(&self) -> Result<MailHubStats, DomainError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| DomainError::Storage("in-memory lock poisoned".to_string()))?;
        let unread_emails = guard.emails.iter().filter(|e| !e.is_read).count();
        let enabled_domains = guard.domains.values().filter(|v| v.0).count();
        let distinct_email_domains = guard
            .emails
            .iter()
            .map(|e| e.domain.as_str())
            .collect::<HashSet<_>>()
            .len();
        Ok(MailHubStats {
            total_emails: guard.emails.len(),
            unread_emails,
            managed_domains: guard.domains.len(),
            enabled_domains,
            distinct_email_domains,
        })
    }
}

fn summarize_domain_emails(emails: &[StoredEmail], dom: &str) -> (usize, usize, Option<i64>) {
    let mut count = 0_usize;
    let mut unread = 0_usize;
    let mut last_ts: Option<i64> = None;
    for e in emails {
        if e.domain == dom {
            count += 1;
            if !e.is_read {
                unread += 1;
            }
            last_ts = Some(last_ts.map_or(e.received_at, |cur| cur.max(e.received_at)));
        }
    }
    (count, unread, last_ts)
}
