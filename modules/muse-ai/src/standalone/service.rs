//! Application service coordinating `MuseAccountPool`, `MuseJobQueue`, SQLite accounts,
//! HAR session imports, first-use skill pack bootstrap, `config.json` hot-reloading, and
//! namespace URL rewriting.

use super::storage::{apply_json_overrides, load_config_from_env_and_disk, SqliteAccountStore};
use crate::config::{Config, ConfigStore};
use crate::features::har::{
    extract_muse_config_from_har, mask_secret, safe_ws_url, HarExtractError,
    SANITIZED_HAR_COOKIE_WARNING,
};
use crate::providers::museai::accounts::{MuseAccount, MuseAccountPool, RotationStrategy};
use crate::providers::museai::queue::MuseJobQueue;
use crate::providers::museai::skills::{
    ensure_account_skills_bootstrapped, BUILTIN_SKILL_PACK_VERSION,
};
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

pub const MODULE_ID: &str = "muse-ai";
pub const DEFAULT_MOUNT_PREFIX: &str = "/custom/muse-ai";

fn bootstrap_enabled_accounts(accounts: &[MuseAccount]) {
    for acc in accounts {
        if acc.enabled {
            let _ = ensure_account_skills_bootstrapped(&acc.id, &acc.vm_id);
        }
    }
}

fn apply_account_json_patch(existing: &mut MuseAccount, body: &Value) {
    if let Some(l) = body
        .get("label")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        existing.label = l.to_string();
    }
    if let Some(b) = body
        .get("base_url")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        existing.base_url = b.trim_end_matches('/').to_string();
    }
    if let Some(ws) = body.get("ws_url").and_then(Value::as_str).map(str::trim) {
        let is_masked = ws.ends_with("?[credentials masked]")
            || (!existing.ws_url.is_empty() && ws == safe_ws_url(&existing.ws_url));
        if !is_masked {
            existing.ws_url = ws.to_string();
        }
    }
    if let Some(vm) = body.get("vm_id").and_then(Value::as_str) {
        existing.vm_id = vm.trim().to_string();
    }
    if let Some(c) = body
        .get("cookie")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('…') && *s != "****")
    {
        existing.cookie = c.to_string();
    }
    if let Some(t) = body
        .get("access_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.contains('…') && *s != "****")
    {
        existing.access_token = t.to_string();
    }
    if let Some(n) = body
        .get("notary_token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.contains('…') && *s != "****")
    {
        existing.notary_token = n.to_string();
    }
    if let Some(p) = body.get("proxy_url").and_then(Value::as_str) {
        let trimmed = p.trim();
        if !trimmed.contains("[REDACTED]") {
            existing.proxy_url = (!trimmed.is_empty()).then(|| trimmed.to_string());
        }
    }
    if let Some(en) = body.get("enabled").and_then(Value::as_bool) {
        existing.enabled = en;
    }
}

pub struct MuseStandaloneService {
    base_dir: PathBuf,
    config_store: ConfigStore,
    pool: Arc<MuseAccountPool>,
    queue: Arc<MuseJobQueue>,
    image_queue: Arc<MuseJobQueue>,
    account_store: SqliteAccountStore,
    persist_lock: Mutex<()>,
    last_config_mtime: Mutex<Option<SystemTime>>,
}

impl MuseStandaloneService {
    pub fn new(base_dir: PathBuf) -> io::Result<Self> {
        let fallback_state = base_dir.join("data").join("state");
        if std::env::var("GW_STATE_DIR").is_err() {
            let _ = fs::create_dir_all(&fallback_state);
        }

        let cfg = load_config_from_env_and_disk(&base_dir);
        let account_store = SqliteAccountStore::open(&base_dir)?;

        let mut initial_accounts = account_store.load_accounts().unwrap_or_default();
        for acc in &cfg.museai_accounts {
            if !initial_accounts.iter().any(|e| e.id == acc.id) {
                initial_accounts.push(acc.clone());
            }
        }
        if initial_accounts.is_empty() {
            if let Some(def) = MuseAccount::from_config_default(&cfg) {
                initial_accounts.push(def);
            }
        }

        let pool = Arc::new(MuseAccountPool::new(
            initial_accounts,
            cfg.museai_max_concurrent_per_account,
            cfg.museai_account_cooldown_secs,
            cfg.museai_session_cache_ttl_secs,
        ));
        pool.update_routing_policy(
            cfg.museai_round_robin_enabled,
            RotationStrategy::parse(&cfg.museai_rotation_strategy).unwrap_or_default(),
            cfg.museai_pool_wait_timeout_secs,
        );
        if let Ok(ledger) = crate::providers::museai::accounts::MuseVideoLedger::open(
            account_store.db_path().to_path_buf(),
            account_store.table_prefix(),
        ) {
            pool.attach_ledger(Arc::new(ledger));
        }
        let current_accounts = pool.accounts();
        let _ = account_store.save_all_accounts(&current_accounts);
        bootstrap_enabled_accounts(&current_accounts);

        crate::providers::museai::threads::register_cleanup_account_pool(&pool);

        let queue = Arc::new(MuseJobQueue::new_recoverable(
            cfg.museai_queue_workers.max(1),
            cfg.museai_max_queue_depth.max(16),
        ));
        let image_queue = Arc::new(MuseJobQueue::new_recoverable(
            cfg.museai_queue_workers.max(4),
            cfg.museai_max_queue_depth.max(64),
        ));
        let config_store = ConfigStore::new(cfg);

        if std::env::var("MUSE_AI_DISABLE_BG_CLEANUP").ok().as_deref() != Some("1") {
            crate::providers::museai::start_cleanup_worker_with_store(config_store.clone());
        }

        let mtime = fs::metadata(base_dir.join("config.json"))
            .and_then(|m| m.modified())
            .ok();

        Ok(Self {
            base_dir,
            config_store,
            pool,
            queue,
            image_queue,
            account_store,
            persist_lock: Mutex::new(()),
            last_config_mtime: Mutex::new(mtime),
        })
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn pool(&self) -> &Arc<MuseAccountPool> {
        &self.pool
    }

    pub fn queue(&self) -> &Arc<MuseJobQueue> {
        &self.queue
    }

    pub fn image_queue(&self) -> &Arc<MuseJobQueue> {
        &self.image_queue
    }

    pub fn account_table_name(&self) -> &str {
        self.account_store.table_name()
    }

    /// Returns `true` when no account lease, video queue task, or image queue task is active.
    pub fn is_idle(&self) -> bool {
        self.pool.total_in_flight() == 0
            && self.queue.queued_len() == 0
            && self.queue.active_workers() == 0
            && self.image_queue.queued_len() == 0
            && self.image_queue.active_workers() == 0
    }

    /// Hot-reloads `config.json` if modified on disk by `toolcase-gateway` Dashboard UI.
    pub fn refresh_config_if_changed(&self) -> Arc<Config> {
        let cfg_path = self.base_dir.join("config.json");
        let fast_mtime = fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
        let unchanged = self
            .last_config_mtime
            .lock()
            .ok()
            .is_some_and(|g| *g == fast_mtime || fast_mtime.is_none());
        if unchanged {
            return self.config_store.snapshot();
        }

        let _persist_guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current_mtime = fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
        let should_reload = if let Ok(mut guard) = self.last_config_mtime.lock() {
            if *guard != current_mtime && current_mtime.is_some() {
                *guard = current_mtime;
                true
            } else {
                false
            }
        } else {
            false
        };
        if should_reload {
            let fresh = load_config_from_env_and_disk(&self.base_dir);
            self.apply_runtime_config_locked(fresh);
        }
        self.config_store.snapshot()
    }

    pub fn config(&self) -> Arc<Config> {
        self.refresh_config_if_changed()
    }

    pub fn update_config_json(&self, patch: &Value) -> io::Result<Value> {
        let cfg_path = self.base_dir.join("config.json");
        {
            let _persist_guard = self
                .persist_lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let mut disk_json: Value = fs::read_to_string(&cfg_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| json!({}));
            if let (Some(dst), Some(src)) = (disk_json.as_object_mut(), patch.as_object()) {
                for (k, v) in src {
                    let is_masked = v.as_str().is_some_and(|s| {
                        s.ends_with("?[credentials masked]")
                            || s == "****"
                            || s.contains('…')
                            || s.contains("[REDACTED]")
                    });
                    if !is_masked {
                        dst.insert(k.clone(), v.clone());
                    }
                }
            }
            let formatted = serde_json::to_string_pretty(&disk_json)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            let tmp_path = self
                .base_dir
                .join(format!(".config.json.tmp.{}", uuid::Uuid::new_v4()));
            #[cfg(unix)]
            {
                use std::io::Write;
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&tmp_path)?;
                f.write_all(formatted.as_bytes())?;
                f.sync_all()?;
            }
            #[cfg(not(unix))]
            {
                fs::write(&tmp_path, &formatted)?;
            }
            if let Err(err) = fs::rename(&tmp_path, &cfg_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
            if let Ok(mut guard) = self.last_config_mtime.lock() {
                *guard = fs::metadata(&cfg_path).and_then(|m| m.modified()).ok();
            }

            let mut next = (*self.config_store.snapshot()).clone();
            apply_json_overrides(&mut next, patch);
            self.apply_runtime_config_locked(next);
        }
        Ok(self.masked_config_view())
    }

    fn apply_runtime_config_locked(&self, next: Config) {
        self.pool.update_limits(
            next.museai_max_concurrent_per_account,
            next.museai_account_cooldown_secs,
            next.museai_session_cache_ttl_secs,
        );
        self.pool.update_routing_policy(
            next.museai_round_robin_enabled,
            RotationStrategy::parse(&next.museai_rotation_strategy).unwrap_or_default(),
            next.museai_pool_wait_timeout_secs,
        );
        self.queue.update_limits(
            next.museai_queue_workers.max(1),
            next.museai_max_queue_depth.max(16),
        );
        self.image_queue.update_limits(
            next.museai_queue_workers.max(4),
            next.museai_max_queue_depth.max(64),
        );
        self.pool.upsert_default_from_config(&next);
        let accounts = self.pool.accounts();
        bootstrap_enabled_accounts(&accounts);
        if let Err(e) = self.account_store.save_all_accounts(&accounts) {
            crate::runtime::logger::log_message(
                "WARN",
                "museai_service",
                &format!("Failed to persist account pool during config reload: {e}"),
            );
        }
        self.config_store.replace(next);
    }

    pub fn masked_config_view(&self) -> Value {
        let cfg = self.config();
        json!({
            "module_id": MODULE_ID,
            "version": env!("CARGO_PKG_VERSION"),
            "base_url": cfg.museai_base_url,
            "ws_url": safe_ws_url(&cfg.museai_ws_url),
            "vm_id": cfg.museai_vm_id,
            "has_cookie": !cfg.museai_cookie.is_empty(),
            "cookie_preview": if cfg.museai_cookie.is_empty() { Value::Null } else { Value::String(mask_secret(&cfg.museai_cookie)) },
            "has_access_token": !cfg.museai_access_token.is_empty(),
            "has_notary_token": !cfg.museai_notary_token.is_empty(),
            "proxy_url": if cfg.museai_proxy_url.is_empty() { Value::Null } else { Value::String(crate::providers::museai::media::sanitize_api_error(&cfg.museai_proxy_url)) },
            "max_concurrent_per_account": cfg.museai_max_concurrent_per_account,
            "account_cooldown_secs": cfg.museai_account_cooldown_secs,
            "round_robin_enabled": cfg.museai_round_robin_enabled,
            "rotation_strategy": cfg.museai_rotation_strategy,
            "pool_wait_timeout_secs": cfg.museai_pool_wait_timeout_secs,
            "queue_workers": cfg.museai_queue_workers,
            "max_queue_depth": cfg.museai_max_queue_depth,
            "auto_cleanup_threads": cfg.museai_auto_cleanup_threads,
            "thread_retention_secs": cfg.museai_thread_retention_secs,
            "approval_mode": cfg.muse_approval.mode.as_str(),
            "account_count": self.pool.account_count(),
            "healthy_account_count": self.pool.healthy_account_count(),
            "video_eligible_account_count": self.pool.video_eligible_account_count(),
            "video_cooldown_count": self.pool.video_cooldown_count(),
            "video_region_blocked_count": self.pool.video_region_blocked_count(),
        })
    }

    pub fn persist_pool(&self) -> io::Result<()> {
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let accounts = self.pool.accounts();
        self.account_store.save_all_accounts(&accounts)
    }

    /// Atomically upserts accounts into `MuseAccountPool`, bootstraps skills, and persists to SQLite.
    pub fn upsert_accounts_and_persist(&self, accounts: Vec<MuseAccount>) -> io::Result<usize> {
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let added = self.pool.upsert_accounts(accounts);
        let snapshot = self.pool.accounts();
        self.account_store.save_all_accounts(&snapshot)?;
        bootstrap_enabled_accounts(&snapshot);
        Ok(added)
    }

    /// Atomically toggles an account's `enabled` state and persists to SQLite.
    pub fn set_account_enabled_and_persist(&self, id: &str, enabled: bool) -> io::Result<bool> {
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.pool.set_account_enabled(id, enabled) {
            return Ok(false);
        }
        let snapshot = self.pool.accounts();
        self.account_store.save_all_accounts(&snapshot)?;
        if enabled {
            bootstrap_enabled_accounts(&snapshot);
        }
        Ok(true)
    }

    /// Atomically removes an account by ID and persists to SQLite.
    pub fn remove_account_and_persist(&self, id: &str) -> io::Result<bool> {
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.pool.remove_account(id) {
            return Ok(false);
        }
        let snapshot = self.pool.accounts();
        self.account_store.save_all_accounts(&snapshot)?;
        Ok(true)
    }

    /// Atomically applies a JSON field patch to an existing account and persists to SQLite.
    pub fn update_account_and_persist(&self, id: &str, patch: &Value) -> io::Result<bool> {
        let _guard = self
            .persist_lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(mut existing) = self.pool.accounts().into_iter().find(|a| a.id == id) else {
            return Ok(false);
        };
        apply_account_json_patch(&mut existing, patch);
        self.pool.upsert_accounts(vec![existing]);
        let snapshot = self.pool.accounts();
        self.account_store.save_all_accounts(&snapshot)?;
        bootstrap_enabled_accounts(&snapshot);
        Ok(true)
    }

    pub fn import_har_bytes(
        &self,
        raw_bytes: &[u8],
        label: Option<&str>,
        account_id: Option<&str>,
    ) -> io::Result<Value> {
        let extracted = extract_muse_config_from_har(raw_bytes).map_err(|err| match err {
            HarExtractError::InvalidJson(msg) => io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Invalid HAR or cookie payload: {msg}"),
            ),
            HarExtractError::NotHar => io::Error::new(
                io::ErrorKind::InvalidInput,
                "Payload is not a valid HTTP Archive (.har) JSON",
            ),
            HarExtractError::NoMuseEntries => io::Error::new(
                io::ErrorKind::InvalidInput,
                "No Muse.ai / MetaAIVM session entries found in HAR",
            ),
        })?;

        if extracted.found_fields() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "No Muse.ai session credentials could be extracted from HAR",
            ));
        }

        let cfg = self.config();
        let id = account_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("har-{}", &uuid::Uuid::new_v4().to_string()[..8]));
        let acc_label = label
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("HAR Account ({id})"));

        let cookie_missing = extracted.cookie.is_none();
        let preserved_cookie = if cookie_missing {
            self.pool
                .accounts()
                .into_iter()
                .find(|a| a.id == id)
                .filter(|prev| {
                    extracted.vm_id.is_none()
                        || prev.vm_id.is_empty()
                        || extracted.vm_id.as_deref() == Some(prev.vm_id.as_str())
                })
                .map(|prev| prev.cookie)
                .unwrap_or_default()
        } else {
            extracted.cookie.clone().unwrap_or_default()
        };

        let vm_str = extracted.vm_id.clone().unwrap_or_default();
        let acc = MuseAccount {
            id: id.clone(),
            label: acc_label.clone(),
            base_url: extracted
                .base_url
                .clone()
                .unwrap_or_else(|| cfg.museai_base_url.clone()),
            cookie: preserved_cookie.clone(),
            ws_url: extracted.ws_url.clone().unwrap_or_default(),
            vm_id: vm_str.clone(),
            access_token: extracted.access_token.clone().unwrap_or_default(),
            notary_token: extracted.notary_token.clone().unwrap_or_default(),
            proxy_url: (!cfg.museai_proxy_url.is_empty()).then(|| cfg.museai_proxy_url.clone()),
            enabled: true,
        };
        let added = self.upsert_accounts_and_persist(vec![acc])?;
        let skill_status = ensure_account_skills_bootstrapped(&id, &vm_str).ok();

        let mut resp = json!({
            "status": "imported",
            "account_id": id,
            "label": acc_label,
            "newly_added": added > 0,
            "found_fields": extracted.found_fields(),
            "has_cookie": !preserved_cookie.is_empty(),
            "cookie_missing_in_har": cookie_missing,
            "has_access_token": extracted.access_token.is_some(),
            "has_notary_token": extracted.notary_token.is_some(),
            "vm_id": extracted.vm_id,
            "ws_url": extracted.ws_url.as_deref().map(safe_ws_url),
            "total_accounts": self.pool.account_count(),
            "skills_bootstrapped": skill_status.is_some(),
            "skill_pack_version": BUILTIN_SKILL_PACK_VERSION,
        });
        if cookie_missing && preserved_cookie.is_empty() {
            if let Some(obj) = resp.as_object_mut() {
                obj.insert(
                    "warning".to_string(),
                    Value::String(SANITIZED_HAR_COOKIE_WARNING.to_string()),
                );
            }
        }
        Ok(resp)
    }
}

/// Rewrites built-in `/muse-ai/v1/...` media URLs inside JSON payloads to match the active
/// gateway mount prefix (e.g. `/custom/muse-ai/v1/...`).
pub fn rewrite_mount_urls(val: &mut Value, mount_prefix: &str) {
    let clean_mount = mount_prefix.trim_end_matches('/');
    if clean_mount.is_empty() || clean_mount == "/muse-ai" {
        return;
    }
    match val {
        Value::String(s) => {
            if s.contains("/muse-ai/v1/") {
                *s = s.replace("/muse-ai/v1/", &format!("{clean_mount}/v1/"));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                rewrite_mount_urls(item, clean_mount);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                rewrite_mount_urls(v, clean_mount);
            }
        }
        _ => {}
    }
}
