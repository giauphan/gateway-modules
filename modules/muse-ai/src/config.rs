//! Standalone domain configuration for `muse-ai`.

use crate::providers::museai::accounts::MuseAccount;
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MuseApprovalMode {
    Off,
    Observe,
    ScopedAuto,
}

impl MuseApprovalMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Observe => "observe",
            Self::ScopedAuto => "on",
        }
    }
}

pub fn parse_muse_approval_mode(value: &str) -> MuseApprovalMode {
    match value.trim().to_ascii_lowercase().as_str() {
        "observe" => MuseApprovalMode::Observe,
        "on" | "scoped_auto" | "scoped-auto" => MuseApprovalMode::ScopedAuto,
        _ => MuseApprovalMode::Off,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MuseApprovalConfig {
    pub mode: MuseApprovalMode,
    pub allowed_types: Vec<String>,
    pub allowed_destinations: Vec<String>,
    pub prefer_allow_once: bool,
    pub allow_always: bool,
    pub max_decisions_per_job: usize,
    pub approval_timeout_secs: u64,
}

impl Default for MuseApprovalConfig {
    fn default() -> Self {
        Self {
            mode: MuseApprovalMode::Off,
            allowed_types: vec!["network".to_string()],
            allowed_destinations: Vec::new(),
            prefer_allow_once: true,
            allow_always: false,
            max_decisions_per_job: 3,
            approval_timeout_secs: 30,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub io_timeout: Option<Duration>,
    pub default_model: String,
    pub museai_base_url: String,
    pub museai_cookie: String,
    pub museai_ws_url: String,
    pub museai_access_token: String,
    pub museai_notary_token: String,
    pub museai_vm_id: String,
    pub museai_auto_cleanup_threads: bool,
    pub museai_thread_retention_secs: u64,
    pub museai_cleanup_interval_secs: u64,
    pub museai_accounts: Vec<MuseAccount>,
    pub museai_max_concurrent_per_account: usize,
    pub museai_account_cooldown_secs: u64,
    pub museai_session_cache_ttl_secs: u64,
    pub museai_queue_workers: usize,
    pub museai_max_queue_depth: usize,
    pub museai_round_robin_enabled: bool,
    pub museai_rotation_strategy: String,
    pub museai_pool_wait_timeout_secs: u64,
    pub museai_proxy_url: String,
    pub muse_approval: MuseApprovalConfig,
    pub default_video_prompt: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            io_timeout: Some(Duration::from_secs(120)),
            default_model: "muse".into(),
            museai_base_url: "https://muse.ai".into(),
            museai_cookie: String::new(),
            museai_ws_url: "wss://hatch.metaaivm.com/v1/noise".into(),
            museai_access_token: String::new(),
            museai_notary_token: String::new(),
            museai_vm_id: String::new(),
            museai_auto_cleanup_threads: true,
            museai_thread_retention_secs: 7200,
            museai_cleanup_interval_secs: 300,
            museai_accounts: Vec::new(),
            museai_max_concurrent_per_account: 2,
            museai_account_cooldown_secs: 120,
            museai_session_cache_ttl_secs: 300,
            museai_queue_workers: 8,
            museai_max_queue_depth: 500,
            museai_round_robin_enabled: true,
            museai_rotation_strategy: "least_loaded_round_robin".into(),
            museai_pool_wait_timeout_secs: 180,
            museai_proxy_url: String::new(),
            muse_approval: MuseApprovalConfig::default(),
            default_video_prompt:
                "A colorful butterfly landing gently on a blooming sunflower, macro video".into(),
        }
    }
}

/// Lightweight thread-safe snapshot holder compatible with `start_cleanup_worker_with_store`.
#[derive(Clone)]
pub struct ConfigStore {
    inner: Arc<RwLock<Arc<Config>>>,
}

impl ConfigStore {
    pub fn new(initial: Config) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(initial))),
        }
    }

    pub fn snapshot(&self) -> Arc<Config> {
        self.inner
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|e| Arc::clone(&e.into_inner()))
    }

    pub fn replace(&self, next: Config) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = Arc::new(next);
        }
    }
}
