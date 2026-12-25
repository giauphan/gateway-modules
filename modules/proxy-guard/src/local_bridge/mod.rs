//! Local Rotating Proxy Bridge Subsystem (Mihomo / Clash Meta Hysteria2 & Gost).
//!
//! Clean Architecture: Domain + Infrastructure Bridge Layer.
//! Enables zero-hardcode Clash/Mihomo subscription & `.zip`/`config.yaml` ingestion
//! (automatic `load-balance` `round-robin` group conversion, duplicate-IP node deduplication,
//! multilingual ISO country & residential `家宽`/`RESI` tier inference, and per-node local
//! `listeners:` ports alongside `:7890` rotating `mixed-port`) plus `gost.yaml` (`:1080`)
//! lifecycle management, 1-click upstream pool synchronization, and exit-IP rotation verification.

pub mod clash_yaml;
pub mod gost_yaml;
pub mod pool_sync;
pub mod process;
pub mod runtime;
pub mod sub_fetcher;

use serde::{Deserialize, Serialize};
use std::ops::Not;

pub const DEFAULT_MIHOMO_MIXED_PORT: u16 = 7890;
pub const DEFAULT_MIHOMO_PER_NODE_BASE_PORT: u16 = 27901;
pub const DEFAULT_GOST_PORT: u16 = 1080;
pub const DEFAULT_CLASH_SUB_USER_AGENT: &str = "Clash/1.18.0";
pub const DEFAULT_ROTATION_CHECK_URL: &str = "https://checkip.windscribe.com/";
pub const DEFAULT_GEOIP_COUNTRY_CHECK_URL: &str = "https://api.country.is/";
pub const MIHOMO_BRIDGE_TAG: &str = "bridge:mihomo";
pub const GOST_BRIDGE_TAG: &str = "bridge:gost";

fn default_true() -> bool {
    true
}

fn default_resi_pool_name() -> String {
    "residential".to_string()
}

/// Controls how Mihomo nodes are registered into Proxy Guard's upstream pool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeRegisterMode {
    PerNode,
    RotatingPort,
    Both,
    None,
}

impl BridgeRegisterMode {
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            Some("rotating_port" | "rotating" | "single" | "mixed_port" | "gateway") => {
                Self::RotatingPort
            }
            Some("both" | "all") => Self::Both,
            Some("none" | "config_only" | "off") => Self::None,
            _ => Self::PerNode,
        }
    }

    #[must_use]
    pub fn uses_per_node_listeners(self) -> bool {
        matches!(self, Self::PerNode | Self::Both)
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PerNode => "per_node",
            Self::RotatingPort => "rotating_port",
            Self::Both => "both",
            Self::None => "none",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MihomoNodeInfo {
    pub name: String,
    pub proxy_type: String,
    pub server: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Not::not")]
    pub is_residential: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_multiplier: Option<f32>,
    pub is_duplicate_ip: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_listener_port: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MihomoOptimizeReport {
    pub optimized_yaml: String,
    pub mixed_port: u16,
    pub total_nodes_parsed: usize,
    pub unique_nodes_count: usize,
    pub residential_nodes_count: usize,
    pub duplicate_nodes_removed: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resi_nodes_excluded_from_rotating_group: Vec<String>,
    pub primary_group_converted: Option<String>,
    pub nodes: Vec<MihomoNodeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GostConfigSummary {
    pub listen_port: u16,
    pub upstream_nodes_count: usize,
    pub upstream_endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationProbeSample {
    pub attempt: usize,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_country: Option<String>,
    pub latency_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotationVerifyReport {
    pub proxy_url: String,
    pub target_url: String,
    pub total_probes: usize,
    pub success_count: usize,
    pub unique_exit_ips: Vec<String>,
    pub rotating_confirmed: bool,
    pub samples: Vec<RotationProbeSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolSyncSummary {
    pub register_mode: String,
    pub pool_name: String,
    #[serde(default = "default_resi_pool_name")]
    pub resi_pool_name: String,
    pub protocol: String,
    #[serde(default)]
    pub static_nodes_synced: usize,
    #[serde(default)]
    pub residential_nodes_synced: usize,
    pub added_or_updated_ids: Vec<String>,
    pub removed_stale_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedBridgeSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_subscription_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_user_agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_work_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mihomo_bin_path: Option<String>,
    pub mihomo_mixed_port: u16,
    pub mihomo_per_node_base_port: u16,
    pub mihomo_register_mode: String,
    pub mihomo_pool_name: String,
    #[serde(default = "default_resi_pool_name")]
    pub mihomo_resi_pool_name: String,
    pub mihomo_protocol: String,
    pub mihomo_deduplicate_by_ip: bool,
    pub mihomo_round_robin_group: bool,
    #[serde(default = "default_true")]
    pub mihomo_exclude_resi_from_rotating_group: bool,
    #[serde(default)]
    pub mihomo_autostart: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gost_work_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gost_bin_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gost_config_path: Option<String>,
    pub gost_port: u16,
    pub gost_pool_name: String,
    pub gost_protocol: String,
    #[serde(default)]
    pub gost_autostart: bool,
}

impl Default for PersistedBridgeSettings {
    fn default() -> Self {
        Self {
            mihomo_subscription_url: None,
            mihomo_user_agent: Some(DEFAULT_CLASH_SUB_USER_AGENT.to_string()),
            mihomo_work_dir: None,
            mihomo_bin_path: None,
            mihomo_mixed_port: DEFAULT_MIHOMO_MIXED_PORT,
            mihomo_per_node_base_port: DEFAULT_MIHOMO_PER_NODE_BASE_PORT,
            mihomo_register_mode: BridgeRegisterMode::PerNode.as_str().to_string(),
            mihomo_pool_name: "static_ip".to_string(),
            mihomo_resi_pool_name: default_resi_pool_name(),
            mihomo_protocol: "socks5".to_string(),
            mihomo_deduplicate_by_ip: true,
            mihomo_round_robin_group: true,
            mihomo_exclude_resi_from_rotating_group: true,
            mihomo_autostart: false,
            gost_work_dir: None,
            gost_bin_path: None,
            gost_config_path: None,
            gost_port: DEFAULT_GOST_PORT,
            gost_pool_name: "static_ip".to_string(),
            gost_protocol: "socks5".to_string(),
            gost_autostart: false,
        }
    }
}

/// Masks sensitive tokens in Clash subscription URLs before exposing status payloads.
#[must_use]
pub fn mask_subscription_url(url: &str) -> String {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "***".to_string();
    };
    let (authority, tail) = match rest.find(['/', '?']) {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let query_hint = tail
        .split_once('?')
        .map(|(_, q)| {
            if q.contains("clash=1") {
                "?clash=1"
            } else {
                "?***"
            }
        })
        .unwrap_or("");
    format!("{scheme}://{authority}/***{query_hint}")
}
