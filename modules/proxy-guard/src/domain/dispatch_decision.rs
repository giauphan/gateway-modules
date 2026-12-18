//! Domain Value Object for Persisted Upstream Proxy Dispatch Decision Audit Logs (`v1.72.2`).
//!
//! Clean Architecture: Core Domain Layer.

use serde::{Deserialize, Serialize};

/// Bounded ring-buffer retention for `recent_dispatch_decisions` across RAM, `.state`, and SQLite.
pub const MAX_DISPATCH_DECISIONS: usize = 200;

/// Immutable audit record emitted each time `/proxies/next` (or MCP `get_next_proxy`) classifies a lease.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchDecisionEntry {
    pub timestamp_utc: String,
    pub provider: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    pub requested_country: String,
    pub strategy: String,
    pub selected_proxy_id: String,
    pub selected_host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_country: Option<String>,
    pub product_tier: String,
    pub selection_tier: String,
    pub clean_score: u8,
    pub clean_static_available: usize,
    pub resi_avoided: bool,
    pub reason: String,
}
