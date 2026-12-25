//! Domain Entities and Value Objects for Proxy Guard.
//!
//! Clean Architecture: Core Domain Layer.
//! Pure business rules with zero transport, framework, or database dependencies.

mod bounded_map;
pub mod dispatch_decision;
mod host_stats;
mod metrics;
mod metrics_checkpoint;
pub mod preferred_countries;
pub mod provider;
pub mod proxy;
mod proxy_dedup;
mod proxy_parser;
mod proxy_range;
pub mod proxy_region;
mod proxy_sticky;
mod proxy_structured;
pub mod proxy_tls_sni;
mod proxy_types;
mod proxy_update;
pub mod resi_rotation;
pub mod rules;

pub use bounded_map::{evict_oldest_by_key, GenerationalMap};
pub use dispatch_decision::{DispatchDecisionEntry, MAX_DISPATCH_DECISIONS};
pub use host_stats::{ResiHostUsage, MAX_RESI_HOST_ENTRIES};
pub use metrics::{
    format_bytes_compact, FlowMetrics, FlowOptimizationResult, PoolTrafficStats,
    ProxyReportMetrics, RequestLogEntry,
};
pub use metrics_checkpoint::{MetricsCheckpoint, MetricsWindowDelta};
pub use preferred_countries::{
    client_ip_matches_preference_key, merge_preferred_countries_json,
    normalize_client_preferred_countries, normalize_preferred_country_value,
    normalize_provider_preferred_countries, resolve_wildcard_preferred_countries,
    validate_client_preference_key,
};
pub use provider::{
    infer_provider_from_host, infer_provider_from_url_or_host,
    is_disallowed_cross_provider_piggyback_host, is_ech_outer_sni_for_named_tunnel,
    is_high_bandwidth_streaming_provider, is_proxy_allowed_for_resi_policy,
    is_resi_allowed_for_provider, is_shared_captcha_host, normalize_resi_allowed_providers,
    parse_provider_entry, resolve_effective_target_provider, resolve_explicit_or_inferred_provider,
    ProviderHealthRecord,
};
pub use proxy::{
    parse_country_input, CleanProxyTier, PlaywrightProxyConfig, ProxyAuth, ProxyFeedbackSignal,
    ProxyProtocol, ProxyRotationStrategy, ProxySelectionQuery, StickySessionConfig, UpstreamProxy,
};
pub use proxy_dedup::{
    is_better_keeper, proxy_endpoint_dedup_key, validate_and_deduplicate_proxies, DedupOutcome,
    DedupReport, DuplicateEntry, DuplicateReason,
};
pub(crate) use proxy_parser::extract_country_from_username;
pub use proxy_parser::{countries_match, normalize_iso_country};
pub use proxy_range::{
    expand_host_range, expand_proxy_input_for_check, expand_proxy_input_items, expand_proxy_line,
    parse_proxy_input_with_mode, parse_proxy_line_with_mode, prefers_group_proxy,
    MAX_PROXY_RANGE_EXPANSION,
};
pub use proxy_region::{
    country_to_region, extract_country_query_from_json, extract_exclude_countries_from_json,
    extract_exit_country_and_region_from_body, infer_provider_host_region, is_auto_region_token,
    is_unambiguous_region_token, json_requests_auto_region, normalize_optional_country_filter,
    normalize_optional_country_list, normalize_optional_region_filter, normalize_region_code,
    regions_match, strip_trailing_region_annotation, CANONICAL_REGIONS,
};
pub use proxy_sticky::extract_inline_session_token_from_id;
pub(crate) use proxy_tls_sni::extract_tls_sni_from_json_obj;
pub use proxy_tls_sni::{
    extract_suggested_san_hostname_from_tls_error, format_tls_handshake_error, is_ip_literal_host,
    is_permanent_tls_cert_error, normalize_and_validate_tls_sni, requires_dns_tls_sni_for_raw_ip,
    TlsSniHostname,
};
pub use proxy_types::BanditEwmaSnapshot;
pub use proxy_types::{
    is_bridge_resi_pool, is_explicit_non_resi_pool, is_metered_residential_pool_or_tag,
    is_residential_pool_or_tag, is_residential_provider_host, is_static_or_unmetered_pool,
    resolve_route_pool_target, BanditArmSnapshotRecord, BanditNodeSnapshotRecord, ProxyProductTier,
};
pub use proxy_update::UpstreamProxyUpdate;
pub use resi_rotation::{
    compute_sticky_token_hex, infer_provider_from_error_message, is_dirty_ip_rotatable_error,
    is_proxy_ingress_unreachable_error, is_proxy_transport_or_gateway_failure,
    is_public_routable_ip, is_timeout_or_congestion_error, ResiRotationStateSnapshot,
    RotatedSessionRecord, DEFAULT_UNHEALTHY_FAILURE_THRESHOLD, LOOPBACK_BRIDGE_FAILURE_THRESHOLD,
};
pub use rules::{
    DefaultRoute, FilterDecision, FlowRequestDto, MockPayload, PatternType, ResourceType, Rule,
    RuleAction, RuleCategory,
};
