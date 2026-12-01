//! Domain Entities and Value Objects for Proxy Guard.
//!
//! Clean Architecture: Core Domain Layer.
//! Pure business rules with zero transport, framework, or database dependencies.

mod metrics;
pub mod proxy;
mod proxy_parser;
mod proxy_types;
pub mod rules;

pub use metrics::{
    FlowMetrics, FlowOptimizationResult, PoolTrafficStats, ProxyReportMetrics, RequestLogEntry,
};
pub use proxy::{
    parse_country_input, PlaywrightProxyConfig, ProxyAuth, ProxyProtocol, ProxyRotationStrategy,
    ProxySelectionQuery, StickySessionConfig, UpstreamProxy,
};
pub use rules::{
    DefaultRoute, FilterDecision, FlowRequestDto, MockPayload, PatternType, ResourceType, Rule,
    RuleAction, RuleCategory,
};
