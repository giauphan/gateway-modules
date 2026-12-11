//! Rules Matching Engine and Builtin Catalog.
//!
//! Clean Architecture: Domain Rules Engine.
//! Contains comprehensive, battle-tested filters for high-impact bandwidth waste.

pub mod catalog;

use crate::domain::{
    DefaultRoute, FilterDecision, PatternType, ResourceType, Rule, RuleAction, RuleCategory,
};
use crate::mock_factory::MockFactory;
pub use catalog::builtin_rules;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

pub struct RulesEngine {
    rules: Vec<Rule>,
    pool_exact_best: HashMap<String, usize>,
    pool_suffix_best: HashMap<String, usize>,
    pool_non_domain_indices: Vec<usize>,
    exact_best: HashMap<String, usize>,
    suffix_best: HashMap<String, usize>,
    extension_best: HashMap<String, usize>,
    non_domain_indices: Vec<usize>,
    whitelist: HashSet<String>,
    default_route: DefaultRoute,
}

impl RulesEngine {
    pub fn new(rules: Vec<Rule>, whitelist: Vec<String>) -> Self {
        Self::with_default_route(rules, whitelist, DefaultRoute::ForwardUpstream)
    }

    pub fn with_default_route(
        mut rules: Vec<Rule>,
        whitelist: Vec<String>,
        default_route: DefaultRoute,
    ) -> Self {
        // Normalize non-regex patterns to lowercase upfront so deserialized JSON/SQLite rules
        // with mixed-case domains or extensions always match normalized URLs/hosts.
        for rule in &mut rules {
            let normalized = rule.pattern.trim().to_ascii_lowercase();
            if rule.pattern != normalized {
                rule.pattern = normalized;
            }
        }

        // Deterministic precedence:
        // 1. Higher priority first (user rules >= 120 beat builtin catalog <= 100)
        // 2. ExactDomain beats DomainSuffix/wildcard at the same priority
        // 3. Longer / more specific pattern beats shorter pattern
        rules.sort_by_key(|r| {
            (
                std::cmp::Reverse(r.priority),
                std::cmp::Reverse(r.pattern_type == PatternType::ExactDomain),
                std::cmp::Reverse(r.pattern.len()),
            )
        });

        let mut pool_exact_best = HashMap::new();
        let mut pool_suffix_best = HashMap::new();
        let mut pool_non_domain_indices = Vec::new();
        let mut exact_best = HashMap::new();
        let mut suffix_best = HashMap::new();
        let mut extension_best = HashMap::new();
        let mut non_domain_indices = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let is_pool_rule = matches!(rule.action, RuleAction::RoutePool(_));
            match rule.pattern_type {
                PatternType::ExactDomain if !rule.pattern.is_empty() => {
                    let key = rule.pattern.trim_end_matches('.').to_string();
                    exact_best.entry(key.clone()).or_insert(idx);
                    if is_pool_rule {
                        pool_exact_best.entry(key).or_insert(idx);
                    }
                }
                PatternType::DomainSuffix
                    if !rule.pattern.is_empty() && !rule.pattern.starts_with('.') =>
                {
                    let key = rule.pattern.trim_end_matches('.').to_string();
                    suffix_best.entry(key.clone()).or_insert(idx);
                    if is_pool_rule {
                        pool_suffix_best.entry(key).or_insert(idx);
                    }
                }
                PatternType::Extension
                    if rule.pattern.starts_with('.') && !rule.pattern[1..].contains('.') =>
                {
                    extension_best.entry(rule.pattern.clone()).or_insert(idx);
                    if is_pool_rule {
                        pool_non_domain_indices.push(idx);
                    }
                }
                _ => {
                    non_domain_indices.push(idx);
                    if is_pool_rule {
                        pool_non_domain_indices.push(idx);
                    }
                }
            }
        }

        let normalized_whitelist: HashSet<String> = whitelist
            .into_iter()
            .map(|wl| wl.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|wl| !wl.is_empty())
            .collect();

        Self {
            rules,
            pool_exact_best,
            pool_suffix_best,
            pool_non_domain_indices,
            exact_best,
            suffix_best,
            extension_best,
            non_domain_indices,
            whitelist: normalized_whitelist,
            default_route,
        }
    }

    pub fn with_builtin_rules() -> Self {
        Self::new(catalog::builtin_rules(), Vec::new())
    }

    pub fn builtin_rules() -> Vec<Rule> {
        catalog::builtin_rules()
    }

    pub fn default_route(&self) -> &DefaultRoute {
        &self.default_route
    }

    fn best_domain_index(
        lower_host: &str,
        exact_map: &HashMap<String, usize>,
        suffix_map: &HashMap<String, usize>,
    ) -> Option<usize> {
        let mut best = exact_map.get(lower_host).copied();
        if !suffix_map.is_empty() && !lower_host.is_empty() {
            let mut candidate = lower_host;
            loop {
                if let Some(&idx) = suffix_map.get(candidate) {
                    best = Some(best.map_or(idx, |prev| prev.min(idx)));
                }
                match candidate.find('.') {
                    Some(dot_pos) => candidate = &candidate[dot_pos + 1..],
                    None => break,
                }
            }
        }
        best
    }

    fn is_whitelisted(&self, lower_host: &str) -> bool {
        if self.whitelist.is_empty() || lower_host.is_empty() {
            return false;
        }
        let mut candidate = lower_host;
        loop {
            if self.whitelist.contains(candidate) {
                return true;
            }
            match candidate.find('.') {
                Some(dot_pos) => candidate = &candidate[dot_pos + 1..],
                None => return false,
            }
        }
    }

    fn find_first_matching(
        &self,
        indices: &[usize],
        upper_bound: Option<usize>,
        lower_host: &str,
        lower_url: &str,
        lower_path: &str,
    ) -> Option<usize> {
        for &idx in indices {
            if let Some(bound) = upper_bound {
                if idx >= bound {
                    break;
                }
            }
            if let Some(rule) = self.rules.get(idx) {
                if rule.matches_normalized(lower_host, lower_url, lower_path) {
                    return Some(idx);
                }
            }
        }
        None
    }

    fn best_general_rule_index(
        &self,
        lower_host: &str,
        lower_url: &str,
        lower_path: &str,
    ) -> Option<usize> {
        let dom_idx = Self::best_domain_index(lower_host, &self.exact_best, &self.suffix_best);
        let ext_idx = if !self.extension_best.is_empty() {
            extract_dotted_extension(lower_path)
                .and_then(|ext| self.extension_best.get(ext).copied())
        } else {
            None
        };
        let bound = min_option(dom_idx, ext_idx);
        let other_idx = self.find_first_matching(
            &self.non_domain_indices,
            bound,
            lower_host,
            lower_url,
            lower_path,
        );
        min_option(bound, other_idx)
    }

    /// Finds the highest-precedence HeavyMedia/Font or explicit sub-path/extension blocking rule
    /// that must still block wasteful downloads (`.mp4`, `.webm`, `.m3u8`, `.woff2`, `/segment/`,
    /// `favicon.ico`, etc.) even when the parent domain is routed to a named pool like `residential`.
    fn find_media_or_specific_block_override(
        &self,
        pool_rule: &Rule,
        lower_host: &str,
        lower_url: &str,
        lower_path: &str,
    ) -> Option<&Rule> {
        // 1. Check extension-based media/font/bloat blocks (.mp4, .webm, .m3u8, .woff2, .js.map, ...)
        let mut best_block_idx: Option<usize> = None;
        if let Some(ext) = extract_dotted_extension(lower_path) {
            if let Some(&idx) = self.extension_best.get(ext) {
                if let Some(r) = self.rules.get(idx) {
                    if r.action.is_blocked() {
                        best_block_idx = Some(idx);
                    }
                }
            }
        }
        // 2. Check URL/path/regex media/font/waste blocking rules (/segment/, /videoplayback, scontent, ...)
        for &idx in &self.non_domain_indices {
            if let Some(cur_best) = best_block_idx {
                if idx >= cur_best {
                    break;
                }
            }
            if let Some(r) = self.rules.get(idx) {
                if r.action.is_blocked()
                    && (matches!(r.category, RuleCategory::HeavyMedia | RuleCategory::Font)
                        || r.priority >= pool_rule.priority)
                    && r.matches_normalized(lower_host, lower_url, lower_path)
                {
                    best_block_idx = Some(idx);
                    break;
                }
            }
        }
        // 3. Check more-specific blocked subdomains under a wildcard pool suffix (e.g. video.domain.example under *.domain.example)
        if pool_rule.pattern_type == PatternType::DomainSuffix {
            if let Some(dom_idx) =
                Self::best_domain_index(lower_host, &self.exact_best, &self.suffix_best)
            {
                if let Some(dom_rule) = self.rules.get(dom_idx) {
                    let more_specific_subdomain = dom_rule.pattern.len() > pool_rule.pattern.len()
                        || dom_rule.priority > pool_rule.priority;
                    if dom_rule.action.is_blocked() && more_specific_subdomain {
                        best_block_idx = min_option(best_block_idx, Some(dom_idx));
                    }
                }
            }
        }
        best_block_idx.and_then(|idx| self.rules.get(idx))
    }

    fn build_rule_decision(
        rule: &Rule,
        clean_url: &str,
        method_upper: String,
        resource_type: ResourceType,
    ) -> FilterDecision {
        let mock = MockFactory::create_mock(&rule.action, clean_url);
        let saved = if matches!(
            rule.action,
            RuleAction::RoutePool(_) | RuleAction::ForwardUpstream
        ) {
            0
        } else {
            match rule.category {
                RuleCategory::HeavyMedia => resource_type.typical_byte_size(),
                RuleCategory::Font => 120_000,
                RuleCategory::Analytics | RuleCategory::Advertising | RuleCategory::Telemetry => {
                    match resource_type {
                        ResourceType::Script => 85_000,
                        ResourceType::Beacon | ResourceType::Image => 2_500,
                        _ => 15_000,
                    }
                }
                RuleCategory::Custom => resource_type.typical_byte_size().max(20_000),
            }
        };

        FilterDecision {
            url: clean_url.to_string(),
            method: method_upper,
            resource_type,
            action: rule.action.clone(),
            matched_rule_id: Some(rule.id.clone()),
            category: Some(rule.category),
            estimated_bytes_saved: saved,
            mock,
            reason: format!("Matched rule '{}' ({:?})", rule.name, rule.category),
        }
    }

    /// Evaluates a request against explicit split-routing rules, media/heavy-payload guards,
    /// whitelist, built-in catalog, and configurable default fallback route.
    pub fn evaluate(&self, url: &str, method: &str, resource_hint: Option<&str>) -> FilterDecision {
        let clean_url = url.trim();
        let lower_host = extract_host(clean_url);
        let lower_url: Cow<'_, str> = if clean_url.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(clean_url.to_ascii_lowercase())
        } else {
            Cow::Borrowed(clean_url)
        };
        let lower_path = lower_url
            .split(['?', '#'])
            .next()
            .unwrap_or(lower_url.as_ref());
        let resource_type = ResourceType::infer(clean_url, resource_hint);
        let method_upper = method.to_ascii_uppercase();
        let host_whitelisted = self.is_whitelisted(&lower_host);

        // 1. Explicit user-defined Pool split-routing rules take precedence over generic whitelist,
        //    EXCEPT heavy media/video/font/extension blocks still fire unless the host is whitelisted!
        let pool_dom_idx =
            Self::best_domain_index(&lower_host, &self.pool_exact_best, &self.pool_suffix_best);
        let pool_other_idx = self.find_first_matching(
            &self.pool_non_domain_indices,
            pool_dom_idx,
            &lower_host,
            &lower_url,
            lower_path,
        );
        if let Some(best_idx) = min_option(pool_dom_idx, pool_other_idx) {
            if let Some(pool_rule) = self.rules.get(best_idx) {
                if !host_whitelisted {
                    if let Some(block_rule) = self.find_media_or_specific_block_override(
                        pool_rule,
                        &lower_host,
                        &lower_url,
                        lower_path,
                    ) {
                        return Self::build_rule_decision(
                            block_rule,
                            clean_url,
                            method_upper,
                            resource_type,
                        );
                    }
                }
                return FilterDecision {
                    url: clean_url.to_string(),
                    method: method_upper,
                    resource_type,
                    action: pool_rule.action.clone(),
                    matched_rule_id: Some(pool_rule.id.clone()),
                    category: Some(pool_rule.category),
                    estimated_bytes_saved: 0,
                    mock: None,
                    reason: format!(
                        "Matched split-routing rule '{}' ({:?})",
                        pool_rule.name, pool_rule.action
                    ),
                };
            }
        }

        // 2. Whitelist check (overrides all blocking rules; entries pre-normalized to lowercase)
        if host_whitelisted {
            return FilterDecision {
                url: clean_url.to_string(),
                method: method_upper,
                resource_type,
                action: RuleAction::ForwardUpstream,
                matched_rule_id: None,
                category: None,
                estimated_bytes_saved: 0,
                mock: None,
                reason: format!("Host '{lower_host}' is explicitly whitelisted"),
            };
        }

        // 3. Indexed lookup over pre-sorted rules (higher priority first, exact before suffix)
        if let Some(best_idx) = self.best_general_rule_index(&lower_host, &lower_url, lower_path) {
            if let Some(rule) = self.rules.get(best_idx) {
                return Self::build_rule_decision(rule, clean_url, method_upper, resource_type);
            }
        }

        // 4. Fallthrough: apply configurable default fallback route
        match &self.default_route {
            DefaultRoute::ForwardUpstream => FilterDecision {
                url: clean_url.to_string(),
                method: method_upper,
                resource_type,
                action: RuleAction::ForwardUpstream,
                matched_rule_id: None,
                category: None,
                estimated_bytes_saved: 0,
                mock: None,
                reason: "No blocking rule matched; forwarded to upstream proxy".to_string(),
            },
            DefaultRoute::Direct => FilterDecision {
                url: clean_url.to_string(),
                method: method_upper,
                resource_type,
                action: RuleAction::BypassDirect,
                matched_rule_id: None,
                category: None,
                estimated_bytes_saved: resource_type.typical_byte_size(),
                mock: None,
                reason: "Default route: Direct (bypass paid upstream proxy)".to_string(),
            },
            DefaultRoute::Pool(pool) => FilterDecision {
                url: clean_url.to_string(),
                method: method_upper,
                resource_type,
                action: RuleAction::RoutePool(pool.clone()),
                matched_rule_id: None,
                category: None,
                estimated_bytes_saved: 0,
                mock: None,
                reason: format!("Default route: Pool '{pool}'"),
            },
        }
    }
}

fn min_option(a: Option<usize>, b: Option<usize>) -> Option<usize> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

fn extract_dotted_extension(lower_path: &str) -> Option<&str> {
    let last_segment = lower_path.rsplit('/').next()?;
    let dot_idx = last_segment.rfind('.')?;
    Some(&last_segment[dot_idx..])
}

/// Helper to parse normalized lowercase host from a URL or `host:port` authority.
/// Strips scheme, query/fragment, userinfo (`user:pass@`), port, IPv6 brackets, and trailing FQDN dots.
pub fn extract_host(url: &str) -> String {
    let trimmed = url.trim();
    let without_proto = if let Some(idx) = trimmed.find("://") {
        &trimmed[idx + 3..]
    } else {
        trimmed
    };

    let authority = without_proto
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(without_proto);
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);

    let host_no_port = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if host_port.matches(':').count() > 1 {
        // Unbracketed IPv6 literal
        host_port
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };

    host_no_port.trim_end_matches('.').to_ascii_lowercase()
}
