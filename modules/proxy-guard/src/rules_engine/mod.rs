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
    block_exact_best: HashMap<String, usize>,
    block_suffix_best: HashMap<String, usize>,
    direct_exact_best: HashMap<String, usize>,
    direct_suffix_best: HashMap<String, usize>,
    direct_extension_best: HashMap<String, usize>,
    direct_non_domain_indices: Vec<usize>,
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
        let mut block_exact_best = HashMap::new();
        let mut block_suffix_best = HashMap::new();
        let mut direct_exact_best = HashMap::new();
        let mut direct_suffix_best = HashMap::new();
        let mut direct_extension_best = HashMap::new();
        let mut direct_non_domain_indices = Vec::new();
        let mut exact_best = HashMap::new();
        let mut suffix_best = HashMap::new();
        let mut extension_best = HashMap::new();
        let mut non_domain_indices = Vec::new();

        for (idx, rule) in rules.iter().enumerate() {
            if !rule.enabled {
                continue;
            }
            let is_pool_rule = matches!(rule.action, RuleAction::RoutePool(_));
            let is_block_rule = rule.action.is_blocked();
            let is_direct_rule = matches!(rule.action, RuleAction::BypassDirect);
            match rule.pattern_type {
                PatternType::ExactDomain if !rule.pattern.is_empty() => {
                    let key = rule.pattern.trim_end_matches('.');
                    if !exact_best.contains_key(key) {
                        exact_best.insert(key.to_string(), idx);
                    }
                    if is_pool_rule && !pool_exact_best.contains_key(key) {
                        pool_exact_best.insert(key.to_string(), idx);
                    }
                    if is_block_rule && !block_exact_best.contains_key(key) {
                        block_exact_best.insert(key.to_string(), idx);
                    }
                    if is_direct_rule && !direct_exact_best.contains_key(key) {
                        direct_exact_best.insert(key.to_string(), idx);
                    }
                }
                PatternType::DomainSuffix
                    if !rule.pattern.is_empty() && !rule.pattern.starts_with('.') =>
                {
                    let key = rule.pattern.trim_end_matches('.');
                    if !suffix_best.contains_key(key) {
                        suffix_best.insert(key.to_string(), idx);
                    }
                    if is_pool_rule && !pool_suffix_best.contains_key(key) {
                        pool_suffix_best.insert(key.to_string(), idx);
                    }
                    if is_block_rule && !block_suffix_best.contains_key(key) {
                        block_suffix_best.insert(key.to_string(), idx);
                    }
                    if is_direct_rule && !direct_suffix_best.contains_key(key) {
                        direct_suffix_best.insert(key.to_string(), idx);
                    }
                }
                PatternType::Extension
                    if rule.pattern.starts_with('.') && !rule.pattern[1..].contains('.') =>
                {
                    if !extension_best.contains_key(rule.pattern.as_str()) {
                        extension_best.insert(rule.pattern.clone(), idx);
                    }
                    if is_pool_rule {
                        pool_non_domain_indices.push(idx);
                    }
                    if is_direct_rule && !direct_extension_best.contains_key(rule.pattern.as_str())
                    {
                        direct_extension_best.insert(rule.pattern.clone(), idx);
                    }
                }
                _ => {
                    non_domain_indices.push(idx);
                    if is_pool_rule {
                        pool_non_domain_indices.push(idx);
                    }
                    if is_direct_rule {
                        direct_non_domain_indices.push(idx);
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
            block_exact_best,
            block_suffix_best,
            direct_exact_best,
            direct_suffix_best,
            direct_extension_best,
            direct_non_domain_indices,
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

    /// Returns `true` when `raw_url_or_host` matches an explicitly whitelisted domain or parent suffix.
    #[must_use]
    pub fn is_host_whitelisted(&self, raw_url_or_host: &str) -> bool {
        let lower_host = extract_host(raw_url_or_host);
        self.is_whitelisted(&lower_host)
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

    fn best_direct_rule_index(
        &self,
        lower_host: &str,
        lower_url: &str,
        lower_path: &str,
    ) -> Option<usize> {
        let dom_idx = Self::best_domain_index(
            lower_host,
            &self.direct_exact_best,
            &self.direct_suffix_best,
        );
        let ext_idx = if !self.direct_extension_best.is_empty() {
            extract_dotted_extension(lower_path)
                .and_then(|ext| self.direct_extension_best.get(ext).copied())
        } else {
            None
        };
        let bound = min_option(dom_idx, ext_idx);
        let other_idx = self.find_first_matching(
            &self.direct_non_domain_indices,
            bound,
            lower_host,
            lower_url,
            lower_path,
        );
        min_option(bound, other_idx)
    }

    fn best_specific_domain_override_index(
        &self,
        pool_rule: &Rule,
        lower_host: &str,
        exact_map: &HashMap<String, usize>,
        suffix_map: &HashMap<String, usize>,
    ) -> Option<usize> {
        let is_eligible_override = |idx: usize| -> bool {
            self.rules.get(idx).is_some_and(|dom_rule| {
                if pool_rule.pattern_type == PatternType::DomainSuffix {
                    dom_rule.pattern.len() > pool_rule.pattern.len()
                        || dom_rule.priority > pool_rule.priority
                } else {
                    // For broad non-domain pool rules (e.g. UrlContains("sheerid") or UrlContains("https://")),
                    // allow domain-level Block and BypassDirect rules to override unless the pool rule
                    // explicitly targets a sub-path on that domain (including optional explicit :port).
                    let targets_domain_subpath =
                        pattern_targets_domain_subpath(&pool_rule.pattern, &dom_rule.pattern);
                    !targets_domain_subpath || dom_rule.priority > pool_rule.priority
                }
            })
        };
        let mut best = exact_map
            .get(lower_host)
            .copied()
            .filter(|&idx| is_eligible_override(idx));
        if !suffix_map.is_empty() && !lower_host.is_empty() {
            let mut candidate = lower_host;
            loop {
                if let Some(&idx) = suffix_map.get(candidate) {
                    if is_eligible_override(idx) {
                        best = Some(best.map_or(idx, |prev| prev.min(idx)));
                    }
                }
                match candidate.find('.') {
                    Some(dot_pos) => candidate = &candidate[dot_pos + 1..],
                    None => break,
                }
            }
        }
        best
    }

    /// Finds the highest-precedence HeavyMedia/Font or explicit sub-path/extension blocking rule
    /// (when `!host_whitelisted`), or a more-specific `BypassDirect` subdomain override under a
    /// wildcard `DomainSuffix` pool rule (which fires even when the parent domain is whitelisted).
    fn is_whitelisted_bloat_rule(rule: &Rule, allow_whitelisted_video: bool) -> bool {
        if !rule.action.is_blocked() {
            return false;
        }
        if matches!(rule.category, RuleCategory::Font) || rule.id.starts_with("service-worker") {
            return true;
        }
        if matches!(rule.category, RuleCategory::HeavyMedia) {
            if matches!(
                rule.id.as_str(),
                "sourcemaps"
                    | "css-sourcemaps"
                    | "web-manifest"
                    | "web-manifest-webmanifest"
                    | "favicon"
            ) {
                return true;
            }
            return !allow_whitelisted_video;
        }
        false
    }

    fn is_path_or_ext_bloat_pattern(rule: &Rule) -> bool {
        matches!(rule.pattern_type, PatternType::Extension)
            || rule.pattern.starts_with('/')
            || rule.pattern.starts_with('.')
            || rule.pattern == "favicon.ico"
    }

    /// Even when a host (e.g. `muse.ai`) is in `whitelist` to prevent domain-wide false-positive
    /// blocks, non-essential path/extension waste (`.woff2`, `.js.map`, `/sw.js`, and `.mp4`/`.webm`
    /// marketing videos on non-video-generator hosts that are not split-routed to `static_ip`)
    /// is still intercepted at 0 RESI bytes.
    fn find_whitelisted_bloat_override_index(
        &self,
        lower_host: &str,
        lower_url: &str,
        lower_path: &str,
    ) -> Option<usize> {
        let allow_whitelisted_video =
            lower_host == "metaaivm.com" || lower_host.ends_with(".metaaivm.com");
        let mut best: Option<usize> = None;
        if let Some(ext) = extract_dotted_extension(lower_path) {
            if let Some(&idx) = self.extension_best.get(ext) {
                if self
                    .rules
                    .get(idx)
                    .is_some_and(|r| Self::is_whitelisted_bloat_rule(r, allow_whitelisted_video))
                {
                    best = Some(idx);
                }
            }
        }
        for &idx in &self.non_domain_indices {
            if best.is_some_and(|cur| idx >= cur) {
                break;
            }
            if let Some(r) = self.rules.get(idx) {
                if Self::is_whitelisted_bloat_rule(r, allow_whitelisted_video)
                    && Self::is_path_or_ext_bloat_pattern(r)
                    && r.matches_normalized(lower_host, lower_url, lower_path)
                {
                    best = Some(idx);
                    break;
                }
            }
        }
        best
    }

    fn find_specific_block_or_direct_override(
        &self,
        pool_rule: &Rule,
        host_whitelisted: bool,
        lower_host: &str,
        lower_url: &str,
        lower_path: &str,
    ) -> Option<&Rule> {
        let pool_is_static = matches!(
            &pool_rule.action,
            RuleAction::RoutePool(p) if crate::domain::is_static_or_unmetered_pool(p)
        );
        let mut best_override_idx: Option<usize> = if host_whitelisted && !pool_is_static {
            self.find_whitelisted_bloat_override_index(lower_host, lower_url, lower_path)
        } else {
            None
        };

        if !host_whitelisted {
            // 1. Check extension-based media/font/bloat blocks (.mp4, .webm, .m3u8, .woff2, .js.map, ...)
            if let Some(ext) = extract_dotted_extension(lower_path) {
                if let Some(&idx) = self.extension_best.get(ext) {
                    if let Some(r) = self.rules.get(idx) {
                        if r.action.is_blocked() {
                            best_override_idx = Some(idx);
                        }
                    }
                }
            }
            // 2. Check URL/path/regex media/font/waste blocking rules (/segment/, /videoplayback, scontent, ...)
            for &idx in &self.non_domain_indices {
                if let Some(cur_best) = best_override_idx {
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
                        best_override_idx = Some(idx);
                        break;
                    }
                }
            }
        }

        // 3. Under a wildcard DomainSuffix or non-ExactDomain pool rule (e.g. UrlContains),
        //    allow domain-level blocked overrides (when !host_whitelisted) and BypassDirect
        //    domain overrides (even when the parent domain is whitelisted).
        if pool_rule.pattern_type != PatternType::ExactDomain {
            if !host_whitelisted {
                let block_dom_idx = self.best_specific_domain_override_index(
                    pool_rule,
                    lower_host,
                    &self.block_exact_best,
                    &self.block_suffix_best,
                );
                best_override_idx = min_option(best_override_idx, block_dom_idx);
            }
            let direct_dom_idx = self.best_specific_domain_override_index(
                pool_rule,
                lower_host,
                &self.direct_exact_best,
                &self.direct_suffix_best,
            );
            best_override_idx = min_option(best_override_idx, direct_dom_idx);
        }

        best_override_idx.and_then(|idx| self.rules.get(idx))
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
            let is_connect_other =
                method_upper == "CONNECT" && resource_type == ResourceType::Other;
            match rule.category {
                RuleCategory::HeavyMedia => {
                    if is_connect_other {
                        524_288
                    } else {
                        resource_type.typical_byte_size()
                    }
                }
                RuleCategory::Font => 120_000,
                RuleCategory::Analytics | RuleCategory::Advertising | RuleCategory::Telemetry => {
                    match resource_type {
                        ResourceType::Script => 85_000,
                        ResourceType::Beacon | ResourceType::Image => 2_500,
                        _ if is_connect_other => 45_000,
                        _ => 15_000,
                    }
                }
                RuleCategory::Custom => {
                    if is_connect_other {
                        65_000
                    } else {
                        resource_type.typical_byte_size().max(20_000)
                    }
                }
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
        //    EXCEPT heavy media/video/font/extension blocks still fire unless the host is whitelisted,
        //    and more-specific BypassDirect subdomain rules override wildcard DomainSuffix pools
        //    even when the parent domain is whitelisted.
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
                if let Some(override_rule) = self.find_specific_block_or_direct_override(
                    pool_rule,
                    host_whitelisted,
                    &lower_host,
                    &lower_url,
                    lower_path,
                ) {
                    return Self::build_rule_decision(
                        override_rule,
                        clean_url,
                        method_upper,
                        resource_type,
                    );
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

        // 2. Whitelist check (overrides domain-wide blocking rules without short-circuiting
        //    BypassDirect, DefaultRoute::Direct, or HeavyMedia/Font/ServiceWorker bloat guards)
        if host_whitelisted {
            if let Some(direct_idx) =
                self.best_direct_rule_index(&lower_host, &lower_url, lower_path)
            {
                if let Some(rule) = self.rules.get(direct_idx) {
                    return Self::build_rule_decision(rule, clean_url, method_upper, resource_type);
                }
            }
            if let Some(bloat_idx) =
                self.find_whitelisted_bloat_override_index(&lower_host, &lower_url, lower_path)
            {
                if let Some(rule) = self.rules.get(bloat_idx) {
                    return Self::build_rule_decision(rule, clean_url, method_upper, resource_type);
                }
            }
            return match &self.default_route {
                DefaultRoute::Direct => FilterDecision {
                    url: clean_url.to_string(),
                    method: method_upper,
                    resource_type,
                    action: RuleAction::BypassDirect,
                    matched_rule_id: None,
                    category: None,
                    estimated_bytes_saved: resource_type.typical_byte_size(),
                    mock: None,
                    reason: format!(
                        "Host '{lower_host}' is explicitly whitelisted; default route: Direct (bypass paid upstream proxy)"
                    ),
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
                    reason: format!(
                        "Host '{lower_host}' is explicitly whitelisted; default route: Pool '{pool}'"
                    ),
                },
                DefaultRoute::ForwardUpstream => FilterDecision {
                    url: clean_url.to_string(),
                    method: method_upper,
                    resource_type,
                    action: RuleAction::ForwardUpstream,
                    matched_rule_id: None,
                    category: None,
                    estimated_bytes_saved: 0,
                    mock: None,
                    reason: format!("Host '{lower_host}' is explicitly whitelisted"),
                },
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

/// Returns `true` when a `UrlContains` pattern specifies both a host matching `dom_pattern`
/// (with or without an explicit `:port`) and a sub-path (`/` after authority).
fn pattern_targets_domain_subpath(pool_pattern: &str, dom_pattern: &str) -> bool {
    let without_proto = match pool_pattern.find("://") {
        Some(idx) => &pool_pattern[idx + 3..],
        None => pool_pattern,
    };
    let Some(slash_idx) = without_proto.find('/') else {
        return false;
    };
    let authority = &without_proto[..slash_idx];
    if authority.is_empty() {
        return false;
    }
    let pattern_host = extract_host(authority);
    !pattern_host.is_empty()
        && (pattern_host == dom_pattern
            || pattern_host
                .strip_suffix(dom_pattern)
                .is_some_and(|prefix| prefix.ends_with('.')))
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
