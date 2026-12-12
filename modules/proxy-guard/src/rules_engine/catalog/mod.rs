//! Built-in filtering rules catalog for Proxy Guard.
//!
//! Clean Architecture: Domain Layer (Static Domain Knowledge).
//! Comprehensive, battle-tested filters for high-impact bandwidth waste.

macro_rules! catalog_rule {
    ($id:expr, $name:expr, $category:ident, $pattern_type:ident, $pattern:expr, $action:ident, $priority:expr, $description:expr) => {
        $crate::domain::Rule::new(
            $id,
            $name,
            $crate::domain::RuleCategory::$category,
            $crate::domain::PatternType::$pattern_type,
            $pattern,
            $crate::domain::RuleAction::$action,
            $priority,
            $description,
        )
    };
}

pub mod advertising;
pub mod analytics;
pub mod browser_noise;
pub mod media_fonts;

use crate::domain::Rule;

/// Comprehensive built-in rules catalog aggregating all domain categories.
pub fn builtin_rules() -> Vec<Rule> {
    let mut rules = Vec::with_capacity(110);
    rules.extend(analytics::analytics_rules());
    rules.extend(advertising::advertising_rules());
    rules.extend(media_fonts::media_and_font_rules());
    rules.extend(browser_noise::browser_noise_rules());
    rules
}
