//! Configuration entities and validated update parsing for Daily News.

use serde::{Deserialize, Serialize};

fn default_newsnow_url() -> String {
    "http://127.0.0.1:4444".to_string()
}
fn default_freshness() -> f64 {
    48.0
}
fn default_max_age_days() -> u32 {
    7
}
fn default_require_latest() -> bool {
    true
}
fn default_sources() -> Vec<String> {
    vec![
        "hackernews".to_string(),
        "reddit".to_string(),
        "github".to_string(),
        "producthunt".to_string(),
    ]
}
fn default_reddit_enabled() -> bool {
    true
}
fn default_reddit_subreddits() -> Vec<String> {
    vec![
        "LocalLLaMA".to_string(),
        "MachineLearning".to_string(),
        "artificial".to_string(),
        "technology".to_string(),
    ]
}
fn default_redis_url() -> String {
    "redis://localhost:6379/0".to_string()
}
fn default_redis_key() -> String {
    "news:incoming".to_string()
}
fn default_redis_type() -> String {
    "stream".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleConfig {
    #[serde(default = "default_newsnow_url")]
    pub newsnow_url: String,
    #[serde(default = "default_freshness")]
    pub freshness_window_hours: f64,
    #[serde(default = "default_max_age_days")]
    pub max_age_days: u32,
    #[serde(default = "default_require_latest")]
    pub require_latest_news: bool,
    #[serde(default = "default_sources")]
    pub default_sources: Vec<String>,
    #[serde(default)]
    pub redis_enabled: bool,
    #[serde(default = "default_redis_url")]
    pub redis_url: String,
    #[serde(default = "default_redis_key")]
    pub redis_key: String,
    #[serde(default = "default_redis_type")]
    pub redis_type: String,
    #[serde(default = "default_reddit_enabled")]
    pub reddit_enabled: bool,
    #[serde(default = "default_reddit_subreddits")]
    pub reddit_subreddits: Vec<String>,
    #[serde(default)]
    pub reddit_client_id: Option<String>,
    #[serde(default)]
    pub reddit_client_secret: Option<String>,
    #[serde(default)]
    pub reddit_base_url: Option<String>,
}

impl Default for ModuleConfig {
    fn default() -> Self {
        Self {
            newsnow_url: default_newsnow_url(),
            freshness_window_hours: default_freshness(),
            max_age_days: default_max_age_days(),
            require_latest_news: default_require_latest(),
            default_sources: default_sources(),
            redis_enabled: false,
            redis_url: default_redis_url(),
            redis_key: default_redis_key(),
            redis_type: default_redis_type(),
            reddit_enabled: default_reddit_enabled(),
            reddit_subreddits: default_reddit_subreddits(),
            reddit_client_id: None,
            reddit_client_secret: None,
            reddit_base_url: None,
        }
    }
}

pub fn parse_string_list(
    val: &serde_json::Value,
    field_name: &str,
    lowercase: bool,
) -> Result<Vec<String>, String> {
    let mut list = Vec::new();
    if let Some(arr) = val.as_array() {
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| format!("'{field_name}' elements must be strings"))?;
            let tr = if lowercase {
                s.trim().to_lowercase()
            } else {
                s.trim().to_string()
            };
            if !tr.is_empty() {
                list.push(tr);
            }
        }
    } else if let Some(s) = val.as_str() {
        for item in s.split(',') {
            let tr = if lowercase {
                item.trim().to_lowercase()
            } else {
                item.trim().to_string()
            };
            if !tr.is_empty() {
                list.push(tr);
            }
        }
    } else {
        return Err(format!(
            "'{field_name}' must be an array of strings or a comma-separated string"
        ));
    }
    Ok(list)
}

fn validate_redis_url_config(raw: &str, redis_enabled: bool) -> Result<(), String> {
    if raw.chars().any(char::is_control) {
        return Err("'redis_url' contains forbidden control characters".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        if redis_enabled {
            return Err("'redis_url' cannot be empty when Redis is enabled".to_string());
        }
        return Ok(());
    }
    if let Some((scheme, _)) = trimmed.split_once("://") {
        if scheme.eq_ignore_ascii_case("rediss") {
            return Err(
                "'redis_url' scheme 'rediss://' is not supported without TLS transport".to_string(),
            );
        }
        if !scheme.eq_ignore_ascii_case("redis") {
            return Err("'redis_url' must use the 'redis://' scheme".to_string());
        }
    } else {
        return Err("'redis_url' must start with 'redis://'".to_string());
    }
    if crate::redis::parse_redis_endpoint_str(trimmed).is_none() {
        return Err(format!(
            "'redis_url' is invalid or points to a restricted link-local/metadata host: {trimmed}"
        ));
    }
    Ok(())
}

impl ModuleConfig {
    fn apply_content_updates(
        &mut self,
        obj: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), String> {
        if let Some(val) = obj.get("freshness_window_hours") {
            let h = val
                .as_f64()
                .ok_or_else(|| "'freshness_window_hours' must be a positive number".to_string())?;
            if !h.is_finite() || h <= 0.0 || h > 8760.0 {
                return Err(
                    "'freshness_window_hours' must be between 0.1 and 8760.0 hours".to_string(),
                );
            }
            self.freshness_window_hours = h;
        }

        if let Some(val) = obj.get("max_age_days") {
            let d = val
                .as_u64()
                .ok_or_else(|| "'max_age_days' must be a positive integer".to_string())?;
            if d == 0 || d > 365 {
                return Err("'max_age_days' must be between 1 and 365 days".to_string());
            }
            self.max_age_days = d as u32;
        }

        if let Some(val) = obj.get("require_latest_news") {
            self.require_latest_news = val
                .as_bool()
                .ok_or_else(|| "'require_latest_news' must be a boolean".to_string())?;
        }

        if let Some(val) = obj.get("default_sources") {
            self.default_sources = parse_string_list(val, "default_sources", true)?;
        }

        Ok(())
    }

    fn apply_redis_and_newsnow_updates(
        &mut self,
        obj: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), String> {
        if let Some(val) = obj.get("newsnow_url") {
            let url = val
                .as_str()
                .ok_or_else(|| "'newsnow_url' must be a string".to_string())?;
            if !url.trim().is_empty() && !crate::url::is_safe_url(url, None) {
                return Err(format!(
                    "'newsnow_url' is invalid or not an allowed URL: {url}"
                ));
            }
            self.newsnow_url = url.to_string();
        }

        if let Some(val) = obj.get("redis_enabled") {
            self.redis_enabled = val
                .as_bool()
                .ok_or_else(|| "'redis_enabled' must be a boolean".to_string())?;
        }

        if let Some(val) = obj.get("redis_url") {
            let r_url = val
                .as_str()
                .ok_or_else(|| "'redis_url' must be a string".to_string())?;
            validate_redis_url_config(r_url, self.redis_enabled)?;
            self.redis_url = r_url.trim().to_string();
        } else if self.redis_enabled {
            validate_redis_url_config(&self.redis_url, true)?;
        }

        if let Some(val) = obj.get("redis_key") {
            let r_key = val
                .as_str()
                .ok_or_else(|| "'redis_key' must be a string".to_string())?;
            if r_key.chars().any(char::is_control) {
                return Err("'redis_key' contains forbidden CRLF/control characters".to_string());
            }
            self.redis_key = r_key.to_string();
        }

        if let Some(val) = obj.get("redis_type") {
            self.redis_type = val
                .as_str()
                .ok_or_else(|| "'redis_type' must be a string".to_string())?
                .to_string();
        }

        Ok(())
    }

    fn apply_reddit_updates(
        &mut self,
        obj: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), String> {
        if let Some(val) = obj.get("reddit_enabled") {
            self.reddit_enabled = val
                .as_bool()
                .ok_or_else(|| "'reddit_enabled' must be a boolean".to_string())?;
        }

        if let Some(val) = obj.get("reddit_subreddits") {
            self.reddit_subreddits = parse_string_list(val, "reddit_subreddits", false)?;
        }

        if let Some(val) = obj.get("reddit_client_id") {
            self.reddit_client_id = val
                .as_str()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }

        if let Some(val) = obj.get("reddit_client_secret") {
            if let Some(s) = val.as_str() {
                let tr = s.trim();
                if tr != "********" {
                    self.reddit_client_secret = Some(tr.to_string()).filter(|s| !s.is_empty());
                }
            }
        }

        if let Some(val) = obj.get("reddit_base_url") {
            if !val.is_null() {
                let raw = val
                    .as_str()
                    .ok_or_else(|| "'reddit_base_url' must be a string or null".to_string())?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    self.reddit_base_url = None;
                } else {
                    if !crate::url::is_safe_url(trimmed, None) {
                        return Err(format!(
                            "'reddit_base_url' is invalid or not an allowed URL: {trimmed}"
                        ));
                    }
                    self.reddit_base_url = Some(trimmed.to_string());
                }
            } else {
                self.reddit_base_url = None;
            }
        }

        Ok(())
    }

    pub fn apply_updates_validated(&mut self, body: &serde_json::Value) -> Result<(), String> {
        let obj = body
            .as_object()
            .ok_or_else(|| "Configuration updates payload must be a JSON object".to_string())?;

        if obj.is_empty() {
            return Err("Configuration updates payload cannot be empty".to_string());
        }

        let mut staged = self.clone();
        staged.apply_content_updates(obj)?;
        staged.apply_redis_and_newsnow_updates(obj)?;
        staged.apply_reddit_updates(obj)?;
        *self = staged;

        Ok(())
    }

    pub fn to_sanitized_value(&self) -> serde_json::Value {
        let mut val = serde_json::to_value(self).unwrap_or_default();
        if let Some(obj) = val.as_object_mut() {
            if self.reddit_client_secret.is_some() {
                obj.insert(
                    "reddit_client_secret".to_string(),
                    serde_json::Value::String("********".to_string()),
                );
            }
        }
        val
    }

    pub fn apply_updates(&mut self, body: &serde_json::Value) {
        if let Err(e) = self.apply_updates_validated(body) {
            eprintln!("[daily-news] Rejected invalid config update: {e}");
        }
    }
}
