//! Arctic Shift Reddit archive and search provider.
//!
//! Provides a zero-key fallback for Reddit content when direct public endpoints
//! are blocked (e.g. HTTP 403 on cloud datacenter IP ranges).

use crate::domain::RawNewsItem;
use crate::source_capture::SsrfSafeResolver;
use serde_json::Value;
use std::borrow::Cow;
use std::net::Ipv6Addr;
use std::sync::OnceLock;
use std::time::Duration;
use ureq::unversioned::transport::DefaultConnector;
use ureq::Agent;

const DEFAULT_ARCTIC_BASE_URL: &str = "https://arctic-shift.photon-reddit.com";
const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36";

pub fn effective_user_agent(default_ua: &str) -> Cow<'_, str> {
    if let Ok(override_ua) = std::env::var("DAILY_NEWS_HTTP_USER_AGENT") {
        let trimmed = override_ua.trim();
        if !trimmed.is_empty() {
            return Cow::Owned(trimmed.to_string());
        }
    }
    Cow::Borrowed(default_ua)
}

pub fn is_safe_feed_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 64
        && slug
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        && !slug.contains("..")
}

fn build_feed_http_agent(allow_loopback: bool) -> Agent {
    let config = Agent::config_builder()
        .proxy(None)
        .max_redirects(3)
        .timeout_global(Some(Duration::from_secs(10)))
        .timeout_connect(Some(Duration::from_secs(3)))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build();
    let resolver = SsrfSafeResolver { allow_loopback };
    Agent::with_parts(config, DefaultConnector::default(), resolver)
}

pub fn is_loopback_base_url(url: &str) -> bool {
    let Ok(host) = crate::url::parse_url_host_strict(url, true) else {
        return false;
    };
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if let Some(v4) = crate::url::parse_flexible_ipv4(&host) {
        return v4.is_loopback();
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return v6.is_loopback();
    }
    false
}

/// Default bounded HTTP agent for external feeds (`allow_loopback: false` to block loopback redirect SSRF).
pub fn http_agent() -> &'static Agent {
    static AGENT: OnceLock<Agent> = OnceLock::new();
    AGENT.get_or_init(|| build_feed_http_agent(false))
}

/// Selects the strict external HTTP agent (`allow_loopback: false`) unless `target_url`
/// itself is explicitly configured to a loopback endpoint (e.g. local NewsNow `127.0.0.1:4444`).
pub fn http_agent_for_url(target_url: &str) -> &'static Agent {
    static LOOPBACK_AGENT: OnceLock<Agent> = OnceLock::new();
    if is_loopback_base_url(target_url) {
        LOOPBACK_AGENT.get_or_init(|| build_feed_http_agent(true))
    } else {
        http_agent()
    }
}

pub fn fetch_arctic_subreddit(
    subreddit: &str,
    limit: usize,
    user_agent: Option<&str>,
) -> Vec<RawNewsItem> {
    fetch_arctic_subreddit_with_base(None, subreddit, limit, user_agent)
}

pub fn fetch_arctic_subreddit_with_base(
    base_url: Option<&str>,
    subreddit: &str,
    limit: usize,
    user_agent: Option<&str>,
) -> Vec<RawNewsItem> {
    let clean_sub = subreddit.trim().trim_start_matches("r/");
    if !is_safe_feed_slug(clean_sub) {
        return Vec::new();
    }

    let base = base_url.unwrap_or(DEFAULT_ARCTIC_BASE_URL);
    if !crate::url::is_safe_url(base, None) {
        return Vec::new();
    }
    let ua = effective_user_agent(user_agent.unwrap_or(DEFAULT_USER_AGENT));
    let endpoint = format!(
        "{}/api/posts/search?subreddit={clean_sub}&limit={limit}",
        base.trim_end_matches('/')
    );

    let val: Value = match http_agent_for_url(base)
        .get(&endpoint)
        .header("User-Agent", ua.as_ref())
        .header("Accept", "application/json")
        .call()
    {
        Ok(res) => res.into_body().read_json().unwrap_or_default(),
        Err(_) => return Vec::new(),
    };

    parse_arctic_json(&val, clean_sub)
}

pub fn parse_arctic_json(val: &Value, subreddit: &str) -> Vec<RawNewsItem> {
    let posts = match val["data"].as_array() {
        Some(arr) => arr,
        None => return Vec::new(),
    };

    posts
        .iter()
        .filter_map(|d| crate::reddit::parse_reddit_post_data(d, subreddit, Some("arctic_shift")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_parse_arctic_json_link_and_self_post() {
        let payload = json!({
            "data": [
                {
                    "id": "post_1",
                    "title": "OpenAI Introduces Agent Framework v2",
                    "url": "https://openai.com/index/agent-framework-v2",
                    "permalink": "/r/LocalLLaMA/comments/post_1/openai_introduces/",
                    "author": "frontier_dev",
                    "selftext": "Key architecture details on token caching and tool execution.",
                    "created_utc": 1793685000,
                    "score": 45,
                    "num_comments": 12,
                    "is_self": false
                },
                {
                    "id": "post_2",
                    "title": "Community Benchmark on RTX 4090 Quantization",
                    "url": "https://www.reddit.com/r/LocalLLaMA/comments/post_2/benchmark/",
                    "permalink": "/r/LocalLLaMA/comments/post_2/benchmark/",
                    "author": "gpu_bench",
                    "selftext": "Comparing EXL2 vs GGUF tokens/sec throughput.",
                    "created_utc": 1793685100,
                    "score": 120,
                    "num_comments": 34,
                    "is_self": true
                }
            ]
        });

        let items = parse_arctic_json(&payload, "LocalLLaMA");
        assert_eq!(items.len(), 2);

        // 1. External link
        let item1 = &items[0];
        assert_eq!(item1.id, "reddit_LocalLLaMA_post_1");
        assert_eq!(item1.title, "OpenAI Introduces Agent Framework v2");
        assert_eq!(item1.url, "https://openai.com/index/agent-framework-v2");
        assert_eq!(item1.publisher.as_deref(), Some("openai.com"));
        assert_eq!(
            item1.discussion_url.as_deref(),
            Some("https://www.reddit.com/r/LocalLLaMA/comments/post_1/openai_introduces/")
        );
        assert_eq!(item1.extra["provider"], "arctic_shift");

        // 2. Self post
        let item2 = &items[1];
        assert_eq!(item2.id, "reddit_LocalLLaMA_post_2");
        assert_eq!(
            item2.url,
            "https://www.reddit.com/r/LocalLLaMA/comments/post_2/benchmark/"
        );
        assert_eq!(item2.publisher.as_deref(), Some("reddit.com"));
    }

    #[test]
    fn test_parse_arctic_json_empty_and_malformed() {
        let empty_payload = json!({ "data": [] });
        let items = parse_arctic_json(&empty_payload, "LocalLLaMA");
        assert!(items.is_empty());

        let malformed = json!({ "error": "Rate limit exceeded" });
        let items = parse_arctic_json(&malformed, "LocalLLaMA");
        assert!(items.is_empty());
    }

    #[test]
    fn test_fetch_arctic_empty_subreddit() {
        let items = fetch_arctic_subreddit("", 5, None);
        assert!(items.is_empty());
    }
}
