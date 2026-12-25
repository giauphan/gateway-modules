//! Network feed fetcher implementing `FeedFetcherPort`.
//!
//! Pulls breaking stories from Hacker News, NewsNow, and Redis providers using `ureq`.

use crate::arctic::{effective_user_agent, http_agent_for_url, is_safe_feed_slug};
use crate::domain::{
    clean_html_text, current_utc_timestamp, extract_domain, extract_hn_item_id,
    format_utc_timestamp, RawNewsItem,
};
use crate::hn::{fetch_hackernews_top, fetch_hn_item};
use crate::ports::FeedFetcherPort;
use crate::reddit::RedditFeedProvider;
use crate::redis::RedisFeedProvider;
use serde_json::Value;
use std::collections::HashMap;

const FETCHER_USER_AGENT: &str = concat!("toolcase-daily-news/", env!("CARGO_PKG_VERSION"));

pub struct LiveFeedFetcher {
    pub newsnow_url: Option<String>,
    pub redis_provider: Option<RedisFeedProvider>,
    pub reddit_provider: Option<RedditFeedProvider>,
}

impl LiveFeedFetcher {
    pub fn new(newsnow_url: Option<String>) -> Self {
        Self {
            newsnow_url,
            redis_provider: None,
            reddit_provider: None,
        }
    }

    pub fn with_redis(mut self, redis: RedisFeedProvider) -> Self {
        self.redis_provider = Some(redis);
        self
    }

    pub fn with_reddit(mut self, reddit: RedditFeedProvider) -> Self {
        self.reddit_provider = Some(reddit);
        self
    }
}

pub fn build_live_feed_fetcher(cfg: &crate::domain::ModuleConfig) -> LiveFeedFetcher {
    let redis_provider = cfg.redis_enabled.then(|| {
        crate::redis::RedisFeedProvider::new(&cfg.redis_url, &cfg.redis_key, &cfg.redis_type)
    });

    let reddit_provider = cfg.reddit_enabled.then(|| {
        crate::reddit::RedditFeedProvider::new(cfg.reddit_subreddits.clone())
            .with_credentials(
                cfg.reddit_client_id.clone(),
                cfg.reddit_client_secret.clone(),
            )
            .with_base_url(cfg.reddit_base_url.clone())
    });

    let mut fetcher = LiveFeedFetcher::new(Some(cfg.newsnow_url.clone()));
    if let Some(rp) = redis_provider {
        fetcher = fetcher.with_redis(rp);
    }
    if let Some(rp) = reddit_provider {
        fetcher = fetcher.with_reddit(rp);
    }
    fetcher
}

fn enrich_newsnow_hn_items(items: Vec<RawNewsItem>) -> Vec<RawNewsItem> {
    let mut out = Vec::with_capacity(items.len());
    let mut items_iter = items.into_iter();
    loop {
        let batch: Vec<RawNewsItem> = items_iter.by_ref().take(8).collect();
        if batch.is_empty() {
            break;
        }
        std::thread::scope(|s| {
            let handles: Vec<_> = batch
                .into_iter()
                .map(|item| {
                    s.spawn(move || {
                        let hn_id =
                            extract_hn_item_id(&item.id).or_else(|| extract_hn_item_id(&item.url));
                        if let Some(mut enriched) = hn_id.and_then(fetch_hn_item) {
                            enriched.id = item.id;
                            return enriched;
                        }
                        item
                    })
                })
                .collect();
            for h in handles {
                if let Ok(item) = h.join() {
                    out.push(item);
                }
            }
        });
    }
    out
}

impl LiveFeedFetcher {
    fn fetch_newsnow_source(&self, base_url: &str, source: &str, limit: usize) -> Vec<RawNewsItem> {
        let clean_src = source.trim();
        if !crate::url::is_safe_url(base_url, None) || !is_safe_feed_slug(clean_src) {
            return Vec::new();
        }
        let endpoint = format!("{}/api/s?id={clean_src}", base_url.trim_end_matches('/'));
        let ua = effective_user_agent(FETCHER_USER_AGENT);
        let val: Value = match http_agent_for_url(base_url)
            .get(&endpoint)
            .header("Accept", "application/json")
            .header("User-Agent", ua.as_ref())
            .call()
        {
            Ok(res) => res.into_body().read_json().unwrap_or_default(),
            Err(_) => return Vec::new(),
        };

        let items = parse_newsnow_items(&val, clean_src, limit);
        if clean_src == "hackernews" {
            enrich_newsnow_hn_items(items)
        } else {
            items
        }
    }

    fn fetch_hackernews(&self, limit: usize) -> Vec<RawNewsItem> {
        fetch_hackernews_top(limit)
    }

    fn fetch_primary_providers(
        &self,
        want_redis: bool,
        want_reddit: bool,
        want_hn: bool,
        limit: usize,
    ) -> (Vec<RawNewsItem>, Vec<RawNewsItem>, Vec<RawNewsItem>) {
        std::thread::scope(|s| {
            let r_handle = self
                .redis_provider
                .as_ref()
                .filter(|_| want_redis)
                .map(|redis| s.spawn(move || redis.fetch_items(limit)));
            let red_handle = self
                .reddit_provider
                .as_ref()
                .filter(|_| want_reddit)
                .map(|reddit| s.spawn(move || reddit.fetch_posts(limit)));
            let hn_handle = want_hn.then(|| s.spawn(move || self.fetch_hackernews(limit)));

            let r = r_handle.and_then(|h| h.join().ok()).unwrap_or_default();
            let red = red_handle.and_then(|h| h.join().ok()).unwrap_or_default();
            let hn = hn_handle.and_then(|h| h.join().ok()).unwrap_or_default();
            (r, red, hn)
        })
    }

    fn fetch_newsnow_batches(
        &self,
        nn_url: &str,
        sources: &[&str],
        limit: usize,
    ) -> Vec<Vec<RawNewsItem>> {
        let mut out = Vec::new();
        for chunk in sources.chunks(4) {
            std::thread::scope(|sc| {
                let handles: Vec<_> = chunk
                    .iter()
                    .map(|&src| sc.spawn(move || self.fetch_newsnow_source(nn_url, src, limit)))
                    .collect();
                for h in handles {
                    if let Ok(nn_items) = h.join() {
                        if !nn_items.is_empty() {
                            out.push(nn_items);
                        }
                    }
                }
            });
        }
        out
    }
}

fn collect_newsnow_sources(
    sources: &[String],
    reddit_fetched: bool,
    hn_fetched: bool,
) -> Vec<&str> {
    sources
        .iter()
        .map(|s| s.trim())
        .filter(|&s| {
            !s.is_empty()
                && s != "all"
                && s != "redis"
                && (s != "reddit" || !reddit_fetched)
                && (s != "hackernews" || !hn_fetched)
        })
        .collect()
}

fn resolve_newsnow_timestamp(
    raw: &Value,
    root: &Value,
) -> (String, crate::domain::PublishedAtKind) {
    let candidates = [
        &raw["published_at"],
        &raw["pubDate"],
        &raw["extra"]["date"],
        &root["updatedTime"],
    ];
    for (idx, c) in candidates.into_iter().enumerate() {
        let kind = if idx == 3 {
            crate::domain::PublishedAtKind::FeedObserved
        } else {
            crate::domain::PublishedAtKind::ArticlePublication
        };
        if let Some(s) = c.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                if let Ok(num) = trimmed.parse::<u64>() {
                    let secs = if num > 100_000_000_000 {
                        num / 1000
                    } else {
                        num
                    };
                    return (format_utc_timestamp(secs), kind);
                }
                return (trimmed.to_string(), kind);
            }
        }
        if let Some(num) = c.as_u64() {
            let secs = if num > 100_000_000_000 {
                num / 1000
            } else {
                num
            };
            return (format_utc_timestamp(secs), kind);
        }
    }
    (
        current_utc_timestamp(),
        crate::domain::PublishedAtKind::FeedObserved,
    )
}

pub fn parse_newsnow_items(val: &Value, source: &str, limit: usize) -> Vec<RawNewsItem> {
    let items_arr = match val["items"].as_array() {
        Some(arr) => arr,
        None => return Vec::new(),
    };

    let mut items = Vec::new();
    for raw in items_arr.iter().take(limit) {
        let title = raw["title"].as_str().unwrap_or("").trim().to_string();
        let url = raw["url"].as_str().unwrap_or("").trim().to_string();
        if title.is_empty() || url.is_empty() {
            continue;
        }
        let item_id = if let Some(s) = raw["id"].as_str() {
            s.trim().to_string()
        } else if let Some(n) = raw["id"].as_u64() {
            n.to_string()
        } else if let Some(n) = raw["id"].as_i64() {
            n.to_string()
        } else {
            url.clone()
        };

        let publisher = extract_domain(&url);
        let (pub_timestamp, published_at_kind) = resolve_newsnow_timestamp(raw, val);

        let mut extra = HashMap::new();
        if let Some(obj) = raw["extra"].as_object() {
            for (k, v) in obj {
                extra.insert(k.clone(), v.clone());
            }
        }

        let disc_url = raw["discussion_url"]
            .as_str()
            .or_else(|| raw["comments_url"].as_str())
            .or_else(|| raw["extra"]["url"].as_str())
            .map(str::to_string)
            .or_else(|| {
                if url.contains("news.ycombinator.com/item") || url.contains("reddit.com/r/") {
                    Some(url.clone())
                } else {
                    None
                }
            });

        if let Some(ref d) = disc_url {
            extra
                .entry("discussion_url".to_string())
                .or_insert_with(|| Value::String(d.clone()));
        }

        let author = raw["author"]
            .as_str()
            .or_else(|| raw["extra"]["by"].as_str())
            .or_else(|| raw["extra"]["author"].as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let raw_desc = raw["description"]
            .as_str()
            .or_else(|| raw["extra"]["hover"].as_str())
            .or_else(|| raw["extra"]["info"].as_str())
            .map(clean_html_text)
            .filter(|s| !s.is_empty());

        let raw_body = raw["body"]
            .as_str()
            .map(clean_html_text)
            .filter(|s| !s.is_empty());

        let has_full_body = raw_body.is_some();
        let body = raw_body;
        let summary = raw_desc.or_else(|| body.clone());
        let origin = if has_full_body {
            crate::domain::ContentOrigin::Article
        } else {
            crate::domain::ContentOrigin::HeadlineOnly
        };

        let mut item = RawNewsItem::new(
            format!("newsnow_{source}_{item_id}"),
            url,
            title.clone(),
            pub_timestamp,
        );
        item.publisher = Some(publisher);
        item.author = author.clone();
        item.submission_author = author;
        item.description = summary.clone();
        item.body = body;
        item.discussion_url = disc_url;
        item.content_kind = Some("news".to_string());
        item.content_origin = origin;
        item.published_at_kind = published_at_kind;
        item.evidence.hook = Some(title);
        item.hook_origin = Some("raw_headline".to_string());
        if has_full_body {
            item.evidence.evidence_excerpt = summary.map(|s| s.chars().take(280).collect());
        }
        item.tags = vec![source.to_string()];
        item.extra = extra;
        items.push(item);
    }
    items
}

fn interleave_source_items(source_batches: Vec<Vec<RawNewsItem>>) -> Vec<RawNewsItem> {
    let mut result = Vec::new();
    let max_len = source_batches.iter().map(Vec::len).max().unwrap_or(0);
    for i in 0..max_len {
        for batch in &source_batches {
            if let Some(item) = batch.get(i) {
                result.push(item.clone());
            }
        }
    }
    result
}

impl FeedFetcherPort for LiveFeedFetcher {
    fn fetch_raw_items(&self, limit: usize) -> Result<Vec<RawNewsItem>, String> {
        let (redis_items, reddit_items, hn_items) = std::thread::scope(|s| {
            let r_handle = self
                .redis_provider
                .as_ref()
                .map(|redis| s.spawn(move || redis.fetch_items(limit)));
            let red_handle = self
                .reddit_provider
                .as_ref()
                .map(|reddit| s.spawn(move || reddit.fetch_posts(limit)));
            let hn_handle = s.spawn(move || {
                let items = self.fetch_hackernews(limit);
                if !items.is_empty() {
                    items
                } else if let Some(ref nn_url) = self.newsnow_url {
                    self.fetch_newsnow_source(nn_url, "hackernews", limit)
                } else {
                    Vec::new()
                }
            });

            let r = r_handle.and_then(|h| h.join().ok()).unwrap_or_default();
            let red = red_handle.and_then(|h| h.join().ok()).unwrap_or_default();
            let hn = hn_handle.join().unwrap_or_default();
            (r, red, hn)
        });

        let mut batches = Vec::with_capacity(3);
        for batch in [redis_items, reddit_items, hn_items] {
            if !batch.is_empty() {
                batches.push(batch);
            }
        }
        Ok(interleave_source_items(batches))
    }

    fn fetch_sources(&self, sources: &[String], limit: usize) -> Result<Vec<RawNewsItem>, String> {
        let want_redis = sources.iter().any(|s| s == "redis");
        let want_reddit = sources.iter().any(|s| s == "reddit" || s == "all");
        let want_hn = sources.is_empty() || sources.iter().any(|s| s == "hackernews" || s == "all");

        let (redis_items, reddit_items, hn_items) =
            self.fetch_primary_providers(want_redis, want_reddit, want_hn, limit);

        let reddit_fetched = !reddit_items.is_empty();
        let hn_fetched = !hn_items.is_empty();

        let mut batches = Vec::with_capacity(3 + sources.len());
        for batch in [redis_items, reddit_items, hn_items] {
            if !batch.is_empty() {
                batches.push(batch);
            }
        }

        let nn_sources = collect_newsnow_sources(sources, reddit_fetched, hn_fetched);
        if let Some(ref nn_url) = self.newsnow_url {
            if !nn_sources.is_empty() {
                batches.extend(self.fetch_newsnow_batches(nn_url, &nn_sources, limit));
            }
        }

        Ok(interleave_source_items(batches))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hn::parse_hn_item_json;
    use serde_json::json;

    #[test]
    fn test_fetcher_instantiation() {
        let fetcher = LiveFeedFetcher::new(None);
        assert!(fetcher.newsnow_url.is_none());
        assert!(fetcher.redis_provider.is_none());
        assert!(fetcher.reddit_provider.is_none());
    }

    #[test]
    fn test_fetch_sources_with_redis_offline() {
        let redis = RedisFeedProvider::new("redis://127.0.0.1:65534", "test:key", "stream");
        let fetcher = LiveFeedFetcher::new(None).with_redis(redis);
        let items = fetcher.fetch_sources(&["redis".to_string()], 5).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn test_fetch_sources_with_reddit_offline() {
        let reddit = RedditFeedProvider::new(vec!["LocalLLaMA".to_string()])
            .with_base_url(Some("http://127.0.0.1:65534".to_string()));
        let fetcher = LiveFeedFetcher::new(None).with_reddit(reddit);
        let items = fetcher.fetch_sources(&["reddit".to_string()], 5).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn test_parse_hn_item_with_comments_and_fallback() {
        let hn_json = json!({
            "id": 50346981,
            "by": "nytimes_dev",
            "score": 142,
            "descendants": 38,
            "time": 1730545200,
            "title": "Show HN: Hacker Times, a New York Times-inspired version of Hacker News",
            "url": "https://hackertimes.com"
        });
        let comments = vec![
            "alice: Love the serif typography and layout density!".to_string(),
            "bob: Works great on mobile Safari.".to_string(),
        ];
        let item = parse_hn_item_json(&hn_json, 50346981, &comments).unwrap();
        assert_eq!(item.id, "hn_50346981");
        assert_eq!(item.author.as_deref(), Some("nytimes_dev"));
        assert_eq!(item.publisher.as_deref(), Some("hackertimes.com"));
        assert_eq!(
            item.discussion_url.as_deref(),
            Some("https://news.ycombinator.com/item?id=50346981")
        );
        assert_eq!(item.content_kind.as_deref(), Some("news"));
        assert!(item.body.is_none());
        assert!(item.description.is_none());
        assert!(item.discussion.is_some());
        let disc = item.discussion.as_ref().unwrap();
        assert_eq!(disc.comments.len(), 2);
        assert!(disc.comments[0].text.contains("Love the serif typography"));
        assert_eq!(item.extra["score"], 142);
        assert_eq!(item.extra["comments"], 38);
    }

    #[test]
    fn test_parse_newsnow_items_populates_all_fields() {
        let payload = json!({
            "updatedTime": 1730548800000u64,
            "items": [{
                "id": 50346981,
                "title": "Show HN: Hacker Times",
                "url": "https://news.ycombinator.com/item?id=50346981",
                "body": "Full article body about Hacker Times.",
                "extra": {
                    "info": "120 points by ny_author",
                    "by": "ny_author"
                }
            }]
        });
        let items = parse_newsnow_items(&payload, "hackernews", 5);
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item.id, "newsnow_hackernews_50346981");
        assert_eq!(item.author.as_deref(), Some("ny_author"));
        assert_eq!(item.description.as_deref(), Some("120 points by ny_author"));
        assert_eq!(
            item.body.as_deref(),
            Some("Full article body about Hacker Times.")
        );
        assert_eq!(
            item.discussion_url.as_deref(),
            Some("https://news.ycombinator.com/item?id=50346981")
        );
        assert_eq!(item.content_kind.as_deref(), Some("news"));
        assert!(item.evidence.hook.is_some());
        assert!(item.evidence.evidence_excerpt.is_some());
        assert_ne!(item.published_at, "2026-11-02T11:00:00+00:00");
    }
}
