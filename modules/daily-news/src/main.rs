//! Standalone Native Rust stdio-stream entrypoint for Daily News.
//!
//! Frameworks & Drivers layer: Composition root and stdio-stream event loop.
//! Reads bounded JSON requests from stdin (capped at 4 MiB per line), dispatches
//! to interface adapter handlers, and writes JSON responses to stdout.

use daily_news::discussion::LiveDiscussionFetcher;
use daily_news::fetcher::LiveFeedFetcher;
use daily_news::handlers::handle_request;
use daily_news::reddit::RedditFeedProvider;
use daily_news::redis::RedisFeedProvider;
use daily_news::rpc::make_json_resp;
use daily_news::scoring::CandidateScorer;
use daily_news::service::DailyNewsService;
use daily_news::source_capture::HttpSourceCaptureAdapter;
use daily_news::storage::{FileStorageAdapter, SqliteStorageAdapter};
use daily_news::StoragePort;
use serde_json::{json, Value};
use std::io::{self, BufRead, Read};
use std::path::PathBuf;
use std::sync::Arc;

const MAX_STDIN_LINE_BYTES: usize = 4 * 1024 * 1024; // 4 MiB per stdio-stream frame

fn drain_until_newline<R: BufRead>(reader: &mut R) {
    loop {
        match reader.fill_buf() {
            Ok([]) | Err(_) => break,
            Ok(avail) => {
                if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                    reader.consume(pos + 1);
                    break;
                }
                let len = avail.len();
                reader.consume(len);
            }
        }
    }
}

fn main() {
    let mut cli_args = std::env::args().skip(1);
    if let Some(flag) =
        cli_args.find(|a| matches!(a.as_str(), "--version" | "-V" | "--help" | "-h"))
    {
        if flag == "--version" || flag == "-V" {
            println!("daily-news {}", env!("CARGO_PKG_VERSION"));
        } else {
            println!(
                "Daily News & Content Discovery Service v{}",
                env!("CARGO_PKG_VERSION")
            );
            println!("Usage: daily-news [options]");
            println!("Options:");
            println!("  -V, --version    Print version information");
            println!("  -h, --help       Print help information");
        }
        return;
    }

    let base_dir = std::env::var("DAILY_NEWS_BASE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            let cur = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
            if cur.join("modules").join("daily-news").is_dir() {
                cur.join("modules").join("daily-news")
            } else {
                cur
            }
        });
    let use_sqlite = match std::env::var("DAILY_NEWS_STORAGE_ENGINE") {
        Ok(engine) => engine.eq_ignore_ascii_case("sqlite"),
        Err(_) => {
            std::env::var("DAILY_NEWS_ENV").as_deref() == Ok("production")
                || std::env::var("GATEWAY_ENV").as_deref() == Ok("production")
        }
    };

    let storage: Arc<dyn StoragePort> = if use_sqlite {
        match SqliteStorageAdapter::new(&base_dir) {
            Ok(sqlite) => Arc::new(sqlite),
            Err(e) => {
                eprintln!("[daily-news] FATAL: SQLite storage engine configured, but initialization failed: {e}");
                eprintln!("[daily-news] Failing closed to prevent split-brain state or duplicate publish claims.");
                std::process::exit(1);
            }
        }
    } else {
        match FileStorageAdapter::try_new(&base_dir) {
            Ok(file) => Arc::new(file),
            Err(e) => {
                eprintln!("[daily-news] FATAL: File storage engine initialization failed: {e}");
                eprintln!("[daily-news] Failing closed to prevent split-brain state or duplicate publish claims.");
                std::process::exit(1);
            }
        }
    };
    let initial_config = storage.load_config();
    let redis_provider = initial_config.redis_enabled.then(|| {
        RedisFeedProvider::new(
            &initial_config.redis_url,
            &initial_config.redis_key,
            &initial_config.redis_type,
        )
    });

    let reddit_provider = initial_config.reddit_enabled.then(|| {
        RedditFeedProvider::new(initial_config.reddit_subreddits.clone())
            .with_credentials(
                initial_config.reddit_client_id.clone(),
                initial_config.reddit_client_secret.clone(),
            )
            .with_base_url(initial_config.reddit_base_url.clone())
    });

    let mut fetcher = LiveFeedFetcher::new(Some(initial_config.newsnow_url));
    if let Some(rp) = redis_provider {
        fetcher = fetcher.with_redis(rp);
    }
    if let Some(rp) = reddit_provider {
        fetcher = fetcher.with_reddit(rp);
    }
    let fetcher = Arc::new(fetcher);
    let scorer = CandidateScorer::default();
    let capturer = Arc::new(HttpSourceCaptureAdapter::new(&base_dir));
    let service = DailyNewsService::new(fetcher, storage, scorer)
        .with_discussion_fetcher(Arc::new(LiveDiscussionFetcher::new()))
        .with_source_capture(capturer);

    let stdin = io::stdin();
    let mut locked = stdin.lock();
    let mut line_buf = Vec::with_capacity(4096);

    loop {
        line_buf.clear();
        let bytes_read = match (&mut locked)
            .take((MAX_STDIN_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut line_buf)
        {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };

        if bytes_read > MAX_STDIN_LINE_BYTES {
            if !line_buf.ends_with(b"\n") {
                drain_until_newline(&mut locked);
            }
            let err_resp = make_json_resp(
                413,
                json!({ "error": "Payload Too Large: stdin line exceeds 4MiB limit" }),
            );
            println!("{}", serde_json::to_string(&err_resp).unwrap_or_default());
            continue;
        }

        let Ok(line_str) = std::str::from_utf8(&line_buf) else {
            let err_resp = make_json_resp(400, json!({ "error": "Invalid UTF-8 in request" }));
            println!("{}", serde_json::to_string(&err_resp).unwrap_or_default());
            continue;
        };

        let trimmed = line_str.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp =
                    make_json_resp(400, json!({ "error": format!("Invalid JSON: {e}") }));
                println!("{}", serde_json::to_string(&err_resp).unwrap_or_default());
                continue;
            }
        };

        let resp = handle_request(req, &service, &base_dir);
        println!("{}", serde_json::to_string(&resp).unwrap_or_default());
    }
}
