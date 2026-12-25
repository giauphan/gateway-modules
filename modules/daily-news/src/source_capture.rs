//! Primary source capture, SSRF defensive guards, and snapshot storage.
//!
//! Follows Clean Architecture Interface Adapters layer:
//! Safely fetches external HTML/text articles, enforces strict SSRF checks at
//! each redirect, computes SHA-256 signatures of actual saved bytes, and
//! stores content-addressed snapshots in `.state/evidence/`.

pub use crate::domain::{clean_html_entities, extract_main_text};
use crate::domain::{current_utc_timestamp, PrimarySourceEvidence};
use crate::ports::SourceCapturePort;
use crate::url::{
    is_local_hostname, is_restricted_ipv4, is_restricted_ipv6, parse_flexible_ipv4,
    parse_url_host_strict,
};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv6Addr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

pub const DEFAULT_MAX_CAPTURE_BYTES: usize = 1_048_576; // 1 MB
pub const DEFAULT_CAPTURE_TIMEOUT_SECS: u64 = 5;
pub const MAX_REDIRECT_DEPTH: usize = 3;
pub const USER_AGENT: &str = concat!("ToolcaseGateway-DailyNews/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone)]
pub struct HttpSourceCaptureAdapter {
    evidence_dir: PathBuf,
    max_bytes: usize,
    timeout: Duration,
    allow_http_for_tests: bool,
    agent: ureq::Agent,
}

fn build_capture_agent(timeout: Duration, allow_http_for_tests: bool) -> ureq::Agent {
    let mut builder = ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .timeout_global(Some(timeout))
        .timeout_connect(Some(Duration::from_secs(3).min(timeout)));
    if !allow_http_for_tests {
        builder = builder.tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        );
    }
    let config = builder.build();
    let resolver = SsrfSafeResolver {
        allow_loopback: allow_http_for_tests,
    };
    ureq::Agent::with_parts(config, DefaultConnector::default(), resolver)
}

impl HttpSourceCaptureAdapter {
    pub fn new(base_dir: &Path) -> Self {
        let state_dir = crate::storage::resolve_state_dir(base_dir);
        let evidence_dir = state_dir.join("evidence");
        let timeout = Duration::from_secs(DEFAULT_CAPTURE_TIMEOUT_SECS);
        Self {
            evidence_dir,
            max_bytes: DEFAULT_MAX_CAPTURE_BYTES,
            timeout,
            allow_http_for_tests: false,
            agent: build_capture_agent(timeout, false),
        }
    }

    pub fn with_allow_http(mut self, allow: bool) -> Self {
        self.allow_http_for_tests = allow;
        self.agent = build_capture_agent(self.timeout, allow);
        self
    }
    pub fn with_max_bytes(mut self, max: usize) -> Self {
        self.max_bytes = max;
        self
    }
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.agent = build_capture_agent(timeout, self.allow_http_for_tests);
        self
    }

    pub fn is_safe_capture_url(&self, url: &str) -> Result<(), String> {
        let host = parse_url_host_strict(url, self.allow_http_for_tests)?;

        if !self.allow_http_for_tests && is_local_hostname(&host) {
            return Err(format!("Capture target blocked: local host name '{host}'"));
        }

        if let Some(ip) = parse_flexible_ipv4(&host) {
            return is_restricted_ipv4(ip, self.allow_http_for_tests);
        }

        if let Ok(ip) = host.parse::<Ipv6Addr>() {
            return is_restricted_ipv6(ip, self.allow_http_for_tests);
        }

        let addr_str = format!("{host}:443");
        if let Ok(addrs) = addr_str.to_socket_addrs() {
            for addr in addrs {
                match addr.ip() {
                    std::net::IpAddr::V4(v4) => is_restricted_ipv4(v4, self.allow_http_for_tests)?,
                    std::net::IpAddr::V6(v6) => is_restricted_ipv6(v6, self.allow_http_for_tests)?,
                }
            }
        }

        Ok(())
    }

    fn ensure_evidence_dir(&self) -> Result<(), String> {
        if !self.evidence_dir.exists() {
            fs::create_dir_all(&self.evidence_dir).map_err(|e| {
                format!("Failed to create evidence dir {:?}: {e}", self.evidence_dir)
            })?;
        }
        Ok(())
    }

    fn store_snapshot_bytes(&self, bytes: &[u8]) -> Result<(String, String), String> {
        self.ensure_evidence_dir()?;
        let sha256_hex = Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        let filename = format!("{sha256_hex}.txt");
        let path = self.evidence_dir.join(&filename);
        if !path.exists() {
            let tmp = self
                .evidence_dir
                .join(format!("{sha256_hex}.{}.tmp", uuid::Uuid::new_v4()));
            let mut file = File::create(&tmp)
                .map_err(|e| format!("Failed to create snapshot file {tmp:?}: {e}"))?;
            file.write_all(bytes)
                .and_then(|_| file.sync_all())
                .map_err(|e| {
                    if let Err(rm_err) = fs::remove_file(&tmp) {
                        eprintln!(
                            "[daily-news] Warning: failed to remove staging file {tmp:?}: {rm_err}"
                        );
                    }
                    format!("Failed to write snapshot bytes: {e}")
                })?;
            fs::rename(&tmp, &path).map_err(|e| {
                if let Err(rm_err) = fs::remove_file(&tmp) {
                    eprintln!(
                        "[daily-news] Warning: failed to remove staging file {tmp:?}: {rm_err}"
                    );
                }
                format!("Failed to finalize snapshot {path:?}: {e}")
            })?;
        }
        Ok((format!(".state/evidence/{filename}"), sha256_hex))
    }

    pub fn store_snapshot_text(&self, text: &str) -> Result<(String, String), String> {
        self.store_snapshot_bytes(text.as_bytes())
    }
}

pub(crate) fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    let n_bytes = needle.as_bytes();
    if n_bytes.is_empty() {
        return Some(0);
    }
    let h_bytes = haystack.as_bytes();
    if h_bytes.len() < n_bytes.len() {
        return None;
    }
    h_bytes.windows(n_bytes.len()).position(|w| {
        w.iter()
            .zip(n_bytes)
            .all(|(&a, &b)| a.eq_ignore_ascii_case(&b))
    })
}

fn find_tag_end_outside_quotes(s: &str) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, b) in s.bytes().enumerate() {
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
        } else if b == b'"' || b == b'\'' {
            quote = Some(b);
        } else if b == b'>' {
            return Some(idx);
        }
    }
    None
}

pub fn extract_article_title(html: &str) -> Option<String> {
    let mut search_offset = 0;
    while let Some(rel_start) = find_ascii_ci(html.get(search_offset..)?, "<title") {
        let start_idx = search_offset + rel_start;
        let after_tag_name = start_idx + "<title".len();
        let valid_boundary = html
            .as_bytes()
            .get(after_tag_name)
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>' || *b == b'/');
        if !valid_boundary {
            search_offset = after_tag_name;
            continue;
        }
        let rest = html.get(after_tag_name..)?;
        let tag_end_rel = find_tag_end_outside_quotes(rest)?;
        let content_start = after_tag_name + tag_end_rel + 1;
        let after_open = html.get(content_start..)?;
        let close_rel = find_ascii_ci(after_open, "</title>")?;
        let raw_title = after_open.get(..close_rel)?;
        let cleaned = clean_html_entities(raw_title.trim());
        return (!cleaned.is_empty()).then_some(cleaned);
    }
    None
}

fn safe_char_floor(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

fn safe_char_ceil(s: &str, mut idx: usize) -> usize {
    if idx >= s.len() {
        return s.len();
    }
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

fn extract_meta_content_attr(meta_el: &str) -> Option<&str> {
    for c_quote in ['"', '\''] {
        let c_pat = format!("content={c_quote}");
        if let Some(c_pos) = find_ascii_ci(meta_el, &c_pat) {
            let val_start = safe_char_ceil(meta_el, c_pos + c_pat.len());
            let after = meta_el.get(val_start..)?;
            let end_quote = after.find(c_quote)?;
            return Some(after.get(..end_quote)?.trim());
        }
    }
    None
}

fn extract_meta_tag_published_at(html: &str) -> Option<String> {
    const META_TAGS: &[&str] = &[
        "article:published_time",
        "og:published_time",
        "pubdate",
        "publishdate",
        "dc.date.issued",
        "date",
    ];
    for &tag in META_TAGS {
        for quote_ch in ['"', '\''] {
            let pattern = format!("{quote_ch}{tag}{quote_ch}");
            let mut search_from = 0;
            while let Some(rel_pos) = html
                .get(search_from..)
                .and_then(|s| find_ascii_ci(s, &pattern))
            {
                let pos = search_from + rel_pos;
                search_from = pos + pattern.len();
                let Some(tag_start) = html.get(..pos).and_then(|before| before.rfind('<')) else {
                    continue;
                };
                let Some(after_pos) = html.get(pos..) else {
                    continue;
                };
                let Some(end_rel) = find_tag_end_outside_quotes(after_pos) else {
                    continue;
                };
                let Some(meta_el) = html.get(tag_start..=pos + end_rel) else {
                    continue;
                };
                if !find_ascii_ci(meta_el, "<meta").is_some_and(|idx| idx == 0) {
                    continue;
                }
                if let Some(val) = extract_meta_content_attr(meta_el) {
                    if crate::date::parse_iso_to_epoch(val).is_ok() {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

fn extract_time_tag_published_at(html: &str) -> Option<String> {
    let time_pos = find_ascii_ci(html, "<time")?;
    let window_start = safe_char_floor(html, time_pos);
    let window_end = safe_char_ceil(html, (time_pos + 200).min(html.len()));
    let window = html.get(window_start..window_end)?;
    let dt_pos = find_ascii_ci(window, "datetime=\"")?;
    let val_start = safe_char_ceil(window, dt_pos + 10);
    let after = window.get(val_start..)?;
    let end_quote = after.find('"')?;
    let val = after.get(..end_quote)?.trim();
    crate::date::parse_iso_to_epoch(val)
        .ok()
        .map(|_| val.to_string())
}

fn extract_jsonld_published_at(html: &str) -> Option<String> {
    let dp_pos = find_ascii_ci(html, "\"datepublished\":")?;
    let after_start = safe_char_ceil(html, dp_pos + 16);
    let after = html.get(after_start..)?;
    let trimmed = after.trim_start();
    let rest = trimmed.strip_prefix('"')?;
    let end_quote = rest.find('"')?;
    let val = rest.get(..end_quote)?;
    crate::date::parse_iso_to_epoch(val)
        .ok()
        .map(|_| val.to_string())
}

pub fn extract_html_published_at(html: &str) -> Option<String> {
    extract_meta_tag_published_at(html)
        .or_else(|| extract_time_tag_published_at(html))
        .or_else(|| extract_jsonld_published_at(html))
}

#[derive(Debug, Clone)]
pub(crate) struct SsrfSafeResolver {
    pub(crate) allow_loopback: bool,
}

impl Resolver for SsrfSafeResolver {
    fn resolve(
        &self,
        uri: &Uri,
        _config: &Config,
        _timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let scheme = uri.scheme().ok_or(ureq::Error::HostNotFound)?;
        if !matches!(scheme.as_str(), "http" | "https") {
            return Err(ureq::Error::HostNotFound);
        }
        let authority = uri.authority().ok_or(ureq::Error::HostNotFound)?;
        let host = authority
            .host()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.');
        if !self.allow_loopback && is_local_hostname(host) {
            return Err(ureq::Error::HostNotFound);
        }
        if host == "local"
            || host.ends_with(".local")
            || host == "internal"
            || host.ends_with(".internal")
        {
            return Err(ureq::Error::HostNotFound);
        }
        if let Some(v4) = parse_flexible_ipv4(host) {
            if is_restricted_ipv4(v4, self.allow_loopback).is_err() {
                return Err(ureq::Error::HostNotFound);
            }
        }

        let addr =
            DefaultResolver::host_and_port(scheme, authority).ok_or(ureq::Error::HostNotFound)?;
        let iter = addr.to_socket_addrs().map_err(ureq::Error::Io)?;
        let mut result = self.empty();
        for socket_addr in iter {
            let check = match socket_addr.ip() {
                std::net::IpAddr::V4(v4) => is_restricted_ipv4(v4, self.allow_loopback),
                std::net::IpAddr::V6(v6) => is_restricted_ipv6(v6, self.allow_loopback),
            };
            if check.is_err() {
                return Err(ureq::Error::HostNotFound);
            }
            if result.len() < 16 {
                result.push(socket_addr);
            }
        }
        if result.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(result)
    }
}

pub(crate) fn resolve_redirect_url(current_url: &str, loc: &str) -> Result<String, String> {
    let trimmed = loc.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(format!("INVALID_REDIRECT_LOCATION: {loc}"));
    }
    let bytes = trimmed.as_bytes();
    if (bytes.len() >= 8 && bytes[..8].eq_ignore_ascii_case(b"https://"))
        || (bytes.len() >= 7 && bytes[..7].eq_ignore_ascii_case(b"http://"))
    {
        return Ok(trimmed.to_string());
    }
    let scheme = if current_url
        .as_bytes()
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"))
    {
        "https://"
    } else {
        "http://"
    };
    if let Some(proto_rel) = trimmed.strip_prefix("//") {
        return Ok(format!("{scheme}{proto_rel}"));
    }
    if trimmed.starts_with('/') {
        let authority = current_url
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or("")
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        return Ok(format!("{scheme}{authority}{trimmed}"));
    }
    Err(format!("INVALID_REDIRECT_LOCATION: {loc}"))
}

pub(crate) fn sanitize_snapshot_hash(snapshot_ref: &str) -> Option<&str> {
    let hash = snapshot_ref
        .trim()
        .trim_end_matches(".bin")
        .trim_end_matches(".txt")
        .split(['/', '\\'])
        .next_back()?;
    if hash.is_empty()
        || hash == "."
        || hash.contains("..")
        || !hash
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return None;
    }
    Some(hash)
}

impl SourceCapturePort for HttpSourceCaptureAdapter {
    fn capture_source(&self, url: &str) -> Result<PrimarySourceEvidence, String> {
        self.is_safe_capture_url(url)?;

        let agent = &self.agent;
        let ua = crate::arctic::effective_user_agent(USER_AGENT);
        let mut current_url = url.to_string();
        let mut redirects_followed = 0;

        loop {
            let res = match agent
                .get(&current_url)
                .header("User-Agent", ua.as_ref())
                .header("Accept", "text/html, text/plain, application/json")
                .call()
            {
                Ok(r) => r,
                Err(e) => {
                    return Ok(PrimarySourceEvidence {
                        url: current_url,
                        fetch_status: format!("HTTP_ERROR: {e}"),
                        ..Default::default()
                    });
                }
            };

            let status = res.status().as_u16();
            if (301..=308).contains(&status) {
                redirects_followed += 1;
                if redirects_followed > MAX_REDIRECT_DEPTH {
                    return Ok(PrimarySourceEvidence {
                        url: current_url,
                        fetch_status: "TOO_MANY_REDIRECTS".to_string(),
                        ..Default::default()
                    });
                }

                let Some(loc) = res.headers().get("location").and_then(|v| v.to_str().ok()) else {
                    return Ok(PrimarySourceEvidence {
                        url: current_url,
                        fetch_status: "REDIRECT_MISSING_LOCATION".to_string(),
                        ..Default::default()
                    });
                };

                let next_url = match resolve_redirect_url(&current_url, loc) {
                    Ok(u) => u,
                    Err(err_msg) => {
                        return Ok(PrimarySourceEvidence {
                            url: current_url,
                            fetch_status: err_msg,
                            ..Default::default()
                        });
                    }
                };

                let was_https = current_url
                    .as_bytes()
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"));
                let next_is_https = next_url
                    .as_bytes()
                    .get(..8)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"https://"));
                if was_https && !next_is_https && !self.allow_http_for_tests {
                    return Ok(PrimarySourceEvidence {
                        url: next_url,
                        fetch_status: "SSRF_REDIRECT_BLOCKED: https to http downgrade blocked"
                            .to_string(),
                        ..Default::default()
                    });
                }

                if let Err(e) = self.is_safe_capture_url(&next_url) {
                    return Ok(PrimarySourceEvidence {
                        url: next_url,
                        fetch_status: format!("SSRF_REDIRECT_BLOCKED: {e}"),
                        ..Default::default()
                    });
                }
                current_url = next_url;
                continue;
            }

            let content_type = res
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("text/html")
                .to_string();

            let ct_lower = content_type.to_lowercase();
            if !ct_lower.contains("text/html")
                && !ct_lower.contains("text/plain")
                && !ct_lower.contains("application/json")
            {
                return Ok(PrimarySourceEvidence {
                    url: current_url,
                    fetch_status: format!("UNSUPPORTED_MIME_TYPE: {content_type}"),
                    content_type: Some(content_type),
                    ..Default::default()
                });
            }

            let mut reader = res
                .into_body()
                .into_reader()
                .take((self.max_bytes + 1) as u64);
            let mut bytes = Vec::new();
            if let Err(e) = reader.read_to_end(&mut bytes) {
                return Ok(PrimarySourceEvidence {
                    url: current_url,
                    fetch_status: format!("READ_ERROR: {e}"),
                    content_type: Some(content_type),
                    ..Default::default()
                });
            }

            if bytes.len() > self.max_bytes {
                return Ok(PrimarySourceEvidence {
                    url: current_url,
                    fetch_status: format!(
                        "PAYLOAD_TOO_LARGE: exceeded {} byte limit",
                        self.max_bytes
                    ),
                    content_type: Some(content_type),
                    ..Default::default()
                });
            }

            let (snapshot_ref, snapshot_sha256) = self.store_snapshot_bytes(&bytes)?;
            let text_content = String::from_utf8_lossy(&bytes).to_string();
            let page_title = extract_article_title(&text_content);
            let main_text = extract_main_text(&text_content);
            let excerpt: String = main_text.chars().take(500).collect();

            let (fetch_status, content_quality) =
                match crate::content_quality::evaluate_content_quality_with_source(
                    page_title.as_deref(),
                    &text_content,
                    &main_text,
                    Some(&current_url),
                ) {
                    Ok(q) => ("SUCCESS".to_string(), Some(q)),
                    Err(e) => (
                        format!("QUALITY_GATE_FAILED: {e}"),
                        Some("QUALITY_GATE_FAILED".to_string()),
                    ),
                };

            let published_at = extract_html_published_at(&text_content);

            return Ok(PrimarySourceEvidence {
                url: current_url,
                fetch_status,
                content_quality,
                content_type: Some(content_type),
                title: page_title,
                published_at,
                excerpt: Some(excerpt),
                snapshot_ref: Some(snapshot_ref),
                snapshot_sha256: Some(snapshot_sha256),
                captured_at: Some(current_utc_timestamp()),
                extraction_method: Some("conservative_html".to_string()),
            });
        }
    }

    fn read_snapshot_text(&self, snapshot_ref: &str) -> Option<String> {
        let hash = sanitize_snapshot_hash(snapshot_ref)?;
        let path = self.evidence_dir.join(format!("{hash}.txt"));
        if let Ok(content) = fs::read_to_string(path) {
            return Some(content);
        }
        let audit_path = self
            .evidence_dir
            .parent()?
            .join("audit")
            .join(format!("{hash}.txt"));
        fs::read_to_string(audit_path).ok()
    }

    fn read_snapshot_bytes(&self, snapshot_ref: &str) -> Option<Vec<u8>> {
        let hash = sanitize_snapshot_hash(snapshot_ref)?;
        let bin_path = match self.evidence_dir.parent() {
            Some(p) => p.join("assets").join(format!("{hash}.bin")),
            None => self.evidence_dir.join("assets").join(format!("{hash}.bin")),
        };
        if let Ok(bytes) = fs::read(bin_path) {
            return Some(bytes);
        }
        let path = self.evidence_dir.join(format!("{hash}.txt"));
        fs::read(path).ok()
    }
}
