//! Zero-HAR Session Bootstrap: parses Copy-as-cURL, raw Cookie headers, Netscape cookies.txt,
//! and extracts live `WIZ_global_data` tokens (`SNlM0e`, `cfb2h`, `oPEP7c`, API keys) from `/app` HTML.

use crate::domain::DomainError;
use crate::wire::{extract_form_param, extract_query_param, percent_decode};

/// Session fields extracted from user-pasted Cookie, Copy-as-cURL, or Netscape cookies.txt input.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedSessionInput {
    pub source: String,
    pub cookie: Option<String>,
    pub authuser: Option<i64>,
    pub at_token: Option<String>,
    pub api_key: Option<String>,
    pub build_label: Option<String>,
}

/// Session tokens and authentication status extracted from `https://gemini.google.com/app` HTML.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AppHtmlSessionInfo {
    pub authenticated: bool,
    pub at_token: Option<String>,
    pub build_label: Option<String>,
    pub email: Option<String>,
    pub api_key: Option<String>,
}

/// Parses raw Cookie text, DevTools Request Headers, Copy-as-cURL (bash or cmd),
/// or Netscape cookies.txt into session fields.
pub fn parse_session_input(raw: &str) -> Result<ParsedSessionInput, DomainError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(DomainError::Validation(
            "Session input cannot be empty".to_string(),
        ));
    }
    if looks_like_curl(trimmed) {
        return parse_curl_command(trimmed);
    }
    if looks_like_netscape_cookies(trimmed) {
        return parse_netscape_cookies(trimmed);
    }
    if looks_like_devtools_headers(trimmed) {
        return parse_devtools_headers(trimmed);
    }
    parse_raw_cookie_header(trimmed)
}

fn looks_like_curl(s: &str) -> bool {
    let lower = s.trim_start().to_ascii_lowercase();
    lower.starts_with("curl ") || lower.starts_with("curl\t") || lower.starts_with("curl\n")
}

fn looks_like_netscape_cookies(s: &str) -> bool {
    if s.contains("# Netscape HTTP Cookie File") || s.contains("# HTTP Cookie File") {
        return true;
    }
    s.lines().any(|line| {
        let l = line.trim();
        !l.is_empty() && !l.starts_with('#') && l.split('\t').count() >= 7
    })
}

fn is_header_name_token(s: &str) -> bool {
    let body = s.strip_prefix(':').unwrap_or(s);
    !body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn split_header_colon_line(line: &str) -> Option<(&str, &str)> {
    let search_offset = usize::from(line.starts_with(':'));
    let rel_colon = line.get(search_offset..)?.find(':')?;
    let colon_idx = search_offset + rel_colon;
    let name = line[..colon_idx].trim();
    let val = line[colon_idx + 1..].trim();
    if is_header_name_token(name) && !val.is_empty() {
        Some((name, val))
    } else {
        None
    }
}

fn looks_like_devtools_headers(s: &str) -> bool {
    let lines: Vec<&str> = s.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.len() < 2 {
        return false;
    }
    // Alternating DevTools copy (`name\nvalue` pairs, e.g. `:authority\ngemini.google.com\ncookie\nSID=...`)
    let has_standalone_cookie_key = lines.windows(2).any(|w| {
        w[0].eq_ignore_ascii_case("cookie")
            && w[1].contains('=')
            && !w[1].eq_ignore_ascii_case("cookie")
    });
    if has_standalone_cookie_key {
        return true;
    }
    // Raw multi-line HTTP header block (`Header: value` per line)
    let mut header_like_lines = 0usize;
    let mut has_session_header = false;
    for line in &lines {
        if let Some((name, _)) = split_header_colon_line(line) {
            header_like_lines += 1;
            if name.eq_ignore_ascii_case("cookie")
                || name.eq_ignore_ascii_case("x-goog-api-key")
                || name.eq_ignore_ascii_case(":path")
            {
                has_session_header = true;
            }
        }
    }
    header_like_lines >= 2 && has_session_header
}

fn parse_devtools_headers(raw: &str) -> Result<ParsedSessionInput, DomainError> {
    let lines: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let mut out = ParsedSessionInput {
        source: "headers".to_string(),
        ..Default::default()
    };
    let mut cookie_parts: Vec<String> = Vec::new();
    let mut saw_root_gemini = false;

    let mut i = 0usize;
    while i < lines.len() {
        let line = lines[i];
        let (name, val, step) = if let Some((n, v)) = split_header_colon_line(line) {
            (n, v, 1usize)
        } else if is_header_name_token(line) && i + 1 < lines.len() {
            (line, lines[i + 1], 2usize)
        } else {
            i += 1;
            continue;
        };
        i += step;

        let clean_val = sanitize_single_line(val);
        if clean_val.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("cookie") {
            let cleaned = clean_val.trim_end_matches(';').trim();
            if !cleaned.is_empty() {
                cookie_parts.push(cleaned.to_string());
            }
        } else if name.eq_ignore_ascii_case("x-goog-api-key") {
            out.api_key = Some(clean_val);
        } else if name.eq_ignore_ascii_case("x-goog-authuser") {
            if let Ok(u) = clean_val.parse::<i64>() {
                out.authuser = Some(u);
            }
        } else if name.eq_ignore_ascii_case(":path") {
            let full_url = if clean_val.starts_with("https://") {
                clean_val
            } else if clean_val.starts_with('/') {
                format!("https://gemini.google.com{clean_val}")
            } else {
                format!("https://gemini.google.com/{clean_val}")
            };
            ingest_curl_url(&full_url, &mut out, &mut saw_root_gemini);
        } else if name.eq_ignore_ascii_case("referer") && out.authuser.is_none() {
            ingest_curl_url(&clean_val, &mut out, &mut saw_root_gemini);
        }
    }

    if !cookie_parts.is_empty() {
        out.cookie = Some(cookie_parts.join("; "));
    }
    if out.authuser.is_none() && saw_root_gemini {
        out.authuser = Some(0);
    }
    if out.cookie.is_none() && out.at_token.is_none() && out.api_key.is_none() {
        return Err(DomainError::Validation(
            "No Cookie, X-Goog-Api-Key, or at token found in Request Headers input".to_string(),
        ));
    }
    Ok(out)
}

fn parse_raw_cookie_header(raw: &str) -> Result<ParsedSessionInput, DomainError> {
    let without_prefix = raw
        .strip_prefix("Cookie:")
        .or_else(|| raw.strip_prefix("cookie:"))
        .unwrap_or(raw);
    let cleaned = sanitize_single_line(without_prefix);
    if !cleaned.contains('=') {
        return Err(DomainError::Validation(
            "Input does not look like a valid Cookie header, Copy-as-cURL command, or Netscape cookies.txt"
                .to_string(),
        ));
    }
    Ok(ParsedSessionInput {
        source: "cookie".to_string(),
        cookie: Some(cleaned),
        ..Default::default()
    })
}

fn parse_netscape_cookies(raw: &str) -> Result<ParsedSessionInput, DomainError> {
    let mut pairs = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('\t').collect();
        if cols.len() < 7 {
            continue;
        }
        let domain = cols[0].trim().to_ascii_lowercase();
        let relevant = domain == "google.com"
            || domain.ends_with(".google.com")
            || domain == "gemini.google.com";
        if !relevant {
            continue;
        }
        let name = sanitize_single_line(cols[5]);
        let value = sanitize_single_line(cols[6]);
        if !name.is_empty() && !value.is_empty() {
            pairs.push(format!("{name}={value}"));
        }
    }
    if pairs.is_empty() {
        return Err(DomainError::Validation(
            "No Google/Gemini cookies found in Netscape cookies.txt input".to_string(),
        ));
    }
    Ok(ParsedSessionInput {
        source: "netscape".to_string(),
        cookie: Some(pairs.join("; ")),
        ..Default::default()
    })
}

fn parse_curl_command(raw: &str) -> Result<ParsedSessionInput, DomainError> {
    let tokens = tokenize_curl(raw);
    let mut out = ParsedSessionInput {
        source: "curl".to_string(),
        ..Default::default()
    };
    let mut cookie_parts: Vec<String> = Vec::new();
    let mut saw_root_gemini = false;

    let mut i = 0usize;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        if matches!(tok, "-H" | "--header") {
            if let Some(val) = tokens.get(i + 1) {
                ingest_curl_header(val, &mut out, &mut cookie_parts);
                i += 2;
                continue;
            }
        } else if matches!(tok, "-b" | "--cookie") {
            if let Some(val) = tokens.get(i + 1) {
                let c = sanitize_single_line(val);
                if !c.is_empty() {
                    cookie_parts.push(c);
                }
                i += 2;
                continue;
            }
        } else if matches!(
            tok,
            "-d" | "--data" | "--data-raw" | "--data-binary" | "--data-urlencode"
        ) {
            if let Some(val) = tokens.get(i + 1) {
                if let Some(at) = extract_form_param(val, "at")
                    .map(|s| sanitize_single_line(&s))
                    .filter(|s| !s.is_empty())
                {
                    out.at_token = Some(at);
                }
                i += 2;
                continue;
            }
        } else if tok.starts_with("https://") {
            ingest_curl_url(tok, &mut out, &mut saw_root_gemini);
        }
        i += 1;
    }

    if !cookie_parts.is_empty() {
        out.cookie = Some(cookie_parts.join("; "));
    }
    if out.authuser.is_none() && saw_root_gemini {
        out.authuser = Some(0);
    }
    if out.cookie.is_none() && out.at_token.is_none() && out.api_key.is_none() {
        return Err(DomainError::Validation(
            "No Cookie, X-Goog-Api-Key, or at token found in cURL command".to_string(),
        ));
    }
    Ok(out)
}

fn ingest_curl_header(
    raw_header: &str,
    out: &mut ParsedSessionInput,
    cookie_parts: &mut Vec<String>,
) {
    let Some((raw_name, raw_val)) = raw_header.split_once(':') else {
        return;
    };
    let name = raw_name.trim();
    let val = sanitize_single_line(raw_val);
    if val.is_empty() {
        return;
    }
    if name.eq_ignore_ascii_case("cookie") {
        let cleaned = val.trim_end_matches(';').trim();
        if !cleaned.is_empty() {
            cookie_parts.push(cleaned.to_string());
        }
    } else if name.eq_ignore_ascii_case("x-goog-api-key") {
        out.api_key = Some(val);
    } else if name.eq_ignore_ascii_case("x-goog-authuser") {
        if let Ok(u) = val.parse::<i64>() {
            out.authuser = Some(u);
        }
    }
}

fn ingest_curl_url(url: &str, out: &mut ParsedSessionInput, saw_root_gemini: &mut bool) {
    if let Some((_, rest)) = url.split_once("/u/") {
        if let Some(u) = rest
            .split(['/', '?', '#'])
            .next()
            .and_then(|s| s.parse::<i64>().ok())
        {
            out.authuser = Some(u);
        }
    } else if url.starts_with("https://gemini.google.com/_/BardChatUi/")
        || url.starts_with("https://gemini.google.com/app")
    {
        *saw_root_gemini = true;
    }
    if let Some(u) = extract_query_param(url, "authuser").and_then(|s| s.parse::<i64>().ok()) {
        out.authuser = Some(u);
    }
    if let Some(bl) = extract_query_param(url, "bl")
        .map(|s| sanitize_single_line(&s))
        .filter(|s| !s.is_empty())
    {
        out.build_label = Some(bl);
    }
    if let Some(http_headers) = extract_query_param_ci(url, "$httpHeaders") {
        for line in http_headers.lines().map(str::trim) {
            if let Some((raw_name, raw_val)) = line.split_once(':') {
                let n = raw_name.trim();
                let v = sanitize_single_line(raw_val);
                if n.eq_ignore_ascii_case("x-goog-api-key") && !v.is_empty() {
                    out.api_key = Some(v);
                } else if n.eq_ignore_ascii_case("x-goog-authuser") {
                    if let Ok(u) = v.parse::<i64>() {
                        out.authuser = Some(u);
                    }
                }
            }
        }
    }
}

fn tokenize_curl(raw: &str) -> Vec<String> {
    // Normalize POSIX `\<newline>` and Windows CMD `^<newline>` line continuations.
    let normalized = raw
        .replace("\\\r\n", " ")
        .replace("\\\n", " ")
        .replace("^\r\n", " ")
        .replace("^\n", " ");
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = normalized.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    if let Some(next_ch) = chars.next() {
                        current.push(next_ch);
                    }
                } else {
                    current.push(ch);
                }
            }
            _ => match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '$' if chars.peek() == Some(&'\'') => {
                    chars.next();
                    quote = Some('\'');
                    in_token = true;
                }
                '\\' => {
                    if let Some(next_ch) = chars.next() {
                        current.push(next_ch);
                        in_token = true;
                    }
                }
                c if c.is_whitespace() => {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                _ => {
                    current.push(ch);
                    in_token = true;
                }
            },
        }
    }
    if in_token {
        tokens.push(current);
    }
    tokens
}

/// Extracts live session metadata (`SNlM0e`, `cfb2h`, `oPEP7c`, API key) from Gemini `/app` HTML.
pub fn extract_bootstrap_from_app_html(html: &str) -> AppHtmlSessionInfo {
    let mut info = AppHtmlSessionInfo::default();
    let search_slice = html
        .find("WIZ_global_data")
        .map(|idx| &html[idx..])
        .unwrap_or(html);

    info.at_token = extract_json_string_field(search_slice, "SNlM0e")
        .map(|s| sanitize_single_line(&s))
        .filter(|s| !s.is_empty());
    info.build_label = extract_json_string_field(search_slice, "cfb2h")
        .map(|s| sanitize_single_line(&s))
        .filter(|s| !s.is_empty());
    info.email = extract_json_string_field(search_slice, "oPEP7c")
        .map(|s| sanitize_single_line(&s))
        .filter(|s| !s.is_empty());
    info.api_key = extract_json_string_field(search_slice, "d2zJAe")
        .map(|s| sanitize_single_line(&s))
        .filter(|s| s.starts_with("AIzaSy") && s.len() == 39)
        .or_else(|| extract_gemini_api_key_from_html(html));
    info.authenticated = info.at_token.is_some();
    info
}

fn extract_gemini_api_key_from_html(html: &str) -> Option<String> {
    // Prefer an API key located near `geminiweb-pa` or `processSession` if embedded in page config.
    for anchor in ["geminiweb-pa", "processSession"] {
        if let Some(pos) = html.find(anchor) {
            let mut start = pos.saturating_sub(256);
            while start > 0 && !html.is_char_boundary(start) {
                start -= 1;
            }
            let mut end = (pos + 512).min(html.len());
            while end < html.len() && !html.is_char_boundary(end) {
                end += 1;
            }
            if let Some(slice) = html.get(start..end) {
                if let Some(k) = find_first_google_api_key(slice) {
                    return Some(k);
                }
            }
        }
    }
    None
}

fn find_first_google_api_key(text: &str) -> Option<String> {
    let mut offset = 0usize;
    while let Some(rel) = text[offset..].find("AIzaSy") {
        let start = offset + rel;
        let candidate: String = text[start..]
            .chars()
            .take(48)
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
            .collect();
        if candidate.len() == 39 {
            return Some(candidate);
        }
        offset = start + 6;
    }
    None
}

fn extract_json_string_field(slice: &str, key: &str) -> Option<String> {
    let quoted_key = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = slice[search_from..].find(&quoted_key) {
        let after_key_idx = search_from + rel + quoted_key.len();
        let after_key = slice[after_key_idx..].trim_start();
        if let Some(after_colon) = after_key.strip_prefix(':') {
            let val_start = after_colon.trim_start();
            if val_start.starts_with('"') {
                let mut stream =
                    serde_json::Deserializer::from_str(val_start).into_iter::<String>();
                if let Some(Ok(parsed)) = stream.next() {
                    return Some(parsed);
                }
            }
        }
        search_from = after_key_idx;
    }
    None
}

fn extract_query_param_ci(url: &str, key: &str) -> Option<String> {
    let (_, query) = url.split_once('?')?;
    let query_no_frag = query.split('#').next().unwrap_or(query);
    for pair in query_no_frag.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if percent_decode(k).eq_ignore_ascii_case(key) {
            return Some(percent_decode(v));
        }
    }
    None
}

fn sanitize_single_line(raw: &str) -> String {
    raw.chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
        .collect::<String>()
        .trim()
        .to_string()
}
