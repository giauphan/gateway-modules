//! Pure Deterministic HTML Stripping, OTP Extraction, and Verification Link Discovery.

use std::borrow::Cow;
use std::collections::HashSet;

const OTP_KEYWORDS: &[&str] = &[
    "verification code",
    "confirmation code",
    "security code",
    "one-time",
    "passcode",
    "verify",
    "verification",
    "confirm",
    "confirmation",
    "xác thực",
    "xác nhận",
    "đăng nhập",
    "code",
    "otp",
    "pin",
    "token",
    "mã",
];

const STATIC_ASSET_EXTS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".css", ".js", ".woff", ".woff2",
    ".ttf",
];

const NOISE_LINK_SUBSTRINGS: &[&str] = &[
    "unsubscribe",
    "privacy-policy",
    "privacy_policy",
    "privacypolicy",
    "terms-of-service",
    "terms_of_service",
    "termsofservice",
];

const VERIFY_LINK_KEYWORDS: &[&str] = &[
    "verify",
    "confirm",
    "activate",
    "activation",
    "auth",
    "magic",
    "token",
    "validate",
    "callback",
    "accept",
    "approve",
    "signin",
    "login",
    "reset",
];

/// Decodes common HTML entities, borrowing `input` with zero heap allocation when `&` is absent.
#[must_use]
pub fn decode_html_entities(input: &str) -> Cow<'_, str> {
    if !input.contains('&') {
        return Cow::Borrowed(input);
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        if let Some(semi_rel) = after_amp.find(';') {
            if semi_rel <= 12 {
                let entity = &after_amp[..semi_rel];
                if let Some(decoded) = resolve_html_entity(entity) {
                    out.push(decoded);
                    rest = &after_amp[semi_rel + 1..];
                    continue;
                }
            }
        }
        out.push('&');
        rest = after_amp;
    }
    out.push_str(rest);
    Cow::Owned(out)
}

fn resolve_html_entity(entity: &str) -> Option<char> {
    if entity.eq_ignore_ascii_case("nbsp") {
        return Some(' ');
    }
    if entity.eq_ignore_ascii_case("amp") {
        return Some('&');
    }
    if entity.eq_ignore_ascii_case("quot") {
        return Some('"');
    }
    if entity.eq_ignore_ascii_case("apos") || entity == "#39" {
        return Some('\'');
    }
    if entity.eq_ignore_ascii_case("lt") {
        return Some('<');
    }
    if entity.eq_ignore_ascii_case("gt") {
        return Some('>');
    }
    if entity.eq_ignore_ascii_case("copy") {
        return Some('©');
    }
    if let Some(hex) = entity
        .strip_prefix("#x")
        .or_else(|| entity.strip_prefix("#X"))
    {
        return u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
    }
    if let Some(dec) = entity.strip_prefix('#') {
        return dec.parse::<u32>().ok().and_then(char::from_u32);
    }
    None
}

/// Strips HTML tags, scripts, styles, and comments into clean readable text.
/// Uses `Cow::Borrowed` when no HTML tags or entities exist.
#[must_use]
pub fn strip_html(raw_html: &str) -> Cow<'_, str> {
    let trimmed = raw_html.trim();
    if trimmed.is_empty() {
        return Cow::Borrowed("");
    }
    if !trimmed.contains('<') && !trimmed.contains('&') {
        return Cow::Borrowed(trimmed);
    }

    let no_blocks = remove_tag_blocks_ci(&remove_tag_blocks_ci(trimmed, "style"), "script");
    let no_comments = remove_delimited(&no_blocks, "<!--", "-->");

    let mut text_buf = String::with_capacity(no_comments.len());
    let bytes = no_comments.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'<' {
            if let Some(close_rel) = no_comments[idx + 1..].find('>') {
                let tag_inner = no_comments[idx + 1..idx + 1 + close_rel].trim();
                if is_newline_tag(tag_inner) {
                    text_buf.push('\n');
                } else {
                    text_buf.push(' ');
                }
                idx += close_rel + 2;
                continue;
            }
        }
        let ch_slice = &no_comments[idx..];
        if let Some(ch) = ch_slice.chars().next() {
            text_buf.push(ch);
            idx += ch.len_utf8();
        } else {
            break;
        }
    }

    let decoded = decode_html_entities(&text_buf);
    Cow::Owned(collapse_whitespace(&decoded))
}

fn remove_tag_blocks_ci(input: &str, tag: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(rel_start) = lower[cursor..].find(&open_pat) {
        let abs_start = cursor + rel_start;
        let after_tag_idx = abs_start + open_pat.len();
        let valid_boundary = lower
            .as_bytes()
            .get(after_tag_idx)
            .is_none_or(|&b| b.is_ascii_whitespace() || b == b'>' || b == b'/');
        if !valid_boundary {
            out.push_str(&input[cursor..after_tag_idx]);
            cursor = after_tag_idx;
            continue;
        }
        out.push_str(&input[cursor..abs_start]);
        out.push(' ');
        if let Some(rel_end) = lower[after_tag_idx..].find(&close_pat) {
            cursor = after_tag_idx + rel_end + close_pat.len();
        } else {
            return out;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn remove_delimited(input: &str, start_pat: &str, end_pat: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(s_idx) = rest.find(start_pat) {
        out.push_str(&rest[..s_idx]);
        out.push(' ');
        let after_s = &rest[s_idx + start_pat.len()..];
        if let Some(e_idx) = after_s.find(end_pat) {
            rest = &after_s[e_idx + end_pat.len()..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn is_newline_tag(tag_inner: &str) -> bool {
    let lower = tag_inner.trim_end_matches('/').trim().to_ascii_lowercase();
    let name = lower.split_whitespace().next().unwrap_or("");
    matches!(
        name,
        "br" | "p" | "/p" | "/div" | "/tr" | "/li" | "/h1" | "/h2" | "/h3" | "/h4" | "/h5" | "/h6"
    )
}

fn collapse_whitespace(input: &str) -> String {
    let mut lines_out: Vec<String> = Vec::new();
    let mut consecutive_blank = 0_usize;
    for line in input.lines() {
        let mut cleaned_line = String::with_capacity(line.len());
        let mut prev_space = false;
        for ch in line.chars() {
            if ch == ' ' || ch == '\t' || ch == '\u{00a0}' {
                if !prev_space && !cleaned_line.is_empty() {
                    cleaned_line.push(' ');
                    prev_space = true;
                }
            } else if ch != '\r' {
                cleaned_line.push(ch);
                prev_space = false;
            }
        }
        let trimmed = cleaned_line.trim();
        if trimmed.is_empty() {
            consecutive_blank += 1;
            if consecutive_blank == 1 && !lines_out.is_empty() {
                lines_out.push(String::new());
            }
        } else {
            consecutive_blank = 0;
            lines_out.push(trimmed.to_string());
        }
    }
    while lines_out.last().is_some_and(String::is_empty) {
        lines_out.pop();
    }
    lines_out.join("\n")
}

/// Extracts a 4–8 digit OTP / verification code from subject + plain-text body.
#[must_use]
pub fn extract_otp(subject: &str, text: &str) -> Option<String> {
    let mut combined = String::with_capacity(subject.len() + 1 + text.len());
    combined.push_str(subject);
    combined.push('\n');
    combined.push_str(text);

    if let Some(kw_code) = find_keyword_anchored_otp(&combined) {
        return Some(kw_code);
    }
    if let Some(g_code) = find_google_prefixed_otp(&combined) {
        return Some(g_code);
    }
    let masked = mask_copyright_years(&combined);
    let tokens = collect_digit_tokens(&masked);
    if let Some(six) = tokens.iter().find(|t| t.len() == 6) {
        return Some((*six).to_string());
    }
    if let Some(non_year) = tokens.iter().find(|t| !is_likely_calendar_year(t)) {
        return Some((*non_year).to_string());
    }
    tokens.first().map(|s| (*s).to_string())
}

fn find_keyword_anchored_otp(text: &str) -> Option<String> {
    let lower = text.to_lowercase();
    let mut best_match: Option<(usize, String)> = None;

    for &kw in OTP_KEYWORDS {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(kw) {
            let abs = search_from + rel;
            let before_ok = lower[..abs]
                .chars()
                .next_back()
                .is_none_or(|c| !c.is_alphanumeric());
            let after_idx = abs + kw.len();
            let after_ok = lower[after_idx..]
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric());

            if before_ok && after_ok {
                if let Some(code) = scan_otp_within_window(&lower[after_idx..], 35) {
                    if best_match
                        .as_ref()
                        .is_none_or(|(best_pos, _)| abs < *best_pos)
                    {
                        best_match = Some((abs, code));
                    }
                    break;
                }
            }
            search_from = after_idx;
        }
    }
    best_match.map(|(_, code)| code)
}

fn scan_otp_within_window(after_kw: &str, max_sep_chars: usize) -> Option<String> {
    let mut sep_chars = 0_usize;
    for (byte_idx, ch) in after_kw.char_indices() {
        if ch.is_ascii_digit() {
            return parse_leading_otp_token(&after_kw[byte_idx..]);
        }
        if (ch == 'g' || ch == 'G') && after_kw[byte_idx + 1..].starts_with('-') {
            if let Some(code) = parse_leading_otp_token(&after_kw[byte_idx + 2..]) {
                return Some(code);
            }
        }
        if ch.is_alphanumeric() {
            return None;
        }
        sep_chars += 1;
        if sep_chars > max_sep_chars {
            return None;
        }
    }
    None
}

fn parse_leading_otp_token(slice: &str) -> Option<String> {
    let bytes = slice.as_bytes();
    let first_digits = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if first_digits == 3 && bytes.get(3) == Some(&b'-') {
        let second_digits = bytes[4..].iter().take_while(|b| b.is_ascii_digit()).count();
        let boundary_ok = slice[4 + second_digits..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric());
        if second_digits == 3 && boundary_ok {
            let mut out = String::with_capacity(6);
            out.push_str(&slice[..3]);
            out.push_str(&slice[4..7]);
            return Some(out);
        }
    }
    let boundary_ok = slice[first_digits..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_alphanumeric());
    if (4..=8).contains(&first_digits) && boundary_ok {
        return Some(slice[..first_digits].to_string());
    }
    None
}

fn find_google_prefixed_otp(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    for (idx, win) in bytes.windows(8).enumerate() {
        if (win[0] == b'G' || win[0] == b'g')
            && win[1] == b'-'
            && win[2..8].iter().all(u8::is_ascii_digit)
        {
            let prev_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
            let next_ok = bytes
                .get(idx + 8)
                .is_none_or(|b| !b.is_ascii_alphanumeric());
            if prev_ok && next_ok {
                return std::str::from_utf8(&win[2..8]).ok().map(str::to_string);
            }
        }
    }
    None
}

fn mask_copyright_years(text: &str) -> String {
    let mut out = text.to_string();
    let lower = out.to_lowercase();
    for marker in ["copyright", "©", "&copy;"] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(marker) {
            let end_marker = from + rel + marker.len();
            let tail = &out[end_marker..];
            let ws_bytes = tail
                .bytes()
                .take_while(|b| b.is_ascii_whitespace() || *b == b'-')
                .count();
            let year_start = end_marker + ws_bytes;
            if out.len() >= year_start + 4 {
                let candidate = &out[year_start..year_start + 4];
                if (candidate.starts_with("19") || candidate.starts_with("20"))
                    && candidate.bytes().all(|b| b.is_ascii_digit())
                {
                    out.replace_range(year_start..year_start + 4, "    ");
                }
            }
            from = end_marker;
        }
    }
    out
}

fn collect_digit_tokens(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx].is_ascii_digit() {
            let start = idx;
            while idx < bytes.len() && bytes[idx].is_ascii_digit() {
                idx += 1;
            }
            let len = idx - start;
            let prev_ok = start == 0
                || (!bytes[start - 1].is_ascii_alphanumeric() && bytes[start - 1] != b'#');
            let next_ok = idx >= bytes.len() || !bytes[idx].is_ascii_alphanumeric();
            if (4..=8).contains(&len) && prev_ok && next_ok {
                if let Ok(tok) = std::str::from_utf8(&bytes[start..idx]) {
                    out.push(tok);
                }
            }
        } else {
            idx += 1;
        }
    }
    out
}

fn is_likely_calendar_year(token: &str) -> bool {
    token.len() == 4
        && token
            .parse::<u16>()
            .is_ok_and(|yr| (1990..=2035).contains(&yr))
}

/// Extracts `(verify_link, filtered_links)` from plain text and raw HTML.
#[must_use]
pub fn extract_links(text: &str, raw_html: &str) -> (Option<String>, Vec<String>) {
    let mut ordered: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    extract_anchor_hrefs(raw_html, &mut seen, &mut ordered);
    extract_plain_urls(text, &mut seen, &mut ordered);

    let filtered: Vec<String> = ordered
        .into_iter()
        .filter(|url| is_actionable_link(url))
        .take(30)
        .collect();

    let verify_link = filtered
        .iter()
        .find(|url| {
            let lower = url.to_ascii_lowercase();
            VERIFY_LINK_KEYWORDS.iter().any(|kw| lower.contains(kw))
        })
        .or_else(|| filtered.first())
        .cloned();

    (verify_link, filtered)
}

fn extract_anchor_hrefs(raw_html: &str, seen: &mut HashSet<String>, ordered: &mut Vec<String>) {
    let lower = raw_html.to_ascii_lowercase();
    let mut cursor = 0;
    while let Some(rel_a) = lower[cursor..].find("<a") {
        let a_start = cursor + rel_a;
        let Some(rel_close) = lower[a_start..].find('>') else {
            break;
        };
        let tag_slice = &raw_html[a_start..a_start + rel_close];
        let tag_lower = &lower[a_start..a_start + rel_close];
        if let Some(href_pos) = tag_lower.find("href") {
            let after_href = tag_slice[href_pos + 4..].trim_start();
            if let Some(after_eq) = after_href.strip_prefix('=') {
                let val_trim = after_eq.trim_start();
                if let Some(quote) = val_trim.chars().next().filter(|&c| c == '"' || c == '\'') {
                    let inner = &val_trim[quote.len_utf8()..];
                    if let Some(end_q) = inner.find(quote) {
                        push_clean_url(&inner[..end_q], seen, ordered);
                    }
                }
            }
        }
        cursor = a_start + rel_close + 1;
    }
}

fn extract_plain_urls(text: &str, seen: &mut HashSet<String>, ordered: &mut Vec<String>) {
    for scheme in ["https://", "http://"] {
        let lower = text.to_ascii_lowercase();
        let mut cursor = 0;
        while let Some(rel) = lower[cursor..].find(scheme) {
            let start = cursor + rel;
            let end = text[start..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | ')' | ']')
                })
                .map_or(text.len(), |off| start + off);
            let raw_url = text[start..end].trim_end_matches(['.', ',', ';', '!', '?']);
            push_clean_url(raw_url, seen, ordered);
            cursor = end;
        }
    }
}

fn push_clean_url(raw: &str, seen: &mut HashSet<String>, ordered: &mut Vec<String>) {
    let decoded = decode_html_entities(raw.trim());
    let clean = decoded.trim();
    let lower = clean.to_ascii_lowercase();
    if (lower.starts_with("https://") || lower.starts_with("http://")) && clean.len() > 10 {
        let owned = clean.to_string();
        if seen.insert(owned.clone()) {
            ordered.push(owned);
        }
    }
}

fn is_actionable_link(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    let path_part = lower.split('?').next().unwrap_or(&lower);
    if STATIC_ASSET_EXTS.iter().any(|ext| path_part.ends_with(ext)) {
        return false;
    }
    !NOISE_LINK_SUBSTRINGS.iter().any(|pat| lower.contains(pat))
}

/// Normalizes a `since` timestamp argument (accepting epoch seconds or epoch milliseconds) to milliseconds.
#[must_use]
pub fn normalize_since_ms(raw: Option<&str>) -> i64 {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return 0;
    };
    let Ok(val) = s.parse::<i64>() else {
        return 0;
    };
    if val <= 0 {
        return 0;
    }
    if val < 100_000_000_000 {
        val.saturating_mul(1000)
    } else {
        val
    }
}
