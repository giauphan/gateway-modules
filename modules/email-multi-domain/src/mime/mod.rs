//! Pure Safe-Rust RFC 5322, RFC 2047, and Multipart MIME Message Parser.

use crate::domain::extract::{extract_links, extract_otp, strip_html};
use crate::domain::{EmailAddress, MAX_BODY_CHARS};
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use std::collections::BTreeMap;

const MAX_MIME_DEPTH: usize = 8;

#[derive(Debug, Clone)]
pub struct ParsedMimeEmail {
    pub sender: String,
    pub sender_name: String,
    pub header_recipients: Vec<EmailAddress>,
    pub subject: String,
    pub text_body: String,
    pub html_body: String,
    pub otp: Option<String>,
    pub verify_link: Option<String>,
    pub links: Vec<String>,
}

/// Parses raw RFC 5322 MIME bytes into normalized plain-text, HTML, OTP, and verification links.
#[must_use]
pub fn parse_raw_mime(raw_bytes: &[u8], fallback_from: &str) -> ParsedMimeEmail {
    let entity = parse_mime_entity(raw_bytes, 0);
    let subject = entity
        .headers
        .get("subject")
        .map_or_else(String::new, |s| decode_rfc2047_words(s));

    let (parsed_name, parsed_addr) = entity.headers.get("from").map_or_else(
        || (String::new(), String::new()),
        |f| parse_display_and_email(f),
    );

    let sender = if parsed_addr.is_empty() {
        EmailAddress::parse(fallback_from).map_or_else(
            |_| fallback_from.trim().to_ascii_lowercase(),
            |e| e.as_str().to_string(),
        )
    } else {
        parsed_addr
    };

    let header_recipients = collect_header_recipients(&entity.headers);
    let html_body = truncate_chars(entity.html.trim(), MAX_BODY_CHARS);
    let raw_text = if entity.text.trim().is_empty() {
        strip_html(&html_body).into_owned()
    } else {
        entity.text.trim().to_string()
    };
    let text_body = truncate_chars(&raw_text, MAX_BODY_CHARS);
    let otp = extract_otp(&subject, &text_body);
    let (verify_link, links) = extract_links(&text_body, &html_body);

    ParsedMimeEmail {
        sender,
        sender_name: parsed_name,
        header_recipients,
        subject,
        text_body,
        html_body,
        otp,
        verify_link,
        links,
    }
}

fn collect_header_recipients(headers: &BTreeMap<String, String>) -> Vec<EmailAddress> {
    let mut out = Vec::new();
    for key in ["delivered-to", "x-original-to", "envelope-to", "to"] {
        if let Some(val) = headers.get(key) {
            for part in val.split(',') {
                if let Ok(addr) = EmailAddress::parse(part) {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            }
        }
    }
    out
}

#[derive(Default)]
struct MimeEntity {
    headers: BTreeMap<String, String>,
    text: String,
    html: String,
}

fn parse_mime_entity(raw: &[u8], depth: usize) -> MimeEntity {
    if depth > MAX_MIME_DEPTH {
        return MimeEntity::default();
    }
    let Some((header_bytes, body_bytes)) = split_headers_and_body(raw) else {
        return MimeEntity {
            headers: BTreeMap::new(),
            text: decode_charset_bytes(raw, "utf-8"),
            html: String::new(),
        };
    };

    let headers = parse_unfolded_headers(header_bytes);
    let content_type = headers
        .get("content-type")
        .map_or_else(|| "text/plain".to_string(), |v| v.to_ascii_lowercase());
    let transfer_enc = headers
        .get("content-transfer-encoding")
        .map_or("", String::as_str);
    let charset = headers
        .get("content-type")
        .and_then(|ct| extract_header_param(ct, "charset"))
        .unwrap_or_else(|| "utf-8".to_string());

    if content_type.contains("multipart/") {
        if let Some(boundary) = headers
            .get("content-type")
            .and_then(|ct| extract_header_param(ct, "boundary"))
        {
            return parse_multipart_children(headers, body_bytes, boundary.as_bytes(), depth);
        }
    }

    let is_attachment = headers
        .get("content-disposition")
        .is_some_and(|d| d.to_ascii_lowercase().starts_with("attachment"));
    if is_attachment {
        return MimeEntity {
            headers,
            text: String::new(),
            html: String::new(),
        };
    }

    let decoded_bytes = decode_transfer_encoding(body_bytes, transfer_enc);
    let decoded_str = decode_charset_bytes(&decoded_bytes, &charset);

    if content_type.contains("text/html") {
        MimeEntity {
            headers,
            text: String::new(),
            html: decoded_str,
        }
    } else if content_type.contains("text/plain") || !content_type.contains('/') {
        MimeEntity {
            headers,
            text: decoded_str,
            html: String::new(),
        }
    } else {
        MimeEntity {
            headers,
            text: String::new(),
            html: String::new(),
        }
    }
}

fn parse_multipart_children(
    headers: BTreeMap<String, String>,
    body_bytes: &[u8],
    boundary: &[u8],
    depth: usize,
) -> MimeEntity {
    let mut texts = Vec::new();
    let mut htmls = Vec::new();
    for part_bytes in split_multipart_parts(body_bytes, boundary) {
        let child = parse_mime_entity(part_bytes, depth + 1);
        if !child.text.trim().is_empty() {
            texts.push(child.text);
        }
        if !child.html.trim().is_empty() {
            htmls.push(child.html);
        }
    }
    MimeEntity {
        headers,
        text: texts.join("\n"),
        html: htmls.join("\n"),
    }
}

fn split_headers_and_body(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut idx = 0;
    while idx + 1 < raw.len() {
        if idx + 3 < raw.len() && &raw[idx..idx + 4] == b"\r\n\r\n" {
            return Some((&raw[..idx], &raw[idx + 4..]));
        }
        if &raw[idx..idx + 2] == b"\n\n" {
            return Some((&raw[..idx], &raw[idx + 2..]));
        }
        idx += 1;
    }
    None
}

fn parse_unfolded_headers(header_bytes: &[u8]) -> BTreeMap<String, String> {
    let raw_str = String::from_utf8_lossy(header_bytes);
    let mut unfolded_lines: Vec<String> = Vec::new();
    for line in raw_str.lines() {
        let clean = line.trim_end_matches('\r');
        if (clean.starts_with(' ') || clean.starts_with('\t')) && !unfolded_lines.is_empty() {
            if let Some(last) = unfolded_lines.last_mut() {
                last.push(' ');
                last.push_str(clean.trim());
            }
        } else {
            unfolded_lines.push(clean.to_string());
        }
    }

    let mut map = BTreeMap::new();
    for line in unfolded_lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if !key.is_empty() {
                map.entry(key)
                    .and_modify(|existing: &mut String| {
                        existing.push_str(", ");
                        existing.push_str(val);
                    })
                    .or_insert_with(|| val.to_string());
            }
        }
    }
    map
}

fn extract_header_param(header_val: &str, param_name: &str) -> Option<String> {
    for segment in header_val.split(';').skip(1) {
        if let Some((k, v)) = segment.split_once('=') {
            if k.trim().eq_ignore_ascii_case(param_name) {
                let cleaned = v.trim().trim_matches('"').trim_matches('\'').trim();
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

fn split_multipart_parts<'a>(body: &'a [u8], boundary: &[u8]) -> Vec<&'a [u8]> {
    if boundary.is_empty() {
        return Vec::new();
    }
    let mut delim = Vec::with_capacity(2 + boundary.len());
    delim.extend_from_slice(b"--");
    delim.extend_from_slice(boundary);

    let mut positions = Vec::new();
    let mut idx = 0;
    while idx + delim.len() <= body.len() {
        if &body[idx..idx + delim.len()] == delim.as_slice() && (idx == 0 || body[idx - 1] == b'\n')
        {
            positions.push(idx);
            idx += delim.len();
        } else {
            idx += 1;
        }
    }

    let mut parts = Vec::new();
    for pair in positions.windows(2) {
        let after_delim = pair[0] + delim.len();
        if body[after_delim..].starts_with(b"--") {
            break;
        }
        let content_start = skip_single_crlf(body, after_delim);
        let content_end = trim_trailing_crlf(body, pair[1]);
        if content_start <= content_end {
            parts.push(&body[content_start..content_end]);
        }
    }
    parts
}

fn skip_single_crlf(buf: &[u8], mut pos: usize) -> usize {
    while pos < buf.len() && (buf[pos] == b' ' || buf[pos] == b'\t') {
        pos += 1;
    }
    if buf[pos..].starts_with(b"\r\n") {
        pos + 2
    } else if buf[pos..].starts_with(b"\n") {
        pos + 1
    } else {
        pos
    }
}

fn trim_trailing_crlf(buf: &[u8], end: usize) -> usize {
    if end >= 2 && &buf[end - 2..end] == b"\r\n" {
        end - 2
    } else if end >= 1 && buf[end - 1] == b'\n' {
        end - 1
    } else {
        end
    }
}

fn decode_transfer_encoding(raw: &[u8], encoding: &str) -> Vec<u8> {
    let enc = encoding.trim().to_ascii_lowercase();
    if enc == "base64" {
        decode_base64_forgiving(raw)
    } else if enc == "quoted-printable" {
        decode_quoted_printable(raw, false)
    } else {
        raw.to_vec()
    }
}

fn decode_base64_forgiving(raw: &[u8]) -> Vec<u8> {
    let filtered: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        .collect();
    if let Ok(bytes) = STANDARD.decode(&filtered) {
        return bytes;
    }
    let unpadded: Vec<u8> = filtered.into_iter().filter(|&b| b != b'=').collect();
    STANDARD_NO_PAD
        .decode(&unpadded)
        .unwrap_or_else(|_| raw.to_vec())
}

fn decode_quoted_printable(raw: &[u8], is_header: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0;
    while idx < raw.len() {
        let byte = raw[idx];
        if is_header && byte == b'_' {
            out.push(b' ');
            idx += 1;
        } else if byte == b'=' {
            let (decoded_opt, next_idx) = decode_qp_escape(raw, idx, is_header);
            if let Some(val) = decoded_opt {
                out.push(val);
            }
            idx = next_idx;
        } else {
            out.push(byte);
            idx += 1;
        }
    }
    out
}

fn decode_qp_escape(raw: &[u8], eq_idx: usize, is_header: bool) -> (Option<u8>, usize) {
    if !is_header {
        if let Some(after_break) = consume_qp_soft_break(raw, eq_idx + 1) {
            return (None, after_break);
        }
    }
    if eq_idx + 2 < raw.len() {
        if let (Some(hi), Some(lo)) = (hex_val(raw[eq_idx + 1]), hex_val(raw[eq_idx + 2])) {
            return (Some((hi << 4) | lo), eq_idx + 3);
        }
    }
    (Some(b'='), eq_idx + 1)
}

fn consume_qp_soft_break(raw: &[u8], start: usize) -> Option<usize> {
    let ws = raw[start..]
        .iter()
        .take_while(|&&b| b == b' ' || b == b'\t')
        .count();
    let eol = start + ws;
    if raw[eol..].starts_with(b"\r\n") {
        Some(eol + 2)
    } else if raw[eol..].starts_with(b"\n") {
        Some(eol + 1)
    } else {
        None
    }
}

const fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_charset_bytes(bytes: &[u8], charset: &str) -> String {
    let norm = charset.trim().to_ascii_lowercase();
    if matches!(
        norm.as_str(),
        "iso-8859-1" | "latin1" | "latin-1" | "windows-1252"
    ) {
        return bytes.iter().map(|&b| char::from(b)).collect();
    }
    String::from_utf8(bytes.to_vec())
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// Decodes RFC 2047 `=?charset?B?...?=` and `=?charset?Q?...?=` encoded words in headers.
#[must_use]
pub fn decode_rfc2047_words(raw: &str) -> String {
    if !raw.contains("=?") {
        return raw.trim().to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    let mut prev_was_encoded = false;

    while let Some(start) = rest.find("=?") {
        let leading = &rest[..start];
        if !(prev_was_encoded && leading.chars().all(char::is_whitespace)) {
            out.push_str(leading);
        }
        let after_open = &rest[start + 2..];
        if let Some((decoded, consumed_after_open)) = try_parse_rfc2047_token(after_open) {
            out.push_str(&decoded);
            rest = &after_open[consumed_after_open..];
            prev_was_encoded = true;
        } else {
            out.push_str("=?");
            rest = after_open;
            prev_was_encoded = false;
        }
    }
    out.push_str(rest);
    out.trim().to_string()
}

fn try_parse_rfc2047_token(after_open: &str) -> Option<(String, usize)> {
    let q1 = after_open.find('?')?;
    let charset = &after_open[..q1];
    let after_q1 = &after_open[q1 + 1..];
    let q2 = after_q1.find('?')?;
    let enc = &after_q1[..q2];
    let after_q2 = &after_q1[q2 + 1..];
    let end_marker = after_q2.find("?=")?;
    let payload = &after_q2[..end_marker];

    let bytes = if enc.eq_ignore_ascii_case("b") {
        decode_base64_forgiving(payload.as_bytes())
    } else if enc.eq_ignore_ascii_case("q") {
        decode_quoted_printable(payload.as_bytes(), true)
    } else {
        return None;
    };
    let consumed = q1 + 1 + q2 + 1 + end_marker + 2;
    Some((decode_charset_bytes(&bytes, charset), consumed))
}

#[must_use]
pub fn parse_display_and_email(raw_header: &str) -> (String, String) {
    let decoded = decode_rfc2047_words(raw_header);
    if let Some(lt) = decoded.find('<') {
        if let Some(gt_rel) = decoded[lt + 1..].find('>') {
            let name = decoded[..lt]
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim();
            let raw_addr = &decoded[lt + 1..lt + 1 + gt_rel];
            let addr = EmailAddress::parse(raw_addr).map_or_else(
                |_| raw_addr.trim().to_ascii_lowercase(),
                |e| e.as_str().to_string(),
            );
            return (name.to_string(), addr);
        }
    }
    for token in decoded.split_whitespace() {
        if token.contains('@') {
            let clean = token.trim_matches(|c: char| matches!(c, '<' | '>' | '"' | '\'' | ','));
            let addr = EmailAddress::parse(clean)
                .map_or_else(|_| clean.to_ascii_lowercase(), |e| e.as_str().to_string());
            return (String::new(), addr);
        }
    }
    (String::new(), decoded.trim().to_ascii_lowercase())
}

#[must_use]
pub fn truncate_chars(input: &str, max_chars: usize) -> String {
    if input.len() <= max_chars {
        return input.to_string();
    }
    input.chars().take(max_chars).collect()
}
