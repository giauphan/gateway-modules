//! Pure domain security helpers: protected paths, auth, protocol negotiation, and redaction.

use super::{DEFAULT_PROTOCOL_VERSION, SUPPORTED_PROTOCOL_VERSIONS};
use ring::hmac;
use std::borrow::Cow;

/// Sensitive directory/file segments protected across write, cleanup, and install operations.
const PROTECTED_CORE_SEGMENTS: [&str; 14] = [
    ".git",
    ".ssh",
    ".aws",
    ".gemini",
    ".cloudflared",
    "agy-mcp-bridge",
    ".bashrc",
    ".profile",
    ".zshrc",
    ".bash_profile",
    "secret.key",
    "cert.pem",
    "config.json",
    ".env",
];

const PROTECTED_CLEANUP_ONLY_SEGMENTS: [&str; 3] = ["Cargo.toml", "Cargo.lock", "module.json"];
const PROTECTED_CLEANUP_EXTENSIONS: [&str; 5] = ["pem", "key", "db", "sqlite", "sqlite3"];

/// Returns true if a single path segment is a protected credential, dotfile, or system config.
#[must_use]
pub fn is_protected_path_segment(segment: &str, include_manifest_files: bool) -> bool {
    let lower = segment.to_ascii_lowercase();
    if PROTECTED_CORE_SEGMENTS
        .iter()
        .any(|b| segment.eq_ignore_ascii_case(b))
        || lower.starts_with(".env.")
        || lower.starts_with("id_rsa")
        || lower.starts_with("id_ed25519")
    {
        return true;
    }
    include_manifest_files
        && PROTECTED_CLEANUP_ONLY_SEGMENTS
            .iter()
            .any(|b| segment.eq_ignore_ascii_case(b))
}

/// Returns true if a file extension is protected against cleanup deletion.
#[must_use]
pub fn is_protected_cleanup_extension(ext: &str) -> bool {
    PROTECTED_CLEANUP_EXTENSIONS
        .iter()
        .any(|b| ext.eq_ignore_ascii_case(b))
}

/// Negotiates the MCP protocol version against supported versions.
#[must_use]
pub fn negotiate_protocol_version(client_version: &str) -> &'static str {
    for supported in SUPPORTED_PROTOCOL_VERSIONS {
        if supported == client_version {
            return supported;
        }
    }
    DEFAULT_PROTOCOL_VERSION
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"mcp-connect-gemini-web-secret-cmp");
    let tag = hmac::sign(&key, b);
    hmac::verify(&key, a, tag.as_ref()).is_ok()
}

/// Constant-time secret check for `/mcp/<secret>` path token or `Authorization: Bearer <secret>`.
#[must_use]
pub fn is_mcp_request_authorized(
    path: &str,
    auth_header: Option<&str>,
    expected_secret: &str,
) -> bool {
    if expected_secret.is_empty() {
        return false;
    }

    let path_only = path.split_once('?').map_or(path, |(p, _)| p);
    let segments: Vec<&str> = path_only.split('/').filter(|s| !s.is_empty()).collect();

    if segments.len() == 2
        && segments[0] == "mcp"
        && constant_time_eq(segments[1].as_bytes(), expected_secret.as_bytes())
    {
        return true;
    }

    if segments.len() == 1 && segments[0] == "mcp" {
        if let Some(header) = auth_header {
            if let Some(token) = header.strip_prefix("Bearer ") {
                let trimmed = token.trim();
                if constant_time_eq(trimmed.as_bytes(), expected_secret.as_bytes()) {
                    return true;
                }
            }
        }
    }

    false
}

/// Zero-copy redaction of `/mcp/<secret>` in log paths.
#[must_use]
pub fn redact_mcp_path(path: &str) -> Cow<'_, str> {
    let Some(idx) = path.find("/mcp/") else {
        return Cow::Borrowed(path);
    };
    let after_prefix = &path[idx + 5..];
    if after_prefix.is_empty() {
        return Cow::Borrowed(path);
    }
    let end_offset = after_prefix
        .find(|c: char| c == '/' || c == '?' || c.is_whitespace())
        .unwrap_or(after_prefix.len());
    if end_offset == 0 {
        return Cow::Borrowed(path);
    }
    let mut out = String::with_capacity(path.len() + 16);
    out.push_str(&path[..idx + 5]);
    out.push_str("[REDACTED]");
    out.push_str(&after_prefix[end_offset..]);
    Cow::Owned(out)
}

/// Produces a safe masked preview of a secret token (e.g. `abcd...wxyz`).
#[must_use]
pub fn mask_secret_preview(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "[REDACTED]".to_string();
    }
    let head: String = chars.iter().take(4).collect();
    let tail: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{head}...{tail}")
}

/// Truncates text preserving head and tail when exceeding `limit` Unicode scalar values.
#[must_use]
pub fn truncate_text(text: &str, limit: usize) -> Cow<'_, str> {
    let char_count = text.chars().count();
    if char_count <= limit {
        return Cow::Borrowed(text);
    }
    let effective_limit = limit.max(160);
    let half = (effective_limit.saturating_sub(120)) / 2;
    let omitted = char_count.saturating_sub(limit);
    let head: String = text.chars().take(half).collect();
    let tail: String = text.chars().skip(char_count.saturating_sub(half)).collect();
    Cow::Owned(format!(
        "{head}\n\n... [truncated {omitted} chars to fit Connected Apps limit] ...\n\n{tail}"
    ))
}
