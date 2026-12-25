//! SSH host allowlist, remote command policy, and SCP upload boundary validation.

use crate::domain::{is_protected_cleanup_extension, is_protected_path_segment, DomainError};
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const MAX_SSH_COMMAND_BYTES: usize = 16_384;
pub const DEFAULT_SSH_TIMEOUT_SEC: u64 = 120;
pub const MAX_SSH_TIMEOUT_SEC: u64 = 300;

const BLOCKED_REMOTE_SUBSTRINGS: [&str; 16] = [
    "rm -rf /",
    "rm -rf ~",
    "rm -rf /home/ubuntu",
    "rm -fr /",
    "rm -fr ~",
    "rm -fr /home/ubuntu",
    "git push --force",
    "git push -f",
    ":(){",
    "/.ssh",
    "~/.ssh",
    "/.aws",
    "~/.aws",
    "agy-mcp-bridge",
    "secret.key",
    "cert.pem",
];

const BLOCKED_REMOTE_TOKENS: [&str; 7] =
    ["sudo", "su", "shutdown", "reboot", "poweroff", "mkfs", "dd"];

/// Validates an SSH host alias against `ssh_allowed_hosts`.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if the alias format is invalid or not allowlisted.
pub fn validate_ssh_host<'a>(
    raw_host: &'a str,
    allowed_hosts: &[String],
) -> Result<&'a str, DomainError> {
    let host = raw_host.trim();
    if host.is_empty()
        || host.len() > 80
        || host.starts_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(DomainError::InvalidParam(
            "Invalid SSH host alias format".to_string(),
        ));
    }

    if allowed_hosts.is_empty() {
        return Err(DomainError::InvalidParam(
            "SSH execution is disabled (no ssh_allowed_hosts configured)".to_string(),
        ));
    }
    if !allowed_hosts.iter().any(|h| h == host) {
        return Err(DomainError::InvalidParam(format!(
            "SSH host '{host}' is not in ssh_allowed_hosts (allowed: {})",
            allowed_hosts.join(", ")
        )));
    }
    Ok(host)
}

/// Validates a remote SSH execution request against the configured `ssh_allowed_hosts`
/// allowlist and destructive command guard.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if the host is not allowlisted, invalid,
/// or the remote command matches a blocked destructive/credential rule.
pub fn validate_ssh_exec<'a>(
    raw_host: &'a str,
    raw_command: &'a str,
    allowed_hosts: &[String],
) -> Result<(&'a str, &'a str), DomainError> {
    let host = validate_ssh_host(raw_host, allowed_hosts)?;
    let command = validate_remote_command(raw_command)?;
    Ok((host, command))
}

/// Validates a remote SSH command string without host checks.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if empty, oversized, or matching blocked tokens.
pub fn validate_remote_command(raw_command: &str) -> Result<&str, DomainError> {
    let command = raw_command.trim();
    if command.is_empty() {
        return Err(DomainError::InvalidParam(
            "'command' must be a non-empty string".to_string(),
        ));
    }
    if command.len() > MAX_SSH_COMMAND_BYTES {
        return Err(DomainError::InvalidParam(format!(
            "'command' exceeds maximum length of {MAX_SSH_COMMAND_BYTES} bytes"
        )));
    }
    if command.contains('\0') {
        return Err(DomainError::InvalidParam(
            "'command' must not contain NUL bytes".to_string(),
        ));
    }

    let normalized = collapse_ascii_whitespace(command).to_ascii_lowercase();
    for pattern in BLOCKED_REMOTE_SUBSTRINGS {
        if normalized.contains(pattern) {
            return Err(DomainError::InvalidParam(format!(
                "Remote command blocked by security policy (matches '{pattern}')"
            )));
        }
    }
    for segment in normalized.split([';', '|', '&', '\n']) {
        let first_tok = segment.split_whitespace().next().unwrap_or("");
        let bin_name = first_tok.rsplit('/').next().unwrap_or(first_tok);
        if BLOCKED_REMOTE_TOKENS.contains(&bin_name) || bin_name.starts_with("mkfs.") {
            return Err(DomainError::InvalidParam(format!(
                "Remote command blocked by security policy (disallowed command '{bin_name}')"
            )));
        }
    }
    Ok(command)
}

/// Validates an optional `(upload_src, upload_dst)` file pair for `agy_ssh_exec` `scp` staging.
///
/// Enforces:
/// - Both `upload_src` and `upload_dst` must be supplied together.
/// - `upload_src` must be a regular non-symlink file inside `allowed_root` with zero protected
///   path segments or protected key/database extensions.
/// - `upload_dst` must be a clean absolute path under `/tmp/` or `/home/` containing only
///   `[A-Za-z0-9._/-]`, no `..`, and zero protected credential/config segments.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if either path fails validation.
pub fn validate_ssh_upload_pair(
    raw_src: Option<&str>,
    raw_dst: Option<&str>,
    default_workdir: &Path,
    allowed_root: &Path,
) -> Result<Option<(PathBuf, String)>, DomainError> {
    let src_opt = raw_src.map(str::trim).filter(|s| !s.is_empty());
    let dst_opt = raw_dst.map(str::trim).filter(|s| !s.is_empty());

    let (src_raw, dst_raw) = match (src_opt, dst_opt) {
        (None, None) => return Ok(None),
        (Some(_), None) | (None, Some(_)) => {
            return Err(DomainError::InvalidParam(
                "'upload_src' and 'upload_dst' must both be provided together".to_string(),
            ));
        }
        (Some(s), Some(d)) => (s, d),
    };

    if src_raw.contains('\0') || dst_raw.contains('\0') {
        return Err(DomainError::InvalidParam(
            "Upload paths must not contain NUL bytes".to_string(),
        ));
    }

    let src_path = Path::new(src_raw);
    if src_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(DomainError::InvalidParam(format!(
            "upload_src '{src_raw}' must not contain '..'"
        )));
    }
    let candidate = if src_path.is_absolute() {
        src_path.to_path_buf()
    } else {
        default_workdir.join(src_path)
    };
    validate_non_secret_components(src_raw, &candidate)?;

    if fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(DomainError::InvalidParam(format!(
            "upload_src '{src_raw}' must not be a symlink"
        )));
    }
    let canon_root = fs::canonicalize(allowed_root).unwrap_or_else(|_| allowed_root.to_path_buf());
    let canon_src = fs::canonicalize(&candidate).map_err(|e| {
        DomainError::InvalidParam(format!("upload_src '{src_raw}' does not exist: {e}"))
    })?;
    if !canon_src.starts_with(&canon_root) || !canon_src.is_file() {
        return Err(DomainError::InvalidParam(format!(
            "upload_src '{src_raw}' must be a regular file inside ALLOWED_ROOT"
        )));
    }
    validate_non_secret_components(src_raw, &canon_src)?;

    if dst_raw.len() > 512
        || (!dst_raw.starts_with("/tmp/") && !dst_raw.starts_with("/home/"))
        || !dst_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(DomainError::InvalidParam(
            "upload_dst must be a clean absolute path under /tmp/ or /home/ ([A-Za-z0-9._/-])"
                .to_string(),
        ));
    }
    let dst_path = Path::new(dst_raw);
    if dst_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(DomainError::InvalidParam(
            "upload_dst must not contain '..'".to_string(),
        ));
    }
    validate_non_secret_components(dst_raw, dst_path)?;

    Ok(Some((canon_src, dst_raw.to_string())))
}

fn validate_non_secret_components(raw: &str, path: &Path) -> Result<(), DomainError> {
    for comp in path.components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if is_protected_path_segment(&s, false) {
                return Err(DomainError::InvalidParam(format!(
                    "Upload path '{raw}' targets protected segment '{s}'"
                )));
            }
        }
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        if is_protected_cleanup_extension(ext) {
            return Err(DomainError::InvalidParam(format!(
                "Upload path '{raw}' has protected extension '.{ext}'"
            )));
        }
    }
    Ok(())
}

fn collapse_ascii_whitespace(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_ws = false;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    out
}
