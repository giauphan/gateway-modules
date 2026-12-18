//! Infrastructure Adapter: Secret key lifecycle (`0600` file persistence) and config loading.

use crate::domain::{
    BridgeConfig, DEFAULT_CLOUDFLARED_BIN, DEFAULT_HOST, DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_MAX_TIMEOUT_SEC, DEFAULT_PORT, DEFAULT_TIMEOUT_SEC,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// Loads `AGY_MCP_SECRET` from env, config override, or `AGY_MCP_KEY_FILE`
/// (default `~/.config/agy-mcp-bridge/secret.key`), generating a 43-char URL-safe
/// token with `0600` permissions if none exists.
///
/// # Errors
/// Returns an error string if the key file cannot be created or random bytes cannot be read.
pub fn load_or_create_secret(config_override: Option<&str>) -> Result<String, String> {
    if let Ok(env_secret) = std::env::var("AGY_MCP_SECRET") {
        let trimmed = env_secret.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    if let Some(cfg_secret) = config_override.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(cfg_secret.to_string());
    }

    let key_path = resolve_key_file_path();
    if key_path.exists() {
        if let Ok(contents) = fs::read_to_string(&key_path) {
            let trimmed = contents.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }

    let generated = generate_urlsafe_token_32()?;
    write_secret_file(&key_path, &generated)?;
    Ok(generated)
}

/// Generates a 32-byte cryptographically random URL-safe base64 token (43 chars).
///
/// # Errors
/// Returns an error if OS CSPRNG fails.
pub fn generate_urlsafe_token_32() -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 32];
    rng.fill(&mut bytes)
        .map_err(|_| "SystemRandom failed to generate secret key".to_string())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn write_secret_file(key_path: &Path, secret: &str) -> Result<(), String> {
    if let Some(parent) = key_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create secret key dir {}: {e}", parent.display()))?;
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts
        .open(key_path)
        .map_err(|e| format!("Failed to open secret key file {}: {e}", key_path.display()))?;
    file.write_all(secret.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| {
            format!(
                "Failed to write secret key file {}: {e}",
                key_path.display()
            )
        })
}

fn resolve_key_file_path() -> PathBuf {
    if let Ok(path) = std::env::var("AGY_MCP_KEY_FILE") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    home_dir()
        .join(".config")
        .join("agy-mcp-bridge")
        .join("secret.key")
}

/// Resolves the user's home directory with a safe fallback to `/tmp`.
#[must_use]
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
}

/// Locates `agy` in `AGY_BIN`, `PATH`, or `~/.local/bin/agy`.
#[must_use]
pub fn resolve_agy_bin() -> String {
    if let Ok(bin) = std::env::var("AGY_BIN") {
        let trimmed = bin.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(found) = find_in_path("agy") {
        return found;
    }
    home_dir()
        .join(".local")
        .join("bin")
        .join("agy")
        .display()
        .to_string()
}

fn find_in_path(binary_name: &str) -> Option<String> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary_name);
        if candidate.is_file() {
            return Some(candidate.display().to_string());
        }
    }
    None
}

/// Locates `cloudflared` in `AGY_CLOUDFLARED_BIN`, `PATH`, or `/usr/local/bin/cloudflared`.
#[must_use]
pub fn resolve_cloudflared_bin() -> String {
    if let Some(bin) = env_non_empty("AGY_CLOUDFLARED_BIN") {
        return bin;
    }
    if let Some(found) = find_in_path(DEFAULT_CLOUDFLARED_BIN) {
        return found;
    }
    let usr_local = Path::new("/usr/local/bin/cloudflared");
    if usr_local.is_file() {
        return usr_local.display().to_string();
    }
    DEFAULT_CLOUDFLARED_BIN.to_string()
}

/// Loads [`BridgeConfig`] from `config.json` (if present in `base_dir`) overlaid with environment variables.
#[must_use]
pub fn load_bridge_config(base_dir: &Path) -> BridgeConfig {
    let file_cfg = load_config_file(base_dir);
    let home = home_dir();

    let host = env_non_empty("AGY_MCP_HOST")
        .or_else(|| file_cfg.as_ref().map(|c| c.host.clone()))
        .unwrap_or_else(|| DEFAULT_HOST.to_string());

    let port = env_non_empty("AGY_MCP_PORT")
        .and_then(|s| s.parse::<u16>().ok())
        .or_else(|| file_cfg.as_ref().map(|c| c.port))
        .unwrap_or(DEFAULT_PORT);

    let agy_bin = env_non_empty("AGY_BIN")
        .or_else(|| {
            file_cfg
                .as_ref()
                .map(|c| c.agy_bin.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(resolve_agy_bin);

    let raw_allowed = env_non_empty("AGY_ALLOWED_ROOT")
        .map(PathBuf::from)
        .or_else(|| file_cfg.as_ref().map(|c| c.allowed_root.clone()))
        .unwrap_or(home);
    let allowed_root = fs::canonicalize(&raw_allowed).unwrap_or(raw_allowed);

    let raw_workdir = env_non_empty("AGY_DEFAULT_WORKDIR")
        .map(PathBuf::from)
        .or_else(|| file_cfg.as_ref().map(|c| c.default_workdir.clone()))
        .unwrap_or_else(|| allowed_root.join("gateway-modules"));

    let default_workdir = match fs::canonicalize(&raw_workdir) {
        Ok(canon) if canon.is_dir() && canon.starts_with(&allowed_root) => canon,
        _ => allowed_root.clone(),
    };

    let max_output_chars = env_non_empty("AGY_MAX_OUTPUT_CHARS")
        .and_then(|s| s.parse::<usize>().ok())
        .or_else(|| file_cfg.as_ref().map(|c| c.max_output_chars))
        .unwrap_or(DEFAULT_MAX_OUTPUT_CHARS);

    let default_timeout_sec = env_non_empty("AGY_TIMEOUT_SEC")
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| file_cfg.as_ref().map(|c| c.default_timeout_sec))
        .unwrap_or(DEFAULT_TIMEOUT_SEC);

    let max_timeout_sec = env_non_empty("AGY_MAX_TIMEOUT_SEC")
        .and_then(|s| s.parse::<u64>().ok())
        .or_else(|| file_cfg.as_ref().map(|c| c.max_timeout_sec))
        .unwrap_or(DEFAULT_MAX_TIMEOUT_SEC);

    let allow_skip_permissions = env_non_empty("AGY_ALLOW_SKIP_PERMISSIONS")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .or_else(|| file_cfg.as_ref().map(|c| c.allow_skip_permissions))
        .unwrap_or(false);

    let cloudflared_bin = env_non_empty("AGY_CLOUDFLARED_BIN")
        .or_else(|| {
            file_cfg
                .as_ref()
                .map(|c| c.cloudflared_bin.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(resolve_cloudflared_bin);

    let cloudflare_tunnel_token = env_non_empty("AGY_CF_TUNNEL_TOKEN").or_else(|| {
        file_cfg
            .as_ref()
            .and_then(|c| c.cloudflare_tunnel_token.clone())
    });

    let cloudflare_public_hostname = env_non_empty("AGY_CF_PUBLIC_HOSTNAME").or_else(|| {
        file_cfg
            .as_ref()
            .and_then(|c| c.cloudflare_public_hostname.clone())
    });

    let cloudflare_auto_start = env_non_empty("AGY_CLOUDFLARE_ENABLED")
        .map(|s| s == "1" || s.eq_ignore_ascii_case("true"))
        .or_else(|| file_cfg.as_ref().map(|c| c.cloudflare_auto_start))
        .unwrap_or(false);

    let ssh_allowed_hosts = merge_ssh_allowed_hosts(
        env_non_empty("AGY_SSH_ALLOWED_HOSTS").as_deref(),
        file_cfg
            .as_ref()
            .map_or(&[], |c| c.ssh_allowed_hosts.as_slice()),
    );

    let mcp_secret = file_cfg.and_then(|c| c.mcp_secret);

    BridgeConfig {
        host,
        port,
        agy_bin,
        allowed_root,
        default_workdir,
        max_output_chars,
        default_timeout_sec,
        max_timeout_sec,
        allow_skip_permissions,
        mcp_secret,
        cloudflared_bin,
        cloudflare_tunnel_token,
        cloudflare_public_hostname,
        cloudflare_auto_start,
        ssh_allowed_hosts,
    }
}

fn merge_ssh_allowed_hosts(env_csv: Option<&str>, file_hosts: &[String]) -> Vec<String> {
    let mut merged: Vec<String> = Vec::new();
    if let Some(raw) = env_csv {
        for item in raw.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() && !merged.iter().any(|h| h == trimmed) {
                merged.push(trimmed.to_string());
            }
        }
    }
    for item in file_hosts {
        let trimmed = item.trim();
        if !trimmed.is_empty() && !merged.iter().any(|h| h == trimmed) {
            merged.push(trimmed.to_string());
        }
    }
    merged
}

/// Persists `config.json` inside `base_dir` with `0600` permissions.
///
/// # Errors
/// Returns an error string if serialization or writing fails.
pub fn save_config_file(base_dir: &Path, cfg: &BridgeConfig) -> Result<(), String> {
    let path = base_dir.join("config.json");
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Failed to serialize config: {e}"))?;

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);

    let mut file = opts
        .open(&path)
        .map_err(|e| format!("Failed to write {}: {e}", path.display()))?;
    file.write_all(json.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| format!("Failed to write {}: {e}", path.display()))
}

fn load_config_file(base_dir: &Path) -> Option<BridgeConfig> {
    let path = base_dir.join("config.json");
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}
