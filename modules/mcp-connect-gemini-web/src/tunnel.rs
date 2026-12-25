//! Infrastructure Adapter: Local Cloudflare Tunnel (`cloudflared`) lifecycle manager.
//!
//! Supports both zero-account Quick Tunnels (`cloudflared tunnel --url http://...`)
//! and Named Tunnels (`cloudflared tunnel run --token <token>`).

use crate::domain::mask_secret_preview;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const MAX_RECENT_LOGS: usize = 30;
const QUICK_TUNNEL_WAIT_SECS: u64 = 15;

/// Tunnel operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    Quick,
    Named,
}

/// Snapshot of the local Cloudflare Tunnel state.
#[derive(Debug, Clone, Serialize)]
pub struct TunnelStatus {
    pub running: bool,
    pub mode: Option<TunnelMode>,
    pub pid: Option<u32>,
    pub cloudflared_bin: String,
    pub cloudflared_available: bool,
    pub local_url: String,
    pub public_url: Option<String>,
    pub gemini_mcp_url: Option<String>,
    pub gemini_mcp_url_masked: Option<String>,
    pub last_error: Option<String>,
    pub recent_logs: Vec<String>,
}

struct TunnelState {
    child: Option<Child>,
    mode: Option<TunnelMode>,
    local_url: String,
    public_url: Option<String>,
    last_error: Option<String>,
    recent_logs: VecDeque<String>,
}

/// Thread-safe manager owning at most one local `cloudflared` child process.
pub struct CloudflareTunnelManager {
    state: Arc<Mutex<TunnelState>>,
}

impl Default for CloudflareTunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CloudflareTunnelManager {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(TunnelState {
                child: None,
                mode: None,
                local_url: String::new(),
                public_url: None,
                last_error: None,
                recent_logs: VecDeque::with_capacity(MAX_RECENT_LOGS),
            })),
        }
    }

    /// Returns the current tunnel status, reaping the child if it exited.
    #[must_use]
    pub fn status(
        &self,
        cloudflared_bin: &str,
        local_url: &str,
        mcp_secret: &str,
        include_raw_secret_url: bool,
    ) -> TunnelStatus {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reap_if_exited(&mut guard);

        let pid = guard.child.as_ref().map(Child::id);
        let running = pid.is_some();
        let active_local = if guard.local_url.is_empty() {
            local_url.to_string()
        } else {
            guard.local_url.clone()
        };
        let public_url = guard.public_url.clone();
        let (gemini_mcp_url, gemini_mcp_url_masked) =
            build_gemini_urls(public_url.as_deref(), mcp_secret, include_raw_secret_url);

        TunnelStatus {
            running,
            mode: if running { guard.mode } else { None },
            pid,
            cloudflared_bin: cloudflared_bin.to_string(),
            cloudflared_available: is_binary_available(cloudflared_bin),
            local_url: active_local,
            public_url,
            gemini_mcp_url,
            gemini_mcp_url_masked,
            last_error: guard.last_error.clone(),
            recent_logs: guard.recent_logs.iter().cloned().collect(),
        }
    }

    /// Starts a local `cloudflared` tunnel targeting `local_url`.
    /// If already running, returns the current status without spawning a duplicate.
    ///
    /// # Errors
    /// Returns an error message if `cloudflared` cannot be spawned.
    pub fn start(
        &self,
        cloudflared_bin: &str,
        local_url: &str,
        tunnel_token: Option<&str>,
        public_hostname: Option<&str>,
        mcp_secret: &str,
    ) -> Result<TunnelStatus, String> {
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            reap_if_exited(&mut guard);
            if guard.child.is_some() {
                drop(guard);
                return Ok(self.status(cloudflared_bin, local_url, mcp_secret, true));
            }
        }

        let trimmed_token = tunnel_token.map(str::trim).filter(|s| !s.is_empty());
        let mode = if trimmed_token.is_some() {
            TunnelMode::Named
        } else {
            TunnelMode::Quick
        };

        let mut cmd = Command::new(cloudflared_bin);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        if let Some(token) = trimmed_token {
            cmd.args(["tunnel", "--no-autoupdate", "run", "--token", token]);
        } else {
            cmd.args(["tunnel", "--no-autoupdate"]);
            #[cfg(unix)]
            cmd.args(["--config", "/dev/null"]);
            cmd.args(["--url", local_url]);
        }

        let mut child = cmd.spawn().map_err(|e| {
            let msg = if e.kind() == std::io::ErrorKind::NotFound {
                format!("cloudflared binary not found at '{cloudflared_bin}'. Install cloudflared or set AGY_CLOUDFLARED_BIN.")
            } else {
                format!("Failed to start cloudflared: {e}")
            };
            if let Ok(mut guard) = self.state.lock() {
                guard.last_error = Some(msg.clone());
            }
            msg
        })?;

        let stderr_pipe = child.stderr.take();
        let stdout_pipe = child.stdout.take();
        let initial_public = public_hostname
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_https_hostname);

        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.child = Some(child);
            guard.mode = Some(mode);
            guard.local_url = local_url.to_string();
            guard.public_url = initial_public;
            guard.last_error = None;
            guard.recent_logs.clear();
        }

        if let Some(pipe) = stderr_pipe {
            let state_clone = Arc::clone(&self.state);
            thread::spawn(move || consume_cloudflared_stream(pipe, &state_clone));
        }
        if let Some(pipe) = stdout_pipe {
            let state_clone = Arc::clone(&self.state);
            thread::spawn(move || consume_cloudflared_stream(pipe, &state_clone));
        }

        if mode == TunnelMode::Quick {
            let deadline = Instant::now() + Duration::from_secs(QUICK_TUNNEL_WAIT_SECS);
            while Instant::now() < deadline {
                {
                    let mut guard = self
                        .state
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    reap_if_exited(&mut guard);
                    if guard.public_url.is_some() || guard.child.is_none() {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(150));
            }
        }

        Ok(self.status(cloudflared_bin, local_url, mcp_secret, true))
    }

    /// Stops the active `cloudflared` process if running.
    #[must_use]
    pub fn stop(&self, cloudflared_bin: &str, local_url: &str, mcp_secret: &str) -> TunnelStatus {
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(mut child) = guard.child.take() {
                if let Err(e) = child.kill() {
                    eprintln!("[agy-mcp-bridge] cloudflared kill error: {e}");
                }
                if let Err(e) = child.wait() {
                    eprintln!("[agy-mcp-bridge] cloudflared wait error: {e}");
                }
            }
            guard.mode = None;
            guard.public_url = None;
        }
        self.status(cloudflared_bin, local_url, mcp_secret, false)
    }
}

impl Drop for CloudflareTunnelManager {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            if let Some(mut child) = guard.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

fn consume_cloudflared_stream<R: std::io::Read>(reader: R, state: &Arc<Mutex<TunnelState>>) {
    let buf = BufReader::new(reader);
    for line in buf.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let found_url = extract_trycloudflare_url(trimmed);
        if let Ok(mut guard) = state.lock() {
            if let Some(url) = found_url {
                guard.public_url = Some(url);
            }
            if guard.recent_logs.len() >= MAX_RECENT_LOGS {
                guard.recent_logs.pop_front();
            }
            guard.recent_logs.push_back(redact_tunnel_log_line(trimmed));
        }
    }
}

fn reap_if_exited(state: &mut TunnelState) {
    let exited_status = if let Some(child) = state.child.as_mut() {
        match child.try_wait() {
            Ok(Some(status)) => Some(status.code().unwrap_or(-1)),
            Ok(None) | Err(_) => None,
        }
    } else {
        None
    };

    if let Some(code) = exited_status {
        state.child = None;
        state.mode = None;
        state.public_url = None;
        if code != 0 {
            state.last_error = Some(format!("cloudflared exited with status {code}"));
        }
    }
}

/// Extracts a valid `https://<subdomain>.trycloudflare.com` URL from a `cloudflared` log line.
#[must_use]
pub fn extract_trycloudflare_url(line: &str) -> Option<String> {
    let start = line.find("https://")?;
    let rest = &line[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '|' | '"' | '\'' | ')' | ']'))
        .unwrap_or(rest.len());
    let candidate = rest[..end].trim_end_matches('/');
    let host = candidate.strip_prefix("https://")?;
    let subdomain = host.strip_suffix(".trycloudflare.com")?;
    if !subdomain.is_empty()
        && subdomain.len() <= 80
        && subdomain
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        Some(candidate.to_string())
    } else {
        None
    }
}

/// Normalizes a user-supplied hostname (`mcp.example.com` or `https://mcp.example.com/`).
#[must_use]
pub fn normalize_https_hostname(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    }
}

fn build_gemini_urls(
    public_url: Option<&str>,
    mcp_secret: &str,
    include_raw_secret_url: bool,
) -> (Option<String>, Option<String>) {
    let Some(base) = public_url.filter(|s| !s.is_empty()) else {
        return (None, None);
    };
    let clean_base = base.trim_end_matches('/');
    let masked = format!("{clean_base}/mcp/{}", mask_secret_preview(mcp_secret));
    let raw = if include_raw_secret_url && !mcp_secret.is_empty() {
        Some(format!("{clean_base}/mcp/{mcp_secret}"))
    } else {
        None
    };
    (raw, Some(masked))
}

fn redact_tunnel_log_line(line: &str) -> String {
    if line.contains("--token") {
        "[cloudflared token redacted]".to_string()
    } else {
        line.to_string()
    }
}

fn is_binary_available(bin: &str) -> bool {
    let p = Path::new(bin);
    if p.components().count() > 1 {
        return p.is_file();
    }
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(bin).is_file()))
}
