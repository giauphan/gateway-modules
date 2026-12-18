//! Domain Layer: Pure entities, newtypes, validation rules, constant-time auth,
//! output truncation, secret redaction, and MCP Streamable HTTP schemas.

use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const MODULE_ID: &str = "mcp-connect-gemini-web";
pub const SERVICE_NAME: &str = "agy-vps-bridge";
pub const MOUNT_PREFIX: &str = "/custom/mcp-connect-gemini-web";
pub const GATEWAY_MOUNT_PREFIX: &str = "/api/modules/mcp-connect-gemini-web";

pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-06-18";

pub const DEFAULT_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 8788;
pub const DEFAULT_MAX_OUTPUT_CHARS: usize = 24_000;
pub const DEFAULT_TIMEOUT_SEC: u64 = 240;
pub const MIN_TIMEOUT_SEC: u64 = 15;
pub const DEFAULT_MAX_TIMEOUT_SEC: u64 = 600;
pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_TOP_DIRS: usize = 30;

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

pub const SERVER_INSTRUCTIONS: &str =
    "Controls Antigravity CLI (agy) workspaces on server-vps-compute and allowlisted SSH peers. \
Use agy_server_status to check server health and git state, agy_ask_readonly \
for read-only code inspection or planning, agy_write_files to write codebase \
files directly into an allowed workspace, agy_run_command to execute allowlisted \
local dev/git/gh commands, agy_ssh_exec to upload non-secret release artifacts \
and run commands on configured SSH hosts (such as sandbox-video or server-game), \
agy_cleanup to safely remove temp/release files, prune worktrees, run cargo clean, \
atomically swap binaries, or live-reload config.json, and agy_run_task for full \
autonomous agentic tasks.";

#[derive(Debug, Error)]
pub enum DomainError {
    #[error("Invalid parameter: {0}")]
    InvalidParam(String),
    #[error("Unknown tool: {0}")]
    UnknownTool(String),
    #[error("Execution error: {0}")]
    Execution(String),
}

/// Validated slug for `conversation_id` and `model` (`^[A-Za-z0-9._:-]{1,80}$`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeSlug(String);

impl SafeSlug {
    /// Parses and validates a slug string.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidParam`] if empty, longer than 80 ASCII chars,
    /// or contains characters outside `[A-Za-z0-9._:-]`.
    pub fn parse(raw: &str, field_name: &str) -> Result<Self, DomainError> {
        let trimmed = raw.trim();
        let len = trimmed.len();
        if len == 0
            || len > 80
            || !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        {
            return Err(DomainError::InvalidParam(format!(
                "Invalid {field_name} format"
            )));
        }
        Ok(Self(trimmed.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Validated reasoning effort level accepted by `agy --effort`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningEffort {
    Low,
    Medium,
    High,
    XHigh,
    Max,
}

impl ReasoningEffort {
    /// Parses a case-insensitive effort level.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidParam`] if the value is not a recognized effort.
    pub fn parse(raw: &str) -> Result<Self, DomainError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            "xhigh" => Ok(Self::XHigh),
            "max" => Ok(Self::Max),
            other => Err(DomainError::InvalidParam(format!(
                "Invalid effort '{other}'"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
            Self::Max => "max",
        }
    }
}

pub const DEFAULT_CLOUDFLARED_BIN: &str = "cloudflared";

/// Runtime configuration for the MCP bridge (loaded from env / `config.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeConfig {
    pub host: String,
    pub port: u16,
    pub agy_bin: String,
    pub allowed_root: PathBuf,
    pub default_workdir: PathBuf,
    pub max_output_chars: usize,
    pub default_timeout_sec: u64,
    pub max_timeout_sec: u64,
    pub allow_skip_permissions: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_secret: Option<String>,
    #[serde(default = "default_cloudflared_bin")]
    pub cloudflared_bin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_tunnel_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloudflare_public_hostname: Option<String>,
    #[serde(default)]
    pub cloudflare_auto_start: bool,
    #[serde(default)]
    pub ssh_allowed_hosts: Vec<String>,
}

fn default_cloudflared_bin() -> String {
    DEFAULT_CLOUDFLARED_BIN.to_string()
}

impl BridgeConfig {
    /// Clamps a requested timeout into `[MIN_TIMEOUT_SEC, self.max_timeout_sec]`.
    #[must_use]
    pub fn clamp_timeout(&self, requested: Option<u64>) -> u64 {
        let max_t = self.max_timeout_sec.max(MIN_TIMEOUT_SEC);
        let raw = requested.unwrap_or(self.default_timeout_sec);
        raw.clamp(MIN_TIMEOUT_SEC, max_t)
    }

    /// Resolves and canonicalizes a requested workspace directory, enforcing
    /// that the resolved path stays strictly within `self.allowed_root`.
    ///
    /// # Errors
    /// Returns [`DomainError::InvalidParam`] if the directory does not exist,
    /// is not a directory, or escapes `allowed_root`.
    pub fn resolve_workdir(&self, raw_workdir: Option<&str>) -> Result<PathBuf, DomainError> {
        let canonical_root =
            std::fs::canonicalize(&self.allowed_root).unwrap_or_else(|_| self.allowed_root.clone());

        let candidate = match raw_workdir.map(str::trim).filter(|s| !s.is_empty()) {
            None => self.default_workdir.clone(),
            Some(raw) => {
                let p = Path::new(raw);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    canonical_root.join(p)
                }
            }
        };

        let target = std::fs::canonicalize(&candidate).map_err(|_| {
            DomainError::InvalidParam(format!(
                "workdir '{}' does not exist or is not accessible",
                candidate.display()
            ))
        })?;

        if !target.starts_with(&canonical_root) {
            return Err(DomainError::InvalidParam(format!(
                "workdir '{}' is outside ALLOWED_ROOT ({})",
                raw_workdir.unwrap_or_default(),
                canonical_root.display()
            )));
        }

        if !target.is_dir() {
            return Err(DomainError::InvalidParam(format!(
                "workdir '{}' does not exist or is not a directory",
                target.display()
            )));
        }

        Ok(target)
    }

    /// Returns a redacted copy safe for HTTP JSON responses (never exposes secrets).
    #[must_use]
    pub fn redacted_json(&self, secret_configured: bool, secret_preview: &str) -> Value {
        let cf_token_configured = self
            .cloudflare_tunnel_token
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        json!({
            "host": self.host,
            "port": self.port,
            "agy_bin": self.agy_bin,
            "allowed_root": self.allowed_root.display().to_string(),
            "default_workdir": self.default_workdir.display().to_string(),
            "max_output_chars": self.max_output_chars,
            "default_timeout_sec": self.default_timeout_sec,
            "max_timeout_sec": self.max_timeout_sec,
            "allow_skip_permissions": self.allow_skip_permissions,
            "secret_configured": secret_configured,
            "secret_preview": secret_preview,
            "cloudflared_bin": self.cloudflared_bin,
            "cloudflare_tunnel_token_configured": cf_token_configured,
            "cloudflare_public_hostname": self.cloudflare_public_hostname,
            "cloudflare_auto_start": self.cloudflare_auto_start,
            "ssh_allowed_hosts": self.ssh_allowed_hosts,
        })
    }

    /// Returns the local HTTP origin URL (`http://<host>:<port>`).
    #[must_use]
    pub fn local_http_url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }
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

/// Returns the canonical MCP `tools/list` schema.
#[must_use]
pub fn tools_schema(
    default_timeout_sec: u64,
    max_timeout_sec: u64,
    ssh_allowed_hosts: &[String],
) -> Value {
    json!([
        server_status_tool_schema(),
        ask_readonly_tool_schema(default_timeout_sec, max_timeout_sec),
        run_task_tool_schema(default_timeout_sec, max_timeout_sec),
        cloudflare_tunnel_tool_schema(),
        write_files_tool_schema(),
        run_command_tool_schema(max_timeout_sec),
        ssh_exec_tool_schema(ssh_allowed_hosts),
        cleanup_tool_schema()
    ])
}

fn cleanup_tool_schema() -> Value {
    json!({
        "name": "agy_cleanup",
        "description": "Safely cleans up temporary/release files inside ALLOWED_ROOT or /tmp, prunes stale git worktrees, runs cargo clean, atomically installs compiled binaries without 'Text file busy' (ETXTBSY), and live-reloads config.json in-memory (or triggers a supervised daemon restart when AGY_SUPERVISED_DAEMON=1). Hard-blocks git repo roots and protected credential paths.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workdir": {
                    "type": "string",
                    "description": "Optional workspace path inside ALLOWED_ROOT (default: default_workdir)."
                },
                "dry_run": {
                    "type": "boolean",
                    "description": "If true, previews all cleanup actions and bytes freed without modifying disk or reloading."
                },
                "remove_paths": {
                    "type": "array",
                    "description": "Specific files or temp directories to remove inside ALLOWED_ROOT or /tmp (max 50; blocks repo roots and protected paths).",
                    "items": { "type": "string" }
                },
                "clean_tmp_artifacts": {
                    "type": "boolean",
                    "description": "If true, removes safe known temp entries under /tmp (wt-*, test_*, muse_smoke_*, release_notes_*)."
                },
                "prune_worktrees": {
                    "type": "boolean",
                    "description": "If true, runs 'git worktree prune -v' in workdir."
                },
                "cargo_clean": {
                    "type": "boolean",
                    "description": "If true, runs 'cargo clean' in workdir when Cargo.toml exists."
                },
                "atomic_install_binary": {
                    "type": "object",
                    "description": "Atomically copies src -> staged file -> rename(dst) to avoid ETXTBSY ('Text file busy').",
                    "properties": {
                        "src": { "type": "string", "description": "Source binary path inside ALLOWED_ROOT." },
                        "dst": { "type": "string", "description": "Destination binary path inside ALLOWED_ROOT." }
                    },
                    "required": ["src", "dst"],
                    "additionalProperties": false
                },
                "reload_bridge": {
                    "type": "boolean",
                    "description": "If true (and dry_run=false), reloads config.json (including ssh_allowed_hosts) in-memory immediately; schedules process exit only when AGY_SUPERVISED_DAEMON=1."
                }
            },
            "additionalProperties": false
        },
        "annotations": {
            "title": "Cleanup Workspace Artifacts & Reload Bridge Config",
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": true,
            "openWorldHint": false
        }
    })
}

fn ssh_exec_tool_schema(ssh_allowed_hosts: &[String]) -> Value {
    let hosts_hint = if ssh_allowed_hosts.is_empty() {
        "none configured".to_string()
    } else {
        ssh_allowed_hosts.join(", ")
    };
    json!({
        "name": "agy_ssh_exec",
        "description": format!("Optionally uploads a verified non-secret workspace artifact via scp and/or executes a command over non-interactive SSH (BatchMode=yes) on an allowlisted remote host alias configured in ~/.ssh/config (allowed hosts: {hosts_hint}). Blocks destructive commands (sudo, rm -rf /, force-push) and credential paths."),
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": format!("Allowlisted SSH host alias (configured: {hosts_hint}).")
                },
                "command": {
                    "type": "string",
                    "description": "Remote shell command or deploy script to execute on the target host (optional when upload_src and upload_dst are provided)."
                },
                "upload_src": {
                    "type": "string",
                    "description": "Optional local non-secret file inside ALLOWED_ROOT to upload via scp before running command."
                },
                "upload_dst": {
                    "type": "string",
                    "description": "Optional remote destination path under /tmp/ or /home/ when upload_src is specified."
                },
                "timeout_sec": {
                    "type": "integer",
                    "minimum": 5,
                    "maximum": 300,
                    "description": "Timeout in seconds (default 120, max 300)."
                }
            },
            "required": ["host"],
            "additionalProperties": false
        },
        "annotations": {
            "title": "Upload Artifact & Run Command on Allowlisted SSH Host",
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": false,
            "openWorldHint": true
        }
    })
}

fn run_command_tool_schema(max_timeout_sec: u64) -> Value {
    let clamped_max = max_timeout_sec.min(180);
    json!({
        "name": "agy_run_command",
        "description": "Executes a single allowlist-approved dev command directly (no shell, no chaining/pipes) inside an allowed VPS workspace with enforced timeout (max 180s). Allowed binaries: cargo (except publish/login), rustc, rustup, rustfmt, git (status/diff/log/show/branch/rev-parse/ls-files/check-ignore/fetch/pull/non-force push/add/commit/switch/branch checkout/worktree/tag without -d), pytest, python3 (-m pytest/unittest/py_compile), npm, pnpm, yarn, go, gh (run/issue view|list, pr view|list|checks|create|merge|edit|comment without --admin, and release view|list|create|edit without delete), rg, fd, jq, ls, pwd, wc, stat, head, tail, cat, find, grep, file, sha256sum, echo, mkdir.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Single allowlisted command without shell operators (e.g. 'cargo test --locked' or 'git status -sb')."
                },
                "workdir": {
                    "type": "string",
                    "description": "Optional workspace path inside ALLOWED_ROOT (default: default_workdir)."
                },
                "timeout_sec": {
                    "type": "integer",
                    "minimum": 5,
                    "maximum": clamped_max,
                    "description": "Timeout in seconds (default 60, max 180)."
                }
            },
            "required": ["command"],
            "additionalProperties": false
        },
        "annotations": {
            "title": "Run Restricted Dev Command on VPS",
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": false
        }
    })
}

fn write_files_tool_schema() -> Value {
    json!({
        "name": "agy_write_files",
        "description": "Writes one or more files (up to 100 per call, UTF-8 text or base64) directly into a workspace inside ALLOWED_ROOT, creating subdirectories automatically. Ideal for pushing a generated codebase folder from Gemini Web before building/testing with agy_run_task.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workdir": {
                    "type": "string",
                    "description": "Optional target workspace directory inside ALLOWED_ROOT (default: default_workdir)."
                },
                "create_workdir": {
                    "type": "boolean",
                    "description": "If true, creates the target workdir inside ALLOWED_ROOT if it does not exist yet."
                },
                "dry_run": {
                    "type": "boolean",
                    "description": "If true, validates all paths and returns a preview without writing to disk."
                },
                "files": {
                    "type": "array",
                    "description": "List of files to write relative to workdir (max 100 files).",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": {
                                "type": "string",
                                "description": "Relative file path inside workdir (e.g. 'src/main.rs')."
                            },
                            "content": {
                                "type": "string",
                                "description": "UTF-8 file content (or base64 string when encoding='base64')."
                            },
                            "encoding": {
                                "type": "string",
                                "enum": ["utf8", "base64"],
                                "description": "Content encoding (default: utf8)."
                            },
                            "executable": {
                                "type": "boolean",
                                "description": "If true, sets owner-only executable permission (0700) on Unix."
                            }
                        },
                        "required": ["path", "content"],
                        "additionalProperties": false
                    }
                }
            },
            "required": ["files"],
            "additionalProperties": false
        },
        "annotations": {
            "title": "Write Files / Apply Folder to VPS Workspace",
            "readOnlyHint": false,
            "destructiveHint": true,
            "idempotentHint": true,
            "openWorldHint": false
        }
    })
}

fn cloudflare_tunnel_tool_schema() -> Value {
    json!({
        "name": "agy_cloudflare_tunnel",
        "description": "Manages the local Cloudflare Tunnel (cloudflared) exposing this MCP bridge over HTTPS for Gemini Web Connected Apps.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "start", "stop"],
                    "description": "Tunnel lifecycle action (default: status)."
                },
                "tunnel_token": {
                    "type": "string",
                    "description": "Optional Cloudflare Named Tunnel token (omit for zero-account Quick Tunnel)."
                },
                "public_hostname": {
                    "type": "string",
                    "description": "Optional custom HTTPS hostname for Named Tunnel display."
                }
            },
            "additionalProperties": false
        },
        "annotations": {
            "title": "Manage Local Cloudflare Tunnel",
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": true
        }
    })
}

fn server_status_tool_schema() -> Value {
    json!({
        "name": "agy_server_status",
        "description": "Checks Antigravity CLI version, remote-control daemon state, available project folders under the allowed root, and git status of a target workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "workdir": {
                    "type": "string",
                    "description": "Optional workspace directory name or path inside the allowed root (for example 'gateway-modules')."
                }
            },
            "additionalProperties": false
        },
        "annotations": {
            "title": "Check VPS & Antigravity Status",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }
    })
}

fn ask_readonly_tool_schema(default_timeout_sec: u64, max_timeout_sec: u64) -> Value {
    agy_prompt_tool_schema(
        "agy_ask_readonly",
        "Runs Antigravity CLI (agy -p) in read-only 'plan' mode to analyze code, review diffs, debug logs, or design implementation plans without modifying files.",
        "Question or analysis instruction for agy.",
        "Optional conversation_id from an earlier turn to resume context.",
        "Optional agy model slug (e.g. 'gemini-4-neon-high').",
        "Ask Antigravity (Read-Only Plan Mode)",
        true,
        default_timeout_sec,
        max_timeout_sec,
    )
}

fn run_task_tool_schema(default_timeout_sec: u64, max_timeout_sec: u64) -> Value {
    agy_prompt_tool_schema(
        "agy_run_task",
        "Executes an agentic coding or shell task via `agy -p` inside a workspace on server-vps-compute. Returns the agent response and `conversation_id` for follow-ups.",
        "Actionable task instruction for Antigravity CLI.",
        "Optional conversation_id from a prior agy tool call to continue.",
        "Optional agy model slug.",
        "Run Antigravity Task on VPS",
        false,
        default_timeout_sec,
        max_timeout_sec,
    )
}

#[allow(clippy::too_many_arguments)]
fn agy_prompt_tool_schema(
    name: &str,
    description: &str,
    prompt_desc: &str,
    conv_desc: &str,
    model_desc: &str,
    title: &str,
    readonly: bool,
    default_timeout_sec: u64,
    max_timeout_sec: u64,
) -> Value {
    let mut props = serde_json::Map::with_capacity(7);
    props.insert(
        "prompt".to_string(),
        json!({ "type": "string", "description": prompt_desc }),
    );
    props.insert(
        "workdir".to_string(),
        json!({ "type": "string", "description": "Optional workspace path relative to allowed root." }),
    );
    props.insert(
        "conversation_id".to_string(),
        json!({ "type": "string", "description": conv_desc }),
    );
    props.insert(
        "model".to_string(),
        json!({ "type": "string", "description": model_desc }),
    );
    props.insert(
        "effort".to_string(),
        json!({
            "type": "string",
            "enum": ["low", "medium", "high", "xhigh", "max"],
            "description": "Optional reasoning effort level."
        }),
    );
    if !readonly {
        props.insert(
            "auto_approve".to_string(),
            json!({
                "type": "boolean",
                "description": "If true and AGY_ALLOW_SKIP_PERMISSIONS=1 is enabled on the server, passes --dangerously-skip-permissions. Otherwise uses settings.json policy."
            }),
        );
    }
    props.insert(
        "timeout_sec".to_string(),
        json!({
            "type": "integer",
            "minimum": MIN_TIMEOUT_SEC,
            "maximum": max_timeout_sec,
            "description": format!("Timeout in seconds (default {default_timeout_sec}).")
        }),
    );

    json!({
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": Value::Object(props),
            "required": ["prompt"],
            "additionalProperties": false
        },
        "annotations": {
            "title": title,
            "readOnlyHint": readonly,
            "destructiveHint": !readonly,
            "idempotentHint": readonly,
            "openWorldHint": !readonly
        }
    })
}

/// Structured command execution result returned by [`crate::ports::CommandRunner`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
}
