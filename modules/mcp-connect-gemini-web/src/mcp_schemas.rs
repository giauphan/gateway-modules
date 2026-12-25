//! Interface Adapter Layer: MCP tool JSON schemas and server instructions.

use crate::domain::MIN_TIMEOUT_SEC;
use serde_json::{json, Value};

pub const SERVER_INSTRUCTIONS: &str =
    "Controls Antigravity CLI (agy) workspaces on server-vps-compute and allowlisted SSH peers. \
Use agy_server_status to check server health and git state, agy_ask_readonly \
for read-only code inspection or planning, agy_write_files to write codebase \
files directly into an allowed workspace, agy_run_readonly_command for strictly \
read-only inspection commands (gh view/list/checks, git status/diff/log, cat/rg/ls), \
agy_run_command to execute allowlisted local dev/git/gh commands, agy_ssh_exec to upload non-secret release artifacts \
and run commands on configured SSH hosts (such as sandbox-video or server-game), \
agy_cleanup to safely remove temp/release files, prune worktrees, run cargo clean, \
atomically swap binaries, or live-reload config.json, and agy_run_task for full \
autonomous agentic tasks.";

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
        readonly_command_tool_schema(max_timeout_sec),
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
        "description": "Executes a single allowlist-approved dev command directly (no shell, no chaining/pipes) inside an allowed VPS workspace with enforced timeout (max 180s). Allowed binaries: cargo (except publish/login), rustc, rustup, rustfmt, git (status/diff/log/show/branch/rev-parse/ls-files/check-ignore/fetch/pull/non-force push/add/commit/switch/branch checkout/worktree/tag without -d), pytest, python3 (-m pytest/unittest/py_compile), npm, pnpm, yarn, go, gh (run view|list|rerun, issue view|list, pr view|list|checks|create|merge|edit|comment without --admin, and release view|list|create|edit without delete), rg, fd, jq, ls, pwd, wc, stat, head, tail, cat, find, grep, file, sha256sum, echo, mkdir.",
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

/// MCP schema for `agy_run_readonly_command` with `readOnlyHint: true`.
#[must_use]
pub fn readonly_command_tool_schema(max_timeout_sec: u64) -> Value {
    let clamped_max = max_timeout_sec.min(180);
    json!({
        "name": "agy_run_readonly_command",
        "description": "Executes a single strictly read-only inspection command directly (no shell, no writes, no mutations) inside an allowed VPS workspace with enforced timeout (max 180s). Allowed: gh (run|issue|release view|list, pr view|list|checks), git (status, diff, log, show, rev-parse, ls-files, check-ignore, branch listing flags only), rg, fd, jq, ls, pwd, wc, stat, head, tail, cat, find (read-only), grep, file, sha256sum. For mutating commands (git push, gh pr merge, gh run rerun, cargo test), use agy_run_command.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Single read-only command without shell operators (e.g. 'gh pr view 3691 --json state,mergeable' or 'git status -sb')."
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
            "title": "Run Read-Only Inspection Command on VPS",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        }
    })
}
