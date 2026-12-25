//! Tests for strictly read-only `agy_run_readonly_command` guard, schema, and dispatch.

use mcp_connect_gemini_web::cmd_guard_readonly::parse_and_approve_readonly_command;
use mcp_connect_gemini_web::domain::{BridgeConfig, CommandOutput, DomainError};
use mcp_connect_gemini_web::mcp_schemas::readonly_command_tool_schema;
use mcp_connect_gemini_web::ports::CommandRunner;
use mcp_connect_gemini_web::service::BridgeService;
use serde_json::json;
use std::path::Path;
use std::sync::Arc;

struct EchoRunner;

impl CommandRunner for EchoRunner {
    fn list_top_dirs(&self, _root: &Path, _limit: usize) -> Vec<String> {
        vec!["gateway-modules".to_string()]
    }

    fn is_git_repo(&self, _workdir: &Path) -> bool {
        true
    }

    fn run_short_cmd(&self, _bin: &str, _args: &[&str], _workdir: &Path, _t: u64) -> String {
        "ok".to_string()
    }

    fn run_allowed_cmd(
        &self,
        bin: &str,
        args: &[String],
        _workdir: &Path,
        _timeout_sec: u64,
    ) -> Result<CommandOutput, DomainError> {
        Ok(CommandOutput {
            stdout: format!("EXEC:{bin}:{}", args.join(" ")),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        })
    }

    fn run_agy(
        &self,
        _agy_bin: &str,
        _args: &[String],
        _workdir: &Path,
        _timeout_sec: u64,
    ) -> Result<CommandOutput, DomainError> {
        Ok(CommandOutput {
            stdout: String::new(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
        })
    }
}

#[test]
fn readonly_schema_declares_readonly_annotations() {
    let schema = readonly_command_tool_schema(180);
    assert_eq!(schema["name"], "agy_run_readonly_command");
    assert_eq!(schema["annotations"]["readOnlyHint"], true);
    assert_eq!(schema["annotations"]["destructiveHint"], false);
    assert_eq!(schema["annotations"]["idempotentHint"], true);
    assert_eq!(schema["annotations"]["openWorldHint"], false);
}

#[test]
fn readonly_guard_approves_inspection_commands() {
    for allowed in [
        "gh pr view 3691 --json state,mergeable,mergeStateStatus,statusCheckRollup",
        "gh pr list --limit 10",
        "gh pr checks 3691",
        "gh run view 51242755979 --log-failed",
        "gh run list --limit 5",
        "gh issue view 12",
        "gh issue list",
        "gh release view v1.7.0",
        "gh release list",
        "git status -sb",
        "git diff --stat",
        "git log --oneline -5",
        "git show HEAD",
        "git rev-parse HEAD",
        "git ls-files",
        "git check-ignore foo.log",
        "git branch",
        "git branch --show-current",
        "git branch -a --list",
        "rg foo src",
        "fd rs src",
        "jq .name module.json",
        "ls -la",
        "pwd",
        "wc -l src/lib.rs",
        "stat Cargo.toml",
        "head -n 20 Cargo.toml",
        "tail -n 20 Cargo.toml",
        "cat Cargo.toml",
        "grep -n fn src/lib.rs",
        "file Cargo.toml",
        "sha256sum Cargo.toml",
        "find src -maxdepth 2 -name '*.rs'",
    ] {
        assert!(
            parse_and_approve_readonly_command(allowed).is_ok(),
            "expected read-only command to be allowed: {allowed}"
        );
    }
}

#[test]
fn readonly_guard_blocks_all_mutating_and_unsafe_commands() {
    for blocked in [
        "gh run rerun 51242755979 --failed",
        "gh run cancel 51242755979",
        "gh run delete 51242755979",
        "gh pr create --fill",
        "gh pr merge 3691 --squash",
        "gh pr edit 3691 --title x",
        "gh pr comment 3691 --body hi",
        "gh release create v1.8.0",
        "gh release edit v1.8.0",
        "git push origin main",
        "git pull origin main",
        "git fetch origin",
        "git add .",
        "git commit -m test",
        "git switch main",
        "git checkout main",
        "git worktree prune",
        "git tag v1.8.0",
        "git branch new-branch",
        "git branch -D old-branch",
        "git diff --output=/tmp/out.patch",
        "git log --output=/tmp/log.txt",
        "git diff --ext-diff",
        "cargo test --locked",
        "mkdir foo",
        "npm install",
        "python3 -m pytest",
        "find . -delete",
        "find . -exec sh -c id \\;",
        "cat .env",
        "cat ~/.ssh/id_rsa",
        "ls | grep foo",
        "ls && pwd",
        "/usr/bin/ls",
    ] {
        assert!(
            parse_and_approve_readonly_command(blocked).is_err(),
            "expected command to be blocked by read-only guard: {blocked}"
        );
    }
}

#[test]
fn service_dispatches_agy_run_readonly_command() {
    let dir = std::env::temp_dir().join(format!("agy-ro-test-{}", std::process::id()));
    let _created = std::fs::create_dir_all(&dir);
    let cfg = BridgeConfig {
        host: "127.0.0.1".to_string(),
        port: 8788,
        allowed_root: dir.clone(),
        default_workdir: dir.clone(),
        agy_bin: "agy".to_string(),
        mcp_secret: Some("test-secret-0123456789".to_string()),
        max_output_chars: 4000,
        default_timeout_sec: 60,
        max_timeout_sec: 180,
        allow_skip_permissions: false,
        cloudflared_bin: "cloudflared".to_string(),
        cloudflare_tunnel_token: None,
        cloudflare_public_hostname: None,
        cloudflare_auto_start: false,
        ssh_allowed_hosts: Vec::new(),
    };
    let service = BridgeService::new(
        cfg,
        "test-secret-0123456789".to_string(),
        Arc::new(EchoRunner),
    );

    let ok = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "agy_run_readonly_command",
                "arguments": {
                    "command": "gh pr view 3691 --json state,mergeable,mergeStateStatus,statusCheckRollup",
                    "timeout_sec": 20
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ok["result"]["isError"], false);
    assert!(ok["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains(
            "EXEC:gh:pr view 3691 --json state,mergeable,mergeStateStatus,statusCheckRollup"
        ));

    let err = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "agy_run_readonly_command",
                "arguments": { "command": "gh run rerun 51242755979 --failed" }
            }
        }))
        .unwrap_or_default();
    assert_eq!(err["error"]["code"], -32602);

    if let Err(e) = std::fs::remove_dir_all(&dir) {
        eprintln!("cleanup warning: {e}");
    }
}
