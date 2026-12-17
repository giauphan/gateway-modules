//! Integration tests for `mcp-connect-gemini-web`.

use mcp_connect_gemini_web::cmd_guard::parse_and_approve_command;
use mcp_connect_gemini_web::domain::{
    is_mcp_request_authorized, mask_secret_preview, negotiate_protocol_version, redact_mcp_path,
    truncate_text, BridgeConfig, CommandOutput, DomainError, ReasoningEffort, SafeSlug,
    DEFAULT_PROTOCOL_VERSION,
};
use mcp_connect_gemini_web::handlers::handle_request;
use mcp_connect_gemini_web::http_server::serve_listener;
use mcp_connect_gemini_web::ports::CommandRunner;
use mcp_connect_gemini_web::runner::SystemCommandRunner;
use mcp_connect_gemini_web::service::BridgeService;
use mcp_connect_gemini_web::tunnel::{extract_trycloudflare_url, normalize_https_hostname};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

struct MockRunner {
    captured_args: Mutex<Vec<Vec<String>>>,
    agy_output: CommandOutput,
}

impl MockRunner {
    fn new(agy_output: CommandOutput) -> Self {
        Self {
            captured_args: Mutex::new(Vec::new()),
            agy_output,
        }
    }

    fn last_args(&self) -> Vec<String> {
        self.captured_args
            .lock()
            .ok()
            .and_then(|g| g.last().cloned())
            .unwrap_or_default()
    }
}

impl CommandRunner for MockRunner {
    fn run_short_cmd(
        &self,
        program: &str,
        args: &[&str],
        _cwd: &Path,
        _timeout_sec: u64,
    ) -> String {
        match (program, args) {
            (_, ["--version"]) => "agy 1.2.3".to_string(),
            (_, ["remote-control", "status"]) => "running (pid 42)".to_string(),
            ("git", ["status", "-sb"]) => "## main...origin/main".to_string(),
            ("git", ["ls-files", "--", p]) => {
                if p.contains("tracked.rs") {
                    (*p).to_string()
                } else {
                    "(exit 0)".to_string()
                }
            }
            _ => "(ok)".to_string(),
        }
    }

    fn run_agy(
        &self,
        _program: &str,
        args: &[String],
        _cwd: &Path,
        _timeout_sec: u64,
    ) -> Result<CommandOutput, DomainError> {
        if let Ok(mut guard) = self.captured_args.lock() {
            guard.push(args.to_vec());
        }
        Ok(self.agy_output.clone())
    }

    fn run_allowed_cmd(
        &self,
        program: &str,
        args: &[String],
        _cwd: &Path,
        _timeout_sec: u64,
    ) -> Result<CommandOutput, DomainError> {
        let mut full = vec![program.to_string()];
        full.extend(args.iter().cloned());
        if let Ok(mut guard) = self.captured_args.lock() {
            guard.push(full.clone());
        }
        Ok(CommandOutput {
            exit_code: 0,
            stdout: format!("ran: {}", full.join(" ")),
            stderr: String::new(),
            timed_out: false,
        })
    }

    fn list_top_dirs(&self, _root: &Path, _limit: usize) -> Vec<String> {
        vec!["gateway-modules".to_string(), "notes".to_string()]
    }

    fn is_git_repo(&self, _workdir: &Path) -> bool {
        true
    }
}

fn make_test_config(root: &Path, allow_skip: bool) -> BridgeConfig {
    BridgeConfig {
        host: "127.0.0.1".to_string(),
        port: 8788,
        agy_bin: "agy".to_string(),
        allowed_root: root.to_path_buf(),
        default_workdir: root.to_path_buf(),
        max_output_chars: 24_000,
        default_timeout_sec: 240,
        max_timeout_sec: 600,
        allow_skip_permissions: allow_skip,
        mcp_secret: None,
        cloudflared_bin: "cloudflared".to_string(),
        cloudflare_tunnel_token: None,
        cloudflare_public_hostname: None,
        cloudflare_auto_start: false,
        ssh_allowed_hosts: vec!["sandbox-video".to_string()],
    }
}

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mcp_connect_gemini_web_test_{label}_{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[test]
fn domain_slug_and_effort_validation() {
    assert!(SafeSlug::parse("conv_123-abc:v1.0", "conversation_id").is_ok());
    assert!(SafeSlug::parse("", "conversation_id").is_err());
    assert!(SafeSlug::parse("bad slug with spaces", "model").is_err());
    assert!(SafeSlug::parse("bad;rm -rf /", "model").is_err());
    assert!(SafeSlug::parse(&"a".repeat(81), "model").is_err());

    assert_eq!(
        ReasoningEffort::parse("HIGH").ok(),
        Some(ReasoningEffort::High)
    );
    assert_eq!(
        ReasoningEffort::parse("xhigh").ok(),
        Some(ReasoningEffort::XHigh)
    );
    assert!(ReasoningEffort::parse("ultra").is_err());
}

#[test]
fn domain_auth_redaction_and_truncation() {
    let secret = "super-secret-token-value-1234567890";
    assert!(is_mcp_request_authorized(
        &format!("/mcp/{secret}"),
        None,
        secret
    ));
    assert!(is_mcp_request_authorized(
        "/mcp",
        Some(&format!("Bearer {secret}")),
        secret
    ));
    assert!(!is_mcp_request_authorized("/mcp/wrong", None, secret));
    assert!(!is_mcp_request_authorized(
        "/mcp",
        Some("Bearer wrong"),
        secret
    ));
    assert!(!is_mcp_request_authorized("/mcp", None, secret));

    assert_eq!(
        redact_mcp_path(&format!("/mcp/{secret}?foo=1")),
        "/mcp/[REDACTED]?foo=1"
    );
    assert_eq!(redact_mcp_path("/healthz"), "/healthz");
    assert_eq!(mask_secret_preview(secret), "supe...7890");
    assert_eq!(mask_secret_preview("short"), "[REDACTED]");

    assert_eq!(negotiate_protocol_version("2025-11-25"), "2025-11-25");
    assert_eq!(
        negotiate_protocol_version("2024-01-01"),
        DEFAULT_PROTOCOL_VERSION
    );

    let short = "hello world";
    assert_eq!(truncate_text(short, 100), short);
    let long = "x".repeat(500);
    let truncated = truncate_text(&long, 200);
    assert!(truncated.contains("truncated 300 chars"));
}

#[test]
fn workdir_blocks_path_traversal_outside_allowed_root() {
    let root = make_temp_dir("traversal");
    let cfg = make_test_config(&root, false);

    assert!(cfg.resolve_workdir(None).is_ok());
    let escaped = cfg.resolve_workdir(Some("../../"));
    assert!(escaped.is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn service_tools_and_jsonrpc_dispatch() {
    let root = make_temp_dir("service");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: r#"{"status":"SUCCESS","conversation_id":"conv-42","duration_seconds":1.5,"response":"Plan ready"}"#.to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, true),
        "test-secret-0123456789".to_string(),
        Arc::clone(&runner),
    );

    // Notification returns None
    assert!(service
        .dispatch_jsonrpc(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
        .is_none());

    // Initialize negotiates protocol
    let init_resp = service.dispatch_jsonrpc(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-11-25" }
    }));
    let init_val = init_resp.unwrap_or_default();
    assert_eq!(init_val["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(init_val["result"]["serverInfo"]["name"], "agy-vps-bridge");

    // tools/list returns 8 tools (including agy_cloudflare_tunnel, agy_write_files, agy_run_command, agy_ssh_exec, agy_cleanup)
    let list_resp = service
        .dispatch_jsonrpc(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .unwrap_or_default();
    let tools = list_resp["result"]["tools"].as_array().map_or(0, Vec::len);
    assert_eq!(tools, 8);

    // agy_server_status
    let status_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "agy_server_status", "arguments": {} }
        }))
        .unwrap_or_default();
    assert_eq!(status_resp["result"]["isError"], false);
    let status_text = status_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("");
    assert!(status_text.contains("agy 1.2.3"));
    assert!(status_text.contains("gateway-modules, notes"));

    // agy_ask_readonly passes --mode plan and never --dangerously-skip-permissions
    let ask_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "agy_ask_readonly",
                "arguments": {
                    "prompt": "Explain architecture",
                    "model": "gemini-4-neon-high",
                    "effort": "high"
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ask_resp["result"]["isError"], false);
    let ask_args = runner.last_args();
    assert!(ask_args.contains(&"--mode".to_string()));
    assert!(ask_args.contains(&"plan".to_string()));
    assert!(!ask_args.contains(&"--dangerously-skip-permissions".to_string()));

    // agy_run_task with auto_approve=true and allow_skip_permissions=true passes flag
    let run_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "agy_run_task",
                "arguments": {
                    "prompt": "Run cargo test",
                    "conversation_id": "conv-42",
                    "auto_approve": true
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(run_resp["result"]["isError"], false);
    let run_args = runner.last_args();
    assert!(run_args.contains(&"--conversation".to_string()));
    assert!(run_args.contains(&"conv-42".to_string()));
    assert!(run_args.contains(&"--dangerously-skip-permissions".to_string()));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn gateway_stdio_stream_handlers_work() {
    let root = make_temp_dir("gateway");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let secret = "gw-secret-token-abcdef123456";
    let service = Arc::new(BridgeService::new(
        make_test_config(&root, false),
        secret.to_string(),
        runner,
    ));

    // Health
    let health = handle_request(
        &json!({ "method": "GET", "path": "/custom/mcp-connect-gemini-web/health" }),
        &service,
        &root,
    );
    assert_eq!(health["status"], 200);

    // Cloudflare status & stop endpoints
    let cf_status = handle_request(
        &json!({ "method": "GET", "path": "/custom/mcp-connect-gemini-web/cloudflare/status" }),
        &service,
        &root,
    );
    assert_eq!(cf_status["status"], 200);
    let cf_body: Value =
        serde_json::from_str(cf_status["body"].as_str().unwrap_or("{}")).unwrap_or_default();
    assert_eq!(cf_body["running"], false);

    let cf_stop = handle_request(
        &json!({ "method": "POST", "path": "/custom/mcp-connect-gemini-web/cloudflare/stop" }),
        &service,
        &root,
    );
    assert_eq!(cf_stop["status"], 200);

    // UI
    let ui = handle_request(
        &json!({ "method": "GET", "path": "/custom/mcp-connect-gemini-web/ui" }),
        &service,
        &root,
    );
    assert_eq!(ui["status"], 200);
    assert!(ui["body"]
        .as_str()
        .unwrap_or("")
        .contains("MCP Connect Gemini Web"));

    // Gateway MCP /tools/call
    let call = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/mcp-connect-gemini-web/tools/call",
            "body": json!({ "name": "mcp-connect-gemini-web__agy_server_status", "arguments": {} }).to_string()
        }),
        &service,
        &root,
    );
    assert_eq!(call["status"], 200);

    // Streamable HTTP via gateway namespace
    let mcp_unauth = handle_request(
        &json!({
            "method": "POST",
            "path": "/custom/mcp-connect-gemini-web/mcp/bad-token",
            "body": json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string()
        }),
        &service,
        &root,
    );
    assert_eq!(mcp_unauth["status"], 404);

    let mcp_ok = handle_request(
        &json!({
            "method": "POST",
            "path": format!("/custom/mcp-connect-gemini-web/mcp/{secret}"),
            "body": json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string()
        }),
        &service,
        &root,
    );
    assert_eq!(mcp_ok["status"], 200);
    let parsed_body: Value =
        serde_json::from_str(mcp_ok["body"].as_str().unwrap_or("{}")).unwrap_or_default();
    assert_eq!(parsed_body["id"], 1);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn standalone_http_server_streamable_http_contract() {
    let root = make_temp_dir("http_server");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let secret = "live-http-secret-0123456789";
    let service = Arc::new(BridgeService::new(
        make_test_config(&root, false),
        secret.to_string(),
        runner,
    ));

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return;
    };
    let Ok(addr) = listener.local_addr() else {
        return;
    };

    let svc_clone = Arc::clone(&service);
    thread::spawn(move || {
        let _ = serve_listener(&listener, &svc_clone);
    });

    // 1. GET /healthz -> 200
    let health_resp = send_raw_http(addr, "GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
    assert!(health_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(health_resp.contains("agy-vps-bridge"));

    // 2. Unauthorized POST -> 404
    let unauth_resp = send_raw_http(
        addr,
        "POST /mcp/wrong HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
    );
    assert!(unauth_resp.starts_with("HTTP/1.1 404 Not Found"));

    // 3. Authorized GET -> 405 Method Not Allowed
    let get_mcp = send_raw_http(
        addr,
        &format!("GET /mcp/{secret} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    assert!(get_mcp.starts_with("HTTP/1.1 405 Method Not Allowed"));

    // 4. Authorized DELETE -> 204 No Content
    let del_mcp = send_raw_http(
        addr,
        &format!("DELETE /mcp/{secret} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
    );
    assert!(del_mcp.starts_with("HTTP/1.1 204 No Content"));

    // 5. Authorized POST via Bearer token -> 200 JSON-RPC ping
    let ping_body = r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#;
    let ping_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
        ping_body.len()
    );
    let ping_resp = send_raw_http(addr, &ping_req);
    assert!(ping_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(ping_resp.contains(r#""id":7"#));

    // 6. Transfer-Encoding: chunked POST -> 200 JSON-RPC ping
    let chunked_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {secret}\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{ping_body}\r\n0\r\n\r\n",
        ping_body.len()
    );
    let chunked_resp = send_raw_http(addr, &chunked_req);
    assert!(chunked_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(chunked_resp.contains(r#""id":7"#));

    let _ = std::fs::remove_dir_all(&root);
}

fn send_raw_http(addr: std::net::SocketAddr, request: &str) -> String {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return String::new();
    };
    let _ = stream.write_all(request.as_bytes());
    let _ = stream.flush();
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    response
}

#[test]
fn cloudflare_url_extraction_and_tool_status() {
    let sample = "2026-12-15T10:50:00Z INF |  https://bright-river-42.trycloudflare.com  |";
    assert_eq!(
        extract_trycloudflare_url(sample),
        Some("https://bright-river-42.trycloudflare.com".to_string())
    );
    assert_eq!(extract_trycloudflare_url("https://evil.example.com"), None);
    assert_eq!(
        extract_trycloudflare_url("https://bad_sub.trycloudflare.com"),
        None
    );

    assert_eq!(
        normalize_https_hostname("mcp.example.com/"),
        "https://mcp.example.com"
    );
    assert_eq!(
        normalize_https_hostname("https://mcp.example.com/"),
        "https://mcp.example.com"
    );

    let root = make_temp_dir("cf_tool");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "cf-test-secret-0123456789".to_string(),
        runner,
    );
    let resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": "agy_cloudflare_tunnel", "arguments": { "action": "status" } }
        }))
        .unwrap_or_default();
    assert_eq!(resp["result"]["isError"], false);
    assert!(resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("\"running\": false"));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_write_files_creates_nested_folder_and_blocks_traversal() {
    let root = make_temp_dir("write_files");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "wf-test-secret-0123456789".to_string(),
        runner,
    );

    // 1. Dry-run validates without creating files
    let dry_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "agy_write_files",
                "arguments": {
                    "workdir": "new-app",
                    "create_workdir": true,
                    "dry_run": true,
                    "files": [
                        { "path": "src/main.rs", "content": "fn main() {}\n" }
                    ]
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(dry_resp["result"]["isError"], false);
    assert!(!root.join("new-app").exists());

    // 2. Real batch write (UTF-8 + base64 + executable)
    let write_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "agy_write_files",
                "arguments": {
                    "workdir": "new-app",
                    "create_workdir": true,
                    "files": [
                        { "path": "src/main.rs", "content": "fn main() { println!(\"hi\"); }\n" },
                        { "path": "bin/run.sh", "content": "IyEvYmluL3NoCmVjaG8gb2sK", "encoding": "base64", "executable": true }
                    ]
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(write_resp["result"]["isError"], false);
    assert_eq!(
        std::fs::read_to_string(root.join("new-app/src/main.rs")).unwrap_or_default(),
        "fn main() { println!(\"hi\"); }\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join("new-app/bin/run.sh")).unwrap_or_default(),
        "#!/bin/sh\necho ok\n"
    );

    // 3. Reject path traversal and protected .git / .ssh segments (all-or-nothing)
    let bad_trav = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "agy_write_files",
                "arguments": {
                    "workdir": "new-app",
                    "files": [
                        { "path": "../escape.txt", "content": "nope" }
                    ]
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(bad_trav["error"]["code"], -32602);

    let bad_git = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": {
                "name": "agy_write_files",
                "arguments": {
                    "workdir": "new-app",
                    "files": [
                        { "path": ".git/config", "content": "nope" }
                    ]
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(bad_git["error"]["code"], -32602);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_run_command_executes_and_blocks_dangerous_commands() {
    let root = make_temp_dir("run_cmd");
    let runner = Arc::new(SystemCommandRunner::new());
    let service = BridgeService::new(
        make_test_config(&root, false),
        "cmd-test-secret-0123456789".to_string(),
        runner,
    );

    // 1. Safe real command succeeds
    let ok_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "agy_run_command",
                "arguments": { "command": "echo hello-vps-123" }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ok_resp["result"]["isError"], false);
    assert!(ok_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or("")
        .contains("hello-vps-123"));

    // 1b. Safe non-force git push/pull/checkout/worktree and gh pr create/merge are approved
    for allowed in [
        "git push -u origin feat/my-branch",
        "git pull --ff-only origin main",
        "git checkout main",
        "git worktree list",
        "git tag v0.16.8",
        "find . -maxdepth 2 -name '*.rs'",
        "gh pr create --fill",
        "gh pr merge --merge --delete-branch",
    ] {
        assert!(
            parse_and_approve_command(allowed).is_ok(),
            "expected allowed command: {allowed}"
        );
    }

    // 2. Non-allowlisted binaries, shell operators, force-push, disallowed subcommands, and secret paths are blocked
    for blocked in [
        "sudo ls",
        "rm -rf /",
        "bash -c 'echo hi'",
        "curl https://example.com",
        "echo ok && ls",
        "echo ok | cat",
        "echo $(whoami)",
        "git push --force origin main",
        "git push -f origin main",
        "git push --force-with-lease origin feat/x",
        "git push origin +main",
        "git checkout -- README.md",
        "git reset --hard",
        "git tag -d v0.16.8",
        "gh pr merge --admin 68",
        "cargo publish",
        "python3 -c 'import os'",
        "cat ~/.ssh/id_rsa",
        "cat ~/.config/agy-mcp-bridge/secret.key",
        "cat config.json",
        "cat .env",
        "find . -exec sh -c id \\;",
        "find . -delete",
    ] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "agy_run_command",
                    "arguments": { "command": blocked }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked command: {blocked}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_ssh_exec_enforces_host_allowlist_and_command_guard() {
    let root = make_temp_dir("ssh_exec");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "ssh-test-secret-0123456789".to_string(),
        Arc::clone(&runner),
    );

    // 1. Allowlisted host + safe deploy command succeeds and passes BatchMode=yes
    let ok_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "agy_ssh_exec",
                "arguments": {
                    "host": "sandbox-video",
                    "command": "cd ~/toolcase-gateway && git status -sb"
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ok_resp["result"]["isError"], false);
    let args = runner.last_args();
    assert_eq!(args.first().map(String::as_str), Some("ssh"));
    assert!(args.contains(&"BatchMode=yes".to_string()));
    assert!(args.contains(&"sandbox-video".to_string()));

    // 2. Non-allowlisted host is rejected
    let bad_host = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "agy_ssh_exec",
                "arguments": { "host": "unknown-box", "command": "hostname" }
            }
        }))
        .unwrap_or_default();
    assert_eq!(bad_host["error"]["code"], -32602);

    // 3. Dangerous remote commands are rejected
    for blocked in [
        "sudo systemctl restart gw",
        "rm -rf /",
        "cat ~/.ssh/id_rsa",
        "git push --force origin main",
    ] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {
                    "name": "agy_ssh_exec",
                    "arguments": { "host": "sandbox-video", "command": blocked }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked remote command: {blocked}"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_cleanup_removes_temp_files_atomically_installs_and_blocks_protected_paths() {
    let root = make_temp_dir("cleanup");
    let junk_file = root.join("file-clear.sh");
    let src_bin = root.join("new-bin");
    let dst_bin = root.join("live-bin");
    let repo_dir = root.join("my-repo");
    let _ = std::fs::write(&junk_file, "echo temp\n");
    let _ = std::fs::write(&src_bin, b"new-binary-payload");
    let _ = std::fs::write(&dst_bin, b"old-binary-payload");
    let _ = std::fs::create_dir_all(repo_dir.join(".git"));

    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "cleanup-test-secret-0123456789".to_string(),
        runner,
    );

    // 1. dry_run previews removal + reload without touching disk
    let dry_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "tools/call",
            "params": {
                "name": "agy_cleanup",
                "arguments": {
                    "dry_run": true,
                    "remove_paths": ["file-clear.sh"],
                    "reload_bridge": true
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(dry_resp["result"]["isError"], false);
    assert!(junk_file.exists());

    // 2. Real cleanup removes junk file and atomically swaps binary
    let run_resp = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "agy_cleanup",
                "arguments": {
                    "remove_paths": ["file-clear.sh"],
                    "prune_worktrees": true,
                    "atomic_install_binary": {
                        "src": "new-bin",
                        "dst": "live-bin"
                    }
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(run_resp["result"]["isError"], false);
    assert!(!junk_file.exists());
    assert_eq!(
        std::fs::read(&dst_bin).unwrap_or_default(),
        b"new-binary-payload"
    );

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_cleanup_blocks_tracked_files_protected_paths_and_install_targets() {
    let root = make_temp_dir("cleanup_blocks");
    let src_bin = root.join("new-bin");
    let repo_dir = root.join("my-repo");
    let _ = std::fs::write(&src_bin, b"new-binary-payload");
    let _ = std::fs::create_dir_all(repo_dir.join(".git"));
    let tracked_file = repo_dir.join("tracked.rs");
    let _ = std::fs::write(&tracked_file, "fn main() {}\n");
    let db_file = root.join("prod.sqlite3");
    let _ = std::fs::write(&db_file, b"sqlite");
    let env_file = root.join(".env.local");
    let _ = std::fs::write(&env_file, "SECRET=1\n");

    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "cleanup-block-secret-0123456789".to_string(),
        runner,
    );

    for blocked in [
        "my-repo",
        "my-repo/tracked.rs",
        ".git/config",
        "../escape",
        "config.json",
        "prod.sqlite3",
        ".env.local",
        "Cargo.toml",
        "/tmp/not-a-safe-prefix-file",
    ] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {
                    "name": "agy_cleanup",
                    "arguments": { "remove_paths": [blocked] }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked cleanup path: {blocked}"
        );
    }

    // 4. Blocks atomic_install_binary into protected dotfiles or .git/hooks
    for bad_dst in [".bashrc", "my-repo/.git/hooks/pre-commit", "config.json"] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 43,
                "method": "tools/call",
                "params": {
                    "name": "agy_cleanup",
                    "arguments": {
                        "atomic_install_binary": {
                            "src": "new-bin",
                            "dst": bad_dst
                        }
                    }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked install dst: {bad_dst}"
        );
    }

    // 5. Blocks reload_bridge when not running in standalone --serve HTTP daemon mode
    let reload_stdio = service
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 44,
            "method": "tools/call",
            "params": {
                "name": "agy_cleanup",
                "arguments": { "reload_bridge": true }
            }
        }))
        .unwrap_or_default();
    assert_eq!(reload_stdio["error"]["code"], -32602);

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn agy_write_files_blocks_dotfiles_and_dangling_symlinks() {
    let root = make_temp_dir("write_files_security");
    let runner = Arc::new(MockRunner::new(CommandOutput {
        exit_code: 0,
        stdout: "ok".to_string(),
        stderr: String::new(),
        timed_out: false,
    }));
    let service = BridgeService::new(
        make_test_config(&root, false),
        "wf-sec-secret-0123456789".to_string(),
        runner,
    );

    for bad_write in [".bashrc", "config.json", ".env"] {
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 45,
                "method": "tools/call",
                "params": {
                    "name": "agy_write_files",
                    "arguments": {
                        "files": [{ "path": bad_write, "content": "nope" }]
                    }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            resp["error"]["code"], -32602,
            "expected blocked write_files path: {bad_write}"
        );
    }

    #[cfg(unix)]
    {
        let dangling = root.join("dangling_link.txt");
        let _ = std::os::unix::fs::symlink("/tmp/should_never_be_created_by_mcp.txt", &dangling);
        let resp = service
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 46,
                "method": "tools/call",
                "params": {
                    "name": "agy_write_files",
                    "arguments": {
                        "files": [{ "path": "dangling_link.txt", "content": "escape" }]
                    }
                }
            }))
            .unwrap_or_default();
        assert_eq!(resp["error"]["code"], -32602);
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn runner_resolves_toolchains_in_home_cargo_bin_when_missing_from_systemd_path() {
    use mcp_connect_gemini_web::runner::{build_augmented_dev_path, resolve_program_in_path};
    use std::ffi::OsStr;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    let fake_home = std::env::temp_dir().join(format!("agy_mcp_path_test_{}", std::process::id()));
    let cargo_bin = fake_home.join(".cargo").join("bin");
    assert!(std::fs::create_dir_all(&cargo_bin).is_ok());
    let fake_cargo = cargo_bin.join("cargo");
    assert!(std::fs::write(&fake_cargo, b"#!/bin/sh\necho ok\n").is_ok());
    #[cfg(unix)]
    {
        if let Ok(meta) = std::fs::metadata(&fake_cargo) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            assert!(std::fs::set_permissions(&fake_cargo, perms).is_ok());
        }
    }

    let augmented = build_augmented_dev_path(Some(OsStr::new("/usr/bin:/bin")), Some(&fake_home));
    let resolved = resolve_program_in_path("cargo", &augmented);
    assert_eq!(resolved, fake_cargo);

    let _ = std::fs::remove_dir_all(&fake_home);
}
