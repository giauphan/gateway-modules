use mcp_connect_gemini_web::domain::{BridgeConfig, CommandOutput};
use mcp_connect_gemini_web::ports::CommandRunner;
use mcp_connect_gemini_web::secret::save_config_file;
use mcp_connect_gemini_web::service::BridgeService;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

struct RecordingRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl RecordingRunner {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }

    fn recorded(&self) -> Vec<(String, Vec<String>)> {
        self.calls
            .lock()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone())
    }
}

impl CommandRunner for RecordingRunner {
    fn run_agy(
        &self,
        program: &str,
        args: &[String],
        workdir: &Path,
        timeout_sec: u64,
    ) -> Result<CommandOutput, mcp_connect_gemini_web::domain::DomainError> {
        self.run_allowed_cmd(program, args, workdir, timeout_sec)
    }

    fn run_allowed_cmd(
        &self,
        program: &str,
        args: &[String],
        _workdir: &Path,
        _timeout_sec: u64,
    ) -> Result<CommandOutput, mcp_connect_gemini_web::domain::DomainError> {
        if let Ok(mut g) = self.calls.lock() {
            g.push((program.to_string(), args.to_vec()));
        }
        Ok(CommandOutput {
            exit_code: 0,
            stdout: format!("{program} ok"),
            stderr: String::new(),
            timed_out: false,
        })
    }

    fn run_short_cmd(&self, _program: &str, _args: &[&str], _workdir: &Path, _t: u64) -> String {
        "ok".to_string()
    }

    fn is_git_repo(&self, _dir: &Path) -> bool {
        false
    }

    fn list_top_dirs(&self, _root: &Path, _limit: usize) -> Vec<String> {
        Vec::new()
    }
}

fn make_cfg(root: &Path, hosts: Vec<&str>) -> BridgeConfig {
    BridgeConfig {
        host: "127.0.0.1".to_string(),
        port: 18788,
        agy_bin: "agy".to_string(),
        allowed_root: root.to_path_buf(),
        default_workdir: root.to_path_buf(),
        max_output_chars: 24_000,
        default_timeout_sec: 120,
        max_timeout_sec: 300,
        allow_skip_permissions: false,
        mcp_secret: None,
        cloudflared_bin: "cloudflared".to_string(),
        cloudflare_tunnel_token: None,
        cloudflare_public_hostname: None,
        cloudflare_auto_start: false,
        ssh_allowed_hosts: hosts.into_iter().map(str::to_string).collect(),
    }
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mcp_connect_gemini_web_test_{tag}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    dir
}

#[test]
fn agy_ssh_exec_uploads_verified_binary_and_blocks_protected_secrets() {
    let root = temp_test_dir("scp_upload");
    let release_bin = root.join("kpah-server-agy-release-19129");
    let secret_key = root.join("private.key");
    let _ = std::fs::write(&release_bin, b"ELF-release-binary");
    let _ = std::fs::write(&secret_key, b"PRIVATE-KEY");

    let runner = Arc::new(RecordingRunner::new());
    let svc = BridgeService::new(
        make_cfg(&root, vec!["server-game"]),
        "test-secret-0123456789abcdef".to_string(),
        Arc::clone(&runner),
    );

    // 1. Valid upload_src + upload_dst + post-upload command runs scp then ssh
    let ok_resp = svc
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "agy_ssh_exec",
                "arguments": {
                    "host": "server-game",
                    "upload_src": "kpah-server-agy-release-19129",
                    "upload_dst": "/tmp/kpah-server-agy.new",
                    "command": "chmod 0755 /tmp/kpah-server-agy.new && sha256sum /tmp/kpah-server-agy.new"
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ok_resp["result"]["isError"], false);

    let calls = runner.recorded();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].0, "scp");
    assert!(calls[0]
        .1
        .iter()
        .any(|a| a == "server-game:/tmp/kpah-server-agy.new"));
    assert_eq!(calls[1].0, "ssh");

    // 2. Blocks uploading protected .key extension or remote .. traversal
    for (bad_src, bad_dst) in [
        ("private.key", "/tmp/out"),
        ("kpah-server-agy-release-19129", "/etc/passwd"),
        ("kpah-server-agy-release-19129", "/tmp/../etc/shadow"),
    ] {
        let blocked = svc
            .dispatch_jsonrpc(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "agy_ssh_exec",
                    "arguments": {
                        "host": "server-game",
                        "upload_src": bad_src,
                        "upload_dst": bad_dst
                    }
                }
            }))
            .unwrap_or_default();
        assert_eq!(
            blocked["error"]["code"], -32602,
            "expected ({bad_src}, {bad_dst}) to fail validation"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn reload_bridge_reloads_ssh_allowed_hosts_in_memory_without_killing_nohup_daemon() {
    let root = temp_test_dir("live_reload");
    let initial_cfg = make_cfg(&root, vec!["sandbox-video"]);
    assert!(save_config_file(&root, &initial_cfg).is_ok());

    let runner = Arc::new(RecordingRunner::new());
    let svc = BridgeService::with_base_dir(
        initial_cfg,
        "reload-secret-0123456789abcdef".to_string(),
        Arc::clone(&runner),
        root.clone(),
    );
    let _ = svc.mark_http_listener_started();

    // Update config.json on disk to add `server-game`
    let updated_cfg = make_cfg(&root, vec!["sandbox-video", "server-game"]);
    assert!(save_config_file(&root, &updated_cfg).is_ok());

    let reload_resp = svc
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "agy_cleanup",
                "arguments": { "reload_bridge": true }
            }
        }))
        .unwrap_or_default();
    assert_eq!(reload_resp["result"]["isError"], false);

    // `server-game` is immediately usable without process termination!
    let ssh_resp = svc
        .dispatch_jsonrpc(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "agy_ssh_exec",
                "arguments": {
                    "host": "server-game",
                    "command": "uname -m"
                }
            }
        }))
        .unwrap_or_default();
    assert_eq!(ssh_resp["result"]["isError"], false);

    let _ = std::fs::remove_dir_all(&root);
}
