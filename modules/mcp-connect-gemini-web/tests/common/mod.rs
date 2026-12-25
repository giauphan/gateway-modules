#![allow(dead_code)]

use mcp_connect_gemini_web::domain::{BridgeConfig, CommandOutput, DomainError};
use mcp_connect_gemini_web::ports::CommandRunner;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub struct MockRunner {
    pub captured_args: Mutex<Vec<Vec<String>>>,
    pub agy_output: CommandOutput,
}

impl MockRunner {
    pub fn new(agy_output: CommandOutput) -> Self {
        Self {
            captured_args: Mutex::new(Vec::new()),
            agy_output,
        }
    }

    pub fn last_args(&self) -> Vec<String> {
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

pub fn make_test_config(root: &Path, allow_skip: bool) -> BridgeConfig {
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

pub fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mcp_connect_gemini_web_test_{label}_{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    dir
}
