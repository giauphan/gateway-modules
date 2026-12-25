//! Application Layer: `BridgeService` orchestrating MCP JSON-RPC 2.0 dispatch
//! and Antigravity CLI (`agy`) tool invocations.

use crate::cleanup::{execute_cleanup, CleanupActionEntry};
use crate::cmd_guard::{
    parse_and_approve_command, validate_remote_command, validate_ssh_host,
    validate_ssh_upload_pair, DEFAULT_CMD_TIMEOUT_SEC, DEFAULT_SSH_TIMEOUT_SEC,
    MAX_CMD_TIMEOUT_SEC, MAX_SSH_TIMEOUT_SEC, MIN_CMD_TIMEOUT_SEC,
};
use crate::domain::{
    is_mcp_request_authorized, mask_secret_preview, negotiate_protocol_version, tools_schema,
    BridgeConfig, DomainError, MAX_TOP_DIRS, SERVER_INSTRUCTIONS, SERVICE_NAME,
};
use crate::files::execute_write_files;
use crate::ports::CommandRunner;
use crate::secret::load_bridge_config;
pub use crate::service_formatters::jsonrpc_error;
use crate::service_formatters::{build_agy_args, format_agy_output, format_command_tool_result};
use crate::tunnel::{CloudflareTunnelManager, TunnelStatus};
use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

/// Core application service coordinating MCP Streamable HTTP & Toolcase Gateway calls.
pub struct BridgeService<R: CommandRunner> {
    config: RwLock<BridgeConfig>,
    secret: RwLock<String>,
    runner: Arc<R>,
    tunnel: CloudflareTunnelManager,
    http_listener_started: AtomicBool,
    base_dir: Option<PathBuf>,
}

impl<R: CommandRunner> BridgeService<R> {
    #[must_use]
    pub fn new(config: BridgeConfig, secret: String, runner: Arc<R>) -> Self {
        Self::with_optional_base_dir(config, secret, runner, None)
    }

    #[must_use]
    pub fn with_base_dir(
        config: BridgeConfig,
        secret: String,
        runner: Arc<R>,
        base_dir: PathBuf,
    ) -> Self {
        Self::with_optional_base_dir(config, secret, runner, Some(base_dir))
    }

    fn with_optional_base_dir(
        config: BridgeConfig,
        secret: String,
        runner: Arc<R>,
        base_dir: Option<PathBuf>,
    ) -> Self {
        Self {
            config: RwLock::new(config),
            secret: RwLock::new(secret),
            runner,
            tunnel: CloudflareTunnelManager::new(),
            http_listener_started: AtomicBool::new(false),
            base_dir,
        }
    }

    pub fn mark_http_listener_started(&self) -> bool {
        !self.http_listener_started.swap(true, Ordering::AcqRel)
    }

    #[must_use]
    pub fn is_http_listener_started(&self) -> bool {
        self.http_listener_started.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn cloudflare_status(&self, include_raw_secret_url: bool) -> TunnelStatus {
        let cfg = self.config_snapshot();
        let sec = self.secret_snapshot();
        self.tunnel.status(
            &cfg.cloudflared_bin,
            &cfg.local_http_url(),
            &sec,
            include_raw_secret_url,
        )
    }

    /// Starts the local Cloudflare Tunnel using either explicit overrides or saved config.
    ///
    /// # Errors
    /// Returns an error string if `cloudflared` cannot be spawned.
    pub fn start_cloudflare_tunnel(
        &self,
        token_override: Option<&str>,
        hostname_override: Option<&str>,
    ) -> Result<TunnelStatus, String> {
        let cfg = self.config_snapshot();
        let sec = self.secret_snapshot();
        let token = token_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(cfg.cloudflare_tunnel_token.as_deref());
        let hostname = hostname_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(cfg.cloudflare_public_hostname.as_deref());
        self.tunnel.start(
            &cfg.cloudflared_bin,
            &cfg.local_http_url(),
            token,
            hostname,
            &sec,
        )
    }

    #[must_use]
    pub fn stop_cloudflare_tunnel(&self) -> TunnelStatus {
        let cfg = self.config_snapshot();
        let sec = self.secret_snapshot();
        self.tunnel
            .stop(&cfg.cloudflared_bin, &cfg.local_http_url(), &sec)
    }

    #[must_use]
    pub fn config_snapshot(&self) -> BridgeConfig {
        self.config
            .read()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone())
    }

    #[must_use]
    pub fn secret_snapshot(&self) -> String {
        self.secret
            .read()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone())
    }

    #[must_use]
    pub fn redacted_config_json(&self) -> Value {
        let cfg = self.config_snapshot();
        let sec = self.secret_snapshot();
        cfg.redacted_json(!sec.is_empty(), &mask_secret_preview(&sec))
    }

    pub fn update_runtime_config(&self, new_cfg: BridgeConfig, new_secret: Option<String>) {
        if let Ok(mut guard) = self.config.write() {
            *guard = new_cfg;
        }
        if let Some(sec) = new_secret.filter(|s| !s.trim().is_empty()) {
            if let Ok(mut guard) = self.secret.write() {
                *guard = sec;
            }
        }
    }

    #[must_use]
    pub fn is_authorized(&self, path: &str, auth_header: Option<&str>) -> bool {
        let sec = self.secret_snapshot();
        is_mcp_request_authorized(path, auth_header, &sec)
    }

    #[must_use]
    pub fn tools_list_value(&self) -> Value {
        let cfg = self.config_snapshot();
        tools_schema(
            cfg.default_timeout_sec,
            cfg.max_timeout_sec,
            &cfg.ssh_allowed_hosts,
        )
    }

    /// Dispatches a single JSON-RPC 2.0 message. Returns `None` for notifications (no `"id"`).
    #[must_use]
    pub fn dispatch_jsonrpc(&self, msg: &Value) -> Option<Value> {
        let obj = msg.as_object()?;
        if !obj.contains_key("id") {
            return None;
        }

        let msg_id = obj.get("id").cloned().unwrap_or(Value::Null);
        let method = obj.get("method").and_then(Value::as_str).unwrap_or("");
        let params = obj
            .get("params")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        match method {
            "initialize" => {
                let client_ver = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let negotiated = negotiate_protocol_version(client_ver);
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": negotiated,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": {
                            "name": SERVICE_NAME,
                            "version": env!("CARGO_PKG_VERSION")
                        },
                        "instructions": SERVER_INSTRUCTIONS
                    }
                }))
            }
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": { "tools": self.tools_list_value() }
            })),
            "tools/call" => {
                let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
                    return Some(jsonrpc_error(
                        &msg_id,
                        -32602,
                        "Invalid tools/call parameters",
                    ));
                };
                let tool_args = match params.get("arguments") {
                    None | Some(Value::Null) => Map::new(),
                    Some(Value::Object(map)) => map.clone(),
                    Some(_) => {
                        return Some(jsonrpc_error(
                            &msg_id,
                            -32602,
                            "Invalid tools/call parameters",
                        ));
                    }
                };

                match self.handle_tool_call(tool_name, &tool_args) {
                    Ok(result) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": result
                    })),
                    Err(DomainError::UnknownTool(msg)) => {
                        Some(jsonrpc_error(&msg_id, -32601, &msg))
                    }
                    Err(DomainError::InvalidParam(msg)) => {
                        Some(jsonrpc_error(&msg_id, -32602, &msg))
                    }
                    Err(DomainError::Execution(msg)) => Some(json!({
                        "jsonrpc": "2.0",
                        "id": msg_id,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": format!("Execution error: {msg}") }]
                        }
                    })),
                }
            }
            _ => Some(jsonrpc_error(
                &msg_id,
                -32601,
                &format!("Method not found: {method}"),
            )),
        }
    }

    /// Executes one of the Antigravity bridge tools and returns an MCP `CallToolResult`.
    ///
    /// # Errors
    /// Returns [`DomainError`] for unknown tools, invalid arguments, or subprocess spawn failures.
    pub fn handle_tool_call(
        &self,
        name: &str,
        arguments: &Map<String, Value>,
    ) -> Result<Value, DomainError> {
        match name {
            "agy_server_status" => self.execute_server_status(arguments),
            "agy_ask_readonly" => self.execute_agy_headless(arguments, true),
            "agy_run_task" => self.execute_agy_headless(arguments, false),
            "agy_cloudflare_tunnel" => self.execute_cloudflare_tunnel_tool(arguments),
            "agy_write_files" => self.execute_write_files_tool(arguments),
            "agy_run_command" => self.execute_run_command_tool(arguments),
            "agy_run_readonly_command" => self.execute_run_readonly_command_tool(arguments),
            "agy_ssh_exec" => self.execute_ssh_exec_tool(arguments),
            "agy_cleanup" => self.execute_cleanup_tool(arguments),
            other => Err(DomainError::UnknownTool(format!("Unknown tool: {other}"))),
        }
    }

    fn execute_cleanup_tool(&self, arguments: &Map<String, Value>) -> Result<Value, DomainError> {
        let cfg = self.config_snapshot();
        let dry_run = arguments
            .get("dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let wants_reload = arguments
            .get("reload_bridge")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if wants_reload && !dry_run && !self.is_http_listener_started() {
            return Err(DomainError::InvalidParam(
                "reload_bridge is only permitted in standalone --serve HTTP daemon mode"
                    .to_string(),
            ));
        }

        let mut report = execute_cleanup(&cfg, self.runner.as_ref(), arguments)?;
        if report.reload_scheduled {
            if let Some(ref dir) = self.base_dir {
                let mut reloaded = load_bridge_config(dir);
                reloaded.host.clone_from(&cfg.host);
                reloaded.port = cfg.port;
                let hosts_joined = reloaded.ssh_allowed_hosts.join(", ");
                let new_sec = reloaded.mcp_secret.clone();
                self.update_runtime_config(reloaded, new_sec);
                report.actions.push(CleanupActionEntry {
                    action: "live_config_reload".to_string(),
                    target: dir.display().to_string(),
                    status: format!("reloaded_in_memory (ssh_allowed_hosts: [{hosts_joined}])"),
                    bytes_freed: 0,
                });
            }
            let supervised = std::env::var("AGY_SUPERVISED_DAEMON")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if supervised {
                std::thread::spawn(|| {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    std::process::exit(0);
                });
            } else {
                for entry in &mut report.actions {
                    if entry.action == "reload_bridge" {
                        entry.status = "reloaded_in_memory_zero_downtime".to_string();
                    }
                }
            }
        }
        let pretty = serde_json::to_string_pretty(&report).unwrap_or_default();
        Ok(json!({
            "isError": false,
            "content": [{ "type": "text", "text": pretty }]
        }))
    }

    fn execute_ssh_exec_tool(&self, arguments: &Map<String, Value>) -> Result<Value, DomainError> {
        let cfg = self.config_snapshot();
        let raw_host = arguments.get("host").and_then(Value::as_str).unwrap_or("");
        let host = validate_ssh_host(raw_host, &cfg.ssh_allowed_hosts)?;

        let upload_pair = validate_ssh_upload_pair(
            arguments.get("upload_src").and_then(Value::as_str),
            arguments.get("upload_dst").and_then(Value::as_str),
            &cfg.default_workdir,
            &cfg.allowed_root,
        )?;

        let raw_cmd = arguments
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if raw_cmd.is_empty() && upload_pair.is_none() {
            return Err(DomainError::InvalidParam(
                "'command' must be a non-empty string when 'upload_src'/'upload_dst' are not provided"
                    .to_string(),
            ));
        }
        let validated_cmd = if raw_cmd.is_empty() {
            None
        } else {
            Some(validate_remote_command(raw_cmd)?)
        };

        let max_t = cfg
            .max_timeout_sec
            .clamp(MIN_CMD_TIMEOUT_SEC, MAX_SSH_TIMEOUT_SEC);
        let timeout_sec = arguments
            .get("timeout_sec")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_SSH_TIMEOUT_SEC)
            .clamp(MIN_CMD_TIMEOUT_SEC, max_t);

        if let Some((ref src_file, ref dst_remote)) = upload_pair {
            let scp_args = vec![
                "-o".to_string(),
                "BatchMode=yes".to_string(),
                "-o".to_string(),
                "ConnectTimeout=15".to_string(),
                "-q".to_string(),
                "--".to_string(),
                src_file.display().to_string(),
                format!("{host}:{dst_remote}"),
            ];
            let scp_out =
                self.runner
                    .run_allowed_cmd("scp", &scp_args, &cfg.default_workdir, timeout_sec)?;
            if scp_out.timed_out || scp_out.exit_code != 0 {
                return Ok(format_command_tool_result(
                    &format!("scp_upload: {host}:{dst_remote}"),
                    &format!("SCP upload to '{host}:{dst_remote}' timed out after {timeout_sec}s."),
                    &scp_out,
                    cfg.max_output_chars,
                ));
            }
            if validated_cmd.is_none() {
                return Ok(json!({
                    "isError": false,
                    "content": [{
                        "type": "text",
                        "text": format!(
                            "[scp_upload: {host}:{dst_remote} | exit_code: 0]\n\nUploaded {} -> {host}:{dst_remote}",
                            src_file.display()
                        )
                    }]
                }));
            }
        }

        let command = validated_cmd.unwrap_or_default();
        let ssh_args = vec![
            "-o".to_string(),
            "BatchMode=yes".to_string(),
            "-o".to_string(),
            "ConnectTimeout=15".to_string(),
            "-T".to_string(),
            "--".to_string(),
            host.to_string(),
            command.to_string(),
        ];

        let output =
            self.runner
                .run_allowed_cmd("ssh", &ssh_args, &cfg.default_workdir, timeout_sec)?;
        Ok(format_command_tool_result(
            &format!("ssh_host: {host}"),
            &format!("SSH command on '{host}' timed out after {timeout_sec}s."),
            &output,
            cfg.max_output_chars,
        ))
    }

    fn execute_run_command_tool(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<Value, DomainError> {
        let raw_cmd = arguments
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("");
        let approved = parse_and_approve_command(raw_cmd)?;
        self.execute_approved_command(&approved, arguments)
    }

    fn execute_run_readonly_command_tool(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<Value, DomainError> {
        let raw_cmd = arguments
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("");
        let approved = crate::cmd_guard_readonly::parse_and_approve_readonly_command(raw_cmd)?;
        self.execute_approved_command(&approved, arguments)
    }

    fn execute_approved_command(
        &self,
        approved: &crate::cmd_guard::ApprovedCommand,
        arguments: &Map<String, Value>,
    ) -> Result<Value, DomainError> {
        let cfg = self.config_snapshot();
        let workdir = cfg.resolve_workdir(arguments.get("workdir").and_then(Value::as_str))?;

        let max_t = cfg
            .max_timeout_sec
            .clamp(MIN_CMD_TIMEOUT_SEC, MAX_CMD_TIMEOUT_SEC);
        let timeout_sec = arguments
            .get("timeout_sec")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_CMD_TIMEOUT_SEC)
            .clamp(MIN_CMD_TIMEOUT_SEC, max_t);

        let output = self.runner.run_allowed_cmd(
            &approved.program,
            &approved.args,
            &workdir,
            timeout_sec,
        )?;
        Ok(format_command_tool_result(
            &format!("workdir: {}", workdir.display()),
            &format!(
                "Command timed out after {timeout_sec}s in {}.",
                workdir.display()
            ),
            &output,
            cfg.max_output_chars,
        ))
    }

    fn execute_write_files_tool(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<Value, DomainError> {
        let cfg = self.config_snapshot();
        let report = execute_write_files(&cfg, arguments)?;
        let pretty = serde_json::to_string_pretty(&report).unwrap_or_default();
        Ok(json!({
            "isError": false,
            "content": [{ "type": "text", "text": pretty }]
        }))
    }

    fn execute_cloudflare_tunnel_tool(
        &self,
        arguments: &Map<String, Value>,
    ) -> Result<Value, DomainError> {
        let action = arguments
            .get("action")
            .and_then(Value::as_str)
            .map_or("status", str::trim);

        let status = match action {
            "status" => self.cloudflare_status(false),
            "start" => {
                let token = arguments.get("tunnel_token").and_then(Value::as_str);
                let hostname = arguments.get("public_hostname").and_then(Value::as_str);
                self.start_cloudflare_tunnel(token, hostname)
                    .map_err(DomainError::Execution)?
            }
            "stop" => self.stop_cloudflare_tunnel(),
            other => {
                return Err(DomainError::InvalidParam(format!(
                    "Invalid action '{other}' (expected status, start, or stop)"
                )));
            }
        };

        let pretty = serde_json::to_string_pretty(&status).unwrap_or_default();
        Ok(json!({
            "isError": false,
            "content": [{ "type": "text", "text": pretty }]
        }))
    }

    fn execute_server_status(&self, arguments: &Map<String, Value>) -> Result<Value, DomainError> {
        let cfg = self.config_snapshot();
        let raw_workdir = arguments.get("workdir").and_then(Value::as_str);
        let workdir = cfg.resolve_workdir(raw_workdir)?;

        let projects = self.runner.list_top_dirs(&cfg.allowed_root, MAX_TOP_DIRS);
        let agy_ver = self
            .runner
            .run_short_cmd(&cfg.agy_bin, &["--version"], &workdir, 10);
        let rc_status =
            self.runner
                .run_short_cmd(&cfg.agy_bin, &["remote-control", "status"], &workdir, 10);
        let git_status = if self.runner.is_git_repo(&workdir) {
            self.runner
                .run_short_cmd("git", &["status", "-sb"], &workdir, 10)
        } else {
            "(not a git repository)".to_string()
        };

        let projects_str = if projects.is_empty() {
            "(none)".to_string()
        } else {
            projects.join(", ")
        };
        let workdir_name = workdir.file_name().map_or_else(
            || workdir.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );

        let report = format!(
            "Host allowed root: {}\n\
Active workdir: {}\n\
agy binary ({}): {}\n\
remote-control daemon: {}\n\
Top directories: {}\n\
Git status ({}):\n{}",
            cfg.allowed_root.display(),
            workdir.display(),
            cfg.agy_bin,
            agy_ver,
            rc_status,
            projects_str,
            workdir_name,
            git_status,
        );

        Ok(json!({
            "isError": false,
            "content": [{ "type": "text", "text": report }]
        }))
    }

    fn execute_agy_headless(
        &self,
        arguments: &Map<String, Value>,
        readonly_plan: bool,
    ) -> Result<Value, DomainError> {
        let cfg = self.config_snapshot();
        let prompt = arguments
            .get("prompt")
            .and_then(Value::as_str)
            .map_or("", str::trim);
        if prompt.is_empty() {
            return Err(DomainError::InvalidParam(
                "'prompt' must be a non-empty string".to_string(),
            ));
        }

        let workdir = cfg.resolve_workdir(arguments.get("workdir").and_then(Value::as_str))?;
        let timeout_sec = cfg.clamp_timeout(arguments.get("timeout_sec").and_then(Value::as_u64));
        let cmd_args = build_agy_args(prompt, timeout_sec, readonly_plan, arguments, &cfg)?;

        let output = self.runner.run_agy(
            &cfg.agy_bin,
            &cmd_args,
            &workdir,
            timeout_sec.saturating_add(15),
        )?;

        if output.timed_out {
            return Ok(json!({
                "isError": true,
                "content": [{
                    "type": "text",
                    "text": format!("agy timed out after {timeout_sec}s in {}.", workdir.display())
                }]
            }));
        }

        Ok(format_agy_output(&workdir, &output, cfg.max_output_chars))
    }
}
