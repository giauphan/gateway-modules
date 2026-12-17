//! Application Layer: `BridgeService` orchestrating MCP JSON-RPC 2.0 dispatch
//! and Antigravity CLI (`agy`) tool invocations.

use crate::cleanup::execute_cleanup;
use crate::cmd_guard::{
    parse_and_approve_command, validate_ssh_exec, DEFAULT_CMD_TIMEOUT_SEC, DEFAULT_SSH_TIMEOUT_SEC,
    MAX_CMD_TIMEOUT_SEC, MAX_SSH_TIMEOUT_SEC, MIN_CMD_TIMEOUT_SEC,
};
use crate::domain::{
    is_mcp_request_authorized, mask_secret_preview, negotiate_protocol_version, tools_schema,
    truncate_text, BridgeConfig, DomainError, ReasoningEffort, SafeSlug, MAX_TOP_DIRS,
    SERVER_INSTRUCTIONS, SERVICE_NAME,
};
use crate::files::execute_write_files;
use crate::ports::CommandRunner;
use crate::tunnel::{CloudflareTunnelManager, TunnelStatus};
use serde_json::{json, Map, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

/// Core application service coordinating MCP Streamable HTTP & Toolcase Gateway calls.
pub struct BridgeService<R: CommandRunner> {
    config: RwLock<BridgeConfig>,
    secret: RwLock<String>,
    runner: Arc<R>,
    tunnel: CloudflareTunnelManager,
    http_listener_started: AtomicBool,
}

impl<R: CommandRunner> BridgeService<R> {
    #[must_use]
    pub fn new(config: BridgeConfig, secret: String, runner: Arc<R>) -> Self {
        Self {
            config: RwLock::new(config),
            secret: RwLock::new(secret),
            runner,
            tunnel: CloudflareTunnelManager::new(),
            http_listener_started: AtomicBool::new(false),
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

    /// Executes one of the 3 Antigravity bridge tools and returns an MCP `CallToolResult`.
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

        let report = execute_cleanup(&cfg, self.runner.as_ref(), arguments)?;
        if report.reload_scheduled {
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(500));
                std::process::exit(0);
            });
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
        let raw_cmd = arguments
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("");
        let (host, command) = validate_ssh_exec(raw_host, raw_cmd, &cfg.ssh_allowed_hosts)?;

        let max_t = cfg
            .max_timeout_sec
            .clamp(MIN_CMD_TIMEOUT_SEC, MAX_SSH_TIMEOUT_SEC);
        let timeout_sec = arguments
            .get("timeout_sec")
            .and_then(Value::as_u64)
            .unwrap_or(DEFAULT_SSH_TIMEOUT_SEC)
            .clamp(MIN_CMD_TIMEOUT_SEC, max_t);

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
        let cfg = self.config_snapshot();
        let raw_cmd = arguments
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("");
        let approved = parse_and_approve_command(raw_cmd)?;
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

fn build_agy_args(
    prompt: &str,
    timeout_sec: u64,
    readonly_plan: bool,
    arguments: &Map<String, Value>,
    cfg: &BridgeConfig,
) -> Result<Vec<String>, DomainError> {
    let mut cmd_args: Vec<String> = Vec::with_capacity(14);
    cmd_args.push("-p".to_string());
    cmd_args.push(prompt.to_string());
    cmd_args.push("--output-format".to_string());
    cmd_args.push("json".to_string());
    cmd_args.push("--print-timeout".to_string());
    cmd_args.push(format!("{timeout_sec}s"));

    if readonly_plan {
        cmd_args.push("--mode".to_string());
        cmd_args.push("plan".to_string());
    }

    if let Some(conv_raw) = arguments
        .get("conversation_id")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let slug = SafeSlug::parse(conv_raw, "conversation_id")?;
        cmd_args.push("--conversation".to_string());
        cmd_args.push(slug.as_str().to_string());
    }

    if let Some(model_raw) = arguments
        .get("model")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let slug = SafeSlug::parse(model_raw, "model slug")?;
        cmd_args.push("--model".to_string());
        cmd_args.push(slug.as_str().to_string());
    }

    if let Some(effort_raw) = arguments
        .get("effort")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        let effort = ReasoningEffort::parse(effort_raw)?;
        cmd_args.push("--effort".to_string());
        cmd_args.push(effort.as_str().to_string());
    }

    let auto_approve = arguments
        .get("auto_approve")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !readonly_plan && auto_approve && cfg.allow_skip_permissions {
        cmd_args.push("--dangerously-skip-permissions".to_string());
    }

    Ok(cmd_args)
}

fn format_agy_output(
    workdir: &std::path::Path,
    output: &crate::domain::CommandOutput,
    max_output_chars: usize,
) -> Value {
    let stdout = output.stdout.trim();
    let stderr = output.stderr.trim();

    if let Some(parsed_obj) = parse_last_json_object(stdout) {
        let status = parsed_obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN");
        let conv_id = parsed_obj
            .get("conversation_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        let duration = parsed_obj.get("duration_seconds").and_then(|v| {
            if v.is_null() {
                None
            } else {
                Some(v.to_string())
            }
        });
        let response_body = parsed_obj
            .get("response")
            .or_else(|| parsed_obj.get("error"))
            .map_or_else(String::new, |v| match v {
                Value::String(s) => s.clone(),
                other => other.to_string(),
            });

        let mut header_parts = Vec::with_capacity(4);
        header_parts.push(format!("workdir: {}", workdir.display()));
        header_parts.push(format!("status: {status}"));
        if !conv_id.is_empty() {
            header_parts.push(format!("conversation_id: {conv_id}"));
        }
        if let Some(dur) = duration {
            header_parts.push(format!("duration_s: {dur}"));
        }

        let mut formatted = format!(
            "[{}]\n\n{}",
            header_parts.join(" | "),
            truncate_text(response_body.trim(), max_output_chars)
        );
        if !stderr.is_empty() && status != "SUCCESS" {
            formatted.push_str("\n\n[stderr]\n");
            formatted.push_str(&truncate_text(stderr, 3000));
        }

        return json!({
            "isError": status != "SUCCESS" || output.exit_code != 0,
            "content": [{ "type": "text", "text": formatted }]
        });
    }

    let combined = match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => "(empty output)".to_string(),
        (false, true) => stdout.to_string(),
        (true, false) => stderr.to_string(),
        (false, false) => format!("{stdout}\n\n{stderr}"),
    };
    let truncated = truncate_text(&combined, max_output_chars);

    json!({
        "isError": output.exit_code != 0,
        "content": [{
            "type": "text",
            "text": format!(
                "[workdir: {} | exit_code: {}]\n\n{}",
                workdir.display(),
                output.exit_code,
                truncated
            )
        }]
    })
}

fn format_command_tool_result(
    scope_label: &str,
    timeout_message: &str,
    output: &crate::domain::CommandOutput,
    max_output_chars: usize,
) -> Value {
    if output.timed_out {
        return json!({
            "isError": true,
            "content": [{ "type": "text", "text": timeout_message }]
        });
    }

    let stdout = output.stdout.trim();
    let stderr = output.stderr.trim();
    let body = match (stdout.is_empty(), stderr.is_empty()) {
        (true, true) => "(no output)".to_string(),
        (false, true) => stdout.to_string(),
        (true, false) => format!("[stderr]\n{stderr}"),
        (false, false) => format!("{stdout}\n\n[stderr]\n{stderr}"),
    };
    let truncated = truncate_text(&body, max_output_chars);

    json!({
        "isError": output.exit_code != 0,
        "content": [{
            "type": "text",
            "text": format!("[{scope_label} | exit_code: {}]\n\n{truncated}", output.exit_code)
        }]
    })
}

fn parse_last_json_object(stdout: &str) -> Option<Map<String, Value>> {
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) {
                return Some(map);
            }
        }
    }
    None
}

#[must_use]
pub fn jsonrpc_error(id: &Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}
