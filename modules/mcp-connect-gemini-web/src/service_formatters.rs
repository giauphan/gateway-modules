//! Pure formatting and argument-assembly helpers for `BridgeService` tool calls.

use crate::domain::{
    truncate_text, BridgeConfig, CommandOutput, DomainError, ReasoningEffort, SafeSlug,
};
use serde_json::{json, Map, Value};
use std::path::Path;

/// Builds CLI arguments for headless `agy -p` execution.
///
/// # Errors
/// Returns [`DomainError::InvalidParam`] if `conversation_id`, `model`, or `effort` fails validation.
pub fn build_agy_args(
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

#[must_use]
pub fn format_agy_output(workdir: &Path, output: &CommandOutput, max_output_chars: usize) -> Value {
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

#[must_use]
pub fn format_command_tool_result(
    scope_label: &str,
    timeout_message: &str,
    output: &CommandOutput,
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
