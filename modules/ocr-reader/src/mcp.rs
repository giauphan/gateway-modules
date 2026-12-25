//! MCP tool schema declarations and execution adapter for Toolcase Gateway.

use crate::domain::{EngineChoice, ImageSource, OcrMode, OcrRequest, PreprocessPreset};
use crate::rpc::domain_error_http_status;
use crate::service::OcrService;
use serde_json::{json, Value};

/// Returns MCP tool descriptors exposed by `ocr-reader`.
#[must_use]
pub fn get_mcp_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "read_image",
                "description": "Read text, numbers, codes, or structured bounding boxes from an image (base64, data URI, or SSRF-safe URL).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "image_base64": { "type": "string" },
                        "image_url": { "type": "string" },
                        "mode": { "type": "string", "enum": ["auto", "number", "alphanumeric", "code", "text", "structured"] },
                        "lang": { "type": "string" },
                        "engine": { "type": "string", "enum": ["auto", "tesseract", "vision"] },
                        "whitelist": { "type": "string" },
                        "psm": { "type": "integer", "minimum": 0, "maximum": 13 },
                        "include_words": { "type": "boolean" },
                        "multi_pass": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "read_number",
                "description": "Extract numeric value(s) from an image (digits, counters, prices, numeric captchas).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "image_base64": { "type": "string" },
                        "image_url": { "type": "string" },
                        "allow_decimal": { "type": "boolean" },
                        "engine": { "type": "string", "enum": ["auto", "tesseract", "vision"] }
                    }
                }
            },
            {
                "name": "get_status",
                "description": "Return OCR module health, Tesseract version, installed language packs, limits, and Vision fallback status.",
                "inputSchema": { "type": "object", "properties": {} }
            }
        ]
    })
}

/// Handles a Streamable HTTP JSON-RPC 2.0 MCP request (`POST /mcp`).
#[must_use]
pub fn handle_mcp_jsonrpc(payload: &Value, service: &OcrService) -> (u16, Value) {
    let rpc_id = payload.get("id").cloned().unwrap_or(Value::Null);
    let method = payload
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let params = payload.get("params").unwrap_or(&Value::Null);

    match method {
        "initialize" => (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "ocr-reader",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }
            }),
        ),
        "notifications/initialized" | "notifications/cancelled" | "ping" => (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": {}
            }),
        ),
        "tools/list" => (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": get_mcp_tools_list()
            }),
        ),
        "tools/call" => {
            let (_status, res) = handle_mcp_tool_call(params, service);
            (
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "result": res
                }),
            )
        }
        _ => (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {method}")
                }
            }),
        ),
    }
}

/// Executes an MCP `tools/call` payload (`{"name": "...", "arguments": {...}}`).
#[must_use]
pub fn handle_mcp_tool_call(payload: &Value, service: &OcrService) -> (u16, Value) {
    let raw_name = payload
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let name = raw_name.strip_prefix("ocr-reader__").unwrap_or(raw_name);
    let args = payload.get("arguments").unwrap_or(&Value::Null);

    match name {
        "get_status" => {
            let status = service.status();
            let config = service.public_config();
            let body = json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "engines": status,
                "config": config,
            });
            (200, wrap_mcp_text(&body, false))
        }
        "read_image" => run_ocr_tool(args, None, service),
        "read_number" => run_ocr_tool(args, Some(OcrMode::Number), service),
        _ => (
            404,
            wrap_mcp_text(
                &json!({ "ok": false, "error": format!("unknown tool '{raw_name}'") }),
                true,
            ),
        ),
    }
}

fn run_ocr_tool(args: &Value, forced_mode: Option<OcrMode>, service: &OcrService) -> (u16, Value) {
    let source = if let Some(b64) = args
        .get("image_base64")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        ImageSource::Base64(b64.to_string())
    } else if let Some(url) = args
        .get("image_url")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        ImageSource::Url(url.to_string())
    } else {
        return (
            400,
            wrap_mcp_text(
                &json!({ "ok": false, "code": "invalid_request", "error": "provide image_base64 or image_url" }),
                true,
            ),
        );
    };

    let mode = forced_mode.unwrap_or_else(|| {
        args.get("mode")
            .and_then(Value::as_str)
            .map_or(OcrMode::Auto, OcrMode::parse_lossy)
    });
    let engine = args
        .get("engine")
        .and_then(Value::as_str)
        .map_or(EngineChoice::Auto, EngineChoice::parse_lossy);
    let preprocess = args
        .get("preprocess")
        .and_then(Value::as_str)
        .map_or(PreprocessPreset::Auto, PreprocessPreset::parse_lossy);
    let psm = args
        .get("psm")
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok());

    let req = OcrRequest {
        source,
        mode,
        engine,
        lang: args
            .get("lang")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        psm,
        whitelist: args
            .get("whitelist")
            .and_then(Value::as_str)
            .map(ToString::to_string),
        allow_decimal: args
            .get("allow_decimal")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        preprocess,
        crop: None,
        min_confidence: None,
        include_words: args
            .get("include_words")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        multi_pass: args
            .get("multi_pass")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    };

    match service.recognize(&req) {
        Ok(res) => {
            let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({ "ok": true }));
            (200, wrap_mcp_text(&val, false))
        }
        Err(err) => (
            domain_error_http_status(&err),
            wrap_mcp_text(
                &json!({ "ok": false, "code": err.error_code(), "error": err.to_string() }),
                true,
            ),
        ),
    }
}

fn wrap_mcp_text(payload: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "isError": is_error,
        "content": [
            {
                "type": "text",
                "text": text
            }
        ]
    })
}
