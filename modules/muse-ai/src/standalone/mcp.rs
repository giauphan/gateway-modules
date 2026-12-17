//! Model Context Protocol (MCP) tool definitions and dispatcher for standalone `muse-ai`.
use std::sync::Arc;

use super::rpc::make_json_resp;
use super::service::{rewrite_mount_urls, MuseStandaloneService, DEFAULT_MOUNT_PREFIX, MODULE_ID};
use super::skill_memory_routes::parse_memory_record_from_json;
use crate::providers::museai::accounts::MuseAccount;
use crate::providers::museai::media::ArtifactWait;
use crate::providers::museai::memory::{
    list_video_memories, recall_video_memory, save_video_memory,
};
use crate::providers::museai::skills::{
    list_bootstrapped_accounts, list_video_skills, BUILTIN_SKILL_PACK_VERSION,
};
use serde_json::{json, Value};

pub fn get_mcp_tools_list() -> Value {
    json!([
        {
            "name": "chat",
            "description": "Send a chat prompt (or multi-turn continuation via reply_thread_id) to Muse AI over Noise XX encrypted CVM transport with automatic account pool failover.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "description": "User prompt text" },
                    "reply_thread_id": { "type": "string", "description": "Optional existing Muse thread/session ID for multi-turn continuation" },
                    "model": { "type": "string", "description": "Model alias (default: muse)" }
                },
                "required": ["prompt"]
            }
        },
        {
            "name": "create_image",
            "description": "Create or enqueue a Muse AI image generation job (supports async background queue or synchronous wait).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "description": "Image generation prompt" },
                    "model": { "type": "string", "description": "Image model (default: nano-banana-pro)" },
                    "aspect_ratio": { "type": "string", "description": "Aspect ratio (1:1, 16:9, 9:16, 4:3, 3:4)" },
                    "wait": { "type": "boolean", "description": "Wait synchronously for completion (default: false — returns async job ID immediately)" },
                    "idempotency_key": { "type": "string", "description": "Optional idempotency submission key" }
                },
                "required": ["prompt"]
            }
        },
        {
            "name": "get_image_job",
            "description": "Retrieve status and resolved media URL for an image generation job by ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Image job ID" }
                },
                "required": ["id"]
            }
        },
        {
            "name": "create_video",
            "description": "Create or enqueue a Muse AI video generation job (single <=10s clip or multi-scene up to 60s FFmpeg-stitched video with cross-account continuity memory).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "prompt": { "type": "string", "description": "Video generation prompt or multi-scene screenplay" },
                    "aspect_ratio": { "type": "string", "description": "Aspect ratio (16:9, 9:16, 1:1, 4:3, 5:4)" },
                    "duration": { "type": "integer", "description": "Target duration in seconds (1..=60; >10s auto-expands into stitched multi-scene plan)" },
                    "negative_prompt": { "type": "string", "description": "Optional negative prompt" },
                    "image_url": { "type": "string", "description": "Optional HTTPS, data:image/*, or internal image attachment URL" },
                    "parent_id": { "type": "string", "description": "Optional parent video job ID for revision editing" },
                    "memory_key": { "type": "string", "description": "Optional continuity memory key (e.g. 'series:fox-stones') shared across scenes and pooled accounts" },
                    "use_memory": { "type": "boolean", "description": "Enable persistent cross-account video continuity memory & I2V Motion Delta compilation (default: true)" },
                    "character_bible": { "type": "string", "description": "Optional character identity, wardrobe, and facial traits anchor persisted into video memory" },
                    "style_grade": { "type": "string", "description": "Optional color grade, lighting, and visual aesthetic anchor persisted into video memory" },
                    "wait": { "type": "boolean", "description": "Wait synchronously for completion (default: false — enqueues async background job)" }
                },
                "required": ["prompt"]
            }
        },
        {
            "name": "get_video_job",
            "description": "Retrieve status, multi-scene progress, revision history, and media URL for a video job by ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Video job ID" }
                },
                "required": ["id"]
            }
        },
        {
            "name": "import_har_session",
            "description": "Extract Muse AI session cookies, WebSocket tokens, and VM ID from an inline .har JSON string or file path, persist to SQLite & MuseAccountPool, and auto-bootstrap video skills.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "har_content": { "type": "string", "description": "Inline .har JSON or raw Cookie header text" },
                    "label": { "type": "string", "description": "Optional human-readable account label" },
                    "account_id": { "type": "string", "description": "Optional account ID to upsert" }
                },
                "required": ["har_content"]
            }
        },
        {
            "name": "list_accounts",
            "description": "List all pooled Muse AI accounts with masked credentials, active concurrency leases, and cooldown state.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "upsert_accounts",
            "description": "Add or update one or more Muse AI accounts in the multi-account pool, auto-bootstrap video skills, and persist to SQLite.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "accounts": {
                        "type": "array",
                        "description": "Array of account objects ({id, label, cookie, base_url, ws_url, vm_id, proxy_url, enabled})",
                        "items": { "type": "object" }
                    }
                },
                "required": ["accounts"]
            }
        },
        {
            "name": "remove_account",
            "description": "Remove a Muse AI account by ID from the pool and SQLite storage.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Account ID to remove" }
                },
                "required": ["id"]
            }
        },
        {
            "name": "cleanup_threads",
            "description": "Run a retention cleanup cycle across remote CVM sessions, local tracked threads, expired image_jobs, expired video_jobs, and multi-scene intermediate artifacts.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "older_than_secs": { "type": "integer", "description": "TTL threshold in seconds (0 purges all completed jobs & expired threads)" }
                }
            }
        },
        {
            "name": "list_video_skills",
            "description": "List built-in and custom video production SKILL.md modules (Director Dramaturgy, Continuity I2V Delta, Audio Dialogue Isolation) and per-account bootstrap status.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "recall_video_memory",
            "description": "Recall a cross-account persistent VideoMemoryRecord (Character Bible, Style Grade, Camera Lens, Monotonic Prop State, and last frame) by memory_key, or list recent memories.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "memory_key": { "type": "string", "description": "Memory key to recall (omit to list recent video memories)" },
                    "limit": { "type": "integer", "description": "Maximum memories to list when memory_key is omitted (default: 20)" }
                }
            }
        },
        {
            "name": "save_video_memory",
            "description": "Create or update a persistent cross-account VideoMemoryRecord in SQLite so multi-scene and multi-episode video renders preserve character, style, and prop continuity across account rotation.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "memory_key": { "type": "string", "description": "Unique continuity memory key (e.g. 'series:fox-stones')" },
                    "scope": { "type": "string", "description": "Memory scope (default: 'series')" },
                    "character_bible": { "type": "string", "description": "Locked character anatomy, wardrobe, and facial features" },
                    "style_grade": { "type": "string", "description": "Locked color grade, lighting mood, and rendering aesthetic" },
                    "camera_lens_anchor": { "type": "string", "description": "Camera lens & movement style anchor" },
                    "voice_profile": { "type": "string", "description": "Narrator / character voice profile" },
                    "prop_state_json": { "type": "string", "description": "JSON snapshot of monotonic prop & scene state" },
                    "last_frame_path": { "type": "string", "description": "Optional last continuity frame or clip path" },
                    "last_scene_index": { "type": "integer", "description": "Last completed scene index" }
                },
                "required": ["memory_key"]
            }
        }
    ])
}

const SUPPORTED_MCP_VERSIONS: &[&str] = &[
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];

fn make_empty_mcp_resp(status: u16) -> Value {
    json!({
        "status": status,
        "headers": {
            "x-content-type-options": "nosniff",
            "x-module-engine": "rust-native",
            "x-module-id": MODULE_ID
        },
        "body": ""
    })
}

fn strip_module_tool_prefix(raw: &str) -> &str {
    raw.strip_prefix("muse-ai__")
        .or_else(|| raw.strip_prefix("muse_ai__"))
        .unwrap_or(raw)
        .trim()
}

pub fn handle_mcp_tool_request(
    service: &MuseStandaloneService,
    body: &Value,
    header_tool: Option<&str>,
    mount_prefix: &str,
) -> Value {
    let mount = if mount_prefix.is_empty() {
        DEFAULT_MOUNT_PREFIX
    } else {
        mount_prefix
    };

    if let Some(batch) = body.as_array() {
        if batch.is_empty() {
            return make_json_resp(
                400,
                json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": { "code": -32600, "message": "Invalid Request: empty batch" }
                }),
            );
        }
        let mut responses = Vec::with_capacity(batch.len());
        for item in batch {
            if item.get("method").is_some() && item.get("id").is_none() {
                continue;
            }
            let single = handle_mcp_tool_request(service, item, header_tool, mount);
            if let Some(raw_body) = single.get("body").and_then(Value::as_str) {
                if let Ok(val) = serde_json::from_str::<Value>(raw_body) {
                    responses.push(val);
                }
            }
        }
        if responses.is_empty() {
            return make_empty_mcp_resp(202);
        }
        return make_json_resp(200, Value::Array(responses));
    }

    if let Some(method) = body.get("method").and_then(Value::as_str) {
        let Some(id) = body.get("id").cloned() else {
            return make_empty_mcp_resp(202);
        };
        return match method {
            "initialize" => {
                let requested = body
                    .get("params")
                    .and_then(|p| p.get("protocolVersion"))
                    .and_then(Value::as_str)
                    .unwrap_or("2024-11-05");
                let negotiated = if SUPPORTED_MCP_VERSIONS.contains(&requested) {
                    requested
                } else {
                    "2024-11-05"
                };
                make_json_resp(
                    200,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "protocolVersion": negotiated,
                            "serverInfo": { "name": MODULE_ID, "version": env!("CARGO_PKG_VERSION") },
                            "capabilities": { "tools": {} }
                        }
                    }),
                )
            }
            "notifications/initialized" | "initialized" | "ping" => {
                make_json_resp(200, json!({ "jsonrpc": "2.0", "id": id, "result": {} }))
            }
            m if m.starts_with("notifications/") => {
                make_json_resp(200, json!({ "jsonrpc": "2.0", "id": id, "result": {} }))
            }
            "tools/list" => make_json_resp(
                200,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "tools": get_mcp_tools_list() }
                }),
            ),
            "tools/call" => {
                let params = body.get("params").unwrap_or(&Value::Null);
                let raw_name = params
                    .get("name")
                    .and_then(Value::as_str)
                    .or(header_tool)
                    .unwrap_or("");
                let clean_name = strip_module_tool_prefix(raw_name);
                let call_args = params
                    .get("arguments")
                    .filter(|v| v.is_object())
                    .unwrap_or(params);
                let outcome = match execute_tool(service, clean_name, call_args, mount) {
                    Ok(mut result) => {
                        rewrite_mount_urls(&mut result, mount);
                        json!({
                            "isError": false,
                            "content": [{
                                "type": "text",
                                "text": serde_json::to_string_pretty(&result).unwrap_or_default()
                            }]
                        })
                    }
                    Err((_status, msg)) => json!({
                        "isError": true,
                        "content": [{ "type": "text", "text": format!("Error: {msg}") }]
                    }),
                };
                make_json_resp(
                    200,
                    json!({ "jsonrpc": "2.0", "id": id, "result": outcome }),
                )
            }
            _ => make_json_resp(
                400,
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32601, "message": format!("Unsupported MCP method: {method}") }
                }),
            ),
        };
    }

    let raw_tool_name = header_tool
        .filter(|s| !s.trim().is_empty())
        .or_else(|| body.get("name").and_then(Value::as_str))
        .or_else(|| body.get("tool").and_then(Value::as_str))
        .unwrap_or("");
    let tool_name = strip_module_tool_prefix(raw_tool_name);
    let args = body
        .get("arguments")
        .or_else(|| body.get("params"))
        .filter(|v| v.is_object())
        .unwrap_or(body);

    match execute_tool(service, tool_name, args, mount) {
        Ok(mut result) => {
            rewrite_mount_urls(&mut result, mount);
            make_json_resp(
                200,
                json!({
                    "tool": tool_name,
                    "isError": false,
                    "result": result,
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string_pretty(&result).unwrap_or_default()
                    }]
                }),
            )
        }
        Err((status, msg)) => make_json_resp(
            status,
            json!({
                "tool": tool_name,
                "isError": true,
                "error": msg,
                "content": [{ "type": "text", "text": format!("Error: {msg}") }]
            }),
        ),
    }
}

fn execute_tool(
    service: &MuseStandaloneService,
    tool_name: &str,
    args: &Value,
    _mount: &str,
) -> Result<Value, (u16, String)> {
    let cfg = service.config();
    match tool_name {
        "chat" => {
            let prompt = args
                .get("prompt")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| (400, "missing required 'prompt' string".to_string()))?;
            let mut chat_req = json!({
                "model": args.get("model").and_then(Value::as_str).unwrap_or("muse"),
                "messages": [{ "role": "user", "content": prompt }]
            });
            if let Some(tid) = args
                .get("reply_thread_id")
                .or_else(|| args.get("thread_id"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                chat_req["reply_thread_id"] = Value::String(tid.to_string());
            }
            let payload = serde_json::to_vec(&chat_req).unwrap_or_default();
            let raw = crate::providers::museai::request_museai_chat_completion_with_pool(
                &payload,
                &cfg,
                ArtifactWait::None,
                Some(service.pool()),
            )
            .map_err(|e| {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                (code, e.to_string())
            })?;
            serde_json::from_str(&raw).map_err(|e| (502, e.to_string()))
        }
        "create_image" => {
            let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(false);
            let payload = serde_json::to_vec(args).unwrap_or_default();
            let res = if wait {
                crate::providers::museai::create_image_with_pool(
                    &payload,
                    &cfg,
                    Some(Arc::clone(service.pool())),
                )
            } else {
                crate::providers::museai::submit_image_with_pool(
                    &payload,
                    &cfg,
                    Some(Arc::clone(service.pool())),
                    Some(service.image_queue().as_ref()),
                )
            };
            res.map_err(|e| {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                (code, e.to_string())
            })
        }
        "get_image_job" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or("").trim();
            let rec = crate::providers::museai::load_image_job(id).map_err(|e| {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                (code, e.to_string())
            })?;
            Ok(crate::providers::museai::image_job_response(&rec))
        }
        "create_video" => {
            let wait = args.get("wait").and_then(Value::as_bool).unwrap_or(false);
            let payload = serde_json::to_vec(args).unwrap_or_default();
            let pool = Arc::clone(service.pool());
            let res = if wait {
                crate::providers::museai::video::create_video_with_pool(&payload, &cfg, Some(pool))
            } else {
                crate::providers::museai::video::submit_video_with_pool(
                    &payload,
                    &cfg,
                    Some(pool),
                    Some(service.queue().as_ref()),
                )
            };
            res.map_err(|e| {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                (code, e.to_string())
            })
        }
        "get_video_job" => {
            let id = args.get("id").and_then(Value::as_str).unwrap_or("").trim();
            let rec = crate::providers::museai::load_video_job(id).map_err(|e| {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                (code, e.to_string())
            })?;
            let mut val = crate::providers::museai::video::video_job_status_json(&rec);
            crate::providers::museai::video::enrich_video_response_with_scenes(id, &mut val);
            Ok(val)
        }
        "import_har_session" => {
            let content = args
                .get("har_content")
                .or_else(|| args.get("har"))
                .and_then(Value::as_str)
                .ok_or_else(|| (400, "missing 'har_content' string".to_string()))?;
            let label = args.get("label").and_then(Value::as_str);
            let account_id = args.get("account_id").and_then(Value::as_str);
            service
                .import_har_bytes(content.as_bytes(), label, account_id)
                .map_err(|e| (400, e.to_string()))
        }
        "list_accounts" => {
            let summaries = service.pool().summaries();
            Ok(json!({
                "accounts": summaries,
                "count": summaries.len(),
                "healthy_count": service.pool().healthy_account_count(),
                "cooldown_count": service.pool().cooldown_count(),
                "in_flight": service.pool().total_in_flight(),
            }))
        }
        "upsert_accounts" => {
            let raw_arr = args
                .get("accounts")
                .cloned()
                .ok_or_else(|| (400, "missing 'accounts' array".to_string()))?;
            let accounts: Vec<MuseAccount> = serde_json::from_value(raw_arr)
                .map_err(|e| (400, format!("Invalid accounts: {e}")))?;
            let added = service
                .upsert_accounts_and_persist(accounts)
                .map_err(|e| (500, format!("Failed to persist accounts: {e}")))?;
            Ok(json!({
                "added": added,
                "total_accounts": service.pool().account_count(),
                "accounts": service.pool().summaries(),
            }))
        }
        "remove_account" => {
            let id = args
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| (400, "missing 'id'".to_string()))?;
            let removed = service
                .remove_account_and_persist(id)
                .map_err(|e| (500, format!("Failed to persist accounts: {e}")))?;
            Ok(json!({ "id": id, "removed": removed }))
        }
        "cleanup_threads" => {
            let ttl = args
                .get("older_than_secs")
                .or_else(|| args.get("ttl_secs"))
                .and_then(Value::as_u64)
                .unwrap_or(cfg.museai_thread_retention_secs);
            let (threads_purged, jobs_purged) =
                crate::providers::museai::cleanup_cycle_with_config(ttl, &cfg);
            Ok(json!({
                "retention_secs": ttl,
                "threads_purged": threads_purged,
                "jobs_purged": jobs_purged,
                "status": "completed"
            }))
        }
        "list_video_skills" => {
            let skills = list_video_skills();
            let bootstrapped = list_bootstrapped_accounts().unwrap_or_default();
            Ok(json!({
                "pack_version": BUILTIN_SKILL_PACK_VERSION,
                "count": skills.len(),
                "skills": skills,
                "bootstrapped_accounts": bootstrapped,
            }))
        }
        "recall_video_memory" => {
            if let Some(mk) = args
                .get("memory_key")
                .or_else(|| args.get("key"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let rec = recall_video_memory(mk).map_err(|e| (500, e.to_string()))?;
                Ok(json!({
                    "memory_key": mk,
                    "found": rec.is_some(),
                    "memory": rec,
                }))
            } else {
                let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(20) as usize;
                let items = list_video_memories(limit).map_err(|e| (500, e.to_string()))?;
                Ok(json!({
                    "count": items.len(),
                    "memories": items,
                }))
            }
        }
        "save_video_memory" => {
            let rec = parse_memory_record_from_json(None, args);
            let saved = save_video_memory(&rec).map_err(|e| {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                (code, e.to_string())
            })?;
            Ok(json!({ "status": "saved", "memory": saved }))
        }
        other => Err((404, format!("Unknown MCP tool '{other}'"))),
    }
}
