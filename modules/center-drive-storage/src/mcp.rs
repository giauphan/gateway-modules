//! Streamable HTTP JSON-RPC 2.0 MCP server and 13 declarative Drive storage tools.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::domain::{DomainError, FolderPlacementPolicy, MODULE_ID, MODULE_NAMESPACE};
use crate::ports::FileFilter;
use crate::service::{
    CenterDriveService, SaveFileRequest, UploadPayloadSource, UpsertAccountInput,
};

pub fn get_mcp_tools_list() -> Value {
    json!({
        "tools": [
            {
                "name": "get_storage_overview",
                "description": "Return aggregate Google Drive cluster capacity, free space, active load-balancing strategy, quota-downgrade alerts, and per-account quota health.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "start_drive_oauth_login",
                "description": "Start a Google Drive OAuth2 PKCE login flow (non-sensitive drive.file scope) and return the authorization URL and state token.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account_id": { "type": "string" },
                        "redirect_uri": { "type": "string" },
                        "flow_mode": { "type": "string", "enum": ["auto", "remote", "popup"] }
                    }
                }
            },
            {
                "name": "complete_drive_oauth_login",
                "description": "Complete a pending Google Drive OAuth2 PKCE login using the authorization code (or full callback URL) and state token.",
                "inputSchema": {
                    "type": "object",
                    "required": ["code"],
                    "properties": {
                        "state": { "type": "string" },
                        "code": { "type": "string" }
                    }
                }
            },
            {
                "name": "upsert_drive_account",
                "description": "Register or update a Google Drive account using an access token, refresh token, or JSON credentials bundle.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "account_id": { "type": "string" },
                        "email": { "type": "string" },
                        "display_name": { "type": "string" },
                        "access_token": { "type": "string" },
                        "refresh_token": { "type": "string" },
                        "credentials_json": { "type": "string" },
                        "quota_limit_bytes": { "type": "integer", "minimum": 0 },
                        "quota_used_bytes": { "type": "integer", "minimum": 0 },
                        "weight": { "type": "integer", "minimum": 1, "maximum": 100 },
                        "enabled": { "type": "boolean" },
                        "verify_quota": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "sync_drive_quotas",
                "description": "Fetch live Google Drive storageQuota (limit, usage, trash) from /drive/v3/about, detect plan downgrades (e.g. 5 TB -> 15 GB / 5 GB), and auto-evacuate over-quota files.",
                "inputSchema": {
                    "type": "object",
                    "properties": { "account_id": { "type": "string" } }
                }
            },
            {
                "name": "drain_drive_account",
                "description": "Disable an expiring or downgraded Google Drive account and evacuate 100% of its stored files (0 bytes remaining) onto healthy accounts in the pool.",
                "inputSchema": {
                    "type": "object",
                    "required": ["account_id"],
                    "properties": {
                        "account_id": { "type": "string" },
                        "max_moves": { "type": "integer", "minimum": 1, "maximum": 500 },
                        "dry_run": { "type": "boolean" },
                        "disable_source": { "type": "boolean" },
                        "force_unpin": { "type": "boolean" }
                    }
                }
            },
            {
                "name": "remove_drive_account",
                "description": "Remove a Google Drive account from the central storage pool.",
                "inputSchema": {
                    "type": "object",
                    "required": ["account_id"],
                    "properties": { "account_id": { "type": "string" } }
                }
            },
            {
                "name": "create_virtual_folder",
                "description": "Create or update a virtual folder path (e.g. /renders/2026-12) and configure its Drive placement policy.",
                "inputSchema": {
                    "type": "object",
                    "required": ["path"],
                    "properties": {
                        "path": { "type": "string" },
                        "placement_policy": { "type": "string", "enum": ["auto_balance", "folder_affinity", "pinned_account"] },
                        "preferred_account_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "list_virtual_folders",
                "description": "List all virtual folders with file counts, total stored bytes, placement policies, and physical Drive folder bindings.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "save_file_balanced",
                "description": "Save a file (from base64, plain text, or SSRF-guarded HTTPS URL) into a virtual folder, automatically load-balancing across connected Google Drive accounts with quota failover.",
                "inputSchema": {
                    "type": "object",
                    "required": ["file_name"],
                    "properties": {
                        "file_name": { "type": "string" },
                        "folder_path": { "type": "string" },
                        "mime_type": { "type": "string" },
                        "content_base64": { "type": "string" },
                        "content_text": { "type": "string" },
                        "source_url": { "type": "string" },
                        "placement_policy": { "type": "string", "enum": ["auto_balance", "folder_affinity", "pinned_account"] },
                        "preferred_account_id": { "type": "string" }
                    }
                }
            },
            {
                "name": "list_stored_files",
                "description": "Search and list files stored across all connected Google Drive accounts.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "folder_path": { "type": "string" },
                        "account_id": { "type": "string" },
                        "query": { "type": "string" },
                        "mime_type": { "type": "string" },
                        "limit": { "type": "integer", "minimum": 1, "maximum": 500 },
                        "offset": { "type": "integer", "minimum": 0 }
                    }
                }
            },
            {
                "name": "download_stored_file",
                "description": "Download a stored file's metadata and base64 payload from its owning Google Drive account.",
                "inputSchema": {
                    "type": "object",
                    "required": ["file_id"],
                    "properties": {
                        "file_id": { "type": "string" },
                        "include_base64": { "type": "boolean" },
                        "max_bytes": { "type": "integer", "minimum": 1 }
                    }
                }
            },
            {
                "name": "rebalance_drive_storage",
                "description": "Preview (dry_run=true) or execute cross-account file rebalancing from near-full Google Drive accounts onto accounts with abundant free space.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target_max_fill_ratio": { "type": "number", "minimum": 0.1, "maximum": 0.99 },
                        "max_moves": { "type": "integer", "minimum": 1, "maximum": 100 },
                        "dry_run": { "type": "boolean" }
                    }
                }
            }
        ]
    })
}

pub fn handle_mcp_jsonrpc(payload: &Value, service: &CenterDriveService) -> (u16, Value) {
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
                        "name": MODULE_ID,
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }
            }),
        ),
        "notifications/initialized" | "notifications/cancelled" | "ping" => {
            (200, json!({ "jsonrpc": "2.0", "id": rpc_id, "result": {} }))
        }
        "tools/list" => (
            200,
            json!({ "jsonrpc": "2.0", "id": rpc_id, "result": get_mcp_tools_list() }),
        ),
        "tools/call" => {
            let (_st, res) = handle_mcp_tool_call(params, service);
            (
                200,
                json!({ "jsonrpc": "2.0", "id": rpc_id, "result": res }),
            )
        }
        _ => (
            200,
            json!({
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": { "code": -32601, "message": format!("Method not found: {method}") }
            }),
        ),
    }
}

pub fn handle_mcp_tool_call(payload: &Value, service: &CenterDriveService) -> (u16, Value) {
    let raw_name = payload
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let name = raw_name
        .strip_prefix("center-drive-storage__")
        .unwrap_or(raw_name);
    let args = payload.get("arguments").unwrap_or(&Value::Null);

    match dispatch_tool(name, args, service) {
        Ok(val) => (200, wrap_mcp_text(&val, false)),
        Err(err) => (
            err.http_status(),
            wrap_mcp_text(
                &json!({ "ok": false, "code": err.error_code(), "error": err.to_string() }),
                true,
            ),
        ),
    }
}

fn dispatch_tool(
    name: &str,
    args: &Value,
    service: &CenterDriveService,
) -> Result<Value, DomainError> {
    match name {
        "get_storage_overview" => {
            let (oauth_ready, oauth_source) = service.oauth_readiness();
            Ok(json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "vault_encrypted": service.is_vault_encrypted(),
                "oauth_ready": oauth_ready,
                "oauth_source": oauth_source,
                "pool": service.get_pool_stats()?,
                "accounts": service.list_accounts()?,
                "quota_alerts": service.list_quota_alerts()?,
                "config": service.get_public_config()?,
            }))
        }
        "start_drive_oauth_login" => {
            let acc_id = args.get("account_id").and_then(Value::as_str);
            let default_cb = format!("http://127.0.0.1:20129{MODULE_NAMESPACE}/oauth/callback");
            let redirect = args
                .get("redirect_uri")
                .and_then(Value::as_str)
                .unwrap_or(&default_cb);
            let force_remote = args
                .get("flow_mode")
                .and_then(Value::as_str)
                .and_then(|m| match m.trim().to_ascii_lowercase().as_str() {
                    "remote" => Some(true),
                    "popup" => Some(false),
                    _ => None,
                });
            let out = service.start_oauth_login(acc_id, redirect, force_remote)?;
            Ok(json!({ "ok": true, "oauth": out }))
        }
        "complete_drive_oauth_login" => {
            let state = args.get("state").and_then(Value::as_str).unwrap_or("");
            let code = args.get("code").and_then(Value::as_str).unwrap_or("");
            let acc = service.complete_oauth_login(state, code)?;
            Ok(json!({ "ok": true, "account": acc }))
        }
        "upsert_drive_account" => {
            let verify = args
                .get("verify_quota")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let mut input: UpsertAccountInput = serde_json::from_value(args.clone())
                .map_err(|e| DomainError::Validation(format!("invalid arguments: {e}")))?;
            input.verify_quota = verify;
            let acc = service.upsert_account(input)?;
            Ok(json!({ "ok": true, "account": acc }))
        }
        "sync_drive_quotas" => {
            let target = args.get("account_id").and_then(Value::as_str);
            let accounts = service.sync_account_quotas(target)?;
            let alerts = service.list_quota_alerts()?;
            Ok(json!({
                "ok": true,
                "count": accounts.len(),
                "accounts": accounts,
                "quota_alerts": alerts,
            }))
        }
        "drain_drive_account" => {
            let id = args.get("account_id").and_then(Value::as_str).unwrap_or("");
            let max_moves = args
                .get("max_moves")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok());
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let disable_source = args
                .get("disable_source")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let force_unpin = args
                .get("force_unpin")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let report =
                service.drain_account(id, max_moves, dry_run, disable_source, force_unpin)?;
            Ok(json!({ "ok": true, "report": report }))
        }
        "remove_drive_account" => {
            let id = args.get("account_id").and_then(Value::as_str).unwrap_or("");
            let removed = service.remove_account(id)?;
            Ok(json!({ "ok": true, "removed": removed }))
        }
        "create_virtual_folder" => {
            let path = args.get("path").and_then(Value::as_str).unwrap_or("/");
            let policy = args.get("placement_policy").and_then(Value::as_str).map_or(
                FolderPlacementPolicy::AutoBalance,
                FolderPlacementPolicy::parse_lossy,
            );
            let pref = args.get("preferred_account_id").and_then(Value::as_str);
            let folder = service.create_or_update_folder(path, policy, pref)?;
            Ok(json!({ "ok": true, "folder": folder }))
        }
        "list_virtual_folders" => Ok(json!({
            "ok": true,
            "folders": service.list_folders()?,
            "bindings": service.list_folder_bindings(None)?,
        })),
        "save_file_balanced" => run_save_file_tool(args, service),
        "list_stored_files" => {
            let filter = FileFilter {
                folder_path: args
                    .get("folder_path")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                account_id: args
                    .get("account_id")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                query: args
                    .get("query")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                mime_type: args
                    .get("mime_type")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                limit: args
                    .get("limit")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(100),
                offset: args
                    .get("offset")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(0),
            };
            let files = service.list_files(&filter)?;
            Ok(json!({ "ok": true, "count": files.len(), "files": files }))
        }
        "download_stored_file" => {
            let fid = args.get("file_id").and_then(Value::as_str).unwrap_or("");
            let include_b64 = args
                .get("include_base64")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            if !include_b64 {
                return Ok(json!({ "ok": true, "file": service.get_file(fid)? }));
            }
            let max_b = args
                .get("max_bytes")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok());
            let (file, bytes) = service.download_file_bytes(fid, max_b)?;
            Ok(json!({
                "ok": true,
                "file": file,
                "content_base64": STANDARD.encode(&bytes),
            }))
        }
        "rebalance_drive_storage" => {
            let ratio = args.get("target_max_fill_ratio").and_then(Value::as_f64);
            let max_moves = args
                .get("max_moves")
                .and_then(Value::as_u64)
                .and_then(|n| usize::try_from(n).ok());
            let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
            let report = service.rebalance_pool(ratio, max_moves, dry_run)?;
            Ok(json!({ "ok": true, "report": report }))
        }
        _ => Err(DomainError::NotFound {
            kind: "mcp_tool",
            id: name.to_string(),
        }),
    }
}

fn run_save_file_tool(args: &Value, service: &CenterDriveService) -> Result<Value, DomainError> {
    let file_name = args
        .get("file_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let folder_path = args
        .get("folder_path")
        .and_then(Value::as_str)
        .unwrap_or("/")
        .to_string();
    let source = if let Some(b64) = args.get("content_base64").and_then(Value::as_str) {
        UploadPayloadSource::Base64(b64.to_string())
    } else if let Some(txt) = args.get("content_text").and_then(Value::as_str) {
        UploadPayloadSource::Text(txt.to_string())
    } else if let Some(url) = args
        .get("source_url")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        UploadPayloadSource::RemoteUrl(url.to_string())
    } else {
        return Err(DomainError::Validation(
            "provide content_base64, content_text, or source_url".into(),
        ));
    };
    let outcome = service.save_file_balanced(SaveFileRequest {
        file_name,
        folder_path,
        mime_type: args
            .get("mime_type")
            .and_then(Value::as_str)
            .map(str::to_string),
        placement_policy: args
            .get("placement_policy")
            .and_then(Value::as_str)
            .map(FolderPlacementPolicy::parse_lossy),
        preferred_account_id: args
            .get("preferred_account_id")
            .and_then(Value::as_str)
            .map(str::to_string),
        source,
    })?;
    Ok(json!({ "ok": true, "result": outcome }))
}

fn wrap_mcp_text(payload: &Value, is_error: bool) -> Value {
    let text = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "isError": is_error,
        "content": [{ "type": "text", "text": text }]
    })
}
