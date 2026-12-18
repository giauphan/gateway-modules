//! HTTP and JSON-RPC `stdio-stream` route dispatcher for standalone `muse-ai`.

use super::mcp::{get_mcp_tools_list, handle_mcp_tool_request};
use super::media_routes::{attach_all_media_full_urls, handle_image_item, handle_video_item};
use super::rpc::{
    detect_mount_and_route, extract_header, extract_headers_vec, extract_raw_body_bytes,
    make_json_resp, make_method_not_allowed_resp, make_raw_json_str_resp,
    parse_json_body_with_query,
};
use super::service::{rewrite_mount_urls, MuseStandaloneService, MODULE_ID};
use super::skill_memory_routes::{
    handle_account_bootstrap_skills, handle_memories_collection, handle_memory_item,
    handle_skills_collection,
};
use crate::providers::museai::accounts::MuseAccount;
use crate::providers::museai::media::ArtifactWait;
use serde_json::{json, Value};
use std::sync::Arc;

pub fn handle_request(req: &Value, service: &MuseStandaloneService) -> Value {
    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("/");
    let (path_only, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    let (mount, route) = detect_mount_and_route(path_only);
    let method = req.get("method").and_then(Value::as_str).unwrap_or("GET");

    let is_get = method.eq_ignore_ascii_case("GET");
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let is_post = method.eq_ignore_ascii_case("POST");
    let is_put = method.eq_ignore_ascii_case("PUT");
    let is_patch = method.eq_ignore_ascii_case("PATCH");
    let is_delete = method.eq_ignore_ascii_case("DELETE");

    if method.eq_ignore_ascii_case("OPTIONS") {
        return make_json_resp(200, json!({ "ok": true }));
    }

    if let Some(tool) = extract_header(req, "x-mcp-tool").filter(|s| !s.trim().is_empty()) {
        if !is_post {
            return make_method_not_allowed_resp("POST");
        }
        let body = match parse_json_body_with_query(req, query) {
            Ok(b) => b,
            Err(e) => return make_json_resp(400, json!({ "error": e })),
        };
        return handle_mcp_tool_request(service, &body, Some(&tool), &mount);
    }

    match route.as_str() {
        "/" | "/health" | "/v1/health" | "/status" | "/v1/status" => {
            if !is_get && !is_head {
                return make_method_not_allowed_resp("GET, HEAD");
            }
            handle_health(service, &mount)
        }
        "/models" | "/v1/models" | "/chat/models" | "/image/models" | "/video/models" => {
            if !is_get {
                return make_method_not_allowed_resp("GET");
            }
            make_json_resp(
                200,
                json!({
                    "object": "list",
                    "data": [
                        { "id": "muse", "object": "model", "created": 1700000000, "owned_by": "muse-ai" },
                        { "id": "muse-video", "object": "model", "created": 1700000000, "owned_by": "muse-ai" },
                        { "id": "nano-banana-pro", "object": "model", "created": 1700000000, "owned_by": "muse-ai" },
                        { "id": "imagen-4", "object": "model", "created": 1700000000, "owned_by": "muse-ai" }
                    ]
                }),
            )
        }
        "/tools" | "/v1/tools" | "/tools/list" | "/v1/tools/list" | "/api/v1/tools/list" => {
            if !is_get {
                return make_method_not_allowed_resp("GET");
            }
            make_json_resp(200, json!({ "tools": get_mcp_tools_list() }))
        }
        "/tools/call" | "/v1/tools/call" | "/api/v1/tools/call" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            let body = match parse_json_body_with_query(req, query) {
                Ok(b) => b,
                Err(e) => return make_json_resp(400, json!({ "error": e })),
            };
            handle_mcp_tool_request(service, &body, None, &mount)
        }
        "/mcp" | "/v1/mcp" | "/api/v1/mcp" => {
            if is_get {
                return make_json_resp(200, json!({ "tools": get_mcp_tools_list() }));
            }
            if !is_post {
                return make_method_not_allowed_resp("GET, POST");
            }
            let body = match parse_json_body_with_query(req, query) {
                Ok(b) => b,
                Err(e) => return make_json_resp(400, json!({ "error": e })),
            };
            handle_mcp_tool_request(service, &body, None, &mount)
        }
        "/v1/chat/completions" | "/chat/completions" | "/chat/v1/chat/completions" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_chat(req, service, &mount)
        }
        "/v1/create-image"
        | "/create-image"
        | "/v1/images/generations"
        | "/image/v1/create-image" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_create_image(req, query, service, &mount)
        }
        "/v1/create-video" | "/create-video" | "/v1/videos" | "/video/v1/create-video" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_create_video(req, query, service, &mount)
        }
        "/skills" | "/v1/skills" => handle_skills_collection(req, query, is_get, is_post),
        "/memories" | "/v1/memories" => handle_memories_collection(req, query, is_get, is_post),
        "/v1/threads/cleanup" | "/threads/cleanup" | "/cron/cleanup" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_threads_cleanup_cycle(req, query, service)
        }
        "/har/import" | "/config/har" | "/v1/config/har" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            handle_har_import(req, query, service)
        }
        "/config" | "/v1/config" => {
            if is_get {
                make_json_resp(200, service.masked_config_view())
            } else if is_post || is_put || is_patch {
                match parse_json_body_with_query(req, query) {
                    Ok(patch) => match service.update_config_json(&patch) {
                        Ok(view) => make_json_resp(200, view),
                        Err(e) => make_json_resp(500, json!({ "error": e.to_string() })),
                    },
                    Err(e) => make_json_resp(400, json!({ "error": e })),
                }
            } else {
                make_method_not_allowed_resp("GET, POST, PUT, PATCH")
            }
        }
        "/accounts" | "/v1/accounts" => handle_accounts_collection(req, query, method, service),
        "/accounts/cooldown/reset" | "/v1/accounts/cooldown/reset" => {
            if !is_post {
                return make_method_not_allowed_resp("POST");
            }
            let body = match parse_json_body_with_query(req, query) {
                Ok(b) => b,
                Err(e) => return make_json_resp(400, json!({ "error": e })),
            };
            let target = body.get("id").and_then(Value::as_str);
            let Some(scope) = crate::providers::museai::accounts::CooldownResetScope::parse_checked(
                body.get("scope").and_then(Value::as_str),
            ) else {
                return make_json_resp(
                    400,
                    json!({
                        "error": "Invalid cooldown reset scope (expected all, video, global, or region)"
                    }),
                );
            };
            service.pool().clear_cooldown_scoped(target, scope);
            make_json_resp(
                200,
                json!({ "status": "cleared", "id": target, "scope": scope.as_str() }),
            )
        }
        _ => dispatch_dynamic_route(
            &route, query, req, service, &mount, is_get, is_head, is_post, is_put, is_patch,
            is_delete,
        ),
    }
}

fn handle_health(service: &MuseStandaloneService, mount: &str) -> Value {
    let cfg = service.config();
    let stats = crate::providers::museai::get_cleanup_stats();
    make_json_resp(
        200,
        json!({
            "status": "ok",
            "module_id": MODULE_ID,
            "version": env!("CARGO_PKG_VERSION"),
            "pid": std::process::id(),
            "mount": mount,
            "sqlite_table": service.account_table_name(),
            "memory_table": crate::providers::museai::memory::memory_table_name(),
            "skills": crate::providers::museai::skills::skills_health_summary(service.base_dir()),
            "accounts": {
                "total": service.pool().account_count(),
                "healthy": service.pool().healthy_account_count(),
                "video_eligible": service.pool().video_eligible_account_count(),
                "on_cooldown": service.pool().cooldown_count(),
                "on_video_cooldown": service.pool().video_cooldown_count(),
                "video_region_blocked": service.pool().video_region_blocked_count(),
                "in_flight": service.pool().total_in_flight(),
                "capacity": service.pool().total_capacity()
            },
            "queue": {
                "workers": cfg.museai_queue_workers,
                "max_depth": cfg.museai_max_queue_depth
            },
            "cleanup": stats
        }),
    )
}

fn handle_chat(req: &Value, service: &MuseStandaloneService, mount: &str) -> Value {
    let raw_bytes = match extract_raw_body_bytes(req) {
        Ok(b) => b,
        Err(e) => return make_json_resp(400, json!({ "error": e })),
    };
    let cfg = service.config();
    match crate::providers::museai::request_museai_chat_completion_with_pool(
        &raw_bytes,
        &cfg,
        ArtifactWait::None,
        Some(service.pool()),
    ) {
        Ok(resp_str) => {
            if let Ok(mut parsed) = serde_json::from_str::<Value>(&resp_str) {
                rewrite_mount_urls(&mut parsed, mount);
                make_json_resp(200, parsed)
            } else {
                make_raw_json_str_resp(200, resp_str)
            }
        }
        Err(err) => {
            if err
                .get_ref()
                .and_then(|e| e.downcast_ref::<crate::providers::museai::MuseApprovalRequired>())
                .is_some()
            {
                return make_json_resp(
                    409,
                    json!({ "error": format!("Scoped approval required: {err}") }),
                );
            }
            let (code, _) = crate::http::io_error_to_http_status(err.kind());
            make_json_resp(code, json!({ "error": format!("Muse chat failed: {err}") }))
        }
    }
}

fn handle_create_image(
    req: &Value,
    query: &str,
    service: &MuseStandaloneService,
    mount: &str,
) -> Value {
    let raw_bytes = match extract_raw_body_bytes(req) {
        Ok(b) => b,
        Err(e) => return make_json_resp(400, json!({ "error": e })),
    };
    let headers = extract_headers_vec(req);
    let sync = query.contains("wait=true")
        || query.contains("sync=true")
        || crate::http::header_value(&headers, "prefer")
            .is_some_and(|p| p.eq_ignore_ascii_case("wait"));
    let cfg = service.config();
    let pool = Arc::clone(service.pool());
    let res = if sync {
        crate::providers::museai::create_image_with_pool(&raw_bytes, &cfg, Some(pool))
    } else {
        crate::providers::museai::submit_image_with_pool(
            &raw_bytes,
            &cfg,
            Some(pool),
            Some(service.image_queue().as_ref()),
        )
    };
    match res {
        Ok(mut val) => {
            rewrite_mount_urls(&mut val, mount);
            attach_all_media_full_urls(&mut val, req);
            let status = if val.get("status").and_then(Value::as_str) == Some("completed") {
                200
            } else {
                202
            };
            make_json_resp(status, val)
        }
        Err(e) => {
            let (code, _) = crate::http::io_error_to_http_status(e.kind());
            make_json_resp(code, json!({ "error": e.to_string() }))
        }
    }
}

fn handle_create_video(
    req: &Value,
    query: &str,
    service: &MuseStandaloneService,
    mount: &str,
) -> Value {
    let raw_bytes = match extract_raw_body_bytes(req) {
        Ok(b) => b,
        Err(e) => return make_json_resp(400, json!({ "error": e })),
    };
    let content_type = extract_header(req, "content-type").unwrap_or_default();
    let json_bytes = if content_type
        .to_ascii_lowercase()
        .starts_with("multipart/form-data")
    {
        match crate::providers::museai::video::parse_multipart_form(&raw_bytes) {
            Ok(val) => serde_json::to_vec(&val).unwrap_or_default(),
            Err(e) => return make_json_resp(400, json!({ "error": e.to_string() })),
        }
    } else {
        raw_bytes
    };
    let headers = extract_headers_vec(req);
    let sync = query.contains("wait=true")
        || query.contains("sync=true")
        || crate::http::header_value(&headers, "prefer")
            .is_some_and(|p| p.eq_ignore_ascii_case("wait"));
    let cfg = service.config();
    let pool = Arc::clone(service.pool());
    let res = if sync {
        crate::providers::museai::video::create_video_with_pool(&json_bytes, &cfg, Some(pool))
    } else {
        crate::providers::museai::video::submit_video_with_pool(
            &json_bytes,
            &cfg,
            Some(pool),
            Some(service.queue().as_ref()),
        )
    };
    match res {
        Ok(mut val) => {
            rewrite_mount_urls(&mut val, mount);
            attach_all_media_full_urls(&mut val, req);
            let status = if val.get("status").and_then(Value::as_str) == Some("completed") {
                200
            } else {
                202
            };
            make_json_resp(status, val)
        }
        Err(e) => {
            let (code, _) = crate::http::io_error_to_http_status(e.kind());
            make_json_resp(code, json!({ "error": e.to_string() }))
        }
    }
}

fn handle_threads_cleanup_cycle(
    req: &Value,
    query: &str,
    service: &MuseStandaloneService,
) -> Value {
    let body = parse_json_body_with_query(req, query).unwrap_or_else(|_| json!({}));
    let cfg = service.config();
    let ttl = body
        .get("older_than_secs")
        .or_else(|| body.get("ttl_secs"))
        .or_else(|| body.get("retention_secs"))
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(cfg.museai_thread_retention_secs);
    let (threads_purged, jobs_purged) =
        crate::providers::museai::cleanup_cycle_with_config(ttl, &cfg);
    make_json_resp(
        200,
        json!({
            "object": "threads.cleanup",
            "retention_secs": ttl,
            "threads_purged": threads_purged,
            "jobs_purged": jobs_purged,
            "status": "completed"
        }),
    )
}

fn handle_har_import(req: &Value, query: &str, service: &MuseStandaloneService) -> Value {
    let raw_bytes = match extract_raw_body_bytes(req) {
        Ok(b) => b,
        Err(e) => return make_json_resp(400, json!({ "error": e })),
    };
    if let Ok(json_val) = serde_json::from_slice::<Value>(&raw_bytes) {
        if json_val.get("log").is_none() {
            if let Some(inline) = json_val
                .get("har_content")
                .or_else(|| json_val.get("har"))
                .and_then(Value::as_str)
            {
                let label = json_val.get("label").and_then(Value::as_str);
                let acc_id = json_val.get("account_id").and_then(Value::as_str);
                return match service.import_har_bytes(inline.as_bytes(), label, acc_id) {
                    Ok(res) => make_json_resp(200, res),
                    Err(e) => make_json_resp(400, json!({ "error": e.to_string() })),
                };
            }
        }
    }
    let q_body = parse_json_body_with_query(&json!({}), query).unwrap_or_else(|_| json!({}));
    let label = q_body.get("label").and_then(Value::as_str);
    let acc_id = q_body.get("account_id").and_then(Value::as_str);
    match service.import_har_bytes(&raw_bytes, label, acc_id) {
        Ok(res) => make_json_resp(200, res),
        Err(e) => make_json_resp(400, json!({ "error": e.to_string() })),
    }
}

fn handle_accounts_collection(
    req: &Value,
    query: &str,
    method: &str,
    service: &MuseStandaloneService,
) -> Value {
    if method.eq_ignore_ascii_case("GET") {
        let summaries = service.pool().summaries();
        return make_json_resp(
            200,
            json!({
                "accounts": summaries,
                "count": summaries.len(),
                "healthy_count": service.pool().healthy_account_count(),
                "video_eligible_count": service.pool().video_eligible_account_count(),
                "cooldown_count": service.pool().cooldown_count(),
                "video_cooldown_count": service.pool().video_cooldown_count(),
                "video_region_blocked_count": service.pool().video_region_blocked_count(),
                "in_flight": service.pool().total_in_flight()
            }),
        );
    }
    if method.eq_ignore_ascii_case("POST") {
        let body = match parse_json_body_with_query(req, query) {
            Ok(b) => b,
            Err(e) => return make_json_resp(400, json!({ "error": e })),
        };
        let list_val = body
            .get("accounts")
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![body]));
        let accounts: Vec<MuseAccount> = match serde_json::from_value(list_val) {
            Ok(a) => a,
            Err(e) => {
                return make_json_resp(
                    400,
                    json!({ "error": format!("Invalid account payload: {e}") }),
                )
            }
        };
        let added = match service.upsert_accounts_and_persist(accounts) {
            Ok(n) => n,
            Err(e) => {
                return make_json_resp(
                    500,
                    json!({ "error": format!("Failed to persist accounts: {e}") }),
                )
            }
        };
        return make_json_resp(
            200,
            json!({
                "added": added,
                "count": service.pool().account_count(),
                "accounts": service.pool().summaries()
            }),
        );
    }
    make_method_not_allowed_resp("GET, POST")
}

#[allow(clippy::too_many_arguments)]
fn dispatch_dynamic_route(
    route: &str,
    query: &str,
    req: &Value,
    service: &MuseStandaloneService,
    mount: &str,
    is_get: bool,
    is_head: bool,
    is_post: bool,
    is_put: bool,
    is_patch: bool,
    is_delete: bool,
) -> Value {
    if let Some(rest) = route
        .strip_prefix("/accounts/")
        .or_else(|| route.strip_prefix("/v1/accounts/"))
    {
        return handle_account_item(
            rest, query, req, service, is_post, is_put, is_patch, is_delete,
        );
    }

    if let Some(rest) = route
        .strip_prefix("/v1/memories/")
        .or_else(|| route.strip_prefix("/memories/"))
    {
        return handle_memory_item(rest, req, query, is_get, is_put, is_patch, is_delete);
    }

    if let Some(tid) = route
        .strip_prefix("/v1/threads/")
        .or_else(|| route.strip_prefix("/threads/"))
    {
        if !is_delete {
            return make_method_not_allowed_resp("DELETE");
        }
        let cfg = service.config();
        let (base_url, eff_cfg) = crate::providers::museai::threads::resolve_thread_cleanup_config(
            tid,
            None,
            None,
            None,
            &cfg,
            Some(service.pool()),
        );
        return match crate::providers::museai::delete_muse_thread(&base_url, tid, &eff_cfg) {
            Ok(()) => {
                crate::providers::museai::unregister_thread(tid);
                make_json_resp(
                    200,
                    json!({ "object": "thread.cleanup", "thread_id": tid, "status": "deleted" }),
                )
            }
            Err(e) => make_json_resp(502, json!({ "error": e.to_string() })),
        };
    }

    if let Some(rest) = route
        .strip_prefix("/v1/images/")
        .or_else(|| route.strip_prefix("/image/v1/images/"))
    {
        return handle_image_item(rest, query, req, mount, is_get, is_head);
    }

    if let Some(rest) = route
        .strip_prefix("/v1/videos/")
        .or_else(|| route.strip_prefix("/video/v1/videos/"))
    {
        return handle_video_item(rest, query, req, mount, is_get, is_head, is_patch);
    }

    make_json_resp(404, json!({ "error": format!("Route not found: {route}") }))
}

#[allow(clippy::too_many_arguments)]
fn handle_account_item(
    rest: &str,
    query: &str,
    req: &Value,
    service: &MuseStandaloneService,
    is_post: bool,
    is_put: bool,
    is_patch: bool,
    is_delete: bool,
) -> Value {
    if let Some(id) = rest.strip_suffix("/bootstrap-skills") {
        return handle_account_bootstrap_skills(id, req, query, service, is_post);
    }
    if let Some(id) = rest.strip_suffix("/toggle") {
        if !is_post {
            return make_method_not_allowed_resp("POST");
        }
        let body = parse_json_body_with_query(req, query).unwrap_or_else(|_| json!({}));
        let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        return match service.set_account_enabled_and_persist(id, enabled) {
            Ok(true) => make_json_resp(200, json!({ "id": id, "enabled": enabled })),
            Ok(false) => make_json_resp(404, json!({ "error": "Account not found" })),
            Err(e) => make_json_resp(
                500,
                json!({ "error": format!("Failed to persist accounts: {e}") }),
            ),
        };
    }
    let id = rest.trim_matches('/');
    if is_delete {
        return match service.remove_account_and_persist(id) {
            Ok(true) => make_json_resp(200, json!({ "id": id, "removed": true })),
            Ok(false) => make_json_resp(404, json!({ "error": "Account not found" })),
            Err(e) => make_json_resp(
                500,
                json!({ "error": format!("Failed to persist accounts: {e}") }),
            ),
        };
    }
    if is_put || is_patch || is_post {
        let body = match parse_json_body_with_query(req, query) {
            Ok(b) => b,
            Err(e) => return make_json_resp(400, json!({ "error": e })),
        };
        return match service.update_account_and_persist(id, &body) {
            Ok(true) => make_json_resp(
                200,
                json!({ "id": id, "updated": true, "accounts": service.pool().summaries() }),
            ),
            Ok(false) => make_json_resp(404, json!({ "error": "Account not found" })),
            Err(e) => make_json_resp(
                500,
                json!({ "error": format!("Failed to persist accounts: {e}") }),
            ),
        };
    }
    make_method_not_allowed_resp("PUT, PATCH, DELETE")
}
