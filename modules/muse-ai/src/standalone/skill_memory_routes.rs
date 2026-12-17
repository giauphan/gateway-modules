//! REST routes for `MuseSkillBootstrap` (`/v1/skills`, `/v1/accounts/{id}/bootstrap-skills`)
//! and `MuseVideoMemory` (`/v1/memories`, `/v1/memories/{key}`).

use super::rpc::{make_json_resp, make_method_not_allowed_resp, parse_json_body_with_query};
use super::service::MuseStandaloneService;
use crate::providers::museai::memory::{
    delete_video_memory, list_video_memories, memory_table_name, recall_video_memory,
    save_video_memory, VideoMemoryRecord,
};
use crate::providers::museai::skills::{
    ensure_account_skills_bootstrapped, list_bootstrapped_accounts, list_video_skills,
    upsert_custom_skill, BUILTIN_SKILL_PACK_VERSION,
};
use serde_json::{json, Value};

pub fn handle_skills_collection(req: &Value, query: &str, is_get: bool, is_post: bool) -> Value {
    if is_get {
        let skills = list_video_skills();
        let bootstrapped = list_bootstrapped_accounts().unwrap_or_default();
        return make_json_resp(
            200,
            json!({
                "object": "list",
                "pack_version": BUILTIN_SKILL_PACK_VERSION,
                "count": skills.len(),
                "skills": skills,
                "bootstrapped_accounts": bootstrapped,
            }),
        );
    }
    if is_post {
        let body = match parse_json_body_with_query(req, query) {
            Ok(b) => b,
            Err(e) => return make_json_resp(400, json!({ "error": e })),
        };
        let id = body.get("id").and_then(Value::as_str).unwrap_or("");
        let name = body.get("name").and_then(Value::as_str);
        let desc = body.get("description").and_then(Value::as_str);
        let content = body
            .get("content")
            .or_else(|| body.get("markdown"))
            .and_then(Value::as_str)
            .unwrap_or("");
        return match upsert_custom_skill(id, name, desc, content) {
            Ok(skill) => make_json_resp(200, json!({ "status": "upserted", "skill": skill })),
            Err(e) => {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                make_json_resp(code, json!({ "error": e.to_string() }))
            }
        };
    }
    make_method_not_allowed_resp("GET, POST")
}

pub fn handle_account_bootstrap_skills(
    account_id: &str,
    req: &Value,
    query: &str,
    service: &MuseStandaloneService,
    is_post: bool,
) -> Value {
    if !is_post {
        return make_method_not_allowed_resp("POST");
    }
    let body = parse_json_body_with_query(req, query).unwrap_or_else(|_| json!({}));
    let explicit_vm = body
        .get("vm_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let pool_acc = service
        .pool()
        .accounts()
        .into_iter()
        .find(|a| a.id == account_id);
    if pool_acc.is_none() && explicit_vm.is_none() {
        return make_json_resp(404, json!({ "error": "Account not found" }));
    }
    let vm_id = explicit_vm
        .or_else(|| pool_acc.map(|a| a.vm_id))
        .unwrap_or_default();
    match ensure_account_skills_bootstrapped(account_id, &vm_id) {
        Ok(status) => make_json_resp(200, json!({ "status": "bootstrapped", "account": status })),
        Err(e) => {
            let (code, _) = crate::http::io_error_to_http_status(e.kind());
            make_json_resp(code, json!({ "error": e.to_string() }))
        }
    }
}

pub fn parse_memory_record_from_json(
    key_override: Option<&str>,
    body: &Value,
) -> VideoMemoryRecord {
    let memory_key = key_override
        .map(str::to_string)
        .or_else(|| {
            body.get("memory_key")
                .or_else(|| body.get("key"))
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .unwrap_or_default();
    let prop_state_json = match body
        .get("prop_state")
        .or_else(|| body.get("prop_state_json"))
    {
        Some(Value::String(s)) => s.clone(),
        Some(other) if !other.is_null() => other.to_string(),
        _ => "{}".to_string(),
    };
    VideoMemoryRecord {
        memory_key,
        scope: body
            .get("scope")
            .and_then(Value::as_str)
            .unwrap_or("series")
            .to_string(),
        character_bible: body
            .get("character_bible")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        style_grade: body
            .get("style_grade")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        camera_lens_anchor: body
            .get("camera_lens_anchor")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        voice_profile: body
            .get("voice_profile")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        prop_state_json,
        last_frame_path: body
            .get("last_frame_path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        last_scene_index: body
            .get("last_scene_index")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize,
        last_account_id: body
            .get("last_account_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        updated_at: 0,
    }
}

pub fn handle_memories_collection(req: &Value, query: &str, is_get: bool, is_post: bool) -> Value {
    if is_get {
        let q = parse_json_body_with_query(&json!({}), query).unwrap_or_else(|_| json!({}));
        let limit = q
            .get("limit")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            })
            .unwrap_or(50) as usize;
        return match list_video_memories(limit) {
            Ok(items) => make_json_resp(
                200,
                json!({
                    "object": "list",
                    "table": memory_table_name(),
                    "count": items.len(),
                    "memories": items,
                }),
            ),
            Err(e) => make_json_resp(500, json!({ "error": e.to_string() })),
        };
    }
    if is_post {
        let body = match parse_json_body_with_query(req, query) {
            Ok(b) => b,
            Err(e) => return make_json_resp(400, json!({ "error": e })),
        };
        let rec = parse_memory_record_from_json(None, &body);
        return match save_video_memory(&rec) {
            Ok(saved) => make_json_resp(200, json!({ "status": "saved", "memory": saved })),
            Err(e) => {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                make_json_resp(code, json!({ "error": e.to_string() }))
            }
        };
    }
    make_method_not_allowed_resp("GET, POST")
}

pub fn handle_memory_item(
    raw_key: &str,
    req: &Value,
    query: &str,
    is_get: bool,
    is_put: bool,
    is_patch: bool,
    is_delete: bool,
) -> Value {
    let key = raw_key.trim_matches('/');
    if is_get {
        return match recall_video_memory(key) {
            Ok(Some(mem)) => make_json_resp(200, json!({ "found": true, "memory": mem })),
            Ok(None) => make_json_resp(
                404,
                json!({ "found": false, "error": format!("Memory key '{key}' not found") }),
            ),
            Err(e) => make_json_resp(500, json!({ "error": e.to_string() })),
        };
    }
    if is_put || is_patch {
        let body = match parse_json_body_with_query(req, query) {
            Ok(b) => b,
            Err(e) => return make_json_resp(400, json!({ "error": e })),
        };
        let rec = parse_memory_record_from_json(Some(key), &body);
        return match save_video_memory(&rec) {
            Ok(saved) => make_json_resp(200, json!({ "status": "saved", "memory": saved })),
            Err(e) => {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                make_json_resp(code, json!({ "error": e.to_string() }))
            }
        };
    }
    if is_delete {
        return match delete_video_memory(key) {
            Ok(true) => make_json_resp(200, json!({ "memory_key": key, "deleted": true })),
            Ok(false) => make_json_resp(404, json!({ "memory_key": key, "deleted": false })),
            Err(e) => make_json_resp(500, json!({ "error": e.to_string() })),
        };
    }
    make_method_not_allowed_resp("GET, PUT, PATCH, DELETE")
}
