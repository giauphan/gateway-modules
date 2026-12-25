//! MCP tool dispatch handlers for Daily News.
//!
//! Clean Architecture Interface Adapters layer:
//! Executes validated tool invocations against `DailyNewsService`.

use super::McpToolResponse;
use crate::domain::evaluate_readiness_full;
use crate::rpc::{extract_sources, extract_topics};
use crate::service::DailyNewsService;
use serde_json::{json, Value};
use std::path::Path;

fn handle_discover_candidates(service: &DailyNewsService, args: &Value) -> McpToolResponse {
    let limit = (args["limit"].as_u64().unwrap_or(10) as usize).clamp(1, 100);
    let topics = extract_topics(args);
    let from_date = args["from_date"].as_str();
    let to_date = args["to_date"].as_str();
    let sources = extract_sources(args);

    match service.discover(limit, None, sources, from_date, to_date, topics.as_deref()) {
        Ok(res) => McpToolResponse::success(json!(res).to_string()),
        Err((code, msg)) => McpToolResponse::error(format!("{code}: {msg}")),
    }
}

fn handle_get_candidate(service: &DailyNewsService, args: &Value) -> McpToolResponse {
    let candidate_id = match args["candidate_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(cid) => cid,
        None => return McpToolResponse::error("Missing required parameter: 'candidate_id'"),
    };

    match service.get_candidate(candidate_id) {
        Some(c) => McpToolResponse::success(json!(c).to_string()),
        None => McpToolResponse::error(format!("Candidate '{candidate_id}' not found")),
    }
}

fn handle_enrich_candidate(service: &DailyNewsService, args: &Value) -> McpToolResponse {
    let candidate_id = match args["candidate_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(cid) => cid,
        None => return McpToolResponse::error("Missing required parameter: 'candidate_id'"),
    };

    let override_url = args["override_url"]
        .as_str()
        .filter(|s| !s.trim().is_empty());
    let claims = match args.get("claims").filter(|v| !v.is_null()) {
        Some(v) => match serde_json::from_value(v.clone()) {
            Ok(c) => Some(c),
            Err(e) => return McpToolResponse::error(format!("Invalid 'claims': {e}")),
        },
        None => None,
    };
    let visuals = match args
        .get("visual_evidence")
        .or_else(|| args.get("visuals"))
        .filter(|v| !v.is_null())
    {
        Some(v) => match serde_json::from_value(v.clone()) {
            Ok(vis) => Some(vis),
            Err(e) => return McpToolResponse::error(format!("Invalid 'visual_evidence': {e}")),
        },
        None => None,
    };

    match service.enrich_candidate(candidate_id, override_url, claims, visuals) {
        Ok(resp) => McpToolResponse::success(json!(resp).to_string()),
        Err(e) => McpToolResponse::error(e),
    }
}

fn handle_verify_research_readiness(
    service: &DailyNewsService,
    base_dir: &Path,
    args: &Value,
) -> McpToolResponse {
    let candidate_id = match args["candidate_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(cid) => cid,
        None => return McpToolResponse::error("Missing required parameter: 'candidate_id'"),
    };

    let candidate = match service.get_candidate(candidate_id) {
        Some(c) => c,
        None => return McpToolResponse::error(format!("Candidate '{candidate_id}' not found")),
    };

    let snapshot_text = candidate
        .research
        .primary_source
        .as_ref()
        .and_then(|ps| ps.snapshot_ref.as_deref())
        .and_then(|ref_str| {
            service
                .read_snapshot_text(ref_str)
                .or_else(|| read_snapshot_from_fs(base_dir, ref_str))
        });

    let secondary_reader = |hash: &str| -> Option<String> {
        service
            .read_snapshot_text(hash)
            .or_else(|| read_snapshot_from_fs(base_dir, hash))
    };

    let audit_reader = |hash: &str| -> Option<String> {
        service
            .read_snapshot_text(hash)
            .or_else(|| read_snapshot_from_fs(base_dir, hash))
    };

    let asset_reader = |hash: &str| -> Option<Vec<u8>> {
        service
            .read_snapshot_bytes(hash)
            .or_else(|| read_asset_bytes_from_fs(base_dir, hash))
    };

    let readiness = evaluate_readiness_full(
        candidate.research.primary_source.as_ref(),
        snapshot_text.as_deref(),
        &candidate.research.claims,
        &candidate.research.visual_evidence,
        candidate.content_origin,
        Some(&secondary_reader),
        Some(&audit_reader),
        Some(&asset_reader),
    );

    McpToolResponse::success(json!(readiness).to_string())
}

fn handle_get_evidence_snapshot(base_dir: &Path, args: &Value) -> McpToolResponse {
    let sha256_raw = args["sha256"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| args["hash"].as_str().filter(|s| !s.trim().is_empty()))
        .unwrap_or("")
        .trim();

    if sha256_raw.len() != 64 || !sha256_raw.chars().all(|c| c.is_ascii_hexdigit()) {
        return McpToolResponse::error(
            "Invalid or missing sha256 parameter: expected 64 hex characters",
        );
    }
    let sha256 = sha256_raw.to_ascii_lowercase();

    match read_evidence_only_from_fs(base_dir, &sha256) {
        Some(content) => McpToolResponse::success(
            json!({
                "sha256": sha256,
                "ref": format!(".state/evidence/{sha256}.txt"),
                "content": content
            })
            .to_string(),
        ),
        None => McpToolResponse::error(format!("Evidence snapshot not found for sha256: {sha256}")),
    }
}

fn handle_get_discussion(service: &DailyNewsService, args: &Value) -> McpToolResponse {
    let numeric_id = args["id"]
        .as_u64()
        .or_else(|| args["url_or_id"].as_u64())
        .map(|n| format!("hn_{n}"));
    let url_or_id = args["url_or_id"]
        .as_str()
        .or_else(|| args["url"].as_str())
        .or_else(|| args["id"].as_str())
        .or(numeric_id.as_deref())
        .unwrap_or("")
        .trim();

    if url_or_id.is_empty() {
        return McpToolResponse::error("Missing required parameter: 'url_or_id', 'url', or 'id'");
    }

    let limit = args["limit"].as_u64().map(|v| (v as usize).clamp(1, 100));
    match service.get_discussion(url_or_id, limit) {
        Ok(thread) => McpToolResponse::success(json!(thread).to_string()),
        Err(e) => McpToolResponse::error(e),
    }
}

fn handle_verify_production_handoff(service: &DailyNewsService, args: &Value) -> McpToolResponse {
    let candidate_id = match args["candidate_id"]
        .as_str()
        .or_else(|| args["id"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(cid) => cid,
        None => return McpToolResponse::error("Missing required parameter: 'candidate_id'"),
    };

    match service.verify_production_handoff(candidate_id) {
        Ok(handoff) => McpToolResponse::success(
            json!({
                "status": "APPROVED",
                "candidate_id": candidate_id,
                "readiness": handoff.candidate.research.research_readiness.as_ref().map(|r| r.status.as_str()).unwrap_or("UNKNOWN"),
                "candidate": handoff.candidate,
                "reservation_token": handoff.reservation_token,
                "lease_seconds": handoff.lease_seconds,
                "expires_at": handoff.expires_at,
            })
            .to_string(),
        ),
        Err((code, msg)) => McpToolResponse::error(format!("{code}: {msg}")),
    }
}

fn extract_candidate_and_token(args: &Value) -> Result<(&str, &str), McpToolResponse> {
    let candidate_id = args["candidate_id"]
        .as_str()
        .or_else(|| args["id"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| McpToolResponse::error("Missing required parameter: 'candidate_id'"))?;
    let token = args["token"]
        .as_str()
        .or_else(|| args["reservation_token"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| McpToolResponse::error("Missing required parameter: 'token'"))?;
    Ok((candidate_id, token))
}

fn handle_release_production_handoff(service: &DailyNewsService, args: &Value) -> McpToolResponse {
    let (candidate_id, token) = match extract_candidate_and_token(args) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    match service.release_handoff(candidate_id, token) {
        Ok(true) => McpToolResponse::success(
            json!({ "status": "RELEASED", "candidate_id": candidate_id }).to_string(),
        ),
        Ok(false) => McpToolResponse::error(format!(
            "No reservation found for candidate '{candidate_id}'"
        )),
        Err(e) => McpToolResponse::error(e),
    }
}

fn handle_commit_production_handoff(service: &DailyNewsService, args: &Value) -> McpToolResponse {
    let (candidate_id, token) = match extract_candidate_and_token(args) {
        Ok(pair) => pair,
        Err(resp) => return resp,
    };

    let idempotency_key = match args
        .get("idempotency_key")
        .filter(|v| !v.is_null())
        .or_else(|| args.get("idempotencyKey").filter(|v| !v.is_null()))
    {
        None => None,
        Some(v) => {
            let Some(raw) = v.as_str() else {
                return McpToolResponse::error(
                    "Invalid 'idempotency_key': expected non-empty string",
                );
            };
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return McpToolResponse::error("Invalid 'idempotency_key': cannot be empty");
            }
            Some(trimmed)
        }
    };

    match service.commit_handoff_with_idempotency(candidate_id, token, idempotency_key) {
        Ok(true) => McpToolResponse::success(
            json!({
                "status": "PUBLISHED",
                "candidate_id": candidate_id,
                "idempotent": idempotency_key.is_some()
            })
            .to_string(),
        ),
        Ok(false) => McpToolResponse::error(format!(
            "No reservation found for candidate '{candidate_id}'"
        )),
        Err(e) => McpToolResponse::error(e),
    }
}

fn handle_check_publish_idempotency(service: &DailyNewsService, args: &Value) -> McpToolResponse {
    let key = match args["key"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(k) => k,
        None => return McpToolResponse::error("Missing required parameter: 'key'"),
    };
    match service.check_publish_idempotency(key) {
        Ok(Some(record)) => McpToolResponse::success(
            json!({ "status": "RECORDED", "exists": true, "record": record }).to_string(),
        ),
        Ok(None) => {
            McpToolResponse::success(json!({ "status": "AVAILABLE", "exists": false }).to_string())
        }
        Err(e) => McpToolResponse::error(e),
    }
}

fn handle_register_publish_idempotency(
    service: &DailyNewsService,
    args: &Value,
) -> McpToolResponse {
    let key = match args["key"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(k) => k,
        None => return McpToolResponse::error("Missing required parameter: 'key'"),
    };
    let candidate_id = match args["candidate_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(c) => c,
        None => return McpToolResponse::error("Missing required parameter: 'candidate_id'"),
    };
    let action = args["action"].as_str().unwrap_or("publish_upload").trim();
    match service.register_publish_idempotency(key, candidate_id, action) {
        Ok(true) => McpToolResponse::success(
            json!({ "status": "REGISTERED", "registered": true, "key": key, "candidate_id": candidate_id }).to_string(),
        ),
        Ok(false) => {
            let existing = service.check_publish_idempotency(key).ok().flatten();
            McpToolResponse::error(
                json!({ "status": "DUPLICATE", "registered": false, "key": key, "existing": existing }).to_string(),
            )
        }
        Err(e) => McpToolResponse::error(e),
    }
}

fn read_evidence_only_from_fs(base_dir: &Path, sha256: &str) -> Option<String> {
    let state_dir = crate::storage::resolve_state_dir(base_dir);
    let evidence_path = state_dir.join("evidence").join(format!("{sha256}.txt"));
    std::fs::read_to_string(evidence_path).ok()
}

fn read_snapshot_from_fs(base_dir: &Path, ref_or_hash: &str) -> Option<String> {
    let clean_hash = ref_or_hash
        .trim_end_matches(".txt")
        .split('/')
        .next_back()?
        .to_ascii_lowercase();
    if clean_hash.len() != 64 || !clean_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let state_dir = crate::storage::resolve_state_dir(base_dir);
    let evidence_path = state_dir.join("evidence").join(format!("{clean_hash}.txt"));
    if let Ok(text) = std::fs::read_to_string(evidence_path) {
        return Some(text);
    }
    let audit_path = state_dir.join("audit").join(format!("{clean_hash}.txt"));
    std::fs::read_to_string(audit_path).ok()
}

fn read_asset_bytes_from_fs(base_dir: &Path, ref_or_hash: &str) -> Option<Vec<u8>> {
    let clean_hash = ref_or_hash
        .trim_end_matches(".bin")
        .trim_end_matches(".txt")
        .split('/')
        .next_back()?
        .to_ascii_lowercase();
    if clean_hash.len() != 64 || !clean_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let state_dir = crate::storage::resolve_state_dir(base_dir);
    let bin_path = state_dir.join("assets").join(format!("{clean_hash}.bin"));
    if let Ok(bytes) = std::fs::read(bin_path) {
        return Some(bytes);
    }
    let evidence_path = state_dir.join("evidence").join(format!("{clean_hash}.txt"));
    std::fs::read(evidence_path).ok()
}

pub fn dispatch_mcp_tool(
    service: &DailyNewsService,
    base_dir: &Path,
    tool_name: &str,
    arguments: &Value,
) -> McpToolResponse {
    let action = tool_name
        .strip_prefix("daily-news__")
        .or_else(|| tool_name.strip_prefix("daily-news_"))
        .unwrap_or(tool_name);

    match action {
        "discover_candidates" | "discover" => handle_discover_candidates(service, arguments),
        "get_candidate" | "candidate" => handle_get_candidate(service, arguments),
        "enrich_candidate" | "enrich" => handle_enrich_candidate(service, arguments),
        "verify_research_readiness" | "verify_readiness" => {
            handle_verify_research_readiness(service, base_dir, arguments)
        }
        "verify_production_handoff" | "handoff" => {
            handle_verify_production_handoff(service, arguments)
        }
        "release_production_handoff" | "release_handoff" => {
            handle_release_production_handoff(service, arguments)
        }
        "commit_production_handoff" | "commit_handoff" => {
            handle_commit_production_handoff(service, arguments)
        }
        "check_publish_idempotency" => handle_check_publish_idempotency(service, arguments),
        "register_publish_idempotency" => handle_register_publish_idempotency(service, arguments),
        "get_evidence_snapshot" | "evidence" => handle_get_evidence_snapshot(base_dir, arguments),
        "get_discussion" | "discussion" => handle_get_discussion(service, arguments),
        other => McpToolResponse::error(format!("Unknown or unsupported MCP tool: '{other}'")),
    }
}
