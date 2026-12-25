//! Production readiness, handoff, and publish idempotency route handlers.

use crate::rpc::make_json_resp;
use crate::service::DailyNewsService;
use crate::source_capture::sanitize_snapshot_hash;
use serde_json::{json, Value};
use std::path::Path;

fn find_header_ci<'a>(req: &'a Value, names: &[&str]) -> Option<&'a Value> {
    let headers = req.get("headers")?;
    if let Some(map) = headers.as_object() {
        for (k, v) in map {
            if names.iter().any(|n| k.eq_ignore_ascii_case(n)) {
                return Some(v);
            }
        }
    } else if let Some(arr) = headers.as_array() {
        for entry in arr {
            if let Some(pair) = entry.as_array() {
                if pair.len() == 2 {
                    if let Some(k) = pair[0].as_str() {
                        if names.iter().any(|n| k.eq_ignore_ascii_case(n)) {
                            return Some(&pair[1]);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Extracts an optional `Idempotency-Key` from JSON body (`idempotency_key` / `idempotencyKey`)
/// or HTTP headers (`Idempotency-Key` / `X-Idempotency-Key`, matched case-insensitively).
/// If a key field/header is explicitly provided as `""`, whitespace-only, or non-string,
/// returns `Err(400 response)` instead of silently ignoring it.
fn extract_optional_idempotency_key<'a>(
    body: &'a Value,
    req: Option<&'a Value>,
) -> Result<Option<&'a str>, Value> {
    let candidate_val = body
        .get("idempotency_key")
        .filter(|v| !v.is_null())
        .or_else(|| body.get("idempotencyKey").filter(|v| !v.is_null()))
        .or_else(|| {
            req.and_then(|r| {
                find_header_ci(r, &["idempotency-key", "x-idempotency-key"])
                    .filter(|v| !v.is_null())
            })
        });

    let Some(val) = candidate_val else {
        return Ok(None);
    };

    let Some(raw_str) = val.as_str() else {
        return Err(make_json_resp(
            400,
            json!({ "error": "Invalid 'idempotency_key': expected non-empty string" }),
        ));
    };

    let trimmed = raw_str.trim();
    if trimmed.is_empty() {
        return Err(make_json_resp(
            400,
            json!({ "error": "Invalid 'idempotency_key': cannot be empty" }),
        ));
    }

    Ok(Some(trimmed))
}

pub fn handle_verify_research_readiness(
    service: &DailyNewsService,
    base_dir: &Path,
    body: &Value,
) -> Value {
    let cid = match body["candidate_id"].as_str() {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => {
            return make_json_resp(
                400,
                json!({ "error": "Missing required field: 'candidate_id'" }),
            );
        }
    };
    let state_dir = crate::storage::file::resolve_state_dir(base_dir);
    let evidence_dir = state_dir.join("evidence");
    let audit_dir = state_dir.join("audit");
    let resolver = |evidence_ref: &str| -> Option<String> {
        let stripped = evidence_ref
            .strip_prefix("snapshot://")
            .unwrap_or(evidence_ref);
        let hash = sanitize_snapshot_hash(stripped)?;
        let file_path = evidence_dir.join(format!("{hash}.txt"));
        if let Ok(text) = std::fs::read_to_string(file_path) {
            return Some(text);
        }
        std::fs::read_to_string(audit_dir.join(format!("{hash}.txt"))).ok()
    };
    match service.verify_research_readiness(cid, Some(&resolver)) {
        Ok(readiness) => make_json_resp(200, json!(readiness)),
        Err(e) => {
            let status = if e.contains("not found") { 404 } else { 500 };
            make_json_resp(status, json!({ "error": e }))
        }
    }
}

pub fn handle_handoff(service: &DailyNewsService, body: &Value) -> Value {
    handle_handoff_with_req(service, body, None)
}

pub fn handle_handoff_with_req(
    service: &DailyNewsService,
    body: &Value,
    req: Option<&Value>,
) -> Value {
    let action_norm = match body.get("action") {
        None | Some(Value::Null) => "reserve".to_string(),
        Some(Value::String(s)) => s.trim().to_ascii_lowercase(),
        Some(_) => {
            return make_json_resp(
                400,
                json!({ "error": "Invalid 'action': expected 'reserve', 'release', or 'commit'" }),
            );
        }
    };

    let cid = body["candidate_id"]
        .as_str()
        .or_else(|| body["id"].as_str())
        .map(str::trim)
        .unwrap_or("");
    if cid.is_empty() {
        return make_json_resp(
            400,
            json!({ "error": "Missing required parameter: 'candidate_id'" }),
        );
    }

    match action_norm.as_str() {
        "release" => {
            let token = body["token"]
                .as_str()
                .or_else(|| body["reservation_token"].as_str())
                .map(str::trim)
                .unwrap_or("");
            if token.is_empty() {
                return make_json_resp(
                    400,
                    json!({ "error": "Missing required parameter: 'token'" }),
                );
            }
            match service.release_handoff(cid, token) {
                Ok(true) => {
                    make_json_resp(200, json!({ "status": "RELEASED", "candidate_id": cid }))
                }
                Ok(false) => {
                    make_json_resp(404, json!({ "status": "NOT_FOUND", "candidate_id": cid }))
                }
                Err(e) => make_json_resp(422, json!({ "status": "REJECTED", "error": e })),
            }
        }
        "commit" => {
            let token = body["token"]
                .as_str()
                .or_else(|| body["reservation_token"].as_str())
                .map(str::trim)
                .unwrap_or("");
            if token.is_empty() {
                return make_json_resp(
                    400,
                    json!({ "error": "Missing required parameter: 'token'" }),
                );
            }
            let idemp_key = match extract_optional_idempotency_key(body, req) {
                Ok(k) => k,
                Err(err_resp) => return err_resp,
            };
            match service.commit_handoff_with_idempotency(cid, token, idemp_key) {
                Ok(true) => {
                    make_json_resp(200, json!({ "status": "PUBLISHED", "candidate_id": cid }))
                }
                Ok(false) => {
                    make_json_resp(404, json!({ "status": "NOT_FOUND", "candidate_id": cid }))
                }
                Err(e) => make_json_resp(422, json!({ "status": "REJECTED", "error": e })),
            }
        }
        "reserve" => match service.verify_production_handoff(cid) {
            Ok(handoff) => make_json_resp(
                200,
                json!({
                    "status": "APPROVED",
                    "candidate_id": cid,
                    "readiness": handoff.candidate.research.research_readiness.as_ref().map(|r| r.status.as_str()).unwrap_or("UNKNOWN"),
                    "candidate": handoff.candidate,
                    "reservation_token": handoff.reservation_token,
                    "lease_seconds": handoff.lease_seconds,
                    "expires_at": handoff.expires_at,
                }),
            ),
            Err((code, msg)) => make_json_resp(
                422,
                json!({
                    "status": "REJECTED",
                    "code": code,
                    "error": msg,
                }),
            ),
        },
        unknown => make_json_resp(
            400,
            json!({
                "error": format!(
                    "Unsupported handoff action '{unknown}': expected 'reserve', 'release', or 'commit'"
                )
            }),
        ),
    }
}

pub fn handle_verify_production_handoff(service: &DailyNewsService, body: &Value) -> Value {
    let cid = match body["candidate_id"].as_str() {
        Some(s) if !s.trim().is_empty() => s.trim(),
        _ => {
            return make_json_resp(
                400,
                json!({ "error": "Missing required field: 'candidate_id'" }),
            );
        }
    };
    match service.verify_production_handoff(cid) {
        Ok(handoff) => make_json_resp(
            200,
            json!({
                "status": "VERIFIED",
                "handoff": handoff
            }),
        ),
        Err((code, err)) => {
            let status_code = match code.as_str() {
                "ALREADY_CONSUMED" => 409,
                "STORAGE_ERROR" => 503,
                "NOT_FOUND" | "CANDIDATE_NOT_FOUND" => 404,
                _ => 422,
            };
            make_json_resp(
                status_code,
                json!({
                    "status": "REJECTED",
                    "code": code,
                    "error": err
                }),
            )
        }
    }
}

pub fn handle_release_handoff(service: &DailyNewsService, body: &Value) -> Value {
    let cid = body["candidate_id"].as_str().unwrap_or("").trim();
    let token = body["token"].as_str().unwrap_or("").trim();
    if cid.is_empty() {
        return make_json_resp(
            400,
            json!({ "error": "Missing required parameter: 'candidate_id'" }),
        );
    }
    if token.is_empty() {
        return make_json_resp(
            400,
            json!({ "error": "Missing required parameter: 'token'" }),
        );
    }
    match service.release_handoff(cid, token) {
        Ok(true) => make_json_resp(200, json!({ "status": "RELEASED", "candidate_id": cid })),
        Ok(false) => make_json_resp(404, json!({ "status": "NOT_FOUND", "candidate_id": cid })),
        Err(e) => make_json_resp(422, json!({ "status": "REJECTED", "error": e })),
    }
}

pub fn handle_commit_handoff(service: &DailyNewsService, body: &Value, req: &Value) -> Value {
    let cid = body["candidate_id"]
        .as_str()
        .or_else(|| body["id"].as_str())
        .or_else(|| body["candidate"]["id"].as_str())
        .unwrap_or("")
        .trim();

    if cid.is_empty() {
        return make_json_resp(
            400,
            json!({ "error": "Missing required parameter: 'candidate_id'" }),
        );
    }

    let idempotency_key = match extract_optional_idempotency_key(body, Some(req)) {
        Ok(k) => k,
        Err(err_resp) => return err_resp,
    };

    let token = body["token"]
        .as_str()
        .or_else(|| body["reservation_token"].as_str())
        .unwrap_or("")
        .trim();
    if token.is_empty() {
        return make_json_resp(
            400,
            json!({ "error": "Missing required parameter: 'token'" }),
        );
    }

    match service.commit_handoff_with_idempotency(cid, token, idempotency_key) {
        Ok(true) => make_json_resp(
            200,
            json!({
                "status": "PUBLISHED",
                "candidate_id": cid,
                "idempotent": idempotency_key.is_some()
            }),
        ),
        Ok(false) => make_json_resp(404, json!({ "status": "NOT_FOUND", "candidate_id": cid })),
        Err(e) => make_json_resp(422, json!({ "status": "REJECTED", "error": e })),
    }
}

pub fn handle_publish_idempotency(service: &DailyNewsService, method: &str, body: &Value) -> Value {
    if method == "GET" {
        let key = body["key"].as_str().unwrap_or("").trim();
        if key.is_empty() {
            return make_json_resp(
                400,
                json!({ "error": "Missing required query parameter: 'key'" }),
            );
        }
        return match service.check_publish_idempotency(key) {
            Ok(Some(record)) => make_json_resp(
                200,
                json!({
                    "status": "RECORDED",
                    "exists": true,
                    "record": record
                }),
            ),
            Ok(None) => make_json_resp(
                200,
                json!({
                    "status": "AVAILABLE",
                    "exists": false
                }),
            ),
            Err(e) => make_json_resp(500, json!({ "error": e })),
        };
    }

    if method == "POST" {
        let key = body["key"].as_str().unwrap_or("").trim();
        let cid = body["candidate_id"].as_str().unwrap_or("").trim();
        let action = body["action"].as_str().unwrap_or("publish_upload").trim();
        if key.is_empty() || cid.is_empty() {
            return make_json_resp(
                400,
                json!({ "error": "Missing required fields: 'key' and 'candidate_id'" }),
            );
        }
        return match service.register_publish_idempotency(key, cid, action) {
            Ok(true) => make_json_resp(
                200,
                json!({
                    "status": "REGISTERED",
                    "registered": true,
                    "key": key,
                    "candidate_id": cid
                }),
            ),
            Ok(false) => {
                let existing = service.check_publish_idempotency(key).ok().flatten();
                make_json_resp(
                    409,
                    json!({
                        "status": "DUPLICATE",
                        "registered": false,
                        "key": key,
                        "existing": existing
                    }),
                )
            }
            Err(e) => make_json_resp(500, json!({ "error": e })),
        };
    }

    make_json_resp(405, json!({ "error": "Method Not Allowed" }))
}
