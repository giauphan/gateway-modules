//! Storage pool, virtual folder, load-balanced file upload/download, and rebalancer HTTP routes.

use serde_json::{json, Value};

use crate::domain::{DomainError, FolderPlacementPolicy};
use crate::multipart::parse_multipart_upload;
use crate::ports::FileFilter;
use crate::rpc::{
    domain_error_resp, extract_header_value, extract_json_body, extract_raw_body_bytes,
    make_binary_resp, make_error_resp, make_json_resp, parse_query_params,
};
use crate::service::{CenterDriveService, SaveFileRequest, UploadPayloadSource};

pub fn dispatch_storage_routes(
    method: &str,
    sub_path: &str,
    query_str: &str,
    req: &Value,
    service: &CenterDriveService,
) -> Value {
    match (method, sub_path) {
        ("GET", "/storage/stats") => match service.get_pool_stats() {
            Ok(stats) => make_json_resp(200, &json!({ "ok": true, "pool": stats })),
            Err(e) => domain_error_resp(&e),
        },
        ("GET" | "POST", "/storage/plan") => handle_storage_plan(method, query_str, req, service),
        ("POST", "/storage/rebalance") => handle_rebalance(req, service),
        ("GET", "/folders") => handle_list_folders(service),
        ("POST", "/folders") => handle_upsert_folder(req, service),
        ("GET", "/files") => handle_list_files(query_str, service),
        ("POST", "/files/upload" | "/files/save") => handle_upload_file(req, service),
        _ => dispatch_parameterized_routes(method, sub_path, req, service),
    }
}

fn dispatch_parameterized_routes(
    method: &str,
    sub_path: &str,
    req: &Value,
    service: &CenterDriveService,
) -> Value {
    if let Some(folder_id) = sub_path.strip_prefix("/folders/") {
        return dispatch_folder_item_route(method, sub_path, folder_id, service);
    }
    if let Some(rest) = sub_path.strip_prefix("/files/") {
        return dispatch_file_item_route(method, sub_path, rest, req, service);
    }
    route_not_found(method, sub_path)
}

fn dispatch_folder_item_route(
    method: &str,
    sub_path: &str,
    folder_id: &str,
    service: &CenterDriveService,
) -> Value {
    if method != "DELETE" || folder_id.contains('/') {
        return route_not_found(method, sub_path);
    }
    match service.delete_folder(folder_id) {
        Ok(deleted) => make_json_resp(200, &json!({ "ok": true, "deleted": deleted })),
        Err(e) => domain_error_resp(&e),
    }
}

fn dispatch_file_item_route(
    method: &str,
    sub_path: &str,
    rest: &str,
    req: &Value,
    service: &CenterDriveService,
) -> Value {
    match method {
        "DELETE" if !rest.contains('/') => match service.delete_file(rest) {
            Ok(deleted) => make_json_resp(200, &json!({ "ok": true, "deleted_file": deleted })),
            Err(e) => domain_error_resp(&e),
        },
        "GET" => dispatch_file_get_route(sub_path, rest, service),
        "POST" => rest.strip_suffix("/move").map_or_else(
            || route_not_found(method, sub_path),
            |file_id| handle_move_file(file_id, req, service),
        ),
        _ => route_not_found(method, sub_path),
    }
}

fn dispatch_file_get_route(sub_path: &str, rest: &str, service: &CenterDriveService) -> Value {
    if let Some(file_id) = rest.strip_suffix("/download") {
        return match service.download_file_bytes(file_id, None) {
            Ok((file, bytes)) => make_binary_resp(200, &file.mime_type, &file.file_name, &bytes),
            Err(e) => domain_error_resp(&e),
        };
    }
    if !rest.contains('/') {
        return match service.get_file(rest) {
            Ok(file) => make_json_resp(200, &json!({ "ok": true, "file": file })),
            Err(e) => domain_error_resp(&e),
        };
    }
    route_not_found("GET", sub_path)
}

fn route_not_found(method: &str, sub_path: &str) -> Value {
    make_error_resp(
        404,
        "not_found",
        &format!("route not found: {method} {sub_path}"),
    )
}

fn handle_storage_plan(
    method: &str,
    query_str: &str,
    req: &Value,
    service: &CenterDriveService,
) -> Value {
    let (folder_path, size_bytes) = if method == "GET" {
        let q = parse_query_params(query_str);
        let fp = q.get("folder_path").cloned().unwrap_or_else(|| "/".into());
        let sz = q
            .get("size_bytes")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        (fp, sz)
    } else {
        let body = match extract_json_body(req) {
            Ok(b) => b,
            Err(e) => return domain_error_resp(&e),
        };
        let fp = body
            .get("folder_path")
            .and_then(Value::as_str)
            .unwrap_or("/")
            .to_string();
        let sz = body.get("size_bytes").and_then(Value::as_u64).unwrap_or(0);
        (fp, sz)
    };

    match service.preview_allocation(&folder_path, size_bytes) {
        Ok(plan) => make_json_resp(200, &json!({ "ok": true, "plan": plan })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_rebalance(req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let ratio = body.get("target_max_fill_ratio").and_then(Value::as_f64);
    let max_moves = body
        .get("max_moves")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok());
    let dry_run = body.get("dry_run").and_then(Value::as_bool).unwrap_or(true);

    match service.rebalance_pool(ratio, max_moves, dry_run) {
        Ok(report) => make_json_resp(200, &json!({ "ok": true, "report": report })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_list_folders(service: &CenterDriveService) -> Value {
    match (service.list_folders(), service.list_folder_bindings(None)) {
        (Ok(folders), Ok(bindings)) => make_json_resp(
            200,
            &json!({
                "ok": true,
                "count": folders.len(),
                "folders": folders,
                "bindings": bindings,
            }),
        ),
        (Err(e), _) | (_, Err(e)) => domain_error_resp(&e),
    }
}

fn handle_upsert_folder(req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let path = body.get("path").and_then(Value::as_str).unwrap_or("/");
    let policy = body.get("placement_policy").and_then(Value::as_str).map_or(
        FolderPlacementPolicy::AutoBalance,
        FolderPlacementPolicy::parse_lossy,
    );
    let preferred = body.get("preferred_account_id").and_then(Value::as_str);

    match service.create_or_update_folder(path, policy, preferred) {
        Ok(folder) => make_json_resp(200, &json!({ "ok": true, "folder": folder })),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_list_files(query_str: &str, service: &CenterDriveService) -> Value {
    let q = parse_query_params(query_str);
    let filter = FileFilter {
        folder_path: q.get("folder_path").cloned(),
        account_id: q.get("account_id").cloned(),
        query: q.get("query").cloned(),
        mime_type: q.get("mime_type").cloned(),
        limit: q
            .get("limit")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(100),
        offset: q
            .get("offset")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0),
    };
    match service.list_files(&filter) {
        Ok(files) => make_json_resp(
            200,
            &json!({ "ok": true, "count": files.len(), "files": files }),
        ),
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_upload_file(req: &Value, service: &CenterDriveService) -> Value {
    let ct = extract_header_value(req, "content-type")
        .unwrap_or("")
        .to_ascii_lowercase();
    let save_req = if ct.contains("multipart/form-data") {
        match parse_multipart_req(req) {
            Ok(r) => r,
            Err(e) => return domain_error_resp(&e),
        }
    } else if ct.contains("application/json") || ct.is_empty() {
        match parse_json_upload_req(req) {
            Ok(r) => r,
            Err(e) => return domain_error_resp(&e),
        }
    } else {
        match parse_raw_binary_upload_req(req, &ct) {
            Ok(r) => r,
            Err(e) => return domain_error_resp(&e),
        }
    };

    match service.save_file_balanced(save_req) {
        Ok(outcome) => make_json_resp(200, &json!({ "ok": true, "result": outcome })),
        Err(e) => domain_error_resp(&e),
    }
}

fn parse_multipart_req(req: &Value) -> Result<SaveFileRequest, DomainError> {
    let ct = extract_header_value(req, "content-type").unwrap_or("");
    let raw = extract_raw_body_bytes(req)?;
    let parsed = parse_multipart_upload(ct, &raw)?;
    Ok(SaveFileRequest {
        file_name: parsed.file_name,
        folder_path: parsed.folder_path.unwrap_or_else(|| "/".into()),
        mime_type: Some(parsed.mime_type),
        placement_policy: parsed
            .placement_policy
            .as_deref()
            .map(FolderPlacementPolicy::parse_lossy),
        preferred_account_id: parsed.preferred_account_id,
        source: UploadPayloadSource::Bytes(parsed.file_bytes),
    })
}

fn parse_json_upload_req(req: &Value) -> Result<SaveFileRequest, DomainError> {
    let body = extract_json_body(req)?;
    let file_name = body
        .get("file_name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let folder_path = body
        .get("folder_path")
        .and_then(Value::as_str)
        .unwrap_or("/")
        .to_string();
    let mime_type = body
        .get("mime_type")
        .and_then(Value::as_str)
        .map(str::to_string);
    let placement_policy = body
        .get("placement_policy")
        .and_then(Value::as_str)
        .map(FolderPlacementPolicy::parse_lossy);
    let preferred_account_id = body
        .get("preferred_account_id")
        .and_then(Value::as_str)
        .map(str::to_string);

    let source = if let Some(b64) = body.get("content_base64").and_then(Value::as_str) {
        UploadPayloadSource::Base64(b64.to_string())
    } else if let Some(txt) = body.get("content_text").and_then(Value::as_str) {
        UploadPayloadSource::Text(txt.to_string())
    } else if let Some(url) = body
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

    Ok(SaveFileRequest {
        file_name,
        folder_path,
        mime_type,
        placement_policy,
        preferred_account_id,
        source,
    })
}

fn parse_raw_binary_upload_req(req: &Value, ct: &str) -> Result<SaveFileRequest, DomainError> {
    let bytes = extract_raw_body_bytes(req)?;
    let file_name = extract_header_value(req, "x-file-name")
        .unwrap_or("upload.bin")
        .to_string();
    let folder_path = extract_header_value(req, "x-folder-path")
        .unwrap_or("/")
        .to_string();
    let policy =
        extract_header_value(req, "x-placement-policy").map(FolderPlacementPolicy::parse_lossy);
    let preferred = extract_header_value(req, "x-preferred-account-id").map(str::to_string);
    Ok(SaveFileRequest {
        file_name,
        folder_path,
        mime_type: Some(ct.split(';').next().unwrap_or(ct).trim().to_string()),
        placement_policy: policy,
        preferred_account_id: preferred,
        source: UploadPayloadSource::Bytes(bytes),
    })
}

fn handle_move_file(file_id: &str, req: &Value, service: &CenterDriveService) -> Value {
    let body = match extract_json_body(req) {
        Ok(b) => b,
        Err(e) => return domain_error_resp(&e),
    };
    let target = body
        .get("target_account_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    match service.relocate_file(file_id, target) {
        Ok(file) => make_json_resp(200, &json!({ "ok": true, "file": file })),
        Err(e) => domain_error_resp(&e),
    }
}
