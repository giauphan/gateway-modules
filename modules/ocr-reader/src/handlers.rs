//! Primary REST & MCP Request Router for `ocr-reader`.

use crate::domain::{
    CropRect, DomainError, EngineChoice, ImageSource, OcrBatchRequest, OcrConfigPatch, OcrMode,
    OcrRequest, PreprocessPreset,
};
use crate::mcp::{get_mcp_tools_list, handle_mcp_jsonrpc, handle_mcp_tool_call};
use crate::multipart::{extract_multipart_boundary, parse_multipart};
use crate::openapi::{build_docs_catalog, build_openapi_spec, render_docs_html};
use crate::rpc::{
    attach_request_id, domain_error_resp, extract_header_value, extract_json_body,
    extract_raw_body_bytes, make_empty_resp, make_error_resp, make_html_resp, make_json_resp,
    parse_query_params,
};
use crate::service::OcrService;
use serde_json::{json, Value};
use std::collections::HashMap;

const MOUNT_PREFIX: &str = "/custom/ocr-reader";
const GATEWAY_MOUNT_PREFIX: &str = "/modules/ocr-reader";

#[must_use]
pub fn strip_mount_prefix(path: &str) -> &str {
    for prefix in [MOUNT_PREFIX, GATEWAY_MOUNT_PREFIX] {
        if let Some(rest) = path.strip_prefix(prefix) {
            if rest.is_empty() {
                return "";
            }
            if rest.starts_with('/') {
                return rest;
            }
        }
    }
    path
}

#[must_use]
pub fn handle_request(req: &Value, service: &OcrService) -> Value {
    let resp = dispatch_inner(req, service);
    attach_request_id(resp, req)
}

fn dispatch_inner(req: &Value, service: &OcrService) -> Value {
    let method = req
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET")
        .to_ascii_uppercase();
    if method == "OPTIONS" {
        return make_empty_resp(204);
    }

    let raw_path = req.get("path").and_then(Value::as_str).unwrap_or("/");
    let (path_only, query_str) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    let stripped = strip_mount_prefix(path_only).trim_matches('/');
    let clean_path = if stripped.is_empty() {
        "/".to_string()
    } else {
        format!("/{stripped}")
    };
    let query = parse_query_params(query_str);

    match (method.as_str(), clean_path.as_str()) {
        ("GET", "/" | "/health") => {
            let status = service.status();
            make_json_resp(
                200,
                &json!({
                    "ok": true,
                    "module": "ocr-reader",
                    "version": env!("CARGO_PKG_VERSION"),
                    "engines": status,
                }),
            )
        }
        ("GET", "/engines") => handle_engines_endpoint(service),
        ("GET", "/docs") => handle_docs_endpoint(&query),
        ("GET", "/openapi.json") => make_json_resp(200, &build_openapi_spec()),
        ("GET", "/config") => make_json_resp(
            200,
            &json!({
                "ok": true,
                "config": service.public_config(),
            }),
        ),
        ("POST", "/config") => {
            let Some(body) = extract_json_body(req) else {
                return make_error_resp(400, "invalid_request", "expected JSON config body");
            };
            let patch: OcrConfigPatch = match serde_json::from_value(body) {
                Ok(p) => p,
                Err(e) => {
                    return make_error_resp(
                        400,
                        "invalid_request",
                        &format!("invalid config patch: {e}"),
                    );
                }
            };
            match service.update_config(&patch) {
                Ok(cfg) => make_json_resp(200, &json!({ "ok": true, "config": cfg })),
                Err(e) => domain_error_resp(&e),
            }
        }
        ("GET", "/tools" | "/tools/list") => make_json_resp(200, &get_mcp_tools_list()),
        ("POST", "/mcp") => {
            let Some(body) = extract_json_body(req) else {
                return make_error_resp(400, "invalid_request", "expected JSON-RPC body");
            };
            let (status, resp) = handle_mcp_jsonrpc(&body, service);
            make_json_resp(status, &resp)
        }
        ("POST", "/tools/call") => {
            let Some(body) = extract_json_body(req) else {
                return make_error_resp(400, "invalid_request", "expected JSON tool call body");
            };
            let (status, resp) = handle_mcp_tool_call(&body, service);
            make_json_resp(status, &resp)
        }
        ("POST", "/ocr" | "/read") => handle_ocr_endpoint(req, &query, None, service),
        ("POST", "/ocr/number" | "/number") => {
            handle_ocr_endpoint(req, &query, Some(OcrMode::Number), service)
        }
        ("POST", "/ocr/code" | "/code" | "/ocr/otp") => {
            handle_ocr_endpoint(req, &query, Some(OcrMode::Code), service)
        }
        ("POST", "/ocr/batch" | "/batch") => handle_batch_endpoint(req, service),
        ("GET", "/ocr" | "/ocr/number" | "/ocr/code" | "/ocr/batch" | "/tools/call" | "/mcp") => {
            make_error_resp(405, "method_not_allowed", "use POST for this endpoint")
        }
        _ => make_error_resp(
            404,
            "not_found",
            &format!("route not found: {method} {clean_path}"),
        ),
    }
}

fn handle_engines_endpoint(service: &OcrService) -> Value {
    let status = service.status();
    let cfg = service.public_config();
    make_json_resp(
        200,
        &json!({
            "ok": true,
            "version": env!("CARGO_PKG_VERSION"),
            "engines": status,
            "limits": {
                "max_image_bytes": cfg.max_image_bytes,
                "max_image_pixels": cfg.max_image_pixels,
                "max_concurrency": cfg.max_concurrency,
                "max_batch_size": cfg.max_batch_size,
                "timeout_ms": cfg.timeout_ms,
                "allow_url_fetch": cfg.allow_url_fetch,
            }
        }),
    )
}

fn handle_docs_endpoint(query: &HashMap<String, String>) -> Value {
    let wants_json = query
        .get("format")
        .is_some_and(|f| f.eq_ignore_ascii_case("json"));
    if wants_json {
        make_json_resp(200, &build_docs_catalog())
    } else {
        make_html_resp(200, &render_docs_html())
    }
}

fn handle_ocr_endpoint(
    req: &Value,
    query: &HashMap<String, String>,
    forced_mode: Option<OcrMode>,
    service: &OcrService,
) -> Value {
    let ocr_req = match parse_ocr_request(req, query, forced_mode) {
        Ok(r) => r,
        Err(e) => return domain_error_resp(&e),
    };
    match service.recognize(&ocr_req) {
        Ok(res) => {
            let val = serde_json::to_value(&res).unwrap_or_else(|_| json!({ "ok": true }));
            make_json_resp(200, &val)
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn handle_batch_endpoint(req: &Value, service: &OcrService) -> Value {
    let Some(body) = extract_json_body(req) else {
        return make_error_resp(400, "invalid_request", "expected JSON batch body");
    };
    let batch: OcrBatchRequest = match serde_json::from_value(body) {
        Ok(b) => b,
        Err(e) => {
            return make_error_resp(
                400,
                "invalid_request",
                &format!("invalid batch payload: {e}"),
            );
        }
    };
    match service.recognize_batch(&batch) {
        Ok(resp) => {
            let val = serde_json::to_value(&resp).unwrap_or_else(|_| json!({ "ok": true }));
            make_json_resp(200, &val)
        }
        Err(e) => domain_error_resp(&e),
    }
}

fn parse_ocr_request(
    req: &Value,
    query: &HashMap<String, String>,
    forced_mode: Option<OcrMode>,
) -> Result<OcrRequest, DomainError> {
    let content_type = extract_header_value(req, "content-type")
        .unwrap_or("")
        .to_string();
    let ct_low = content_type.to_ascii_lowercase();

    if let Some(boundary) = extract_multipart_boundary(&content_type) {
        let raw = extract_raw_body_bytes(req);
        let parsed = parse_multipart(&raw, &boundary)?;
        let source = if let Some(img) = parsed.image_bytes {
            ImageSource::Bytes {
                data: img,
                hint_mime: parsed.image_content_type,
            }
        } else if let Some(b64) = parsed.fields.get("image_base64") {
            ImageSource::Base64(b64.clone())
        } else if let Some(url) = parsed.fields.get("image_url") {
            ImageSource::Url(url.clone())
        } else {
            return Err(DomainError::InvalidRequest(
                "multipart body must include an 'image' file, 'image_base64', or 'image_url' field"
                    .into(),
            ));
        };
        return Ok(options_from_map(source, &parsed.fields, query, forced_mode));
    }

    if ct_low.starts_with("image/") || ct_low.starts_with("application/octet-stream") {
        let data = extract_raw_body_bytes(req);
        if data.is_empty() {
            return Err(DomainError::InvalidRequest(
                "empty binary image request body".into(),
            ));
        }
        let source = ImageSource::Bytes {
            data,
            hint_mime: Some(content_type),
        };
        let empty = HashMap::new();
        return Ok(options_from_map(source, &empty, query, forced_mode));
    }

    let json_body = extract_json_body(req).ok_or_else(|| {
        DomainError::InvalidRequest(
            "expected JSON body (image_base64/image_url), raw image/* bytes, or multipart/form-data"
                .into(),
        )
    })?;

    let source = if let Some(b64) = json_body
        .get("image_base64")
        .or_else(|| json_body.get("image"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        ImageSource::Base64(b64.to_string())
    } else if let Some(url) = json_body
        .get("image_url")
        .or_else(|| json_body.get("url"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        ImageSource::Url(url.to_string())
    } else {
        return Err(DomainError::InvalidRequest(
            "JSON request must provide 'image_base64' or 'image_url'".into(),
        ));
    };

    let mode = forced_mode.unwrap_or_else(|| {
        json_body
            .get("mode")
            .and_then(Value::as_str)
            .or_else(|| query.get("mode").map(String::as_str))
            .map_or(OcrMode::Auto, OcrMode::parse_lossy)
    });
    let engine = json_body
        .get("engine")
        .and_then(Value::as_str)
        .or_else(|| query.get("engine").map(String::as_str))
        .map_or(EngineChoice::Auto, EngineChoice::parse_lossy);
    let preprocess = json_body
        .get("preprocess")
        .and_then(Value::as_str)
        .or_else(|| query.get("preprocess").map(String::as_str))
        .map_or(PreprocessPreset::Auto, PreprocessPreset::parse_lossy);

    let crop = json_body
        .get("crop")
        .and_then(|v| serde_json::from_value::<CropRect>(v.clone()).ok());

    let psm = json_body
        .get("psm")
        .and_then(Value::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .or_else(|| query.get("psm").and_then(|s| s.parse::<u8>().ok()));

    #[allow(clippy::cast_possible_truncation)]
    let min_confidence = json_body
        .get("min_confidence")
        .and_then(Value::as_f64)
        .map(|f| f as f32);

    Ok(OcrRequest {
        source,
        mode,
        engine,
        lang: json_body
            .get("lang")
            .and_then(Value::as_str)
            .or_else(|| query.get("lang").map(String::as_str))
            .map(ToString::to_string),
        psm,
        whitelist: json_body
            .get("whitelist")
            .and_then(Value::as_str)
            .or_else(|| query.get("whitelist").map(String::as_str))
            .map(ToString::to_string),
        allow_decimal: json_body
            .get("allow_decimal")
            .and_then(Value::as_bool)
            .or_else(|| query.get("allow_decimal").map(|s| parse_bool(s)))
            .unwrap_or(false),
        preprocess,
        crop,
        min_confidence,
        include_words: json_body
            .get("include_words")
            .and_then(Value::as_bool)
            .or_else(|| query.get("include_words").map(|s| parse_bool(s)))
            .unwrap_or(false),
        multi_pass: json_body
            .get("multi_pass")
            .and_then(Value::as_bool)
            .or_else(|| query.get("multi_pass").map(|s| parse_bool(s)))
            .unwrap_or(false),
    })
}

fn options_from_map(
    source: ImageSource,
    fields: &HashMap<String, String>,
    query: &HashMap<String, String>,
    forced_mode: Option<OcrMode>,
) -> OcrRequest {
    let get = |key: &str| {
        fields
            .get(key)
            .or_else(|| query.get(key))
            .map(String::as_str)
    };

    let mode =
        forced_mode.unwrap_or_else(|| get("mode").map_or(OcrMode::Auto, OcrMode::parse_lossy));
    let engine = get("engine").map_or(EngineChoice::Auto, EngineChoice::parse_lossy);
    let preprocess =
        get("preprocess").map_or(PreprocessPreset::Auto, PreprocessPreset::parse_lossy);

    #[allow(clippy::cast_possible_truncation)]
    let min_confidence = get("min_confidence").and_then(|s| s.parse::<f32>().ok());

    OcrRequest {
        source,
        mode,
        engine,
        lang: get("lang").map(ToString::to_string),
        psm: get("psm").and_then(|s| s.parse::<u8>().ok()),
        whitelist: get("whitelist").map(ToString::to_string),
        allow_decimal: get("allow_decimal").is_some_and(parse_bool),
        preprocess,
        crop: None,
        min_confidence,
        include_words: get("include_words").is_some_and(parse_bool),
        multi_pass: get("multi_pass").is_some_and(parse_bool),
    }
}

fn parse_bool(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}
