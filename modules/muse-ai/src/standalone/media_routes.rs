//! Standalone HTTP / JSON-RPC media item routes for images and videos
//! (`/v1/images/{id}[/content?format=jpg]`, `/v1/videos/{id}[/content|/download|/thumbnail|/prompt]`).

use super::rpc::{
    extract_headers_vec, make_binary_resp, make_json_resp, make_method_not_allowed_resp,
    make_redirect_resp, parse_json_body_with_query,
};
use super::service::rewrite_mount_urls;
use base64::Engine as _;
use serde_json::{json, Value};

pub(crate) fn attach_external_full_url(
    payload: &mut Value,
    req: &Value,
    url_key: &str,
    full_key: &str,
) {
    let headers = extract_headers_vec(req);
    let Some(host) = crate::providers::museai::image::handlers::sanitize_host_header(
        crate::http::header_value(&headers, "host"),
    ) else {
        return;
    };
    let scheme = crate::providers::museai::image::handlers::detect_external_scheme(&headers);
    let Some(rel) = payload
        .get(url_key)
        .and_then(Value::as_str)
        .filter(|s| s.starts_with('/'))
        .map(str::to_string)
    else {
        return;
    };
    if let Some(obj) = payload.as_object_mut() {
        obj.insert(
            full_key.to_string(),
            Value::String(format!("{scheme}://{host}{rel}")),
        );
    }
}

pub(crate) fn attach_all_media_full_urls(payload: &mut Value, req: &Value) {
    attach_external_full_url(payload, req, "image_url", "full_image_url");
    attach_external_full_url(payload, req, "jpeg_url", "full_jpeg_url");
    attach_external_full_url(payload, req, "video_url", "full_video_url");
    attach_external_full_url(payload, req, "thumbnail_url", "full_thumbnail_url");
}

pub(crate) fn handle_image_item(
    rest: &str,
    query: &str,
    req: &Value,
    mount: &str,
    is_get: bool,
    is_head: bool,
) -> Value {
    if !is_get && !is_head {
        return make_method_not_allowed_resp("GET, HEAD");
    }
    if let Some(job_id) = rest.strip_suffix("/content") {
        let wants_jpeg = query.split('&').any(|kv| {
            kv.eq_ignore_ascii_case("format=jpg") || kv.eq_ignore_ascii_case("format=jpeg")
        });
        let load_res = if wants_jpeg {
            crate::providers::museai::image::media::ensure_jpeg_image_variant(job_id)
                .and_then(|p| std::fs::read(p).map(|b| (b, "image/jpeg")))
        } else {
            crate::providers::museai::load_image_media(job_id)
        };
        match load_res {
            Ok((bytes, mime)) => {
                if query.contains("format=json") {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                    return make_json_resp(
                        200,
                        json!({
                            "id": job_id,
                            "mime_type": mime,
                            "size_bytes": bytes.len(),
                            "data_uri": format!("data:{mime};base64,{b64}")
                        }),
                    );
                }
                let body = if is_head { &[][..] } else { bytes.as_slice() };
                make_binary_resp(
                    200,
                    mime,
                    body,
                    &[("cache-control", "public, max-age=3600".into())],
                )
            }
            Err(e) => {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                make_json_resp(code, json!({ "error": e.to_string() }))
            }
        }
    } else {
        match crate::providers::museai::load_image_job(rest) {
            Ok(rec) => {
                let mut val = crate::providers::museai::image_job_response(&rec);
                rewrite_mount_urls(&mut val, mount);
                attach_all_media_full_urls(&mut val, req);
                make_json_resp(200, val)
            }
            Err(e) => {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                make_json_resp(code, json!({ "error": e.to_string() }))
            }
        }
    }
}

pub(crate) fn handle_video_item(
    rest: &str,
    query: &str,
    req: &Value,
    mount: &str,
    is_get: bool,
    is_head: bool,
    is_patch: bool,
) -> Value {
    if let Some(job_id) = rest.strip_suffix("/prompt") {
        if !is_patch {
            return make_method_not_allowed_resp("PATCH");
        }
        let body = match parse_json_body_with_query(req, query) {
            Ok(b) => b,
            Err(e) => return make_json_resp(400, json!({ "error": e })),
        };
        let Some(prompt) = body
            .get("prompt")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            return make_json_resp(400, json!({ "error": "missing 'prompt'" }));
        };
        return match crate::providers::museai::lifecycle::update_job_prompt(job_id, prompt) {
            Ok(rec) => match crate::providers::museai::video::video_job_response(rec) {
                Ok(mut val) => {
                    rewrite_mount_urls(&mut val, mount);
                    attach_all_media_full_urls(&mut val, req);
                    make_json_resp(200, val)
                }
                Err(e) => make_json_resp(409, json!({ "error": e.to_string() })),
            },
            Err(e) => {
                let (code, _) = crate::http::io_error_to_http_status(e.kind());
                make_json_resp(code, json!({ "error": e.to_string() }))
            }
        };
    }

    if !is_get && !is_head {
        return make_method_not_allowed_resp("GET, HEAD");
    }

    if let Some(job_id) = rest.strip_suffix("/thumbnail") {
        let Ok(media_path) = crate::providers::museai::video::checked_video_media_path(job_id)
        else {
            return make_json_resp(400, json!({ "error": "invalid video job id" }));
        };
        if !media_path.is_file() {
            return make_json_resp(
                404,
                json!({ "error": "video media not found for thumbnail" }),
            );
        }
        let thumb_path = media_path.with_extension("thumb.jpg");
        return match crate::providers::museai::video::ensure_video_thumbnail_jpeg(
            &media_path,
            &thumb_path,
        )
        .and_then(std::fs::read)
        {
            Ok(bytes) => {
                if query.contains("format=json") {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                    return make_json_resp(
                        200,
                        json!({
                            "id": job_id,
                            "mime_type": "image/jpeg",
                            "size_bytes": bytes.len(),
                            "body_b64": b64
                        }),
                    );
                }
                let body = if is_head { &[][..] } else { bytes.as_slice() };
                make_binary_resp(
                    200,
                    "image/jpeg",
                    body,
                    &[("cache-control", "public, max-age=3600".into())],
                )
            }
            Err(e) => make_json_resp(500, json!({ "error": e.to_string() })),
        };
    }

    let (maybe_content_id, is_download) = if let Some(id) = rest.strip_suffix("/download") {
        (Some(id), true)
    } else if let Some(id) = rest.strip_suffix("/content") {
        (
            Some(id),
            query.contains("download=1") || query.contains("download=true"),
        )
    } else {
        (None, false)
    };

    if let Some(job_id) = maybe_content_id {
        let Ok(media_path) = crate::providers::museai::video::checked_video_media_path(job_id)
        else {
            return make_json_resp(400, json!({ "error": "invalid video job id" }));
        };
        if media_path.is_file() {
            match std::fs::read(&media_path) {
                Ok(bytes) => {
                    if query.contains("format=json") {
                        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                        return make_json_resp(
                            200,
                            json!({
                                "id": job_id,
                                "mime_type": "video/mp4",
                                "size_bytes": bytes.len(),
                                "body_b64": b64
                            }),
                        );
                    }
                    let disp = if is_download {
                        format!("attachment; filename=\"{job_id}.mp4\"")
                    } else {
                        format!("inline; filename=\"{job_id}.mp4\"")
                    };
                    let body = if is_head { &[][..] } else { bytes.as_slice() };
                    return make_binary_resp(
                        200,
                        "video/mp4",
                        body,
                        &[
                            ("content-disposition", disp),
                            ("accept-ranges", "bytes".into()),
                            ("cache-control", "public, max-age=3600".into()),
                        ],
                    );
                }
                Err(e) => return make_json_resp(500, json!({ "error": e.to_string() })),
            }
        }
        if let Ok(job) = crate::providers::museai::load_video_job(job_id) {
            if job.video_url.starts_with("https://") {
                return make_redirect_resp(&job.video_url);
            }
        }
        return make_json_resp(404, json!({ "error": "video media not found" }));
    }

    match crate::providers::museai::load_video_job(rest) {
        Ok(rec) => match crate::providers::museai::video::video_job_response(rec) {
            Ok(mut val) => {
                crate::providers::museai::video::enrich_video_response_with_scenes(rest, &mut val);
                rewrite_mount_urls(&mut val, mount);
                attach_all_media_full_urls(&mut val, req);
                make_json_resp(200, val)
            }
            Err(e) => make_json_resp(409, json!({ "error": e.to_string() })),
        },
        Err(e) => {
            let (code, _) = crate::http::io_error_to_http_status(e.kind());
            make_json_resp(code, json!({ "error": e.to_string() }))
        }
    }
}
