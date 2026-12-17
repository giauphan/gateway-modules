//! Standalone HTTP / JSON-RPC media item routes for images and videos
//! (`/v1/images/{id}[/content?format=jpg]`, `/v1/videos/{id}[/content|/download|/thumbnail|/prompt]`).

use super::rpc::{
    extract_header, extract_headers_vec, make_binary_resp, make_json_resp,
    make_method_not_allowed_resp, make_redirect_resp, parse_json_body_with_query,
};
use super::service::rewrite_mount_urls;
use base64::Engine as _;
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

/// Maximum inline payload size (16 MiB raw -> ~21.3 MiB base64, safely below Toolcase Gateway's
/// 96 MiB `stdio-stream` stdout line ceiling) when zero-copy sendfile delegation is unavailable.
pub const MAX_STDIO_INLINE_MEDIA_BYTES: u64 = 16 * 1024 * 1024;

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

/// Parses a single RFC 9110 `bytes=...` range specification against `total_len`.
pub fn parse_single_byte_range(raw_header: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let spec = raw_header
        .trim()
        .strip_prefix("bytes=")
        .or_else(|| raw_header.trim().strip_prefix("BYTES="))?
        .trim();
    if spec.contains(',') {
        return None;
    }
    let (left, right) = spec.split_once('-')?;
    let (left, right) = (left.trim(), right.trim());
    if left.is_empty() {
        let suffix: u64 = right.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }
    let start: u64 = left.parse().ok()?;
    if start >= total_len {
        return None;
    }
    let end = if right.is_empty() {
        total_len - 1
    } else {
        right.parse::<u64>().ok()?.min(total_len - 1)
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

fn read_file_slice(path: &Path, start: u64, len: u64) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    if start > 0 {
        file.seek(SeekFrom::Start(start))?;
    }
    let cap = usize::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "requested byte range too large",
        )
    })?;
    let mut buf = Vec::with_capacity(cap.min(8 * 1024 * 1024));
    file.take(len).read_to_end(&mut buf)?;
    Ok(buf)
}

fn io_err_resp(err: io::Error) -> Value {
    let (code, _) = crate::http::io_error_to_http_status(err.kind());
    make_json_resp(code, json!({ "error": err.to_string() }))
}

fn caller_supports_sendfile(req: &Value) -> bool {
    extract_header(req, "x-gateway-sendfile-capable").is_some_and(|v| v.trim() == "1")
}

fn serve_local_media_file(
    path: &Path,
    mime: &str,
    base_headers: &[(&str, String)],
    req: &Value,
    is_head: bool,
) -> Value {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(e) => return io_err_resp(e),
    };
    let total_len = meta.len();
    let mut headers: Vec<(&str, String)> = base_headers.to_vec();
    let sendfile_path = if caller_supports_sendfile(req) {
        fs::canonicalize(path)
            .ok()
            .and_then(|p| p.to_str().map(str::to_string))
            .filter(|s| !s.contains(['\r', '\n', '\0']))
    } else {
        None
    };

    if let Some(range_hdr) = extract_header(req, "range").filter(|s| !s.trim().is_empty()) {
        match parse_single_byte_range(&range_hdr, total_len) {
            Some((start, raw_end)) => {
                let end = if sendfile_path.is_some() || is_head {
                    raw_end
                } else {
                    raw_end.min(start.saturating_add(MAX_STDIO_INLINE_MEDIA_BYTES - 1))
                };
                let slice_len = end - start + 1;
                headers.push(("content-range", format!("bytes {start}-{end}/{total_len}")));
                headers.push(("content-length", slice_len.to_string()));
                if is_head {
                    return make_binary_resp(206, mime, &[], &headers);
                }
                if let Some(canon) = sendfile_path {
                    headers.push(("x-gateway-sendfile", canon));
                    headers.push(("x-gateway-sendfile-range", format!("{start}-{end}")));
                    return make_binary_resp(206, mime, &[], &headers);
                }
                return match read_file_slice(path, start, slice_len) {
                    Ok(bytes) => make_binary_resp(206, mime, &bytes, &headers),
                    Err(e) => io_err_resp(e),
                };
            }
            None => {
                headers.push(("content-range", format!("bytes */{total_len}")));
                return make_binary_resp(416, mime, &[], &headers);
            }
        }
    }

    if is_head {
        headers.push(("content-length", total_len.to_string()));
        return make_binary_resp(200, mime, &[], &headers);
    }

    if let Some(canon) = sendfile_path {
        headers.push(("content-length", total_len.to_string()));
        headers.push(("x-gateway-sendfile", canon));
        return make_binary_resp(200, mime, &[], &headers);
    }

    if total_len > MAX_STDIO_INLINE_MEDIA_BYTES {
        let end = MAX_STDIO_INLINE_MEDIA_BYTES - 1;
        headers.push(("content-range", format!("bytes 0-{end}/{total_len}")));
        headers.push(("content-length", MAX_STDIO_INLINE_MEDIA_BYTES.to_string()));
        return match read_file_slice(path, 0, MAX_STDIO_INLINE_MEDIA_BYTES) {
            Ok(bytes) => make_binary_resp(206, mime, &bytes, &headers),
            Err(e) => io_err_resp(e),
        };
    }

    headers.push(("content-length", total_len.to_string()));
    match fs::read(path) {
        Ok(bytes) => make_binary_resp(200, mime, &bytes, &headers),
        Err(e) => io_err_resp(e),
    }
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
    let Some(job_id) = rest.strip_suffix("/content") else {
        return match crate::providers::museai::load_image_job(rest) {
            Ok(rec) => {
                let mut val = crate::providers::museai::image_job_response(&rec);
                rewrite_mount_urls(&mut val, mount);
                attach_all_media_full_urls(&mut val, req);
                make_json_resp(200, val)
            }
            Err(e) => io_err_resp(e),
        };
    };

    let wants_jpeg = query
        .split('&')
        .any(|kv| kv.eq_ignore_ascii_case("format=jpg") || kv.eq_ignore_ascii_case("format=jpeg"));
    let resolved = if wants_jpeg {
        crate::providers::museai::image::media::ensure_jpeg_image_variant(job_id)
            .map(|p| (p, "image/jpeg"))
    } else if !crate::providers::museai::image::lifecycle::is_valid_job_id(job_id) {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid job id",
        ))
    } else {
        crate::providers::museai::find_image_media(job_id).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("image media not found for job: {job_id}"),
            )
        })
    };

    let (path, mime) = match resolved {
        Ok(pair) => pair,
        Err(e) => return io_err_resp(e),
    };

    if query.contains("format=json") {
        return match fs::read(&path) {
            Ok(bytes) => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                make_json_resp(
                    200,
                    json!({
                        "id": job_id,
                        "mime_type": mime,
                        "size_bytes": bytes.len(),
                        "data_uri": format!("data:{mime};base64,{b64}")
                    }),
                )
            }
            Err(e) => io_err_resp(e),
        };
    }

    serve_local_media_file(
        &path,
        mime,
        &[
            ("accept-ranges", "bytes".into()),
            ("cache-control", "public, max-age=3600".into()),
        ],
        req,
        is_head,
    )
}

fn handle_video_prompt_patch(job_id: &str, query: &str, req: &Value, mount: &str) -> Value {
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
    match crate::providers::museai::lifecycle::update_job_prompt(job_id, prompt) {
        Ok(rec) => {
            let mut val = crate::providers::museai::video::video_job_status_json(&rec);
            crate::providers::museai::video::enrich_video_response_with_scenes(job_id, &mut val);
            rewrite_mount_urls(&mut val, mount);
            attach_all_media_full_urls(&mut val, req);
            make_json_resp(200, val)
        }
        Err(e) => io_err_resp(e),
    }
}

fn handle_video_thumbnail_route(job_id: &str, query: &str, req: &Value, is_head: bool) -> Value {
    let Ok(media_path) = crate::providers::museai::video::checked_video_media_path(job_id) else {
        return make_json_resp(400, json!({ "error": "invalid video job id" }));
    };
    if !media_path.is_file() {
        return make_json_resp(
            404,
            json!({ "error": "video media not found for thumbnail" }),
        );
    }
    let thumb_path = media_path.with_extension("thumb.jpg");
    let ready_thumb = match crate::providers::museai::video::ensure_video_thumbnail_jpeg(
        &media_path,
        &thumb_path,
    ) {
        Ok(p) => p,
        Err(e) => return io_err_resp(e),
    };
    if query.contains("format=json") {
        return match fs::read(&ready_thumb) {
            Ok(bytes) => {
                let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                make_json_resp(
                    200,
                    json!({
                        "id": job_id,
                        "mime_type": "image/jpeg",
                        "size_bytes": bytes.len(),
                        "body_b64": b64
                    }),
                )
            }
            Err(e) => io_err_resp(e),
        };
    }
    serve_local_media_file(
        &ready_thumb,
        "image/jpeg",
        &[
            ("accept-ranges", "bytes".into()),
            ("cache-control", "public, max-age=3600".into()),
        ],
        req,
        is_head,
    )
}

fn handle_video_content_route(
    job_id: &str,
    is_download: bool,
    query: &str,
    req: &Value,
    is_head: bool,
) -> Value {
    let Ok(media_path) = crate::providers::museai::video::checked_video_media_path(job_id) else {
        return make_json_resp(400, json!({ "error": "invalid video job id" }));
    };
    if media_path.is_file() {
        if query.contains("format=json") {
            return match fs::read(&media_path) {
                Ok(bytes) => {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                    make_json_resp(
                        200,
                        json!({
                            "id": job_id,
                            "mime_type": "video/mp4",
                            "size_bytes": bytes.len(),
                            "body_b64": b64
                        }),
                    )
                }
                Err(e) => io_err_resp(e),
            };
        }
        let disp = if is_download {
            format!("attachment; filename=\"{job_id}.mp4\"")
        } else {
            format!("inline; filename=\"{job_id}.mp4\"")
        };
        return serve_local_media_file(
            &media_path,
            "video/mp4",
            &[
                ("content-disposition", disp),
                ("accept-ranges", "bytes".into()),
                ("cache-control", "public, max-age=3600".into()),
            ],
            req,
            is_head,
        );
    }
    if let Ok(job) = crate::providers::museai::load_video_job(job_id) {
        if job.video_url.starts_with("https://") {
            return make_redirect_resp(&job.video_url);
        }
    }
    make_json_resp(404, json!({ "error": "video media not found" }))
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
        return handle_video_prompt_patch(job_id, query, req, mount);
    }

    if !is_get && !is_head {
        return make_method_not_allowed_resp("GET, HEAD");
    }

    if let Some(job_id) = rest.strip_suffix("/thumbnail") {
        return handle_video_thumbnail_route(job_id, query, req, is_head);
    }

    if let Some(job_id) = rest.strip_suffix("/download") {
        return handle_video_content_route(job_id, true, query, req, is_head);
    }
    if let Some(job_id) = rest.strip_suffix("/content") {
        let is_dl = query.contains("download=1") || query.contains("download=true");
        return handle_video_content_route(job_id, is_dl, query, req, is_head);
    }

    match crate::providers::museai::load_video_job(rest) {
        Ok(rec) => {
            let mut val = crate::providers::museai::video::video_job_status_json(&rec);
            crate::providers::museai::video::enrich_video_response_with_scenes(rest, &mut val);
            rewrite_mount_urls(&mut val, mount);
            attach_all_media_full_urls(&mut val, req);
            make_json_resp(200, val)
        }
        Err(e) => io_err_resp(e),
    }
}
