#!/usr/bin/env python3
"""
Meta Business Suite / Facebook Creator Studio Adapter for Toolcase Gateway (stdio-stream protocol).
Clean Architecture Layer: Interface Adapters.
"""

import base64
import binascii
import io
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.parse
import uuid

from facebook_suite import (
    MODULE_VERSION,
    PublishSpec,
    VideoUploadSession,
    build_masked_config_view,
    delete_object,
    extract_facebook_config_from_har,
    fetch_page_access_token,
    fetch_profile_or_scopes,
    finish_video_upload,
    get_mcp_tools_list,
    handle_mcp_jsonrpc_envelope,
    handle_mcp_tool_call,
    init_video_upload,
    load_module_config,
    mask_secret,
    normalize_mcp_tool_name,
    parse_bool,
    parse_schedule_time,
    parse_strict_int,
    publish_feed_status,
    publish_reel_or_post,
    render_module_ui_html,
    sanitize_filename,
    save_module_config,
    start_video_upload,
    upload_and_publish_video,
    upload_video_chunk,
    validate_video_file_path,
)


MODULE_DIR = Path(__file__).resolve().parent


def json_resp(status: int, payload: dict, extra_headers: Optional[Dict[str, str]] = None) -> dict:
    headers = {
        "content-type": "application/json",
        "x-content-type-options": "nosniff",
    }
    if extra_headers:
        headers.update(extra_headers)
    return {
        "status": status,
        "headers": headers,
        "body": json.dumps(payload, allow_nan=False),
    }


def empty_resp(status: int = 202) -> dict:
    return {
        "status": status,
        "headers": {"x-content-type-options": "nosniff"},
        "body": "",
    }


def html_resp(status: int, html: str) -> dict:
    return {
        "status": status,
        "headers": {
            "content-type": "text/html; charset=utf-8",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "content-security-policy": (
                "default-src 'self'; "
                "script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; "
                "connect-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            ),
        },
        "body": html,
    }


def normalize_headers(raw_headers: Any) -> Dict[str, str]:
    if isinstance(raw_headers, dict):
        return {str(k).lower(): str(v) for k, v in raw_headers.items() if k is not None and v is not None}
    if isinstance(raw_headers, list):
        out: Dict[str, str] = {}
        for item in raw_headers:
            if isinstance(item, (list, tuple)) and len(item) == 2 and item[0] is not None and item[1] is not None:
                out[str(item[0]).lower()] = str(item[1])
        return out
    return {}


def _extract_query_params(raw_query: str, req_query: Any) -> Dict[str, Any]:
    params: Dict[str, Any] = {}
    if raw_query:
        for k, vals in urllib.parse.parse_qs(raw_query, keep_blank_values=False).items():
            if vals:
                params[k] = vals[0]
    if isinstance(req_query, dict):
        for k, v in req_query.items():
            if isinstance(v, list) and v:
                params[str(k)] = v[0]
            elif v is not None:
                params[str(k)] = v
    return params


def _parse_json_object(raw_body: Any) -> Dict[str, Any]:
    """Parses request body and guarantees a JSON object (dict), rejecting arrays/primitives."""
    if raw_body is None:
        return {}
    if isinstance(raw_body, dict):
        return dict(raw_body)
    if isinstance(raw_body, (bytes, bytearray)):
        raw_body = bytes(raw_body).decode("utf-8", errors="replace")
    if not isinstance(raw_body, str):
        raise ValueError("Request body must be a JSON object")
    stripped = raw_body.strip()
    if not stripped:
        return {}
    parsed = json.loads(stripped)
    if not isinstance(parsed, dict):
        raise ValueError("Request body must be a JSON object")
    return parsed


def _handle_api_resp(res: Any, success_code: int = 200) -> dict:
    """Inspects upstream API result and returns appropriate HTTP status code."""
    if not isinstance(res, dict):
        return json_resp(502, {"error": {"code": 502, "message": "Invalid upstream response structure"}})
    if "error" in res:
        err = res["error"]
        code = 502
        if isinstance(err, dict) and isinstance(err.get("code"), int) and not isinstance(err.get("code"), bool):
            if 400 <= err["code"] < 600:
                code = err["code"]
        return json_resp(code, res)
    return json_resp(success_code, res)


def _allowed_media_roots() -> List[Path]:
    """
    Restricts server-side video_path reads to FACEBOOK_SUITE_MEDIA_DIR when set,
    falling back to the legacy MEDIA_DIR setting, then strictly to MODULE_DIR /
    'media' (never Path.cwd() or /tmp).
    """
    raw_env = (
        os.environ.get("FACEBOOK_SUITE_MEDIA_DIR", "").strip()
        or os.environ.get("MEDIA_DIR", "").strip()
    )
    if raw_env:
        roots = [Path(p.strip()).resolve() for p in raw_env.split(os.pathsep) if p.strip()]
        if roots:
            return roots
    return [(MODULE_DIR / "media").resolve()]


def _extract_video_source(body: Dict[str, Any]) -> Tuple[Optional[bytes], Optional[str], str]:
    """
    Resolves video upload input without loading on-disk files into RAM.
    Returns (video_bytes, validated_video_path, safe_file_name).
    """
    raw_file_name = body.get("file_name")
    if raw_file_name is not None and not isinstance(raw_file_name, str):
        raise ValueError("Invalid file_name: expected string")
    safe_name = sanitize_filename(raw_file_name, default="") if raw_file_name else ""

    has_path_key = ("video_path" in body and body["video_path"] is not None) or (
        "file_path" in body and body["file_path"] is not None
    )
    if has_path_key:
        raw_path = body.get("video_path") if body.get("video_path") is not None else body.get("file_path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("Invalid video_path: expected non-empty string")
        resolved = validate_video_file_path(raw_path, allowed_roots=_allowed_media_roots())
        final_name = safe_name or sanitize_filename(resolved.name)
        return None, str(resolved), final_name

    if "video_base64" in body and body["video_base64"] is not None:
        raw_b64 = body["video_base64"]
        if not isinstance(raw_b64, str) or not raw_b64.strip():
            raise ValueError("Invalid video_base64: expected non-empty base64 string")
        try:
            decoded = base64.b64decode(raw_b64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid base64 video payload: {exc}") from exc
        if not decoded:
            raise ValueError("Decoded video_base64 payload is empty")
        return decoded, None, safe_name or "video.mp4"

    return None, None, safe_name or "video.mp4"


def _extract_schedule_time(body: Dict[str, Any], query_params: Optional[Dict[str, Any]] = None) -> Optional[int]:
    """Strictly extracts and validates scheduled timestamp, supporting schedule_time alias."""
    val = body.get("scheduled_publish_time")
    if val is None:
        val = body.get("schedule_time")
    if val is None and query_params:
        val = query_params.get("scheduled_publish_time")
        if val is None:
            val = query_params.get("schedule_time")
    return parse_schedule_time(val)


def _extract_auto_translate(body: Dict[str, Any], cfg: Dict[str, Any]) -> bool:
    raw = body.get("enable_auto_translate")
    if raw is None:
        raw = cfg.get("auto_translate", True)
    return bool(parse_bool(raw, default=True))


def _parse_mcp_payload(raw_body: Any) -> Any:
    if raw_body is None:
        return {}
    if isinstance(raw_body, (dict, list)):
        return raw_body
    if isinstance(raw_body, (bytes, bytearray)):
        raw_body = bytes(raw_body).decode("utf-8", errors="replace")
    if not isinstance(raw_body, str):
        raise ValueError("Request body must be JSON")
    stripped = raw_body.strip()
    if not stripped:
        return {}
    return json.loads(stripped)


def _dispatch_mcp_route(
    cfg: Dict[str, Any],
    raw_body: Any,
    header_tool: str,
    module_enabled: bool,
    is_jsonrpc_endpoint: bool = False,
) -> dict:
    try:
        parsed = _parse_mcp_payload(raw_body)
    except Exception as exc:
        if is_jsonrpc_endpoint:
            return json_resp(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"Parse error: {exc}"}})
        return json_resp(400, {"error": {"code": 400, "message": f"Invalid JSON: {exc}"}})

    if (is_jsonrpc_endpoint and isinstance(parsed, list)) or (isinstance(parsed, dict) and ("jsonrpc" in parsed or isinstance(parsed.get("method"), str))):
        status_code, rpc_payload = handle_mcp_jsonrpc_envelope(cfg, parsed, header_tool or None)
        if rpc_payload is None:
            return empty_resp(status_code)
        return json_resp(status_code, rpc_payload)

    if not isinstance(parsed, dict):
        return json_resp(400, {"error": {"code": 400, "message": "Request body must be a JSON object"}})
    b = parsed

    t_name = header_tool or str(b.get("name") or "")
    normalized_tool = normalize_mcp_tool_name(t_name)
    if not module_enabled and normalized_tool != "get_status":
        return json_resp(403, {"error": {"code": 403, "message": "Meta Business Suite module is currently disabled."}})

    if "arguments" in b and b["arguments"] is not None:
        if not isinstance(b["arguments"], dict):
            return json_resp(400, {"error": {"code": 400, "message": "MCP 'arguments' must be a JSON object"}})
        t_args = b["arguments"]
    else:
        t_args = {k: v for k, v in b.items() if k != "name"} if "name" in b else b

    res = handle_mcp_tool_call(cfg, t_name, t_args)
    return json_resp(400 if res.get("isError") else 200, res)


def handle_request(req: Any) -> dict:
    if not isinstance(req, dict):
        return json_resp(400, {"error": {"code": 400, "message": "Request envelope must be a JSON object"}})

    try:
        return _dispatch_request(req)
    except Exception as exc:
        return json_resp(500, {"error": {"code": 500, "message": f"Internal adapter error: {exc}"}})


def _dispatch_request(req: Dict[str, Any]) -> dict:
    raw_method = req.get("method")
    method = str(raw_method if raw_method is not None else "GET").strip().upper() or "GET"
    raw_path = str(req.get("path") if req.get("path") is not None else "/")
    clean_path, _, raw_query = raw_path.partition("?")
    query_params = _extract_query_params(raw_query, req.get("query"))
    sub = clean_path.strip("/")
    headers = normalize_headers(req.get("headers"))
    raw_body = req.get("body")
    if req.get("is_base64_encoded") and isinstance(raw_body, str) and raw_body:
        try:
            raw_body = base64.b64decode(raw_body)
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": f"Invalid base64 request body: {exc}"}})

    namespace = os.environ.get("MODULE_NAMESPACE", "/custom/facebook")
    module_id = os.environ.get("MODULE_ID", "facebook-suite")
    cfg = load_module_config()

    try:
        module_enabled = bool(parse_bool(cfg.get("enabled"), default=True))
    except ValueError:
        module_enabled = False

    raw_probe = req.get("probe") if req.get("probe") is not None else query_params.get("probe")
    try:
        is_probe = bool(parse_bool(raw_probe, default=False))
    except ValueError:
        return json_resp(400, {"error": {"code": 400, "message": f"Invalid boolean probe parameter: {raw_probe!r}"}})

    ns_stripped = namespace.strip("/")
    if ns_stripped and (sub == ns_stripped or sub.startswith(ns_stripped + "/")):
        sub = sub[len(ns_stripped):].strip("/")
    elif sub == "facebook" or sub.startswith("facebook/"):
        sub = sub[len("facebook"):].strip("/")

    # 0. MCP Tool Discovery & Execution (enforce POST on x-mcp-tool and tools/call)
    header_tool = headers.get("x-mcp-tool", "").strip()
    if header_tool:
        if method != "POST":
            return json_resp(
                405,
                {"error": {"code": 405, "message": "Method Not Allowed: POST required for x-mcp-tool execution"}},
                extra_headers={"allow": "POST"},
            )
        return _dispatch_mcp_route(cfg, raw_body, header_tool, module_enabled)

    if sub in ("tools/list", "v1/tools/list") and method in ("GET", "POST"):
        return json_resp(200, {"tools": get_mcp_tools_list()})

    if sub in ("tools/call", "v1/tools/call"):
        if method != "POST":
            return json_resp(
                405,
                {"error": {"code": 405, "message": "Method Not Allowed: POST required for tools/call"}},
                extra_headers={"allow": "POST"},
            )
        return _dispatch_mcp_route(cfg, raw_body, "", module_enabled)

    if sub in ("mcp/sse", "sse", "v1/mcp/sse"):
        if method != "GET":
            return json_resp(
                405,
                {"error": {"code": 405, "message": "Method Not Allowed"}},
                extra_headers={"allow": "GET"},
            )
        sse_base = (namespace or "/custom/facebook").rstrip("/")
        return {
            "status": 200,
            "headers": {
                "content-type": "text/event-stream; charset=utf-8",
                "cache-control": "no-cache",
                "x-content-type-options": "nosniff",
            },
            "body": f"event: endpoint\ndata: {sse_base}/mcp\n\n",
        }

    if sub in ("mcp", "v1/mcp"):
        if method == "GET":
            return json_resp(200, {"tools": get_mcp_tools_list()})
        if method == "DELETE":
            return empty_resp(204)
        if method == "POST":
            return _dispatch_mcp_route(cfg, raw_body, "", module_enabled, is_jsonrpc_endpoint=True)
        return json_resp(
            405,
            {"error": {"code": 405, "message": "Method Not Allowed"}},
            extra_headers={"allow": "GET, POST, DELETE"},
        )

    # Enforce enabled flag on active upstream operational endpoints
    if not module_enabled and sub not in (
        "", "ui", "settings", "config-page", "v1/config-page", "studio/ui",
        "status", "v1/status", "studio/status",
        "health", "v1/health", "studio/health",
        "config", "v1/config", "studio/config",
        "config/har", "v1/config/har", "studio/config/har",
    ) and not is_probe:
        return json_resp(403, {"error": {"code": 403, "message": "Meta Business Suite module is currently disabled."}})

    # 1. UI Configuration Page
    if method == "GET" and sub in ("", "ui", "settings", "config-page", "v1/config-page", "studio/ui") and not is_probe:
        return html_resp(200, render_module_ui_html(namespace, cfg=cfg))

    # 2. Health & Diagnostic Probe Endpoint
    if method == "GET" and (sub in ("health", "v1/health", "studio/health") or is_probe):
        masked = build_masked_config_view(cfg)
        return json_resp(200, {
            "status": "healthy",
            "ok": True,
            "healthy": True,
            "module": module_id,
            "version": MODULE_VERSION,
            "enabled": module_enabled,
            "configured": masked.get("configured", False),
            "namespace": namespace,
            **masked,
        })

    # 3. Status Endpoint
    if method == "GET" and sub in ("status", "v1/status", "studio/status"):
        masked = build_masked_config_view(cfg)
        return json_resp(200, {
            "module": module_id,
            "version": MODULE_VERSION,
            "status": "enabled" if module_enabled else "disabled",
            "ok": True,
            "healthy": module_enabled,
            "namespace": namespace,
            **masked,
        })

    # 4. Config Read/Write
    if sub in ("config", "v1/config", "studio/config"):
        if method == "GET":
            return json_resp(200, {"status": "ok", **build_masked_config_view(cfg)})
        if method == "POST":
            try:
                body_json = _parse_json_object(raw_body)
                updated = save_module_config(body_json)
                return json_resp(200, {
                    "status": "ok",
                    "message": "Meta Business Suite configuration updated and saved.",
                    **build_masked_config_view(updated),
                })
            except OSError as exc:
                return json_resp(500, {"error": {"code": 500, "message": f"Failed to persist configuration: {exc}"}})
            except Exception as exc:
                return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    # 5. HAR Import Endpoint
    if method == "POST" and sub in ("config/har", "v1/config/har", "studio/config/har"):
        try:
            har_input: Any = raw_body if raw_body is not None else ""
            extracted = extract_facebook_config_from_har(har_input)
            updated = save_module_config(extracted)
            return json_resp(
                200,
                {
                    "status": "ok",
                    "message": "HAR credentials and Comet parameters extracted and saved.",
                    **build_masked_config_view(updated),
                },
            )
        except OSError as exc:
            return json_resp(500, {"error": {"code": 500, "message": f"Failed to persist HAR configuration: {exc}"}})
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    # 6. Scopes and Identities
    if sub in ("scopes", "v1/scopes", "user", "v1/user", "studio/user") and method == "GET":
        try:
            return _handle_api_resp(fetch_profile_or_scopes(cfg, headers))
        except Exception as exc:
            return json_resp(500, {"error": {"code": 500, "message": str(exc)}})

    # 7. Video Upload Pipeline
    if sub in ("upload/init", "v1/upload/init") and method == "POST":
        try:
            b = _parse_json_object(raw_body)
            file_size = parse_strict_int(b.get("file_size", 0), "file_size", min_value=0)
            raw_ext = b.get("file_extension")
            file_ext = str(raw_ext if raw_ext is not None else "mp4")
            target_id = b.get("target_id")
            return _handle_api_resp(init_video_upload(cfg, file_size, file_ext, target_id))
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    if sub in ("upload/start", "v1/upload/start") and method == "POST":
        try:
            b = _parse_json_object(raw_body)
            raw_fname = b.get("file_name")
            if raw_fname is not None and not isinstance(raw_fname, str):
                return json_resp(400, {"error": {"code": 400, "message": "file_name must be a string"}})
            session = VideoUploadSession(
                waterfall_id=str(b.get("waterfall_id") or uuid.uuid4()),
                file_size=parse_strict_int(b.get("file_size", 0), "file_size", min_value=0),
                file_name=sanitize_filename(raw_fname),
            )
            res = start_video_upload(cfg, session, b.get("target_id"))
            if isinstance(res, dict) and "error" not in res:
                res = {**res, "waterfall_id": session.waterfall_id}
            return _handle_api_resp(res)
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    if sub in ("upload/chunk", "v1/upload/chunk") and method == "POST":
        try:
            b = _parse_json_object(raw_body)
            chunk_b64 = b.get("chunk_base64") if b.get("chunk_base64") is not None else b.get("data")
            if not isinstance(chunk_b64, str) or not chunk_b64.strip():
                return json_resp(400, {"error": {"code": 400, "message": "Missing chunk_base64 or data"}})
            chunk_bytes = base64.b64decode(chunk_b64.strip(), validate=True)
            offset = parse_strict_int(b.get("offset", 0), "offset", min_value=0)
            file_size = parse_strict_int(b.get("file_size", len(chunk_bytes)), "file_size", min_value=1)
            session = VideoUploadSession(
                waterfall_id=str(b.get("waterfall_id") or ""),
                video_id=str(b.get("video_id") or ""),
                upload_session_id=str(b.get("upload_session_id") or ""),
                file_size=file_size,
            )
            res = upload_video_chunk(cfg, session, chunk_bytes, offset)
            return _handle_api_resp(res)
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    if sub in ("upload/video", "v1/upload/video") and method == "POST":
        try:
            b = _parse_json_object(raw_body)
            video_bytes, video_path, file_name = _extract_video_source(b)
            if video_bytes is None and video_path is None:
                return json_resp(400, {"error": {"code": 400, "message": "Missing video_base64 or valid video_path"}})
            auto_trans = _extract_auto_translate(b, cfg)
            sched_time = _extract_schedule_time(b, query_params)
            res = upload_and_publish_video(
                cfg,
                video_bytes,
                file_name=file_name,
                title=str(b.get("title") if b.get("title") is not None else "New Reel"),
                description=str(b.get("description") if b.get("description") is not None else ""),
                target_id=b.get("target_id"),
                scheduled_publish_time=sched_time,
                enable_auto_translate=auto_trans,
                translated_languages=b.get("translated_languages"),
                publish_type=str(b.get("publish_type") if b.get("publish_type") is not None else "REEL"),
                video_path=video_path,
                allowed_roots=_allowed_media_roots(),
            )
            if res.get("status") == "error":
                step = res.get("step")
                return json_resp(400 if step == "validation" else 502, res)
            return json_resp(200, res)
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    if sub in ("upload/finish", "v1/upload/finish") and method == "POST":
        try:
            b = _parse_json_object(raw_body)
            waterfall_id = str(b.get("waterfall_id") or "").strip()
            if not waterfall_id:
                return json_resp(400, {"error": {"code": 400, "message": "Missing required waterfall_id"}})
            session = VideoUploadSession(
                waterfall_id=waterfall_id,
                video_id=str(b.get("video_id") or ""),
                file_size=parse_strict_int(b.get("file_size", 0), "file_size", min_value=0),
                start_offset=parse_strict_int(b.get("start_offset", 0), "start_offset", min_value=0),
            )
            res = finish_video_upload(cfg, session, b.get("target_id"))
            return _handle_api_resp(res)
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    # 8. Status, Feed & Object Publishing
    if sub in ("publish/status", "v1/publish/status", "feed/post") and method == "POST":
        try:
            b = _parse_json_object(raw_body)
            raw_msg = b.get("message") if b.get("message") is not None else (
                b.get("text") if b.get("text") is not None else b.get("content")
            )
            if not isinstance(raw_msg, str) or not raw_msg.strip():
                return json_resp(400, {"error": {"code": 400, "message": "Missing message or text"}})
            sched_time = _extract_schedule_time(b, query_params)
            return _handle_api_resp(
                publish_feed_status(cfg, raw_msg, b.get("target_id"), scheduled_publish_time=sched_time)
            )
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    if sub in ("delete", "v1/delete", "publish/delete") and method in ("POST", "DELETE"):
        try:
            b = _parse_json_object(raw_body)
            obj_id = (
                b.get("object_id")
                or b.get("id")
                or b.get("post_id")
                or b.get("video_id")
                or query_params.get("object_id")
                or query_params.get("id")
                or query_params.get("post_id")
                or query_params.get("video_id")
            )
            if not isinstance(obj_id, str) or not obj_id.strip():
                return json_resp(400, {"error": {"code": 400, "message": "Missing object_id or id"}})
            return _handle_api_resp(delete_object(cfg, obj_id.strip()))
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    if sub in ("token", "v1/token", "access_token") and method == "GET":
        tok = fetch_page_access_token(cfg)
        if tok:
            return json_resp(200, {"status": "ok", "access_token": mask_secret(tok, 6, 4), "discovered": True})
        return json_resp(404, {"error": {"code": 404, "message": "No active page token discovered."}})

    # 9. Reel, Story & Post Publish (1-step video upload & publish, or video_id / text status publish)
    if sub in ("publish", "v1/publish", "reels", "v1/reels") and method == "POST":
        try:
            b = _parse_json_object(raw_body)
            target_id = b.get("target_id") or cfg.get("target_id") or cfg.get("actor_id")
            if not target_id or not isinstance(target_id, str):
                return json_resp(400, {"error": {"code": 400, "message": "Missing target_id"}})
            auto_trans = _extract_auto_translate(b, cfg)
            sched_time = _extract_schedule_time(b, query_params)

            video_bytes, video_path, file_name = _extract_video_source(b)
            if video_bytes is not None or video_path is not None:
                res = upload_and_publish_video(
                    cfg,
                    video_bytes,
                    file_name=file_name,
                    title=str(b.get("title") if b.get("title") is not None else "New Reel"),
                    description=str(b.get("description") if b.get("description") is not None else ""),
                    target_id=target_id,
                    scheduled_publish_time=sched_time,
                    enable_auto_translate=auto_trans,
                    translated_languages=b.get("translated_languages"),
                    publish_type=str(b.get("publish_type") if b.get("publish_type") is not None else "REEL"),
                    video_path=video_path,
                    allowed_roots=_allowed_media_roots(),
                )
                if res.get("status") == "error":
                    step = res.get("step")
                    return json_resp(400 if step == "validation" else 502, res)
                return json_resp(200, res)

            raw_vid = b.get("video_id")
            video_id = str(raw_vid).strip() if isinstance(raw_vid, str) else ""
            if not video_id:
                msg = b.get("message") if b.get("message") is not None else (
                    b.get("text") if b.get("text") is not None else b.get("description")
                )
                if isinstance(msg, str) and msg.strip():
                    return _handle_api_resp(
                        publish_feed_status(cfg, msg, target_id, scheduled_publish_time=sched_time)
                    )
                return json_resp(400, {"error": {"code": 400, "message": "Missing video_id, video_path, or message"}})

            spec = PublishSpec(
                target_id=target_id,
                video_id=video_id,
                title=str(b.get("title") if b.get("title") is not None else ""),
                description=str(b.get("description") if b.get("description") is not None else ""),
                publish_type=str(b.get("publish_type") if b.get("publish_type") is not None else "REEL"),
                scheduled_publish_time=sched_time,
                enable_auto_translate=auto_trans,
                translated_languages=b.get("translated_languages"),
            )
            return _handle_api_resp(publish_reel_or_post(cfg, spec))
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    # 10. OpenAI Models facade
    if method == "GET" and sub in ("models", "v1/models"):
        return json_resp(
            200,
            {
                "object": "list",
                "data": [
                    {
                        "id": "facebook-suite",
                        "object": "model",
                        "created": int(time.time()),
                        "owned_by": "meta-business-suite",
                    }
                ],
            },
        )

    # 11. OpenAI Chat Completions facade
    if method == "POST" and sub in ("chat/completions", "v1/chat/completions"):
        try:
            _parse_json_object(raw_body)
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": f"Invalid JSON: {exc}"}})
        masked = build_masked_config_view(cfg)
        status_desc = f"Meta Business Suite Adapter is active. Actor: {masked['actor_id']}, Page: {masked['target_id']}."
        return json_resp(
            200,
            {
                "id": f"chatcmpl-fb-{uuid.uuid4().hex[:8]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": "facebook-suite",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": status_desc,
                        },
                        "finish_reason": "stop",
                    }
                ],
            },
        )

    return json_resp(404, {"error": {"code": 404, "message": f"Endpoint not found: {sub}"}})


def _write_stdio_resp(resp: dict) -> None:
    try:
        encoded_line = json.dumps(resp, allow_nan=False)
    except Exception as exc:
        fallback = json_resp(500, {"error": {"code": 500, "message": f"Response serialization error: {exc}"}})
        encoded_line = json.dumps(fallback, allow_nan=False)
    sys.stdout.write(encoded_line + "\n")
    sys.stdout.flush()


def main() -> None:
    """Persistent stdio-stream loop: handles multiple JSON request lines and UTF-8 errors resiliently until EOF."""
    raw_buf = getattr(sys.stdin, "buffer", None)
    use_binary_buffer = isinstance(raw_buf, (io.BufferedIOBase, io.RawIOBase))

    while True:
        try:
            if use_binary_buffer and raw_buf is not None:
                raw_bytes = raw_buf.readline()
                if not raw_bytes:
                    break
                line = raw_bytes.decode("utf-8")
            else:
                line = sys.stdin.readline()
                if not line:
                    break
        except UnicodeDecodeError as exc:
            _write_stdio_resp(
                json_resp(400, {"error": {"code": 400, "message": f"Invalid UTF-8 in request line: {exc}"}})
            )
            continue
        except Exception as exc:
            _write_stdio_resp(
                json_resp(500, {"error": {"code": 500, "message": f"stdin read error: {exc}"}})
            )
            break

        if not line.strip():
            continue

        try:
            req = json.loads(line)
        except Exception as exc:
            resp = json_resp(400, {"error": {"code": 400, "message": f"Invalid JSON request line: {exc}"}})
        else:
            resp = handle_request(req)

        _write_stdio_resp(resp)


if __name__ == "__main__":
    main()
