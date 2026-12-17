#!/usr/bin/env python3
"""
TikTok Creator Studio Adapter for Toolcase Gateway (stdio-stream & Streamable HTTP MCP).
Clean Architecture Layer: Interface Adapters.
"""

from __future__ import annotations

import base64
import io
import json
import os
from pathlib import Path
import sys
import time
from typing import Any, Optional
import urllib.parse
import uuid

from tiktok_studio.client import (
    build_masked_config_view,
    fetch_items,
    fetch_upload_auth,
    fetch_user_profile,
    get_default_allowed_media_roots,
    load_module_config,
    publish_video_post,
    redact_secrets,
    resolve_download,
    save_module_config,
)
from tiktok_studio.domain import (
    MODULE_VERSION,
    extract_tiktok_config_from_har,
    parse_bool,
    parse_strict_int,
    sanitize_ui_namespace,
)
from tiktok_studio.mcp import (
    get_mcp_tools_list,
    handle_mcp_jsonrpc_envelope,
    handle_mcp_tool_call,
    normalize_mcp_tool_name,
)
from tiktok_studio.ui import render_module_ui_html


def json_resp(
    status: int, payload: Any, extra_headers: Optional[dict[str, str]] = None
) -> dict:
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


def html_resp(status: int, html_doc: str) -> dict:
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
        "body": html_doc,
    }


def normalize_headers(raw_headers: Any) -> dict[str, str]:
    if isinstance(raw_headers, dict):
        return {
            str(k).lower(): str(v)
            for k, v in raw_headers.items()
            if k is not None and v is not None
        }
    if isinstance(raw_headers, list):
        out: dict[str, str] = {}
        for item in raw_headers:
            if (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and item[0] is not None
                and item[1] is not None
            ):
                out[str(item[0]).lower()] = str(item[1])
        return out
    return {}


def _extract_query_params(raw_query: str, req_query: Any) -> dict[str, Any]:
    params: dict[str, Any] = {}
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


def _parse_json_object(raw_body: Any) -> dict[str, Any]:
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


def _strip_namespace_prefix(sub: str, namespace: str) -> str:
    prefixes = []
    ns_stripped = namespace.strip("/")
    if ns_stripped:
        prefixes.append(ns_stripped)
    for candidate in ("custom/tiktok", "custom/tiktok-studio", "tiktok", "tiktok-studio"):
        if candidate not in prefixes:
            prefixes.append(candidate)
    for prefix in prefixes:
        if sub == prefix:
            return ""
        if sub.startswith(prefix + "/"):
            return sub[len(prefix) + 1:].strip("/")
    return sub


def _dispatch_mcp_route(
    cfg: dict[str, Any],
    raw_body: Any,
    header_tool: str,
    module_enabled: bool,
    req_headers: dict[str, str],
    allowed_media_roots: list[Path],
    is_jsonrpc_endpoint: bool = False,
) -> dict:
    try:
        parsed = _parse_mcp_payload(raw_body)
    except Exception as exc:
        if is_jsonrpc_endpoint:
            return json_resp(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                },
            )
        return json_resp(400, {"error": {"code": 400, "message": f"Invalid JSON: {exc}"}})

    if (is_jsonrpc_endpoint and isinstance(parsed, list)) or (
        isinstance(parsed, dict)
        and ("jsonrpc" in parsed or isinstance(parsed.get("method"), str))
    ):
        status_code, rpc_payload = handle_mcp_jsonrpc_envelope(
            cfg,
            parsed,
            header_tool=header_tool or None,
            req_headers=req_headers,
            allowed_media_roots=allowed_media_roots,
        )
        if rpc_payload is None:
            return empty_resp(status_code)
        return json_resp(status_code, rpc_payload)

    if not isinstance(parsed, dict):
        return json_resp(
            400, {"error": {"code": 400, "message": "Request body must be a JSON object"}}
        )

    t_name = header_tool or str(parsed.get("name") or "")
    normalized_tool = normalize_mcp_tool_name(t_name)
    if not module_enabled and normalized_tool != "get_status":
        return json_resp(
            403,
            {
                "error": {
                    "code": 403,
                    "message": "TikTok Creator Studio module is currently disabled.",
                }
            },
        )

    if "arguments" in parsed and parsed["arguments"] is not None:
        if not isinstance(parsed["arguments"], dict):
            return json_resp(
                400,
                {
                    "error": {
                        "code": 400,
                        "message": "MCP 'arguments' must be a JSON object",
                    }
                },
            )
        t_args = parsed["arguments"]
    else:
        t_args = (
            {k: v for k, v in parsed.items() if k != "name"}
            if "name" in parsed
            else parsed
        )

    res = handle_mcp_tool_call(
        cfg,
        t_name,
        t_args,
        req_headers=req_headers,
        allowed_media_roots=allowed_media_roots,
    )
    return json_resp(400 if res.get("isError") else 200, res)


def handle_request(req: Any) -> dict:
    if not isinstance(req, dict):
        return json_resp(
            400,
            {"error": {"code": 400, "message": "Request envelope must be a JSON object"}},
        )
    try:
        return _dispatch_request(req)
    except Exception as exc:
        return json_resp(
            500,
            {
                "error": {
                    "code": 500,
                    "message": f"Internal adapter error: {redact_secrets(exc)}",
                }
            },
        )


def _dispatch_request(req: dict[str, Any]) -> dict:
    raw_method = req.get("method")
    method = str(raw_method if raw_method is not None else "GET").strip().upper() or "GET"
    raw_path = str(req.get("path") if req.get("path") is not None else "/")
    clean_path, _, raw_query = raw_path.partition("?")
    query_params = _extract_query_params(raw_query, req.get("query"))
    headers = normalize_headers(req.get("headers"))

    raw_body = req.get("body")
    if req.get("is_base64_encoded") and isinstance(raw_body, str) and raw_body:
        try:
            raw_body = base64.b64decode(raw_body)
        except Exception as exc:
            return json_resp(
                400, {"error": {"code": 400, "message": f"Invalid base64 request body: {exc}"}}
            )

    namespace = sanitize_ui_namespace(
        os.environ.get("MODULE_NAMESPACE", "/custom/tiktok"), default="/custom/tiktok"
    )
    module_id = os.environ.get("MODULE_ID", "tiktok-studio")
    sub = _strip_namespace_prefix(clean_path.strip("/"), namespace)
    cfg = load_module_config()
    allowed_media_roots = get_default_allowed_media_roots()

    try:
        module_enabled = bool(parse_bool(cfg.get("enabled"), default=True))
    except ValueError:
        module_enabled = False

    raw_probe = req.get("probe") if req.get("probe") is not None else query_params.get("probe")
    try:
        is_probe = bool(parse_bool(raw_probe, default=False))
    except ValueError:
        return json_resp(
            400,
            {"error": {"code": 400, "message": f"Invalid boolean probe parameter: {raw_probe!r}"}},
        )

    # 0. MCP Tool Discovery & Streamable HTTP Execution
    header_tool = headers.get("x-mcp-tool", "").strip()
    if header_tool:
        if method != "POST":
            return json_resp(
                405,
                {
                    "error": {
                        "code": 405,
                        "message": "Method Not Allowed: POST required for x-mcp-tool execution",
                    }
                },
                extra_headers={"allow": "POST"},
            )
        return _dispatch_mcp_route(
            cfg, raw_body, header_tool, module_enabled, headers, allowed_media_roots
        )

    if sub in ("tools/list", "v1/tools/list") and method in ("GET", "POST"):
        return json_resp(200, {"tools": get_mcp_tools_list()})

    if sub in ("tools/call", "v1/tools/call"):
        if method != "POST":
            return json_resp(
                405,
                {
                    "error": {
                        "code": 405,
                        "message": "Method Not Allowed: POST required for tools/call",
                    }
                },
                extra_headers={"allow": "POST"},
            )
        return _dispatch_mcp_route(
            cfg, raw_body, "", module_enabled, headers, allowed_media_roots
        )

    if sub in ("mcp/sse", "sse", "v1/mcp/sse"):
        if method != "GET":
            return json_resp(
                405,
                {"error": {"code": 405, "message": "Method Not Allowed"}},
                extra_headers={"allow": "GET"},
            )
        sse_base = namespace.rstrip("/")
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
            return _dispatch_mcp_route(
                cfg,
                raw_body,
                "",
                module_enabled,
                headers,
                allowed_media_roots,
                is_jsonrpc_endpoint=True,
            )
        return json_resp(
            405,
            {"error": {"code": 405, "message": "Method Not Allowed"}},
            extra_headers={"allow": "GET, POST, DELETE"},
        )

    # Enforce enabled flag on active upstream operational endpoints
    if (
        not module_enabled
        and sub
        not in (
            "",
            "ui",
            "settings",
            "config-page",
            "v1/config-page",
            "studio/ui",
            "status",
            "v1/status",
            "studio/status",
            "health",
            "v1/health",
            "studio/health",
            "config",
            "v1/config",
            "studio/config",
            "config/har",
            "v1/config/har",
            "studio/config/har",
        )
        and not is_probe
    ):
        return json_resp(
            403,
            {
                "error": {
                    "code": 403,
                    "message": "TikTok Creator Studio module is currently disabled.",
                }
            },
        )

    # 1. Self-contained UI config page
    if (
        method == "GET"
        and sub in ("", "ui", "settings", "config-page", "v1/config-page", "studio/ui")
        and not is_probe
    ):
        return html_resp(200, render_module_ui_html(namespace, cfg=cfg))

    # 2. Health & Diagnostic Probe endpoint
    if method == "GET" and (sub in ("health", "v1/health", "studio/health") or is_probe):
        masked = build_masked_config_view(cfg)
        return json_resp(
            200,
            {
                "status": "healthy",
                "ok": True,
                "healthy": True,
                "module": module_id,
                "version": MODULE_VERSION,
                "enabled": module_enabled,
                "configured": masked.get("configured", False),
                "namespace": namespace,
                **masked,
            },
        )

    # 3. Status endpoint
    if method == "GET" and sub in ("status", "v1/status", "studio/status"):
        masked = build_masked_config_view(cfg)
        return json_resp(
            200,
            {
                "module": module_id,
                "version": MODULE_VERSION,
                "status": "enabled" if module_enabled else "disabled",
                "ok": True,
                "healthy": module_enabled,
                "namespace": namespace,
                **masked,
            },
        )

    # 4. Config read/write
    if sub in ("config", "v1/config", "studio/config"):
        if method == "GET":
            return json_resp(200, {"status": "ok", **build_masked_config_view(cfg)})
        if method == "POST":
            try:
                body_json = _parse_json_object(raw_body)
                updated = save_module_config(body_json)
                return json_resp(
                    200,
                    {
                        "status": "ok",
                        "message": "TikTok Creator Studio configuration updated and saved.",
                        **build_masked_config_view(updated),
                    },
                )
            except OSError as exc:
                return json_resp(
                    500,
                    {
                        "error": {
                            "code": 500,
                            "message": f"Failed to persist configuration: {exc}",
                        }
                    },
                )
            except Exception as exc:
                return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    # 5. HAR Import endpoint
    if method == "POST" and sub in ("config/har", "v1/config/har", "studio/config/har"):
        try:
            har_input: Any = raw_body if raw_body is not None else ""
            extracted = extract_tiktok_config_from_har(har_input)
            updated = save_module_config(extracted)
            return json_resp(
                200,
                {
                    "status": "ok",
                    "message": "HAR credentials extracted and saved.",
                    **build_masked_config_view(updated),
                },
            )
        except OSError as exc:
            return json_resp(
                500,
                {
                    "error": {
                        "code": 500,
                        "message": f"Failed to persist HAR configuration: {exc}",
                    }
                },
            )
        except Exception as exc:
            return json_resp(400, {"error": {"code": 400, "message": str(exc)}})

    # 6. User profile endpoint
    if method == "GET" and sub in ("user", "v1/user", "studio/user"):
        try:
            return json_resp(200, fetch_user_profile(cfg, headers))
        except PermissionError as exc:
            return json_resp(
                401, {"error": {"code": 401, "message": redact_secrets(exc)}}
            )
        except ValueError as exc:
            return json_resp(
                400, {"error": {"code": 400, "message": redact_secrets(exc)}}
            )
        except Exception as exc:
            return json_resp(
                502, {"error": {"code": 502, "message": redact_secrets(exc)}}
            )

    # 7. Items & Download endpoints
    if method == "GET" and sub in ("items", "v1/items", "items/list"):
        try:
            cursor = str(query_params.get("cursor", "0"))
            count_raw = query_params.get("count", query_params.get("size", "10"))
            count = parse_strict_int(count_raw, "count")
            return json_resp(
                200, fetch_items(cfg, headers, cursor=cursor, count=count)
            )
        except PermissionError as exc:
            return json_resp(
                401, {"error": {"code": 401, "message": redact_secrets(exc)}}
            )
        except ValueError as exc:
            return json_resp(
                400, {"error": {"code": 400, "message": redact_secrets(exc)}}
            )
        except Exception as exc:
            return json_resp(
                502, {"error": {"code": 502, "message": redact_secrets(exc)}}
            )

    if method == "GET" and sub in ("download", "v1/download", "items/download"):
        try:
            item_id = str(query_params.get("item_id", ""))
            return json_resp(200, resolve_download(cfg, headers, item_id=item_id))
        except ValueError as exc:
            return json_resp(
                400, {"error": {"code": 400, "message": redact_secrets(exc)}}
            )
        except PermissionError as exc:
            return json_resp(
                401, {"error": {"code": 401, "message": redact_secrets(exc)}}
            )
        except LookupError as exc:
            return json_resp(
                404, {"error": {"code": 404, "message": redact_secrets(exc)}}
            )
        except Exception as exc:
            return json_resp(
                502, {"error": {"code": 502, "message": redact_secrets(exc)}}
            )

    # 8. Upload Auth & Publish endpoints
    if method == "GET" and sub in ("upload/auth", "v1/upload/auth", "publish/upload/auth"):
        try:
            return json_resp(200, fetch_upload_auth(cfg, headers))
        except PermissionError as exc:
            return json_resp(
                401, {"error": {"code": 401, "message": redact_secrets(exc)}}
            )
        except Exception as exc:
            return json_resp(
                502, {"error": {"code": 502, "message": redact_secrets(exc)}}
            )

    if method == "POST" and sub in ("publish", "v1/publish", "publish/post"):
        try:
            body_json = _parse_json_object(raw_body)
            return json_resp(
                200,
                publish_video_post(
                    cfg,
                    headers,
                    body_json,
                    allowed_media_roots=allowed_media_roots,
                ),
            )
        except ValueError as exc:
            return json_resp(
                400, {"error": {"code": 400, "message": redact_secrets(exc)}}
            )
        except PermissionError as exc:
            return json_resp(
                401, {"error": {"code": 401, "message": redact_secrets(exc)}}
            )
        except Exception as exc:
            return json_resp(
                502, {"error": {"code": 502, "message": redact_secrets(exc)}}
            )

    # 9. OpenAI-compatible models & chat completions facade
    if method == "GET" and sub in ("models", "v1/models"):
        return json_resp(
            200,
            {
                "object": "list",
                "data": [
                    {
                        "id": "tiktok-studio",
                        "object": "model",
                        "created": int(time.time()),
                        "owned_by": "tiktok-studio",
                    }
                ],
            },
        )

    if method == "POST" and sub in ("chat/completions", "v1/chat/completions"):
        try:
            _parse_json_object(raw_body)
        except Exception as exc:
            return json_resp(
                400, {"error": {"code": 400, "message": f"Invalid JSON: {exc}"}}
            )
        return json_resp(
            200,
            {
                "id": f"chatcmpl-tt-{uuid.uuid4().hex[:8]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": "tiktok-studio",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": f"[TikTok Creator Studio Adapter v{MODULE_VERSION}] Ready at {namespace}",
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 5, "completion_tokens": 8, "total_tokens": 13},
            },
        )

    return json_resp(
        404, {"error": {"code": 404, "message": f"Endpoint not found: {sub}"}}
    )


def _write_stdio_resp(resp: dict) -> None:
    try:
        encoded_line = json.dumps(resp, allow_nan=False)
    except Exception as exc:
        fallback = json_resp(
            500,
            {"error": {"code": 500, "message": f"Response serialization error: {exc}"}},
        )
        encoded_line = json.dumps(fallback, allow_nan=False)
    sys.stdout.write(encoded_line + "\n")
    sys.stdout.flush()


def main() -> None:
    """Persistent stdio-stream loop: handles JSON request lines and UTF-8 errors resiliently until EOF."""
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
                json_resp(
                    400,
                    {"error": {"code": 400, "message": f"Invalid UTF-8 in request line: {exc}"}},
                )
            )
            continue
        except Exception as exc:
            _write_stdio_resp(
                json_resp(
                    500, {"error": {"code": 500, "message": f"stdin read error: {exc}"}}
                )
            )
            break

        if not line.strip():
            continue

        try:
            req = json.loads(line)
        except Exception as exc:
            resp = json_resp(
                400,
                {"error": {"code": 400, "message": f"Invalid JSON request line: {exc}"}},
            )
        else:
            resp = handle_request(req)

        _write_stdio_resp(resp)


if __name__ == "__main__":
    main()
