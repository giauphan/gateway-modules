"""
MCP Tool Discovery and Streamable HTTP JSON-RPC 2.0 Execution Adapter for TikTok Creator Studio.
Clean Architecture Layer: Interface Adapters.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional, Sequence, Union

from .client import (
    build_masked_config_view,
    fetch_items,
    fetch_user_profile,
    publish_video_post,
    redact_secrets,
    resolve_download,
)
from .domain import (
    MODULE_VERSION,
    parse_bool,
    validate_count,
    validate_item_id,
)

SUPPORTED_MCP_VERSIONS = (
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
)


def get_mcp_tools_list() -> list[dict[str, Any]]:
    """Returns MCP tool definitions matching module.json declarations."""
    return [
        {
            "name": "get_status",
            "description": "Retrieve masked TikTok Creator Studio configuration, readiness, and session credential status.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "get_profile",
            "description": "Fetch the authenticated TikTok Creator Studio user profile (user_id, nickname, avatar_thumb).",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "list_items",
            "description": "List TikTok Creator Studio video posts with stats, schedule status, and watermark-free download URLs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cursor": {
                        "type": "string",
                        "description": "Pagination cursor timestamp (default '0')",
                    },
                    "count": {
                        "type": "integer",
                        "description": "Number of items to fetch (1..50, default 10)",
                    },
                },
            },
        },
        {
            "name": "resolve_download",
            "description": "Resolve a direct watermark-free CDN video download URL for a specific TikTok item_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "item_id": {
                        "type": "string",
                        "description": "TikTok video item identifier",
                    }
                },
                "required": ["item_id"],
            },
        },
        {
            "name": "publish_video",
            "description": "Upload, publish, or schedule a video post on TikTok Creator Studio.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "video_id": {
                        "type": "string",
                        "description": "Pre-uploaded ByteDance TOS video ID (optional when video_path is provided)",
                    },
                    "video_path": {
                        "type": "string",
                        "description": "Sandboxed video file path under TIKTOK_STUDIO_MEDIA_DIR or module media/",
                    },
                    "text": {
                        "type": "string",
                        "description": "Video caption, hashtags, and mentions",
                    },
                    "visibility": {
                        "type": "string",
                        "enum": ["public", "only-me", "friends"],
                        "description": "Post visibility setting (scheduled posts default to 'public')",
                    },
                    "schedule_time": {
                        "type": "integer",
                        "description": "Optional Unix epoch seconds (15 minutes to 30 days in the future)",
                    },
                    "tz_name": {
                        "type": "string",
                        "description": "IANA timezone name for scheduled publication (default 'UTC')",
                    },
                    "allow_comment": {
                        "type": "boolean",
                        "description": "Allow viewer comments (default true)",
                    },
                    "allow_duet": {
                        "type": "boolean",
                        "description": "Allow Duets (default false)",
                    },
                    "allow_stitch": {
                        "type": "boolean",
                        "description": "Allow Stitches (default false)",
                    },
                },
            },
        },
    ]


def normalize_mcp_tool_name(tool_name: Any) -> str:
    action = str(tool_name or "").strip()
    for prefix in ("tiktok-studio__", "tiktok-studio_", "tiktok_studio__", "tiktok_studio_"):
        if action.startswith(prefix):
            return action[len(prefix):]
    return action


def _mcp_ok(payload: Any) -> dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, allow_nan=False)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _mcp_err(msg: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": redact_secrets(msg)}], "isError": True}


def _contains_nul(val: Any) -> bool:
    if isinstance(val, str):
        return "\x00" in val
    if isinstance(val, list):
        return any(_contains_nul(x) for x in val)
    if isinstance(val, dict):
        return any(_contains_nul(k) or _contains_nul(v) for k, v in val.items())
    return False


def _is_valid_jsonrpc_id(val: Any) -> bool:
    if val is None:
        return True
    if isinstance(val, bool):
        return False
    return isinstance(val, (str, int, float))


def _jsonrpc_err(rpc_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": code, "message": message},
    }


def _handle_single_jsonrpc(
    cfg: dict[str, Any],
    envelope: Any,
    header_tool: Optional[str] = None,
    req_headers: Optional[dict[str, str]] = None,
    allowed_media_roots: Optional[Sequence[Path]] = None,
) -> tuple[int, Optional[dict[str, Any]]]:
    if not isinstance(envelope, dict):
        return 400, _jsonrpc_err(None, -32600, "Invalid Request: expected JSON object")

    has_id = "id" in envelope
    raw_id = envelope.get("id")
    if has_id and not _is_valid_jsonrpc_id(raw_id):
        return 400, _jsonrpc_err(None, -32600, "Invalid Request: 'id' must be string, number, or null")

    err_id = raw_id if has_id else None
    if envelope.get("jsonrpc") != "2.0":
        return 400, _jsonrpc_err(err_id, -32600, "Invalid Request: 'jsonrpc' must be '2.0'")

    raw_method = envelope.get("method")
    if not isinstance(raw_method, str) or not raw_method.strip():
        return 400, _jsonrpc_err(err_id, -32600, "Invalid Request: 'method' must be a non-empty string")
    rpc_method = raw_method.strip()

    raw_params = envelope.get("params")
    if raw_params is not None and not isinstance(raw_params, (dict, list)):
        return 400, _jsonrpc_err(err_id, -32600, "Invalid Request: 'params' must be an object or array")

    if not has_id:
        return 202, None

    rpc_id = raw_id
    if rpc_method == "initialize":
        req_ver = "2024-11-05"
        if isinstance(raw_params, dict) and isinstance(raw_params.get("protocolVersion"), str):
            req_ver = raw_params["protocolVersion"]
        negotiated = req_ver if req_ver in SUPPORTED_MCP_VERSIONS else "2024-11-05"
        return 200, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": negotiated,
                "serverInfo": {"name": "tiktok-studio", "version": MODULE_VERSION},
                "capabilities": {
                    "tools": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                    "prompts": {"listChanged": False},
                },
            },
        }

    if rpc_method in ("notifications/initialized", "initialized", "ping") or rpc_method.startswith("notifications/"):
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": {}}

    if rpc_method == "resources/list":
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"resources": []}}

    if rpc_method == "resources/templates/list":
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"resourceTemplates": []}}

    if rpc_method == "prompts/list":
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": {"prompts": []}}

    if rpc_method == "tools/list":
        return 200, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {"tools": get_mcp_tools_list()},
        }

    if rpc_method == "tools/call":
        if raw_params is not None and not isinstance(raw_params, dict):
            return 400, _jsonrpc_err(rpc_id, -32602, "Invalid params: expected JSON object")
        params = raw_params or {}
        raw_name = params.get("name") if "name" in params else header_tool
        if not isinstance(raw_name, str) or not raw_name.strip() or "\x00" in raw_name:
            return 400, _jsonrpc_err(rpc_id, -32602, "Invalid params: missing or invalid tool 'name'")
        tool_name = raw_name.strip()
        if "arguments" in params and params["arguments"] is not None:
            if not isinstance(params["arguments"], dict):
                return 400, _jsonrpc_err(rpc_id, -32602, "Invalid params: 'arguments' must be a JSON object")
            tool_args = params["arguments"]
        else:
            tool_args = {}
        if _contains_nul(tool_args):
            return 400, _jsonrpc_err(rpc_id, -32602, "Invalid params: NUL bytes are prohibited")
        outcome = handle_mcp_tool_call(
            cfg,
            tool_name,
            tool_args,
            req_headers=req_headers,
            allowed_media_roots=allowed_media_roots,
        )
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": outcome}

    return 400, _jsonrpc_err(rpc_id, -32601, f"Unsupported MCP method: {rpc_method}")


def handle_mcp_jsonrpc_envelope(
    cfg: dict[str, Any],
    envelope: Union[dict[str, Any], list[Any]],
    header_tool: Optional[str] = None,
    req_headers: Optional[dict[str, str]] = None,
    allowed_media_roots: Optional[Sequence[Path]] = None,
) -> tuple[int, Optional[Union[dict[str, Any], list[dict[str, Any]]]]]:
    """Handles single or batch JSON-RPC 2.0 Streamable HTTP MCP requests."""
    if isinstance(envelope, list):
        if len(envelope) == 0:
            return 400, _jsonrpc_err(None, -32600, "Invalid Request: empty batch")
        responses: list[dict[str, Any]] = []
        for item in envelope:
            _, item_payload = _handle_single_jsonrpc(
                cfg,
                item,
                header_tool=header_tool,
                req_headers=req_headers,
                allowed_media_roots=allowed_media_roots,
            )
            if isinstance(item_payload, dict):
                responses.append(item_payload)
        if not responses:
            return 202, None
        return 200, responses

    return _handle_single_jsonrpc(
        cfg,
        envelope,
        header_tool=header_tool,
        req_headers=req_headers,
        allowed_media_roots=allowed_media_roots,
    )


def handle_mcp_tool_call(
    cfg: dict[str, Any],
    tool_name: str,
    arguments: Any,
    req_headers: Optional[dict[str, str]] = None,
    allowed_media_roots: Optional[Sequence[Path]] = None,
) -> dict[str, Any]:
    """Dispatches MCP tool calls cleanly with fail-closed validation."""
    if not isinstance(cfg, dict):
        return _mcp_err("Invalid module configuration state.")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _mcp_err("Invalid MCP tool arguments: expected a JSON object.")
    if "\x00" in str(tool_name or "") or _contains_nul(arguments):
        return _mcp_err("Invalid MCP tool arguments: NUL bytes are prohibited.")

    action = normalize_mcp_tool_name(tool_name)
    try:
        is_enabled = bool(parse_bool(cfg.get("enabled"), default=True))
    except ValueError:
        is_enabled = False

    if not is_enabled and action != "get_status":
        return _mcp_err("TikTok Creator Studio module is currently disabled.")

    if action == "get_status":
        return _mcp_ok(
            {
                "module": "tiktok-studio",
                "version": MODULE_VERSION,
                **build_masked_config_view(cfg),
            }
        )

    if action == "get_profile":
        try:
            return _mcp_ok(fetch_user_profile(cfg, req_headers))
        except Exception as exc:
            return _mcp_err(str(exc))

    if action == "list_items":
        try:
            cursor = str(arguments.get("cursor") if arguments.get("cursor") is not None else "0")
            raw_count = arguments.get("count") if arguments.get("count") is not None else 10
            count = validate_count(raw_count)
            return _mcp_ok(fetch_items(cfg, req_headers, cursor=cursor, count=count))
        except Exception as exc:
            return _mcp_err(str(exc))

    if action == "resolve_download":
        raw_id = arguments.get("item_id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            return _mcp_err("Missing required string parameter: 'item_id'")
        try:
            clean_id = validate_item_id(raw_id)
            return _mcp_ok(resolve_download(cfg, req_headers, item_id=clean_id))
        except Exception as exc:
            return _mcp_err(str(exc))

    if action == "publish_video":
        try:
            res = publish_video_post(
                cfg,
                req_headers,
                arguments,
                allowed_media_roots=allowed_media_roots,
            )
            if res.get("status") == "error":
                err_msg = (res.get("error") or {}).get("message") or "TikTok publish error"
                return _mcp_err(str(err_msg))
            return _mcp_ok(res)
        except Exception as exc:
            return _mcp_err(str(exc))

    return _mcp_err(f"Unknown or unsupported MCP tool: '{action}'")
