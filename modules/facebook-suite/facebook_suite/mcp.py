"""
MCP Tool Discovery and Execution Adapter for Meta Business Suite.
Clean Architecture Layer: Interface Adapters.
"""

import json
from typing import Any, Dict, List, Optional, Tuple

from .client import (
    build_masked_config_view,
    delete_object,
    fetch_profile_or_scopes,
    publish_feed_status,
)
from .domain import (
    MODULE_VERSION,
    parse_bool,
    parse_schedule_time,
    validate_fb_identifier,
)


def get_mcp_tools_list() -> List[Dict[str, Any]]:
    """Returns MCP tool definitions matching module.json declarations."""
    return [
        {
            "name": "get_status",
            "description": "Retrieve masked Meta Business Suite configuration, readiness, and active Page/Actor IDs.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "get_scopes",
            "description": "List connected Facebook Pages, scopes, and publishing capabilities.",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "publish_status",
            "description": "Publish or schedule a text feed post on the configured Facebook Page.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "message": {"type": "string", "description": "Post text content"},
                    "target_id": {"type": "string", "description": "Optional Page ID override"},
                    "scheduled_publish_time": {
                        "type": "integer",
                        "description": "Optional Unix epoch seconds for scheduled publish",
                    },
                },
                "required": ["message"],
            },
        },
        {
            "name": "delete_object",
            "description": "Delete a Facebook post or video object by ID.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "object_id": {"type": "string", "description": "Facebook post or video ID"},
                },
                "required": ["object_id"],
            },
        },
    ]


def normalize_mcp_tool_name(tool_name: Any) -> str:
    action = str(tool_name or "").strip()
    if action.startswith("facebook-suite__"):
        return action[len("facebook-suite__"):]
    if action.startswith("facebook-suite_"):
        return action[len("facebook-suite_"):]
    return action


def _mcp_ok(payload: Any) -> Dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, allow_nan=False)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _mcp_err(msg: str) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": str(msg)}], "isError": True}


def handle_mcp_jsonrpc_envelope(
    cfg: Dict[str, Any],
    envelope: Dict[str, Any],
    header_tool: Optional[str] = None,
) -> Tuple[int, Optional[Dict[str, Any]]]:
    """
    Handles JSON-RPC 2.0 MCP messages (`initialize`, `notifications/initialized`,
    `tools/list`, `tools/call`). Returns `(http_status, optional_json_body)`.
    When `id` is absent (JSON-RPC 2.0 notification), returns `(202, None)`.
    """
    rpc_method = str(envelope.get("method") or "").strip()
    if "id" not in envelope:
        return 202, None

    rpc_id = envelope.get("id")
    if rpc_method == "initialize":
        return 200, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "facebook-suite", "version": MODULE_VERSION},
                "capabilities": {"tools": {}},
            },
        }

    if rpc_method in ("notifications/initialized", "initialized", "ping") or rpc_method.startswith("notifications/"):
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": {}}

    if rpc_method == "tools/list":
        return 200, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "result": {"tools": get_mcp_tools_list()},
        }

    if rpc_method == "tools/call":
        raw_params = envelope.get("params")
        if raw_params is not None and not isinstance(raw_params, dict):
            return 400, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {"code": -32602, "message": "Invalid params: expected JSON object"},
            }
        params = raw_params or {}
        tool_name = str(params.get("name") or header_tool or "")
        if "arguments" in params and params["arguments"] is not None:
            if not isinstance(params["arguments"], dict):
                return 400, {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "error": {"code": -32602, "message": "Invalid params: 'arguments' must be a JSON object"},
                }
            tool_args = params["arguments"]
        else:
            tool_args = {k: v for k, v in params.items() if k != "name"}
        outcome = handle_mcp_tool_call(cfg, tool_name, tool_args)
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": outcome}

    return 400, {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": -32601, "message": f"Unsupported MCP method: {rpc_method}"},
    }


def handle_mcp_tool_call(cfg: Dict[str, Any], tool_name: str, arguments: Any) -> Dict[str, Any]:
    """Dispatches MCP tool calls cleanly with fail-closed validation."""
    if not isinstance(cfg, dict):
        return _mcp_err("Invalid module configuration state.")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _mcp_err("Invalid MCP tool arguments: expected a JSON object.")

    action = normalize_mcp_tool_name(tool_name)

    try:
        is_enabled = bool(parse_bool(cfg.get("enabled"), default=True))
    except ValueError:
        is_enabled = False

    if not is_enabled and action != "get_status":
        return _mcp_err("Meta Business Suite module is currently disabled.")

    if action == "get_status":
        return _mcp_ok({"module": "facebook-suite", "version": MODULE_VERSION, **build_masked_config_view(cfg)})

    if action == "get_scopes":
        res = fetch_profile_or_scopes(cfg)
        return _mcp_err(str(res["error"])) if "error" in res else _mcp_ok(res)

    if action == "publish_status":
        raw_msg = arguments.get("message") if arguments.get("message") is not None else arguments.get("text")
        if raw_msg is None or not isinstance(raw_msg, str) or not raw_msg.strip():
            return _mcp_err("Missing required string parameter: 'message'")
        msg = raw_msg.strip()

        raw_target = arguments.get("target_id")
        target_id = None
        if raw_target is not None and str(raw_target).strip():
            if not isinstance(raw_target, str):
                return _mcp_err("Invalid parameter 'target_id': expected string")
            try:
                target_id = validate_fb_identifier(raw_target, "target_id")
            except ValueError as exc:
                return _mcp_err(str(exc))

        raw_sched = arguments.get("scheduled_publish_time")
        if raw_sched is None:
            raw_sched = arguments.get("schedule_time")
        try:
            sched_int = parse_schedule_time(raw_sched)
        except ValueError as exc:
            return _mcp_err(str(exc))

        res = publish_feed_status(cfg, msg, target_id, scheduled_publish_time=sched_int)
        return _mcp_err(str(res["error"])) if "error" in res else _mcp_ok(res)

    if action == "delete_object":
        raw_oid = arguments.get("object_id") if arguments.get("object_id") is not None else arguments.get("id")
        if raw_oid is None or not isinstance(raw_oid, str) or not raw_oid.strip():
            return _mcp_err("Missing required string parameter: 'object_id'")
        try:
            oid = validate_fb_identifier(raw_oid, "object_id")
        except ValueError as exc:
            return _mcp_err(str(exc))
        res = delete_object(cfg, oid)
        return _mcp_err(str(res["error"])) if "error" in res else _mcp_ok(res)

    return _mcp_err(f"Unknown or unsupported MCP tool: '{action}'")
