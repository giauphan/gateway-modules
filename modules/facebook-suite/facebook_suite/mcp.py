"""
MCP Tool Discovery and Execution Adapter for Meta Business Suite.
Clean Architecture Layer: Interface Adapters.
"""

import json
from typing import Any, Dict, List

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


def _mcp_ok(payload: Any) -> Dict[str, Any]:
    text = payload if isinstance(payload, str) else json.dumps(payload, allow_nan=False)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _mcp_err(msg: str) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": str(msg)}], "isError": True}


def handle_mcp_tool_call(cfg: Dict[str, Any], tool_name: str, arguments: Any) -> Dict[str, Any]:
    """Dispatches MCP tool calls cleanly with fail-closed validation."""
    if not isinstance(cfg, dict):
        return _mcp_err("Invalid module configuration state.")
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, dict):
        return _mcp_err("Invalid MCP tool arguments: expected a JSON object.")

    action = str(tool_name or "").strip()
    if action.startswith("facebook-suite__"):
        action = action[len("facebook-suite__"):]
    elif action.startswith("facebook-suite_"):
        action = action[len("facebook-suite_"):]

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
