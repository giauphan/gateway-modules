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
    text = payload if isinstance(payload, str) else json.dumps(payload)
    return {"content": [{"type": "text", "text": text}], "isError": False}


def _mcp_err(msg: str) -> Dict[str, Any]:
    return {"content": [{"type": "text", "text": msg}], "isError": True}


def handle_mcp_tool_call(cfg: Dict[str, Any], tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
    """Dispatches MCP tool calls cleanly with fail-closed validation."""
    action = str(tool_name or "").strip()
    if action.startswith("facebook-suite__"):
        action = action[len("facebook-suite__"):]
    elif action.startswith("facebook-suite_"):
        action = action[len("facebook-suite_"):]

    if not cfg.get("enabled", True) and action != "get_status":
        return _mcp_err("Meta Business Suite module is currently disabled.")

    if action == "get_status":
        return _mcp_ok({"module": "facebook-suite", "version": "1.1.0", **build_masked_config_view(cfg)})

    if action == "get_scopes":
        res = fetch_profile_or_scopes(cfg)
        return _mcp_err(str(res["error"])) if "error" in res else _mcp_ok(res)

    if action == "publish_status":
        msg = str(arguments.get("message") or arguments.get("text") or "").strip()
        if not msg:
            return _mcp_err("Missing required parameter: 'message'")
        sched = arguments.get("scheduled_publish_time")
        sched_int = int(sched) if isinstance(sched, int) or (isinstance(sched, str) and sched.isdigit()) else None
        res = publish_feed_status(cfg, msg, arguments.get("target_id"), scheduled_publish_time=sched_int)
        return _mcp_err(str(res["error"])) if "error" in res else _mcp_ok(res)

    if action == "delete_object":
        oid = str(arguments.get("object_id") or arguments.get("id") or "").strip()
        if not oid:
            return _mcp_err("Missing required parameter: 'object_id'")
        res = delete_object(cfg, oid)
        return _mcp_err(str(res["error"])) if "error" in res else _mcp_ok(res)

    return _mcp_err(f"Unknown or unsupported MCP tool: '{action}'")
