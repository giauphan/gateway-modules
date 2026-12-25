"""
MCP Tool Discovery and Execution Adapter for Meta Business Suite.
Clean Architecture Layer: Interface Adapters.
"""

import json
from typing import Any, Dict, List, Optional, Tuple, Union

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

SUPPORTED_MCP_VERSIONS = (
    "2026-07-28",
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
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


def _jsonrpc_err(rpc_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": rpc_id,
        "error": {"code": code, "message": message},
    }


def _handle_single_jsonrpc(
    cfg: Dict[str, Any],
    envelope: Any,
    header_tool: Optional[str] = None,
) -> Tuple[int, Optional[Dict[str, Any]]]:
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
                "serverInfo": {"name": "facebook-suite", "version": MODULE_VERSION},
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
        outcome = handle_mcp_tool_call(cfg, tool_name, tool_args)
        return 200, {"jsonrpc": "2.0", "id": rpc_id, "result": outcome}

    return 400, _jsonrpc_err(rpc_id, -32601, f"Unsupported MCP method: {rpc_method}")


def handle_mcp_jsonrpc_envelope(
    cfg: Dict[str, Any],
    envelope: Union[Dict[str, Any], List[Any]],
    header_tool: Optional[str] = None,
) -> Tuple[int, Optional[Union[Dict[str, Any], List[Dict[str, Any]]]]]:
    """
    Handles single or batch JSON-RPC 2.0 MCP messages (`initialize`, `notifications/*`,
    `ping`, `resources/list`, `prompts/list`, `tools/list`, `tools/call`).
    """
    if isinstance(envelope, list):
        if len(envelope) == 0:
            return 400, _jsonrpc_err(None, -32600, "Invalid Request: empty batch")
        responses: List[Dict[str, Any]] = []
        for item in envelope:
            _, item_payload = _handle_single_jsonrpc(cfg, item, header_tool)
            if isinstance(item_payload, dict):
                responses.append(item_payload)
        if not responses:
            return 202, None
        return 200, responses

    return _handle_single_jsonrpc(cfg, envelope, header_tool)


def handle_mcp_tool_call(cfg: Dict[str, Any], tool_name: str, arguments: Any) -> Dict[str, Any]:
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
