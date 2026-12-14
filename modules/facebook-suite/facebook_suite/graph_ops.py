"""
GraphQL and Graph API application use cases for Meta Business Suite.
Clean Architecture Layer: Application Services.
"""

import json
import re
from typing import Any, Callable, Dict, Optional
import urllib.error
import urllib.parse
import urllib.request

from .domain import (
    derive_jazoest,
    reject_crlf,
    validate_base_url,
    validate_fb_identifier,
    parse_schedule_time,
)

# Page tokens also carry `_` and `-`; keep discovery aligned with the redaction pattern.
_EAA_TOKEN_RE = re.compile(r"EAA[A-Za-z0-9_-]+")


def _urlopen() -> Callable[..., Any]:
    # Imported at call time: breaks the client <-> graph_ops import cycle and still resolves a
    # monkeypatched facebook_suite.client._safe_urlopen.
    from .client import _safe_urlopen

    return _safe_urlopen


def execute_graphql(
    cfg: Dict[str, Any],
    friendly_name: str,
    doc_id: str,
    variables: Dict[str, Any],
    extra_form: Optional[Dict[str, Any]] = None,
    transport: Optional[Any] = None,
) -> Dict[str, Any]:
    """Executes a POST request against <base_url>/api/graphql/."""
    from .client import StandardFacebookTransport, build_authenticated_headers

    try:
        base_url = validate_base_url(cfg.get("base_url") or "https://business.facebook.com")
        dtsg = reject_crlf(str(cfg.get("fb_dtsg") or ""), "fb_dtsg").strip()
        headers = build_authenticated_headers(cfg, {"Content-Type": "application/x-www-form-urlencoded"})
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    url = f"{base_url}/api/graphql/"
    user_id = str(cfg.get("user_id") or "0").strip()
    actor_id = str(cfg.get("actor_id") or user_id).strip()
    jazoest = str(cfg.get("jazoest") or derive_jazoest(dtsg)).strip()

    form_data: Dict[str, Any] = {
        "av": actor_id,
        "__user": user_id,
        "__a": "1",
        "__req": "1",
        "fb_dtsg": dtsg,
        "jazoest": jazoest,
        "fb_api_req_friendly_name": friendly_name,
        "variables": json.dumps(variables),
        "doc_id": doc_id,
    }

    if cfg.get("business_id"):
        form_data["__bid"] = str(cfg["business_id"]).strip()
    if cfg.get("lsd"):
        form_data["lsd"] = str(cfg["lsd"]).strip()
    if extra_form:
        form_data.update(extra_form)

    tp = transport or StandardFacebookTransport()
    res = tp.post_form(url, form_data, headers, timeout=30)
    if isinstance(res, dict) and "error" not in res and res.get("errors"):
        errs = res["errors"]
        first = errs[0] if isinstance(errs, list) and errs else {}
        message = first.get("message") if isinstance(first, dict) else str(first or "")
        return {"error": {"code": 502, "message": message or "GraphQL request returned errors", "details": errs}}
    return res if isinstance(res, dict) else {"data": res}


def fetch_profile_or_scopes(
    cfg: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    transport: Optional[Any] = None,
) -> Dict[str, Any]:
    """Fetches the authenticated Page and User scoping info from Meta Business Suite."""
    actor_id = cfg.get("actor_id") or cfg.get("user_id")
    if not actor_id:
        return {"error": {"code": 400, "message": "No actor_id or user_id configured."}}
    target_id = cfg.get("target_id") or actor_id

    if cfg.get("fb_dtsg"):
        doc_id = "28183223691347905"
        res = execute_graphql(
            cfg,
            "NorthStarBusinessUnifiedScopingSelectorPopoverContainerAllFirstLevelScopesQuery",
            doc_id,
            {},
            transport=transport,
        )
        if isinstance(res, dict):
            if "error" in res:
                return res
            if "data" in res:
                return res

    return {
        "status": "ok",
        "user_id": cfg.get("user_id", ""),
        "actor_id": actor_id,
        "default_target_id": target_id,
        "business_id": cfg.get("business_id", ""),
        "scopes": [
            {
                "id": target_id,
                "name": "Configured Meta Business Suite Target",
                "type": "PAGE",
                "capabilities": ["video_upload", "reels_publish", "story_publish"],
            }
        ],
    }


def fetch_page_access_token(
    cfg: Dict[str, Any],
    transport: Optional[Any] = None,
) -> Optional[str]:
    """Discovers the live Page Access Token from Meta Business Suite composer HTML."""
    from .client import build_authenticated_headers

    if cfg.get("access_token"):
        try:
            return reject_crlf(str(cfg["access_token"]), "access_token").strip()
        except ValueError:
            return None

    actor_id = cfg.get("actor_id") or cfg.get("target_id")
    business_id = cfg.get("business_id", "")
    if not actor_id or not cfg.get("cookie"):
        return None

    try:
        base_url = validate_base_url(cfg.get("base_url") or "https://business.facebook.com")
        clean_actor = validate_fb_identifier(actor_id, "actor_id")
        query_dict = {"asset_id": clean_actor}
        if business_id:
            query_dict["business_id"] = validate_fb_identifier(business_id, "business_id")
        page_url = f"{base_url}/latest/reels_composer/?{urllib.parse.urlencode(query_dict)}"
        headers = build_authenticated_headers(cfg, {"Accept": "text/html,*/*"})
        graph_base = validate_base_url(cfg.get("graph_base_url") or "https://graph.facebook.com")
    except ValueError:
        return None

    req = urllib.request.Request(page_url, headers=headers)
    safe_open = _urlopen()
    try:
        with safe_open(req, timeout=15) as resp:
            html = resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None

    me_url = f"{graph_base}/v21.0/me"
    candidates = sorted(set(_EAA_TOKEN_RE.findall(html)), key=len, reverse=True)
    for token in candidates[:5]:
        if len(token) > 50:
            try:
                me_req = urllib.request.Request(
                    me_url,
                    headers={"Accept": "application/json", "Authorization": f"Bearer {token}"},
                )
                with safe_open(me_req, timeout=5) as r:
                    data = json.loads(r.read().decode("utf-8", errors="replace"))
                    if isinstance(data, dict) and str(data.get("id")) == clean_actor:
                        return token
            except Exception:
                continue
    return None


def publish_feed_status(
    cfg: Dict[str, Any],
    message: str,
    target_id: Optional[str] = None,
    page_token: Optional[str] = None,
    scheduled_publish_time: Optional[int] = None,
    transport: Optional[Any] = None,
) -> Dict[str, Any]:
    """Publishes a status message directly to Facebook Page Feed via Graph API with Bearer auth."""
    from .client import redact_tokens, read_bounded_http_error

    raw_tid = target_id or cfg.get("target_id") or cfg.get("actor_id")
    if not raw_tid:
        return {"error": {"code": 400, "message": "No target_id or actor_id configured."}}

    try:
        tid = validate_fb_identifier(raw_tid, "target_id")
        graph_base = validate_base_url(cfg.get("graph_base_url") or "https://graph.facebook.com")
        sched_ts = parse_schedule_time(scheduled_publish_time)
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    token = page_token or cfg.get("access_token") or fetch_page_access_token(cfg, transport=transport)
    if not token:
        return {"error": {"code": 401, "message": "Could not acquire valid Page Access Token."}}

    try:
        clean_token = reject_crlf(str(token), "access_token").strip()
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    params: Dict[str, str] = {"message": str(message)}
    if sched_ts is not None:
        params["published"] = "false"
        params["scheduled_publish_time"] = str(sched_ts)
    req = urllib.request.Request(
        f"{graph_base}/v21.0/{tid}/feed",
        data=urllib.parse.urlencode(params).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {clean_token}",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        method="POST",
    )
    from .client import _decode_upstream_json
    safe_open = _urlopen()
    try:
        with safe_open(req, timeout=15, cfg=cfg) as r:
            _status, parsed, err = _decode_upstream_json(r, require_dict=False)
            if err is not None:
                return err
            return parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        return {
            "error": {
                "code": exc.code,
                "message": redact_tokens(str(exc)),
                "details": read_bounded_http_error(exc),
            }
        }
    except ValueError as exc:
        return {"error": {"code": 400, "message": redact_tokens(str(exc))}}
    except Exception as exc:
        return {"error": {"code": 500, "message": redact_tokens(str(exc))}}


def delete_object(
    cfg: Dict[str, Any],
    object_id: str,
    page_token: Optional[str] = None,
    transport: Optional[Any] = None,
) -> Dict[str, Any]:
    """Deletes a post or video from Facebook via Graph API with Bearer auth."""
    from .client import redact_tokens, read_bounded_http_error

    if not object_id:
        return {"error": {"code": 400, "message": "No object_id specified for deletion."}}

    try:
        clean_oid = validate_fb_identifier(object_id, "object_id")
        graph_base = validate_base_url(cfg.get("graph_base_url") or "https://graph.facebook.com")
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    token = page_token or cfg.get("access_token") or fetch_page_access_token(cfg, transport=transport)
    if not token:
        return {"error": {"code": 401, "message": "Could not acquire valid Page Access Token."}}

    try:
        clean_token = reject_crlf(str(token), "access_token").strip()
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    del_url = f"{graph_base}/v21.0/{clean_oid}"
    req = urllib.request.Request(
        del_url,
        headers={"Authorization": f"Bearer {clean_token}"},
        method="DELETE",
    )
    from .client import _decode_upstream_json
    safe_open = _urlopen()
    try:
        with safe_open(req, timeout=15, cfg=cfg) as r:
            _status, parsed, err = _decode_upstream_json(r, require_dict=False)
            if err is not None:
                return err
            return parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        return {
            "error": {
                "code": exc.code,
                "message": redact_tokens(str(exc)),
                "details": read_bounded_http_error(exc),
            }
        }
    except ValueError as exc:
        return {"error": {"code": 400, "message": redact_tokens(str(exc))}}
    except Exception as exc:
        return {"error": {"code": 500, "message": redact_tokens(str(exc))}}
