"""Configuration persistence and hardened upstream HTTP client for TikTok Creator Studio."""

from __future__ import annotations

import base64
import binascii
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
from typing import Any, Optional, Sequence
import urllib.error
import urllib.parse
import urllib.request

from .domain import (
    extract_csrf_from_cookie,
    mask_secret,
    parse_bool,
    parse_item_list_response,
    parse_strict_int,
    reject_crlf,
    validate_base_url,
    validate_count,
    validate_item_id,
    validate_outbound_url,
    validate_video_file_path,
)
from .signer import TikTokSigner
from .upload import create_project, upload_video_binary

CONFIG_FILE_NAME = "config.json"
_CONFIG_LOCK = threading.RLock()
_ORIG_URLOPEN = urllib.request.urlopen
_MAX_RESPONSE_BYTES = 10 * 1024 * 1024
_MAX_ERROR_BYTES = 32 * 1024

_SENSITIVE_REDIRECT_HEADERS = (
    "cookie",
    "authorization",
    "x-tt-csrf-token",
    "tt-csrf-token",
    "x-secsdk-csrf-token",
    "x-amz-security-token",
)
_COOKIE_TOKEN_RE = re.compile(
    r"(?i)(\b(?:sessionid|sessionid_ss|sid_tt|uid_tt|msToken|tt_csrf_token|csrf_session_id|tt-csrf-token)\s*=\s*)([^;\s\"'&]+)"
)
_AUTH_BEARER_RE = re.compile(r"(?i)(\b(?:Bearer|AWS4-HMAC-SHA256\s+Credential=)\s*)([^\s,\"']+)")
_URL_CRED_RE = re.compile(r"(?i)(\bhttps?://[^/\s:@\"']+:)([^@\s\"']+)(@)")
_TZ_NAME_RE = re.compile(r"^[A-Za-z0-9_./+-]{1,64}$")


def redact_secrets(text: Any) -> str:
    """Redacts TikTok session cookies, CSRF tokens, SigV4 credentials, and URL passwords."""
    raw = _COOKIE_TOKEN_RE.sub(r"\1[REDACTED]", str(text or ""))
    raw = _AUTH_BEARER_RE.sub(r"\1[REDACTED]", raw)
    return _URL_CRED_RE.sub(r"\1[REDACTED]\3", raw)


class SafeTikTokRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validates every HTTP redirect target against SSRF and strips sensitive headers across hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_url = urllib.parse.urljoin(req.full_url, newurl)
        validate_outbound_url(resolved_url)
        new_req = super().redirect_request(req, fp, code, msg, headers, resolved_url)
        if new_req is None:
            return None
        orig_host = (urllib.parse.urlparse(req.full_url).hostname or "").lower()
        dest_host = (urllib.parse.urlparse(new_req.full_url).hostname or "").lower()
        if orig_host != dest_host:
            for hdr_map in (new_req.headers, new_req.unredirected_hdrs):
                for key in list(hdr_map.keys()):
                    if key.lower() in _SENSITIVE_REDIRECT_HEADERS:
                        del hdr_map[key]
        return new_req


_SAFE_OPENER = urllib.request.build_opener(SafeTikTokRedirectHandler())


def get_module_dir() -> Path:
    return Path(__file__).resolve().parent.parent


def get_config_file_path() -> Path:
    override_dir = os.environ.get("TIKTOK_STUDIO_CONFIG_DIR", "").strip()
    if override_dir:
        return Path(override_dir).resolve() / CONFIG_FILE_NAME
    return get_module_dir() / CONFIG_FILE_NAME


def get_default_allowed_media_roots() -> list[Path]:
    raw_env = (
        os.environ.get("TIKTOK_STUDIO_MEDIA_DIR", "").strip()
        or os.environ.get("MEDIA_DIR", "").strip()
    )
    if raw_env:
        roots = [Path(p.strip()).resolve() for p in raw_env.split(os.pathsep) if p.strip()]
        if roots:
            return roots
    return [(get_module_dir() / "media").resolve()]


def _merge_config_dict(target: dict, source: dict) -> None:
    if "base_url" in source and isinstance(source["base_url"], str) and source["base_url"].strip():
        try:
            target["base_url"] = validate_base_url(source["base_url"])
        except ValueError:
            pass
    if "cookie" in source and isinstance(source["cookie"], str):
        try:
            target["cookie"] = reject_crlf(source["cookie"], "cookie").strip()
        except ValueError:
            pass
    if "csrf_token" in source and isinstance(source["csrf_token"], str):
        try:
            target["csrf_token"] = reject_crlf(source["csrf_token"], "csrf_token").strip()
        except ValueError:
            pass
    if "enabled" in source and source["enabled"] is not None:
        try:
            target["enabled"] = bool(parse_bool(source["enabled"], default=target["enabled"]))
        except ValueError:
            pass


def load_module_config() -> dict:
    with _CONFIG_LOCK:
        default_cfg = {
            "base_url": "https://www.tiktok.com",
            "cookie": "",
            "csrf_token": "",
            "enabled": True,
        }
        env_json = os.environ.get("MODULE_CONFIG_JSON", "").strip()
        if env_json:
            try:
                parsed_env = json.loads(env_json)
                if isinstance(parsed_env, dict):
                    _merge_config_dict(default_cfg, parsed_env)
            except Exception:
                pass

        cfg_path = get_config_file_path()
        if cfg_path.is_file():
            try:
                stored = json.loads(cfg_path.read_text(encoding="utf-8"))
                if isinstance(stored, dict):
                    _merge_config_dict(default_cfg, stored)
            except Exception:
                pass

        if not default_cfg["csrf_token"] and default_cfg["cookie"]:
            derived_csrf = extract_csrf_from_cookie(default_cfg["cookie"])
            if derived_csrf:
                default_cfg["csrf_token"] = derived_csrf
        return default_cfg


def save_module_config(updates: dict) -> dict:
    if not isinstance(updates, dict):
        raise ValueError("Configuration update payload must be a JSON object")

    with _CONFIG_LOCK:
        current = load_module_config()
        cookie_updated = False
        explicit_csrf = False
        if "base_url" in updates and updates["base_url"] is not None:
            if not isinstance(updates["base_url"], str):
                raise ValueError("base_url must be a string")
            if updates["base_url"].strip():
                current["base_url"] = validate_base_url(updates["base_url"])
        if "cookie" in updates and updates["cookie"] is not None:
            if not isinstance(updates["cookie"], str):
                raise ValueError("cookie must be a string")
            clean_cookie = reject_crlf(updates["cookie"], "cookie").strip()
            if clean_cookie:
                current["cookie"] = clean_cookie
                cookie_updated = True
        if "csrf_token" in updates and updates["csrf_token"] is not None:
            if not isinstance(updates["csrf_token"], str):
                raise ValueError("csrf_token must be a string")
            clean_csrf = reject_crlf(updates["csrf_token"], "csrf_token").strip()
            if clean_csrf:
                current["csrf_token"] = clean_csrf
                explicit_csrf = True
        if not explicit_csrf and (cookie_updated or not current["csrf_token"]):
            derived_csrf = extract_csrf_from_cookie(current["cookie"])
            if derived_csrf:
                current["csrf_token"] = derived_csrf
        if "enabled" in updates and updates["enabled"] is not None:
            current["enabled"] = bool(parse_bool(updates["enabled"], default=current["enabled"]))

        cfg_path = get_config_file_path()
        cfg_dir = cfg_path.parent
        cfg_dir.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(current, indent=2, allow_nan=False)
        fd, tmp_name = tempfile.mkstemp(prefix=".config_", suffix=".tmp", dir=str(cfg_dir))
        tmp_path = Path(tmp_name)
        try:
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                os.chmod(tmp_path, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, cfg_path)
            try:
                os.chmod(cfg_path, 0o600)
            except OSError:
                pass
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return current


def build_masked_config_view(cfg: dict) -> dict:
    cookie = str(cfg.get("cookie") or "")
    csrf = str(cfg.get("csrf_token") or "").strip() or extract_csrf_from_cookie(cookie)
    raw_base = str(cfg.get("base_url") or "https://www.tiktok.com")
    try:
        base_url = validate_base_url(raw_base)
    except ValueError:
        base_url = "https://www.tiktok.com"
    try:
        enabled = bool(parse_bool(cfg.get("enabled"), default=True))
    except ValueError:
        enabled = False
    return {
        "base_url": base_url,
        "enabled": enabled,
        "configured": bool(cookie.strip() or csrf.strip()),
        "has_cookie": bool(cookie.strip()),
        "has_csrf_token": bool(csrf.strip()),
        "masked_cookie": mask_secret(cookie),
        "masked_csrf_token": mask_secret(csrf),
    }


def build_upstream_headers(cfg: dict, req_headers: Optional[dict] = None) -> dict:
    req_hdrs = req_headers if isinstance(req_headers, dict) else {}
    req_cookie_override = req_hdrs.get("x-tiktok-cookie") or req_hdrs.get("cookie")
    req_csrf_override = (
        req_hdrs.get("x-tt-csrf-token")
        or req_hdrs.get("tt-csrf-token")
        or req_hdrs.get("x-tiktok-csrf-token")
    )
    raw_cookie = req_cookie_override or cfg.get("cookie") or ""
    raw_ua = (
        req_hdrs.get("user-agent")
        or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    )
    cookie = reject_crlf(str(raw_cookie), "cookie").strip()
    if req_csrf_override:
        raw_csrf = req_csrf_override
    elif req_cookie_override:
        raw_csrf = extract_csrf_from_cookie(cookie) or cfg.get("csrf_token") or ""
    else:
        raw_csrf = cfg.get("csrf_token") or extract_csrf_from_cookie(cookie) or ""
    csrf = reject_crlf(str(raw_csrf), "csrf_token").strip()
    ua = reject_crlf(str(raw_ua), "user-agent").strip()
    base_url = validate_base_url(str(cfg.get("base_url") or "https://www.tiktok.com"))

    headers = {
        "User-Agent": ua,
        "Accept": "application/json, text/plain, */*",
        "Referer": f"{base_url}/tiktokstudio/content",
        "Origin": base_url,
    }
    if cookie:
        headers["Cookie"] = cookie
    if csrf:
        headers["x-tt-csrf-token"] = csrf
        headers["tt-csrf-token"] = csrf
    return headers


def _validate_request_headers(req: urllib.request.Request) -> None:
    for key, val in req.header_items():
        reject_crlf(key, "header_name")
        if not key.strip() or ":" in key or any(ch.isspace() for ch in key):
            raise ValueError(f"Invalid HTTP header name: {key!r}")
        reject_crlf(val, f"header '{key}'")


def fetch_upstream_json(
    url: str,
    method: str = "GET",
    headers: Optional[dict] = None,
    body: Optional[bytes] = None,
    timeout: int = 20,
) -> dict:
    safe_url = validate_outbound_url(url)
    req = urllib.request.Request(
        safe_url, data=body, headers=headers or {}, method=method
    )
    _validate_request_headers(req)

    try:
        if urllib.request.urlopen is not _ORIG_URLOPEN:
            opener_fn = urllib.request.urlopen
        else:
            opener_fn = _SAFE_OPENER.open
        with opener_fn(req, timeout=timeout) as resp:
            chunk = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(chunk) > _MAX_RESPONSE_BYTES:
                raise RuntimeError("Upstream TikTok response exceeded maximum allowed size")
            raw = chunk.decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else {}
            if not isinstance(parsed, dict):
                raise RuntimeError("Upstream TikTok endpoint returned non-object JSON")
            return parsed
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read(_MAX_ERROR_BYTES).decode("utf-8", errors="replace")
        except Exception:
            err_body = ""
        clean_err = redact_secrets(err_body)[:400]
        if exc.code in (401, 403):
            raise PermissionError(
                f"TikTok upstream authentication failed (HTTP {exc.code}): {clean_err or 'unauthorized'}"
            ) from exc
        raise RuntimeError(
            f"TikTok upstream HTTP {exc.code}: {clean_err or exc.reason}"
        ) from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"TikTok upstream transport error: {redact_secrets(exc)}") from exc


def _require_cookie(cfg: dict, req_headers: Optional[dict] = None) -> tuple[str, dict]:
    try:
        enabled = bool(parse_bool(cfg.get("enabled"), default=True))
    except ValueError:
        enabled = False
    if not enabled:
        raise PermissionError("TikTok Creator Studio module is currently disabled.")
    base_url = validate_base_url(str(cfg.get("base_url") or "https://www.tiktok.com"))
    headers = build_upstream_headers({**cfg, "base_url": base_url}, req_headers)
    if not headers.get("Cookie"):
        raise PermissionError(
            "Missing TikTok session cookie. Configure credentials or import HAR first."
        )
    return base_url, headers


def fetch_user_profile(cfg: dict, req_headers: Optional[dict] = None) -> dict:
    base_url, headers = _require_cookie(cfg, req_headers)
    studio_url = f"{base_url}/tiktokstudio/api/web/user"
    try:
        raw = fetch_upstream_json(studio_url, method="GET", headers=headers)
        if isinstance(raw, dict) and raw.get("userId"):
            base_info = raw.get("userBaseInfo") or {}
            return {
                "user_id": str(raw.get("userId") or ""),
                "nickname": str(base_info.get("nickname") or "Creator"),
                "avatar_thumb": base_info.get("avatarUrl"),
                "status_code": int(raw.get("statusCode") or 0),
            }
    except PermissionError:
        raise
    except Exception:
        pass

    fallback_url = f"{base_url}/api/v1/user/profile/upload/?locale=en&aid=1988&priority_region=US"
    raw = fetch_upstream_json(fallback_url, method="GET", headers=headers)
    user = (raw or {}).get("user") or {}
    avatar = ((user.get("avatar_thumb") or {}).get("url_list") or [None])[0]
    return {
        "user_id": str(user.get("uid") or ""),
        "nickname": str(user.get("nickname") or ""),
        "sec_uid": user.get("sec_uid"),
        "avatar_thumb": avatar,
        "status_code": int((raw or {}).get("status_code") or 0),
    }


def fetch_items(
    cfg: dict,
    req_headers: Optional[dict] = None,
    cursor: str = "0",
    count: int = 10,
) -> dict:
    clean_count = validate_count(count)
    base_url, headers = _require_cookie(cfg, req_headers)
    cursor_int = parse_strict_int(cursor if cursor != "" else 0, "cursor", min_value=0)
    url = (
        f"{base_url}/tiktok/creator/manage/item_list/v1/"
        "?locale=en&aid=1988&priority_region=US&app_name=tiktok_creator_center"
    )
    payload = json.dumps(
        {
            "cursor": cursor_int,
            "size": clean_count,
            "query": {
                "conditions": [],
                "sort_orders": [{"field_name": "post_time", "order": 2}],
                "is_recent_posts": False,
            },
        }
    ).encode("utf-8")
    post_headers = {**headers, "Content-Type": "application/json"}
    raw = fetch_upstream_json(url, method="POST", headers=post_headers, body=payload)
    return parse_item_list_response(raw)


def resolve_download(
    cfg: dict, req_headers: Optional[dict], item_id: str
) -> dict:
    clean_id = validate_item_id(item_id)
    listing = fetch_items(cfg, req_headers, cursor="0", count=50)
    for item in listing.get("items", []):
        if item.get("id") == clean_id and item.get("download_url"):
            return {
                "item_id": clean_id,
                "download_url": item["download_url"],
                "direct_download_url": item["download_url"],
                "play_addrs": item.get("play_urls", []),
                "cover_url": item.get("cover_url", ""),
                "duration_ms": item.get("duration_ms", 0),
            }
    raise LookupError(f"Item '{clean_id}' not found or has no downloadable stream")


def fetch_upload_auth(cfg: dict, req_headers: Optional[dict] = None) -> dict:
    base_url, headers = _require_cookie(cfg, req_headers)
    url = f"{base_url}/api/v1/video/upload/auth/?aid=1988"
    raw = fetch_upstream_json(url, method="GET", headers=headers)
    return {
        "video_token_v5": raw.get("video_token_v5") or "",
        "audio_token_v5": raw.get("audio_token_v5") or "",
        "store_region": str(raw.get("store_region") or "alisg"),
        "status_code": int(raw.get("status_code") or 0),
    }


def acknowledge_schedule_storage(base_url: str, headers: dict) -> dict:
    url = (
        f"{base_url}/api/v1/post_schedule/ack/"
        "?ack_type=2&aid=1988&app_name=tiktok_web&channel=tiktok_web&device_platform=web"
    )
    post_headers = {
        **headers,
        "Origin": base_url,
        "Referer": f"{base_url}/tiktokstudio/content",
    }
    try:
        return fetch_upstream_json(url, method="POST", headers=post_headers)
    except Exception:
        return {"status_code": -1}


def publish_video_post(
    cfg: dict,
    req_headers: Optional[dict],
    body_json: dict,
    allowed_media_roots: Optional[Sequence[Path]] = None,
) -> dict:
    if not isinstance(body_json, dict):
        raise ValueError("Publish request payload must be a JSON object")

    base_url, headers = _require_cookie(cfg, req_headers)

    video_bytes: Optional[bytes] = None
    has_path_key = (
        body_json.get("video_path") is not None
        or body_json.get("file_path") is not None
    )
    if has_path_key:
        raw_path = (
            body_json.get("video_path")
            if body_json.get("video_path") is not None
            else body_json.get("file_path")
        )
        roots = (
            list(allowed_media_roots)
            if allowed_media_roots is not None
            else get_default_allowed_media_roots()
        )
        safe_path = validate_video_file_path(raw_path, roots)
        video_bytes = safe_path.read_bytes()
    elif body_json.get("video_base64") is not None:
        raw_b64 = body_json["video_base64"]
        if not isinstance(raw_b64, str) or not raw_b64.strip():
            raise ValueError("Invalid video_base64: expected non-empty base64 string")
        try:
            video_bytes = base64.b64decode(raw_b64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError(f"Invalid video_base64 payload: {exc}") from exc
        if not video_bytes:
            raise ValueError("Decoded video_base64 payload is empty")

    if video_bytes is not None:
        video_id = upload_video_binary(cfg, req_headers or {}, video_bytes)
    else:
        video_id = validate_item_id(str(body_json.get("video_id") or ""))

    text = str(body_json.get("text") or body_json.get("title") or "").strip()

    vis_raw = str(
        body_json.get("visibility")
        or body_json.get("privacy")
        or body_json.get("status")
        or "only-me"
    ).lower().strip()

    if vis_raw in ("0", "public", "everyone"):
        visibility_type = 0
    elif vis_raw in ("2", "friends", "follower", "followers"):
        visibility_type = 2
    else:
        visibility_type = 1

    allow_comment = 1 if bool(parse_bool(body_json.get("allow_comment"), default=True)) else 0
    allow_duet = 1 if bool(parse_bool(body_json.get("allow_duet"), default=False)) else 0
    allow_stitch = 1 if bool(parse_bool(body_json.get("allow_stitch"), default=False)) else 0

    schedule_raw = (
        body_json.get("schedule_time")
        if body_json.get("schedule_time") is not None
        else (
            body_json.get("scheduled_publish_time")
            if body_json.get("scheduled_publish_time") is not None
            else body_json.get("scheduled_time")
        )
    )
    schedule_time = None
    if schedule_raw is not None and schedule_raw != "":
        try:
            schedule_time = parse_strict_int(schedule_raw, "schedule_time")
        except ValueError as exc:
            raise ValueError(
                f"Invalid schedule_time '{schedule_raw}': expected integer unix timestamp"
            ) from exc
        now_ts = int(time.time())
        if schedule_time < now_ts + 900:
            raise ValueError(
                f"Invalid schedule_time '{schedule_time}': must be at least 15 minutes in the future"
            )
        if schedule_time > now_ts + 30 * 86400:
            raise ValueError(
                f"Invalid schedule_time '{schedule_time}': exceeds maximum schedule window (30 days)"
            )
        visibility_type = 0
        acknowledge_schedule_storage(base_url, headers)

    raw_tz = str(body_json.get("tz_name") or "UTC").strip()
    tz_name = reject_crlf(raw_tz, "tz_name")
    if not _TZ_NAME_RE.match(tz_name):
        raise ValueError("Invalid tz_name format")

    cid = create_project(base_url, headers)

    ua = headers.get("User-Agent") or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    ms_token = ""
    cookie_str = headers.get("Cookie") or ""
    for pair in cookie_str.split(";"):
        if "=" in pair:
            k, v = pair.strip().split("=", 1)
            if k == "msToken":
                ms_token = v
                break

    base_sign = "https://www.tiktok.com/api/v1/web/project/post/"
    query_sign = urllib.parse.urlencode(
        {
            "app_name": "tiktok_web",
            "channel": "tiktok_web",
            "device_platform": "web",
            "aid": "1988",
            "msToken": ms_token,
            "tz_name": tz_name,
        }
    )
    with TikTokSigner(ua) as signer:
        sig = signer.sign(f"{base_sign}?{query_sign}")

    params = {
        "app_name": "tiktok_web",
        "channel": "tiktok_web",
        "device_platform": "web",
        "aid": "1988",
        "tz_name": tz_name,
        "msToken": ms_token,
        "X-Bogus": sig["x_bogus"],
        "_signature": sig["signature"],
    }
    post_url = f"{base_url}/tiktok/web/project/post/v1/?{urllib.parse.urlencode(params)}"
    post_common = {
        "creation_id": cid,
        "enter_post_page_from": 1,
        "post_type": 3,
    }
    feature_info: dict[str, Any] = {
        "geofencing_regions": [],
        "playlist_name": "",
        "playlist_id": "",
        "tcm_params": '{"commerce_toggle_info":{}}',
        "sound_exemption": 0,
        "anchors": [],
        "vedit_common_info": {
            "draft": "",
            "video_id": video_id,
        },
        "privacy_setting_info": {
            "visibility_type": visibility_type,
            "allow_duet": allow_duet,
            "allow_stitch": allow_stitch,
            "allow_comment": allow_comment,
            "allow_content_reuse": 1,
            "allow_ai_remix": 1,
        },
        "content_check_id": "",
    }
    if schedule_time:
        feature_info["schedule_time"] = schedule_time

    post_payload = json.dumps(
        {
            "post_common_info": post_common,
            "feature_common_info_list": [feature_info],
            "single_post_req_list": [
                {
                    "batch_index": 0,
                    "video_id": video_id,
                    "is_long_video": 0,
                    "single_post_feature_info": {
                        "text": text,
                        "text_extra": [],
                        "markup_text": text,
                        "music_info": {},
                        "poster_delay": 0,
                        "cloud_edit_video_height": 1920,
                        "cloud_edit_video_width": 1080,
                        "cloud_edit_is_use_video_canvas": False,
                    },
                }
            ],
        }
    ).encode("utf-8")

    post_headers = {
        **headers,
        "Content-Type": "application/json",
        "Origin": base_url,
        "Referer": f"{base_url}/",
    }
    raw = fetch_upstream_json(
        post_url, method="POST", headers=post_headers, body=post_payload
    )

    resp_list = (raw or {}).get("single_post_resp_list") or [{}]
    single_resp = resp_list[0] if isinstance(resp_list, list) and resp_list else {}
    item_id = str(single_resp.get("item_id") or "")

    status_ok = raw.get("status_code") == 0
    status_str = "scheduled" if (schedule_time and status_ok) else ("published" if status_ok else "error")
    status_msg = str(raw.get("status_msg") or raw.get("message") or "")
    resp_dict: dict[str, Any] = {
        "project_id": str(raw.get("project_id") or ""),
        "item_id": item_id,
        "project_status": int(raw.get("project_status") or 0),
        "visibility_type": visibility_type,
        "visibility": "only-me" if visibility_type == 1 else ("public" if visibility_type == 0 else "friends"),
        "status_code": int(raw.get("status_code") or 0),
        "status_msg": status_msg,
        "status": status_str,
    }
    if not status_ok:
        resp_dict["error"] = {
            "message": status_msg or f"TikTok status_code: {raw.get('status_code')}",
            "raw": raw,
        }
    if schedule_time:
        resp_dict["schedule_time"] = schedule_time
    return resp_dict
