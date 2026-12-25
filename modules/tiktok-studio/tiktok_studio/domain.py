"""
Domain logic, SSRF/path/CRLF boundary validators, HAR credential extraction, and CDN URL selection.
Clean Architecture Layer: Domain Core (Zero external network or framework dependencies).
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
from pathlib import Path
import re
import socket
import stat
from typing import Any, Optional, Sequence, Union
from urllib.parse import urlparse


MODULE_VERSION = "1.1.1"

TRUSTED_TIKTOK_BASE_DOMAINS = ("tiktok.com",)
TRUSTED_TIKTOK_OUTBOUND_DOMAINS = (
    "tiktok.com",
    "tiktokv.com",
    "tiktokcdn.com",
    "tiktokcdn-us.com",
    "tiktokcdn-eu.com",
    "byteoversea.com",
    "ibytedtos.com",
    "ttwstatic.com",
)
ALLOWED_VIDEO_EXTENSIONS = (".mp4", ".mov", ".webm", ".mkv", ".m4v")
CSRF_COOKIE_NAMES = ("tt_csrf_token", "tt-csrf-token", "csrf_session_id")

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_UI_NAMESPACE_RE = re.compile(r"^/[A-Za-z0-9/_-]*$")
_STORE_URI_RE = re.compile(r"^[A-Za-z0-9._/-]+$")

_BLOCKED_IPV4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

_BLOCKED_IPV6_NETWORKS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::ffff:0:0/96"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


def reject_crlf(value: Any, field_name: str = "value") -> str:
    """Rejects CR, LF, and NUL control characters to prevent HTTP header/CRLF injection."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {field_name}: expected string")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"Invalid {field_name}: CR/LF/NUL characters are not permitted")
    return value


def _strip_control_chars(value: str) -> str:
    return value.replace("\r", "").replace("\n", "").replace("\x00", "").strip()


def extract_csrf_from_cookie(cookie: Any) -> str:
    """Extracts TikTok CSRF token from a raw Cookie header string when present."""
    if not isinstance(cookie, str) or not cookie.strip():
        return ""
    cleaned = _strip_control_chars(cookie)
    for key_target in CSRF_COOKIE_NAMES:
        for part in cleaned.split(";"):
            key, sep, val = part.strip().partition("=")
            if sep and key.strip() == key_target and val.strip():
                return val.strip()
    return ""


def sanitize_ui_namespace(namespace: Any, default: str = "/custom/tiktok") -> str:
    """Validates and normalizes module UI namespace to prevent script/path injection."""
    if not isinstance(namespace, str):
        return default
    raw = namespace.strip().rstrip("/")
    if not raw:
        return default
    if not raw.startswith("/"):
        raw = "/" + raw
    if ".." in raw or "//" in raw or not _UI_NAMESPACE_RE.match(raw):
        return default
    return raw


def parse_bool(value: Any, default: Optional[bool] = None) -> Optional[bool]:
    """Safely coerces boolean inputs so string 'false'/'0' is never treated as True."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("true", "1", "yes", "on"):
            return True
        if norm in ("false", "0", "no", "off"):
            return False
        if norm == "":
            return default if default is not None else False
    raise ValueError(f"Invalid boolean value: {value!r}")


def parse_strict_int(
    value: Any,
    field_name: str = "value",
    *,
    min_value: Optional[int] = None,
    max_value: Optional[int] = None,
) -> int:
    """Strictly parses an integer, rejecting booleans, non-numeric strings, and out-of-range values."""
    if isinstance(value, bool) or value is None:
        raise ValueError(f"Invalid integer for {field_name}")
    if isinstance(value, int):
        parsed = value
    elif isinstance(value, float):
        if not math.isfinite(value) or not value.is_integer():
            raise ValueError(f"Invalid integer for {field_name}")
        parsed = int(value)
    elif isinstance(value, str):
        s = value.strip()
        if not s or not re.match(r"^[+-]?\d+$", s):
            raise ValueError(f"Invalid integer for {field_name}")
        parsed = int(s, 10)
    else:
        raise ValueError(f"Invalid integer for {field_name}")

    if min_value is not None and parsed < min_value:
        raise ValueError(f"{field_name} must be >= {min_value}")
    if max_value is not None and parsed > max_value:
        raise ValueError(f"{field_name} must be <= {max_value}")
    return parsed


def parse_ip_literal(host: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    """Parses standard IPv4/IPv6 as well as shorthand/octal/hex IPv4 literals without DNS."""
    candidate = host.strip().strip("[]")
    if not candidate:
        return None
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    candidate_no_dot = candidate.rstrip(".")
    if candidate_no_dot:
        try:
            packed = socket.inet_aton(candidate_no_dot)
            return ipaddress.IPv4Address(packed)
        except OSError:
            pass
    return None


def is_blocked_ip(ip_obj: Union[ipaddress.IPv4Address, ipaddress.IPv6Address]) -> bool:
    """Returns True if an IP belongs to private, loopback, link-local, CGNAT, or metadata space."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return True
        if ip_obj.sixtofour is not None and is_blocked_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if is_blocked_ip(server_ip) or is_blocked_ip(client_ip):
                return True
        if ip_obj in ipaddress.ip_network("64:ff9b::/96"):
            embedded_v4 = ipaddress.IPv4Address(ip_obj.packed[-4:])
            if is_blocked_ip(embedded_v4):
                return True
        if any(ip_obj in net for net in _BLOCKED_IPV6_NETWORKS):
            return True
    else:
        if any(ip_obj in net for net in _BLOCKED_IPV4_NETWORKS):
            return True

    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def is_trusted_tiktok_host(host: str, *, base_only: bool = False) -> bool:
    """Checks that hostname belongs to trusted TikTok / ByteDance TOS domains."""
    if not isinstance(host, str) or not host:
        return False
    h = host.lower()
    if h.endswith(".") or "%" in h or parse_ip_literal(h) is not None:
        return False
    labels = h.split(".")
    if len(labels) < 2 or any(not _HOST_LABEL_RE.match(lbl) for lbl in labels):
        return False
    allowed = TRUSTED_TIKTOK_BASE_DOMAINS if base_only else TRUSTED_TIKTOK_OUTBOUND_DOMAINS
    return any(h == d or h.endswith("." + d) for d in allowed)


def validate_outbound_url(url: str, *, base_only: bool = False) -> str:
    """Validates an outbound URL against SSRF, non-HTTPS schemes, userinfo, and untrusted hosts."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    reject_crlf(url, "url")
    clean = url.strip()
    if not clean or any(ch.isspace() or ord(ch) < 0x20 for ch in clean):
        raise ValueError("URL contains invalid whitespace or control characters")

    parsed = urlparse(clean)
    if parsed.scheme.lower() != "https":
        raise ValueError("Outbound URL must use https://")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError("Credentials/userinfo in URL are not allowed")

    raw_host = parsed.hostname
    if not raw_host:
        raise ValueError("URL is missing hostname")
    if "%" in raw_host or "%" in (parsed.netloc or ""):
        raise ValueError("Percent-encoded characters or IPv6 zone IDs in hostname are not allowed")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid port in URL") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Port out of range")

    host_lower = raw_host.lower()
    host_nodot = host_lower.rstrip(".")
    if (
        not host_nodot
        or host_nodot == "localhost"
        or host_nodot.endswith(".localhost")
        or host_nodot.endswith(".local")
        or host_nodot.endswith(".internal")
    ):
        raise ValueError("Blocked local hostname in URL")

    ip_obj = parse_ip_literal(raw_host)
    if ip_obj is not None:
        if is_blocked_ip(ip_obj):
            raise ValueError(f"Blocked private/reserved IP address in URL: {raw_host}")
        raise ValueError("IP literal URLs are not permitted for TikTok endpoints")

    if not is_trusted_tiktok_host(host_lower, base_only=base_only):
        scope = "tiktok.com" if base_only else "trusted TikTok/ByteDance domains"
        raise ValueError(f"URL host must belong to {scope}")
    return clean


def validate_base_url(url: str) -> str:
    """Validates that base_url is a clean https://*.tiktok.com origin with no path, query, or fragment."""
    clean = validate_outbound_url(url, base_only=True)
    parsed = urlparse(clean)
    if parsed.query or parsed.fragment or parsed.params:
        raise ValueError("base_url must not contain query parameters or fragments")
    if parsed.path not in ("", "/"):
        raise ValueError("base_url must not contain a non-root path")
    host = (parsed.hostname or "").lower()
    if parsed.port and parsed.port != 443:
        return f"https://{host}:{parsed.port}"
    return f"https://{host}"


def validate_store_uri(store_uri: str) -> str:
    """Validates ByteDance TOS StoreUri against traversal and control characters."""
    clean = reject_crlf(store_uri, "StoreUri").strip().lstrip("/")
    if not clean or ".." in clean or not _STORE_URI_RE.match(clean):
        raise ValueError("Invalid ByteDance TOS StoreUri")
    return clean


def validate_video_file_path(raw_path: Any, allowed_roots: Sequence[Path]) -> Path:
    """
    Sandboxes local video_path reads strictly inside allowed_roots to prevent
    arbitrary file disclosure (e.g. config.json, /etc/passwd, gateway.db).
    """
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ValueError("Invalid video_path: expected non-empty string")
    clean = reject_crlf(raw_path, "video_path").strip()
    if not allowed_roots:
        raise ValueError("No allowed media directories configured for video_path")

    normalized_roots = [Path(r).resolve() for r in allowed_roots]
    candidate = Path(clean)
    if not candidate.is_absolute():
        candidate = normalized_roots[0] / candidate

    if candidate.is_symlink():
        raise ValueError("Invalid video_path: symlinks are not permitted")

    try:
        resolved = candidate.resolve(strict=True)
    except (FileNotFoundError, OSError) as exc:
        raise ValueError(f"Video file does not exist or is inaccessible: {clean}") from exc

    within_allowed = False
    for root in normalized_roots:
        try:
            resolved.relative_to(root)
            within_allowed = True
            break
        except ValueError:
            continue
    if not within_allowed:
        raise ValueError("Access denied: video_path must reside inside the configured media directory")

    try:
        st = os.lstat(resolved)
    except OSError as exc:
        raise ValueError(f"Unable to stat video file: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("Invalid video_path: target must be a regular file")
    if st.st_size <= 0:
        raise ValueError("Invalid video_path: video file is empty")

    if resolved.suffix.lower() not in ALLOWED_VIDEO_EXTENSIONS:
        raise ValueError(
            f"Invalid video_path extension '{resolved.suffix}': allowed {ALLOWED_VIDEO_EXTENSIONS}"
        )
    return resolved


def mask_secret(secret: str) -> str:
    trimmed = (secret or "").strip()
    if not trimmed:
        return ""
    if len(trimmed) <= 8:
        return "****"
    return f"{trimmed[:4]}...{trimmed[-4:]}"


def validate_item_id(item_id: str) -> str:
    clean = reject_crlf(str(item_id or ""), "item_id").strip()
    if not clean or len(clean) > 128:
        raise ValueError("item_id must be 1..128 characters")
    if not all(c.isalnum() or c in ("-", "_") for c in clean):
        raise ValueError("item_id contains invalid characters")
    return clean


def validate_count(count: int) -> int:
    parsed = parse_strict_int(count, "count")
    if parsed < 1 or parsed > 50:
        raise ValueError("count must be between 1 and 50")
    return parsed


def extract_best_download_url(url_list: list) -> str:
    if not url_list:
        return ""
    valid = [
        u.strip()
        for u in url_list
        if isinstance(u, str)
        and (u.strip().startswith("https://") or u.strip().startswith("http://"))
    ]
    if not valid:
        return ""
    for candidate in valid:
        lower = candidate.lower()
        if (
            "tiktokcdn.com" in lower
            or "webapp-sg.tiktok.com" in lower
            or "tos-alisg" in lower
        ) and "/aweme/v1/play" not in lower:
            return candidate
    return valid[0]


def _parse_int(val: Any, default: int = 0) -> int:
    try:
        if isinstance(val, bool):
            return default
        return int(val)
    except Exception:
        return default


def parse_item_list_response(raw_json: dict) -> dict:
    item_list = raw_json.get("item_list") or raw_json.get("itemList") or []
    items = []
    for entry in item_list:
        if not isinstance(entry, dict):
            continue
        item_id = str(entry.get("item_id") or entry.get("id") or "")
        desc = str(entry.get("desc") or entry.get("title") or "")
        create_time = _parse_int(entry.get("create_time") or entry.get("createTime"), 0)
        video = entry.get("video") or {}
        duration = _parse_int(entry.get("duration") or video.get("duration"), 0)

        play_addr = (
            entry.get("play_addr")
            or video.get("playAddr")
            or video.get("play_addr")
            or []
        )
        if isinstance(play_addr, dict):
            url_list = play_addr.get("urlList") or play_addr.get("url_list") or []
        elif isinstance(play_addr, list):
            url_list = play_addr
        else:
            url_list = []

        cover_obj = entry.get("cover_url") or video.get("cover") or []
        if isinstance(cover_obj, dict):
            cover_urls = cover_obj.get("urlList") or cover_obj.get("url_list") or []
            cover_url = cover_urls[0] if cover_urls else ""
        elif isinstance(cover_obj, list):
            cover_url = str(cover_obj[0]) if cover_obj else ""
        else:
            cover_url = str(cover_obj or "")

        post_time = _parse_int(entry.get("post_time"), 0)
        schedule_time = _parse_int(entry.get("schedule_time"), 0)
        is_scheduled = bool(schedule_time and schedule_time > create_time)
        stats = entry.get("stats") or entry.get("statistics") or entry
        items.append(
            {
                "id": item_id,
                "item_id": item_id,
                "desc": desc,
                "create_time": create_time,
                "post_time": post_time or create_time,
                "schedule_time": schedule_time,
                "is_scheduled": is_scheduled,
                "duration_ms": duration,
                "cover_url": cover_url,
                "download_url": extract_best_download_url(url_list),
                "play_urls": url_list,
                "stats": {
                    "play_count": _parse_int(
                        stats.get("play_count") or stats.get("playCount"), 0
                    ),
                    "like_count": _parse_int(
                        stats.get("like_count") or stats.get("diggCount"), 0
                    ),
                    "comment_count": _parse_int(
                        stats.get("comment_count") or stats.get("commentCount"), 0
                    ),
                    "share_count": _parse_int(
                        stats.get("share_count") or stats.get("shareCount"), 0
                    ),
                },
            }
        )
    return {
        "status_code": _parse_int(raw_json.get("status_code"), 0),
        "has_more": bool(raw_json.get("has_more") or raw_json.get("hasMore") or False),
        "cursor": str(raw_json.get("cursor") or raw_json.get("max_cursor") or "0"),
        "total": _parse_int(raw_json.get("total"), len(items)),
        "items": items,
    }


def extract_tiktok_config_from_har(raw_har: Union[str, bytes, dict]) -> dict:
    if isinstance(raw_har, (bytes, bytearray)):
        raw_har = bytes(raw_har).decode("utf-8", errors="replace")
    if isinstance(raw_har, dict):
        root = raw_har
    else:
        try:
            root = json.loads(str(raw_har or ""))
        except Exception as exc:
            raise ValueError(f"HAR is not valid JSON: {exc}") from exc

    if not isinstance(root, dict):
        raise ValueError("HAR root must be a JSON object")

    entries = (root.get("log") or {}).get("entries")
    if not isinstance(entries, list):
        raise ValueError("HAR missing log.entries array")

    best_cookie = ""
    best_csrf = ""
    detected_base_url = ""

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        req = entry.get("request") or {}
        if not isinstance(req, dict):
            continue
        url = _strip_control_chars(str(req.get("url") or ""))
        if "tiktok.com" not in url and "tiktokstudio" not in url:
            continue

        is_studio_api = any(
            p in url
            for p in (
                "/tiktok/creator/manage/item_list/v1",
                "/api/v1/item/delivery/list",
                "/tiktokstudio/api/web/user",
                "/api/v1/video/upload/auth",
                "/tiktok/web/project/post/v1",
                "/tiktok/v1/upload/auth",
                "/api/v1/web/project/",
                "/passport/web/account/info",
                "/tiktokstudio",
            )
        )

        if not detected_base_url and (is_studio_api or "www.tiktok.com" in url):
            parsed = urlparse(url)
            if parsed.scheme and parsed.hostname:
                candidate_base = f"https://{parsed.hostname.lower()}"
                try:
                    detected_base_url = validate_base_url(candidate_base)
                except ValueError:
                    pass

        headers = req.get("headers") or []
        for hdr in headers:
            if not isinstance(hdr, dict):
                continue
            name = _strip_control_chars(str(hdr.get("name") or "")).lower()
            val = _strip_control_chars(str(hdr.get("value") or ""))
            if not val:
                continue
            if name == "cookie":
                has_session = any(
                    k in val for k in ("sessionid", "sid_tt", "uid_tt", "ttwid")
                )
                if (has_session and len(val) >= len(best_cookie)) or not best_cookie:
                    best_cookie = val
                if not best_csrf:
                    best_csrf = extract_csrf_from_cookie(val)
            elif name in ("x-tt-csrf-token", "tt-csrf-token", "x-secsdk-csrf-token"):
                if not best_csrf:
                    best_csrf = val

        cookies = req.get("cookies") or []
        if cookies:
            pairs = []
            for c in cookies:
                if not isinstance(c, dict):
                    continue
                c_name = _strip_control_chars(str(c.get("name") or ""))
                c_val = _strip_control_chars(str(c.get("value") or ""))
                if not c_name or not c_val:
                    continue
                if c_name in CSRF_COOKIE_NAMES and not best_csrf:
                    best_csrf = c_val
                pairs.append(f"{c_name}={c_val}")
            joined = "; ".join(pairs)
            if len(joined) > len(best_cookie):
                best_cookie = joined

    if not best_csrf and best_cookie:
        best_csrf = extract_csrf_from_cookie(best_cookie)

    if not best_cookie and not best_csrf:
        raise ValueError(
            "No TikTok Creator Studio cookies or CSRF tokens found in HAR capture"
        )

    return {
        "base_url": detected_base_url or "https://www.tiktok.com",
        "cookie": best_cookie,
        "csrf_token": best_csrf,
        "enabled": True,
    }
