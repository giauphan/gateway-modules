"""
Domain entities, value objects, security validators, and pure extraction logic for Meta Business Suite.
Clean Architecture Layer: Domain Core (Zero external network/framework dependencies).
"""

from dataclasses import dataclass
import ipaddress
import json
import math
import os
import re
import socket
import time
from typing import Any, Dict, List, Optional, Union
import urllib.parse


MODULE_VERSION = "1.3.3"

HEAVY_UPLOAD_FACEBOOK_HOSTS = ("rupload.facebook.com", "graph-video.facebook.com")

_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_FB_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]+$")
_LANG_CODE_RE = re.compile(r"^[A-Za-z]{2,3}(?:_[A-Za-z0-9]{2,8})?$")
_PERCENT_ENC_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_MULTIPART_FIELD_RE = re.compile(
    r'Content-Disposition:\s*form-data;\s*name="([^"\r\n]+)"\s*\r?\n\r?\n([^\r\n]*)',
    re.IGNORECASE,
)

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

_MAX_EPOCH_SECONDS = 9_999_999_999


def reject_crlf(value: Any, field_name: str = "value") -> str:
    """Rejects CR, LF, and NUL control characters to prevent HTTP header/CRLF injection."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {field_name}: expected string")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"Invalid {field_name}: CR/LF/NUL characters are not permitted")
    return value


def _strip_control_chars(value: str) -> str:
    """Strips CR, LF, and NUL characters from untrusted HAR-extracted values."""
    return value.replace("\r", "").replace("\n", "").replace("\x00", "").strip()


def sanitize_filename(file_name: Optional[str], default: str = "video.mp4") -> str:
    """Validates and sanitizes an upload filename against CRLF, quotes, and path traversal."""
    if file_name is None:
        return default
    raw = reject_crlf(str(file_name), "file_name").strip()
    if not raw:
        return default
    # Strip both POSIX and Windows directory prefixes
    base = os.path.basename(raw.replace("\\", "/")).strip()
    base = base.replace('"', "").replace("'", "").replace(";", "")
    if not base or base in (".", ".."):
        return default
    return base


def validate_fb_identifier(value: Any, field_name: str = "id") -> str:
    """Validates a Facebook object/page/video/session identifier before URL path interpolation."""
    if value is None or isinstance(value, bool):
        raise ValueError(f"Missing or invalid {field_name}")
    clean = reject_crlf(str(value), field_name).strip()
    if not clean or ".." in clean or not _FB_ID_RE.match(clean):
        raise ValueError(f"Invalid {field_name}: must contain only safe identifier characters")
    return clean


def parse_bool(
    value: Any,
    default: Optional[bool] = None,
    *,
    strict: bool = False,
) -> Optional[bool]:
    """Safely coerces boolean inputs so string 'false'/'0' is never treated as True."""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and not strict and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("true", "1", "yes", "on") and (not strict or norm == "true"):
            return True
        if norm in ("false", "0", "no", "off") and (not strict or norm == "false"):
            return False
        if norm == "" and not strict:
            return default if default is not None else False
    if strict:
        raise ValueError(f"Invalid boolean value: {value!r}")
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


def parse_schedule_time(value: Any, *, now_ts: Optional[int] = None) -> Optional[int]:
    """Validates an optional Unix epoch schedule timestamp, rejecting non-numeric or past values."""
    if value is None:
        return None
    if isinstance(value, str) and not value.strip():
        return None
    ts = parse_strict_int(value, "scheduled_publish_time")
    current_ts = int(time.time()) if now_ts is None else int(now_ts)
    if ts <= current_ts:
        raise ValueError("scheduled_publish_time must be in the future")
    if ts > _MAX_EPOCH_SECONDS:
        raise ValueError("scheduled_publish_time must be Unix epoch seconds (not milliseconds)")
    return ts


def parse_ip_literal(host: str) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    """Parses standard IPv4/IPv6 as well as hex, octal, shorthand, or integer IPv4 literals without DNS."""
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
    """Returns True if an IPv4 or IPv6 address belongs to private, loopback, link-local, CGNAT, or metadata space."""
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


def is_trusted_facebook_host(host: str) -> bool:
    """Strictly checks that hostname is facebook.com or a valid subdomain (*.facebook.com)."""
    if not isinstance(host, str) or not host:
        return False
    h = host.lower()
    if h.endswith(".") or "%" in h or parse_ip_literal(h) is not None:
        return False
    labels = h.split(".")
    if len(labels) < 2 or any(not _HOST_LABEL_RE.match(lbl) for lbl in labels):
        return False
    return h == "facebook.com" or h.endswith(".facebook.com")


def is_heavy_facebook_upload_host(url_or_host: str) -> bool:
    """Returns True when `url_or_host` targets a heavy binary media upload endpoint."""
    if not isinstance(url_or_host, str):
        return False
    raw = url_or_host.strip()
    if not raw:
        return False
    if "://" in raw:
        host = (urllib.parse.urlsplit(raw).hostname or "").lower().rstrip(".")
    else:
        host = raw.split("/", 1)[0].split(":", 1)[0].lower().rstrip(".")
    if not host:
        return False
    return any(host == d or host.endswith("." + d) for d in HEAVY_UPLOAD_FACEBOOK_HOSTS)


def validate_optional_proxy_url(raw: Any, field_name: str = "proxy_url") -> str:
    """Validates an optional HTTP/HTTPS proxy URL (empty string clears the proxy)."""
    if raw is None:
        return ""
    if not isinstance(raw, str):
        raise ValueError(f"Invalid {field_name}: expected string")
    reject_crlf(raw, field_name)
    clean = raw.strip()
    if not clean:
        return ""
    if any(ch.isspace() or ord(ch) < 0x20 for ch in clean):
        raise ValueError(f"Invalid {field_name}: whitespace or control characters are not permitted")
    parsed = urllib.parse.urlsplit(clean)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Invalid {field_name}: scheme must be http:// or https://")
    if not parsed.hostname:
        raise ValueError(f"Invalid {field_name}: missing hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid {field_name}: invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid {field_name}: port out of range")
    return clean


def mask_proxy_url(url: str) -> str:
    """Masks embedded credentials in a proxy URL before returning it to UI/status endpoints."""
    if not url or not str(url).strip():
        return "not set"
    clean = str(url).strip()
    try:
        parsed = urllib.parse.urlsplit(clean)
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port_part = f":{parsed.port}" if parsed.port else ""
        if parsed.username is not None or parsed.password is not None:
            user_masked = mask_secret(urllib.parse.unquote(parsed.username or ""), 2, 2) if parsed.username else ""
            auth = f"{user_masked}:***@" if user_masked else "***@"
            return f"{parsed.scheme}://{auth}{host}{port_part}"
        return f"{parsed.scheme}://{host}{port_part}"
    except Exception:
        return "***"


def validate_outbound_url(url: str, *, require_facebook_domain: bool = True) -> str:
    """
    Validates an outbound URL against SSRF, non-HTTPS schemes, userinfo credentials,
    CRLF/whitespace injection, localhost/private/metadata IPs, and untrusted domains.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    reject_crlf(url, "url")
    clean = url.strip()
    if not clean or any(ch.isspace() or ord(ch) < 0x20 for ch in clean):
        raise ValueError("URL contains invalid whitespace or control characters")

    parsed = urllib.parse.urlparse(clean)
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
        if require_facebook_domain:
            raise ValueError("IP literal URLs are not permitted for Facebook endpoints")

    if require_facebook_domain and not is_trusted_facebook_host(host_lower):
        raise ValueError("URL host must be facebook.com or a *.facebook.com subdomain")

    return clean


def validate_base_url(url: str) -> str:
    """Validates that base_url is a clean https://*.facebook.com origin with no query or fragment."""
    clean = validate_outbound_url(url, require_facebook_domain=True)
    parsed = urllib.parse.urlparse(clean)
    if parsed.query or parsed.fragment or parsed.params:
        raise ValueError("base_url must not contain query parameters or fragments")
    if parsed.path not in ("", "/"):
        raise ValueError("base_url must not contain a non-root path")
    host = (parsed.hostname or "").lower()
    if parsed.port and parsed.port != 443:
        return f"https://{host}:{parsed.port}"
    return f"https://{host}"


@dataclass(frozen=True)
class FacebookCredentials:
    """Immutable value object holding Meta Business Suite session credentials."""
    user_id: str = ""
    actor_id: str = ""
    target_id: str = ""
    business_id: str = ""
    fb_dtsg: str = ""
    jazoest: str = ""
    lsd: str = ""
    cookie: str = ""
    user_agent: str = ""
    base_url: str = "https://business.facebook.com"
    enabled: bool = True
    auto_translate: bool = True

    @property
    def is_configured(self) -> bool:
        """Determines if minimum credentials for API dispatch are present."""
        return bool(self.fb_dtsg or self.cookie or self.user_id)


@dataclass
class VideoUploadSession:
    """Represents an active video chunked upload session to Meta rupload."""
    waterfall_id: str
    video_id: str = ""
    upload_session_id: str = ""
    start_offset: int = 0
    end_offset: int = 0
    file_size: int = 0
    file_name: str = "video.mp4"
    mime_type: str = "video/mp4"
    skip_upload: bool = False

    @property
    def is_complete(self) -> bool:
        return self.file_size > 0 and self.end_offset >= self.file_size


@dataclass(frozen=True)
class PublishSpec:
    """Specification for publishing a Video, Reel, or Story to Facebook."""
    target_id: str
    video_id: str
    title: str = ""
    description: str = ""
    publish_type: str = "REEL"  # REEL, STORY, or FEED
    client_mutation_id: str = ""
    scheduled_publish_time: Optional[int] = None
    enable_auto_translate: bool = True
    translated_languages: Optional[List[str]] = None


DEFAULT_TRANSLATED_LANGUAGES: List[str] = [
    "en_US", "vi_VN", "hi_IN", "ar_AR", "pt_BR",
    "es_LA", "fr_FR", "bn_IN", "id_ID", "th_TH",
    "te_IN", "ta_IN", "mr_IN", "kn_IN",
]


def build_translated_audio_metadata(
    enabled: Any = True,
    languages: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Constructs translatedAudioMetadata list for Meta Business Suite video composer."""
    is_enabled = bool(parse_bool(enabled, default=True))
    if languages is None:
        langs = list(DEFAULT_TRANSLATED_LANGUAGES)
    else:
        if not isinstance(languages, list):
            raise ValueError("translated_languages must be a list of language codes")
        langs = []
        for item in languages:
            if not isinstance(item, str) or not _LANG_CODE_RE.match(item.strip()):
                raise ValueError(f"Invalid language code in translated_languages: {item!r}")
            langs.append(item.strip())

    return [
        {
            "audio_handle": "",
            "enabled": is_enabled,
            "is_lipsync_enabled": False,
            "lang_code": code,
            "require_review": False,
            "source_lang_code": "",
        }
        for code in langs
    ]


def derive_jazoest(fb_dtsg: str) -> str:
    """
    Computes Meta's jazoest checksum for a given fb_dtsg token.
    Algorithm: '2' + sum of ASCII ordinals of each char in fb_dtsg.
    """
    if not fb_dtsg:
        return ""
    total = sum(ord(c) for c in fb_dtsg)
    return f"2{total}"


def mask_secret(val: Optional[str], show_start: int = 4, show_end: int = 4) -> str:
    """Safely masks sensitive tokens for presentation in UI and logs."""
    if not val:
        return "not set"
    clean = str(val).strip()
    if len(clean) <= (show_start + show_end):
        return "***"
    return f"{clean[:show_start]}...{clean[-show_end:]}"


def _cookie_has_auth_pair(cookie_str: str) -> bool:
    names = {
        part.strip().split("=", 1)[0].strip()
        for part in cookie_str.split(";")
        if "=" in part
    }
    return "c_user" in names and "xs" in names


def _extract_c_user_from_cookie(cookie_str: str) -> str:
    for part in cookie_str.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip() == "c_user" and v.strip():
                return _strip_control_chars(v)
    return ""


def _decode_fb_dtsg(raw_dtsg: str) -> str:
    clean = _strip_control_chars(raw_dtsg)
    if _PERCENT_ENC_RE.search(clean):
        clean = _strip_control_chars(urllib.parse.unquote(clean))
    return clean


def extract_facebook_config_from_har(raw_har: Any) -> Dict[str, Any]:
    """
    Extracts Meta Business Suite configuration and credentials from a HAR capture.
    Handles raw JSON string, UTF-8 bytes (with or without BOM), or parsed dictionary.
    """
    if isinstance(raw_har, (bytes, bytearray)):
        raw_har = bytes(raw_har).decode("utf-8-sig", errors="replace")
    if isinstance(raw_har, str):
        cleaned_str = raw_har.lstrip("\ufeff")
        try:
            data = json.loads(cleaned_str)
        except Exception as exc:
            raise ValueError(f"Invalid JSON payload: {exc}") from exc
    elif isinstance(raw_har, dict):
        data = raw_har
    else:
        raise ValueError("Unsupported HAR payload type")

    if not isinstance(data, dict):
        raise ValueError("HAR payload must be a JSON object")

    log_obj = data.get("log")
    raw_entries: Any = log_obj.get("entries") if isinstance(log_obj, dict) else None
    if not isinstance(raw_entries, list):
        raw_entries = data.get("entries") if isinstance(data.get("entries"), list) else []

    config: Dict[str, Any] = {
        "user_id": "",
        "actor_id": "",
        "target_id": "",
        "business_id": "",
        "fb_dtsg": "",
        "jazoest": "",
        "lsd": "",
        "cookie": "",
        "user_agent": "",
    }

    for entry in raw_entries:
        if not isinstance(entry, dict):
            continue
        if (
            all(
                config[k]
                for k in (
                    "user_id", "actor_id", "target_id", "business_id",
                    "fb_dtsg", "jazoest", "lsd", "cookie", "user_agent",
                )
            )
            and _cookie_has_auth_pair(config["cookie"])
        ):
            break

        req = entry.get("request")
        if not isinstance(req, dict):
            continue
        url = req.get("url")
        if not isinstance(url, str) or not url.strip():
            continue
        try:
            parsed_url = urllib.parse.urlparse(url.strip())
        except ValueError:
            continue

        if parsed_url.scheme.lower() != "https":
            continue
        if parsed_url.username is not None or parsed_url.password is not None or "@" in (parsed_url.netloc or ""):
            continue
        hostname = (parsed_url.hostname or "").lower()
        if not is_trusted_facebook_host(hostname):
            continue

        # 1. Extract from Request Headers (coalescing split HTTP/2 cookie headers)
        raw_headers = req.get("headers")
        header_items: List[Dict[str, Any]] = []
        if isinstance(raw_headers, list):
            header_items = [h for h in raw_headers if isinstance(h, dict)]
        elif isinstance(raw_headers, dict):
            header_items = [{"name": k, "value": v} for k, v in raw_headers.items()]

        cookie_parts: List[str] = []
        for h in header_items:
            name = str(h.get("name") or "").strip().lower()
            raw_val = h.get("value")
            if raw_val is None:
                continue
            val = _strip_control_chars(str(raw_val))
            if not val:
                continue
            if name == "cookie":
                cookie_parts.append(val.rstrip(";"))
            elif name == "user-agent" and not config["user_agent"]:
                config["user_agent"] = val
            elif name == "x-fb-lsd" and not config["lsd"]:
                config["lsd"] = val

        # Fallback/supplement from HAR request.cookies array
        req_cookies = req.get("cookies")
        if not cookie_parts and isinstance(req_cookies, list):
            for c_item in req_cookies:
                if isinstance(c_item, dict):
                    c_name = _strip_control_chars(str(c_item.get("name") or ""))
                    c_val = _strip_control_chars(str(c_item.get("value") or ""))
                    if c_name and "=" not in c_name and ";" not in c_name:
                        cookie_parts.append(f"{c_name}={c_val}")

        if cookie_parts:
            merged_cookie = "; ".join(cookie_parts)
            if not config["cookie"] or (
                not _cookie_has_auth_pair(config["cookie"]) and _cookie_has_auth_pair(merged_cookie)
            ):
                config["cookie"] = merged_cookie

        # 2. Extract from URL Query Parameters
        if parsed_url.query:
            q = urllib.parse.parse_qs(parsed_url.query)
            _extract_keys_from_dict(q, config)

        # 3. Extract from Form-encoded, Params array, Multipart, or JSON POST Data
        post_data = req.get("postData")
        if isinstance(post_data, dict):
            params_list = post_data.get("params")
            if isinstance(params_list, list):
                params_dict: Dict[str, Any] = {}
                for p_item in params_list:
                    if isinstance(p_item, dict) and p_item.get("name") is not None and p_item.get("value") is not None:
                        p_name = str(p_item["name"])
                        if p_name not in params_dict:
                            params_dict[p_name] = urllib.parse.unquote_plus(str(p_item["value"]))
                if params_dict:
                    _extract_keys_from_dict(params_dict, config)

            text = post_data.get("text")
            if isinstance(text, str) and text.strip():
                stripped_text = text.lstrip()
                if stripped_text.startswith("{"):
                    try:
                        obj = json.loads(stripped_text)
                        if isinstance(obj, dict):
                            _extract_keys_from_dict(obj, config)
                            if isinstance(obj.get("variables"), dict):
                                _extract_keys_from_dict(obj["variables"], config)
                    except Exception:
                        pass
                elif "Content-Disposition:" in text:
                    mp_fields = {m.group(1): m.group(2).strip() for m in _MULTIPART_FIELD_RE.finditer(text)}
                    if mp_fields:
                        _extract_keys_from_dict(mp_fields, config)
                else:
                    try:
                        p = urllib.parse.parse_qs(text)
                        _extract_keys_from_dict(p, config)
                    except Exception:
                        pass

    if not config["user_id"] and config["cookie"]:
        c_uid = _extract_c_user_from_cookie(config["cookie"])
        if c_uid:
            config["user_id"] = c_uid

    if config["fb_dtsg"]:
        expected_jazoest = derive_jazoest(config["fb_dtsg"])
        if not config["jazoest"] or config["jazoest"] != expected_jazoest:
            config["jazoest"] = expected_jazoest

    return config


def _extract_keys_from_dict(source: Dict[str, Any], target: Dict[str, Any]) -> None:
    """Helper to populate target credentials from parsed dictionary."""
    def get_val(key: str) -> Optional[str]:
        val = source.get(key)
        if isinstance(val, list) and val:
            first = val[0]
            if isinstance(first, (str, int)) and not isinstance(first, bool):
                return _strip_control_chars(str(first))
            return None
        if isinstance(val, (str, int)) and not isinstance(val, bool):
            return _strip_control_chars(str(val))
        return None

    user = get_val("__user") or get_val("c_user")
    if user and not target["user_id"]:
        target["user_id"] = user

    actor = get_val("av") or get_val("actor_id")
    if actor and not target["actor_id"]:
        target["actor_id"] = actor

    target_id = get_val("target_id")
    if target_id and not target["target_id"]:
        target["target_id"] = target_id

    bid = get_val("__bid") or get_val("business_id")
    if bid and not target["business_id"]:
        target["business_id"] = bid

    dtsg = get_val("fb_dtsg") or get_val("fb_dtsg_ag")
    if dtsg and not target["fb_dtsg"]:
        decoded_dtsg = _decode_fb_dtsg(dtsg)
        if decoded_dtsg:
            target["fb_dtsg"] = decoded_dtsg

    jaz = get_val("jazoest")
    if jaz and not target["jazoest"]:
        target["jazoest"] = jaz

    lsd = get_val("lsd")
    if lsd and not target["lsd"]:
        target["lsd"] = lsd


def build_rupload_headers(
    session: VideoUploadSession,
    chunk_length: int,
    offset: int,
    user_agent: Optional[str] = None,
) -> Dict[str, str]:
    """Constructs compliant HTTP headers for Meta rupload video chunk uploads with CRLF defense."""
    if chunk_length < 0 or offset < 0:
        raise ValueError("chunk_length and offset must be non-negative")

    safe_name = sanitize_filename(session.file_name)
    try:
        safe_name.encode("ascii")
        header_entity_name = safe_name
    except UnicodeEncodeError:
        header_entity_name = urllib.parse.quote(safe_name)

    mime_type = reject_crlf(session.mime_type or "video/mp4", "mime_type").strip() or "video/mp4"
    waterfall_id = reject_crlf(session.waterfall_id or "", "waterfall_id").strip()

    headers = {
        "Offset": str(offset),
        "X-Entity-Length": str(session.file_size),
        "X-Entity-Name": header_entity_name,
        "X-Entity-Type": mime_type,
        "Content-Length": str(chunk_length),
        "Content-Type": "application/octet-stream",
        "composer_session_id": waterfall_id,
        "start_offset": str(offset),
        "end_offset": str(offset + chunk_length),
    }
    if session.upload_session_id:
        headers["id"] = reject_crlf(session.upload_session_id, "upload_session_id").strip()
    if session.video_id:
        headers["product_media_id"] = reject_crlf(session.video_id, "video_id").strip()
    if user_agent:
        headers["User-Agent"] = reject_crlf(user_agent, "user_agent").strip()
    return headers
