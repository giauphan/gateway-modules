"""
Application services and Meta Business Suite HTTP client orchestration.
Clean Architecture Layer: Application Services & Transport Adapters.
"""

import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading
from typing import Any, Dict, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from .domain import (
    derive_jazoest,
    is_trusted_facebook_host,
    mask_secret,
    parse_bool,
    parse_schedule_time,
    reject_crlf,
    validate_base_url,
    validate_fb_identifier,
    validate_outbound_url,
)


CONFIG_FILE_NAME = "config.json"
_RUNTIME_CONFIG_LOCK = threading.RLock()
_RUNTIME_CONFIG_CACHE: Optional[Dict[str, Any]] = None
_RUNTIME_CONFIG_META: Optional[Tuple[str, Optional[int]]] = None
_ORIG_URLOPEN = urllib.request.urlopen

_SENSITIVE_REDIRECT_HEADERS = frozenset({
    "cookie",
    "authorization",
    "proxy-authorization",
    "x-fb-lsd",
})


class SafeFacebookRedirectHandler(urllib.request.HTTPRedirectHandler):
    """
    SSRF-hardened redirect handler for urllib.request.
    Blocks redirects to non-HTTPS URLs, private/loopback/link-local/CGNAT/metadata IPs,
    userinfo URLs, and untrusted non-Facebook hosts, and strips sensitive session headers
    across cross-host redirects.
    """

    max_repeats = 4
    max_redirections = 5

    def __init__(self, *, allow_untrusted_hosts: bool = False):
        super().__init__()
        self.allow_untrusted_hosts = allow_untrusted_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_url = urllib.parse.urljoin(req.full_url, newurl)
        try:
            validate_outbound_url(resolved_url, require_facebook_domain=False)
        except ValueError as exc:
            raise urllib.error.URLError(f"Blocked unsafe redirect target: {exc}") from exc

        orig_host = (urllib.parse.urlparse(req.full_url).hostname or "").lower()
        target_host = (urllib.parse.urlparse(resolved_url).hostname or "").lower()
        trusted_target = is_trusted_facebook_host(target_host)

        if not trusted_target and not self.allow_untrusted_hosts:
            raise urllib.error.URLError(f"Blocked untrusted cross-domain redirect to '{target_host}'")

        new_req = super().redirect_request(req, fp, code, msg, headers, resolved_url)
        if new_req is None:
            return None

        if target_host != orig_host or not trusted_target:
            for hdr_dict in (new_req.headers, new_req.unredirected_hdrs):
                for key in list(hdr_dict.keys()):
                    if key.lower() in _SENSITIVE_REDIRECT_HEADERS:
                        del hdr_dict[key]

        return new_req


def build_safe_opener(*, allow_untrusted_hosts: bool = False) -> urllib.request.OpenerDirector:
    """Constructs a urllib OpenerDirector protected by SafeFacebookRedirectHandler."""
    return urllib.request.build_opener(
        SafeFacebookRedirectHandler(allow_untrusted_hosts=allow_untrusted_hosts)
    )


_SAFE_OPENER = build_safe_opener()


def _validate_request_security(req: urllib.request.Request) -> None:
    """Enforces outbound SSRF URL validation and strict CRLF header validation before dispatch."""
    validate_outbound_url(req.full_url, require_facebook_domain=True)
    for key, val in req.header_items():
        reject_crlf(key, "header_name")
        if not key.strip() or ":" in key or any(ch.isspace() for ch in key):
            raise ValueError(f"Invalid HTTP header name: {key!r}")
        reject_crlf(val, f"header '{key}'")


def _safe_urlopen(req_or_url: Any, timeout: int = 30):
    """Validates request URL/headers and executes via SSRF-hardened redirect opener."""
    req = (
        req_or_url
        if isinstance(req_or_url, urllib.request.Request)
        else urllib.request.Request(str(req_or_url))
    )
    _validate_request_security(req)
    # Preserve compatibility when unit tests patch urllib.request.urlopen
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    return _SAFE_OPENER.open(req, timeout=timeout)


def get_config_path() -> Path:
    """Resolves config.json path within module directory."""
    module_dir = Path(__file__).resolve().parent.parent
    return module_dir / CONFIG_FILE_NAME


def _stat_mtime_ns(path: Path) -> Optional[int]:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


def load_module_config() -> Dict[str, Any]:
    """Loads module configuration from config.json with safe fallbacks and mtime invalidation."""
    global _RUNTIME_CONFIG_CACHE, _RUNTIME_CONFIG_META
    with _RUNTIME_CONFIG_LOCK:
        path = get_config_path()
        current_mtime = _stat_mtime_ns(path)
        current_meta = (str(path), current_mtime)

        if _RUNTIME_CONFIG_CACHE is not None and _RUNTIME_CONFIG_META == current_meta:
            return dict(_RUNTIME_CONFIG_CACHE)

        default_cfg: Dict[str, Any] = {
            "base_url": "https://business.facebook.com",
            "enabled": True,
            "user_id": "",
            "actor_id": "",
            "target_id": "",
            "business_id": "",
            "fb_dtsg": "",
            "jazoest": "",
            "lsd": "",
            "cookie": "",
            "access_token": "",
            "auto_translate": True,
            "user_agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            ),
        }

        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    for k in default_cfg:
                        if k not in data or data[k] is None:
                            continue
                        if k in ("enabled", "auto_translate"):
                            try:
                                default_cfg[k] = bool(parse_bool(data[k], default=default_cfg[k]))
                            except ValueError:
                                pass
                        elif k == "base_url":
                            if isinstance(data[k], str):
                                try:
                                    default_cfg["base_url"] = validate_base_url(data[k])
                                except ValueError:
                                    pass
                        elif isinstance(data[k], str):
                            try:
                                default_cfg[k] = reject_crlf(data[k], k).strip()
                            except ValueError:
                                pass
            except Exception:
                pass

        if not default_cfg.get("access_token"):
            env_tok = (
                os.environ.get("TOKEN_FACEBOOK")
                or os.environ.get("FB_ACCESS_TOKEN")
                or os.environ.get("FACEBOOK_ACCESS_TOKEN")
            )
            if env_tok:
                try:
                    default_cfg["access_token"] = reject_crlf(env_tok, "access_token").strip()
                except ValueError:
                    pass

        _RUNTIME_CONFIG_CACHE = dict(default_cfg)
        _RUNTIME_CONFIG_META = (str(path), _stat_mtime_ns(path))
        return dict(default_cfg)


def _validate_base_url(url: str) -> str:
    """Validates that base_url is an https URL pointing to facebook.com or a subdomain."""
    return validate_base_url(url)


def save_module_config(updates: Dict[str, Any]) -> Dict[str, Any]:
    """Atomically persists module configuration to config.json with strict 0o600 permissions."""
    global _RUNTIME_CONFIG_CACHE, _RUNTIME_CONFIG_META
    if not isinstance(updates, dict):
        raise ValueError("Configuration payload must be a JSON object")

    with _RUNTIME_CONFIG_LOCK:
        current = load_module_config()
        allowed_keys = {
            "base_url", "enabled", "user_id", "actor_id", "target_id",
            "business_id", "fb_dtsg", "jazoest", "lsd", "cookie", "access_token",
            "user_agent", "auto_translate", "c_user", "xs",
        }
        id_keys = {"user_id", "actor_id", "target_id", "business_id", "c_user"}

        for k, v in updates.items():
            if k not in allowed_keys or v is None:
                continue
            if k in ("enabled", "auto_translate"):
                current[k] = bool(parse_bool(v, strict=True))
            elif isinstance(v, str):
                reject_crlf(v, k)
                v_clean = v.strip()
                if not v_clean:
                    continue
                if k == "base_url":
                    current["base_url"] = validate_base_url(v_clean)
                elif k in id_keys:
                    valid_id = validate_fb_identifier(v_clean, k)
                    if k == "c_user":
                        if not updates.get("user_id"):
                            current["user_id"] = valid_id
                    else:
                        current[k] = valid_id
                elif k == "xs":
                    if ";" in v_clean:
                        raise ValueError("Invalid 'xs': semicolons are not permitted")
                    if not updates.get("cookie"):
                        uid = current.get("user_id")
                        current["cookie"] = f"c_user={uid}; xs={v_clean};" if uid else f"xs={v_clean};"
                else:
                    current[k] = v_clean
            else:
                raise ValueError(f"Invalid type for '{k}': expected string")

        dtsg_changed = isinstance(updates.get("fb_dtsg"), str) and updates["fb_dtsg"].strip()
        jazoest_supplied = isinstance(updates.get("jazoest"), str) and updates["jazoest"].strip()
        if current.get("fb_dtsg") and (not current.get("jazoest") or (dtsg_changed and not jazoest_supplied)):
            current["jazoest"] = derive_jazoest(current["fb_dtsg"])

        path = get_config_path()
        fd = -1
        tmp_name = ""
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=str(path.parent))
            try:
                os.fchmod(fd, 0o600)
            except AttributeError:
                os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = -1
                json.dump(current, f, indent=2)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
            tmp_name = ""
        except OSError as exc:
            sys.stderr.write(f"facebook-suite: config not persisted to disk: {exc}\n")
            raise RuntimeError(f"Failed to persist config to disk: {exc}") from exc
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_name:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

        _RUNTIME_CONFIG_CACHE = dict(current)
        _RUNTIME_CONFIG_META = (str(path), _stat_mtime_ns(path))
        return dict(current)


def build_masked_config_view(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Produces sanitized dictionary safe for public UI and status endpoints."""
    user_id = cfg.get("user_id") or ""
    actor_id = cfg.get("actor_id") or ""
    target_id = cfg.get("target_id") or ""
    business_id = cfg.get("business_id") or ""
    fb_dtsg = cfg.get("fb_dtsg") or ""
    cookie = cfg.get("cookie") or ""
    access_token = cfg.get("access_token") or ""

    configured = bool(fb_dtsg or cookie or user_id or access_token)
    try:
        enabled = bool(parse_bool(cfg.get("enabled"), default=True))
    except ValueError:
        enabled = True
    try:
        auto_translate = bool(parse_bool(cfg.get("auto_translate"), default=True))
    except ValueError:
        auto_translate = True

    return {
        "base_url": cfg.get("base_url") or "https://business.facebook.com",
        "enabled": enabled,
        "auto_translate": auto_translate,
        "configured": configured,
        "user_id": mask_secret(user_id, 4, 3) if user_id else "not set",
        "actor_id": mask_secret(actor_id, 4, 3) if actor_id else "not set",
        "target_id": mask_secret(target_id, 4, 3) if target_id else "not set",
        "business_id": mask_secret(business_id, 4, 3) if business_id else "not set",
        "masked_fb_dtsg": mask_secret(fb_dtsg, 6, 6) if fb_dtsg else "not set",
        "masked_cookie": mask_secret(cookie, 6, 6) if cookie else "not set",
        "masked_access_token": mask_secret(access_token, 6, 4) if access_token else "not set",
        "has_access_token": bool(access_token),
        "has_lsd": bool(cfg.get("lsd")),
        "has_jazoest": bool(cfg.get("jazoest")),
        "user_agent": cfg.get("user_agent", ""),
    }


def _format_cookie_header(cfg: Dict[str, Any]) -> str:
    raw_cookie = cfg.get("cookie")
    cookie_val = reject_crlf(raw_cookie, "cookie").strip() if raw_cookie is not None else ""

    raw_c_user = cfg.get("c_user") if cfg.get("c_user") is not None else cfg.get("user_id")
    uid = ""
    if raw_c_user is not None and str(raw_c_user) != "":
        uid = reject_crlf(str(raw_c_user), "c_user").strip()
        if ";" in uid or "=" in uid:
            raise ValueError("Invalid c_user/user_id: cookie delimiters are not permitted")

    raw_xs = cfg.get("xs")
    xs_val = ""
    if raw_xs is not None and str(raw_xs) != "":
        xs_val = reject_crlf(str(raw_xs), "xs").strip()
        if ";" in xs_val:
            raise ValueError("Invalid xs: semicolons are not permitted")

    if not cookie_val:
        if uid and xs_val:
            return f"c_user={uid}; xs={xs_val};"
        if xs_val:
            return f"xs={xs_val};"
        return ""

    # Raw xs token passed in 'cookie' field without key=value structure
    if "=" not in cookie_val and ";" not in cookie_val:
        return f"c_user={uid}; xs={cookie_val};" if uid else f"xs={cookie_val};"

    cookie_names = {
        part.strip().split("=", 1)[0].strip()
        for part in cookie_val.split(";")
        if "=" in part
    }
    formatted = cookie_val
    if "c_user" not in cookie_names and uid:
        formatted = f"c_user={uid}; {formatted}"
    if "xs" not in cookie_names and xs_val:
        formatted = f"{formatted.rstrip(';')}; xs={xs_val};"
    return formatted


def build_authenticated_headers(
    cfg: Dict[str, Any],
    extra_headers: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Constructs authenticated HTTP headers for Meta Business Suite with CRLF injection protection."""
    for secret_field in ("fb_dtsg", "access_token", "jazoest"):
        if cfg.get(secret_field) is not None:
            reject_crlf(str(cfg[secret_field]), secret_field)

    raw_ua = cfg.get("user_agent")
    ua = (
        reject_crlf(str(raw_ua), "user_agent").strip()
        if raw_ua
        else "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    )

    headers: Dict[str, str] = {
        "User-Agent": ua,
        "Accept": "*/*",
        "Origin": "https://business.facebook.com",
        "Referer": "https://business.facebook.com/",
        "Sec-Fetch-Site": "same-site",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
    }

    cookie_hdr = _format_cookie_header(cfg)
    if cookie_hdr:
        headers["Cookie"] = cookie_hdr

    if cfg.get("lsd") is not None and str(cfg.get("lsd")) != "":
        lsd_clean = reject_crlf(str(cfg["lsd"]), "lsd").strip()
        if lsd_clean:
            headers["x-fb-lsd"] = lsd_clean

    if extra_headers:
        for hk, hv in extra_headers.items():
            key_str = reject_crlf(str(hk), "header_name").strip()
            if not key_str or ":" in key_str or any(ch.isspace() for ch in key_str):
                raise ValueError(f"Invalid custom header name: {hk!r}")
            val_str = reject_crlf(str(hv), f"header '{key_str}'")
            headers[key_str] = val_str

    return headers


class FileConfigStorage:
    """Concrete implementation of ConfigStoragePort."""

    def load_config(self) -> Dict[str, Any]:
        return load_module_config()

    def save_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        return save_module_config(updates)


class StandardFacebookTransport:
    """Concrete implementation of FacebookTransportPort using SSRF-hardened urllib."""

    def post_form(
        self,
        url: str,
        form_data: Dict[str, Any],
        headers: Dict[str, str],
        timeout: int = 30,
    ) -> Dict[str, Any]:
        try:
            validate_outbound_url(url, require_facebook_domain=True)
            encoded = urllib.parse.urlencode(form_data).encode("utf-8")
            req = urllib.request.Request(url, data=encoded, headers=headers, method="POST")
            with _safe_urlopen(req, timeout=timeout) as resp:
                raw_text = resp.read().decode("utf-8", errors="replace")
                stripped = raw_text.lstrip()
                if stripped.startswith("for (;;);"):
                    stripped = stripped[9:].lstrip()
                lower_head = stripped[:300].lower()
                if lower_head.startswith("<!doctype") or "<html" in lower_head:
                    return {
                        "error": {
                            "code": 401,
                            "message": "Meta Business Suite session cookie expired or redirected to login.",
                            "details": raw_text[:300],
                        }
                    }
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    if "login" in lower_head:
                        return {
                            "error": {
                                "code": 401,
                                "message": "Meta Business Suite session cookie expired or redirected to login.",
                                "details": raw_text[:300],
                            }
                        }
                    return {
                        "error": {
                            "code": 502,
                            "message": "Invalid non-JSON response from Meta upstream.",
                            "details": raw_text[:300],
                        }
                    }
                if isinstance(parsed, dict):
                    if parsed.get("error") in (1357001, 1357004):
                        return {
                            "error": {
                                "code": 401,
                                "message": "Meta Business Suite session cookie expired or CSRF token invalid.",
                                "details": parsed,
                            }
                        }
                    return parsed
                return {"data": parsed}
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            return {
                "error": {
                    "code": exc.code,
                    "message": f"HTTP {exc.code}: {exc.reason}",
                    "details": body[:500],
                }
            }
        except ValueError as exc:
            return {"error": {"code": 400, "message": str(exc)}}
        except Exception as exc:
            return {"error": {"code": 500, "message": str(exc)}}

    def post_binary(
        self,
        url: str,
        data: bytes,
        headers: Dict[str, str],
        timeout: int = 60,
    ) -> Dict[str, Any]:
        try:
            validate_outbound_url(url, require_facebook_domain=True)
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with _safe_urlopen(req, timeout=timeout) as resp:
                http_status = getattr(resp, "status", 200)
                raw_body = resp.read().decode("utf-8", errors="replace").strip()
                if not (200 <= http_status <= 299):
                    return {
                        "error": {
                            "code": http_status,
                            "message": f"Unexpected HTTP {http_status} from rupload endpoint",
                            "details": raw_body[:400],
                        }
                    }
                if raw_body.startswith("for (;;);"):
                    raw_body = raw_body[9:].strip()
                if not raw_body.startswith("{"):
                    return {
                        "error": {
                            "code": 502,
                            "message": "Unexpected non-JSON response from rupload endpoint",
                            "details": raw_body[:400],
                        }
                    }
                try:
                    parsed = json.loads(raw_body)
                except json.JSONDecodeError:
                    return {
                        "error": {
                            "code": 502,
                            "message": "Invalid JSON response from rupload endpoint",
                            "details": raw_body[:400],
                        }
                    }
                if not isinstance(parsed, dict):
                    return {
                        "error": {
                            "code": 502,
                            "message": "Malformed rupload response payload",
                            "details": raw_body[:400],
                        }
                    }
                if "error" in parsed:
                    return {
                        "error": parsed["error"]
                        if isinstance(parsed["error"], dict)
                        else {"code": 502, "message": str(parsed["error"])}
                    }
                if (
                    not any(k in parsed for k in ("h", "start_offset", "offset", "media_id", "debug_info"))
                    and parsed.get("success") is not True
                ):
                    return {
                        "error": {
                            "code": 502,
                            "message": "Missing rupload status fields in response",
                            "details": raw_body[:400],
                        }
                    }
                result: Dict[str, Any] = {"status": 200, "bytes_written": len(data)}
                result.update(parsed)
                return result
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            return {
                "error": {
                    "code": exc.code,
                    "message": str(exc),
                    "details": body[:400],
                }
            }
        except ValueError as exc:
            return {"error": {"code": 400, "message": str(exc)}}
        except Exception as exc:
            return {"error": {"code": 500, "message": str(exc)}}


def execute_graphql(
    cfg: Dict[str, Any],
    friendly_name: str,
    doc_id: str,
    variables: Dict[str, Any],
    extra_form: Optional[Dict[str, Any]] = None,
    transport: Optional[StandardFacebookTransport] = None,
) -> Dict[str, Any]:
    """Executes a POST request against <base_url>/api/graphql/."""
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
    transport: Optional[StandardFacebookTransport] = None,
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
    except ValueError:
        return None

    req = urllib.request.Request(page_url, headers=headers)
    try:
        with _safe_urlopen(req, timeout=15) as resp:
            html = resp.read().decode("utf-8", errors="replace")
    except Exception:
        return None

    graph_base = validate_base_url(cfg.get("graph_base_url") or "https://graph.facebook.com")
    candidates = sorted(set(re.findall(r"EAA[A-Za-z0-9]+", html)), key=len, reverse=True)
    for token in candidates[:5]:
        if len(token) > 50:
            me_url = f"{graph_base}/v21.0/me?{urllib.parse.urlencode({'access_token': token})}"
            try:
                me_req = urllib.request.Request(me_url, headers={"Accept": "application/json"})
                with _safe_urlopen(me_req, timeout=5) as r:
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
    """Publishes a status message directly to Facebook Page Feed via Graph API."""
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

    feed_url = f"{graph_base}/v21.0/{tid}/feed"
    params = {"message": str(message), "access_token": clean_token}
    if sched_ts is not None:
        params["published"] = "false"
        params["scheduled_publish_time"] = str(sched_ts)
    payload = urllib.parse.urlencode(params).encode("utf-8")
    req = urllib.request.Request(feed_url, data=payload, method="POST")
    try:
        with _safe_urlopen(req, timeout=15) as r:
            parsed = json.loads(r.read().decode("utf-8", errors="replace"))
            return parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {"error": {"code": exc.code, "message": str(exc), "details": body}}
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}
    except Exception as exc:
        return {"error": {"code": 500, "message": str(exc)}}


def delete_object(
    cfg: Dict[str, Any],
    object_id: str,
    page_token: Optional[str] = None,
    transport: Optional[Any] = None,
) -> Dict[str, Any]:
    """Deletes a post or video from Facebook via Graph API."""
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

    del_url = f"{graph_base}/v21.0/{clean_oid}?{urllib.parse.urlencode({'access_token': clean_token})}"
    req = urllib.request.Request(del_url, method="DELETE")
    try:
        with _safe_urlopen(req, timeout=15) as r:
            parsed = json.loads(r.read().decode("utf-8", errors="replace"))
            return parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return {"error": {"code": exc.code, "message": str(exc), "details": body}}
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}
    except Exception as exc:
        return {"error": {"code": 500, "message": str(exc)}}
