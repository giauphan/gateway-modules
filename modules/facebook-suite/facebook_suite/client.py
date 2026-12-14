"""
Application services and Meta Business Suite HTTP client orchestration.
Clean Architecture Layer: Application Services & Transport Adapters.
"""

import base64
import http.client
import io
import json
import os
from pathlib import Path
import re
import ssl
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from .domain import (
    derive_jazoest,
    is_heavy_facebook_upload_host,
    is_trusted_facebook_host,
    mask_proxy_url,
    mask_secret,
    parse_bool,
    parse_schedule_time,
    reject_crlf,
    validate_base_url,
    validate_fb_identifier,
    validate_optional_proxy_url,
    validate_outbound_url,
)

CONFIG_FILE_NAME = "config.json"
_RUNTIME_CONFIG_LOCK = threading.RLock()
_RUNTIME_CONFIG_CACHE: Optional[Dict[str, Any]] = None
_RUNTIME_CONFIG_META: Optional[Tuple[str, Optional[int]]] = None
_ORIG_URLOPEN = urllib.request.urlopen
_MAX_HTTP_ERROR_BYTES = 65536
_EAA_TOKEN_RE = re.compile(r"EAA[A-Za-z0-9_-]+")
_QUERY_TOKEN_RE = re.compile(r"(?i)(access_token=)[^&\s\"']+")
_SENSITIVE_REDIRECT_HEADERS = frozenset({"cookie", "authorization", "proxy-authorization", "x-fb-lsd"})
# rupload replies vary by endpoint; any of these proves the chunk was accepted and positioned.
_RUPLOAD_STATUS_FIELDS = (
    "h",
    "start_offset",
    "end_offset",
    "offset",
    "media_id",
    "video_id",
    "debug_info",
    "payload",
)


def redact_tokens(text: Any) -> str:
    """Redacts Facebook EAA* access tokens and access_token query values from error strings."""
    raw = _EAA_TOKEN_RE.sub("EAA[REDACTED]", str(text or ""))
    return _QUERY_TOKEN_RE.sub(r"\1[REDACTED]", raw)


def read_bounded_http_error(exc: urllib.error.HTTPError, max_bytes: int = _MAX_HTTP_ERROR_BYTES) -> str:
    """Reads at most max_bytes from an HTTPError body and redacts any embedded tokens."""
    try:
        raw = exc.read(max_bytes)
    except Exception:
        raw = b""
    decoded = bytes(raw).decode("utf-8", errors="replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    return redact_tokens(decoded)


class ConfigPersistError(RuntimeError, OSError):
    """Config persistence failure.

    Subclasses both RuntimeError (legacy contract) and OSError (callers that
    surface disk failures) so either handler keeps working.
    """


class SafeFacebookRedirectHandler(urllib.request.HTTPRedirectHandler):
    """SSRF-hardened redirect handler blocking untrusted/non-HTTPS redirects and cross-host secret leaks."""

    max_repeats = 4
    max_redirections = 5

    def __init__(self, *, allow_untrusted_hosts: bool = False):
        super().__init__()
        self.allow_untrusted_hosts = allow_untrusted_hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_url = urllib.parse.urljoin(req.full_url, str(newurl or ""))
        try:
            validate_outbound_url(
                resolved_url, require_facebook_domain=not self.allow_untrusted_hosts
            )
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
    return urllib.request.build_opener(SafeFacebookRedirectHandler(allow_untrusted_hosts=allow_untrusted_hosts))


_SAFE_OPENER = build_safe_opener()


class _PooledHttpResponse:
    """File-like HTTP response wrapper compatible with urllib responses."""

    def __init__(self, status: int, reason: str, headers: Any, body: bytes, url: str) -> None:
        self.status = status
        self.reason = reason
        self.headers = headers
        self._buf = io.BytesIO(body)
        self.url = url

    def getcode(self) -> int:
        return self.status

    def read(self, amt: Optional[int] = None) -> bytes:
        return self._buf.read() if amt is None else self._buf.read(amt)

    def close(self) -> None:
        self._buf.close()

    def __enter__(self) -> "_PooledHttpResponse":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


def resolve_effective_proxy_url(url: str, cfg: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """
    Resolves the outbound proxy URL for `url`, routing heavy binary uploads
    (`rupload.facebook.com`, `graph-video.facebook.com`) to `upload_proxy_url` or Direct
    when `bypass_proxy_for_uploads=True` (ignoring `proxy_url` and `HTTPS_PROXY` env vars).
    """
    eff_cfg = cfg if cfg is not None else load_module_config()
    if is_heavy_facebook_upload_host(url):
        upload_proxy = str(eff_cfg.get("upload_proxy_url") or "").strip()
        if upload_proxy:
            return upload_proxy
        if parse_bool(eff_cfg.get("bypass_proxy_for_uploads", True), strict=False):
            return None
        return str(eff_cfg.get("proxy_url") or "").strip() or None
    configured_proxy = str(eff_cfg.get("proxy_url") or "").strip()
    if configured_proxy:
        return configured_proxy
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host in ("127.0.0.1", "localhost", "::1"):
        return None
    env_proxy = (os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or "").strip()
    if not env_proxy:
        return None
    try:
        return validate_optional_proxy_url(env_proxy, "HTTPS_PROXY") or None
    except ValueError:
        return None


_MAX_POOL_KEYS = 32
_MAX_OK_RESPONSE_BYTES = 16 * 1024 * 1024


class _HttpsProxyTunnelConnection(http.client.HTTPSConnection):
    """HTTPSConnection that wraps the proxy leg in TLS before sending HTTP CONNECT."""

    def __init__(
        self,
        proxy_host: str,
        proxy_port: int,
        *,
        timeout: int,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(proxy_host, proxy_port, timeout=timeout, context=context)
        self._proxy_tls_context = context

    def connect(self) -> None:
        raw_sock = self._create_connection(
            (self.host, self.port), self.timeout, self.source_address
        )
        try:
            self.sock = self._proxy_tls_context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise
        if self._tunnel_host:
            self._tunnel()
            server_hostname = self._tunnel_host
        else:
            server_hostname = self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


class FacebookKeepAlivePool:
    """
    Thread-safe HTTP/1.1 Keep-Alive connection pool reusing TCP+TLS sockets across
    consecutive GraphQL calls and 1 MB rupload chunks (supports Direct and HTTP CONNECT proxies).
    """

    def __init__(
        self,
        *,
        idle_ttl_secs: float = 60.0,
        max_per_key: int = 4,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self.idle_ttl_secs = max(5.0, float(idle_ttl_secs))
        self.max_per_key = max(1, int(max_per_key))
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._lock = threading.RLock()
        self._idle: Dict[Tuple[str, str, int, str], List[Tuple[http.client.HTTPConnection, float]]] = {}
        self.connections_created: int = 0
        self.connections_reused: int = 0

    @staticmethod
    def _close_conn(conn: http.client.HTTPConnection) -> None:
        try:
            conn.close()
        except Exception:
            pass

    def _prune_expired_locked(self, now: float) -> None:
        stale_keys = []
        for k, bucket in self._idle.items():
            kept = []
            for conn, ts in bucket:
                if (now - ts) < self.idle_ttl_secs and conn.sock is not None:
                    kept.append((conn, ts))
                else:
                    self._close_conn(conn)
            if kept:
                self._idle[k] = kept
            else:
                stale_keys.append(k)
        for k in stale_keys:
            del self._idle[k]

    def _acquire(
        self,
        scheme: str,
        host: str,
        port: int,
        proxy_url: Optional[str],
        timeout: int,
    ) -> Tuple[http.client.HTTPConnection, bool]:
        key = (scheme, host, port, proxy_url or "")
        now = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now)
            bucket = self._idle.get(key)
            while bucket:
                conn, ts = bucket.pop()
                if (now - ts) < self.idle_ttl_secs and conn.sock is not None:
                    conn.timeout = timeout
                    try:
                        conn.sock.settimeout(timeout)
                    except OSError:
                        self._close_conn(conn)
                        continue
                    self.connections_reused += 1
                    return conn, True
                self._close_conn(conn)
        conn = self._create_connection(scheme, host, port, proxy_url, timeout)
        with self._lock:
            self.connections_created += 1
        return conn, False

    def _create_connection(
        self,
        scheme: str,
        host: str,
        port: int,
        proxy_url: Optional[str],
        timeout: int,
    ) -> http.client.HTTPConnection:
        if proxy_url:
            p = urllib.parse.urlsplit(proxy_url)
            p_host = p.hostname or ""
            p_scheme = p.scheme.lower()
            p_port = p.port or (443 if p_scheme == "https" else 80)
            tunnel_headers: Dict[str, str] = {}
            if p.username is not None or p.password is not None:
                user = urllib.parse.unquote(p.username or "")
                pwd = urllib.parse.unquote(p.password or "")
                token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
                tunnel_headers["Proxy-Authorization"] = f"Basic {token}"
            if scheme == "https":
                if p_scheme == "https":
                    conn: http.client.HTTPConnection = _HttpsProxyTunnelConnection(
                        p_host, p_port, timeout=timeout, context=self._ssl_context
                    )
                else:
                    conn = http.client.HTTPSConnection(
                        p_host, p_port, timeout=timeout, context=self._ssl_context
                    )
                conn.set_tunnel(host, port, headers=tunnel_headers or None)
                return conn
            if p_scheme == "https":
                return http.client.HTTPSConnection(
                    p_host, p_port, timeout=timeout, context=self._ssl_context
                )
            return http.client.HTTPConnection(p_host, p_port, timeout=timeout)
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout, context=self._ssl_context)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _release(
        self,
        scheme: str,
        host: str,
        port: int,
        proxy_url: Optional[str],
        conn: http.client.HTTPConnection,
        *,
        reusable: bool,
    ) -> None:
        if not reusable or conn.sock is None:
            self._close_conn(conn)
            return
        key = (scheme, host, port, proxy_url or "")
        now = time.monotonic()
        with self._lock:
            self._prune_expired_locked(now)
            if key not in self._idle and len(self._idle) >= _MAX_POOL_KEYS:
                evict_key = next(iter(self._idle))
                for old_conn, _ in self._idle.pop(evict_key, []):
                    self._close_conn(old_conn)
            bucket = self._idle.setdefault(key, [])
            if len(bucket) >= self.max_per_key:
                old_conn, _ = bucket.pop(0)
                self._close_conn(old_conn)
            bucket.append((conn, now))

    def close_all(self) -> None:
        with self._lock:
            all_buckets = list(self._idle.values())
            self._idle.clear()
        for bucket in all_buckets:
            for conn, _ in bucket:
                self._close_conn(conn)

    def open(
        self,
        req: urllib.request.Request,
        *,
        timeout: int = 30,
        cfg: Optional[Dict[str, Any]] = None,
        allow_untrusted_hosts: bool = False,
    ) -> _PooledHttpResponse:
        cur_url = req.full_url
        method = req.get_method().upper()
        body_data = req.data
        headers = {k: v for k, v in req.header_items()}
        headers.setdefault("Connection", "keep-alive")

        for _redirect_idx in range(6):
            parsed = urllib.parse.urlsplit(cur_url)
            scheme = parsed.scheme.lower()
            host = (parsed.hostname or "").lower()
            port = parsed.port or (443 if scheme == "https" else 80)
            proxy_url = resolve_effective_proxy_url(cur_url, cfg)
            target_path = parsed.path or "/"
            if parsed.query:
                target_path = f"{target_path}?{parsed.query}"
            req_target = cur_url if (proxy_url and scheme == "http") else target_path

            send_headers = dict(headers)
            if proxy_url and scheme == "http":
                p = urllib.parse.urlsplit(proxy_url)
                if p.username is not None or p.password is not None:
                    user = urllib.parse.unquote(p.username or "")
                    pwd = urllib.parse.unquote(p.password or "")
                    token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
                    send_headers["Proxy-Authorization"] = f"Basic {token}"

            raw_resp = None
            status = 0
            reason = ""
            resp_headers = None
            resp_body = b""

            is_stream = hasattr(body_data, "read")
            stream_start_pos: Optional[int] = None
            if is_stream and hasattr(body_data, "tell") and hasattr(body_data, "seek"):
                try:
                    stream_start_pos = body_data.tell()
                except Exception:
                    stream_start_pos = None

            for attempt in range(2):
                conn, was_reused = self._acquire(scheme, host, port, proxy_url, timeout)
                try:
                    conn.request(method, req_target, body=body_data, headers=send_headers)
                    raw_resp = conn.getresponse()
                    status = raw_resp.status
                    reason = raw_resp.reason
                    resp_headers = raw_resp.headers
                    max_read = _MAX_HTTP_ERROR_BYTES if status >= 400 else _MAX_OK_RESPONSE_BYTES
                    resp_body = raw_resp.read(max_read + 1)
                    truncated = len(resp_body) > max_read
                    if truncated:
                        resp_body = resp_body[:max_read]
                    conn_hdr = (resp_headers.get("Connection") or "").lower()
                    reusable = (not truncated) and (not raw_resp.will_close) and ("close" not in conn_hdr)
                    self._release(scheme, host, port, proxy_url, conn, reusable=reusable)
                    break
                except (
                    http.client.RemoteDisconnected,
                    http.client.BadStatusLine,
                    BrokenPipeError,
                    ConnectionResetError,
                    ssl.SSLEOFError,
                ):
                    self._close_conn(conn)
                    if was_reused and attempt == 0:
                        if not is_stream:
                            continue
                        if stream_start_pos is not None:
                            try:
                                body_data.seek(stream_start_pos)
                                continue
                            except Exception:
                                pass
                    raise
                except Exception:
                    self._close_conn(conn)
                    raise

            if status in (301, 302, 303, 307, 308):
                location = resp_headers.get("Location") if resp_headers is not None else None
                if not location:
                    return _PooledHttpResponse(status, reason, resp_headers, resp_body, cur_url)
                resolved_url = urllib.parse.urljoin(cur_url, str(location))
                try:
                    validate_outbound_url(
                        resolved_url, require_facebook_domain=not allow_untrusted_hosts
                    )
                except ValueError as exc:
                    raise urllib.error.URLError(f"Blocked unsafe redirect target: {exc}") from exc
                next_host = (urllib.parse.urlsplit(resolved_url).hostname or "").lower()
                if next_host != host:
                    for hk in list(headers.keys()):
                        if hk.lower() in _SENSITIVE_REDIRECT_HEADERS:
                            del headers[hk]
                if status in (301, 302, 303):
                    method = "GET"
                    body_data = None
                    for hk in list(headers.keys()):
                        if hk.lower() in ("content-length", "content-type"):
                            del headers[hk]
                cur_url = resolved_url
                continue

            if status >= 400:
                raise urllib.error.HTTPError(
                    cur_url, status, reason, resp_headers, io.BytesIO(resp_body)
                )
            return _PooledHttpResponse(status, reason, resp_headers, resp_body, cur_url)

        raise urllib.error.URLError("Too many HTTP redirects")


_KEEP_ALIVE_POOL = FacebookKeepAlivePool()


def _validate_request_security(req: urllib.request.Request) -> None:
    """Enforces outbound SSRF URL validation and strict CRLF header validation before dispatch."""
    validate_outbound_url(req.full_url, require_facebook_domain=True)
    for key, val in req.header_items():
        reject_crlf(key, "header_name")
        if not key.strip() or ":" in key or any(ch.isspace() for ch in key):
            raise ValueError(f"Invalid HTTP header name: {key!r}")
        reject_crlf(val, f"header '{key}'")


def _safe_urlopen(req_or_url: Any, timeout: int = 30, cfg: Optional[Dict[str, Any]] = None):
    """Validates request URL/headers and executes via Keep-Alive pool (preserving mock urlopen hooks)."""
    req = req_or_url if isinstance(req_or_url, urllib.request.Request) else urllib.request.Request(str(req_or_url))
    _validate_request_security(req)
    if urllib.request.urlopen is not _ORIG_URLOPEN:
        return urllib.request.urlopen(req, timeout=timeout)
    return _KEEP_ALIVE_POOL.open(req, timeout=timeout, cfg=cfg)


def get_config_path() -> Path:
    """Resolves config.json path within module directory."""
    return Path(__file__).resolve().parent.parent / CONFIG_FILE_NAME


def _stat_mtime_ns(path: Path) -> Optional[int]:
    try:
        return path.stat().st_mtime_ns
    except OSError:
        return None


def load_module_config() -> Dict[str, Any]:
    """Loads module configuration from config.json with thread-safe mtime invalidation."""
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
            "proxy_url": "",
            "upload_proxy_url": "",
            "bypass_proxy_for_uploads": True,
            "user_agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
            ),
        }

        loaded_mtime = current_mtime
        if path.is_file():
            try:
                with open(path, "r", encoding="utf-8") as f:
                    try:
                        loaded_mtime = os.fstat(f.fileno()).st_mtime_ns
                    except OSError:
                        pass
                    data = json.load(f)
                if isinstance(data, dict):
                    for k in default_cfg:
                        if k not in data or data[k] is None:
                            continue
                        if k in ("enabled", "auto_translate", "bypass_proxy_for_uploads"):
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
                        elif k in ("proxy_url", "upload_proxy_url"):
                            if isinstance(data[k], str):
                                try:
                                    default_cfg[k] = validate_optional_proxy_url(data[k], k)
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
        _RUNTIME_CONFIG_META = (str(path), loaded_mtime)
        return dict(default_cfg)


def _validate_base_url(url: str) -> str:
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
            "proxy_url", "upload_proxy_url", "bypass_proxy_for_uploads",
        }
        id_keys = {"user_id", "actor_id", "target_id", "business_id", "c_user"}

        # Process identity keys before `xs` so `c_user=<uid>; xs=...;` never uses a stale/empty user_id.
        ordered_items = sorted(
            updates.items(),
            key=lambda kv: 1 if kv[0] == "xs" else 0,
        )
        for k, v in ordered_items:
            if k not in allowed_keys or v is None:
                continue
            if k in ("enabled", "auto_translate", "bypass_proxy_for_uploads"):
                current[k] = bool(parse_bool(v, strict=True))
            elif k in ("proxy_url", "upload_proxy_url"):
                current[k] = validate_optional_proxy_url(v, k)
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
        saved_mtime: Optional[int] = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".config.", suffix=".tmp", dir=str(path.parent))
            try:
                os.fchmod(fd, 0o600)
            except AttributeError:
                os.chmod(tmp_name, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                fd = -1
                json.dump(current, f, indent=2, allow_nan=False)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
                try:
                    saved_mtime = os.fstat(f.fileno()).st_mtime_ns
                except OSError:
                    saved_mtime = None
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, path)
            tmp_name = ""
        except OSError as exc:
            raise ConfigPersistError(f"Failed to persist config to disk: {exc}") from exc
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
        _RUNTIME_CONFIG_META = (str(path), saved_mtime if saved_mtime is not None else _stat_mtime_ns(path))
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

    try:
        bypass_proxy_for_uploads = bool(parse_bool(cfg.get("bypass_proxy_for_uploads"), default=True))
    except ValueError:
        bypass_proxy_for_uploads = True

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
        "proxy_url": mask_proxy_url(cfg.get("proxy_url") or ""),
        "upload_proxy_url": mask_proxy_url(cfg.get("upload_proxy_url") or ""),
        "bypass_proxy_for_uploads": bypass_proxy_for_uploads,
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
        return f"xs={xs_val};" if xs_val else ""

    if "=" not in cookie_val and ";" not in cookie_val:
        return f"c_user={uid}; xs={cookie_val};" if uid else f"xs={cookie_val};"

    cookie_names = {part.strip().split("=", 1)[0].strip() for part in cookie_val.split(";") if "=" in part}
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
    """Constructs authenticated HTTP headers for Meta Business Suite with dynamic validated Origin/Referer."""
    for secret_field in ("fb_dtsg", "access_token", "jazoest"):
        if cfg.get(secret_field) is not None:
            reject_crlf(str(cfg[secret_field]), secret_field)

    raw_ua = cfg.get("user_agent")
    ua = reject_crlf(str(raw_ua), "user_agent").strip() if raw_ua else (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    )
    raw_base = cfg.get("base_url")
    base_origin = (
        validate_base_url(str(raw_base))
        if raw_base is not None and str(raw_base).strip()
        else "https://business.facebook.com"
    )
    headers: Dict[str, str] = {
        "User-Agent": ua,
        "Accept": "*/*",
        "Origin": base_origin,
        "Referer": f"{base_origin}/",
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
            headers[key_str] = reject_crlf(str(hv), f"header '{key_str}'")
    return headers


class FileConfigStorage:
    """Concrete implementation of ConfigStoragePort."""

    def load_config(self) -> Dict[str, Any]:
        return load_module_config()

    def save_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        return save_module_config(updates)


def _extract_response_status(resp: Any) -> int:
    raw_status = getattr(resp, "status", None)
    if raw_status is None and hasattr(resp, "getcode"):
        raw_status = resp.getcode()
    return int(raw_status) if isinstance(raw_status, int) and not isinstance(raw_status, bool) else 200


def _decode_upstream_json(resp: Any, *, require_dict: bool) -> Tuple[int, Optional[Any], Optional[Dict[str, Any]]]:
    """Validates HTTP 2xx status, strips `for (;;);`, blocks HTML login redirects, and parses JSON."""
    status_code = _extract_response_status(resp)
    raw_text = resp.read().decode("utf-8", errors="replace")
    if not (200 <= status_code < 300):
        code = status_code if 400 <= status_code < 600 else 502
        return status_code, None, {
            "error": {"code": code, "message": f"HTTP {status_code} from Meta upstream.", "details": redact_tokens(raw_text[:400])}
        }
    stripped = raw_text.lstrip()
    if stripped.startswith("for (;;);"):
        stripped = stripped[9:].lstrip()
    lower_head = stripped[:300].lower()
    if lower_head.startswith("<!doctype") or "<html" in lower_head:
        return status_code, None, {
            "error": {
                "code": 401,
                "message": "Meta Business Suite session cookie expired or redirected to login.",
                "details": redact_tokens(raw_text[:300]),
            }
        }
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        if "login" in lower_head:
            return status_code, None, {
                "error": {
                    "code": 401,
                    "message": "Meta Business Suite session cookie expired or redirected to login.",
                    "details": redact_tokens(raw_text[:300]),
                }
            }
        return status_code, None, {
            "error": {"code": 502, "message": "Invalid non-JSON response from Meta upstream.", "details": redact_tokens(raw_text[:300])}
        }
    if require_dict and not isinstance(parsed, dict):
        return status_code, None, {
            "error": {"code": 502, "message": "Invalid non-object JSON response from Meta rupload.", "details": redact_tokens(raw_text[:300])}
        }
    if isinstance(parsed, dict) and parsed.get("error") in (1357001, 1357004):
        return status_code, None, {
            "error": {
                "code": 401,
                "message": "Meta Business Suite session cookie expired or CSRF token invalid.",
                "details": parsed,
            }
        }
    return status_code, parsed, None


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
                _status, parsed, err = _decode_upstream_json(resp, require_dict=False)
                if err is not None:
                    return err
                return parsed if isinstance(parsed, dict) else {"data": parsed}
        except urllib.error.HTTPError as exc:
            body = read_bounded_http_error(exc)
            return {"error": {"code": exc.code, "message": redact_tokens(f"HTTP {exc.code}: {exc.reason}"), "details": body[:500]}}
        except ValueError as exc:
            return {"error": {"code": 400, "message": redact_tokens(exc)}}
        except Exception as exc:
            return {"error": {"code": 500, "message": redact_tokens(exc)}}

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
                status_code, parsed, err = _decode_upstream_json(resp, require_dict=True)
                if err is not None:
                    return err
                assert isinstance(parsed, dict)
                if "error" in parsed and parsed["error"]:
                    err_val = parsed["error"]
                    return {"error": err_val if isinstance(err_val, dict) else {"code": 502, "message": redact_tokens(err_val)}}
                if parsed.get("success") is False:
                    return {
                        "error": {
                            "code": 502,
                            "message": "Upload rejected by rupload endpoint (success=false)",
                            "details": redact_tokens(json.dumps(parsed)[:400]),
                        }
                    }
                if (
                    not any(k in parsed for k in _RUPLOAD_STATUS_FIELDS)
                    and parsed.get("success") is not True
                ):
                    return {
                        "error": {
                            "code": 502,
                            "message": "Missing rupload status fields in response",
                            "details": redact_tokens(json.dumps(parsed)[:400]),
                        }
                    }
                result: Dict[str, Any] = {"status": status_code, "bytes_written": len(data)}
                result.update(parsed)
                return result
        except urllib.error.HTTPError as exc:
            body = read_bounded_http_error(exc)
            return {"error": {"code": exc.code, "message": redact_tokens(exc), "details": body[:400]}}
        except ValueError as exc:
            return {"error": {"code": 400, "message": redact_tokens(exc)}}
        except Exception as exc:
            return {"error": {"code": 500, "message": redact_tokens(exc)}}

    def post_stream(
        self,
        url: str,
        data: Any,
        headers: Dict[str, str],
        timeout: int = 60,
    ) -> Dict[str, Any]:
        try:
            validate_outbound_url(url, require_facebook_domain=True)
            req = urllib.request.Request(url, data=data, headers=headers, method="POST")
            with _safe_urlopen(req, timeout=timeout) as resp:
                _status, parsed, err = _decode_upstream_json(resp, require_dict=False)
                if err is not None:
                    return err
                return parsed if isinstance(parsed, dict) else {"data": parsed}
        except urllib.error.HTTPError as exc:
            body = read_bounded_http_error(exc)
            return {"error": {"code": exc.code, "message": redact_tokens(exc), "details": body}}
        except ValueError as exc:
            return {"error": {"code": 400, "message": redact_tokens(exc)}}
        except Exception as exc:
            return {"error": {"code": 500, "message": redact_tokens(exc)}}


from .graph_ops import (  # noqa: E402, F401
    delete_object,
    execute_graphql,
    fetch_page_access_token,
    fetch_profile_or_scopes,
    publish_feed_status,
)
