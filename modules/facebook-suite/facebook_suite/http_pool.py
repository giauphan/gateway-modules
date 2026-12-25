"""
SSRF-hardened HTTP/1.1 Keep-Alive connection pool, redirect handler, and proxy routing
for Meta Business Suite / Facebook Creator Studio transport.
"""

import base64
import http.client
import io
import os
import ssl
import threading
import time
from typing import Any, Dict, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request

from .domain import (
    is_heavy_facebook_upload_host,
    is_trusted_facebook_host,
    parse_bool,
    validate_optional_proxy_url,
    validate_outbound_url,
)

_MAX_HTTP_ERROR_BYTES = 65536
_MAX_POOL_KEYS = 32
_MAX_OK_RESPONSE_BYTES = 16 * 1024 * 1024
_SENSITIVE_REDIRECT_HEADERS = frozenset(
    {"cookie", "authorization", "proxy-authorization", "x-fb-lsd"}
)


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
            raise urllib.error.URLError(
                f"Blocked untrusted cross-domain redirect to '{target_host}'"
            )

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
    if cfg is not None:
        eff_cfg = cfg
    else:
        from . import client as _client

        eff_cfg = _client.load_module_config()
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
        self._idle: Dict[
            Tuple[str, str, int, str], List[Tuple[http.client.HTTPConnection, float]]
        ] = {}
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
                    reusable = (
                        (not truncated)
                        and (not raw_resp.will_close)
                        and ("close" not in conn_hdr)
                    )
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
                    raise urllib.error.URLError(
                        f"Blocked unsafe redirect target: {exc}"
                    ) from exc
                next_host = (urllib.parse.urlsplit(resolved_url).hostname or "").lower()
                trusted_target = is_trusted_facebook_host(next_host)
                if not trusted_target and not allow_untrusted_hosts:
                    raise urllib.error.URLError(
                        f"Blocked untrusted cross-domain redirect to '{next_host}'"
                    )
                if next_host != host or not trusted_target:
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
