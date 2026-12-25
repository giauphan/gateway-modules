"""
Hybrid Camoufox Bootstrap + Zero-Navigation In-Page `fetch()` Engine
with Sticky `exit_ip` GeoIP Caching & Cost-per-Success `403` Circuit Breaker.

Why This Reduces Residential (`RESI`) Proxy Bandwidth by 65%–85% on Multi-Step Flows:
1. Single DOM Bootstrap (`wait_until="domcontentloaded"`):
   - Launches Camoufox ONCE on the entry page to solve/pass anti-bot telemetry
     (Cloudflare Turnstile, LexisNexis ThreatMetrix `online-metrix.net`, CSRF cookies)
     with `camoufox_shared_bundle_cache` (Dual-Tier Cache + SW No-Op Stub + Image Guard).
2. Zero-Navigation In-Page `fetch()` for Steps 2..N:
   - Subsequent steps (organization search, form submit, status polling, document upload)
     execute via parameterized `page.evaluate(..., payload)` calling `window.fetch()`
     inside the live browser page.
   - Reuses 100% of Camoufox's open HTTP/2 TLS socket, JA4 TLS fingerprint, cookies,
     and browser headers at ~2–15 KB per API call instead of 1.5–4 MB per `page.goto()`.
3. Sticky `exit_ip` GeoIP Forwarding (`0` Boot IP-Check RESI Bytes on Warm Sticky Sessions):
   - When `Camoufox(geoip=True, proxy=...)` starts cold, Camoufox makes an extra HTTPS
     request over the residential proxy to look up the exit IP.
   - `StickyExitIpCache` caches verified `exit_ip` by `(proxy_id, sticky_account)` for
     14 minutes (inside Proxy Guard's 900s `-sesstime-15` window) and passes
     `geoip="<cached_ip>"` directly to `Camoufox`, cutting boot overhead and IP-check traffic.
4. Cost-per-Success `403` vs `429` Circuit Breaker:
   - Separates `429 Too Many Requests` (honors `Retry-After` + rotates sticky session)
     from consecutive `403 Forbidden` / challenge soft-bans across distinct exit IPs,
     halting after `max_consecutive_403` (default 2) instead of burning 5x full page loads.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import http.cookiejar
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import threading
import time
from typing import Any, Callable, Dict, Literal, Mapping, Optional, Sequence, Tuple
import urllib.parse
import urllib.request

from camoufox_shared_bundle_cache import (
    CAMOUFOX_RADIO_SILENCE_PREFS,
    CachePolicyConfig,
    SessionBandwidthStats,
    SharedAssetDiskStore,
    attach_shared_cache_async,
    attach_shared_cache_sync,
    lease_proxy_guard_interceptor,
    report_proxy_guard_session,
)

_RFC1918_AND_ULA_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fc00::/7"),
)


class HybridFlowError(RuntimeError):
    """Base error for Hybrid Camoufox workflows."""


class ProxyAuthQuarantineError(HybridFlowError):
    """Raised on HTTP 407 proxy authentication failure (do not retry same proxy)."""


class RateLimitRetryableError(HybridFlowError):
    """Raised on HTTP 429 rate-limit; carries `retry_after_secs` for backoff + sticky rotation."""

    def __init__(self, message: str, *, retry_after_secs: float = 3.0) -> None:
        super().__init__(message)
        self.retry_after_secs = max(0.5, float(retry_after_secs))


class FingerprintOrWafBlockError(HybridFlowError):
    """
    Raised when `max_consecutive_403` distinct residential exit IPs hit HTTP 403 / WAF soft-ban
    consecutively on the same target—preventing wasteful 5x RESI bandwidth retry storms.
    """


class CloudflareRechallengeError(HybridFlowError):
    """
    Raised during `curl_cffi` cookie-handoff execution when Cloudflare / WAF invalidates or
    expires `cf_clearance` (`cf-mitigated: challenge` or Turnstile challenge HTML), signaling
    that the caller should re-bootstrap Camoufox once instead of burning retries.
    """


def _is_valid_ip_literal(value: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
        return False
    return not any(ip_obj in net for net in _RFC1918_AND_ULA_NETS)


def _parse_retry_after_secs(headers_lower: Mapping[str, str], default_secs: float = 3.0) -> float:
    raw = (headers_lower.get("retry-after") or "").strip()
    if raw.isdigit():
        return min(max(0.5, float(int(raw))), 60.0)
    return default_secs


class StickyExitIpCache:
    """
    Thread-safe & multi-process atomic disk cache mapping `(proxy_id, sticky_username)` -> `exit_ip`.
    Default TTL is 840s (14 minutes), safely inside Proxy Guard's 900s (`-sesstime-15`) window.
    """

    def __init__(
        self,
        cache_file: Path | str = Path("./cache/sticky_exit_ips.json"),
        *,
        ttl_secs: int = 840,
    ) -> None:
        self.cache_file = Path(cache_file)
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)
        self.ttl_secs = max(30, int(ttl_secs))
        self._lock = threading.RLock()
        self._entries: Dict[str, Tuple[str, float]] = {}
        self._load_from_disk()

    @staticmethod
    def make_key(proxy_id: str, username: str) -> str:
        return f"{proxy_id.strip()}::{username.strip()}"

    def _load_from_disk(self) -> None:
        if not self.cache_file.is_file():
            return
        now = time.time()
        try:
            raw = json.loads(self.cache_file.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            with self._lock:
                for k, rec in raw.items():
                    if isinstance(rec, dict):
                        ip_str = str(rec.get("ip") or "").strip()
                        exp = float(rec.get("expiresAt", 0))
                        if exp > now and _is_valid_ip_literal(ip_str):
                            self._entries[str(k)] = (ip_str, exp)
        except (OSError, ValueError, TypeError):
            pass

    def _flush_to_disk(self) -> None:
        now = time.time()
        with self._lock:
            live = {
                k: {"ip": ip_val, "expiresAt": exp}
                for k, (ip_val, exp) in self._entries.items()
                if exp > now
            }
            self._entries = {k: (v["ip"], v["expiresAt"]) for k, v in live.items()}
        tmp = self.cache_file.with_name(
            f"{self.cache_file.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            tmp.write_text(json.dumps(live, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, self.cache_file)
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def get(self, proxy_id: str, username: str) -> Optional[str]:
        key = self.make_key(proxy_id, username)
        now = time.time()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None:
                ip_val, exp = entry
                if exp > now:
                    return ip_val
                self._entries.pop(key, None)
        self._load_from_disk()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[1] > now:
                return entry[0]
        return None

    def put(self, proxy_id: str, username: str, exit_ip: str, *, ttl_secs: Optional[int] = None) -> bool:
        clean_ip = exit_ip.strip()
        if not _is_valid_ip_literal(clean_ip):
            return False
        eff_ttl = max(30, int(ttl_secs if ttl_secs is not None else self.ttl_secs))
        key = self.make_key(proxy_id, username)
        with self._lock:
            self._entries[key] = (clean_ip, time.time() + eff_ttl)
        self._flush_to_disk()
        return True

    def invalidate(self, proxy_id: str, username: str) -> None:
        key = self.make_key(proxy_id, username)
        with self._lock:
            removed = self._entries.pop(key, None) is not None
        if removed:
            self._flush_to_disk()

    def probe_via_proxy_guard(
        self,
        gateway_base_url: str,
        *,
        proxy_id: str,
        username: str,
        session_id: Optional[str] = None,
        country: Optional[str] = None,
        api_headers: Optional[Dict[str, str]] = None,
        timeout_secs: float = 8.0,
    ) -> Optional[str]:
        """
        Lightweight server-side probe via Proxy Guard `POST /proxies/test` (~300 bytes vs full
        browser IP check), forwarding `session_id` and `country` so Proxy Guard probes the exact
        sticky session Exit IP and populates both server-side `ExitIpCache` and local disk cache.
        """
        cached = self.get(proxy_id, username)
        if cached:
            return cached
        url = f"{gateway_base_url.rstrip('/')}/proxies/test"
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if api_headers:
            headers.update(api_headers)
        probe_payload: Dict[str, Any] = {
            "id": proxy_id,
            "timeout_secs": int(max(3, timeout_secs)),
        }
        if session_id and session_id.strip():
            probe_payload["session_id"] = session_id.strip()
        if country and country.strip():
            probe_payload["country"] = country.strip().upper()
        req = urllib.request.Request(
            url,
            data=json.dumps(probe_payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_secs + 2.0) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            exit_ip = str(((payload.get("result") or {}).get("exit_ip")) or "").strip()
            if _is_valid_ip_literal(exit_ip):
                self.put(proxy_id, username, exit_ip)
                return exit_ip
        except Exception:
            return None
        return None


class Consecutive403CircuitBreaker:
    """
    Cost-per-Success Guard:
    Tracks consecutive HTTP 403 / WAF challenge blocks across distinct proxy identities per target.
    - `429`: resets 403 streak and advises backoff + sticky rotation.
    - `2xx/3xx` valid payload: resets 403 streak.
    - `403` (or `200` soft-ban challenge shell) across `max_consecutive_403` distinct proxies:
      trips `FingerprintOrWafBlockError` immediately to save 60%–80% wasted retry GB.
    """

    def __init__(self, *, max_consecutive_403: int = 2) -> None:
        self.max_consecutive_403 = max(2, int(max_consecutive_403))
        self._lock = threading.RLock()
        self._failed_proxies_by_target: Dict[str, list[str]] = {}

    def record_outcome(
        self,
        target_key: str,
        proxy_identity: str,
        status_code: int,
        *,
        headers_lower: Optional[Mapping[str, str]] = None,
        is_soft_ban_body: bool = False,
    ) -> None:
        hdrs = headers_lower or {}
        tkey = target_key.strip().lower() or "default"
        pid = proxy_identity.strip() or "unknown"

        if status_code == 407:
            raise ProxyAuthQuarantineError(f"HTTP 407 Proxy Auth Required on '{pid}'")

        if status_code == 429:
            with self._lock:
                self._failed_proxies_by_target.pop(tkey, None)
            wait_s = _parse_retry_after_secs(hdrs) + random.uniform(0.25, 1.0)
            raise RateLimitRetryableError(
                f"HTTP 429 rate-limited on '{tkey}' via '{pid}' (retry after {wait_s:.2f}s)",
                retry_after_secs=wait_s,
            )

        if status_code == 403 or is_soft_ban_body:
            with self._lock:
                seen = self._failed_proxies_by_target.setdefault(tkey, [])
                if pid not in seen:
                    seen.append(pid)
                distinct_count = len(seen)
            if distinct_count >= self.max_consecutive_403:
                raise FingerprintOrWafBlockError(
                    f"Tripped Cost-per-Success Guard on '{tkey}': {distinct_count} distinct proxies "
                    f"({seen}) hit consecutive HTTP 403 / WAF soft-ban. Halting retries to prevent "
                    f"RESI bandwidth drain—inspect fingerprint, cookies, or request headers."
                )
            return

        if 200 <= status_code < 400:
            with self._lock:
                self._failed_proxies_by_target.pop(tkey, None)


@dataclass
class InPageFetchResult:
    """Structured outcome of an in-page browser `window.fetch()` call."""

    url: str
    status: int
    ok: bool
    headers: Dict[str, str]
    text: str
    json_data: Any = None
    wire_bytes_estimated: int = 0
    elapsed_ms: float = 0.0
    error: Optional[str] = None


@dataclass
class HybridBootstrapConfig:
    """Configuration for single-navigation Camoufox bootstrap + in-page `fetch()` execution."""

    bootstrap_url: str
    provider: str = "sheerid"
    pool: str = "residential"
    country: Optional[str] = None
    wait_until: Literal["commit", "domcontentloaded", "load"] = "domcontentloaded"
    navigation_timeout_ms: int = 35_000
    ready_selector: Optional[str] = None
    ready_selector_timeout_ms: int = 15_000
    csrf_meta_names: Tuple[str, ...] = ("csrf-token", "x-csrf-token", "_csrf")
    default_fetch_timeout_ms: int = 20_000
    headless: bool | Literal["virtual"] = True
    virtual_display_screen: str = "1920x1080x24"
    probe_exit_ip_before_boot: bool = True
    enable_in_page_etag_cache: bool = True
    extra_firefox_prefs: Dict[str, Any] = field(default_factory=dict)
    cache_policy: CachePolicyConfig = field(default_factory=CachePolicyConfig)


# Parameterized browser-side `window.fetch` runner executed inside `page.evaluate`.
IN_PAGE_FETCH_EVAL_JS: str = """
async (spec) => {
  const started = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), spec.timeoutMs || 20000);
  try {
    const headers = Object.assign({}, spec.headers || {});
    if (spec.autoCsrf && Array.isArray(spec.csrfMetaNames)) {
      const hasCsrfHdr = Object.keys(headers).some((k) => k.toLowerCase().includes('csrf'));
      if (!hasCsrfHdr && typeof document !== 'undefined') {
        for (const metaName of spec.csrfMetaNames) {
          const el = document.querySelector(`meta[name="${metaName}"]`);
          const token = el && el.getAttribute('content');
          if (token) {
            headers['X-CSRF-Token'] = token;
            break;
          }
        }
      }
    }

    let body = undefined;
    if (spec.multipart) {
      const fd = new FormData();
      const fields = spec.multipart.fields || {};
      for (const [k, v] of Object.entries(fields)) {
        if (v !== undefined && v !== null) {
          fd.append(k, String(v));
        }
      }
      if (spec.multipart.fileBase64) {
        const binStr = atob(spec.multipart.fileBase64);
        const bytes = new Uint8Array(binStr.length);
        for (let i = 0; i < binStr.length; i += 1) {
          bytes[i] = binStr.charCodeAt(i);
        }
        const blob = new Blob([bytes], { type: spec.multipart.mimeType || 'application/octet-stream' });
        fd.append(
          spec.multipart.fileField || 'file',
          blob,
          spec.multipart.filename || 'upload.bin'
        );
      }
      body = fd;
    } else if (spec.formFields) {
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(spec.formFields)) {
        if (v !== undefined && v !== null) {
          params.append(k, String(v));
        }
      }
      if (!Object.keys(headers).some((k) => k.toLowerCase() === 'content-type')) {
        headers['Content-Type'] = 'application/x-www-form-urlencoded;charset=UTF-8';
      }
      body = params.toString();
    } else if (spec.rawBody !== undefined && spec.rawBody !== null) {
      body = spec.rawBody;
    }

    const resp = await fetch(spec.url, {
      method: spec.method || 'GET',
      headers,
      body,
      credentials: spec.credentials || 'include',
      redirect: spec.redirect || 'follow',
      signal: controller.signal,
    });

    const outHeaders = {};
    resp.headers.forEach((val, key) => {
      outHeaders[key.toLowerCase()] = val;
    });
    const text = await resp.text();
    const cl = parseInt(outHeaders['content-length'] || '0', 10);
    const estWire = cl > 0 ? cl : Math.ceil(text.length * 0.42) + 320;
    return {
      url: resp.url || spec.url,
      status: resp.status,
      ok: resp.ok,
      headers: outHeaders,
      text,
      wireBytesEstimated: estWire,
      elapsedMs: Math.round((performance.now() - started) * 100) / 100,
      error: null,
    };
  } catch (err) {
    return {
      url: spec.url,
      status: 0,
      ok: false,
      headers: {},
      text: '',
      wireBytesEstimated: 0,
      elapsedMs: Math.round((performance.now() - started) * 100) / 100,
      error: String(err && err.message ? err.message : err),
    };
  } finally {
    clearTimeout(timer);
  }
}
"""


def _build_fetch_eval_spec(
    url: str,
    *,
    method: str = "GET",
    cfg: HybridBootstrapConfig,
    json_body: Any = None,
    form_body: Optional[Mapping[str, Any]] = None,
    raw_body: Optional[str] = None,
    multipart_spec: Optional[Dict[str, Any]] = None,
    headers: Optional[Mapping[str, str]] = None,
    timeout_ms: Optional[int] = None,
    credentials: str = "include",
) -> Dict[str, Any]:
    hdrs: Dict[str, str] = {"Accept": "application/json, text/plain, */*"}
    if headers:
        hdrs.update(dict(headers))

    effective_raw = raw_body
    if json_body is not None:
        if not any(k.lower() == "content-type" for k in hdrs):
            hdrs["Content-Type"] = "application/json"
        effective_raw = json.dumps(json_body, separators=(",", ":"))

    return {
        "url": url,
        "method": method.upper(),
        "headers": hdrs,
        "rawBody": effective_raw,
        "formFields": dict(form_body) if form_body is not None else None,
        "multipart": multipart_spec,
        "timeoutMs": int(timeout_ms or cfg.default_fetch_timeout_ms),
        "credentials": credentials,
        "autoCsrf": bool(cfg.csrf_meta_names),
        "csrfMetaNames": list(cfg.csrf_meta_names),
    }


def _parse_in_page_fetch_payload(
    raw: Mapping[str, Any],
    *,
    target_url: str,
    proxy_identity: str,
    breaker: Optional[Consecutive403CircuitBreaker],
    soft_ban_detector: Optional[Callable[[InPageFetchResult], bool]] = None,
) -> InPageFetchResult:
    text = str(raw.get("text") or "")
    hdrs = {str(k).lower(): str(v) for k, v in (raw.get("headers") or {}).items()}
    parsed_json: Any = None
    ctype = hdrs.get("content-type", "").lower()
    if text and ("json" in ctype or text[:1] in ("{", "[")):
        try:
            parsed_json = json.loads(text)
        except ValueError:
            parsed_json = None

    result = InPageFetchResult(
        url=str(raw.get("url") or target_url),
        status=int(raw.get("status") or 0),
        ok=bool(raw.get("ok")),
        headers=hdrs,
        text=text,
        json_data=parsed_json,
        wire_bytes_estimated=max(0, int(raw.get("wireBytesEstimated") or 0)),
        elapsed_ms=float(raw.get("elapsedMs") or 0.0),
        error=str(raw["error"]) if raw.get("error") else None,
    )
    if breaker is not None and result.status > 0:
        host_key = (urllib.parse.urlsplit(result.url).hostname or target_url).lower()
        is_soft_ban = bool(soft_ban_detector(result)) if soft_ban_detector else False
        breaker.record_outcome(
            host_key,
            proxy_identity,
            result.status,
            headers_lower=result.headers,
            is_soft_ban_body=is_soft_ban,
        )
    return result


def ensure_safe_camoufox_virtual_display(screen_spec: str = "1920x1080x24") -> bool:
    """
    Patches Camoufox's `VirtualDisplay.xvfb_args` when `1x1x24` is present (`R4-2`).
    A 1x1 pixel Xvfb screen triggers silent Cloudflare Turnstile verification loops
    inside Docker/Colab containers; upgrading to `1920x1080x24` resolves the bot signal.
    """
    target_spec = str(screen_spec or "1920x1080x24").strip() or "1920x1080x24"
    try:
        from camoufox.virtdisplay import VirtualDisplay  # type: ignore[import-not-found]
    except Exception:
        return False
    args = getattr(VirtualDisplay, "xvfb_args", None)
    if args is None:
        return False
    if isinstance(args, tuple):
        if "1x1x24" not in args:
            return False
        VirtualDisplay.xvfb_args = tuple(target_spec if tok == "1x1x24" else tok for tok in args)
        return True
    if isinstance(args, list):
        if "1x1x24" not in args:
            return False
        VirtualDisplay.xvfb_args = [target_spec if tok == "1x1x24" else tok for tok in args]
        return True
    return False


def build_camoufox_launch_kwargs(
    cfg: HybridBootstrapConfig,
    playwright_proxy: Mapping[str, str],
    cached_exit_ip: Optional[str],
) -> Dict[str, Any]:
    """
    Constructs `Camoufox(...)` / `AsyncCamoufox(...)` launch keyword arguments:
    - Merges `CAMOUFOX_RADIO_SILENCE_PREFS` with `cfg.extra_firefox_prefs`.
    - Patches `VirtualDisplay.xvfb_args` from `1x1x24` to `cfg.virtual_display_screen` when `headless=="virtual"`.
    - Passes `geoip=cached_exit_ip` (string IP literal -> 0 RESI IP-lookup bytes!) when known,
      falling back to `geoip=True` only on the very first cold sticky lease.
    """
    if cfg.headless == "virtual":
        ensure_safe_camoufox_virtual_display(cfg.virtual_display_screen)
    prefs = dict(CAMOUFOX_RADIO_SILENCE_PREFS)
    prefs.update(cfg.extra_firefox_prefs)
    clean_proxy = {
        k: playwright_proxy[k]
        for k in ("server", "username", "password")
        if playwright_proxy.get(k)
    }
    geoip_arg: bool | str = (
        cached_exit_ip if (cached_exit_ip and _is_valid_ip_literal(cached_exit_ip)) else True
    )
    return {
        "headless": cfg.headless,
        "proxy": clean_proxy,
        "geoip": geoip_arg,
        "firefox_user_prefs": prefs,
    }


def _resolve_sticky_geoip_before_launch(
    gateway_base_url: Optional[str],
    proxy_id: str,
    playwright_proxy: Mapping[str, str],
    cfg: HybridBootstrapConfig,
    ip_cache: StickyExitIpCache,
    api_headers: Optional[Dict[str, str]],
    session_id: Optional[str] = None,
) -> Optional[str]:
    username = str(playwright_proxy.get("username") or "default")
    inline_ip = str(playwright_proxy.get("exit_ip") or "").strip()
    if _is_valid_ip_literal(inline_ip):
        ip_cache.put(proxy_id, username, inline_ip)
        return inline_ip
    cached = ip_cache.get(proxy_id, username)
    if cached:
        return cached
    if cfg.probe_exit_ip_before_boot and gateway_base_url:
        return ip_cache.probe_via_proxy_guard(
            gateway_base_url,
            proxy_id=proxy_id,
            username=username,
            session_id=session_id,
            country=cfg.country,
            api_headers=api_headers,
        )
    return None


class _BaseHybridCamoufoxSession:
    """Shared state, circuit-breaker accounting, and payload builders for Sync & Async sessions."""

    def __init__(
        self,
        config: HybridBootstrapConfig,
        *,
        session_id: str,
        gateway_base_url: Optional[str] = "http://127.0.0.1:8080/api/v1/proxy-guard",
        api_headers: Optional[Dict[str, str]] = None,
        shared_store: Optional[SharedAssetDiskStore] = None,
        exit_ip_cache: Optional[StickyExitIpCache] = None,
        circuit_breaker: Optional[Consecutive403CircuitBreaker] = None,
        soft_ban_detector: Optional[Callable[[InPageFetchResult], bool]] = None,
        external_context: Any = None,
        external_page: Any = None,
        proxy_id: Optional[str] = None,
        playwright_proxy: Optional[Dict[str, str]] = None,
    ) -> None:
        self.config = config
        self.session_id = session_id
        self.gateway_base_url = gateway_base_url
        self.api_headers = api_headers
        self.shared_store = shared_store
        self.exit_ip_cache = exit_ip_cache or StickyExitIpCache()
        self.circuit_breaker = circuit_breaker or Consecutive403CircuitBreaker()
        self.soft_ban_detector = soft_ban_detector

        self._external_context = external_context
        self._camoufox_cm: Any = None
        self.context: Any = external_context
        self.page: Any = external_page
        self.proxy_id: str = proxy_id or "external-proxy"
        self.playwright_proxy: Dict[str, str] = dict(playwright_proxy or {})
        self.resolved_exit_ip: Optional[str] = None
        self.stats: Optional[SessionBandwidthStats] = None
        self.in_page_api_calls: int = 0
        self.in_page_wire_bytes_estimated: int = 0
        self.last_status_code: Optional[int] = None
        self._succeeded: bool = False
        self._etag_cache: Dict[str, Tuple[str, str, Any]] = {}

    def mark_succeeded(self) -> None:
        self._succeeded = True

    def _lease_and_prepare_launch_sync(self) -> Dict[str, Any]:
        if not self.playwright_proxy and self.gateway_base_url:
            self.proxy_id, self.playwright_proxy = lease_proxy_guard_interceptor(
                self.gateway_base_url,
                pool=self.config.pool,
                country=self.config.country,
                session_id=self.session_id,
                provider=self.config.provider,
                api_headers=self.api_headers,
            )
        self.resolved_exit_ip = _resolve_sticky_geoip_before_launch(
            self.gateway_base_url,
            self.proxy_id,
            self.playwright_proxy,
            self.config,
            self.exit_ip_cache,
            self.api_headers,
            session_id=self.session_id,
        )
        return build_camoufox_launch_kwargs(
            self.config, self.playwright_proxy, self.resolved_exit_ip
        )

    def _record_bootstrap_response(self, resp: Any) -> int:
        status = int(resp.status) if resp is not None and hasattr(resp, "status") else 200
        self.last_status_code = status
        host_key = (
            urllib.parse.urlsplit(self.config.bootstrap_url).hostname or self.config.bootstrap_url
        ).lower()
        self.circuit_breaker.record_outcome(host_key, self.proxy_id, status)
        return status

    def _make_raw_spec_and_etag(
        self, url: str, **kwargs: Any
    ) -> Tuple[Dict[str, Any], Optional[Tuple[str, str, Any]]]:
        method = str(kwargs.get("method", "GET")).upper()
        validated_entry: Optional[Tuple[str, str, Any]] = None
        if self.config.enable_in_page_etag_cache and method == "GET":
            cached_entry = self._etag_cache.get(url)
            if cached_entry is not None:
                etag_val = cached_entry[0]
                hdrs = dict(kwargs.get("headers") or {})
                existing_inm = next(
                    (str(v) for k, v in hdrs.items() if k.lower() == "if-none-match"),
                    None,
                )
                if existing_inm is None:
                    hdrs["If-None-Match"] = etag_val
                    kwargs = dict(kwargs)
                    kwargs["headers"] = hdrs
                    validated_entry = cached_entry
                elif _if_none_match_matches_etag(existing_inm, etag_val):
                    validated_entry = cached_entry
        return _build_fetch_eval_spec(url, cfg=self.config, **kwargs), validated_entry

    def _make_raw_spec(self, url: str, **kwargs: Any) -> Dict[str, Any]:
        spec, _ = self._make_raw_spec_and_etag(url, **kwargs)
        return spec

    def _make_upload_spec(
        self,
        url: str,
        *,
        fields: Optional[Mapping[str, Any]] = None,
        file_field: str = "file",
        filename: str = "document.png",
        file_bytes: Optional[bytes] = None,
        mime_type: str = "image/png",
        headers: Optional[Mapping[str, str]] = None,
        timeout_ms: int = 45_000,
    ) -> Dict[str, Any]:
        mp_spec = {
            "fields": dict(fields or {}),
            "fileField": file_field,
            "filename": filename,
            "mimeType": mime_type,
            "fileBase64": base64.b64encode(file_bytes).decode("ascii") if file_bytes else None,
        }
        return _build_fetch_eval_spec(
            url,
            method="POST",
            cfg=self.config,
            multipart_spec=mp_spec,
            headers=headers,
            timeout_ms=timeout_ms,
        )

    def _ingest_eval_result(
        self,
        raw: Mapping[str, Any],
        target_url: str,
        *,
        method: str = "GET",
        validated_etag_entry: Optional[Tuple[str, str, Any]] = None,
    ) -> InPageFetchResult:
        res = _parse_in_page_fetch_payload(
            raw,
            target_url=target_url,
            proxy_identity=self.proxy_id,
            breaker=self.circuit_breaker,
            soft_ban_detector=self.soft_ban_detector,
        )
        if self.config.enable_in_page_etag_cache and method.upper() == "GET":
            if res.status == 304 and validated_etag_entry is not None:
                resp_etag = res.headers.get("etag", "").strip()
                if not resp_etag or _normalize_weak_etag(resp_etag) == _normalize_weak_etag(
                    validated_etag_entry[0]
                ):
                    _, prev_text, prev_json = validated_etag_entry
                    res.text = prev_text
                    res.json_data = prev_json
                    res.ok = True
                    if self.stats is not None:
                        self.stats.etag_revalidations += 1
                        self.stats.cache_bytes_saved += len(prev_text.encode("utf-8"))
            elif res.status == 200:
                etag = res.headers.get("etag", "").strip()
                if etag:
                    self._etag_cache[target_url] = (etag, res.text, res.json_data)
        self.in_page_api_calls += 1
        self.in_page_wire_bytes_estimated += res.wire_bytes_estimated
        if res.status > 0:
            self.last_status_code = res.status
        return res

    @staticmethod
    def _unwrap_json_result(url: str, res: InPageFetchResult) -> Tuple[int, Any]:
        if res.error:
            raise HybridFlowError(f"In-page fetch error for {url}: {res.error}")
        return res.status, res.json_data

    def _finalize_and_report_sync(self, exc_type: Any, exc_val: Any) -> None:
        ok = self._succeeded and exc_type is None
        if not ok and self.last_status_code in (403, 407, 429):
            username = str(self.playwright_proxy.get("username") or self.session_id)
            self.exit_ip_cache.invalidate(self.proxy_id, username)
        if self.gateway_base_url and self.stats is not None and self.proxy_id != "external-proxy":
            try:
                report_proxy_guard_session(
                    self.gateway_base_url,
                    proxy_id=self.proxy_id,
                    stats=self.stats,
                    success=ok,
                    status_code=self.last_status_code,
                    provider=self.config.provider,
                    error_reason=str(exc_val) if exc_val is not None else None,
                    exit_ip=self.resolved_exit_ip,
                    api_headers=self.api_headers,
                )
            except Exception:
                pass


class SyncHybridCamoufoxSession(_BaseHybridCamoufoxSession):
    """Synchronous Hybrid Camoufox Bootstrap + In-Page `fetch()` runner."""

    def __enter__(self) -> "SyncHybridCamoufoxSession":
        if self._external_context is None:
            launch_kwargs = self._lease_and_prepare_launch_sync()
            from camoufox.sync_api import Camoufox

            self._camoufox_cm = Camoufox(**launch_kwargs)
            browser_or_ctx = self._camoufox_cm.__enter__()
            self.context = (
                browser_or_ctx.new_context()
                if hasattr(browser_or_ctx, "new_context")
                else browser_or_ctx
            )

        self.stats = attach_shared_cache_sync(
            self.context,
            session_id=self.session_id,
            config=self.config.cache_policy,
            store=self.shared_store,
        )
        if self.page is None:
            self.page = self.context.new_page()
        self.bootstrap()
        return self

    def bootstrap(self) -> int:
        resp = self.page.goto(
            self.config.bootstrap_url,
            wait_until=self.config.wait_until,
            timeout=self.config.navigation_timeout_ms,
        )
        status = self._record_bootstrap_response(resp)
        if self.config.ready_selector:
            self.page.wait_for_selector(
                self.config.ready_selector,
                timeout=self.config.ready_selector_timeout_ms,
            )
        return status

    def remember_exit_ip(self, exit_ip: str) -> bool:
        username = str(self.playwright_proxy.get("username") or self.session_id)
        if self.exit_ip_cache.put(self.proxy_id, username, exit_ip):
            self.resolved_exit_ip = exit_ip.strip()
            return True
        return False

    def fetch_raw(self, url: str, **kwargs: Any) -> InPageFetchResult:
        method = str(kwargs.get("method", "GET")).upper()
        spec, validated_entry = self._make_raw_spec_and_etag(url, **kwargs)
        return self._ingest_eval_result(
            self.page.evaluate(IN_PAGE_FETCH_EVAL_JS, spec),
            url,
            method=method,
            validated_etag_entry=validated_entry,
        )

    def export_curl_cffi_handoff(self) -> "CurlCffiHandoffBundle":
        """
        Exports live Camoufox cookies (`cf_clearance`, session tokens), exact `navigator.userAgent`,
        CSRF headers, and the pinned Proxy Guard `:3128` sticky proxy URL so Camoufox can close
        immediately while `CurlCffiHandoffRunner` executes 50..500 follow-up calls at ~2 KB/call.
        """
        return export_curl_cffi_handoff_sync(
            self.context,
            self.page,
            playwright_proxy=self.playwright_proxy,
            proxy_id=self.proxy_id,
            session_id=self.session_id,
            provider=self.config.provider,
            resolved_exit_ip=self.resolved_exit_ip,
            csrf_meta_names=self.config.csrf_meta_names,
            gateway_base_url=self.gateway_base_url,
            api_headers=self.api_headers,
        )

    def fetch_json(self, url: str, **kwargs: Any) -> Tuple[int, Any]:
        return self._unwrap_json_result(url, self.fetch_raw(url, **kwargs))

    def upload_multipart(self, url: str, **kwargs: Any) -> InPageFetchResult:
        spec = self._make_upload_spec(url, **kwargs)
        return self._ingest_eval_result(
            self.page.evaluate(IN_PAGE_FETCH_EVAL_JS, spec),
            url,
            method="POST",
        )

    def poll_json(
        self,
        url: str,
        *,
        until: Callable[[int, Any], bool],
        interval_secs: float = 2.0,
        max_attempts: int = 15,
        headers: Optional[Mapping[str, str]] = None,
    ) -> Tuple[int, Any]:
        status, data = 0, None
        for idx in range(max(1, int(max_attempts))):
            status, data = self.fetch_json(url, headers=headers)
            if until(status, data):
                return status, data
            if idx + 1 < max_attempts:
                time.sleep(max(0.2, float(interval_secs)))
        return status, data

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            self._finalize_and_report_sync(exc_type, exc_val)
        finally:
            if self._external_context is None and self._camoufox_cm is not None:
                try:
                    if self.context is not None and hasattr(self.context, "close"):
                        self.context.close()
                except Exception:
                    pass
                try:
                    self._camoufox_cm.__exit__(exc_type, exc_val, exc_tb)
                except Exception:
                    pass


class AsyncHybridCamoufoxSession(_BaseHybridCamoufoxSession):
    """Asynchronous Hybrid `AsyncCamoufox` Bootstrap + In-Page `fetch()` runner."""

    async def __aenter__(self) -> "AsyncHybridCamoufoxSession":
        if self._external_context is None:
            launch_kwargs = await asyncio.to_thread(self._lease_and_prepare_launch_sync)
            from camoufox.async_api import AsyncCamoufox

            self._camoufox_cm = AsyncCamoufox(**launch_kwargs)
            browser_or_ctx = await self._camoufox_cm.__aenter__()
            self.context = (
                await browser_or_ctx.new_context()
                if hasattr(browser_or_ctx, "new_context")
                else browser_or_ctx
            )

        self.stats = await attach_shared_cache_async(
            self.context,
            session_id=self.session_id,
            config=self.config.cache_policy,
            store=self.shared_store,
        )
        if self.page is None:
            self.page = await self.context.new_page()
        await self.bootstrap()
        return self

    async def bootstrap(self) -> int:
        resp = await self.page.goto(
            self.config.bootstrap_url,
            wait_until=self.config.wait_until,
            timeout=self.config.navigation_timeout_ms,
        )
        status = self._record_bootstrap_response(resp)
        if self.config.ready_selector:
            await self.page.wait_for_selector(
                self.config.ready_selector,
                timeout=self.config.ready_selector_timeout_ms,
            )
        return status

    async def remember_exit_ip(self, exit_ip: str) -> bool:
        username = str(self.playwright_proxy.get("username") or self.session_id)
        stored = await asyncio.to_thread(self.exit_ip_cache.put, self.proxy_id, username, exit_ip)
        if stored:
            self.resolved_exit_ip = exit_ip.strip()
        return stored

    async def fetch_raw(self, url: str, **kwargs: Any) -> InPageFetchResult:
        method = str(kwargs.get("method", "GET")).upper()
        spec, validated_entry = self._make_raw_spec_and_etag(url, **kwargs)
        raw = await self.page.evaluate(IN_PAGE_FETCH_EVAL_JS, spec)
        return self._ingest_eval_result(
            raw,
            url,
            method=method,
            validated_etag_entry=validated_entry,
        )

    async def export_curl_cffi_handoff(self) -> "CurlCffiHandoffBundle":
        """
        Asynchronously exports live `AsyncCamoufox` cookies (`cf_clearance`), `navigator.userAgent`,
        CSRF headers, and the pinned `:3128` sticky proxy URL for `AsyncCurlCffiHandoffRunner`.
        """
        return await export_curl_cffi_handoff_async(
            self.context,
            self.page,
            playwright_proxy=self.playwright_proxy,
            proxy_id=self.proxy_id,
            session_id=self.session_id,
            provider=self.config.provider,
            resolved_exit_ip=self.resolved_exit_ip,
            csrf_meta_names=self.config.csrf_meta_names,
            gateway_base_url=self.gateway_base_url,
            api_headers=self.api_headers,
        )

    async def fetch_json(self, url: str, **kwargs: Any) -> Tuple[int, Any]:
        return self._unwrap_json_result(url, await self.fetch_raw(url, **kwargs))

    async def upload_multipart(self, url: str, **kwargs: Any) -> InPageFetchResult:
        spec = self._make_upload_spec(url, **kwargs)
        raw = await self.page.evaluate(IN_PAGE_FETCH_EVAL_JS, spec)
        return self._ingest_eval_result(raw, url, method="POST")

    async def poll_json(
        self,
        url: str,
        *,
        until: Callable[[int, Any], bool],
        interval_secs: float = 2.0,
        max_attempts: int = 15,
        headers: Optional[Mapping[str, str]] = None,
    ) -> Tuple[int, Any]:
        last_st, last_obj = 0, None
        for step in range(max(1, int(max_attempts))):
            last_st, last_obj = await self.fetch_json(url, headers=headers)
            if until(last_st, last_obj):
                return last_st, last_obj
            if step + 1 < max_attempts:
                await asyncio.sleep(max(0.2, float(interval_secs)))
        return last_st, last_obj

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            await asyncio.to_thread(self._finalize_and_report_sync, exc_type, exc_val)
        finally:
            if self._external_context is None and self._camoufox_cm is not None:
                try:
                    if self.context is not None and hasattr(self.context, "close"):
                        await self.context.close()
                except Exception:
                    pass
                try:
                    await self._camoufox_cm.__aexit__(exc_type, exc_val, exc_tb)
                except Exception:
                    pass

# ── Hybrid Browser-to-TLS-Client (`curl_cffi`) Cookie Handoff Engine ──────────

# Ordered Firefox TLS/HTTP2 impersonation targets matching Camoufox (Gecko/NSS) fingerprints.
FIREFOX_CURL_CFFI_IMPERSONATE_CANDIDATES: Tuple[str, ...] = (
    "firefox135",
    "firefox133",
    "firefox128",
    "firefox120",
    "firefox",
)

_FIREFOX_UA_VERSION_RE = re.compile(r"(?:Firefox/|rv:)(\d{2,3})", re.IGNORECASE)


def derive_firefox_impersonate_candidates(
    user_agent: str,
    fallback: Sequence[str] = FIREFOX_CURL_CFFI_IMPERSONATE_CANDIDATES,
) -> Tuple[str, ...]:
    """
    Extracts the Firefox major version from `user_agent` (e.g. Camoufox v146/v152) and
    prepends `(f"firefox{major}", "firefox")` ahead of `fallback` (`R4-4`) so `curl_cffi`
    matches the live browser's JA4 TLS fingerprint before falling back to older profiles.
    """
    base = [str(c).strip() for c in fallback if str(c).strip()]
    m = _FIREFOX_UA_VERSION_RE.search(user_agent or "")
    if not m:
        return tuple(dict.fromkeys(base)) or FIREFOX_CURL_CFFI_IMPERSONATE_CANDIDATES
    major = m.group(1)
    ordered = [f"firefox{major}", "firefox", *base]
    return tuple(dict.fromkeys(ordered))


def _rfc6265_path_matches(req_path: str, cookie_path: str) -> bool:
    """RFC 6265 §5.1.4 path-match predicate preventing `/app` from leaking into `/application`."""
    r_path = req_path if req_path.startswith("/") else "/" + req_path
    c_path = cookie_path if cookie_path.startswith("/") else "/" + cookie_path
    if r_path == c_path:
        return True
    if r_path.startswith(c_path):
        if c_path.endswith("/"):
            return True
        if r_path[len(c_path) : len(c_path) + 1] == "/":
            return True
    return False


_NON_STICKY_TILDE_EXEMPT_POOLS = frozenset(
    {"static_ip", "static", "isp", "datacenter", "dc", "direct"}
)


def _is_tilde_user_missing_sticky_session(raw_user: str) -> bool:
    if "~" not in raw_user:
        return False
    segs = raw_user.split("~")
    pool_seg = segs[0].strip().lower()
    if pool_seg.startswith("id-") or pool_seg in _NON_STICKY_TILDE_EXEMPT_POOLS:
        return False
    sess_seg = segs[2].strip() if len(segs) >= 3 else ""
    return not sess_seg


def _validate_sticky_handoff_proxy_url(proxy_url: Optional[str]) -> None:
    """Rejects rotating / non-sticky `:3128` proxy URLs before `curl_cffi` handoff (`R4-4`)."""
    if not proxy_url:
        return
    parts = urllib.parse.urlsplit(proxy_url)
    raw_user = urllib.parse.unquote(parts.username or "").strip()
    user_low = raw_user.lower()
    if any(tok in user_low for tok in ("~rr", "round_robin", "round-robin")):
        raise HybridFlowError(
            f"Refusing curl_cffi handoff with rotating proxy username '{raw_user}'; "
            "cf_clearance requires a sticky Exit IP session."
        )
    if parts.port == 3128 and not raw_user:
        raise HybridFlowError(
            "Refusing curl_cffi handoff on Proxy Guard :3128 without a sticky session username."
        )
    if _is_tilde_user_missing_sticky_session(raw_user):
        raise HybridFlowError(
            f"Refusing curl_cffi handoff with non-sticky tilde username '{raw_user}'; "
            "tilde-routed :3128 residential usernames require a 3rd '~<session_id>' sticky segment."
        )

BROWSER_IDENTITY_EXTRACT_EVAL_JS: str = """
(csrfMetaNames) => {
  const ua = (typeof navigator !== 'undefined' && navigator.userAgent) ? navigator.userAgent : '';
  const langs = (typeof navigator !== 'undefined' && Array.isArray(navigator.languages) && navigator.languages.length)
    ? navigator.languages
    : ['en-US', 'en'];
  const acceptParts = langs.map((l, idx) => idx === 0 ? l : `${l};q=${Math.max(0.1, (1 - idx * 0.1)).toFixed(1)}`);
  const csrfHeaders = {};
  if (typeof document !== 'undefined' && Array.isArray(csrfMetaNames)) {
    for (const metaName of csrfMetaNames) {
      const el = document.querySelector(`meta[name="${metaName}"]`);
      const tok = el && el.getAttribute('content');
      if (tok) {
        csrfHeaders['X-CSRF-Token'] = tok;
        break;
      }
    }
  }
  return {
    userAgent: ua,
    acceptLanguage: acceptParts.join(','),
    originUrl: (typeof location !== 'undefined' && location.href) ? location.href : '',
    csrfHeaders,
  };
}
"""


def build_authenticated_proxy_guard_url(playwright_proxy: Mapping[str, str]) -> Optional[str]:
    """
    Converts Playwright's `{"server": "http://127.0.0.1:3128", "username": "...", "password": "..."}`
    into a standard RFC-3986 percent-encoded proxy URL (`http://user:pass@127.0.0.1:3128`) for `curl_cffi`,
    preserving the exact sticky session account and `:3128` split-routing bridge.
    """
    server = str(playwright_proxy.get("server") or "").strip()
    if not server:
        return None
    username = str(playwright_proxy.get("username") or "").strip()
    password = str(playwright_proxy.get("password") or "")
    if "://" in server:
        scheme, rest = server.split("://", 1)
    else:
        scheme, rest = "http", server
    if "@" in rest or not username:
        return f"{scheme}://{rest}"
    enc_u = urllib.parse.quote(username, safe="-._~")
    enc_p = urllib.parse.quote(password, safe="-._~")
    return f"{scheme}://{enc_u}:{enc_p}@{rest}"


def is_cloudflare_rechallenge_response(
    status_code: int,
    headers_lower: Mapping[str, str],
    body_text: str,
) -> bool:
    """
    Detects when Cloudflare invalidates or expires `cf_clearance` during TLS-client replay
    (`cf-mitigated: challenge` header or Managed Challenge / Turnstile interstitial HTML).
    """
    cf_mitigated = (headers_lower.get("cf-mitigated") or "").strip().lower()
    if "challenge" in cf_mitigated:
        return True
    if status_code in (403, 429, 503):
        head = body_text[:4096].lower()
        if (
            "__cf_chl_opt" in head
            or "/cdn-cgi/challenge-platform/" in head
            or "<title>just a moment...</title>" in head
        ):
            return True
    return False


@dataclass
class CurlCffiHandoffBundle:
    """
    Portable, IP-pinned browser identity bundle exported from a live Camoufox session after
    solving Cloudflare Turnstile / Managed Challenge or OAuth login.

    Enforces the 3 mandatory invariants required for `cf_clearance` reuse:
    1. Same Sticky Exit IP (`proxy_url` pinned to the exact Proxy Guard `:3128` sticky session).
    2. Exact `User-Agent` & `Accept-Language` extracted from `navigator`.
    3. Matching Firefox TLS/HTTP2 fingerprint (`impersonate_candidates`, never mismatched Chrome JA3).
    """

    user_agent: str
    accept_language: str
    cookies: list[Dict[str, Any]]
    proxy_url: Optional[str]
    proxy_id: str = "external-proxy"
    session_id: str = "handoff-session"
    provider: str = "sheerid"
    origin_url: str = ""
    resolved_exit_ip: Optional[str] = None
    csrf_headers: Dict[str, str] = field(default_factory=dict)
    impersonate_candidates: Tuple[str, ...] = FIREFOX_CURL_CFFI_IMPERSONATE_CANDIDATES
    minted_at: float = field(default_factory=time.time)
    gateway_base_url: Optional[str] = None
    api_headers: Optional[Dict[str, str]] = None

    def __post_init__(self) -> None:
        if (
            self.user_agent
            and tuple(self.impersonate_candidates) == FIREFOX_CURL_CFFI_IMPERSONATE_CANDIDATES
        ):
            self.impersonate_candidates = derive_firefox_impersonate_candidates(
                self.user_agent,
                self.impersonate_candidates,
            )

    @property
    def has_cf_clearance(self) -> bool:
        return any(str(c.get("name") or "") == "cf_clearance" and c.get("value") for c in self.cookies)

    def is_expired(self, *, max_age_secs: float = 1500.0) -> bool:
        """
        Checks both explicit cookie `expires` timestamps and default 25-minute `cf_clearance` safety window.
        """
        now = time.time()
        if (now - self.minted_at) >= max_age_secs:
            return True
        for c in self.cookies:
            if str(c.get("name") or "") == "cf_clearance":
                exp = float(c.get("expires") or -1)
                if exp > 0 and exp <= now + 10.0:
                    return True
        return False

    def cookie_dict_for_url(self, target_url: str) -> Dict[str, str]:
        """Filters domain-, path-, and secure-compatible cookies when cookie-jar injection isn't used."""
        parts = urllib.parse.urlsplit(target_url)
        host = (parts.hostname or "").lower().rstrip(".")
        path = parts.path or "/"
        is_https = parts.scheme.lower() == "https"
        now = time.time()
        matched: Dict[str, str] = {}
        for c in self.cookies:
            name = str(c.get("name") or "").strip()
            val = str(c.get("value") or "")
            if not name:
                continue
            exp = float(c.get("expires") or -1)
            if exp > 0 and exp <= now:
                continue
            if c.get("secure") and not is_https:
                continue
            raw_dom = str(c.get("domain") or "").strip().lower().rstrip(".")
            if raw_dom and host:
                if raw_dom.startswith("."):
                    c_dom = raw_dom.lstrip(".")
                    if not (host == c_dom or host.endswith("." + c_dom)):
                        continue
                elif host != raw_dom:
                    continue
            c_path = str(c.get("path") or "/")
            if not _rfc6265_path_matches(path, c_path):
                continue
            matched[name] = val
        return matched

    def default_request_headers(
        self,
        *,
        target_url: Optional[str] = None,
        extra: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, str]:
        hdrs: Dict[str, str] = {
            "User-Agent": self.user_agent,
            "Accept": "application/json, text/plain, */*",
            "Accept-Language": self.accept_language or "en-US,en;q=0.9",
            "Accept-Encoding": "zstd, br, gzip, deflate",
        }
        if self.origin_url and target_url and _is_same_origin(self.origin_url, target_url):
            parts = urllib.parse.urlsplit(self.origin_url)
            if parts.scheme and parts.netloc:
                hdrs.setdefault("Origin", f"{parts.scheme}://{parts.netloc}")
                hdrs.setdefault("Referer", self.origin_url)
            hdrs.update(self.csrf_headers)
        if extra:
            hdrs.update(dict(extra))
        return hdrs

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_agent": self.user_agent,
            "accept_language": self.accept_language,
            "cookies": self.cookies,
            "proxy_url": self.proxy_url,
            "proxy_id": self.proxy_id,
            "session_id": self.session_id,
            "provider": self.provider,
            "origin_url": self.origin_url,
            "resolved_exit_ip": self.resolved_exit_ip,
            "csrf_headers": self.csrf_headers,
            "impersonate_candidates": list(self.impersonate_candidates),
            "minted_at": self.minted_at,
            "gateway_base_url": self.gateway_base_url,
        }

    @classmethod
    def from_dict(
        cls,
        payload: Mapping[str, Any],
        *,
        api_headers: Optional[Dict[str, str]] = None,
    ) -> "CurlCffiHandoffBundle":
        raw_cands = payload.get("impersonate_candidates")
        cands = (
            tuple(str(x) for x in raw_cands if x)
            if isinstance(raw_cands, (list, tuple)) and raw_cands
            else FIREFOX_CURL_CFFI_IMPERSONATE_CANDIDATES
        )
        return cls(
            user_agent=str(payload.get("user_agent") or ""),
            accept_language=str(payload.get("accept_language") or "en-US,en;q=0.9"),
            cookies=list(payload.get("cookies") or []),
            proxy_url=str(payload["proxy_url"]) if payload.get("proxy_url") else None,
            proxy_id=str(payload.get("proxy_id") or "external-proxy"),
            session_id=str(payload.get("session_id") or "handoff-session"),
            provider=str(payload.get("provider") or "sheerid"),
            origin_url=str(payload.get("origin_url") or ""),
            resolved_exit_ip=(
                str(payload["resolved_exit_ip"]) if payload.get("resolved_exit_ip") else None
            ),
            csrf_headers={str(k): str(v) for k, v in (payload.get("csrf_headers") or {}).items()},
            impersonate_candidates=cands,
            minted_at=float(payload.get("minted_at") or time.time()),
            gateway_base_url=(
                str(payload["gateway_base_url"]) if payload.get("gateway_base_url") else None
            ),
            api_headers=api_headers,
        )

    def save_json_file(self, target_path: Path | str) -> Path:
        """Atomically persists the handoff bundle with `0o600` owner-only permissions."""
        path = Path(target_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        encoded = json.dumps(self.to_dict(), separators=(",", ":")).encode("utf-8")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, encoded)
        finally:
            os.close(fd)
        os.replace(tmp, path)
        return path

    @classmethod
    def load_json_file(
        cls,
        source_path: Path | str,
        *,
        api_headers: Optional[Dict[str, str]] = None,
    ) -> "CurlCffiHandoffBundle":
        raw = json.loads(Path(source_path).read_text(encoding="utf-8"))
        return cls.from_dict(raw, api_headers=api_headers)


def export_curl_cffi_handoff_sync(
    context: Any,
    page: Any,
    *,
    playwright_proxy: Mapping[str, str],
    proxy_id: str = "external-proxy",
    session_id: str = "handoff-session",
    provider: str = "sheerid",
    resolved_exit_ip: Optional[str] = None,
    csrf_meta_names: Sequence[str] = ("csrf-token", "x-csrf-token", "_csrf"),
    gateway_base_url: Optional[str] = None,
    api_headers: Optional[Dict[str, str]] = None,
    require_sticky_proxy: bool = True,
) -> CurlCffiHandoffBundle:
    proxy_url = build_authenticated_proxy_guard_url(playwright_proxy)
    if require_sticky_proxy:
        _validate_sticky_handoff_proxy_url(proxy_url)
    ident = page.evaluate(BROWSER_IDENTITY_EXTRACT_EVAL_JS, list(csrf_meta_names)) or {}
    cookies = list(context.cookies() or [])
    ua = str(ident.get("userAgent") or "")
    return CurlCffiHandoffBundle(
        user_agent=ua,
        accept_language=str(ident.get("acceptLanguage") or "en-US,en;q=0.9"),
        cookies=cookies,
        proxy_url=proxy_url,
        proxy_id=proxy_id,
        session_id=session_id,
        provider=provider,
        origin_url=str(ident.get("originUrl") or ""),
        resolved_exit_ip=resolved_exit_ip,
        csrf_headers={str(k): str(v) for k, v in (ident.get("csrfHeaders") or {}).items()},
        impersonate_candidates=derive_firefox_impersonate_candidates(ua),
        gateway_base_url=gateway_base_url,
        api_headers=api_headers,
    )


async def export_curl_cffi_handoff_async(
    context: Any,
    page: Any,
    *,
    playwright_proxy: Mapping[str, str],
    proxy_id: str = "external-proxy",
    session_id: str = "handoff-session",
    provider: str = "sheerid",
    resolved_exit_ip: Optional[str] = None,
    csrf_meta_names: Sequence[str] = ("csrf-token", "x-csrf-token", "_csrf"),
    gateway_base_url: Optional[str] = None,
    api_headers: Optional[Dict[str, str]] = None,
    require_sticky_proxy: bool = True,
) -> CurlCffiHandoffBundle:
    proxy_url = build_authenticated_proxy_guard_url(playwright_proxy)
    if require_sticky_proxy:
        _validate_sticky_handoff_proxy_url(proxy_url)
    ident = (await page.evaluate(BROWSER_IDENTITY_EXTRACT_EVAL_JS, list(csrf_meta_names))) or {}
    cookies = list((await context.cookies()) or [])
    ua = str(ident.get("userAgent") or "")
    return CurlCffiHandoffBundle(
        user_agent=ua,
        accept_language=str(ident.get("acceptLanguage") or "en-US,en;q=0.9"),
        cookies=cookies,
        proxy_url=proxy_url,
        proxy_id=proxy_id,
        session_id=session_id,
        provider=provider,
        origin_url=str(ident.get("originUrl") or ""),
        resolved_exit_ip=resolved_exit_ip,
        csrf_headers={str(k): str(v) for k, v in (ident.get("csrfHeaders") or {}).items()},
        impersonate_candidates=derive_firefox_impersonate_candidates(ua),
        gateway_base_url=gateway_base_url,
        api_headers=api_headers,
    )


def _normalize_weak_etag(token: str) -> str:
    t = token.strip()
    if t.startswith(("W/", "w/")):
        t = t[2:].strip()
    return t


def _if_none_match_matches_etag(inm_header: str, cached_etag: str) -> bool:
    target = _normalize_weak_etag(cached_etag)
    if not target:
        return False
    for part in inm_header.split(","):
        p = part.strip()
        if not p or p == "*":
            continue
        if _normalize_weak_etag(p) == target:
            return True
    return False


def _effective_port(parts: urllib.parse.SplitResult) -> Optional[int]:
    if parts.port is not None:
        return parts.port
    scheme = (parts.scheme or "").lower()
    if scheme == "https":
        return 443
    if scheme == "http":
        return 80
    return None


def _is_same_origin(origin_url: str, target_url: str) -> bool:
    if not origin_url or not target_url:
        return False
    try:
        orig = urllib.parse.urlsplit(origin_url)
        targ = urllib.parse.urlsplit(target_url)
    except ValueError:
        return False
    if not (orig.scheme and orig.hostname and targ.scheme and targ.hostname):
        return False
    return (
        orig.scheme.lower() == targ.scheme.lower()
        and orig.hostname.lower().rstrip(".") == targ.hostname.lower().rstrip(".")
        and _effective_port(orig) == _effective_port(targ)
    )


def _is_impersonate_error(exc: Exception) -> bool:
    cls_name = type(exc).__name__.lower()
    if "impersonat" in cls_name:
        return True
    msg = str(exc).lower()
    return "impersonat" in msg and (
        "not support" in msg or "unsupported" in msg or "invalid" in msg or "unknown" in msg
    )


def _populate_curl_cffi_cookies(jar: Any, cookies: Sequence[Mapping[str, Any]]) -> None:
    now = time.time()
    for c in cookies:
        name = str(c.get("name") or "").strip()
        if not name:
            continue
        exp_raw = c.get("expires", -1)
        try:
            exp = float(exp_raw) if exp_raw is not None else -1.0
        except (TypeError, ValueError):
            exp = -1.0
        if exp > 0 and exp <= now:
            continue
        val = str(c.get("value") or "")
        domain = str(c.get("domain") or "").strip()
        path = str(c.get("path") or "/")
        secure = bool(c.get("secure"))
        expires_int: Optional[int] = int(exp) if exp > 0 else None
        underlying = getattr(jar, "jar", jar if isinstance(jar, http.cookiejar.CookieJar) else None)
        if underlying is not None and hasattr(underlying, "set_cookie"):
            cookie_obj = http.cookiejar.Cookie(
                version=0,
                name=name,
                value=val,
                port=None,
                port_specified=False,
                domain=domain,
                domain_specified=bool(domain),
                domain_initial_dot=domain.startswith("."),
                path=path,
                path_specified=bool(path),
                secure=secure,
                expires=expires_int,
                discard=(expires_int is None),
                comment=None,
                comment_url=None,
                rest={},
                rfc2109=False,
            )
            underlying.set_cookie(cookie_obj)
            continue
        if not hasattr(jar, "set"):
            jar[name] = val
            continue
        try:
            if domain:
                jar.set(name, val, domain=domain, path=path, secure=secure)
            else:
                jar.set(name, val, path=path, secure=secure)
        except TypeError:
            try:
                if domain:
                    jar.set(name, val, domain=domain, path=path)
                else:
                    jar.set(name, val, path=path)
            except TypeError:
                jar[name] = val


def _open_session_from_candidates(
    session_cls: Any,
    candidates: Sequence[str],
    start_index: int,
    proxies: Optional[Dict[str, str]],
    headers: Dict[str, str],
) -> Tuple[Any, str, int]:
    last_err: Optional[Exception] = None
    for idx in range(start_index, len(candidates)):
        imp = candidates[idx]
        try:
            sess = session_cls(impersonate=imp, proxies=proxies, headers=headers)
            return sess, imp, idx
        except Exception as exc:
            last_err = exc
    if last_err is not None:
        raise HybridFlowError(
            f"None of the Firefox impersonation profiles {list(candidates)} are supported by curl_cffi: {last_err}"
        ) from last_err
    raise HybridFlowError("Empty impersonate_candidates list")


def _select_supported_curl_cffi_session(
    session_cls: Any,
    candidates: Sequence[str],
    proxies: Optional[Dict[str, str]],
    headers: Dict[str, str],
) -> Tuple[Any, str]:
    sess, imp, _ = _open_session_from_candidates(session_cls, candidates, 0, proxies, headers)
    return sess, imp


def _cookie_obj_to_dict(c: Any) -> Dict[str, Any]:
    """Converts a single `http.cookiejar.Cookie` into a normalized bundle cookie dict."""
    return {
        "name": str(c.name),
        "value": str(c.value or ""),
        "domain": str(getattr(c, "domain", "") or ""),
        "path": str(getattr(c, "path", "/") or "/"),
        "secure": bool(getattr(c, "secure", False)),
        "expires": float(c.expires) if getattr(c, "expires", None) else -1.0,
    }


def _extract_cookies_from_jar(jar: Any, origin_url: str) -> list[Dict[str, Any]]:
    """Extracts normalized cookie dicts from a `curl_cffi` jar, `CookieJar`, or dict-like mock."""
    underlying = getattr(jar, "jar", None)
    cookie_jar = (
        underlying
        if isinstance(underlying, http.cookiejar.CookieJar)
        else (jar if isinstance(jar, http.cookiejar.CookieJar) else None)
    )
    if cookie_jar is not None:
        return [_cookie_obj_to_dict(c) for c in cookie_jar]
    if not hasattr(jar, "items"):
        return []
    origin_host = (urllib.parse.urlsplit(origin_url).hostname or "").lower()
    is_https = origin_url.lower().startswith("https://")
    extracted: list[Dict[str, Any]] = []
    for k, v in jar.items():
        name = str(k or "").strip()
        if not name:
            continue
        extracted.append(
            {
                "name": name,
                "value": str(v or ""),
                "domain": origin_host,
                "path": "/",
                "secure": is_https,
                "expires": -1.0,
            }
        )
    return extracted


def _cookie_domains_match(existing_dom: str, item_dom: str) -> bool:
    return (
        not item_dom
        or existing_dom == item_dom
        or existing_dom.lstrip(".") == item_dom.lstrip(".")
    )


def _bundle_cookie_matches(existing: Dict[str, Any], name: str, dom_low: str, path: str) -> bool:
    if str(existing.get("name") or "") != name:
        return False
    ex_dom = str(existing.get("domain") or "").lower()
    ex_path = str(existing.get("path") or "/")
    return _cookie_domains_match(ex_dom, dom_low) and (ex_path == path or not path)


def _upsert_bundle_cookie(bundle_cookies: list[Dict[str, Any]], item: Dict[str, Any]) -> bool:
    """Updates an existing matching `(name, domain, path)` cookie or appends a new one."""
    name = item["name"]
    dom_low = item["domain"].lower()
    path = item["path"]
    existing = next((c for c in bundle_cookies if _bundle_cookie_matches(c, name, dom_low, path)), None)
    if existing is None:
        bundle_cookies.append(item)
        return True
    exp = item["expires"]
    changed = existing.get("value") != item["value"] or (exp > 0 and existing.get("expires") != exp)
    if changed:
        existing["value"] = item["value"]
        if exp > 0:
            existing["expires"] = exp
    return changed


class _BaseCurlCffiHandoffRunner:
    """Shared response parsing, Cloudflare re-challenge guard, and Proxy Guard telemetry."""

    def __init__(
        self,
        bundle: CurlCffiHandoffBundle,
        *,
        circuit_breaker: Optional[Consecutive403CircuitBreaker] = None,
        session_factory: Any = None,
    ) -> None:
        self.bundle = bundle
        self.circuit_breaker = circuit_breaker or Consecutive403CircuitBreaker()
        self._session_factory = session_factory
        self.selected_impersonate: str = ""
        self.requests_made: int = 0
        self.wire_bytes_estimated: int = 0
        self.etag_revalidations: int = 0
        self.last_status_code: Optional[int] = None
        self._succeeded: bool = False
        self._etag_cache: Dict[str, Tuple[str, str, Any]] = {}

    def mark_succeeded(self) -> None:
        self._succeeded = True

    def _prepare_headers_and_etag(
        self,
        method: str,
        url: str,
        headers: Optional[Mapping[str, str]],
    ) -> Tuple[Dict[str, str], Optional[Tuple[str, str, Any]]]:
        merged = self.bundle.default_request_headers(target_url=url, extra=headers)
        validated_entry: Optional[Tuple[str, str, Any]] = None
        if method.upper() == "GET":
            cached_entry = self._etag_cache.get(url)
            if cached_entry is not None:
                etag_val = cached_entry[0]
                existing_inm = next(
                    (str(v) for k, v in merged.items() if k.lower() == "if-none-match"),
                    None,
                )
                if existing_inm is None:
                    merged["If-None-Match"] = etag_val
                    validated_entry = cached_entry
                elif _if_none_match_matches_etag(existing_inm, etag_val):
                    validated_entry = cached_entry
        return merged, validated_entry

    def _prepare_headers(
        self,
        method: str,
        url: str,
        headers: Optional[Mapping[str, str]],
    ) -> Dict[str, str]:
        merged, _ = self._prepare_headers_and_etag(method, url, headers)
        return merged

    def _ingest_curl_response(
        self,
        method: str,
        target_url: str,
        resp: Any,
        elapsed_ms: float,
        *,
        validated_etag_entry: Optional[Tuple[str, str, Any]] = None,
    ) -> InPageFetchResult:
        status = int(getattr(resp, "status_code", 0) or 0)
        raw_hdrs = getattr(resp, "headers", None) or {}
        hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
        text = str(getattr(resp, "text", "") or "")
        final_url = str(getattr(resp, "url", "") or target_url)

        if is_cloudflare_rechallenge_response(status, hdrs, text):
            self.last_status_code = status
            raise CloudflareRechallengeError(
                f"Cloudflare re-challenged curl_cffi handoff on '{final_url}' (HTTP {status}); "
                f"re-bootstrap Camoufox to mint a fresh cf_clearance."
            )

        parsed_json: Any = None
        restored_304 = False
        if method.upper() == "GET" and status == 304 and validated_etag_entry is not None:
            resp_etag = hdrs.get("etag", "").strip()
            if not resp_etag or _normalize_weak_etag(resp_etag) == _normalize_weak_etag(
                validated_etag_entry[0]
            ):
                _, prev_text, prev_json = validated_etag_entry
                text = prev_text
                parsed_json = prev_json
                self.etag_revalidations += 1
                restored_304 = True
        if not restored_304:
            ctype = hdrs.get("content-type", "").lower()
            if text and ("json" in ctype or text[:1] in ("{", "[")):
                try:
                    parsed_json = json.loads(text)
                except ValueError:
                    parsed_json = None
            if method.upper() == "GET" and status == 200:
                etag = hdrs.get("etag", "").strip()
                if etag:
                    self._etag_cache[target_url] = (etag, text, parsed_json)

        cl = int(hdrs.get("content-length", "0") or 0) if hdrs.get("content-length", "").isdigit() else 0
        est_wire = 240 if status == 304 else (cl if cl > 0 else int(len(text) * 0.42) + 280)
        self.requests_made += 1
        self.wire_bytes_estimated += est_wire
        if status > 0:
            self.last_status_code = status

        host_key = (urllib.parse.urlsplit(final_url).hostname or target_url).lower()
        self.circuit_breaker.record_outcome(
            host_key,
            self.bundle.proxy_id,
            status,
            headers_lower=hdrs,
        )
        return InPageFetchResult(
            url=final_url,
            status=status,
            ok=(200 <= status < 400),
            headers=hdrs,
            text=text,
            json_data=parsed_json,
            wire_bytes_estimated=est_wire,
            elapsed_ms=round(elapsed_ms, 2),
            error=None,
        )

    def _sync_cookies_back_to_bundle(self, session: Any = None) -> int:
        """
        Synchronizes rotated cookies (such as Cloudflare `__cf_bm` refreshed via `Set-Cookie`
        responses) from `session.cookies` back into `self.bundle.cookies` (`R4-4`).
        """
        sess = session if session is not None else getattr(self, "_session", None)
        jar = getattr(sess, "cookies", None) if sess is not None else None
        if jar is None:
            return 0
        extracted = _extract_cookies_from_jar(jar, self.bundle.origin_url)
        return sum(1 for item in extracted if _upsert_bundle_cookie(self.bundle.cookies, item))

    def _report_on_close_sync(self, exc_type: Any, exc_val: Any) -> None:
        if not self.bundle.gateway_base_url or self.bundle.proxy_id == "external-proxy":
            return
        ok = self._succeeded and exc_type is None
        stats = SessionBandwidthStats(
            session_id=f"{self.bundle.session_id}:curl_cffi",
            etag_revalidations=self.etag_revalidations,
        )
        try:
            report_proxy_guard_session(
                self.bundle.gateway_base_url,
                proxy_id=self.bundle.proxy_id,
                stats=stats,
                success=ok,
                status_code=self.last_status_code,
                provider=self.bundle.provider,
                error_reason=str(exc_val) if exc_val is not None else None,
                exit_ip=self.bundle.resolved_exit_ip,
                api_headers=self.bundle.api_headers,
            )
        except Exception:
            pass


class CurlCffiHandoffRunner(_BaseCurlCffiHandoffRunner):
    """
    Synchronous Firefox-TLS-impersonated `curl_cffi` runner reusing an exported Camoufox
    `CurlCffiHandoffBundle` (`~2 KB` wire overhead per call, 0 MB browser background traffic).
    """

    def __init__(
        self,
        bundle: CurlCffiHandoffBundle,
        *,
        circuit_breaker: Optional[Consecutive403CircuitBreaker] = None,
        session_factory: Any = None,
        session_pool: Any = None,
    ) -> None:
        super().__init__(bundle, circuit_breaker=circuit_breaker, session_factory=session_factory)
        self._session: Any = None
        self._resolved_session_cls: Any = None
        self._proxies: Optional[Dict[str, str]] = None
        self._base_headers: Dict[str, str] = {}
        self._candidate_index: int = 0
        self._session_pool: Any = session_pool
        self._pool_key: Any = None

    def __enter__(self) -> "CurlCffiHandoffRunner":
        if self.bundle.is_expired():
            raise CloudflareRechallengeError("Handoff bundle expired before curl_cffi start")
        if self._session_pool is not None:
            self._session, self.selected_impersonate, self._pool_key = self._session_pool.acquire(
                self.bundle,
                session_factory=self._session_factory,
            )
            return self
        sess_cls = self._session_factory
        if sess_cls is None:
            from curl_cffi.requests import Session as CurlSession

            sess_cls = CurlSession
        self._resolved_session_cls = sess_cls
        self._proxies = (
            {"http": self.bundle.proxy_url, "https": self.bundle.proxy_url}
            if self.bundle.proxy_url
            else None
        )
        self._base_headers = self.bundle.default_request_headers()
        self._session, self.selected_impersonate, self._candidate_index = (
            _open_session_from_candidates(
                sess_cls,
                self.bundle.impersonate_candidates,
                0,
                self._proxies,
                self._base_headers,
            )
        )
        _populate_curl_cffi_cookies(self._session.cookies, self.bundle.cookies)
        return self

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        json_body: Any = None,
        data: Any = None,
        timeout_secs: float = 20.0,
    ) -> InPageFetchResult:
        req_hdrs, validated_entry = self._prepare_headers_and_etag(method, url, headers)
        while True:
            started = time.perf_counter()
            try:
                resp = self._session.request(
                    method.upper(),
                    url,
                    headers=req_hdrs,
                    json=json_body,
                    data=data,
                    timeout=timeout_secs,
                )
                break
            except Exception as exc:
                if self.requests_made == 0 and _is_impersonate_error(exc):
                    if self._session is not None and hasattr(self._session, "close"):
                        try:
                            self._session.close()
                        except Exception:
                            pass
                    next_idx = self._candidate_index + 1
                    if next_idx < len(self.bundle.impersonate_candidates):
                        self._session, self.selected_impersonate, self._candidate_index = (
                            _open_session_from_candidates(
                                self._resolved_session_cls,
                                self.bundle.impersonate_candidates,
                                next_idx,
                                self._proxies,
                                self._base_headers,
                            )
                        )
                        _populate_curl_cffi_cookies(self._session.cookies, self.bundle.cookies)
                        continue
                    raise HybridFlowError(
                        f"None of the Firefox impersonation profiles {list(self.bundle.impersonate_candidates)} are supported by curl_cffi: {exc}"
                    ) from exc
                raise
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        result = self._ingest_curl_response(
            method,
            url,
            resp,
            elapsed_ms,
            validated_etag_entry=validated_entry,
        )
        self._sync_cookies_back_to_bundle(self._session)
        return result

    def get_json(
        self,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        timeout_secs: float = 20.0,
    ) -> Tuple[int, Any]:
        res = self.request("GET", url, headers=headers, timeout_secs=timeout_secs)
        return res.status, res.json_data

    def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: Optional[Mapping[str, str]] = None,
        timeout_secs: float = 20.0,
    ) -> Tuple[int, Any]:
        res = self.request(
            "POST",
            url,
            headers=headers,
            json_body=payload,
            timeout_secs=timeout_secs,
        )
        return res.status, res.json_data

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            self._sync_cookies_back_to_bundle(self._session)
            self._report_on_close_sync(exc_type, exc_val)
        finally:
            if self._session_pool is not None and self._session is not None:
                healthy = exc_type is None
                self._session_pool.release(self._pool_key, self._session, healthy=healthy)
                self._session = None
            elif self._session is not None and hasattr(self._session, "close"):
                try:
                    self._session.close()
                except Exception:
                    pass


class AsyncCurlCffiHandoffRunner(_BaseCurlCffiHandoffRunner):
    """Asynchronous Firefox-TLS-impersonated `curl_cffi.requests.AsyncSession` handoff runner."""

    def __init__(
        self,
        bundle: CurlCffiHandoffBundle,
        *,
        circuit_breaker: Optional[Consecutive403CircuitBreaker] = None,
        session_factory: Any = None,
        session_pool: Any = None,
    ) -> None:
        super().__init__(bundle, circuit_breaker=circuit_breaker, session_factory=session_factory)
        self._session: Any = None
        self._resolved_session_cls: Any = None
        self._proxies: Optional[Dict[str, str]] = None
        self._base_headers: Dict[str, str] = {}
        self._candidate_index: int = 0
        self._session_pool: Any = session_pool
        self._pool_key: Any = None

    async def __aenter__(self) -> "AsyncCurlCffiHandoffRunner":
        if self.bundle.is_expired():
            raise CloudflareRechallengeError("Handoff bundle expired before async curl_cffi start")
        if self._session_pool is not None:
            self._session, self.selected_impersonate, self._pool_key = (
                await self._session_pool.acquire(
                    self.bundle,
                    session_factory=self._session_factory,
                )
            )
            return self
        sess_cls = self._session_factory
        if sess_cls is None:
            from curl_cffi.requests import AsyncSession as AsyncCurlSession

            sess_cls = AsyncCurlSession
        self._resolved_session_cls = sess_cls
        self._proxies = (
            {"http": self.bundle.proxy_url, "https": self.bundle.proxy_url}
            if self.bundle.proxy_url
            else None
        )
        self._base_headers = self.bundle.default_request_headers()
        self._session, self.selected_impersonate, self._candidate_index = (
            _open_session_from_candidates(
                sess_cls,
                self.bundle.impersonate_candidates,
                0,
                self._proxies,
                self._base_headers,
            )
        )
        _populate_curl_cffi_cookies(self._session.cookies, self.bundle.cookies)
        return self

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        json_body: Any = None,
        data: Any = None,
        timeout_secs: float = 20.0,
    ) -> InPageFetchResult:
        req_hdrs, validated_entry = self._prepare_headers_and_etag(method, url, headers)
        while True:
            started = time.perf_counter()
            try:
                resp = await self._session.request(
                    method.upper(),
                    url,
                    headers=req_hdrs,
                    json=json_body,
                    data=data,
                    timeout=timeout_secs,
                )
                break
            except Exception as exc:
                if self.requests_made == 0 and _is_impersonate_error(exc):
                    if self._session is not None and hasattr(self._session, "close"):
                        try:
                            res_close = self._session.close()
                            if asyncio.iscoroutine(res_close):
                                await res_close
                        except Exception:
                            pass
                    next_idx = self._candidate_index + 1
                    if next_idx < len(self.bundle.impersonate_candidates):
                        self._session, self.selected_impersonate, self._candidate_index = (
                            _open_session_from_candidates(
                                self._resolved_session_cls,
                                self.bundle.impersonate_candidates,
                                next_idx,
                                self._proxies,
                                self._base_headers,
                            )
                        )
                        _populate_curl_cffi_cookies(self._session.cookies, self.bundle.cookies)
                        continue
                    raise HybridFlowError(
                        f"None of the Firefox impersonation profiles {list(self.bundle.impersonate_candidates)} are supported by curl_cffi: {exc}"
                    ) from exc
                raise
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        result = self._ingest_curl_response(
            method,
            url,
            resp,
            elapsed_ms,
            validated_etag_entry=validated_entry,
        )
        self._sync_cookies_back_to_bundle(self._session)
        return result

    async def get_json(
        self,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        timeout_secs: float = 20.0,
    ) -> Tuple[int, Any]:
        res = await self.request("GET", url, headers=headers, timeout_secs=timeout_secs)
        return res.status, res.json_data

    async def post_json(
        self,
        url: str,
        payload: Any,
        *,
        headers: Optional[Mapping[str, str]] = None,
        timeout_secs: float = 20.0,
    ) -> Tuple[int, Any]:
        res = await self.request(
            "POST",
            url,
            headers=headers,
            json_body=payload,
            timeout_secs=timeout_secs,
        )
        return res.status, res.json_data

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        try:
            self._sync_cookies_back_to_bundle(self._session)
            await asyncio.to_thread(self._report_on_close_sync, exc_type, exc_val)
        finally:
            if self._session_pool is not None and self._session is not None:
                healthy = exc_type is None
                await self._session_pool.release(self._pool_key, self._session, healthy=healthy)
                self._session = None
            elif self._session is not None and hasattr(self._session, "close"):
                try:
                    res = self._session.close()
                    if asyncio.iscoroutine(res):
                        await res
                except Exception:
                    pass
