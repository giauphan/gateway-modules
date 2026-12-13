"""
Sticky HTTP/2 + TLS Session Pool, Early-Abort HTML Prefix Extractor, and
3-Tier Waterfall Escalation Runner (Tier-0 ISP/DC -> Tier-1 Cached Bundle -> Tier-2 Camoufox RESI).

Clean Architecture: Client Automation Runtime Adapter (`proxy-guard` Workstream B).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import threading
import time
from typing import Any, Callable, Dict, Literal, Mapping, Optional, Pattern, Tuple
import urllib.parse

if "CurlCffiHandoffBundle" not in globals():
    from camoufox_hybrid_bootstrap import (  # type: ignore[import-not-found]
        AsyncCurlCffiHandoffRunner,
        AsyncHybridCamoufoxSession,
        CloudflareRechallengeError,
        CurlCffiHandoffBundle,
        CurlCffiHandoffRunner,
        HybridBootstrapConfig,
        HybridFlowError,
        SyncHybridCamoufoxSession,
        _open_session_from_candidates,
        _populate_curl_cffi_cookies,
        export_curl_cffi_handoff_async,
        export_curl_cffi_handoff_sync,
    )

PoolKey = Tuple[str, str]


class StickyCurlSessionPool:
    """
    Reuses live `curl_cffi.requests.Session` instances keyed by `(proxy_url, impersonate_profile)`
    across consecutive API calls on a sticky proxy lease (default TTL 14m), avoiding 4–7 KB
    TLS 1.3 certificate handshake overhead per call and preserving a single HTTP/2 multiplex socket.
    """

    def __init__(self, *, idle_ttl_secs: float = 840.0, max_sessions: int = 32) -> None:
        self.idle_ttl_secs = max(30.0, float(idle_ttl_secs))
        self.max_sessions = max(1, int(max_sessions))
        self._lock = threading.RLock()
        self._idle: Dict[PoolKey, Tuple[Any, float]] = {}
        self.sessions_created: int = 0
        self.sessions_reused: int = 0
        self.sessions_evicted: int = 0

    def _evict_expired_locked(self, now: float) -> None:
        expired = [k for k, (_, ts) in self._idle.items() if (now - ts) >= self.idle_ttl_secs]
        for k in expired:
            sess, _ = self._idle.pop(k)
            self.sessions_evicted += 1
            self._close_quietly(sess)

    @staticmethod
    def _close_quietly(sess: Any) -> None:
        if sess is not None and hasattr(sess, "close"):
            try:
                sess.close()
            except Exception:
                pass

    def acquire(
        self,
        bundle: CurlCffiHandoffBundle,
        *,
        session_factory: Any = None,
    ) -> Tuple[Any, str, PoolKey]:
        proxy_key = bundle.proxy_url or ""
        now = time.monotonic()
        with self._lock:
            self._evict_expired_locked(now)
            for cand in bundle.impersonate_candidates:
                key: PoolKey = (proxy_key, cand)
                entry = self._idle.pop(key, None)
                if entry is not None:
                    sess, _ = entry
                    _populate_curl_cffi_cookies(sess.cookies, bundle.cookies)
                    self.sessions_reused += 1
                    return sess, cand, key

        sess_cls = session_factory
        if sess_cls is None:
            from curl_cffi.requests import Session as CurlSession

            sess_cls = CurlSession
        proxies = (
            {"http": bundle.proxy_url, "https": bundle.proxy_url} if bundle.proxy_url else None
        )
        headers = bundle.default_request_headers()
        sess, selected_imp, _ = _open_session_from_candidates(
            sess_cls,
            bundle.impersonate_candidates,
            0,
            proxies,
            headers,
        )
        _populate_curl_cffi_cookies(sess.cookies, bundle.cookies)
        with self._lock:
            self.sessions_created += 1
        return sess, selected_imp, (proxy_key, selected_imp)

    def release(self, pool_key: PoolKey, session: Any, *, healthy: bool = True) -> None:
        if session is None:
            return
        if not healthy:
            with self._lock:
                self.sessions_evicted += 1
            self._close_quietly(session)
            return
        now = time.monotonic()
        evicted: Optional[Any] = None
        with self._lock:
            self._evict_expired_locked(now)
            prev = self._idle.pop(pool_key, None)
            if prev is not None:
                evicted = prev[0]
            elif len(self._idle) >= self.max_sessions:
                oldest_key = min(self._idle.items(), key=lambda kv: kv[1][1])[0]
                evicted = self._idle.pop(oldest_key)[0]
                self.sessions_evicted += 1
            self._idle[pool_key] = (session, now)
        if evicted is not None and evicted is not session:
            self._close_quietly(evicted)

    def close_all(self) -> None:
        with self._lock:
            items = list(self._idle.values())
            self._idle.clear()
        for sess, _ in items:
            self._close_quietly(sess)


class AsyncStickyCurlSessionPool:
    """Async counterpart of `StickyCurlSessionPool` for `curl_cffi.requests.AsyncSession`."""

    def __init__(self, *, idle_ttl_secs: float = 840.0, max_sessions: int = 32) -> None:
        self.idle_ttl_secs = max(30.0, float(idle_ttl_secs))
        self.max_sessions = max(1, int(max_sessions))
        self._lock = asyncio.Lock()
        self._idle: Dict[PoolKey, Tuple[Any, float]] = {}
        self.sessions_created: int = 0
        self.sessions_reused: int = 0
        self.sessions_evicted: int = 0

    @staticmethod
    async def _aclose_quietly(sess: Any) -> None:
        if sess is not None and hasattr(sess, "close"):
            try:
                res = sess.close()
                if asyncio.iscoroutine(res):
                    await res
            except Exception:
                pass

    async def acquire(
        self,
        bundle: CurlCffiHandoffBundle,
        *,
        session_factory: Any = None,
    ) -> Tuple[Any, str, PoolKey]:
        proxy_key = bundle.proxy_url or ""
        now = time.monotonic()
        expired_sessions: list[Any] = []
        async with self._lock:
            for k in [k for k, (_, ts) in self._idle.items() if (now - ts) >= self.idle_ttl_secs]:
                expired_sessions.append(self._idle.pop(k)[0])
                self.sessions_evicted += 1
            for cand in bundle.impersonate_candidates:
                key: PoolKey = (proxy_key, cand)
                entry = self._idle.pop(key, None)
                if entry is not None:
                    sess, _ = entry
                    _populate_curl_cffi_cookies(sess.cookies, bundle.cookies)
                    self.sessions_reused += 1
                    for exp_s in expired_sessions:
                        await self._aclose_quietly(exp_s)
                    return sess, cand, key

        for exp_s in expired_sessions:
            await self._aclose_quietly(exp_s)

        sess_cls = session_factory
        if sess_cls is None:
            from curl_cffi.requests import AsyncSession as AsyncCurlSession

            sess_cls = AsyncCurlSession
        proxies = (
            {"http": bundle.proxy_url, "https": bundle.proxy_url} if bundle.proxy_url else None
        )
        headers = bundle.default_request_headers()
        sess, selected_imp, _ = _open_session_from_candidates(
            sess_cls,
            bundle.impersonate_candidates,
            0,
            proxies,
            headers,
        )
        _populate_curl_cffi_cookies(sess.cookies, bundle.cookies)
        async with self._lock:
            self.sessions_created += 1
        return sess, selected_imp, (proxy_key, selected_imp)

    async def release(self, pool_key: PoolKey, session: Any, *, healthy: bool = True) -> None:
        if session is None:
            return
        if not healthy:
            async with self._lock:
                self.sessions_evicted += 1
            await self._aclose_quietly(session)
            return
        now = time.monotonic()
        evicted: Optional[Any] = None
        async with self._lock:
            prev = self._idle.pop(pool_key, None)
            if prev is not None:
                evicted = prev[0]
            elif len(self._idle) >= self.max_sessions:
                oldest_key = min(self._idle.items(), key=lambda kv: kv[1][1])[0]
                evicted = self._idle.pop(oldest_key)[0]
                self.sessions_evicted += 1
            self._idle[pool_key] = (session, now)
        if evicted is not None and evicted is not session:
            await self._aclose_quietly(evicted)

    async def aclose_all(self) -> None:
        async with self._lock:
            items = list(self._idle.values())
            self._idle.clear()
        for sess, _ in items:
            await self._aclose_quietly(sess)


@dataclass
class HtmlPrefixExtractResult:
    """Result of streaming an HTML document prefix until a regex matches or `max_bytes` is hit."""

    url: str
    status: int
    matched: bool
    match_text: Optional[str]
    match_groups: Tuple[str, ...]
    bytes_read: int
    truncated_early: bool
    headers: Dict[str, str]


def _resolve_session_and_headers(
    runner_or_session: Any,
    url: str,
    headers: Optional[Mapping[str, str]],
) -> Tuple[Any, Dict[str, str]]:
    sess = getattr(runner_or_session, "_session", runner_or_session)
    bundle = getattr(runner_or_session, "bundle", None)
    if bundle is not None and hasattr(bundle, "default_request_headers"):
        req_hdrs = bundle.default_request_headers(target_url=url, extra=headers)
    else:
        req_hdrs = dict(headers or {})
    return sess, req_hdrs


def fetch_html_until_match(
    runner_or_session: Any,
    url: str,
    pattern: Pattern[str] | str,
    *,
    max_bytes: int = 65_536,
    chunk_size: int = 8_192,
    headers: Optional[Mapping[str, str]] = None,
    timeout_secs: float = 15.0,
) -> HtmlPrefixExtractResult:
    """
    Streams an HTML response in `chunk_size` (default 8 KB) blocks and aborts the connection
    immediately once `pattern` matches (e.g. `<meta name="csrf-token">`), saving 85%–95%
    of SSR HTML payload over pay-per-GB RESI proxies.
    """
    compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
    sess, req_hdrs = _resolve_session_and_headers(runner_or_session, url, headers)
    try:
        resp = sess.request("GET", url, headers=req_hdrs, timeout=timeout_secs, stream=True)
    except TypeError:
        resp = sess.request("GET", url, headers=req_hdrs, timeout=timeout_secs)

    status = int(getattr(resp, "status_code", 0) or 0)
    raw_hdrs = getattr(resp, "headers", None) or {}
    hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
    buf = bytearray()
    matched = False
    match_text: Optional[str] = None
    match_groups: Tuple[str, ...] = ()
    truncated_early = False

    try:
        if hasattr(resp, "iter_content"):
            chunk_iter = resp.iter_content(chunk_size=max(512, int(chunk_size)))
        else:
            raw_body = getattr(resp, "content", None)
            if raw_body is None:
                raw_body = str(getattr(resp, "text", "") or "").encode("utf-8")
            step = max(512, int(chunk_size))
            chunk_iter = (raw_body[i : i + step] for i in range(0, len(raw_body), step))

        for chunk in chunk_iter:
            if not chunk:
                continue
            chunk_bytes = chunk.encode("utf-8") if isinstance(chunk, str) else bytes(chunk)
            remaining = max(0, int(max_bytes) - len(buf))
            if remaining <= 0:
                truncated_early = True
                break
            if len(chunk_bytes) > remaining:
                buf.extend(chunk_bytes[:remaining])
                truncated_early = True
            else:
                buf.extend(chunk_bytes)

            m = compiled.search(buf.decode("utf-8", errors="replace"))
            if m is not None:
                matched = True
                match_text = m.group(0)
                match_groups = tuple(g or "" for g in m.groups())
                truncated_early = True
                break
            if len(buf) >= max_bytes:
                truncated_early = True
                break
    finally:
        if hasattr(resp, "close"):
            try:
                resp.close()
            except Exception:
                pass

    return HtmlPrefixExtractResult(
        url=str(getattr(resp, "url", "") or url),
        status=status,
        matched=matched,
        match_text=match_text,
        match_groups=match_groups,
        bytes_read=len(buf),
        truncated_early=truncated_early,
        headers=hdrs,
    )


async def fetch_html_until_match_async(
    runner_or_session: Any,
    url: str,
    pattern: Pattern[str] | str,
    *,
    max_bytes: int = 65_536,
    chunk_size: int = 8_192,
    headers: Optional[Mapping[str, str]] = None,
    timeout_secs: float = 15.0,
) -> HtmlPrefixExtractResult:
    """Async counterpart of `fetch_html_until_match`."""
    compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
    sess, req_hdrs = _resolve_session_and_headers(runner_or_session, url, headers)
    try:
        resp = await sess.request("GET", url, headers=req_hdrs, timeout=timeout_secs, stream=True)
    except TypeError:
        resp = await sess.request("GET", url, headers=req_hdrs, timeout=timeout_secs)

    status = int(getattr(resp, "status_code", 0) or 0)
    raw_hdrs = getattr(resp, "headers", None) or {}
    hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
    buf = bytearray()
    matched = False
    match_text: Optional[str] = None
    match_groups: Tuple[str, ...] = ()
    truncated_early = False

    def _consume_chunk(chunk: Any) -> bool:
        nonlocal matched, match_text, match_groups, truncated_early
        if not chunk:
            return False
        chunk_bytes = chunk.encode("utf-8") if isinstance(chunk, str) else bytes(chunk)
        remaining = max(0, int(max_bytes) - len(buf))
        if remaining <= 0:
            truncated_early = True
            return True
        if len(chunk_bytes) > remaining:
            buf.extend(chunk_bytes[:remaining])
            truncated_early = True
        else:
            buf.extend(chunk_bytes)
        m = compiled.search(buf.decode("utf-8", errors="replace"))
        if m is not None:
            matched = True
            match_text = m.group(0)
            match_groups = tuple(g or "" for g in m.groups())
            truncated_early = True
            return True
        if len(buf) >= max_bytes:
            truncated_early = True
            return True
        return False

    try:
        if hasattr(resp, "aiter_content"):
            async for chunk in resp.aiter_content(chunk_size=max(512, int(chunk_size))):
                if _consume_chunk(chunk):
                    break
        elif hasattr(resp, "iter_content"):
            for chunk in resp.iter_content(chunk_size=max(512, int(chunk_size))):
                if _consume_chunk(chunk):
                    break
        else:
            raw_body = getattr(resp, "content", None)
            if raw_body is None:
                raw_body = str(getattr(resp, "text", "") or "").encode("utf-8")
            step = max(512, int(chunk_size))
            for i in range(0, len(raw_body), step):
                if _consume_chunk(raw_body[i : i + step]):
                    break
    finally:
        if hasattr(resp, "aclose"):
            try:
                await resp.aclose()
            except Exception:
                pass
        elif hasattr(resp, "close"):
            try:
                res = resp.close()
                if asyncio.iscoroutine(res):
                    await res
            except Exception:
                pass

    return HtmlPrefixExtractResult(
        url=str(getattr(resp, "url", "") or url),
        status=status,
        matched=matched,
        match_text=match_text,
        match_groups=match_groups,
        bytes_read=len(buf),
        truncated_early=truncated_early,
        headers=hdrs,
    )


@dataclass
class TieredEscalationConfig:
    """Configuration for 3-tier waterfall escalation (`Tier-0 -> Tier-1 -> Tier-2`)."""

    tier0_proxy_url: Optional[str] = None
    resi_bootstrap_config: Optional[HybridBootstrapConfig] = None
    bundle_cache_dir: Path = Path("./cache/handoff_bundles")
    max_camoufox_escalations: int = 1
    bundle_max_age_secs: float = 1500.0
    tier0_user_agent: str = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:146.0) Gecko/20100101 Firefox/146.0"
    )
    tier0_accept_language: str = "en-US,en;q=0.9"


@dataclass
class TieredExecutionResult:
    """Outcome metadata returned by `TieredEscalationRunner.execute`."""

    value: Any
    tier_used: Literal["tier0_non_resi", "tier1_cached_handoff", "tier2_camoufox_bootstrap"]
    resi_bytes_used: int
    camoufox_launches: int
    bundle_path: Optional[Path] = None


def _is_challenge_escalation_error(exc: Exception) -> bool:
    if isinstance(exc, CloudflareRechallengeError):
        return True
    status = getattr(exc, "status_code", None) or getattr(exc, "status", None)
    if status in (403, 429, 503):
        return True
    msg = str(exc).lower()
    return any(
        tok in msg
        for tok in (
            "cf-mitigated",
            "challenge",
            "datadome",
            "dd-captcha",
            "x-datadome",
            "threatmetrix",
            "http 403",
            "http 503",
        )
    )


def _bundle_cache_path(
    cache_dir: Path,
    entry_url: str,
    country: Optional[str],
    provider: str,
) -> Path:
    host = (urllib.parse.urlsplit(entry_url).hostname or entry_url).lower().strip()
    cc = (country or "").strip().upper()
    key_raw = f"{host}|{cc}|{provider.strip().lower()}".encode("utf-8")
    digest = hashlib.sha256(key_raw).hexdigest()[:24]
    return Path(cache_dir) / f"{digest}.bundle.json"


class TieredEscalationRunner:
    """
    Executes a workflow across 3 cost-ordered tiers:
    - Tier 0 (`0 $/GB`): Non-RESI ISP/Static `curl_cffi` via `StickyCurlSessionPool`.
    - Tier 1 (`~2–5 KB RESI`): Warm cached `CurlCffiHandoffBundle` via `StickyCurlSessionPool`.
    - Tier 2 (One-shot Camoufox Sticky RESI): Launches Camoufox once to solve JS/Turnstile,
      exports and persists the `0o600` bundle, closes Camoufox immediately to reclaim RAM,
      and executes `step_fn` on `StickyCurlSessionPool`.
    """

    def __init__(
        self,
        config: TieredEscalationConfig,
        *,
        session_pool: Optional[StickyCurlSessionPool] = None,
        session_factory: Any = None,
        bootstrap_fn: Optional[Callable[[str, Optional[HybridBootstrapConfig]], CurlCffiHandoffBundle]] = None,
    ) -> None:
        self.config = config
        self.session_pool = session_pool or StickyCurlSessionPool()
        self.session_factory = session_factory
        self._bootstrap_fn = bootstrap_fn

    def _default_bootstrap(
        self,
        entry_url: str,
        cfg: Optional[HybridBootstrapConfig],
    ) -> CurlCffiHandoffBundle:
        eff_cfg = cfg or HybridBootstrapConfig(bootstrap_url=entry_url)
        with SyncHybridCamoufoxSession(eff_cfg, session_id="tier2-bootstrap") as boot:
            return export_curl_cffi_handoff_sync(
                boot.context,
                boot.page,
                playwright_proxy=boot.playwright_proxy,
                proxy_id=boot.proxy_id,
                session_id=boot.session_id,
                provider=eff_cfg.provider,
                resolved_exit_ip=boot.resolved_exit_ip,
                gateway_base_url=boot.gateway_base_url,
                api_headers=boot.api_headers,
            )

    def execute(
        self,
        entry_url: str,
        step_fn: Callable[[CurlCffiHandoffRunner], Any],
    ) -> TieredExecutionResult:
        cfg = self.config
        provider = cfg.resi_bootstrap_config.provider if cfg.resi_bootstrap_config else "default"
        country = cfg.resi_bootstrap_config.country if cfg.resi_bootstrap_config else None
        bpath = _bundle_cache_path(cfg.bundle_cache_dir, entry_url, country, provider)

        # Tier 0: Non-RESI ISP / Static IP ($0/GB)
        if cfg.tier0_proxy_url:
            tier0_bundle = CurlCffiHandoffBundle(
                user_agent=cfg.tier0_user_agent,
                accept_language=cfg.tier0_accept_language,
                cookies=[],
                proxy_url=cfg.tier0_proxy_url,
                proxy_id="tier0-non-resi",
                session_id="tier0",
                provider=provider,
                origin_url=entry_url,
            )
            try:
                with CurlCffiHandoffRunner(
                    tier0_bundle,
                    session_factory=self.session_factory,
                    session_pool=self.session_pool,
                ) as runner:
                    val = step_fn(runner)
                    runner.mark_succeeded()
                return TieredExecutionResult(
                    value=val,
                    tier_used="tier0_non_resi",
                    resi_bytes_used=0,
                    camoufox_launches=0,
                    bundle_path=None,
                )
            except Exception as exc:
                if not _is_challenge_escalation_error(exc):
                    raise

        # Tier 1: Warm cached Sticky RESI curl_cffi handoff bundle
        if bpath.is_file():
            try:
                cached_bundle = CurlCffiHandoffBundle.load_json_file(bpath)
                if not cached_bundle.is_expired(max_age_secs=cfg.bundle_max_age_secs):
                    with CurlCffiHandoffRunner(
                        cached_bundle,
                        session_factory=self.session_factory,
                        session_pool=self.session_pool,
                    ) as runner:
                        val = step_fn(runner)
                        runner.mark_succeeded()
                        resi_bytes = runner.wire_bytes_estimated
                    cached_bundle.save_json_file(bpath)
                    return TieredExecutionResult(
                        value=val,
                        tier_used="tier1_cached_handoff",
                        resi_bytes_used=resi_bytes,
                        camoufox_launches=0,
                        bundle_path=bpath,
                    )
            except Exception as exc:
                if not _is_challenge_escalation_error(exc):
                    raise
                try:
                    bpath.unlink(missing_ok=True)
                except OSError:
                    pass

        # Tier 2: One-shot Camoufox Sticky RESI bootstrap -> close browser -> curl_cffi pool
        if cfg.max_camoufox_escalations <= 0:
            raise HybridFlowError("Camoufox escalation disabled (max_camoufox_escalations <= 0)")
        launcher = self._bootstrap_fn or self._default_bootstrap
        fresh_bundle = launcher(entry_url, cfg.resi_bootstrap_config)
        fresh_bundle.save_json_file(bpath)
        with CurlCffiHandoffRunner(
            fresh_bundle,
            session_factory=self.session_factory,
            session_pool=self.session_pool,
        ) as runner:
            val = step_fn(runner)
            runner.mark_succeeded()
            resi_bytes = runner.wire_bytes_estimated
        fresh_bundle.save_json_file(bpath)
        return TieredExecutionResult(
            value=val,
            tier_used="tier2_camoufox_bootstrap",
            resi_bytes_used=resi_bytes,
            camoufox_launches=1,
            bundle_path=bpath,
        )


class AsyncTieredEscalationRunner:
    """Async counterpart of `TieredEscalationRunner`."""

    def __init__(
        self,
        config: TieredEscalationConfig,
        *,
        session_pool: Optional[AsyncStickyCurlSessionPool] = None,
        session_factory: Any = None,
        bootstrap_fn: Optional[Callable[[str, Optional[HybridBootstrapConfig]], Any]] = None,
    ) -> None:
        self.config = config
        self.session_pool = session_pool or AsyncStickyCurlSessionPool()
        self.session_factory = session_factory
        self._bootstrap_fn = bootstrap_fn

    async def _default_bootstrap(
        self,
        entry_url: str,
        cfg: Optional[HybridBootstrapConfig],
    ) -> CurlCffiHandoffBundle:
        eff_cfg = cfg or HybridBootstrapConfig(bootstrap_url=entry_url)
        async with AsyncHybridCamoufoxSession(eff_cfg, session_id="tier2-bootstrap") as boot:
            return await export_curl_cffi_handoff_async(
                boot.context,
                boot.page,
                playwright_proxy=boot.playwright_proxy,
                proxy_id=boot.proxy_id,
                session_id=boot.session_id,
                provider=eff_cfg.provider,
                resolved_exit_ip=boot.resolved_exit_ip,
                gateway_base_url=boot.gateway_base_url,
                api_headers=boot.api_headers,
            )

    async def execute(
        self,
        entry_url: str,
        step_fn: Callable[[AsyncCurlCffiHandoffRunner], Any],
    ) -> TieredExecutionResult:
        cfg = self.config
        provider = cfg.resi_bootstrap_config.provider if cfg.resi_bootstrap_config else "default"
        country = cfg.resi_bootstrap_config.country if cfg.resi_bootstrap_config else None
        bpath = _bundle_cache_path(cfg.bundle_cache_dir, entry_url, country, provider)

        if cfg.tier0_proxy_url:
            tier0_bundle = CurlCffiHandoffBundle(
                user_agent=cfg.tier0_user_agent,
                accept_language=cfg.tier0_accept_language,
                cookies=[],
                proxy_url=cfg.tier0_proxy_url,
                proxy_id="tier0-non-resi",
                session_id="tier0",
                provider=provider,
                origin_url=entry_url,
            )
            try:
                async with AsyncCurlCffiHandoffRunner(
                    tier0_bundle,
                    session_factory=self.session_factory,
                    session_pool=self.session_pool,
                ) as runner:
                    val = await step_fn(runner)
                    runner.mark_succeeded()
                return TieredExecutionResult(
                    value=val,
                    tier_used="tier0_non_resi",
                    resi_bytes_used=0,
                    camoufox_launches=0,
                    bundle_path=None,
                )
            except Exception as exc:
                if not _is_challenge_escalation_error(exc):
                    raise

        if bpath.is_file():
            try:
                cached_bundle = CurlCffiHandoffBundle.load_json_file(bpath)
                if not cached_bundle.is_expired(max_age_secs=cfg.bundle_max_age_secs):
                    async with AsyncCurlCffiHandoffRunner(
                        cached_bundle,
                        session_factory=self.session_factory,
                        session_pool=self.session_pool,
                    ) as runner:
                        val = await step_fn(runner)
                        runner.mark_succeeded()
                        resi_bytes = runner.wire_bytes_estimated
                    cached_bundle.save_json_file(bpath)
                    return TieredExecutionResult(
                        value=val,
                        tier_used="tier1_cached_handoff",
                        resi_bytes_used=resi_bytes,
                        camoufox_launches=0,
                        bundle_path=bpath,
                    )
            except Exception as exc:
                if not _is_challenge_escalation_error(exc):
                    raise
                try:
                    bpath.unlink(missing_ok=True)
                except OSError:
                    pass

        if cfg.max_camoufox_escalations <= 0:
            raise HybridFlowError("Camoufox escalation disabled (max_camoufox_escalations <= 0)")
        launcher = self._bootstrap_fn or self._default_bootstrap
        fresh_bundle = await launcher(entry_url, cfg.resi_bootstrap_config)
        fresh_bundle.save_json_file(bpath)
        async with AsyncCurlCffiHandoffRunner(
            fresh_bundle,
            session_factory=self.session_factory,
            session_pool=self.session_pool,
        ) as runner:
            val = await step_fn(runner)
            runner.mark_succeeded()
            resi_bytes = runner.wire_bytes_estimated
        fresh_bundle.save_json_file(bpath)
        return TieredExecutionResult(
            value=val,
            tier_used="tier2_camoufox_bootstrap",
            resi_bytes_used=resi_bytes,
            camoufox_launches=1,
            bundle_path=bpath,
        )
