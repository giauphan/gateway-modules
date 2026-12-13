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
from typing import Any, Callable, Dict, Iterator, Literal, Mapping, Optional, Pattern, Tuple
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


def _clear_curl_cffi_cookies(jar: Any) -> None:
    """Clears all cookies from a reused `curl_cffi` or `CookieJar` instance to prevent account bleed."""
    if jar is None:
        return
    underlying = getattr(jar, "jar", None)
    if underlying is not None and hasattr(underlying, "clear"):
        try:
            underlying.clear()
        except Exception:
            pass
    if hasattr(jar, "clear"):
        try:
            jar.clear()
        except Exception:
            pass


def _build_session_proxies(bundle: CurlCffiHandoffBundle) -> Optional[Dict[str, str]]:
    return {"http": bundle.proxy_url, "https": bundle.proxy_url} if bundle.proxy_url else None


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
                    _clear_curl_cffi_cookies(sess.cookies)
                    _populate_curl_cffi_cookies(sess.cookies, bundle.cookies)
                    self.sessions_reused += 1
                    return sess, cand, key

        sess_cls = session_factory
        if sess_cls is None:
            from curl_cffi.requests import Session as CurlSession

            sess_cls = CurlSession
        sess, selected_imp, _ = _open_session_from_candidates(
            sess_cls,
            bundle.impersonate_candidates,
            0,
            _build_session_proxies(bundle),
            bundle.default_request_headers(),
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

    def _pop_expired_locked(self, now: float) -> list[Any]:
        expired_keys = [k for k, (_, ts) in self._idle.items() if (now - ts) >= self.idle_ttl_secs]
        out = [self._idle.pop(k)[0] for k in expired_keys]
        self.sessions_evicted += len(out)
        return out

    async def acquire(
        self,
        bundle: CurlCffiHandoffBundle,
        *,
        session_factory: Any = None,
    ) -> Tuple[Any, str, PoolKey]:
        proxy_key = bundle.proxy_url or ""
        now = time.monotonic()
        reused: Optional[Tuple[Any, str, PoolKey]] = None
        async with self._lock:
            expired_sessions = self._pop_expired_locked(now)
            for cand in bundle.impersonate_candidates:
                key: PoolKey = (proxy_key, cand)
                entry = self._idle.pop(key, None)
                if entry is not None:
                    sess, _ = entry
                    _clear_curl_cffi_cookies(sess.cookies)
                    _populate_curl_cffi_cookies(sess.cookies, bundle.cookies)
                    self.sessions_reused += 1
                    reused = (sess, cand, key)
                    break

        for exp_s in expired_sessions:
            await self._aclose_quietly(exp_s)
        if reused is not None:
            return reused

        sess_cls = session_factory
        if sess_cls is None:
            from curl_cffi.requests import AsyncSession as AsyncCurlSession

            sess_cls = AsyncCurlSession
        sess, selected_imp, _ = _open_session_from_candidates(
            sess_cls,
            bundle.impersonate_candidates,
            0,
            _build_session_proxies(bundle),
            bundle.default_request_headers(),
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


class _HtmlPrefixMatcher:
    """Incremental prefix buffer that halts streaming as soon as `pattern` matches or `max_bytes` is reached."""

    def __init__(self, pattern: Pattern[str] | str, max_bytes: int) -> None:
        self.compiled = re.compile(pattern) if isinstance(pattern, str) else pattern
        self.max_bytes = max(1, int(max_bytes))
        self.buf = bytearray()
        self.matched = False
        self.match_text: Optional[str] = None
        self.match_groups: Tuple[str, ...] = ()
        self.truncated_early = False

    def feed(self, chunk: Any) -> bool:
        """Consumes one chunk and returns `True` when streaming should stop."""
        if not chunk:
            return False
        chunk_bytes = chunk.encode("utf-8") if isinstance(chunk, str) else bytes(chunk)
        remaining = max(0, self.max_bytes - len(self.buf))
        if remaining <= 0:
            self.truncated_early = True
            return True
        if len(chunk_bytes) > remaining:
            self.buf.extend(chunk_bytes[:remaining])
            self.truncated_early = True
        else:
            self.buf.extend(chunk_bytes)

        match = self.compiled.search(self.buf.decode("utf-8", errors="replace"))
        if match is not None:
            self.matched = True
            self.match_text = match.group(0)
            self.match_groups = tuple(g or "" for g in match.groups())
            self.truncated_early = True
            return True
        if len(self.buf) >= self.max_bytes:
            self.truncated_early = True
            return True
        return False

    def to_result(self, url: str, resp: Any) -> HtmlPrefixExtractResult:
        raw_hdrs = getattr(resp, "headers", None) or {}
        hdrs = {str(k).lower(): str(v) for k, v in raw_hdrs.items()}
        return HtmlPrefixExtractResult(
            url=str(getattr(resp, "url", "") or url),
            status=int(getattr(resp, "status_code", 0) or 0),
            matched=self.matched,
            match_text=self.match_text,
            match_groups=self.match_groups,
            bytes_read=len(self.buf),
            truncated_early=self.truncated_early,
            headers=hdrs,
        )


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


def _sync_iter_response_chunks(resp: Any, chunk_size: int) -> Iterator[Any]:
    step = max(512, int(chunk_size))
    if hasattr(resp, "iter_content"):
        return iter(resp.iter_content(chunk_size=step))
    raw_body = getattr(resp, "content", None)
    if raw_body is None:
        raw_body = str(getattr(resp, "text", "") or "").encode("utf-8")
    return (raw_body[i : i + step] for i in range(0, len(raw_body), step))


def _close_response_quietly(resp: Any) -> None:
    if hasattr(resp, "close"):
        try:
            resp.close()
        except Exception:
            pass


async def _aclose_response_quietly(resp: Any) -> None:
    if hasattr(resp, "aclose"):
        try:
            await resp.aclose()
        except Exception:
            pass
        return
    if hasattr(resp, "close"):
        try:
            res = resp.close()
            if asyncio.iscoroutine(res):
                await res
        except Exception:
            pass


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
    matcher = _HtmlPrefixMatcher(pattern, max_bytes)
    sess, req_hdrs = _resolve_session_and_headers(runner_or_session, url, headers)
    try:
        resp = sess.request("GET", url, headers=req_hdrs, timeout=timeout_secs, stream=True)
    except TypeError:
        resp = sess.request("GET", url, headers=req_hdrs, timeout=timeout_secs)

    try:
        for chunk in _sync_iter_response_chunks(resp, chunk_size):
            if matcher.feed(chunk):
                break
    finally:
        _close_response_quietly(resp)
    return matcher.to_result(url, resp)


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
    matcher = _HtmlPrefixMatcher(pattern, max_bytes)
    sess, req_hdrs = _resolve_session_and_headers(runner_or_session, url, headers)
    try:
        resp = await sess.request("GET", url, headers=req_hdrs, timeout=timeout_secs, stream=True)
    except TypeError:
        resp = await sess.request("GET", url, headers=req_hdrs, timeout=timeout_secs)

    try:
        if hasattr(resp, "aiter_content"):
            async for chunk in resp.aiter_content(chunk_size=max(512, int(chunk_size))):
                if matcher.feed(chunk):
                    break
        else:
            for chunk in _sync_iter_response_chunks(resp, chunk_size):
                if matcher.feed(chunk):
                    break
    finally:
        await _aclose_response_quietly(resp)
    return matcher.to_result(url, resp)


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


def _make_tier0_bundle(
    cfg: TieredEscalationConfig,
    entry_url: str,
    provider: str,
) -> CurlCffiHandoffBundle:
    return CurlCffiHandoffBundle(
        user_agent=cfg.tier0_user_agent,
        accept_language=cfg.tier0_accept_language,
        cookies=[],
        proxy_url=cfg.tier0_proxy_url,
        proxy_id="tier0-non-resi",
        session_id="tier0",
        provider=provider,
        origin_url=entry_url,
    )


def _unlink_quietly(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        pass


def _resolve_target_scope(cfg: TieredEscalationConfig, entry_url: str) -> Tuple[str, Path]:
    provider = cfg.resi_bootstrap_config.provider if cfg.resi_bootstrap_config else "default"
    country = cfg.resi_bootstrap_config.country if cfg.resi_bootstrap_config else None
    return provider, _bundle_cache_path(cfg.bundle_cache_dir, entry_url, country, provider)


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

    def _run_with_bundle(
        self,
        bundle: CurlCffiHandoffBundle,
        step_fn: Callable[[CurlCffiHandoffRunner], Any],
    ) -> Tuple[Any, int]:
        with CurlCffiHandoffRunner(
            bundle,
            session_factory=self.session_factory,
            session_pool=self.session_pool,
        ) as runner:
            val = step_fn(runner)
            runner.mark_succeeded()
            return val, runner.wire_bytes_estimated

    def _try_tier0(
        self,
        entry_url: str,
        provider: str,
        step_fn: Callable[[CurlCffiHandoffRunner], Any],
    ) -> Optional[TieredExecutionResult]:
        if not self.config.tier0_proxy_url:
            return None
        try:
            val, _ = self._run_with_bundle(_make_tier0_bundle(self.config, entry_url, provider), step_fn)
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
            return None

    def _try_tier1(
        self,
        bpath: Path,
        step_fn: Callable[[CurlCffiHandoffRunner], Any],
    ) -> Optional[TieredExecutionResult]:
        if not bpath.is_file():
            return None
        try:
            cached_bundle = CurlCffiHandoffBundle.load_json_file(bpath)
            if cached_bundle.is_expired(max_age_secs=self.config.bundle_max_age_secs):
                return None
            val, resi_bytes = self._run_with_bundle(cached_bundle, step_fn)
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
            _unlink_quietly(bpath)
            return None

    def _run_tier2(
        self,
        entry_url: str,
        bpath: Path,
        step_fn: Callable[[CurlCffiHandoffRunner], Any],
    ) -> TieredExecutionResult:
        if self.config.max_camoufox_escalations <= 0:
            raise HybridFlowError("Camoufox escalation disabled (max_camoufox_escalations <= 0)")
        launcher = self._bootstrap_fn or self._default_bootstrap
        fresh_bundle = launcher(entry_url, self.config.resi_bootstrap_config)
        fresh_bundle.save_json_file(bpath)
        val, resi_bytes = self._run_with_bundle(fresh_bundle, step_fn)
        fresh_bundle.save_json_file(bpath)
        return TieredExecutionResult(
            value=val,
            tier_used="tier2_camoufox_bootstrap",
            resi_bytes_used=resi_bytes,
            camoufox_launches=1,
            bundle_path=bpath,
        )

    def execute(
        self,
        entry_url: str,
        step_fn: Callable[[CurlCffiHandoffRunner], Any],
    ) -> TieredExecutionResult:
        provider, bpath = _resolve_target_scope(self.config, entry_url)
        res = self._try_tier0(entry_url, provider, step_fn)
        if res is not None:
            return res
        res = self._try_tier1(bpath, step_fn)
        if res is not None:
            return res
        return self._run_tier2(entry_url, bpath, step_fn)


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

    async def _run_with_bundle(
        self,
        bundle: CurlCffiHandoffBundle,
        step_fn: Callable[[AsyncCurlCffiHandoffRunner], Any],
    ) -> Tuple[Any, int]:
        async with AsyncCurlCffiHandoffRunner(
            bundle,
            session_factory=self.session_factory,
            session_pool=self.session_pool,
        ) as runner:
            val = await step_fn(runner)
            runner.mark_succeeded()
            return val, runner.wire_bytes_estimated

    async def _try_tier0(
        self,
        entry_url: str,
        provider: str,
        step_fn: Callable[[AsyncCurlCffiHandoffRunner], Any],
    ) -> Optional[TieredExecutionResult]:
        if not self.config.tier0_proxy_url:
            return None
        try:
            val, _ = await self._run_with_bundle(
                _make_tier0_bundle(self.config, entry_url, provider),
                step_fn,
            )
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
            return None

    async def _try_tier1(
        self,
        bpath: Path,
        step_fn: Callable[[AsyncCurlCffiHandoffRunner], Any],
    ) -> Optional[TieredExecutionResult]:
        if not bpath.is_file():
            return None
        try:
            cached_bundle = CurlCffiHandoffBundle.load_json_file(bpath)
            if cached_bundle.is_expired(max_age_secs=self.config.bundle_max_age_secs):
                return None
            val, resi_bytes = await self._run_with_bundle(cached_bundle, step_fn)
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
            _unlink_quietly(bpath)
            return None

    async def _run_tier2(
        self,
        entry_url: str,
        bpath: Path,
        step_fn: Callable[[AsyncCurlCffiHandoffRunner], Any],
    ) -> TieredExecutionResult:
        if self.config.max_camoufox_escalations <= 0:
            raise HybridFlowError("Camoufox escalation disabled (max_camoufox_escalations <= 0)")
        launcher = self._bootstrap_fn or self._default_bootstrap
        fresh_bundle = await launcher(entry_url, self.config.resi_bootstrap_config)
        fresh_bundle.save_json_file(bpath)
        val, resi_bytes = await self._run_with_bundle(fresh_bundle, step_fn)
        fresh_bundle.save_json_file(bpath)
        return TieredExecutionResult(
            value=val,
            tier_used="tier2_camoufox_bootstrap",
            resi_bytes_used=resi_bytes,
            camoufox_launches=1,
            bundle_path=bpath,
        )

    async def execute(
        self,
        entry_url: str,
        step_fn: Callable[[AsyncCurlCffiHandoffRunner], Any],
    ) -> TieredExecutionResult:
        provider, bpath = _resolve_target_scope(self.config, entry_url)
        res = await self._try_tier0(entry_url, provider, step_fn)
        if res is not None:
            return res
        res = await self._try_tier1(bpath, step_fn)
        if res is not None:
            return res
        return await self._run_tier2(entry_url, bpath, step_fn)
