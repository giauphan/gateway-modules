"""Unit tests for Round-4 Camoufox hardening (`R4-2`, `R4-4`), Workstream B (`camoufox_tiered_pool.py`), and `v1.74.0` ReDoS/Radio-Silence fixes."""

from __future__ import annotations

import http.cookiejar
import os
from pathlib import Path
import sys
import tempfile
import time
import types
import unittest

SCRIPT_GEN_DIR = Path(__file__).resolve().parent.parent / "src" / "script_generator"
if str(SCRIPT_GEN_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_GEN_DIR))

import camoufox_hybrid_bootstrap as chb  # noqa: E402
import camoufox_shared_bundle_cache as csbc  # noqa: E402
import camoufox_tiered_pool as ctp  # noqa: E402


class _MockResponse:
    def __init__(
        self,
        status_code: int = 200,
        text: str = '{"ok":true}',
        headers: dict | None = None,
        url: str = "https://target.example/api",
        chunks: list[bytes] | None = None,
    ) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = headers or {"content-type": "application/json"}
        self.url = url
        self._chunks = chunks
        self.closed = False

    def iter_content(self, chunk_size: int = 8192):
        if self._chunks is not None:
            for ch in self._chunks:
                yield ch
            return
        raw = self.text.encode("utf-8")
        for i in range(0, len(raw), chunk_size):
            yield raw[i : i + chunk_size]

    def close(self) -> None:
        self.closed = True


class TestRound4CamoufoxAndTieredPool(unittest.TestCase):
    def test_r4_2_radio_silence_prefs_and_xvfb_virtual_display_patch(self) -> None:
        self.assertIs(csbc.CAMOUFOX_RADIO_SILENCE_PREFS["media.peerconnection.ice.proxy_only_if_behind_proxy"], True)
        self.assertIs(csbc.CAMOUFOX_RADIO_SILENCE_PREFS["media.peerconnection.ice.no_host"], True)
        self.assertIs(csbc.CAMOUFOX_RADIO_SILENCE_PREFS["widget.windows.window_occlusion_tracking.enabled"], False)

        # Inject fake camoufox.virtdisplay.VirtualDisplay with 1x1x24
        fake_pkg = types.ModuleType("camoufox")
        fake_vd_mod = types.ModuleType("camoufox.virtdisplay")

        class _FakeVirtualDisplay:
            xvfb_args = ("Xvfb", "-screen", "0", "1x1x24")

        fake_vd_mod.VirtualDisplay = _FakeVirtualDisplay
        fake_pkg.virtdisplay = fake_vd_mod
        prev_pkg = sys.modules.get("camoufox")
        prev_vd = sys.modules.get("camoufox.virtdisplay")
        sys.modules["camoufox"] = fake_pkg
        sys.modules["camoufox.virtdisplay"] = fake_vd_mod
        try:
            patched = chb.ensure_safe_camoufox_virtual_display("1920x1080x24")
            self.assertTrue(patched)
            self.assertEqual(_FakeVirtualDisplay.xvfb_args, ("Xvfb", "-screen", "0", "1920x1080x24"))
            # Second call is idempotent (already patched)
            self.assertFalse(chb.ensure_safe_camoufox_virtual_display("1920x1080x24"))
        finally:
            if prev_pkg is None:
                sys.modules.pop("camoufox", None)
            else:
                sys.modules["camoufox"] = prev_pkg
            if prev_vd is None:
                sys.modules.pop("camoufox.virtdisplay", None)
            else:
                sys.modules["camoufox.virtdisplay"] = prev_vd

    def test_r4_4_firefox_major_derivation_and_impersonate_fallback(self) -> None:
        ua = "Mozilla/5.0 (X11; Linux x86_64; rv:152.0) Gecko/20100101 Firefox/152.0"
        cands = chb.derive_firefox_impersonate_candidates(ua)
        self.assertEqual(cands[:3], ("firefox152", "firefox", "firefox135"))

        tried: list[str] = []

        class _FallbackSession:
            def __init__(self, impersonate: str, proxies=None, headers=None) -> None:
                tried.append(impersonate)
                if impersonate in ("firefox152", "firefox"):
                    raise ValueError(f"Impersonating {impersonate} is not supported")
                self.cookies: dict[str, str] = {}

            def request(self, method: str, url: str, **kwargs):
                return _MockResponse(200, '{"ok":true}', url=url)

            def close(self) -> None:
                pass

        bundle = chb.CurlCffiHandoffBundle(
            user_agent=ua,
            accept_language="en-US,en;q=0.9",
            cookies=[],
            proxy_url="http://residential~US~sess1:x@127.0.0.1:3128",
            origin_url="https://target.example",
        )
        self.assertEqual(bundle.impersonate_candidates[:3], ("firefox152", "firefox", "firefox135"))

        with chb.CurlCffiHandoffRunner(bundle, session_factory=_FallbackSession) as runner:
            status, data = runner.get_json("https://target.example/api")
            self.assertEqual(status, 200)
            self.assertEqual(data, {"ok": True})
            self.assertEqual(runner.selected_impersonate, "firefox135")
        self.assertEqual(tried, ["firefox152", "firefox", "firefox135"])

    def test_r4_4_rfc6265_path_host_only_cookie_sync_back_and_sticky_guard(self) -> None:
        # 1. RFC 6265 path boundary: /app must NOT match /application
        self.assertTrue(chb._rfc6265_path_matches("/app", "/app"))
        self.assertTrue(chb._rfc6265_path_matches("/app/v1", "/app"))
        self.assertFalse(chb._rfc6265_path_matches("/application", "/app"))

        # 2. Host-only vs domain cookie
        bundle = chb.CurlCffiHandoffBundle(
            user_agent="Mozilla/5.0 Firefox/146.0",
            accept_language="en-US",
            cookies=[
                {"name": "host_only", "value": "1", "domain": "api.example.com", "path": "/app", "secure": True},
                {"name": "sub_ok", "value": "2", "domain": ".example.com", "path": "/", "secure": True},
            ],
            proxy_url="http://residential~US~sess1:x@127.0.0.1:3128",
            origin_url="https://api.example.com",
        )
        self.assertEqual(
            bundle.cookie_dict_for_url("https://api.example.com/app/items"),
            {"host_only": "1", "sub_ok": "2"},
        )
        self.assertEqual(
            bundle.cookie_dict_for_url("https://api.example.com/application"),
            {"sub_ok": "2"},
        )
        self.assertEqual(
            bundle.cookie_dict_for_url("https://other.api.example.com/app"),
            {"sub_ok": "2"},
        )

        # 3. Sync-back rotated __cf_bm cookie to bundle & save 0o600 JSON
        class _CookieRotatingSession:
            def __init__(self, impersonate: str, proxies=None, headers=None) -> None:
                self.cookies = http.cookiejar.CookieJar()

            def request(self, method: str, url: str, **kwargs):
                c = http.cookiejar.Cookie(
                    version=0,
                    name="__cf_bm",
                    value="rotated_token_v2",
                    port=None,
                    port_specified=False,
                    domain=".example.com",
                    domain_specified=True,
                    domain_initial_dot=True,
                    path="/",
                    path_specified=True,
                    secure=True,
                    expires=int(time.time()) + 1800,
                    discard=False,
                    comment=None,
                    comment_url=None,
                    rest={},
                    rfc2109=False,
                )
                self.cookies.set_cookie(c)
                return _MockResponse(200, '{"ok":true}', url=url)

            def close(self) -> None:
                pass

        with tempfile.TemporaryDirectory() as td:
            bpath = Path(td) / "bundle.json"
            with chb.CurlCffiHandoffRunner(bundle, session_factory=_CookieRotatingSession) as runner:
                runner.get_json("https://api.example.com/app/items")
            bundle.save_json_file(bpath)
            mode = os.stat(bpath).st_mode & 0o777
            self.assertEqual(mode, 0o600)
            reloaded = chb.CurlCffiHandoffBundle.load_json_file(bpath)
            cf_bm = [c for c in reloaded.cookies if c.get("name") == "__cf_bm"]
            self.assertEqual(len(cf_bm), 1)
            self.assertEqual(cf_bm[0]["value"], "rotated_token_v2")

        # 4. export_curl_cffi_handoff_sync rejects non-sticky round_robin and 2-segment residential~US proxy URLs
        class _FakePage:
            def evaluate(self, js, args):
                return {"userAgent": "Mozilla/5.0 Firefox/146.0", "acceptLanguage": "en-US", "originUrl": "https://example.com"}

        class _FakeCtx:
            def cookies(self):
                return []

        fake_ctx = _FakeCtx()
        fake_page = _FakePage()
        rr_proxy = {"server": "http://127.0.0.1:3128", "username": "residential~US~rr", "password": "x"}
        with self.assertRaises(chb.HybridFlowError):
            chb.export_curl_cffi_handoff_sync(fake_ctx, fake_page, playwright_proxy=rr_proxy)

        missing_sess_proxy = {"server": "http://127.0.0.1:3128", "username": "residential~US", "password": "x"}
        with self.assertRaises(chb.HybridFlowError):
            chb.export_curl_cffi_handoff_sync(fake_ctx, fake_page, playwright_proxy=missing_sess_proxy)

        static_proxy = {"server": "http://127.0.0.1:3128", "username": "static_ip~US", "password": "x"}
        exported_static = chb.export_curl_cffi_handoff_sync(fake_ctx, fake_page, playwright_proxy=static_proxy)
        self.assertEqual(exported_static.proxy_url, "http://static_ip~US:x@127.0.0.1:3128")

    def test_sticky_curl_session_pool_reuses_single_session_and_evicts_on_rechallenge(self) -> None:
        created = 0
        closed = 0
        fail_next = False

        class _CountingSession:
            def __init__(self, impersonate: str, proxies=None, headers=None) -> None:
                nonlocal created
                created += 1
                self.cookies: dict[str, str] = {}

            def request(self, method: str, url: str, **kwargs):
                if fail_next:
                    return _MockResponse(403, "<title>Just a moment...</title>", headers={"cf-mitigated": "challenge"}, url=url)
                return _MockResponse(200, '{"ok":true}', url=url)

            def close(self) -> None:
                nonlocal closed
                closed += 1

        pool = ctp.StickyCurlSessionPool(idle_ttl_secs=840.0)
        bundle = chb.CurlCffiHandoffBundle(
            user_agent="Mozilla/5.0 Firefox/135.0",
            accept_language="en-US",
            cookies=[],
            proxy_url="http://residential~US~sticky1:x@127.0.0.1:3128",
            origin_url="https://api.example.com",
        )

        # 10 consecutive runner lifecycles must reuse exactly 1 Session instance
        for _ in range(10):
            with chb.CurlCffiHandoffRunner(bundle, session_factory=_CountingSession, session_pool=pool) as runner:
                st, _ = runner.get_json("https://api.example.com/step")
                self.assertEqual(st, 200)
        self.assertEqual(created, 1)
        self.assertEqual(pool.sessions_created, 1)
        self.assertEqual(pool.sessions_reused, 9)
        self.assertEqual(closed, 0)

        # Verify reused pooled session clears prior account cookies before injecting new bundle cookies
        with chb.CurlCffiHandoffRunner(bundle, session_factory=_CountingSession, session_pool=pool) as runner:
            runner._session.cookies["account_token"] = "userA"
        clean_bundle = chb.CurlCffiHandoffBundle(
            user_agent="Mozilla/5.0 Firefox/135.0",
            accept_language="en-US",
            cookies=[],
            proxy_url="http://residential~US~sticky1:x@127.0.0.1:3128",
            origin_url="https://api.example.com",
        )
        with chb.CurlCffiHandoffRunner(clean_bundle, session_factory=_CountingSession, session_pool=pool) as runner:
            self.assertNotIn("account_token", runner._session.cookies)
        self.assertEqual(created, 1)

        # Trigger CloudflareRechallengeError -> session evicted & closed, next call creates a fresh one
        fail_next = True

        def _trigger_rechallenge() -> None:
            with chb.CurlCffiHandoffRunner(bundle, session_factory=_CountingSession, session_pool=pool) as runner:
                runner.get_json("https://api.example.com/step")

        with self.assertRaises(chb.CloudflareRechallengeError):
            _trigger_rechallenge()
        self.assertEqual(closed, 1)
        self.assertEqual(pool.sessions_evicted, 1)

        fail_next = False
        with chb.CurlCffiHandoffRunner(bundle, session_factory=_CountingSession, session_pool=pool) as runner:
            st, _ = runner.get_json("https://api.example.com/step")
            self.assertEqual(st, 200)
        self.assertEqual(created, 2)
        pool.close_all()

    def test_fetch_html_until_match_aborts_early_at_second_8kb_chunk(self) -> None:
        chunks = [
            b"<html><head>" + b"A" * (8192 - 12),
            b'<meta name="csrf-token" content="tok_98765">' + b"B" * (8192 - 44),
        ] + [b"C" * 8192 for _ in range(62)]  # 512 KiB total
        mock_resp = _MockResponse(200, text="", headers={"content-type": "text/html"}, chunks=chunks)

        class _StreamSession:
            def request(self, method: str, url: str, **kwargs):
                return mock_resp

        res = ctp.fetch_html_until_match(
            _StreamSession(),
            "https://target.example/",
            r'name="csrf-token"\s+content="([^"]+)"',
            max_bytes=65_536,
            chunk_size=8_192,
        )
        self.assertTrue(res.matched)
        self.assertEqual(res.match_groups, ("tok_98765",))
        self.assertEqual(res.bytes_read, 16_384)
        self.assertTrue(res.truncated_early)
        self.assertTrue(mock_resp.closed)

    def test_tiered_escalation_runner_all_three_scenarios(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cache_dir = Path(td)
            camoufox_calls = 0

            def _make_bundle(proxy_url: str, cookie_val: str = "cf_ok") -> chb.CurlCffiHandoffBundle:
                return chb.CurlCffiHandoffBundle(
                    user_agent="Mozilla/5.0 Firefox/135.0",
                    accept_language="en-US",
                    cookies=[{"name": "cf_clearance", "value": cookie_val, "domain": ".target.example", "path": "/"}],
                    proxy_url=proxy_url,
                    origin_url="https://target.example",
                )

            def _fake_bootstrap(entry_url: str, cfg):
                nonlocal camoufox_calls
                camoufox_calls += 1
                return _make_bundle("http://residential~US~t2:x@127.0.0.1:3128", f"cf_fresh_{camoufox_calls}")

            mode = {"tier0": "ok", "tier1": "ok"}

            class _TieredMockSession:
                def __init__(self, impersonate: str, proxies=None, headers=None) -> None:
                    self.proxy = (proxies or {}).get("https", "")
                    self.cookies: dict[str, str] = {}

                def request(self, method: str, url: str, **kwargs):
                    if "static_ip" in self.proxy:
                        if mode["tier0"] == "challenge":
                            return _MockResponse(403, "<title>Just a moment...</title>", headers={"cf-mitigated": "challenge"}, url=url)
                        return _MockResponse(200, '{"tier":"0"}', url=url)
                    if mode["tier1"] == "rechallenge" and self.cookies.get("cf_clearance") == "cf_stale":
                        return _MockResponse(403, "<title>Just a moment...</title>", headers={"cf-mitigated": "challenge"}, url=url)
                    return _MockResponse(200, '{"tier":"resi"}', url=url)

                def close(self) -> None:
                    pass

            cfg = ctp.TieredEscalationConfig(
                tier0_proxy_url="http://static_ip~US~s0:x@127.0.0.1:3128",
                resi_bootstrap_config=chb.HybridBootstrapConfig(bootstrap_url="https://target.example", provider="target", country="US"),
                bundle_cache_dir=cache_dir,
            )
            runner = ctp.TieredEscalationRunner(
                cfg,
                session_factory=_TieredMockSession,
                bootstrap_fn=_fake_bootstrap,
            )

            # Scenario 1: Tier-0 ISP succeeds at 0 RESI bytes and 0 Camoufox launches
            r1 = runner.execute("https://target.example/api", lambda r: r.get_json("https://target.example/api"))
            self.assertEqual(r1.tier_used, "tier0_non_resi")
            self.assertEqual(r1.resi_bytes_used, 0)
            self.assertEqual(r1.camoufox_launches, 0)
            self.assertEqual(camoufox_calls, 0)

            # Scenario 2: Tier-0 challenged -> Tier-1 cached bundle succeeds with 0 Camoufox launches
            mode["tier0"] = "challenge"
            bpath = ctp._bundle_cache_path(cache_dir, "https://target.example/api", "US", "target")
            _make_bundle("http://residential~US~t1:x@127.0.0.1:3128", "cf_warm").save_json_file(bpath)
            r2 = runner.execute("https://target.example/api", lambda r: r.get_json("https://target.example/api"))
            self.assertEqual(r2.tier_used, "tier1_cached_handoff")
            self.assertEqual(r2.camoufox_launches, 0)
            self.assertEqual(camoufox_calls, 0)

            # Scenario 3: Tier-1 stale bundle re-challenged -> Tier-2 launches Camoufox once & saves fresh bundle
            mode["tier1"] = "rechallenge"
            _make_bundle("http://residential~US~t1:x@127.0.0.1:3128", "cf_stale").save_json_file(bpath)
            r3 = runner.execute("https://target.example/api", lambda r: r.get_json("https://target.example/api"))
            self.assertEqual(r3.tier_used, "tier2_camoufox_bootstrap")
            self.assertEqual(r3.camoufox_launches, 1)
            self.assertEqual(camoufox_calls, 1)
            self.assertTrue(bpath.is_file())

    def test_v1734_shared_bundle_cache_accepts_nextjs_auth_chunks_base62_hashes_and_meta_rsrc(self) -> None:
        evaluator = csbc._PolicyEvaluator(csbc.CachePolicyConfig())
        # 1. Next.js /_next/static/chunks/app/(auth)/login/page-*.js with ambient Cookie + max-age=31536000
        v_next = evaluator.classify_capturable_response(
            raw_url="https://muse.ai/_next/static/chunks/app/(auth)/login/page-7a8b9c0d.js",
            method="GET",
            status=200,
            req_headers_lower={"cookie": "session=abc"},
            resp_headers_lower={
                "content-type": "application/javascript; charset=utf-8",
                "cache-control": "max-age=31536000",
            },
        )
        self.assertIsNotNone(v_next)
        self.assertEqual(v_next[0], "shared")

        # 2. SvelteKit /_app/immutable/ + base62 hash + auth.meta.com /rsrc.php/
        for url in (
            "https://muse.ai/_app/immutable/nodes/signup.Cg7xK9pQ.js",
            "https://muse.ai/assets/vendor-D8kP2mX9.js",
            "https://auth.meta.com/rsrc.php/v4/yL/r/AbCd1234EfG.js",
        ):
            verdict = evaluator.classify_capturable_response(
                raw_url=url,
                method="GET",
                status=200,
                req_headers_lower={"cookie": "datr=xyz"},
                resp_headers_lower={
                    "content-type": "application/javascript",
                    "cache-control": "public, max-age=86400",
                },
            )
            self.assertIsNotNone(verdict, f"Expected {url} to be cached in Tier-1 shared store")
            self.assertEqual(verdict[0], "shared")

        # 3. Non-immutable sensitive endpoint /api/auth/token.js must still never be cached
        v_api = evaluator.classify_capturable_response(
            raw_url="https://muse.ai/api/auth/token.js",
            method="GET",
            status=200,
            req_headers_lower={},
            resp_headers_lower={
                "content-type": "application/javascript",
                "cache-control": "public, max-age=86400",
            },
        )
        self.assertIsNone(v_api)

    def test_v1740_linear_time_rsc_regex_redos_immunity_and_radio_silence_prefs(self) -> None:
        # 1. Firefox Remote Settings & Ping-Centre cold-boot RESI leaks must be hard-disabled
        self.assertEqual(csbc.CAMOUFOX_RADIO_SILENCE_PREFS["services.settings.server"], "")
        self.assertIs(csbc.CAMOUFOX_RADIO_SILENCE_PREFS["browser.ping-centre.telemetry"], False)

        # 2. SCOPED_RSC_PREFETCH_ROUTE_RE positive & negative matches
        pattern = csbc.SCOPED_RSC_PREFETCH_ROUTE_RE
        self.assertIsNotNone(pattern.match("https://muse.ai/login?_rsc=1a2b3c"))
        self.assertIsNotNone(pattern.match("https://muse.ai/pricing?plan=pro&ref=nav&_rsc=9z8y7x"))
        self.assertIsNotNone(pattern.match("https://muse.ai/app?foo=1&_rsc=abc&bar=2"))
        self.assertIsNone(pattern.match("https://muse.ai/app?foo=1&not_rsc=abc"))
        self.assertIsNone(pattern.match("https://muse.ai/app?foo=1#&_rsc=abc"))

        # 3. Linear-time ReDoS immunity on 32,000+ byte adversarial query string with 4,000 '&' delimiters
        adversarial = "https://muse.ai/app?" + ("a=1&" * 8000) + "not_rsc=end"
        self.assertGreater(len(adversarial), 32_000)
        started = time.perf_counter()
        self.assertIsNone(pattern.match(adversarial))
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        self.assertLess(
            elapsed_ms,
            25.0,
            f"SCOPED_RSC_PREFETCH_ROUTE_RE must evaluate 32KB adversarial query in <25ms, took {elapsed_ms:.2f}ms",
        )


if __name__ == "__main__":
    unittest.main()
