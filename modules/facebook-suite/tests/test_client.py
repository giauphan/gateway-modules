"""
Unit tests for Meta Business Suite application services, post_binary HTML rejection,
dynamic Origin/Referer, Bearer Graph auth, token redaction, and atomic config storage.
"""

import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.request

import facebook_suite.client as client
from facebook_suite.client import (
    SafeFacebookRedirectHandler,
    build_authenticated_headers,
    build_masked_config_view,
    fetch_profile_or_scopes,
    load_module_config,
    redact_tokens,
    save_module_config,
)


class TestFacebookClient(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        p = mock.patch.object(client, "get_config_path", return_value=Path(self._tmp.name) / "config.json")
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(self._tmp.cleanup)
        client._RUNTIME_CONFIG_CACHE = None
        client._RUNTIME_CONFIG_META = None
        self.addCleanup(setattr, client, "_RUNTIME_CONFIG_CACHE", None)
        self.addCleanup(setattr, client, "_RUNTIME_CONFIG_META", None)

    def test_build_masked_config_view(self):
        cfg = {
            "base_url": "https://business.facebook.com",
            "enabled": True,
            "user_id": "123456789",
            "actor_id": "987654321",
            "target_id": "987654321",
            "business_id": "111222333",
            "fb_dtsg": "test_token_abc123:1:1234567890",
            "cookie": "c_user=123456789; xs=test_secret_xs;",
            "user_agent": "TestBrowser/1.0",
        }
        masked = build_masked_config_view(cfg)
        self.assertTrue(masked["configured"])
        self.assertEqual(masked["base_url"], "https://business.facebook.com")
        self.assertTrue(masked["enabled"])
        self.assertTrue(masked["user_id"].startswith("1234..."))
        self.assertTrue(masked["masked_cookie"].startswith("c_user..."))
        self.assertNotIn("test_secret_xs", masked["masked_cookie"])
        self.assertNotIn("abc123:1:", masked["masked_fb_dtsg"])

    def test_save_module_config_validates_base_url_atomic_0600_and_propagates_oserror(self):
        for invalid_url in (
            "http://evil.com",
            "https://notfacebook.com",
            "https://evilfacebook.com",
            "https://user:pass@business.facebook.com",
            "https://169.254.169.254",
            "https://127.0.0.1",
            "https://localhost.",
        ):
            with self.assertRaises(ValueError):
                save_module_config({"base_url": invalid_url})

        cfg_path = client.get_config_path()
        cfg_path.write_text("{}", encoding="utf-8")
        os.chmod(cfg_path, 0o644)

        old_umask = os.umask(0)
        try:
            saved = save_module_config({
                "base_url": "https://business.facebook.com/",
                "target_id": "12345",
                "cookie": "c_user=12345; xs=secret_token;",
            })
        finally:
            os.umask(old_umask)

        self.assertEqual(saved["base_url"], "https://business.facebook.com")
        self.assertEqual(saved["target_id"], "12345")
        mode = stat.S_IMODE(cfg_path.stat().st_mode)
        self.assertEqual(mode, 0o600)
        leftover_tmps = list(cfg_path.parent.glob("*.tmp"))
        self.assertEqual(leftover_tmps, [])

        # OSError during disk persistence MUST propagate instead of returning fake saved state
        with mock.patch("os.replace", side_effect=OSError("No space left on device")):
            with self.assertRaises(OSError):
                save_module_config({"target_id": "99999"})
        self.assertEqual(load_module_config()["target_id"], "12345")

    def test_crlf_injection_rejected_in_config_and_headers(self):
        for field in ("cookie", "fb_dtsg", "access_token", "user_agent", "lsd", "user_id", "xs", "c_user"):
            with self.subTest(field=field):
                with self.assertRaises(ValueError):
                    save_module_config({field: "val\r\nX-Injected: evil"})

        with self.assertRaises(ValueError):
            build_authenticated_headers({"cookie": "c_user=1; xs=2\r\nX-Injected: 1"})
        with self.assertRaises(ValueError):
            build_authenticated_headers({"user_agent": "Mozilla\nEvil: 1"})
        with self.assertRaises(ValueError):
            build_authenticated_headers({"xs": "tok\r\nEvil: 1", "c_user": "100"})
        with self.assertRaises(ValueError):
            build_authenticated_headers({}, {"X-Custom": "ok\r\nX-Evil: 1"})
        with self.assertRaises(ValueError):
            build_authenticated_headers({}, {"Bad Header": "val"})

    def test_safe_redirect_handler_blocks_ssrf_and_strips_cross_host_secrets(self):
        handler = SafeFacebookRedirectHandler()
        orig_req = urllib.request.Request(
            "https://business.facebook.com/api/graphql/",
            headers={
                "Cookie": "c_user=100; xs=secret;",
                "Authorization": "Bearer EAAsecret",
                "x-fb-lsd": "lsd_secret",
                "User-Agent": "TestUA",
            },
        )

        for blocked_target in (
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:8080/admin",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::ffff:127.0.0.1]/",
            "https://localhost./",
            "https://evil.com/steal",
            "https://evilfacebook.com/steal",
            "https://user:pass@www.facebook.com/",
            "http://www.facebook.com/login.php",
        ):
            with self.subTest(target=blocked_target):
                with self.assertRaises(urllib.error.URLError):
                    handler.redirect_request(orig_req, None, 302, "Found", {}, blocked_target)

        cross_sub_req = handler.redirect_request(
            orig_req, None, 302, "Found", {}, "https://www.facebook.com/login/"
        )
        lowered_hdrs = {k.lower(): v for k, v in cross_sub_req.header_items()}
        self.assertNotIn("cookie", lowered_hdrs)
        self.assertNotIn("authorization", lowered_hdrs)
        self.assertNotIn("x-fb-lsd", lowered_hdrs)

        same_host_req = handler.redirect_request(
            orig_req, None, 302, "Found", {}, "https://business.facebook.com/latest/home"
        )
        same_hdrs = {k.lower(): v for k, v in same_host_req.header_items()}
        self.assertIn("cookie", same_hdrs)

    def test_build_authenticated_headers_derives_dynamic_origin_and_referer(self):
        cfg = {
            "base_url": "https://www.facebook.com/",
            "cookie": "c_user=1000; xs=token;",
            "lsd": "testlsd",
            "user_agent": "Mozilla/5.0 Custom",
        }
        headers = build_authenticated_headers(cfg, {"X-Custom": "val"})
        self.assertEqual(headers["User-Agent"], "Mozilla/5.0 Custom")
        self.assertEqual(headers["Cookie"], "c_user=1000; xs=token;")
        self.assertEqual(headers["x-fb-lsd"], "testlsd")
        self.assertEqual(headers["X-Custom"], "val")
        self.assertEqual(headers["Origin"], "https://www.facebook.com")
        self.assertEqual(headers["Referer"], "https://www.facebook.com/")

        default_hdrs = build_authenticated_headers({"cookie": "c_user=1; xs=2;"})
        self.assertEqual(default_hdrs["Origin"], "https://business.facebook.com")
        self.assertEqual(default_hdrs["Referer"], "https://business.facebook.com/")

    def test_build_authenticated_headers_formats_raw_xs_and_preserves_other_cookies(self):
        cfg = {
            "user_id": "100049522402352",
            "cookie": "42%3Awg8f7vd2wMarRA",
        }
        headers = build_authenticated_headers(cfg)
        self.assertEqual(headers["Cookie"], "c_user=100049522402352; xs=42%3Awg8f7vd2wMarRA;")

        other_cfg = {"user_id": "10001", "cookie": "datr=abc; fr=def"}
        other_headers = build_authenticated_headers(other_cfg)
        self.assertEqual(other_headers["Cookie"], "c_user=10001; datr=abc; fr=def")

        split_cfg = {"c_user": "10002", "xs": "split_xs"}
        split_headers = build_authenticated_headers(split_cfg)
        self.assertEqual(split_headers["Cookie"], "c_user=10002; xs=split_xs;")

    @mock.patch("urllib.request.urlopen")
    def test_graph_helpers_send_bearer_header_instead_of_query_token(self, mock_urlopen):
        captured_reqs = []

        def fake_urlopen(req, timeout=15):
            captured_reqs.append(req)
            ctx = mock.MagicMock()
            ctx.__enter__.return_value = io.BytesIO(json.dumps({"id": "1435449429646177_12345", "success": True}).encode("utf-8"))
            return ctx

        mock_urlopen.side_effect = fake_urlopen
        cfg = {"target_id": "1435449429646177", "access_token": "EAAtest_token-with_underscore"}

        res = client.publish_feed_status(cfg, "Test message")
        self.assertEqual(res["id"], "1435449429646177_12345")
        feed_req = captured_reqs[0]
        self.assertNotIn("access_token", feed_req.full_url)
        self.assertNotIn(b"access_token", feed_req.data)
        feed_hdrs = {k.lower(): v for k, v in feed_req.header_items()}
        self.assertEqual(feed_hdrs["authorization"], "Bearer EAAtest_token-with_underscore")

        del_res = client.delete_object(cfg, "1435449429646177_12345")
        self.assertTrue(del_res["success"])
        del_req = captured_reqs[1]
        self.assertNotIn("access_token", del_req.full_url)
        del_hdrs = {k.lower(): v for k, v in del_req.header_items()}
        self.assertEqual(del_hdrs["authorization"], "Bearer EAAtest_token-with_underscore")

        bad_res = client.publish_feed_status(cfg, "Test", target_id="../../me")
        self.assertIn("error", bad_res)
        self.assertEqual(bad_res["error"]["code"], 400)

        self.assertEqual(
            redact_tokens("Failed with token EAABsbCS1iHgBA_test-12345!"),
            "Failed with token EAA[REDACTED]!",
        )

    def test_fetch_profile_or_scopes_fallback(self):
        cfg = {
            "user_id": "123456789",
            "actor_id": "987654321",
            "target_id": "987654321",
            "business_id": "111222333",
        }
        res = fetch_profile_or_scopes(cfg)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["actor_id"], "987654321")
        self.assertEqual(res["default_target_id"], "987654321")
        self.assertEqual(len(res["scopes"]), 1)
        self.assertEqual(res["scopes"][0]["id"], "987654321")

    def test_default_config_auto_translate_is_true(self):
        cfg = load_module_config()
        self.assertIn("auto_translate", cfg)
        self.assertTrue(cfg["auto_translate"])

    def test_save_module_config_auto_translate_toggle(self):
        updated = client.save_module_config({"auto_translate": False})
        self.assertFalse(updated["auto_translate"])
        restored = client.save_module_config({"auto_translate": True})
        self.assertTrue(restored["auto_translate"])

    def test_save_module_config_auto_translate_invalid_type(self):
        with self.assertRaises(ValueError):
            client.save_module_config({"auto_translate": "not_a_bool"})

    @mock.patch("urllib.request.urlopen")
    def test_transport_post_form_and_post_binary_reject_html_non_json_and_non_2xx(self, mock_urlopen):
        tp = client.StandardFacebookTransport()

        # 1. post_form HTML login redirect -> 401
        mock_urlopen.return_value.__enter__.return_value = io.BytesIO(
            b"<!DOCTYPE html><html><title>Log in to Facebook</title><body>Login form</body></html>"
        )
        res = tp.post_form("https://business.facebook.com/api", {"data": "test"}, {})
        self.assertEqual(res["error"]["code"], 401)

        # Valid JSON containing 'login' succeeds
        mock_urlopen.return_value.__enter__.return_value = io.BytesIO(
            b'for (;;);{"data": {"page": {"name": "Customer Login Help"}}}'
        )
        ok_res = tp.post_form("https://business.facebook.com/api", {"data": "test"}, {})
        self.assertNotIn("error", ok_res)
        self.assertEqual(ok_res["data"]["page"]["name"], "Customer Login Help")

        # 2. post_binary HTML login redirect -> 401 (never fake status 200)
        mock_urlopen.return_value.__enter__.return_value = io.BytesIO(
            b"<html><body>Please log in to continue</body></html>"
        )
        bin_html = tp.post_binary("https://rupload.facebook.com/fb_video/123", b"chunk", {})
        self.assertIn("error", bin_html)
        self.assertEqual(bin_html["error"]["code"], 401)

        # 3. post_binary plain-text / non-dict JSON -> 502
        for invalid_body in (b"OK", b"", b"[1, 2, 3]"):
            mock_urlopen.return_value.__enter__.return_value = io.BytesIO(invalid_body)
            bin_bad = tp.post_binary("https://rupload.facebook.com/fb_video/123", b"chunk", {})
            self.assertIn("error", bin_bad)
            self.assertEqual(bin_bad["error"]["code"], 502)

        # 4. post_binary non-2xx HTTP status -> error dict
        non_2xx_resp = mock.MagicMock()
        non_2xx_resp.status = 302
        non_2xx_resp.read.return_value = b'{"redirect": true}'
        mock_urlopen.return_value.__enter__.return_value = non_2xx_resp
        bin_302 = tp.post_binary("https://rupload.facebook.com/fb_video/123", b"chunk", {})
        self.assertIn("error", bin_302)
        self.assertEqual(bin_302["error"]["code"], 502)

        # 5. post_binary valid JSON dict -> 200 with merged offsets
        mock_urlopen.return_value.__enter__.return_value = io.BytesIO(
            b'for (;;);{"start_offset": "1024", "end_offset": "2048"}'
        )
        bin_ok = tp.post_binary("https://rupload.facebook.com/fb_video/123", b"chunk", {})
        self.assertNotIn("error", bin_ok)
        self.assertEqual(bin_ok["status"], 200)
        self.assertEqual(bin_ok["start_offset"], "1024")

    @mock.patch.dict("os.environ", {"TOKEN_FACEBOOK": "EAABCTestEnvToken123"})
    def test_load_module_config_env_token(self):
        client._RUNTIME_CONFIG_CACHE = None
        cfg = client.load_module_config()
        self.assertEqual(cfg.get("access_token"), "EAABCTestEnvToken123")


if __name__ == "__main__":
    unittest.main()
