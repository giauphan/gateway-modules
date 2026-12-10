"""
Unit tests for Meta Business Suite application services, redirect handler, CRLF checks, and atomic config storage.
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

    def test_save_module_config_validates_base_url_and_atomic_0600_permissions(self):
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
        # Pre-create a world-readable 0o644 file to verify atomic replacement enforces 0o600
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
        # Ensure no leaked temporary files remain in config directory
        leftover_tmps = list(cfg_path.parent.glob("*.tmp"))
        self.assertEqual(leftover_tmps, [])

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

        # Cross-subdomain redirect within *.facebook.com is permitted over HTTPS,
        # but MUST strip sensitive Cookie / Authorization / x-fb-lsd headers!
        cross_sub_req = handler.redirect_request(
            orig_req, None, 302, "Found", {}, "https://www.facebook.com/login/"
        )
        lowered_hdrs = {k.lower(): v for k, v in cross_sub_req.header_items()}
        self.assertNotIn("cookie", lowered_hdrs)
        self.assertNotIn("authorization", lowered_hdrs)
        self.assertNotIn("x-fb-lsd", lowered_hdrs)

        # Same-host HTTPS redirect preserves headers
        same_host_req = handler.redirect_request(
            orig_req, None, 302, "Found", {}, "https://business.facebook.com/latest/home"
        )
        same_hdrs = {k.lower(): v for k, v in same_host_req.header_items()}
        self.assertIn("cookie", same_hdrs)

    def test_build_authenticated_headers(self):
        cfg = {
            "cookie": "c_user=1000; xs=token;",
            "lsd": "testlsd",
            "user_agent": "Mozilla/5.0 Custom",
        }
        headers = build_authenticated_headers(cfg, {"X-Custom": "val"})
        self.assertEqual(headers["User-Agent"], "Mozilla/5.0 Custom")
        self.assertEqual(headers["Cookie"], "c_user=1000; xs=token;")
        self.assertEqual(headers["x-fb-lsd"], "testlsd")
        self.assertEqual(headers["X-Custom"], "val")
        self.assertEqual(headers["Origin"], "https://business.facebook.com")

    def test_build_authenticated_headers_formats_raw_xs_and_preserves_other_cookies(self):
        cfg = {
            "user_id": "100049522402352",
            "cookie": "42%3Awg8f7vd2wMarRA",
        }
        headers = build_authenticated_headers(cfg)
        self.assertEqual(headers["Cookie"], "c_user=100049522402352; xs=42%3Awg8f7vd2wMarRA;")

        # Multi-cookie string without xs must NOT be corrupted into xs=datr=...
        other_cfg = {"user_id": "10001", "cookie": "datr=abc; fr=def"}
        other_headers = build_authenticated_headers(other_cfg)
        self.assertEqual(other_headers["Cookie"], "c_user=10001; datr=abc; fr=def")

        # Separate c_user and xs keys
        split_cfg = {"c_user": "10002", "xs": "split_xs"}
        split_headers = build_authenticated_headers(split_cfg)
        self.assertEqual(split_headers["Cookie"], "c_user=10002; xs=split_xs;")

    @mock.patch("urllib.request.urlopen")
    def test_publish_feed_status_success_and_id_validation(self, mock_urlopen):
        mock_resp = io.BytesIO(json.dumps({"id": "1435449429646177_12345"}).encode("utf-8"))
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        cfg = {"target_id": "1435449429646177", "access_token": "EAAtest_token"}
        res = client.publish_feed_status(cfg, "Test message")
        self.assertEqual(res["id"], "1435449429646177_12345")

        bad_res = client.publish_feed_status(cfg, "Test", target_id="../../me")
        self.assertIn("error", bad_res)
        self.assertEqual(bad_res["error"]["code"], 400)

    @mock.patch("urllib.request.urlopen")
    def test_delete_object_success(self, mock_urlopen):
        mock_resp = io.BytesIO(json.dumps({"success": True}).encode("utf-8"))
        mock_urlopen.return_value.__enter__.return_value = mock_resp

        cfg = {"access_token": "EAAtest_token"}
        res = client.delete_object(cfg, "1435449429646177_12345")
        self.assertEqual(res["success"], True)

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
    def test_transport_html_redirect_returns_401_and_valid_json_with_login_word_succeeds(self, mock_urlopen):
        mock_resp = io.BytesIO(b"<!DOCTYPE html><html><title>Log in to Facebook</title><body>Login form</body></html>")
        mock_urlopen.return_value.__enter__.return_value = mock_resp
        tp = client.StandardFacebookTransport()
        res = tp.post_form("https://business.facebook.com/api", {"data": "test"}, {})
        self.assertIn("error", res)
        self.assertEqual(res["error"]["code"], 401)
        self.assertIn("expired or redirected to login", res["error"]["message"])

        # Valid JSON containing the word 'login' must NOT be misclassified as HTTP 401
        valid_json = io.BytesIO(b'for (;;);{"data": {"page": {"name": "Customer Login Help"}}}')
        mock_urlopen.return_value.__enter__.return_value = valid_json
        ok_res = tp.post_form("https://business.facebook.com/api", {"data": "test"}, {})
        self.assertNotIn("error", ok_res)
        self.assertEqual(ok_res["data"]["page"]["name"], "Customer Login Help")

    @mock.patch.dict("os.environ", {"TOKEN_FACEBOOK": "EAABCTestEnvToken123"})
    def test_load_module_config_env_token(self):
        client._RUNTIME_CONFIG_CACHE = None
        cfg = client.load_module_config()
        self.assertEqual(cfg.get("access_token"), "EAABCTestEnvToken123")


if __name__ == "__main__":
    unittest.main()
