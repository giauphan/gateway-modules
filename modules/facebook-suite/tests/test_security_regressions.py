import io
import json
import unittest
from unittest.mock import patch

from facebook_suite.client import StandardFacebookTransport, save_module_config
from facebook_suite.ui import _normalize_ui_namespace


class _FakeResp:
    def __init__(self, status: int, body: str):
        self.status = status
        self._body = body.encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class TestFacebookSecurityRegressions(unittest.TestCase):
    def test_ui_namespace_blocks_backslash_and_invalid_chars(self):
        self.assertEqual(_normalize_ui_namespace("/\\evil.com"), "/custom/facebook")
        self.assertEqual(_normalize_ui_namespace("\\evil.com"), "/custom/facebook")
        self.assertEqual(_normalize_ui_namespace("/custom/fb?x=1"), "/custom/facebook")
        self.assertEqual(_normalize_ui_namespace("/custom/facebook-v2"), "/custom/facebook-v2")

    def test_post_binary_rejects_html_login_and_missing_rupload_fields(self):
        tp = StandardFacebookTransport()
        with patch(
            "facebook_suite.client._safe_urlopen",
            return_value=_FakeResp(200, "<html><body>Log into Facebook</body></html>"),
        ):
            res = tp.post_binary("https://rupload.facebook.com/video/123", b"abc", {})
        self.assertIn("error", res)

        with patch(
            "facebook_suite.client._safe_urlopen",
            return_value=_FakeResp(200, json.dumps({"ok": True})),
        ):
            res2 = tp.post_binary("https://rupload.facebook.com/video/123", b"abc", {})
        self.assertIn("error", res2)

        with patch(
            "facebook_suite.client._safe_urlopen",
            return_value=_FakeResp(200, json.dumps({"success": False, "debug_info": {}})),
        ):
            res_fail = tp.post_binary("https://rupload.facebook.com/video/123", b"abc", {})
        self.assertIn("error", res_fail)

        with patch(
            "facebook_suite.client._safe_urlopen",
            return_value=_FakeResp(200, json.dumps({"h": "handle_123"})),
        ):
            res3 = tp.post_binary("https://rupload.facebook.com/video/123", b"abc", {})
        self.assertEqual(res3.get("status"), 200)
        self.assertEqual(res3.get("h"), "handle_123")

    def test_save_module_config_raises_on_disk_write_error(self):
        with patch("facebook_suite.client.tempfile.mkstemp", side_effect=OSError("disk full")):
            with self.assertRaises(RuntimeError):
                save_module_config({"enabled": True})


if __name__ == "__main__":
    unittest.main()
