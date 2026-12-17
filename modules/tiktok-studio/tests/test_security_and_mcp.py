import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import adapter
from adapter import handle_request
from tiktok_studio.client import (
    SafeTikTokRedirectHandler,
    build_upstream_headers,
    redact_secrets,
    save_module_config,
)
from tiktok_studio.domain import (
    MODULE_VERSION,
    sanitize_ui_namespace,
    validate_base_url,
    validate_outbound_url,
    validate_video_file_path,
)
from tiktok_studio.ui import render_module_ui_html


class TestTikTokStudioSecurityAndMcp(unittest.TestCase):
    def setUp(self):
        self._tmp_dir = tempfile.mkdtemp(prefix="tt_sec_test_")
        self._cfg_dir = Path(self._tmp_dir) / "cfg"
        self._media_dir = Path(self._tmp_dir) / "media"
        self._cfg_dir.mkdir(parents=True, exist_ok=True)
        self._media_dir.mkdir(parents=True, exist_ok=True)
        self._env_patch = patch.dict(
            os.environ,
            {
                "TIKTOK_STUDIO_CONFIG_DIR": str(self._cfg_dir),
                "TIKTOK_STUDIO_MEDIA_DIR": str(self._media_dir),
            },
        )
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def test_video_path_blocks_arbitrary_file_read_and_symlinks(self):
        secret_cfg = self._cfg_dir / "config.json"
        secret_cfg.write_text('{"cookie": "sessionid=topsecret"}', encoding="utf-8")

        with self.assertRaises(ValueError) as ctx1:
            validate_video_file_path(str(secret_cfg), [self._media_dir])
        self.assertIn("Access denied", str(ctx1.exception))

        with self.assertRaises(ValueError) as ctx2:
            validate_video_file_path("../cfg/config.json", [self._media_dir])
        self.assertIn("Access denied", str(ctx2.exception))

        bad_ext = self._media_dir / "dump.json"
        bad_ext.write_text('{"secret": 1}', encoding="utf-8")
        with self.assertRaises(ValueError) as ctx3:
            validate_video_file_path(str(bad_ext), [self._media_dir])
        self.assertIn("extension", str(ctx3.exception))

        sym = self._media_dir / "escape.mp4"
        sym.symlink_to(secret_cfg)
        with self.assertRaises(ValueError) as ctx4:
            validate_video_file_path(str(sym), [self._media_dir])
        self.assertIn("symlinks are not permitted", str(ctx4.exception))

        good_mp4 = self._media_dir / "clip.mp4"
        good_mp4.write_bytes(b"\x00\x00\x00\x18ftypmp42")
        resolved = validate_video_file_path("clip.mp4", [self._media_dir])
        self.assertEqual(resolved, good_mp4.resolve())

    def test_publish_endpoint_rejects_traversal_before_network(self):
        save_module_config(
            {
                "base_url": "https://www.tiktok.com",
                "cookie": "sessionid=valid12345",
                "enabled": True,
            }
        )
        resp = handle_request(
            {
                "method": "POST",
                "path": "/custom/tiktok/v1/publish",
                "body": json.dumps({"video_path": "/etc/passwd", "text": "pwn"}),
            }
        )
        self.assertEqual(resp["status"], 400)
        self.assertIn("Access denied", resp["body"])

    def test_ssrf_and_domain_allowlist_validation(self):
        self.assertEqual(
            validate_base_url("https://www.tiktok.com/"), "https://www.tiktok.com"
        )
        self.assertEqual(
            validate_outbound_url("https://tos-alisg-v.tiktokcdn.com/obj/v1"),
            "https://tos-alisg-v.tiktokcdn.com/obj/v1",
        )

        blocked_urls = [
            "http://www.tiktok.com",
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:20129/api/v1/dashboard",
            "https://[::1]/admin",
            "https://evil-attacker.com/tiktok.com",
            "https://user:pass@www.tiktok.com",
            "https://localhost/tiktok",
        ]
        for bad in blocked_urls:
            with self.assertRaises(ValueError, msg=f"Expected rejection for {bad}"):
                validate_outbound_url(bad)

        with self.assertRaises(ValueError):
            save_module_config({"base_url": "http://169.254.169.254"})

    def test_redirect_handler_blocks_ssrf_and_strips_cookies_cross_host(self):
        import urllib.request

        handler = SafeTikTokRedirectHandler()
        orig_req = urllib.request.Request(
            "https://www.tiktok.com/api/v1/item",
            headers={
                "Cookie": "sessionid=secret",
                "x-tt-csrf-token": "csrf123",
                "Accept": "application/json",
            },
        )

        with self.assertRaises(ValueError):
            handler.redirect_request(
                orig_req, None, 302, "Found", {}, "https://169.254.169.254/"
            )

        redirected = handler.redirect_request(
            orig_req,
            None,
            302,
            "Found",
            {},
            "https://v16-webapp-prime.tiktokcdn.com/video.mp4",
        )
        self.assertIsNotNone(redirected)
        lower_keys = {k.lower() for k, _ in redirected.header_items()}
        self.assertNotIn("cookie", lower_keys)
        self.assertNotIn("x-tt-csrf-token", lower_keys)

    def test_crlf_injection_and_secret_redaction(self):
        with self.assertRaises(ValueError):
            save_module_config({"cookie": "sessionid=abc\r\nX-Injected: pwn"})
        with self.assertRaises(ValueError):
            build_upstream_headers(
                {"base_url": "https://www.tiktok.com"},
                {"x-tt-csrf-token": "bad\ntoken"},
            )

        leaked = "Error with sessionid=my_super_secret_123; msToken=tok_abc_999 and Bearer secret_jwt"
        redacted = redact_secrets(leaked)
        self.assertNotIn("my_super_secret_123", redacted)
        self.assertNotIn("tok_abc_999", redacted)
        self.assertNotIn("secret_jwt", redacted)
        self.assertIn("sessionid=[REDACTED]", redacted)

    def test_ui_xss_escaping_and_namespace_sanitization(self):
        self.assertEqual(
            sanitize_ui_namespace('"><script>alert(1)</script>'), "/custom/tiktok"
        )
        html_doc = render_module_ui_html(
            namespace='"><script>alert(1)</script>',
            cfg={
                "base_url": "https://www.tiktok.com",
                "cookie": "<img src=x onerror=alert(1)>123456789",
                "csrf_token": "</script><script>alert(2)</script>",
                "enabled": True,
            },
        )
        self.assertNotIn("<script>alert(1)</script>", html_doc)
        self.assertNotIn("<script>alert(2)</script>", html_doc)
        self.assertNotIn("<img src=x", html_doc)
        self.assertIn('const ns = "/custom/tiktok";', html_doc)

    def test_disabled_module_allows_health_status_and_blocks_upstream(self):
        save_module_config({"enabled": False})

        health = handle_request({"method": "GET", "path": "/custom/tiktok/health"})
        self.assertEqual(health["status"], 200)
        self.assertTrue(json.loads(health["body"])["healthy"])

        probe = handle_request(
            {"method": "GET", "path": "/custom/tiktok/v1/items?probe=true"}
        )
        self.assertEqual(probe["status"], 200)

        blocked = handle_request({"method": "GET", "path": "/custom/tiktok/v1/items"})
        self.assertEqual(blocked["status"], 403)

    def test_streamable_http_mcp_jsonrpc_single_batch_sse_and_delete(self):
        init_resp = handle_request(
            {
                "method": "POST",
                "path": "/custom/tiktok/mcp",
                "body": json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-11-25",
                            "capabilities": {},
                            "clientInfo": {"name": "test-suite", "version": "1.0"},
                        },
                    }
                ),
            }
        )
        self.assertEqual(init_resp["status"], 200)
        init_body = json.loads(init_resp["body"])
        self.assertEqual(init_body["result"]["protocolVersion"], "2025-11-25")
        self.assertEqual(
            init_body["result"]["serverInfo"]["version"], MODULE_VERSION
        )

        notif_resp = handle_request(
            {
                "method": "POST",
                "path": "/custom/tiktok/mcp",
                "body": json.dumps(
                    {"jsonrpc": "2.0", "method": "notifications/initialized"}
                ),
            }
        )
        self.assertEqual(notif_resp["status"], 202)
        self.assertEqual(notif_resp["body"], "")

        batch_resp = handle_request(
            {
                "method": "POST",
                "path": "/custom/tiktok/mcp",
                "body": json.dumps(
                    [
                        {"jsonrpc": "2.0", "id": "a", "method": "tools/list"},
                        {
                            "jsonrpc": "2.0",
                            "id": "b",
                            "method": "tools/call",
                            "params": {
                                "name": "tiktok-studio__get_status",
                                "arguments": {},
                            },
                        },
                    ]
                ),
            }
        )
        self.assertEqual(batch_resp["status"], 200)
        batch_items = json.loads(batch_resp["body"])
        self.assertEqual(len(batch_items), 2)
        tool_names = [t["name"] for t in batch_items[0]["result"]["tools"]]
        self.assertIn("publish_video", tool_names)
        self.assertFalse(batch_items[1]["result"]["isError"])

        nul_resp = handle_request(
            {
                "method": "POST",
                "path": "/custom/tiktok/mcp",
                "body": json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 9,
                        "method": "tools/call",
                        "params": {
                            "name": "resolve_download",
                            "arguments": {"item_id": "abc\x00def"},
                        },
                    }
                ),
            }
        )
        self.assertEqual(nul_resp["status"], 400)
        self.assertEqual(json.loads(nul_resp["body"])["error"]["code"], -32602)

        sse_resp = handle_request({"method": "GET", "path": "/custom/tiktok/mcp/sse"})
        self.assertEqual(sse_resp["status"], 200)
        self.assertIn("data: /custom/tiktok/mcp", sse_resp["body"])

        del_resp = handle_request({"method": "DELETE", "path": "/custom/tiktok/mcp"})
        self.assertEqual(del_resp["status"], 204)

        get_call = handle_request(
            {"method": "GET", "path": "/custom/tiktok/tools/call"}
        )
        self.assertEqual(get_call["status"], 405)

    @patch("tiktok_studio.mcp.fetch_user_profile", return_value={"user_id": "u1", "nickname": "Creator"})
    @patch(
        "tiktok_studio.mcp.fetch_items",
        return_value={"status_code": 0, "items": [{"id": "74201", "download_url": "https://v16.tiktokcdn.com/v.mp4"}]},
    )
    @patch(
        "tiktok_studio.mcp.resolve_download",
        return_value={"item_id": "74201", "download_url": "https://v16.tiktokcdn.com/v.mp4"},
    )
    def test_mcp_tool_dispatch_profile_items_and_download(
        self, _mock_dl, _mock_items, _mock_prof
    ):
        save_module_config({"cookie": "sessionid=abc123456", "enabled": True})
        for tool_name, args in (
            ("get_profile", {}),
            ("list_items", {"cursor": "0", "count": 5}),
            ("resolve_download", {"item_id": "74201"}),
        ):
            resp = handle_request(
                {
                    "method": "POST",
                    "path": "/custom/tiktok/mcp",
                    "body": json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": tool_name,
                            "method": "tools/call",
                            "params": {"name": tool_name, "arguments": args},
                        }
                    ),
                }
            )
            self.assertEqual(resp["status"], 200)
            rpc = json.loads(resp["body"])
            self.assertFalse(rpc["result"]["isError"])

    def test_har_import_endpoint_persists_sanitized_credentials(self):
        har_payload = json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "url": "https://www.tiktok.com/tiktokstudio/api/web/user",
                                "headers": [
                                    {"name": "Cookie", "value": "sessionid=har_sess_987654321"},
                                    {"name": "tt-csrf-token", "value": "har_csrf_123456789"},
                                ],
                            }
                        }
                    ]
                }
            }
        )
        resp = handle_request(
            {
                "method": "POST",
                "path": "/custom/tiktok/v1/config/har",
                "body": har_payload,
            }
        )
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertTrue(body["configured"])
        self.assertTrue(body["has_cookie"])
        self.assertTrue(body["has_csrf_token"])

    def test_stdio_stream_resilience_on_invalid_utf8_and_bad_json(self):
        fake_in = io.BytesIO(
            b"\xff\xfe\n"
            b"{not-json}\n"
            + json.dumps({"method": "GET", "path": "/custom/tiktok/health"}).encode(
                "utf-8"
            )
            + b"\n"
        )

        class _StdinWrapper:
            def __init__(self, buf):
                self.buffer = buf

        fake_out = io.StringIO()
        with patch.object(sys, "stdin", _StdinWrapper(fake_in)), patch.object(
            sys, "stdout", fake_out
        ):
            adapter.main()

        lines = [json.loads(line) for line in fake_out.getvalue().splitlines() if line]
        self.assertEqual(len(lines), 3)
        self.assertEqual(lines[0]["status"], 400)
        self.assertEqual(lines[1]["status"], 400)
        self.assertEqual(lines[2]["status"], 200)

    def test_run_sh_launcher_smoke(self):
        mod_root = Path(__file__).resolve().parent.parent
        launcher = mod_root / "run.sh"
        req_line = json.dumps({"method": "GET", "path": "/custom/tiktok/health"}) + "\n"
        proc = subprocess.run(
            [str(launcher)],
            cwd=str(mod_root),
            input=req_line,
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        out = json.loads(proc.stdout.strip())
        self.assertEqual(out["status"], 200)
        self.assertEqual(json.loads(out["body"])["status"], "healthy")


if __name__ == "__main__":
    unittest.main()
