r"""
Unit tests for Meta Business Suite stdio-stream adapter routing, resilience,
media root sandboxing, JSON-RPC 2.0 MCP envelope, and /\evil.com namespace sanitization.
"""

import io
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

import adapter
from adapter import handle_request
import facebook_suite.client as client
from facebook_suite.domain import MODULE_VERSION
from facebook_suite.ui import render_module_ui_html


class TestFacebookAdapter(unittest.TestCase):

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

    def test_ui_endpoint_and_security_headers(self):
        req = {"method": "GET", "path": "/ui", "headers": {}, "body": ""}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        self.assertIn("text/html", resp["headers"]["content-type"])
        self.assertEqual(resp["headers"]["x-frame-options"], "DENY")
        self.assertEqual(resp["headers"]["x-content-type-options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", resp["headers"]["content-security-policy"])
        self.assertIn("Meta Business Suite", resp["body"])

    def test_status_endpoint(self):
        req = {"method": "GET", "path": "/status", "headers": {}, "body": ""}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["module"], "facebook-suite")
        self.assertEqual(body["version"], MODULE_VERSION)
        self.assertIn("status", body)
        self.assertIn("configured", body)

    def test_health_endpoint(self):
        req = {"method": "GET", "path": "/health", "headers": {}, "body": "", "probe": True}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["status"], "healthy")
        self.assertTrue(body["ok"])
        self.assertTrue(body["healthy"])
        self.assertEqual(body["module"], "facebook-suite")
        self.assertEqual(body["version"], MODULE_VERSION)

    def test_health_endpoint_with_namespace(self):
        req = {"method": "GET", "path": "/custom/facebook/health", "headers": {}, "body": ""}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["status"], "healthy")
        self.assertTrue(body["ok"])

    def test_health_when_disabled_and_probe_false_string_does_not_bypass(self):
        client.save_module_config({"enabled": False})
        req = {"method": "GET", "path": "/health", "headers": {}, "body": "", "probe": True}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["status"], "healthy")
        self.assertTrue(body["ok"])

        bypass_attempt = {"method": "GET", "path": "/v1/scopes?probe=false", "headers": {}, "body": ""}
        bypass_resp = handle_request(bypass_attempt)
        self.assertEqual(bypass_resp["status"], 403)

    def test_config_endpoints(self):
        req_get = {"method": "GET", "path": "/config", "headers": {}, "body": ""}
        resp_get = handle_request(req_get)
        self.assertEqual(resp_get["status"], 200)

        new_cfg = {"target_id": "987654321", "actor_id": "987654321", "user_id": "123456789", "enabled": True}
        req_post = {
            "method": "POST",
            "path": "/config",
            "headers": {"content-type": "application/json"},
            "body": json.dumps(new_cfg),
        }
        resp_post = handle_request(req_post)
        self.assertEqual(resp_post["status"], 200)
        body = json.loads(resp_post["body"])
        self.assertEqual(body["status"], "ok")

    def test_har_import_endpoint(self):
        synthetic_har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "url": "https://business.facebook.com/api/graphql/?av=987654321",
                            "method": "POST",
                            "headers": [
                                {"name": "Cookie", "value": "c_user=123456789; xs=testxs;"},
                                {"name": "User-Agent", "value": "TestAgent/1.0"},
                            ],
                            "postData": {
                                "text": "target_id=987654321&__user=123456789&fb_dtsg=test_dtsg_token:1:12345"
                            },
                        }
                    }
                ]
            }
        }
        req = {
            "method": "POST",
            "path": "/v1/config/har",
            "headers": {"content-type": "application/json"},
            "body": json.dumps(synthetic_har),
        }
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["configured"])

    @mock.patch("urllib.request.urlopen")
    def test_scopes_endpoint(self, _mock_urlopen):
        client.save_module_config({"user_id": "123456789", "actor_id": "987654321", "enabled": True})
        req = {"method": "GET", "path": "/v1/scopes", "headers": {}, "body": ""}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["status"], "ok")
        self.assertIn("scopes", body)

    def test_models_facade(self):
        req = {"method": "GET", "path": "/models", "headers": {}, "body": ""}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["object"], "list")
        self.assertEqual(body["data"][0]["id"], "facebook-suite")

    def test_chat_completions_facade(self):
        req = {
            "method": "POST",
            "path": "/v1/chat/completions",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"messages": [{"role": "user", "content": "hello"}]}),
        }
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["model"], "facebook-suite")
        self.assertGreater(len(body["choices"]), 0)

    def test_upload_chunk_validation(self):
        req = {
            "method": "POST",
            "path": "/v1/upload/chunk",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({}),
        }
        resp = handle_request(req)
        self.assertEqual(resp["status"], 400)
        body = json.loads(resp["body"])
        self.assertIn("error", body)

    def test_upload_video_validation(self):
        req = {
            "method": "POST",
            "path": "/v1/upload/video",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({}),
        }
        resp = handle_request(req)
        self.assertEqual(resp["status"], 400)
        body = json.loads(resp["body"])
        self.assertIn("error", body)

    def test_not_found(self):
        req = {"method": "GET", "path": "/unknown-route", "headers": {}, "body": ""}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 404)

    @mock.patch("adapter.publish_feed_status")
    def test_publish_status_route(self, mock_publish):
        mock_publish.return_value = {"id": "1435449429646177_status123"}
        req = {
            "method": "POST",
            "path": "/v1/publish/status",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"message": "Hello live!"}),
        }
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = json.loads(resp["body"])
        self.assertEqual(body["id"], "1435449429646177_status123")

    @mock.patch("adapter.upload_and_publish_video")
    def test_default_media_root_blocks_tmp_and_cwd_exfiltration(self, mock_upload):
        # When FACEBOOK_SUITE_MEDIA_DIR is unset, default must strictly be MODULE_DIR / "media"
        with mock.patch.dict("os.environ", {}, clear=False):
            os_env = dict(**__import__("os").environ)
            os_env.pop("FACEBOOK_SUITE_MEDIA_DIR", None)
            os_env.pop("MEDIA_DIR", None)
            with mock.patch.dict("os.environ", os_env, clear=True):
                self.assertEqual(adapter._allowed_media_roots(), [(adapter.MODULE_DIR / "media").resolve()])
                tmp_secret = Path(self._tmp.name) / "gateway.db"
                tmp_secret.write_bytes(b"sqlite secret cookies")
                resp = handle_request({
                    "method": "POST",
                    "path": "/v1/upload/video",
                    "headers": {"content-type": "application/json"},
                    "body": json.dumps({"video_path": str(tmp_secret)}),
                })
                self.assertEqual(resp["status"], 400)
                mock_upload.assert_not_called()

    def test_legacy_media_dir_env_is_honored(self):
        legacy = Path(self._tmp.name) / "legacy-media"
        legacy.mkdir(parents=True, exist_ok=True)
        with mock.patch.dict("os.environ", {"MEDIA_DIR": str(legacy)}, clear=True):
            self.assertEqual(adapter._allowed_media_roots(), [legacy.resolve()])

    @mock.patch("adapter.upload_and_publish_video")
    def test_upload_video_with_video_path_and_false_boolean_string(self, mock_upload):
        mock_upload.return_value = {"status": "success", "video_id": "test_vid_123"}
        tmp_video = Path(self._tmp.name) / "test.mp4"
        tmp_video.write_bytes(b"dummy video content")
        future_ts = int(time.time()) + 86400
        req = {
            "method": "POST",
            "path": "/v1/upload/video",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({
                "video_path": str(tmp_video),
                "title": "My Reel",
                "schedule_time": future_ts,
                "publish_type": "FEED",
                "enable_auto_translate": "false",
            }),
        }
        with mock.patch.dict("os.environ", {"FACEBOOK_SUITE_MEDIA_DIR": self._tmp.name}):
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("adapter must not read_bytes()")):
                resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        mock_upload.assert_called_once()
        _args, kwargs = mock_upload.call_args
        self.assertEqual(kwargs.get("title"), "My Reel")
        self.assertEqual(kwargs.get("scheduled_publish_time"), future_ts)
        self.assertEqual(kwargs.get("publish_type"), "FEED")
        self.assertFalse(kwargs.get("enable_auto_translate"))
        self.assertEqual(kwargs.get("video_path"), str(tmp_video.resolve()))

    @mock.patch("adapter.upload_and_publish_video")
    def test_upload_video_path_traversal_and_config_access_rejected(self, mock_upload):
        with mock.patch.dict("os.environ", {"FACEBOOK_SUITE_MEDIA_DIR": self._tmp.name}):
            for bad_path in ("/etc/passwd", str(client.get_config_path())):
                if bad_path == str(client.get_config_path()):
                    client.save_module_config({"enabled": True})
                req = {
                    "method": "POST",
                    "path": "/v1/upload/video",
                    "headers": {"content-type": "application/json"},
                    "body": json.dumps({
                        "video_path": bad_path,
                        "title": "Malicious",
                    }),
                }
                resp = handle_request(req)
                self.assertEqual(resp["status"], 400)
                mock_upload.assert_not_called()

    @mock.patch("adapter.upload_and_publish_video")
    def test_one_step_publish_with_file_path(self, mock_upload):
        mock_upload.return_value = {"status": "success", "video_id": "test_vid_456"}
        tmp_video = Path(self._tmp.name) / "short.mp4"
        tmp_video.write_bytes(b"another dummy short")
        future_ts = int(time.time()) + 90000
        req = {
            "method": "POST",
            "path": "/v1/publish",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({
                "target_id": "1435449429646177",
                "file_path": str(tmp_video),
                "title": "One Step Short",
                "scheduled_publish_time": future_ts,
            }),
        }
        with mock.patch.dict("os.environ", {"FACEBOOK_SUITE_MEDIA_DIR": self._tmp.name}):
            resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        mock_upload.assert_called_once()
        _args, kwargs = mock_upload.call_args
        self.assertEqual(kwargs.get("scheduled_publish_time"), future_ts)

    @mock.patch("adapter.publish_feed_status")
    def test_publish_status_with_schedule_time_and_rejects_past_or_invalid(self, mock_publish):
        mock_publish.return_value = {"id": "1435449429646177_status456"}
        future_ts = int(time.time()) + 120000
        req = {
            "method": "POST",
            "path": "/v1/publish/status",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({
                "message": "Scheduled live status",
                "schedule_time": future_ts,
            }),
        }
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        mock_publish.assert_called_once()
        _args, kwargs = mock_publish.call_args
        self.assertEqual(kwargs.get("scheduled_publish_time"), future_ts)

        mock_publish.reset_mock()
        for invalid_sched in ("tomorrow", True, int(time.time()) - 3600):
            bad_req = {
                "method": "POST",
                "path": "/v1/publish/status",
                "headers": {"content-type": "application/json"},
                "body": json.dumps({"message": "Do not publish live!", "schedule_time": invalid_sched}),
            }
            bad_resp = handle_request(bad_req)
            self.assertEqual(bad_resp["status"], 400)
            mock_publish.assert_not_called()

    @mock.patch("adapter.delete_object")
    def test_delete_route_body_and_query_param(self, mock_delete):
        mock_delete.return_value = {"success": True}
        req = {
            "method": "POST",
            "path": "/v1/delete",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"object_id": "1435449429646177_status123"}),
        }
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        self.assertTrue(json.loads(resp["body"])["success"])

        q_resp = handle_request({
            "method": "DELETE",
            "path": "/v1/delete?object_id=1435449429646177_status999",
            "headers": {},
            "body": "",
        })
        self.assertEqual(q_resp["status"], 200)

    def test_token_endpoint_masks_short_secret_properly(self):
        client.save_module_config({"access_token": "EAAshort12"})
        resp = handle_request({"method": "GET", "path": "/v1/token", "headers": {}, "body": ""})
        self.assertEqual(resp["status"], 200)
        data = json.loads(resp["body"])
        self.assertEqual(data["access_token"], "***")
        self.assertNotIn("EAAshort12", data["access_token"])

    def test_ui_renders_publish_studio_and_sanitizes_backslash_evil_namespace(self):
        client.save_module_config({"user_id": "100012345", "actor_id": "999888777", "enabled": True})
        req = {"method": "GET", "path": "/custom/facebook/ui", "headers": {}, "body": ""}
        resp = handle_request(req)
        self.assertEqual(resp["status"], 200)
        body = resp["body"]
        self.assertIn("Creator Publish Studio", body)
        self.assertIn("pubVideoType", body)
        self.assertIn("dub-lang-chk", body)
        self.assertIn("discoverPageToken", body)
        self.assertIn(f"v{MODULE_VERSION}", body)

        xss_html = render_module_ui_html(
            '/custom/facebook"></script><script>alert(1)</script>',
            cfg={"base_url": 'https://business.facebook.com"</script><script>alert(2)</script>'},
        )
        self.assertNotIn("<script>alert(1)</script>", xss_html)
        self.assertNotIn("<script>alert(2)</script>", xss_html)
        self.assertNotIn("</script><script>", xss_html)

        # Backslash (/\evil.com), protocol-relative (//evil.com), and cross-origin namespaces must fall back
        for bad_ns in ("https://evil.com/steal", "/\\evil.com", "\\\\evil.com", "//evil.com/path", "/custom/../evil"):
            hijack_html = render_module_ui_html(bad_ns)
            self.assertNotIn("evil.com", hijack_html, f"failed sanitizing namespace {bad_ns!r}")
            self.assertIn('const NS = "/custom/facebook";', hijack_html)

        # Double slashes inside valid relative path collapse cleanly to single slash
        collapsed_html = render_module_ui_html("/custom//facebook_v2///")
        self.assertIn('const NS = "/custom/facebook_v2";', collapsed_html)

    def test_mcp_jsonrpc_envelope_post_enforcement_and_tool_validation(self):
        # GET with x-mcp-tool MUST be rejected with 405
        get_mcp = handle_request({
            "method": "GET",
            "path": "/status",
            "headers": {"x-mcp-tool": "delete_object"},
            "body": json.dumps({"object_id": "123"}),
        })
        self.assertEqual(get_mcp["status"], 405)

        # JSON-RPC 2.0 MCP envelope on POST /mcp: initialize, notifications/initialized, tools/list, tools/call
        init_resp = handle_request({
            "method": "POST",
            "path": "/mcp",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        })
        self.assertEqual(init_resp["status"], 200)
        init_body = json.loads(init_resp["body"])
        self.assertEqual(init_body["result"]["serverInfo"]["name"], "facebook-suite")

        notif_resp = handle_request({
            "method": "POST",
            "path": "/mcp",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        })
        self.assertEqual(notif_resp["status"], 202)
        self.assertEqual(notif_resp["body"], "")

        rpc_list_resp = handle_request({
            "method": "POST",
            "path": "/mcp",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        })
        self.assertEqual(rpc_list_resp["status"], 200)
        rpc_tools = json.loads(rpc_list_resp["body"])["result"]["tools"]
        self.assertGreaterEqual(len(rpc_tools), 4)

        rpc_call_resp = handle_request({
            "method": "POST",
            "path": "/mcp",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "facebook-suite__get_status", "arguments": {}},
            }),
        })
        self.assertEqual(rpc_call_resp["status"], 200)
        rpc_call_body = json.loads(rpc_call_resp["body"])
        self.assertFalse(rpc_call_body["result"]["isError"])

        list_resp = handle_request({"method": "GET", "path": "/tools/list", "headers": {}, "body": ""})
        self.assertEqual(list_resp["status"], 200)
        tools = json.loads(list_resp["body"])["tools"]
        names = {t["name"] for t in tools}
        self.assertIn("get_status", names)
        self.assertIn("publish_status", names)

        call_resp = handle_request({
            "method": "POST",
            "path": "/tools/call",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"name": "facebook-suite__get_status", "arguments": {}}),
        })
        self.assertEqual(call_resp["status"], 200)
        payload = json.loads(call_resp["body"])
        self.assertFalse(payload["isError"])
        inner = json.loads(payload["content"][0]["text"])
        self.assertEqual(inner["version"], MODULE_VERSION)

        arr_resp = handle_request({
            "method": "POST",
            "path": "/tools/call",
            "headers": {"content-type": "application/json"},
            "body": "[1, 2, 3]",
        })
        self.assertEqual(arr_resp["status"], 400)

        bad_args_resp = handle_request({
            "method": "POST",
            "path": "/tools/call",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"name": "publish_status", "arguments": ["bad"]}),
        })
        self.assertEqual(bad_args_resp["status"], 400)

        past_mcp_resp = handle_request({
            "method": "POST",
            "path": "/tools/call",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({
                "name": "publish_status",
                "arguments": {"message": "Hi", "scheduled_publish_time": 1000},
            }),
        })
        self.assertEqual(past_mcp_resp["status"], 400)
        self.assertTrue(json.loads(past_mcp_resp["body"])["isError"])

        client.save_module_config({"enabled": False})
        disabled_list = handle_request({"method": "GET", "path": "/tools/list", "headers": {}, "body": ""})
        self.assertEqual(disabled_list["status"], 200)
        disabled_status = handle_request({
            "method": "POST",
            "path": "/mcp",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"name": "get_status", "arguments": {}}),
        })
        self.assertEqual(disabled_status["status"], 200)
        disabled_op = handle_request({
            "method": "POST",
            "path": "/tools/call",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({"name": "get_scopes", "arguments": {}}),
        })
        self.assertEqual(disabled_op["status"], 403)

        # Standard MCP 2025-11-25 / 2025-03-26 negotiation, JSON-RPC batch, NUL security, DELETE & SSE
        client.save_module_config({"enabled": True})
        init_2025 = handle_request({
            "method": "POST",
            "path": "/custom/facebook/mcp",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({
                "jsonrpc": "2.0",
                "id": "v1",
                "method": "initialize",
                "params": {"protocolVersion": "2025-11-25"},
            }),
        })
        self.assertEqual(init_2025["status"], 200)
        self.assertEqual(json.loads(init_2025["body"])["result"]["protocolVersion"], "2025-11-25")

        batch_resp = handle_request({
            "method": "POST",
            "path": "/custom/facebook/mcp",
            "headers": {"content-type": "application/json"},
            "body": json.dumps([
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 10, "method": "resources/list"},
                {"jsonrpc": "2.0", "id": 11, "method": "prompts/list"},
            ]),
        })
        self.assertEqual(batch_resp["status"], 200)
        batch_items = json.loads(batch_resp["body"])
        self.assertEqual(len(batch_items), 2)
        self.assertEqual(batch_items[0]["result"]["resources"], [])
        self.assertEqual(batch_items[1]["result"]["prompts"], [])

        bad_json_resp = handle_request({
            "method": "POST",
            "path": "/custom/facebook/mcp",
            "headers": {"content-type": "application/json"},
            "body": "{invalid-json",
        })
        self.assertEqual(bad_json_resp["status"], 400)
        self.assertEqual(json.loads(bad_json_resp["body"])["error"]["code"], -32700)

        nul_resp = handle_request({
            "method": "POST",
            "path": "/custom/facebook/mcp",
            "headers": {"content-type": "application/json"},
            "body": json.dumps({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {"name": "delete_object", "arguments": {"object_id": "123\x00456"}},
            }),
        })
        self.assertEqual(nul_resp["status"], 400)
        self.assertEqual(json.loads(nul_resp["body"])["error"]["code"], -32602)

        del_mcp = handle_request({"method": "DELETE", "path": "/custom/facebook/mcp", "headers": {}, "body": ""})
        self.assertEqual(del_mcp["status"], 204)

        sse_mcp = handle_request({"method": "GET", "path": "/custom/facebook/mcp/sse", "headers": {}, "body": ""})
        self.assertEqual(sse_mcp["status"], 200)
        self.assertIn("data: /custom/facebook/mcp", sse_mcp["body"])

    def test_stdio_stream_main_loop_resilience_and_unicode_decode_error(self):
        raw_stream = (
            json.dumps({"method": "GET", "path": "/status", "headers": {}, "body": ""}).encode("utf-8") + b"\n"
            + b"{malformed json line!!\n"
            + b"   \n"
            + b"\xff\xfeinvalid_utf8_bytes\n"
            + b"[1, 2, 3]\n"
            + json.dumps({"method": "POST", "path": "/v1/config", "body": "[1, 2]"}).encode("utf-8") + b"\n"
            + json.dumps({"method": "GET", "path": "/health", "probe": True}).encode("utf-8") + b"\n"
        )
        fake_stdin = io.TextIOWrapper(io.BytesIO(raw_stream), encoding="utf-8")
        fake_stdout = io.StringIO()

        with mock.patch("sys.stdin", fake_stdin), mock.patch("sys.stdout", fake_stdout):
            adapter.main()

        out_lines = [ln for ln in fake_stdout.getvalue().splitlines() if ln.strip()]
        # 6 non-empty lines (including invalid UTF-8 line) -> 6 valid JSON responses without crashing daemon
        self.assertEqual(len(out_lines), 6)
        parsed = [json.loads(ln) for ln in out_lines]
        self.assertEqual(parsed[0]["status"], 200)
        self.assertEqual(parsed[1]["status"], 400)
        self.assertEqual(parsed[2]["status"], 400)
        self.assertIn("Invalid UTF-8", parsed[2]["body"])
        self.assertEqual(parsed[3]["status"], 400)
        self.assertEqual(parsed[4]["status"], 400)
        self.assertEqual(parsed[5]["status"], 200)


if __name__ == "__main__":
    unittest.main()
