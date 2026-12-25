import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from adapter import handle_request
from tiktok_studio.client import (
    build_masked_config_view,
    build_upstream_headers,
    load_module_config,
    publish_video_post,
    save_module_config,
)
from tiktok_studio.domain import (
    MODULE_VERSION,
    extract_best_download_url,
    extract_csrf_from_cookie,
    extract_tiktok_config_from_har,
    mask_secret,
    parse_item_list_response,
    validate_count,
    validate_item_id,
)
from tiktok_studio.upload import sigv4_headers, upload_video_binary


class TestTikTokStudioModule(unittest.TestCase):
    def setUp(self):
        self._tmp_dir = tempfile.mkdtemp(prefix="tt_studio_test_")
        self._env_patch = patch.dict(
            os.environ,
            {
                "TIKTOK_STUDIO_CONFIG_DIR": self._tmp_dir,
                "TIKTOK_STUDIO_MEDIA_DIR": self._tmp_dir,
            },
        )
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()
        shutil.rmtree(self._tmp_dir, ignore_errors=True)

    def test_extract_best_download_url_prefers_cdn(self):
        urls = [
            "https://www.tiktok.com/aweme/v1/play/?video_id=v1",
            "https://v16-webapp-prime.tiktok.com/video/tos/alisg/tos-alisg-pve-0037c001/abc/?a=1988",
            "https://v16m-default.tiktokcdn.com/abc123/video/tos/alisg/v-1/?a=0",
        ]
        self.assertEqual(
            extract_best_download_url(urls),
            "https://v16-webapp-prime.tiktok.com/video/tos/alisg/tos-alisg-pve-0037c001/abc/?a=1988",
        )

    def test_parse_studio_item_list_response(self):
        raw = {
            "status_code": 0,
            "has_more": False,
            "cursor": "1729000000",
            "item_list": [
                {
                    "item_id": "7420000000000000001",
                    "desc": "Creator Studio Video #tiktok",
                    "create_time": "1729000000",
                    "post_time": "1729100000",
                    "schedule_time": "1729100000",
                    "duration": 15000,
                    "cover_url": ["https://p16-sign-sg.tiktokcdn.com/cover.jpeg"],
                    "play_addr": [
                        "https://www.tiktok.com/aweme/v1/play/?video_id=v1",
                        "https://webapp-sg.tiktok.com/video/tos/alisg/direct.mp4",
                    ],
                    "play_count": "1200",
                    "like_count": "85",
                    "comment_count": "10",
                    "share_count": "4",
                }
            ],
        }
        parsed = parse_item_list_response(raw)
        self.assertEqual(parsed["status_code"], 0)
        self.assertEqual(len(parsed["items"]), 1)
        item = parsed["items"][0]
        self.assertEqual(item["id"], "7420000000000000001")
        self.assertEqual(
            item["download_url"],
            "https://webapp-sg.tiktok.com/video/tos/alisg/direct.mp4",
        )
        self.assertEqual(item["stats"]["play_count"], 1200)
        self.assertEqual(item["schedule_time"], 1729100000)
        self.assertEqual(item["post_time"], 1729100000)
        self.assertTrue(item["is_scheduled"])

    def test_extract_har_credentials(self):
        har = json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "url": "https://www.tiktok.com/tiktok/creator/manage/item_list/v1/?aid=1988",
                                "headers": [
                                    {
                                        "name": "Cookie",
                                        "value": "sessionid=abc123456789; sid_tt=abc",
                                    },
                                    {
                                        "name": "x-tt-csrf-token",
                                        "value": "csrf_token_987654321",
                                    },
                                ],
                                "cookies": [],
                            }
                        }
                    ]
                }
            }
        )
        cfg = extract_tiktok_config_from_har(har)
        self.assertEqual(cfg["base_url"], "https://www.tiktok.com")
        self.assertIn("sessionid=abc123456789", cfg["cookie"])
        self.assertEqual(cfg["csrf_token"], "csrf_token_987654321")

    def test_extract_csrf_from_cookie_and_auto_config_derivation(self):
        raw_cookie = "sessionid=sess_111; tt_csrf_token=GMEXcsrf1234567890vAfY; sid_tt=222"
        self.assertEqual(
            extract_csrf_from_cookie(raw_cookie), "GMEXcsrf1234567890vAfY"
        )
        self.assertEqual(
            extract_csrf_from_cookie("sid_tt=222; csrf_session_id=fallback_csrf_99"),
            "fallback_csrf_99",
        )
        self.assertEqual(extract_csrf_from_cookie("sessionid=only_session"), "")

        saved = save_module_config({"cookie": raw_cookie})
        self.assertEqual(saved["csrf_token"], "GMEXcsrf1234567890vAfY")

        reloaded = load_module_config()
        self.assertEqual(reloaded["csrf_token"], "GMEXcsrf1234567890vAfY")

        # Rotating cookie without passing explicit csrf_token refreshes derived csrf_token
        rotated = save_module_config(
            {"cookie": "sessionid=sess_222; tt_csrf_token=NEWCSRF9876543210ABCD"}
        )
        self.assertEqual(rotated["csrf_token"], "NEWCSRF9876543210ABCD")

        # Legacy config.json on disk with blank csrf_token derives it transparently
        cfg_only_cookie = {
            "base_url": "https://www.tiktok.com",
            "cookie": raw_cookie,
            "csrf_token": "",
            "enabled": True,
        }
        masked = build_masked_config_view(cfg_only_cookie)
        self.assertTrue(masked["has_cookie"])
        self.assertTrue(masked["has_csrf_token"])
        self.assertEqual(masked["masked_csrf_token"], "GMEX...vAfY")

        upstream_hdrs = build_upstream_headers(cfg_only_cookie)
        self.assertEqual(upstream_hdrs["x-tt-csrf-token"], "GMEXcsrf1234567890vAfY")
        self.assertEqual(upstream_hdrs["tt-csrf-token"], "GMEXcsrf1234567890vAfY")

        override_hdrs = build_upstream_headers(
            cfg_only_cookie,
            {"x-tiktok-cookie": "sessionid=override; tt-csrf-token=OVERRIDE_CSRF_7777"},
        )
        self.assertEqual(override_hdrs["x-tt-csrf-token"], "OVERRIDE_CSRF_7777")

    def test_validation_and_masking(self):
        self.assertEqual(validate_item_id("7489123456789012345"), "7489123456789012345")
        self.assertEqual(validate_count(10), 10)
        self.assertEqual(mask_secret("sessionid_123456789"), "sess...6789")

    def test_adapter_status_health_prefix_stripping_and_404(self):
        ui_resp = handle_request({"method": "GET", "path": "/custom/tiktok/ui"})
        self.assertEqual(ui_resp["status"], 200)
        self.assertIn("TikTok Creator Studio Config", ui_resp["body"])
        self.assertIn("tt-cfg-form", ui_resp["body"])
        self.assertEqual(ui_resp["headers"]["x-frame-options"], "DENY")

        health_resp = handle_request({"method": "GET", "path": "/custom/tiktok/health"})
        self.assertEqual(health_resp["status"], 200)
        hbody = json.loads(health_resp["body"])
        self.assertEqual(hbody["status"], "healthy")
        self.assertTrue(hbody["ok"])
        self.assertEqual(hbody["version"], MODULE_VERSION)

        legacy_status = handle_request({"method": "GET", "path": "/tiktok/v1/status"})
        self.assertEqual(legacy_status["status"], 200)
        body = json.loads(legacy_status["body"])
        self.assertIn("configured", body)

        not_found = handle_request({"method": "GET", "path": "/custom/tiktok/nonexistent"})
        self.assertEqual(not_found["status"], 404)

    def test_atomic_config_persistence_and_permissions(self):
        saved = save_module_config(
            {
                "base_url": "https://www.tiktok.com/",
                "cookie": "sessionid=secret_session_12345",
                "csrf_token": "csrf_abc_98765",
                "enabled": True,
            }
        )
        self.assertEqual(saved["base_url"], "https://www.tiktok.com")
        cfg_file = Path(self._tmp_dir) / "config.json"
        self.assertTrue(cfg_file.is_file())
        mode = stat.S_IMODE(cfg_file.stat().st_mode)
        self.assertEqual(mode, 0o600)
        reloaded = load_module_config()
        self.assertEqual(reloaded["cookie"], "sessionid=secret_session_12345")

    @patch(
        "adapter.load_module_config",
        return_value={"enabled": True, "cookie": "", "base_url": "https://www.tiktok.com"},
    )
    def test_publish_visibility_mapping(self, _mock_cfg):
        resp = handle_request(
            {
                "method": "POST",
                "path": "/custom/tiktok/v1/publish",
                "body": json.dumps({"text": "test post", "visibility": "only-me"}),
            }
        )
        self.assertEqual(resp["status"], 401)

    def test_sigv4_headers_generation(self):
        headers, qs = sigv4_headers(
            sk="test_sk",
            ak="test_ak",
            st="test_st",
            method="GET",
            host="www.tiktok.com",
            path="/top/v1",
            query_params={"Action": "ApplyUploadInner"},
            body_bytes=b"",
        )
        self.assertIn("Authorization", headers)
        self.assertTrue(headers["Authorization"].startswith("AWS4-HMAC-SHA256"))
        self.assertIn("Credential=test_ak", headers["Authorization"])
        self.assertEqual(headers["X-Amz-Security-Token"], "test_st")
        self.assertIn("Action=ApplyUploadInner", qs)

    @patch("tiktok_studio.client.fetch_upstream_json")
    def test_upload_video_binary_pipeline(self, mock_fetch):
        mock_fetch.side_effect = [
            {
                "video_token_v5": {
                    "access_key_id": "ak_1",
                    "secret_acess_key": "sk_1",
                    "session_token": "st_1",
                }
            },
            {
                "Result": {
                    "InnerUploadAddress": {
                        "UploadNodes": [
                            {
                                "Vid": "v09044g40000testvid",
                                "UploadHost": "tos-alisg-v.tiktokcdn.com",
                                "SessionKey": "sess_key_1",
                                "StoreInfos": [
                                    {
                                        "StoreUri": "tos-alisg-p-0037/abc123",
                                        "Auth": "tos_auth_tok",
                                    }
                                ],
                            }
                        ]
                    }
                }
            },
            {"code": 2000},
            {"code": 2000},
            {"Result": {"Results": [{"Vid": "v09044g40000testvid"}]}},
        ]
        cfg = {"base_url": "https://www.tiktok.com", "cookie": "sessionid=123"}
        vid = upload_video_binary(cfg, {}, b"fake-mp4-binary-payload")
        self.assertEqual(vid, "v09044g40000testvid")
        self.assertEqual(mock_fetch.call_count, 5)

    @patch("tiktok_studio.client.fetch_upstream_json")
    @patch("tiktok_studio.client.TikTokSigner")
    @patch("tiktok_studio.client.create_project", return_value="test_creation_id_123")
    def test_publish_video_post_with_schedule_time(
        self, _mock_create, mock_signer_cls, mock_fetch
    ):
        mock_signer = mock_signer_cls.return_value.__enter__.return_value
        mock_signer.sign.return_value = {"x_bogus": "bogus123", "signature": "sig123"}
        mock_fetch.return_value = {
            "status_code": 0,
            "project_id": "proj_999",
            "project_status": 1,
            "single_post_resp_list": [{"item_id": "item_888"}],
        }
        cfg = {
            "base_url": "https://www.tiktok.com",
            "cookie": "sessionid=123; msToken=tok456",
        }
        target_time = int(time.time()) + 3600
        body = {
            "video_id": "v09044g4000000000000000000000000",
            "text": "Scheduled post test",
            "schedule_time": target_time,
            "visibility": "only-me",
        }
        res = publish_video_post(cfg, {}, body)
        self.assertEqual(res["status"], "scheduled")
        self.assertEqual(res["schedule_time"], target_time)
        self.assertEqual(res["project_id"], "proj_999")
        self.assertEqual(res["visibility"], "public")

        call_args = mock_fetch.call_args
        sent_body = json.loads(call_args.kwargs["body"].decode("utf-8"))
        feature = sent_body["feature_common_info_list"][0]
        self.assertEqual(feature["schedule_time"], target_time)
        self.assertEqual(feature["privacy_setting_info"]["visibility_type"], 0)
        self.assertEqual(feature["privacy_setting_info"]["allow_content_reuse"], 1)
        self.assertEqual(feature["privacy_setting_info"]["allow_ai_remix"], 1)

    def test_schedule_time_boundary_validation(self):
        cfg = {"base_url": "https://www.tiktok.com", "cookie": "sessionid=123;"}

        too_soon = int(time.time()) + 300
        with self.assertRaises(ValueError) as ctx:
            publish_video_post(
                cfg, {}, {"video_id": "v123", "schedule_time": too_soon}
            )
        self.assertIn("at least 15 minutes", str(ctx.exception))

        too_far = int(time.time()) + 35 * 86400
        with self.assertRaises(ValueError) as ctx2:
            publish_video_post(
                cfg, {}, {"video_id": "v123", "schedule_time": too_far}
            )
        self.assertIn("exceeds maximum schedule window", str(ctx2.exception))

    def test_openai_models_and_chat_completions_routes(self):
        models_resp = handle_request(
            {"method": "GET", "path": "/custom/tiktok/v1/models"}
        )
        self.assertEqual(models_resp["status"], 200)
        self.assertEqual(
            json.loads(models_resp["body"])["data"][0]["id"], "tiktok-studio"
        )

        chat_resp = handle_request(
            {
                "method": "POST",
                "path": "/custom/tiktok/v1/chat/completions",
                "body": json.dumps({"messages": [{"role": "user", "content": "hi"}]}),
            }
        )
        self.assertEqual(chat_resp["status"], 200)
        self.assertEqual(json.loads(chat_resp["body"])["object"], "chat.completion")

        wrong_method = handle_request(
            {"method": "GET", "path": "/custom/tiktok/v1/chat/completions"}
        )
        self.assertEqual(wrong_method["status"], 404)


if __name__ == "__main__":
    unittest.main()
