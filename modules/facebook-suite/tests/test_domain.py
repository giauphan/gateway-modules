"""
Unit tests for Meta Business Suite domain core, SSRF/CRLF validators, and HAR extraction.
"""

from pathlib import Path
import time
import unittest

from facebook_suite.domain import (
    DEFAULT_TRANSLATED_LANGUAGES,
    FacebookCredentials,
    PublishSpec,
    VideoUploadSession,
    build_rupload_headers,
    build_translated_audio_metadata,
    derive_jazoest,
    extract_facebook_config_from_har,
    is_trusted_facebook_host,
    mask_secret,
    parse_bool,
    parse_schedule_time,
    sanitize_filename,
    validate_base_url,
    validate_outbound_url,
)


class TestFacebookDomain(unittest.TestCase):

    def test_derive_jazoest(self):
        token = "test_token_abc:1:1234567890"
        jazoest = derive_jazoest(token)
        self.assertEqual(jazoest, "22167")
        self.assertEqual(derive_jazoest(""), "")

    def test_mask_secret(self):
        self.assertEqual(mask_secret(None), "not set")
        self.assertEqual(mask_secret(""), "not set")
        self.assertEqual(mask_secret("12345"), "***")
        masked = mask_secret("123456789", 4, 3)
        self.assertTrue(masked.startswith("1234..."))
        self.assertTrue(masked.endswith("789"))

    def test_extract_facebook_config_from_har_synthetic(self):
        sample_har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "url": "https://business.facebook.com/ajax/video/upload/requests/start/?av=987654321",
                            "method": "POST",
                            "headers": [
                                {"name": "Cookie", "value": "c_user=123456789; xs=abcd1234; datr=xyz987"},
                                {"name": "User-Agent", "value": "Mozilla/5.0 TestBrowser"},
                            ],
                            "postData": {
                                "text": "waterfall_id=test-uuid&target_id=987654321&__user=123456789&__bid=111222333&fb_dtsg=test_token_abc%3A1%3A1234567890&jazoest=22167&lsd=test_lsd_value"
                            },
                        }
                    }
                ]
            }
        }
        extracted = extract_facebook_config_from_har(sample_har)
        self.assertEqual(extracted["user_id"], "123456789")
        self.assertEqual(extracted["actor_id"], "987654321")
        self.assertEqual(extracted["target_id"], "987654321")
        self.assertEqual(extracted["business_id"], "111222333")
        self.assertEqual(extracted["fb_dtsg"], "test_token_abc:1:1234567890")
        self.assertEqual(extracted["jazoest"], "22167")
        self.assertEqual(extracted["lsd"], "test_lsd_value")
        self.assertIn("c_user", extracted["cookie"])
        self.assertEqual(extracted["user_agent"], "Mozilla/5.0 TestBrowser")

    def test_extract_ignores_third_party_and_spoofed_hosts(self):
        sample_har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "url": "https://evilfacebook.com/api/graphql/",
                            "method": "POST",
                            "headers": [{"name": "Cookie", "value": "c_user=666; xs=spoofed;"}],
                            "postData": {"text": "target_id=666&__user=666&fb_dtsg=spoof_dtsg"},
                        }
                    },
                    {
                        "request": {
                            "url": "http://business.facebook.com/api/graphql/",
                            "method": "POST",
                            "headers": [{"name": "Cookie", "value": "c_user=777; xs=http_insecure;"}],
                            "postData": {"text": "target_id=777&fb_dtsg=http_dtsg"},
                        }
                    },
                    {
                        "request": {
                            "url": "https://attacker@business.facebook.com/api/graphql/",
                            "method": "POST",
                            "headers": [{"name": "Cookie", "value": "c_user=888; xs=userinfo;"}],
                            "postData": {"text": "target_id=888&fb_dtsg=userinfo_dtsg"},
                        }
                    },
                    {
                        "request": {
                            "url": "https://analytics.thirdparty.com/track",
                            "method": "POST",
                            "headers": [
                                {"name": "Cookie", "value": "third_party_cookie=evil;"},
                                {"name": "User-Agent", "value": "EvilBrowser/1.0"},
                            ],
                            "postData": {
                                "text": "target_id=evil_id&__user=evil_user&fb_dtsg=evil_token"
                            },
                        }
                    },
                    {
                        "request": {
                            "url": "https://business.facebook.com/api/graphql/",
                            "method": "POST",
                            "headers": [
                                {"name": "Cookie", "value": "c_user=123456789; xs=valid_token;"},
                                {"name": "User-Agent", "value": "ValidBrowser/1.0"},
                            ],
                            "postData": {
                                "text": "target_id=987654321&__user=123456789&fb_dtsg=valid_dtsg"
                            },
                        }
                    },
                ]
            }
        }
        extracted = extract_facebook_config_from_har(sample_har)
        self.assertEqual(extracted["user_id"], "123456789")
        self.assertEqual(extracted["target_id"], "987654321")
        self.assertEqual(extracted["fb_dtsg"], "valid_dtsg")
        self.assertEqual(extracted["cookie"], "c_user=123456789; xs=valid_token")
        self.assertEqual(extracted["user_agent"], "ValidBrowser/1.0")

    def test_extract_har_urlencoded_dtsg_params_h2_cookies_and_malformed_entries(self):
        har_payload = {
            "log": {
                "entries": [
                    None,
                    "malformed_entry",
                    {"request": None},
                    {"request": {"url": "https://[::invalid-ipv6"}},
                    # Entry with pre-login cookie (no c_user/xs) should be upgraded by later auth cookie
                    {
                        "request": {
                            "url": "https://business.facebook.com/login/",
                            "headers": [{"name": "cookie", "value": "datr=prelogin_datr"}],
                        }
                    },
                    # Entry with split HTTP/2 cookie headers + URL-encoded fb_dtsg in postData.params
                    {
                        "request": {
                            "url": "https://business.facebook.com/api/graphql/",
                            "headers": [
                                {"name": "cookie", "value": "datr=xyz"},
                                {"name": "cookie", "value": "c_user=1000555666"},
                                {"name": "cookie", "value": "xs=secret_xs\r\nX-Evil: 1"},
                                {"name": "x-fb-lsd", "value": "lsd_tok"},
                            ],
                            "postData": {
                                "mimeType": "application/x-www-form-urlencoded",
                                "params": [
                                    {"name": "fb_dtsg", "value": "test_token_abc%3A1%3A1234567890"},
                                    {"name": "av", "value": "99887766"},
                                    {"name": "target_id", "value": "99887766"},
                                ],
                            },
                        }
                    },
                ]
            }
        }
        # Test UTF-8 BOM bytes decoding as well
        import json
        raw_bytes = b"\xef\xbb\xbf" + json.dumps(har_payload).encode("utf-8")
        extracted = extract_facebook_config_from_har(raw_bytes)
        self.assertEqual(extracted["fb_dtsg"], "test_token_abc:1:1234567890")
        self.assertEqual(extracted["jazoest"], "22167")
        self.assertEqual(extracted["user_id"], "1000555666")
        self.assertEqual(extracted["actor_id"], "99887766")
        self.assertIn("c_user=1000555666", extracted["cookie"])
        self.assertIn("xs=secret_xsX-Evil: 1", extracted["cookie"])
        self.assertNotIn("\r", extracted["cookie"])
        self.assertNotIn("\n", extracted["cookie"])

        with self.assertRaises(ValueError):
            extract_facebook_config_from_har("[1, 2, 3]")

    def test_extract_from_real_har_file(self):
        har_path = Path(__file__).resolve().parent.parent.parent.parent / "target" / "download-facebook.har"
        if not har_path.is_file():
            self.skipTest("target/download-facebook.har not present")

        with open(har_path, "r", encoding="utf-8") as f:
            raw = f.read()
        extracted = extract_facebook_config_from_har(raw)

        self.assertTrue(extracted["user_id"])
        self.assertTrue(extracted["actor_id"])
        self.assertTrue(extracted["target_id"])
        self.assertTrue(extracted["fb_dtsg"])
        self.assertTrue(extracted["jazoest"])
        self.assertTrue(extracted["lsd"])

    def test_ssrf_and_url_validators(self):
        self.assertEqual(validate_base_url("https://business.facebook.com/"), "https://business.facebook.com")
        self.assertTrue(is_trusted_facebook_host("facebook.com"))
        self.assertTrue(is_trusted_facebook_host("rupload.facebook.com"))
        self.assertFalse(is_trusted_facebook_host("evilfacebook.com"))
        self.assertFalse(is_trusted_facebook_host(".facebook.com"))
        self.assertFalse(is_trusted_facebook_host("a..facebook.com"))
        self.assertFalse(is_trusted_facebook_host("business.facebook.com."))

        blocked_urls = [
            "http://business.facebook.com",
            "https://user:pass@business.facebook.com",
            "https://evil.com@business.facebook.com",
            "https://127.0.0.1/api",
            "https://10.0.0.1/api",
            "https://172.16.5.4/api",
            "https://192.168.1.10/api",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/api",
            "https://0.0.0.0/api",
            "https://[::1]/api",
            "https://[fc00::1]/api",
            "https://[fe80::1]/api",
            "https://[::ffff:127.0.0.1]/api",
            "https://[::ffff:169.254.169.254]/api",
            "https://[64:ff9b::169.254.169.254]/api",
            "https://2130706433/api",
            "https://0x7f000001/api",
            "https://0177.0.0.1/api",
            "https://localhost/api",
            "https://localhost./api",
            "https://api.localhost/api",
            "https://evilfacebook.com/api",
        ]
        for bad in blocked_urls:
            with self.subTest(url=bad):
                with self.assertRaises(ValueError):
                    validate_outbound_url(bad, require_facebook_domain=False if "evilfacebook" not in bad and "business.facebook" not in bad else True)
                with self.assertRaises(ValueError):
                    validate_outbound_url(bad, require_facebook_domain=True)

        for bad_base in (
            "https://business.facebook.com/extra/path",
            "https://business.facebook.com?foo=bar",
            "https://business.facebook.com#frag",
        ):
            with self.assertRaises(ValueError):
                validate_base_url(bad_base)

    def test_build_rupload_headers_and_crlf_defense(self):
        session = VideoUploadSession(
            waterfall_id="test-waterfall",
            video_id="video-123",
            upload_session_id="session-456",
            file_size=2048,
            file_name="clip.mp4",
        )
        headers = build_rupload_headers(session, chunk_length=1024, offset=0, user_agent="CustomUA")
        self.assertEqual(headers["Offset"], "0")
        self.assertEqual(headers["X-Entity-Length"], "2048")
        self.assertEqual(headers["X-Entity-Name"], "clip.mp4")
        self.assertEqual(headers["X-Entity-Type"], "video/mp4")
        self.assertEqual(headers["Content-Length"], "1024")
        self.assertEqual(headers["composer_session_id"], "test-waterfall")
        self.assertEqual(headers["id"], "session-456")
        self.assertEqual(headers["product_media_id"], "video-123")
        self.assertEqual(headers["User-Agent"], "CustomUA")

        with self.assertRaises(ValueError):
            build_rupload_headers(session, 1024, 0, user_agent="BadUA\r\nX-Injected: 1")

        bad_session = VideoUploadSession(waterfall_id="wf", file_name="clip.mp4\r\nX-Evil: 1", file_size=100)
        with self.assertRaises(ValueError):
            build_rupload_headers(bad_session, 50, 0)

        self.assertEqual(sanitize_filename("../../etc/passwd"), "passwd")

    def test_parse_bool_and_schedule_time(self):
        self.assertFalse(parse_bool("false"))
        self.assertFalse(parse_bool("FALSE"))
        self.assertFalse(parse_bool("0"))
        self.assertFalse(parse_bool("off"))
        self.assertTrue(parse_bool("true"))
        self.assertTrue(parse_bool("1"))
        with self.assertRaises(ValueError):
            parse_bool("not_a_bool", strict=True)

        future_ts = int(time.time()) + 7200
        self.assertEqual(parse_schedule_time(str(future_ts)), future_ts)
        self.assertIsNone(parse_schedule_time(None))
        self.assertIsNone(parse_schedule_time(""))

        for invalid_sched in ("tomorrow", True, False, 0, -100, int(time.time()) - 60, future_ts * 1000):
            with self.assertRaises(ValueError):
                parse_schedule_time(invalid_sched)

    def test_build_translated_audio_metadata_default(self):
        meta = build_translated_audio_metadata()
        self.assertEqual(len(meta), 14)
        self.assertEqual(len(meta), len(DEFAULT_TRANSLATED_LANGUAGES))
        for item in meta:
            self.assertTrue(item["enabled"])
            self.assertFalse(item["is_lipsync_enabled"])
            self.assertFalse(item["require_review"])
            self.assertIn(item["lang_code"], DEFAULT_TRANSLATED_LANGUAGES)

    def test_build_translated_audio_metadata_custom_and_string_false(self):
        custom_langs = ["es_LA", "fr_FR", "de_DE"]
        meta = build_translated_audio_metadata(enabled="false", languages=custom_langs)
        self.assertEqual(len(meta), 3)
        self.assertEqual([m["lang_code"] for m in meta], custom_langs)
        for item in meta:
            self.assertFalse(item["enabled"])

        # Bare string instead of list must raise ValueError instead of iterating chars
        with self.assertRaises(ValueError):
            build_translated_audio_metadata(enabled=True, languages="en_US")  # type: ignore[arg-type]

    def test_publish_spec_auto_translate_defaults(self):
        spec = PublishSpec(target_id="123", video_id="456")
        self.assertTrue(spec.enable_auto_translate)
        self.assertIsNone(spec.translated_languages)
        creds = FacebookCredentials()
        self.assertFalse(creds.is_configured)


if __name__ == "__main__":
    unittest.main()
