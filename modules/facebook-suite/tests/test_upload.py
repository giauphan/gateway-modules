"""
Unit tests for Meta Business Suite upload and publish pipeline, streaming file reads,
authenticated rupload headers, finish offsets, and Graph fastpath error propagation.
"""

import json
import os
from pathlib import Path
import tempfile
from typing import Any, Dict, Optional
import unittest
from unittest import mock

from facebook_suite.domain import PublishSpec, VideoUploadSession
from facebook_suite.ports import FacebookTransportPort, FacebookUploadUseCasePort
from facebook_suite.upload import (
    DEFAULT_CHUNK_SIZE,
    FacebookUploadUseCase,
    finish_video_upload,
    publish_reel_or_post,
    upload_and_publish_video,
    upload_video_chunk,
    upload_video_graph,
    validate_video_file_path,
)


class MockFacebookTransport(FacebookTransportPort):
    """In-memory mock transport for unit testing without live network."""

    def __init__(
        self,
        *,
        start_payload: Optional[Dict[str, Any]] = None,
        binary_response_fn=None,
    ):
        self.calls = []
        self.binary_headers = []
        self.stream_payloads = []
        self.uploaded_chunks = bytearray()
        self._start_payload = start_payload
        self._binary_response_fn = binary_response_fn

    def post_form(
        self,
        url: str,
        form_data: Dict[str, Any],
        headers: Dict[str, str],
        timeout: int = 30,
    ) -> Dict[str, Any]:
        self.calls.append(("post_form", url, form_data))
        if "init_upload" in url:
            return {"payload": {"videoUploader": [{"start_uri": "mock"}]}}
        if "requests/start" in url:
            if self._start_payload is not None:
                return {"payload": self._start_payload}
            return {
                "payload": {
                    "video_id": "mock_video_123",
                    "upload_session_id": "mock_session_456",
                    "start_offset": 0,
                    "end_offset": 1048576,
                    "skip_upload": False,
                }
            }
        if "requests/receive" in url:
            return {"payload": {"start_offset": 1024, "end_offset": 1024}}
        if "api/graphql" in url:
            return {"data": {"story_create": {"id": "story_mock_789"}}}
        return {"status": "ok"}

    def post_binary(
        self,
        url: str,
        data: bytes,
        headers: Dict[str, str],
        timeout: int = 60,
    ) -> Dict[str, Any]:
        self.calls.append(("post_binary", url, len(data)))
        self.binary_headers.append(dict(headers))
        self.uploaded_chunks.extend(data)
        if self._binary_response_fn is not None:
            return self._binary_response_fn(len(self.calls), data, headers)
        return {"status": 200, "bytes_written": len(data)}

    def post_stream(
        self,
        url: str,
        data: Any,
        headers: Dict[str, str],
        timeout: int = 60,
    ) -> Dict[str, Any]:
        self.calls.append(("post_stream", url, dict(headers)))
        self.stream_payloads.append(data)
        return {"id": "graph_vid_mock_1"}


class TestFacebookUpload(unittest.TestCase):

    def test_upload_session_progress(self):
        session = VideoUploadSession(
            waterfall_id="test-waterfall-123",
            video_id="video-987",
            upload_session_id="session-654",
            start_offset=0,
            end_offset=0,
            file_size=2000000,
        )
        self.assertFalse(session.is_complete)
        session.end_offset = 1000000
        self.assertFalse(session.is_complete)
        session.end_offset = 2000000
        self.assertTrue(session.is_complete)

    def test_publish_spec(self):
        spec = PublishSpec(
            target_id="987654321",
            video_id="video-987",
            title="My New Reel",
            description="Testing reel description",
            publish_type="REEL",
        )
        self.assertEqual(spec.target_id, "987654321")
        self.assertEqual(spec.video_id, "video-987")
        self.assertEqual(spec.publish_type, "REEL")
        self.assertEqual(spec.title, "My New Reel")

    def test_chunking_offsets(self):
        total_size = 2500000
        chunk_size = DEFAULT_CHUNK_SIZE
        offsets = []
        offset = 0
        while offset < total_size:
            chunk_len = min(chunk_size, total_size - offset)
            offsets.append((offset, offset + chunk_len))
            offset += chunk_len

        self.assertEqual(len(offsets), 3)
        self.assertEqual(offsets[0], (0, 1048576))
        self.assertEqual(offsets[1], (1048576, 2097152))
        self.assertEqual(offsets[2], (2097152, 2500000))

    def test_rupload_chunk_merges_cookie_lsd_and_finish_sends_zero_start_offset(self):
        mock_tp = MockFacebookTransport()
        cfg = {
            "base_url": "https://www.facebook.com",
            "actor_id": "987654321",
            "target_id": "987654321",
            "user_id": "123456789",
            "cookie": "c_user=123456789; xs=secret_xs_tok;",
            "lsd": "lsd_token_abc",
            "fb_dtsg": "dtsg_tok",
        }
        session = VideoUploadSession(
            waterfall_id="wf_auth_test",
            video_id="vid_auth_1",
            upload_session_id="sess_auth_1",
            start_offset=512,
            file_size=1024,
            file_name="clip.mp4",
        )
        chunk_res = upload_video_chunk(cfg, session, b"X" * 512, 512, transport=mock_tp)
        self.assertEqual(chunk_res["status"], 200)
        self.assertEqual(len(mock_tp.binary_headers), 1)
        sent_hdrs = mock_tp.binary_headers[0]
        self.assertEqual(sent_hdrs["Cookie"], "c_user=123456789; xs=secret_xs_tok;")
        self.assertEqual(sent_hdrs["x-fb-lsd"], "lsd_token_abc")
        self.assertEqual(sent_hdrs["Origin"], "https://www.facebook.com")
        self.assertEqual(sent_hdrs["Content-Type"], "application/octet-stream")
        self.assertEqual(sent_hdrs["Offset"], "512")

        # finish_video_upload must send start_offset="0" (0..file_size) and validate video_id
        fin_res = finish_video_upload(cfg, session, transport=mock_tp)
        self.assertNotIn("error", fin_res)
        receive_call = next(c for c in mock_tp.calls if c[0] == "post_form" and "requests/receive" in c[1])
        self.assertEqual(receive_call[2]["start_offset"], "0")
        self.assertEqual(receive_call[2]["end_offset"], "1024")
        self.assertEqual(receive_call[2]["video_id"], "vid_auth_1")

        # Invalid or empty video_id must be rejected with 400
        bad_session = VideoUploadSession(waterfall_id="wf_bad", video_id="../evil", file_size=1024)
        bad_fin = finish_video_upload(cfg, bad_session, transport=mock_tp)
        self.assertEqual(bad_fin["error"]["code"], 400)

    def test_mock_transport_upload_and_publish_pipeline(self):
        mock_tp = MockFacebookTransport()
        cfg = {
            "base_url": "https://business.facebook.com",
            "actor_id": "987654321",
            "target_id": "987654321",
            "user_id": "123456789",
            "fb_dtsg": "mock_token",
        }
        dummy_video = b"MOCK_MP4_HEADER" + b"\x00" * 2048

        use_case = FacebookUploadUseCase(cfg=cfg, transport=mock_tp)
        self.assertIsInstance(use_case, FacebookUploadUseCasePort)

        res = use_case.upload_and_publish(
            video_bytes=dummy_video,
            file_name="test_reel.mp4",
            title="Clean Architecture Reel",
            description="Testing DIP with Mock Transport",
        )

        self.assertEqual(res["status"], "success")
        self.assertEqual(res["video_id"], "mock_video_123")
        self.assertEqual(res["target_id"], "987654321")
        self.assertIn("data", res["publish_result"])

        action_names = [call[0] for call in mock_tp.calls]
        self.assertIn("post_form", action_names)
        self.assertIn("post_binary", action_names)

    def test_streaming_file_upload_without_read_bytes_and_skip_upload_false_string(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            video_file = Path(tmpdir) / "large_sim.mp4"
            expected_data = b"".join(bytes([i % 251]) * 600 for i in range(10))
            video_file.write_bytes(expected_data)

            mock_tp = MockFacebookTransport(
                start_payload={
                    "video_id": "stream_vid_1",
                    "upload_session_id": "stream_sess_1",
                    "start_offset": "0",
                    "end_offset": "1024",
                    "skip_upload": "false",
                }
            )
            cfg = {
                "base_url": "https://business.facebook.com",
                "actor_id": "987654321",
                "target_id": "987654321",
                "user_id": "123456789",
                "fb_dtsg": "mock_token",
            }

            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes() must not be called")):
                res = upload_and_publish_video(
                    cfg,
                    video_path=video_file,
                    file_name="large_sim.mp4",
                    chunk_size=1024,
                    transport=mock_tp,
                )

            self.assertEqual(res["status"], "success")
            self.assertEqual(bytes(mock_tp.uploaded_chunks), expected_data)
            binary_calls = [c for c in mock_tp.calls if c[0] == "post_binary"]
            self.assertEqual(len(binary_calls), 6)

    def test_stalled_and_malformed_rupload_offsets_abort_without_infinite_loop(self):
        cfg = {
            "base_url": "https://business.facebook.com",
            "actor_id": "987654321",
            "target_id": "987654321",
            "user_id": "123456789",
            "fb_dtsg": "mock_token",
        }
        payload_bytes = b"A" * 2048

        stalled_tp = MockFacebookTransport(
            binary_response_fn=lambda _idx, _data, _hdrs: {"status": 200, "start_offset": "0", "end_offset": "1024"}
        )
        stalled_res = upload_and_publish_video(
            cfg, payload_bytes, chunk_size=1024, transport=stalled_tp
        )
        self.assertEqual(stalled_res["status"], "error")
        self.assertEqual(stalled_res["step"], "chunk")
        binary_calls = [c for c in stalled_tp.calls if c[0] == "post_binary"]
        self.assertEqual(len(binary_calls), 1)

        oob_tp = MockFacebookTransport(
            binary_response_fn=lambda _idx, _data, _hdrs: {"status": 200, "start_offset": 999999}
        )
        oob_res = upload_and_publish_video(cfg, payload_bytes, chunk_size=1024, transport=oob_tp)
        self.assertEqual(oob_res["status"], "error")
        self.assertEqual(oob_res["step"], "chunk")

        neg_tp = MockFacebookTransport(
            start_payload={"video_id": "v1", "upload_session_id": "s1", "start_offset": -5}
        )
        neg_res = upload_and_publish_video(cfg, payload_bytes, transport=neg_tp)
        self.assertEqual(neg_res["status"], "error")
        self.assertEqual(neg_res["step"], "start")

        nan_tp = MockFacebookTransport(
            start_payload={"video_id": "v1", "upload_session_id": "s1", "start_offset": "not_an_int"}
        )
        nan_res = upload_and_publish_video(cfg, payload_bytes, transport=nan_tp)
        self.assertEqual(nan_res["status"], "error")
        self.assertEqual(nan_res["step"], "start")

        list_tp = MockFacebookTransport()
        list_tp.post_form = mock.MagicMock(side_effect=[
            {"payload": {}},
            {"payload": ["unexpected_list"]},
        ])
        list_res = upload_and_publish_video(cfg, payload_bytes, transport=list_tp)
        self.assertEqual(list_res["status"], "error")
        self.assertEqual(list_res["step"], "start")

    def test_special_files_symlinks_and_directories_rejected(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            with self.assertRaises(ValueError):
                validate_video_file_path(root, allowed_roots=[root])

            empty_file = root / "empty.mp4"
            empty_file.write_bytes(b"")
            with self.assertRaises(ValueError):
                validate_video_file_path(empty_file, allowed_roots=[root])

            real_file = root / "real.mp4"
            real_file.write_bytes(b"valid video bytes")
            sym_file = root / "link.mp4"
            os.symlink(real_file, sym_file)
            with self.assertRaises(ValueError):
                validate_video_file_path(sym_file, allowed_roots=[root])

            if hasattr(os, "mkfifo"):
                fifo_path = root / "pipe.mp4"
                os.mkfifo(fifo_path)
                with self.assertRaises(ValueError):
                    validate_video_file_path(fifo_path, allowed_roots=[root])

    @mock.patch("urllib.request.urlopen")
    def test_upload_video_graph_fastpath_only_for_feed_and_propagates_errors(self, mock_urlopen):
        captured_bodies = []
        captured_headers = []

        def fake_urlopen(req, timeout=60):
            captured_headers.append({k.lower(): v for k, v in req.header_items()})
            if hasattr(req.data, "read"):
                captured_bodies.append(req.data.read())
            else:
                captured_bodies.append(req.data)
            resp = mock.MagicMock()
            resp.read.return_value = json.dumps({"id": "999888777"}).encode("utf-8")
            ctx = mock.MagicMock()
            ctx.__enter__.return_value = resp
            return ctx

        mock_urlopen.side_effect = fake_urlopen

        cfg = {
            "actor_id": "987654321",
            "target_id": "987654321",
            "access_token": "EAAtest_token_123",
        }

        # 1. REEL/STORY must NOT trigger upload_video_graph even when access_token is present and fb_dtsg is absent
        reel_tp = MockFacebookTransport()
        reel_res = upload_and_publish_video(
            cfg,
            b"REEL_VIDEO_BYTES",
            publish_type="REEL",
            transport=reel_tp,
        )
        self.assertEqual(reel_res["status"], "success")
        self.assertEqual(mock_urlopen.call_count, 0, "REEL must never use /{tid}/videos Graph fastpath")
        self.assertTrue(any(c[0] == "post_binary" for c in reel_tp.calls))

        # 2. FEED triggers upload_video_graph with Authorization: Bearer header (not in body/query)
        res = upload_and_publish_video(
            cfg,
            b"FAKE_VIDEO_BYTES",
            file_name="test.mp4",
            title="Graph Fastpath",
            description="Testing graph video upload",
            publish_type="FEED",
        )
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["video_id"], "999888777")
        self.assertIn(b"FAKE_VIDEO_BYTES", captured_bodies[0])
        self.assertNotIn(b"EAAtest_token_123", captured_bodies[0])
        self.assertEqual(captured_headers[0]["authorization"], "Bearer EAAtest_token_123")

        with tempfile.TemporaryDirectory() as tmpdir:
            vf = Path(tmpdir) / "graph_stream.mp4"
            vf.write_bytes(b"STREAMED_GRAPH_MP4_DATA")
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes() called")):
                res2 = upload_and_publish_video(
                    cfg,
                    video_path=vf,
                    file_name='clean"quote.mp4',
                    publish_type="POST",
                )
            self.assertEqual(res2["status"], "success")
            self.assertIn(b"STREAMED_GRAPH_MP4_DATA", captured_bodies[1])
            self.assertIn(b'filename="cleanquote.mp4"', captured_bodies[1])

        # 3. When Graph fastpath returns an error, propagate it directly without falling back to init_video_upload
        fallback_spy_tp = MockFacebookTransport()
        with mock.patch(
            "facebook_suite.upload.upload_video_graph",
            return_value={"error": {"code": 401, "message": "Invalid OAuth access token"}},
        ):
            err_res = upload_and_publish_video(
                cfg,
                b"FEED_BYTES",
                publish_type="FEED",
                transport=fallback_spy_tp,
            )
        self.assertEqual(err_res["status"], "error")
        self.assertEqual(err_res["error"]["code"], 401)
        self.assertEqual(len(fallback_spy_tp.calls), 0, "must not fall through to cookie init_video_upload")
        self.assertTrue(callable(upload_video_graph))

    @mock.patch("urllib.request.urlopen")
    def test_upload_video_graph_routes_through_injected_transport_port(self, mock_urlopen):
        cfg = {
            "actor_id": "987654321",
            "target_id": "987654321",
            "access_token": "EAAtest_token_123",
        }
        tp = MockFacebookTransport()
        res = upload_and_publish_video(
            cfg,
            b"INJECTED_TRANSPORT_BYTES",
            file_name="injected.mp4",
            publish_type="FEED",
            transport=tp,
        )
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["video_id"], "graph_vid_mock_1")

        stream_calls = [c for c in tp.calls if c[0] == "post_stream"]
        self.assertEqual(len(stream_calls), 1, f"expected one post_stream call, got {tp.calls}")
        self.assertEqual(stream_calls[0][2]["Authorization"], "Bearer EAAtest_token_123")
        payload = tp.stream_payloads[0]
        if hasattr(payload, "read"):
            payload = payload.read()
        self.assertIn(b"INJECTED_TRANSPORT_BYTES", payload)
        self.assertEqual(
            mock_urlopen.call_count,
            0,
            "an injected transport must not fall back to urllib",
        )

    def test_publish_reel_or_post_includes_auto_translate_by_default(self):
        mock_tp = MockFacebookTransport()
        cfg = {"base_url": "https://business.facebook.com", "actor_id": "987", "user_id": "123", "fb_dtsg": "tok"}
        spec = PublishSpec(target_id="987", video_id="vid-101", title="Translate Video")

        res = publish_reel_or_post(cfg, spec, transport=mock_tp)
        self.assertIn("data", res)

        form_call = next(c for c in mock_tp.calls if c[0] == "post_form")
        form_data = form_call[2]
        variables = json.loads(form_data["variables"])
        base = variables["input"]["base"]

        self.assertIn("attachments", base)
        att = base["attachments"][0]["video"]
        self.assertEqual(att["id"], "vid-101")
        tam = att["additional_video_metadata"]["translatedAudioMetadata"]
        self.assertEqual(len(tam), 14)
        for entry in tam:
            self.assertTrue(entry["enabled"])
            self.assertIn("lang_code", entry)

    def test_publish_reel_or_post_auto_translate_disabled(self):
        mock_tp = MockFacebookTransport()
        cfg = {"base_url": "https://business.facebook.com", "actor_id": "987", "user_id": "123", "fb_dtsg": "tok"}
        spec = PublishSpec(target_id="987", video_id="vid-102", enable_auto_translate=False)

        res = publish_reel_or_post(cfg, spec, transport=mock_tp)
        self.assertIn("data", res)

        form_call = next(c for c in mock_tp.calls if c[0] == "post_form")
        variables = json.loads(form_call[2]["variables"])
        base = variables["input"]["base"]
        self.assertNotIn("attachments", base)

    def test_publish_reel_or_post_custom_languages(self):
        mock_tp = MockFacebookTransport()
        cfg = {"base_url": "https://business.facebook.com", "actor_id": "987", "user_id": "123", "fb_dtsg": "tok"}
        spec = PublishSpec(
            target_id="987",
            video_id="vid-103",
            enable_auto_translate=True,
            translated_languages=["vi_VN", "th_TH"],
        )

        res = publish_reel_or_post(cfg, spec, transport=mock_tp)
        self.assertIn("data", res)

        form_call = next(c for c in mock_tp.calls if c[0] == "post_form")
        variables = json.loads(form_call[2]["variables"])
        tam = variables["input"]["base"]["attachments"][0]["video"]["additional_video_metadata"]["translatedAudioMetadata"]
        self.assertEqual(len(tam), 2)
        self.assertEqual([e["lang_code"] for e in tam], ["vi_VN", "th_TH"])


if __name__ == "__main__":
    unittest.main()
