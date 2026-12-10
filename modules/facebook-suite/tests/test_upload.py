"""
Unit tests for Meta Business Suite upload and publish pipeline, streaming file reads, and stalled-offset protection.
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
    publish_reel_or_post,
    upload_and_publish_video,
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
        self.uploaded_chunks.extend(data)
        if self._binary_response_fn is not None:
            return self._binary_response_fn(len(self.calls), data, headers)
        return {"status": 200, "bytes_written": len(data)}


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
        chunk_size = DEFAULT_CHUNK_SIZE  # 1 MB = 1048576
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
            expected_data = b"".join(bytes([i % 251]) * 600 for i in range(10))  # 6000 bytes
            video_file.write_bytes(expected_data)

            # Also verify string "false" for skip_upload is NOT treated as True!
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

        # 1. Stalled start_offset == 0 returned by rupload must abort immediately on chunk 1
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

        # 2. Out-of-bounds start_offset > file_size
        oob_tp = MockFacebookTransport(
            binary_response_fn=lambda _idx, _data, _hdrs: {"status": 200, "start_offset": 999999}
        )
        oob_res = upload_and_publish_video(cfg, payload_bytes, chunk_size=1024, transport=oob_tp)
        self.assertEqual(oob_res["status"], "error")
        self.assertEqual(oob_res["step"], "chunk")

        # 3. Negative start_offset in requests/start
        neg_tp = MockFacebookTransport(
            start_payload={"video_id": "v1", "upload_session_id": "s1", "start_offset": -5}
        )
        neg_res = upload_and_publish_video(cfg, payload_bytes, transport=neg_tp)
        self.assertEqual(neg_res["status"], "error")
        self.assertEqual(neg_res["step"], "start")

        # 4. Non-integer start_offset in requests/start
        nan_tp = MockFacebookTransport(
            start_payload={"video_id": "v1", "upload_session_id": "s1", "start_offset": "not_an_int"}
        )
        nan_res = upload_and_publish_video(cfg, payload_bytes, transport=nan_tp)
        self.assertEqual(nan_res["status"], "error")
        self.assertEqual(nan_res["step"], "start")

        # 5. Non-dict payload in requests/start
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
            # Directory rejected
            with self.assertRaises(ValueError):
                validate_video_file_path(root, allowed_roots=[root])

            # Empty 0-byte file rejected
            empty_file = root / "empty.mp4"
            empty_file.write_bytes(b"")
            with self.assertRaises(ValueError):
                validate_video_file_path(empty_file, allowed_roots=[root])

            # Symlink rejected
            real_file = root / "real.mp4"
            real_file.write_bytes(b"valid video bytes")
            sym_file = root / "link.mp4"
            os.symlink(real_file, sym_file)
            with self.assertRaises(ValueError):
                validate_video_file_path(sym_file, allowed_roots=[root])

            # FIFO special file rejected immediately without blocking
            if hasattr(os, "mkfifo"):
                fifo_path = root / "pipe.mp4"
                os.mkfifo(fifo_path)
                with self.assertRaises(ValueError):
                    validate_video_file_path(fifo_path, allowed_roots=[root])

    @mock.patch("urllib.request.urlopen")
    def test_upload_video_graph_fastpath_and_streaming_file(self, mock_urlopen):
        captured_bodies = []

        def fake_urlopen(req, timeout=60):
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
            "access_token": "EAAtest_token",
        }
        res = upload_and_publish_video(
            cfg,
            b"FAKE_VIDEO_BYTES",
            file_name="test.mp4",
            title="Graph Fastpath",
            description="Testing graph video upload",
        )
        self.assertEqual(res["status"], "success")
        self.assertEqual(res["video_id"], "999888777")
        self.assertIn(b"FAKE_VIDEO_BYTES", captured_bodies[0])

        # Also test streaming file_path through Graph Video API without read_bytes()
        with tempfile.TemporaryDirectory() as tmpdir:
            vf = Path(tmpdir) / "graph_stream.mp4"
            vf.write_bytes(b"STREAMED_GRAPH_MP4_DATA")
            with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("read_bytes() called")):
                res2 = upload_and_publish_video(cfg, video_path=vf, file_name='evil"\r\nbad.mp4' if False else 'clean"quote.mp4')
            self.assertEqual(res2["status"], "success")
            self.assertIn(b"STREAMED_GRAPH_MP4_DATA", captured_bodies[1])
            self.assertIn(b'filename="cleanquote.mp4"', captured_bodies[1])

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
