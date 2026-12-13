"""Tests for FacebookKeepAlivePool connection reuse and upload proxy bypass routing (`v1.3.0`)."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import os
import threading
import unittest
import urllib.request

from facebook_suite.client import (
    FacebookKeepAlivePool,
    build_masked_config_view,
    resolve_effective_proxy_url,
)
from facebook_suite.domain import (
    is_heavy_facebook_upload_host,
    mask_proxy_url,
    validate_optional_proxy_url,
)


class _KeepAliveCountingServer(HTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address, handler_cls):
        super().__init__(server_address, handler_cls)
        self.accepted_connections = 0
        self.requests_served = 0
        self.close_after_n_requests = 0

    def get_request(self):
        conn, addr = super().get_request()
        self.accepted_connections += 1
        return conn, addr


class _KeepAliveHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length) if length > 0 else b""
        self.server.requests_served += 1
        body = f'{{"ok":true,"seq":{self.server.requests_served}}}'.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if self.server.close_after_n_requests and self.server.requests_served == self.server.close_after_n_requests:
            self.send_header("Connection", "close")
            self.close_connection = True
        else:
            self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)


class TestKeepAliveAndProxyRouting(unittest.TestCase):
    def test_keepalive_pool_reuses_single_tcp_socket_and_recovers_on_idle_close(self) -> None:
        server = _KeepAliveCountingServer(("127.0.0.1", 0), _KeepAliveHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        pool = FacebookKeepAlivePool()
        try:
            url = f"http://127.0.0.1:{port}/upload"
            cfg = {"proxy_url": "", "upload_proxy_url": "", "bypass_proxy_for_uploads": True}
            for i in range(3):
                req = urllib.request.Request(url, data=f"chunk-{i}".encode("utf-8"), method="POST")
                with pool.open(req, timeout=5, cfg=cfg, allow_untrusted_hosts=True) as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn(f'"seq":{i + 1}', resp.read().decode("utf-8"))

            self.assertEqual(server.requests_served, 3)
            self.assertEqual(server.accepted_connections, 1)
            self.assertEqual(pool.connections_created, 1)
            self.assertEqual(pool.connections_reused, 2)

            # Force server to close the pooled socket on the next request; pool must recover seamlessly
            with pool._lock:
                for bucket in pool._idle.values():
                    for conn, _ in bucket:
                        conn.sock.shutdown(1)  # simulate remote FIN on idle socket
            req4 = urllib.request.Request(url, data=b"chunk-3", method="POST")
            with pool.open(req4, timeout=5, cfg=cfg, allow_untrusted_hosts=True) as resp4:
                self.assertEqual(resp4.status, 200)
            self.assertEqual(server.requests_served, 4)
            self.assertEqual(pool.connections_created, 2)
        finally:
            pool.close_all()
            server.shutdown()
            server.server_close()

    def test_upload_hosts_bypass_resi_proxy_and_env_https_proxy(self) -> None:
        self.assertTrue(is_heavy_facebook_upload_host("https://rupload.facebook.com/fb_video/123"))
        self.assertTrue(is_heavy_facebook_upload_host("https://graph-video.facebook.com/v19.0/me/videos"))
        self.assertFalse(is_heavy_facebook_upload_host("https://business.facebook.com/api/graphql/"))
        self.assertFalse(is_heavy_facebook_upload_host("https://graph.facebook.com/v19.0/me"))

        resi_proxy = "http://residential~US~fb1~meta:secretpw@127.0.0.1:3128"
        unmetered_proxy = "http://static_ip~~unmetered:pw@127.0.0.1:3128"
        prev_env = os.environ.get("HTTPS_PROXY")
        os.environ["HTTPS_PROXY"] = "http://env-resi:secret@127.0.0.1:3128"
        try:
            cfg_bypass = {
                "proxy_url": resi_proxy,
                "upload_proxy_url": "",
                "bypass_proxy_for_uploads": True,
            }
            self.assertEqual(
                resolve_effective_proxy_url("https://business.facebook.com/api/graphql/", cfg_bypass),
                resi_proxy,
            )
            self.assertIsNone(
                resolve_effective_proxy_url("https://rupload.facebook.com/fb_video/1", cfg_bypass)
            )
            self.assertIsNone(
                resolve_effective_proxy_url("https://graph-video.facebook.com/v19.0/me/videos", cfg_bypass)
            )

            cfg_dedicated = {
                "proxy_url": resi_proxy,
                "upload_proxy_url": unmetered_proxy,
                "bypass_proxy_for_uploads": True,
            }
            self.assertEqual(
                resolve_effective_proxy_url("https://rupload.facebook.com/fb_video/1", cfg_dedicated),
                unmetered_proxy,
            )
        finally:
            if prev_env is None:
                os.environ.pop("HTTPS_PROXY", None)
            else:
                os.environ["HTTPS_PROXY"] = prev_env

    def test_proxy_url_validation_and_masking(self) -> None:
        self.assertEqual(validate_optional_proxy_url(""), "")
        self.assertEqual(
            validate_optional_proxy_url("http://user:pass@127.0.0.1:3128"),
            "http://user:pass@127.0.0.1:3128",
        )
        with self.assertRaises(ValueError):
            validate_optional_proxy_url("socks5://127.0.0.1:1080")
        with self.assertRaises(ValueError):
            validate_optional_proxy_url("http://127.0.0.1:3128\r\nX-Injected: 1")

        masked = mask_proxy_url("http://residential~US:supersecret@127.0.0.1:3128")
        self.assertNotIn("supersecret", masked)
        self.assertIn("***@127.0.0.1:3128", masked)

        view = build_masked_config_view(
            {
                "proxy_url": "http://residential~US:supersecret@127.0.0.1:3128",
                "upload_proxy_url": "",
                "bypass_proxy_for_uploads": True,
            }
        )
        self.assertNotIn("supersecret", view["proxy_url"])
        self.assertEqual(view["upload_proxy_url"], "not set")
        self.assertTrue(view["bypass_proxy_for_uploads"])

    def test_keepalive_pool_streams_file_like_body_without_unbounded_read(self) -> None:
        server = _KeepAliveCountingServer(("127.0.0.1", 0), _KeepAliveHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        class _BoundedChunkStream:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload
                self._pos = 0
                self.chunk_reads = 0

            def read(self, size: int = -1) -> bytes:
                if size is None or size < 0:
                    raise AssertionError("unbounded read() called")
                self.chunk_reads += 1
                chunk = self._payload[self._pos : self._pos + size]
                self._pos += len(chunk)
                return chunk

        payload = b"V" * 24_576
        stream = _BoundedChunkStream(payload)
        pool = FacebookKeepAlivePool()
        try:
            url = f"http://127.0.0.1:{port}/upload-stream"
            cfg = {"proxy_url": "", "upload_proxy_url": "", "bypass_proxy_for_uploads": True}
            req = urllib.request.Request(
                url,
                data=stream,
                headers={"Content-Length": str(len(payload)), "Content-Type": "application/octet-stream"},
                method="POST",
            )
            with pool.open(req, timeout=5, cfg=cfg, allow_untrusted_hosts=True) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn('"ok":true', resp.read().decode("utf-8"))
            self.assertGreaterEqual(stream.chunk_reads, 3)
        finally:
            pool.close_all()
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
