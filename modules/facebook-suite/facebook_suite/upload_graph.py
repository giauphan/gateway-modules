"""
Streaming file validation, Graph Video API multipart upload, and GraphQL Reel/Story/Feed publisher.
Clean Architecture Layer: Application Use Cases & Graph Helpers.
"""

from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import stat
from typing import Any, BinaryIO, Dict, Iterator, List, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.request
import uuid

from . import client as _client
from .client import (
    _safe_urlopen,
    execute_graphql,
    fetch_page_access_token,
    read_bounded_http_error,
    redact_tokens,
)
from .domain import (
    PublishSpec,
    build_translated_audio_metadata,
    parse_bool,
    parse_schedule_time,
    reject_crlf,
    sanitize_filename,
    validate_base_url,
    validate_fb_identifier,
)
from .ports import FacebookTransportPort


_STATIC_CONFIG_PATH = (Path(__file__).resolve().parent.parent / "config.json").resolve()


def validate_video_file_path(
    path_value: Union[str, Path],
    *,
    allowed_roots: Optional[Sequence[Path]] = None,
    forbidden_paths: Optional[Sequence[Path]] = None,
) -> Path:
    """
    Validates a local video file path against path traversal, symlinks, directories,
    FIFOs, sockets, and device nodes without blocking on special files.
    """
    raw_str = str(path_value or "").strip()
    if not raw_str or "\x00" in raw_str or "\r" in raw_str or "\n" in raw_str:
        raise ValueError("Invalid video_path")

    raw_path = Path(raw_str)
    if raw_path.is_symlink():
        raise ValueError("Symlink video files are not permitted")

    resolved = raw_path.resolve(strict=True)

    if allowed_roots is not None:
        resolved_roots = [r.resolve() for r in allowed_roots]
        if not any(resolved.is_relative_to(root) for root in resolved_roots):
            raise ValueError("video_path is outside permitted directories")

    blocked = [_STATIC_CONFIG_PATH, _client.get_config_path().resolve()]
    if forbidden_paths:
        blocked.extend(p.resolve() for p in forbidden_paths)
    if any(resolved == fp for fp in blocked):
        raise ValueError("Access to configuration or restricted files is denied")

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    fd = os.open(str(resolved), open_flags)
    try:
        st = os.fstat(fd)
    finally:
        os.close(fd)

    if not stat.S_ISREG(st.st_mode):
        raise ValueError("video_path must point to a regular file")
    if st.st_size <= 0:
        raise ValueError("Video file must not be empty")

    return resolved


@contextmanager
def _open_video_stream(
    video_bytes: Optional[Union[bytes, bytearray, memoryview, Path, str, BinaryIO]] = None,
    video_path: Optional[Union[str, Path]] = None,
    *,
    allowed_roots: Optional[Sequence[Path]] = None,
) -> Iterator[Tuple[BinaryIO, int]]:
    """
    Opens a seekable binary stream and returns (stream, file_size) without loading
    on-disk video files into RAM.
    """
    effective_path = video_path
    if effective_path is None and isinstance(video_bytes, (str, Path)):
        effective_path = video_bytes
        video_bytes = None

    if effective_path is not None:
        resolved = validate_video_file_path(effective_path, allowed_roots=allowed_roots)
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(str(resolved), open_flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                os.close(fd)
                raise ValueError("video_path must point to a regular file")
            if st.st_size <= 0:
                os.close(fd)
                raise ValueError("Video file must not be empty")
            file_obj = os.fdopen(fd, "rb")
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
        with file_obj:
            yield file_obj, st.st_size
        return

    if isinstance(video_bytes, (bytes, bytearray, memoryview)):
        raw_len = len(video_bytes)
        if raw_len <= 0:
            raise ValueError("Video payload must not be empty")
        with io.BytesIO(video_bytes) as bio:
            yield bio, raw_len
        return

    if video_bytes is not None and hasattr(video_bytes, "read") and hasattr(video_bytes, "seek"):
        stream = video_bytes  # type: ignore[assignment]
        stream.seek(0, io.SEEK_END)
        size = int(stream.tell())
        stream.seek(0)
        if size <= 0:
            raise ValueError("Video stream must not be empty")
        yield stream, size
        return

    raise ValueError("Missing video payload (provide video_bytes or video_path)")


class _MultipartVideoStream:
    """Streams multipart/form-data video payload in fixed chunks without buffering entire file in RAM."""

    def __init__(self, prefix: bytes, file_stream: BinaryIO, file_size: int, suffix: bytes):
        self._segments: List[Tuple[str, Any, int]] = [
            ("bytes", prefix, len(prefix)),
            ("stream", file_stream, file_size),
            ("bytes", suffix, len(suffix)),
        ]
        self.total_length = len(prefix) + file_size + len(suffix)
        self._seg_idx = 0
        self._seg_pos = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunks = []
            while True:
                blk = self.read(65536)
                if not blk:
                    break
                chunks.append(blk)
            return b"".join(chunks)

        out = bytearray()
        remaining = size
        while remaining > 0 and self._seg_idx < len(self._segments):
            kind, src, seg_len = self._segments[self._seg_idx]
            avail = seg_len - self._seg_pos
            if avail <= 0:
                self._seg_idx += 1
                self._seg_pos = 0
                continue
            to_read = min(remaining, avail)
            if kind == "bytes":
                piece = src[self._seg_pos:self._seg_pos + to_read]
            else:
                src.seek(self._seg_pos)
                piece = src.read(to_read)
                if not piece:
                    raise IOError("Unexpected EOF while streaming video file")
            out.extend(piece)
            self._seg_pos += len(piece)
            remaining -= len(piece)
            if self._seg_pos >= seg_len:
                self._seg_idx += 1
                self._seg_pos = 0
        return bytes(out)


def publish_reel_or_post(
    cfg: Dict[str, Any],
    spec: PublishSpec,
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """
    Step 5: Publishes the uploaded video as a Reel, Story, or Post via GraphQL.
    Mutation: BusinessComposerStoryCreationMutation (doc_id: 9453776261410796)
    """
    pt = (spec.publish_type or "REEL").upper()
    if pt in ("REEL", "REELS"):
        channel_type = "FACEBOOK_REELS"
        creation_source = "cs_reel_composer"
    elif pt in ("STORY", "STORIES"):
        channel_type = "FACEBOOK_STORIES"
        creation_source = "cs_story_composer"
    elif pt in ("FEED", "POST", "NEWS_FEED"):
        channel_type = "FACEBOOK_NEWS_FEED"
        creation_source = "cs_feed_composer"
    else:
        return {
            "error": {
                "code": 400,
                "message": f"Unsupported publish_type '{spec.publish_type}'. Supported: REEL, STORY, FEED",
            }
        }

    try:
        auto_trans = bool(parse_bool(spec.enable_auto_translate, default=True))
        sched_ts = parse_schedule_time(spec.scheduled_publish_time)
        translated_meta = (
            build_translated_audio_metadata(True, spec.translated_languages)
            if auto_trans
            else []
        )
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    doc_id = "9453776261410796"
    mutation_id = spec.client_mutation_id or str(uuid.uuid4())

    variables: Dict[str, Any] = {
        "input": {
            "client_mutation_id": mutation_id,
            "base": {
                "composer_entry_point_ref": "biz_web_home",
                "creation_source": creation_source,
                "message": {"text": spec.description or spec.title},
            },
            "channels": [
                {
                    "channel_type": channel_type,
                    "video_channel_spec": {
                        "video_id": spec.video_id,
                        "title": spec.title,
                        "video_target_spec": {
                            "target_id": spec.target_id,
                            "target_type": "PAGE",
                        },
                    },
                }
            ],
            "identities": [{"actor_id": spec.target_id}],
        }
    }

    if auto_trans:
        variables["input"]["base"]["attachments"] = [
            {
                "video": {
                    "id": spec.video_id,
                    "additional_video_metadata": {
                        "translatedAudioMetadata": translated_meta,
                    },
                }
            }
        ]

    if sched_ts is not None:
        variables["input"]["base"]["publish_time"] = sched_ts

    return execute_graphql(
        cfg,
        "BusinessComposerStoryCreationMutation",
        doc_id,
        variables,
        transport=transport,
    )


def upload_video_graph(
    cfg: Dict[str, Any],
    video_bytes: Optional[Union[bytes, bytearray, memoryview, BinaryIO]] = None,
    file_name: str = "video.mp4",
    title: str = "New Video",
    description: str = "",
    target_id: Optional[str] = None,
    page_token: Optional[str] = None,
    scheduled_publish_time: Optional[int] = None,
    *,
    video_path: Optional[Union[str, Path]] = None,
    allowed_roots: Optional[Sequence[Path]] = None,
) -> Dict[str, Any]:
    """Uploads and publishes a Feed video directly via Facebook Graph Video API without OOM buffering."""
    raw_tid = target_id or cfg.get("target_id") or cfg.get("actor_id")
    if not raw_tid:
        return {"error": {"code": 400, "message": "No target_id configured."}}

    try:
        tid = validate_fb_identifier(raw_tid, "target_id")
        safe_name = sanitize_filename(file_name)
        graph_video_base = validate_base_url(
            cfg.get("graph_video_base_url") or "https://graph-video.facebook.com"
        )
        sched_ts = parse_schedule_time(scheduled_publish_time)
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    token = page_token or cfg.get("access_token") or fetch_page_access_token(cfg)
    if not token:
        return {"error": {"code": 401, "message": "Could not acquire valid Page Access Token."}}

    try:
        clean_token = reject_crlf(str(token), "access_token").strip()
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    boundary = "----WebKitFormBoundary" + uuid.uuid4().hex
    header_parts: List[bytes] = []
    if title:
        header_parts.extend([
            f"--{boundary}".encode("utf-8"),
            b'Content-Disposition: form-data; name="title"\r\n',
            str(title).encode("utf-8"),
        ])
    if description:
        header_parts.extend([
            f"--{boundary}".encode("utf-8"),
            b'Content-Disposition: form-data; name="description"\r\n',
            str(description).encode("utf-8"),
        ])
    if sched_ts is not None:
        header_parts.extend([
            f"--{boundary}".encode("utf-8"),
            b'Content-Disposition: form-data; name="published"\r\n',
            b"false",
            f"--{boundary}".encode("utf-8"),
            b'Content-Disposition: form-data; name="scheduled_publish_time"\r\n',
            str(sched_ts).encode("utf-8"),
        ])
    header_parts.extend([
        f"--{boundary}".encode("utf-8"),
        f'Content-Disposition: form-data; name="source"; filename="{safe_name}"\r\nContent-Type: video/mp4\r\n'.encode("utf-8"),
    ])

    prefix = b"\r\n".join(header_parts) + b"\r\n"
    suffix = f"\r\n--{boundary}--\r\n".encode("utf-8")
    upload_url = f"{graph_video_base}/v21.0/{tid}/videos"

    try:
        with _open_video_stream(video_bytes, video_path, allowed_roots=allowed_roots) as (stream, file_size):
            if isinstance(video_bytes, (bytes, bytearray, memoryview)) and video_path is None:
                data_payload: Any = prefix + bytes(video_bytes) + suffix
                content_length = len(data_payload)
            else:
                mp_stream = _MultipartVideoStream(prefix, stream, file_size, suffix)
                data_payload = mp_stream
                content_length = mp_stream.total_length

            req = urllib.request.Request(
                upload_url,
                data=data_payload,
                headers={
                    "Authorization": f"Bearer {clean_token}",
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                    "Content-Length": str(content_length),
                },
                method="POST",
            )
            with _safe_urlopen(req, timeout=60) as r:
                parsed = json.loads(r.read().decode("utf-8", errors="replace"))
                return parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        body_err = read_bounded_http_error(exc)
        return {"error": {"code": exc.code, "message": redact_tokens(exc), "details": body_err}}
    except ValueError as exc:
        return {"error": {"code": 400, "message": redact_tokens(exc)}}
    except Exception as exc:
        return {"error": {"code": 500, "message": redact_tokens(exc)}}
