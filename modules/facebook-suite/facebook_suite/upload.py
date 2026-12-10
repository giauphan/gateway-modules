"""
Resumable chunked video upload pipeline and Reel publishing for Meta Business Suite.
Clean Architecture Layer: Application Use Cases & Pipeline Orchestration.
"""

from contextlib import contextmanager
import io
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, BinaryIO, Dict, Iterator, List, Optional, Sequence, Tuple, Union
import urllib.error
import urllib.parse
import urllib.request
import uuid

from . import client as _client
from .client import (
    StandardFacebookTransport,
    _safe_urlopen,
    build_authenticated_headers,
    derive_jazoest,
    execute_graphql,
    fetch_page_access_token,
    load_module_config,
)
from .domain import (
    PublishSpec,
    VideoUploadSession,
    build_rupload_headers,
    build_translated_audio_metadata,
    is_trusted_facebook_host,
    parse_bool,
    parse_schedule_time,
    parse_strict_int,
    reject_crlf,
    sanitize_filename,
    validate_base_url,
    validate_fb_identifier,
    validate_outbound_url,
)
from .ports import FacebookTransportPort


DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MB standard Facebook chunk
_EXT_RE = re.compile(r"^[A-Za-z0-9]{1,12}$")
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


def _resolve_rupload_base(cfg: Dict[str, Any], rupload_domain: str) -> str:
    custom_url = cfg.get("rupload_url")
    if custom_url:
        return validate_base_url(str(custom_url))
    domain_clean = reject_crlf(str(rupload_domain or "rupload.facebook.com"), "rupload_domain").strip()
    if "://" in domain_clean:
        return validate_base_url(domain_clean)
    if not is_trusted_facebook_host(domain_clean):
        raise ValueError("rupload_domain must be facebook.com or a *.facebook.com subdomain")
    return f"https://{domain_clean.lower()}"


def init_video_upload(
    cfg: Dict[str, Any],
    file_size: int,
    file_extension: str = "mp4",
    target_id: Optional[str] = None,
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Step 1: Initializes composer video upload parameters with Meta Business Suite."""
    try:
        base_url = validate_base_url(cfg.get("base_url") or "https://business.facebook.com")
        parse_strict_int(file_size, "file_size", min_value=0)
        ext = reject_crlf(str(file_extension or "mp4"), "file_extension").strip().lstrip(".") or "mp4"
        if not _EXT_RE.match(ext):
            return {"error": {"code": 400, "message": "Invalid file_extension"}}
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    url = f"{base_url}/video/composer/init_upload/"

    raw_tid = target_id or cfg.get("target_id") or cfg.get("actor_id")
    if not raw_tid:
        return {"error": {"code": 400, "message": "No target_id or actor_id configured."}}
    try:
        tid = validate_fb_identifier(raw_tid, "target_id")
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    actor_id = str(cfg.get("actor_id") or tid).strip()
    user_id = str(cfg.get("user_id") or "0").strip()

    form_data: Dict[str, Any] = {
        "target_id": tid,
        "av": actor_id,
        "__user": user_id,
        "__a": "1",
        "composer_entry_point_ref": "biz_web_home",
        "video_publisher_action_source[product]": "business_suite",
        "video_publisher_action_source[feature]": "cs_reel_composer",
        "video_publisher_action_source[entry_point]": "biz_web_home",
    }
    if cfg.get("fb_dtsg"):
        dtsg = str(cfg["fb_dtsg"]).strip()
        form_data["fb_dtsg"] = dtsg
        form_data["jazoest"] = cfg.get("jazoest") or derive_jazoest(dtsg)

    return _post_form_request(url, form_data, cfg, transport)


def start_video_upload(
    cfg: Dict[str, Any],
    session: VideoUploadSession,
    target_id: Optional[str] = None,
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Step 2: Starts the video upload session and validates initial offsets."""
    try:
        base_url = validate_base_url(cfg.get("base_url") or "https://business.facebook.com")
        valid_size = parse_strict_int(session.file_size, "file_size", min_value=0)
        safe_name = sanitize_filename(session.file_name)
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    url = f"{base_url}/ajax/video/upload/requests/start/"

    raw_tid = target_id or cfg.get("target_id") or cfg.get("actor_id")
    if not raw_tid:
        return {"error": {"code": 400, "message": "No target_id or actor_id configured."}}
    try:
        tid = validate_fb_identifier(raw_tid, "target_id")
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    actor_id = str(cfg.get("actor_id") or tid).strip()
    user_id = str(cfg.get("user_id") or "0").strip()
    ext = safe_name.rsplit(".", 1)[-1] if "." in safe_name else "mp4"
    if not _EXT_RE.match(ext):
        ext = "mp4"

    form_data: Dict[str, Any] = {
        "waterfall_id": session.waterfall_id,
        "target_id": tid,
        "source": "composer_cs_reel_composer",
        "composer_entry_point_ref": "biz_web_home",
        "file_size": str(valid_size),
        "file_extension": ext,
        "supports_chunking": "true",
        "supports_file_api": "true",
        "av": actor_id,
        "__user": user_id,
        "__a": "1",
    }
    if cfg.get("fb_dtsg"):
        dtsg = str(cfg["fb_dtsg"]).strip()
        form_data["fb_dtsg"] = dtsg
        form_data["jazoest"] = cfg.get("jazoest") or derive_jazoest(dtsg)

    res = _post_form_request(url, form_data, cfg, transport)
    if not isinstance(res, dict):
        return {"error": {"code": 502, "message": "Invalid start_video_upload response structure"}}
    if "error" in res:
        return res

    raw_payload = res.get("payload")
    if raw_payload is not None and not isinstance(raw_payload, dict):
        return {"error": {"code": 502, "message": "Upstream payload must be a JSON object"}}

    payload = raw_payload or {}
    if payload:
        try:
            raw_vid = payload.get("video_id", "")
            session.video_id = validate_fb_identifier(raw_vid, "video_id") if raw_vid else ""
            raw_sid = payload.get("upload_session_id", "")
            session.upload_session_id = validate_fb_identifier(raw_sid, "upload_session_id") if raw_sid else ""

            max_bound = valid_size if valid_size > 0 else None
            start_off = parse_strict_int(
                payload.get("start_offset", 0),
                "start_offset",
                min_value=0,
                max_value=max_bound,
            )
            end_off = parse_strict_int(
                payload.get("end_offset", start_off),
                "end_offset",
                min_value=start_off,
            )
            skip_flag = bool(parse_bool(payload.get("skip_upload", False), default=False))
        except ValueError as exc:
            return {"error": {"code": 502, "message": f"Invalid upload session parameters from upstream: {exc}"}}

        session.start_offset = start_off
        session.end_offset = end_off
        session.skip_upload = skip_flag

    return res


def _extract_reported_offsets(
    res: Dict[str, Any],
) -> Tuple[Optional[Any], Optional[Any]]:
    raw_start = res.get("start_offset")
    raw_end = res.get("end_offset")
    nested = res.get("payload")
    if isinstance(nested, dict):
        if raw_start is None:
            raw_start = nested.get("start_offset")
        if raw_end is None:
            raw_end = nested.get("end_offset")
    return raw_start, raw_end


def upload_video_chunk(
    cfg: Dict[str, Any],
    session: VideoUploadSession,
    chunk_bytes: bytes,
    offset: int,
    rupload_domain: str = "rupload.facebook.com",
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Step 3: Uploads a binary video chunk to Meta rupload service with strict offset bounds."""
    if not isinstance(chunk_bytes, (bytes, bytearray, memoryview)) or len(chunk_bytes) == 0:
        return {"error": {"code": 400, "message": "chunk_bytes must be non-empty bytes"}}

    try:
        valid_offset = parse_strict_int(offset, "offset", min_value=0)
        valid_file_size = parse_strict_int(session.file_size, "file_size", min_value=1)
        if valid_offset >= valid_file_size or valid_offset + len(chunk_bytes) > valid_file_size:
            return {"error": {"code": 400, "message": "Chunk offset exceeds total file_size"}}

        raw_upload_id = session.upload_session_id or session.video_id
        if not raw_upload_id:
            return {"error": {"code": 400, "message": "Missing upload_session_id or video_id"}}
        upload_id = validate_fb_identifier(raw_upload_id, "upload_id")
        rupload_base = _resolve_rupload_base(cfg, rupload_domain)
        headers = build_rupload_headers(session, len(chunk_bytes), valid_offset, cfg.get("user_agent"))
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    url = f"{rupload_base}/fb_video/{upload_id}"
    user_id = str(cfg.get("user_id") or "0").strip()
    actor_id = str(cfg.get("actor_id") or user_id).strip()
    query_params: Dict[str, str] = {
        "__user": user_id,
        "av": actor_id,
        "__a": "1",
    }
    if cfg.get("fb_dtsg"):
        try:
            dtsg = reject_crlf(str(cfg["fb_dtsg"]), "fb_dtsg").strip()
        except ValueError as exc:
            return {"error": {"code": 400, "message": str(exc)}}
        query_params["fb_dtsg"] = dtsg
        query_params["jazoest"] = str(cfg.get("jazoest") or derive_jazoest(dtsg)).strip()

    full_url = f"{url}?{urllib.parse.urlencode(query_params)}"
    try:
        validate_outbound_url(full_url, require_facebook_domain=True)
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    tp = transport or StandardFacebookTransport()
    res = tp.post_binary(full_url, bytes(chunk_bytes), headers, timeout=60)
    if not isinstance(res, dict):
        return {"error": {"code": 502, "message": "Invalid rupload response type"}}
    if "error" in res:
        return res

    raw_start, raw_end = _extract_reported_offsets(res)
    next_offset = valid_offset + len(chunk_bytes)
    next_window_end: Optional[int] = None

    if raw_start is not None:
        try:
            reported_start = parse_strict_int(
                raw_start,
                "rupload.start_offset",
                min_value=0,
                max_value=valid_file_size,
            )
        except ValueError as exc:
            return {"error": {"code": 502, "message": f"Invalid rupload start_offset: {exc}"}}
        if reported_start <= valid_offset:
            return {
                "error": {
                    "code": 502,
                    "message": f"Stalled or non-monotonic rupload start_offset ({reported_start} <= {valid_offset})",
                }
            }
        next_offset = reported_start

    if raw_end is not None:
        try:
            reported_end = parse_strict_int(raw_end, "rupload.end_offset", min_value=next_offset)
            next_window_end = reported_end
        except ValueError as exc:
            return {"error": {"code": 502, "message": f"Invalid rupload end_offset: {exc}"}}

    session.end_offset = next_offset
    out: Dict[str, Any] = {
        "status": 200,
        "bytes_uploaded": len(chunk_bytes),
        "offset": next_offset,
    }
    if next_window_end is not None:
        out["end_offset"] = next_window_end
    return out


def finish_video_upload(
    cfg: Dict[str, Any],
    session: VideoUploadSession,
    target_id: Optional[str] = None,
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Step 4: Commits and finalizes the video upload with Meta Business Suite."""
    try:
        base_url = validate_base_url(cfg.get("base_url") or "https://business.facebook.com")
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    url = f"{base_url}/ajax/video/upload/requests/receive/"

    raw_tid = target_id or cfg.get("target_id") or cfg.get("actor_id")
    if not raw_tid:
        return {"error": {"code": 400, "message": "No target_id or actor_id configured."}}
    try:
        tid = validate_fb_identifier(raw_tid, "target_id")
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    actor_id = str(cfg.get("actor_id") or tid).strip()
    user_id = str(cfg.get("user_id") or "0").strip()

    form_data: Dict[str, Any] = {
        "waterfall_id": session.waterfall_id,
        "target_id": tid,
        "video_id": session.video_id,
        "source": "composer_cs_reel_composer",
        "composer_entry_point_ref": "biz_web_home",
        "supports_chunking": "true",
        "supports_upload_service": "true",
        "start_offset": str(session.start_offset),
        "end_offset": str(session.file_size),
        "av": actor_id,
        "__user": user_id,
        "__a": "1",
    }
    if cfg.get("fb_dtsg"):
        dtsg = str(cfg["fb_dtsg"]).strip()
        form_data["fb_dtsg"] = dtsg
        form_data["jazoest"] = cfg.get("jazoest") or derive_jazoest(dtsg)

    return _post_form_request(url, form_data, cfg, transport)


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
    video_bytes: Optional[bytes] = None,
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
    """Uploads and publishes video directly via Facebook Graph Video API without OOM buffering."""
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
    header_parts = [
        f"--{boundary}".encode("utf-8"),
        b'Content-Disposition: form-data; name="access_token"\r\n',
        clean_token.encode("utf-8"),
    ]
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
            if isinstance(video_bytes, (bytes, bytearray)) and video_path is None:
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
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                    "Content-Length": str(content_length),
                },
                method="POST",
            )
            with _safe_urlopen(req, timeout=60) as r:
                parsed = json.loads(r.read().decode("utf-8", errors="replace"))
                return parsed if isinstance(parsed, dict) else {"data": parsed}
    except urllib.error.HTTPError as exc:
        body_err = exc.read().decode("utf-8", errors="replace")
        return {"error": {"code": exc.code, "message": str(exc), "details": body_err}}
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}
    except Exception as exc:
        return {"error": {"code": 500, "message": str(exc)}}


def upload_and_publish_video(
    cfg: Dict[str, Any],
    video_bytes: Optional[Union[bytes, bytearray, memoryview, Path, str, BinaryIO]] = None,
    file_name: str = "video.mp4",
    title: str = "New Reel",
    description: str = "",
    target_id: Optional[str] = None,
    scheduled_publish_time: Optional[int] = None,
    enable_auto_translate: Optional[bool] = None,
    translated_languages: Optional[List[str]] = None,
    publish_type: str = "REEL",
    transport: Optional[FacebookTransportPort] = None,
    *,
    video_path: Optional[Union[str, Path]] = None,
    allowed_roots: Optional[Sequence[Path]] = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, Any]:
    """Orchestrates streaming chunked video upload and publishing via Graph API or GraphQL."""
    raw_tid = target_id or cfg.get("target_id") or cfg.get("actor_id")
    if not raw_tid:
        return {"status": "error", "step": "validation", "details": {"error": "No target_id or actor_id configured."}}

    try:
        tid = validate_fb_identifier(raw_tid, "target_id")
        safe_name = sanitize_filename(file_name)
        sched_ts = parse_schedule_time(scheduled_publish_time)
        auto_trans = (
            bool(parse_bool(cfg.get("auto_translate"), default=True))
            if enable_auto_translate is None
            else bool(parse_bool(enable_auto_translate, default=True))
        )
        if translated_languages is not None:
            build_translated_audio_metadata(auto_trans, translated_languages)
        valid_chunk_size = parse_strict_int(chunk_size, "chunk_size", min_value=1)
    except ValueError as exc:
        return {"status": "error", "step": "validation", "details": {"error": str(exc)}}

    token = cfg.get("access_token") or (fetch_page_access_token(cfg, transport=transport) if cfg.get("cookie") else None)
    use_graph_fastpath = bool(token) and (
        not cfg.get("fb_dtsg")
        or (str(publish_type or "REEL").upper() in ("FEED", "POST", "NEWS_FEED") and not translated_languages)
    )
    if use_graph_fastpath and token:
        raw_bytes = video_bytes if isinstance(video_bytes, (bytes, bytearray)) else None
        eff_path = video_path if video_path is not None else (video_bytes if isinstance(video_bytes, (str, Path)) else None)
        graph_res = upload_video_graph(
            cfg,
            raw_bytes,
            file_name=safe_name,
            title=title,
            description=description,
            target_id=tid,
            page_token=token,
            scheduled_publish_time=sched_ts,
            video_path=eff_path,
            allowed_roots=allowed_roots,
        )
        if isinstance(graph_res, dict) and "id" in graph_res:
            return {"status": "success", "video_id": graph_res["id"], "target_id": tid, "publish_result": graph_res}

    try:
        with _open_video_stream(video_bytes, video_path, allowed_roots=allowed_roots) as (stream, file_size):
            waterfall = str(uuid.uuid4())
            session = VideoUploadSession(waterfall_id=waterfall, file_size=file_size, file_name=safe_name)

            ext = safe_name.rsplit(".", 1)[-1] if "." in safe_name else "mp4"
            init_res = init_video_upload(cfg, session.file_size, ext, tid, transport=transport)
            if "error" in init_res:
                return {"status": "error", "step": "init", "details": init_res}

            start_res = start_video_upload(cfg, session, tid, transport=transport)
            if "error" in start_res:
                return {"status": "error", "step": "start", "details": start_res}
            if not session.video_id:
                return {"status": "error", "step": "start", "details": {"error": "No video_id assigned by start step."}}

            if not session.skip_upload:
                offset = session.start_offset
                if offset < 0 or offset > file_size:
                    return {
                        "status": "error",
                        "step": "start",
                        "details": {"error": f"Out-of-bounds initial start_offset: {offset}"},
                    }

                window_end = session.end_offset if session.end_offset > offset else 0
                while offset < file_size:
                    remaining = file_size - offset
                    read_len = min(valid_chunk_size, remaining)
                    if window_end > offset:
                        read_len = min(read_len, window_end - offset)

                    stream.seek(offset)
                    chunk = stream.read(read_len)
                    if not chunk:
                        return {
                            "status": "error",
                            "step": "chunk",
                            "offset": offset,
                            "details": {"error": "Unexpected EOF while reading video chunk"},
                        }

                    chunk_res = upload_video_chunk(cfg, session, chunk, offset, transport=transport)
                    if "error" in chunk_res:
                        return {"status": "error", "step": "chunk", "offset": offset, "details": chunk_res}

                    next_offset = chunk_res.get("offset", offset + len(chunk))
                    if not isinstance(next_offset, int) or isinstance(next_offset, bool) or next_offset <= offset or next_offset > file_size:
                        return {
                            "status": "error",
                            "step": "chunk",
                            "offset": offset,
                            "details": {"error": f"Invalid or stalled chunk offset progression: {offset} -> {next_offset}"},
                        }
                    offset = next_offset
                    reported_window_end = chunk_res.get("end_offset")
                    window_end = reported_window_end if isinstance(reported_window_end, int) and reported_window_end > offset else 0

            finish_res = finish_video_upload(cfg, session, tid, transport=transport)
            if "error" in finish_res:
                return {"status": "error", "step": "finish", "details": finish_res}

            spec = PublishSpec(
                target_id=tid,
                video_id=session.video_id,
                title=title,
                description=description,
                publish_type=publish_type,
                scheduled_publish_time=sched_ts,
                enable_auto_translate=auto_trans,
                translated_languages=translated_languages,
            )
            pub_res = publish_reel_or_post(cfg, spec, transport=transport)
            if "error" in pub_res:
                return {"status": "error", "step": "publish", "details": pub_res}

            return {
                "status": "success",
                "video_id": session.video_id,
                "waterfall_id": waterfall,
                "target_id": tid,
                "publish_result": pub_res,
            }
    except (ValueError, OSError) as exc:
        return {"status": "error", "step": "validation", "details": {"error": str(exc)}}


class FacebookUploadUseCase:
    """Application use case service implementing FacebookUploadUseCasePort."""

    def __init__(self, cfg: Optional[Dict[str, Any]] = None, transport: Optional[FacebookTransportPort] = None):
        self.cfg = cfg or load_module_config()
        self.transport = transport or StandardFacebookTransport()

    def upload_and_publish(
        self,
        video_bytes: Optional[bytes] = None,
        file_name: str = "video.mp4",
        title: str = "New Reel",
        description: str = "",
        target_id: Optional[str] = None,
        scheduled_publish_time: Optional[int] = None,
        enable_auto_translate: Optional[bool] = None,
        translated_languages: Optional[List[str]] = None,
        publish_type: str = "REEL",
        video_path: Optional[Union[str, Path]] = None,
    ) -> Dict[str, Any]:
        return upload_and_publish_video(
            self.cfg,
            video_bytes,
            file_name=file_name,
            title=title,
            description=description,
            target_id=target_id,
            scheduled_publish_time=scheduled_publish_time,
            enable_auto_translate=enable_auto_translate,
            translated_languages=translated_languages,
            publish_type=publish_type,
            transport=self.transport,
            video_path=video_path,
        )


def _post_form_request(
    url: str,
    form_data: Dict[str, Any],
    cfg: Dict[str, Any],
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Internal helper to execute form-encoded POST requests."""
    try:
        headers = build_authenticated_headers(cfg, {"Content-Type": "application/x-www-form-urlencoded"})
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}
    tp = transport or StandardFacebookTransport()
    return tp.post_form(url, form_data, headers, timeout=30)
