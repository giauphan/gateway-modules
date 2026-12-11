"""
Multi-Step Video Upload (rupload.facebook.com), Graph Video API, and Reels/Stories Publishing.
Clean Architecture Layer: Application Use Cases & Pipeline Orchestration.
"""

from pathlib import Path
import re
from typing import Any, BinaryIO, Dict, List, Optional, Sequence, Tuple, Union
import urllib.parse
import uuid

from .client import (
    StandardFacebookTransport,
    build_authenticated_headers,
    derive_jazoest,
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
from .upload_graph import (
    _MultipartVideoStream,
    _open_video_stream,
    publish_reel_or_post,
    upload_video_graph,
    validate_video_file_path,
)

DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MB standard Facebook chunk
_EXT_RE = re.compile(r"^[A-Za-z0-9]{1,12}$")
_FEED_PUBLISH_TYPES = frozenset({"FEED", "POST", "NEWS_FEED"})
_SUPPORTED_PUBLISH_TYPES = frozenset({"REEL", "REELS", "STORY", "STORIES", "FEED", "POST", "NEWS_FEED"})


def _resolve_rupload_base(cfg: Dict[str, Any], rupload_domain: str) -> str:
    override_url = cfg.get("rupload_base_url") or cfg.get("rupload_url")
    if override_url:
        return validate_base_url(str(override_url))
    domain_clean = reject_crlf(str(rupload_domain or "rupload.facebook.com"), "rupload_domain").strip()
    if domain_clean.startswith(("https://", "http://")):
        return validate_base_url(domain_clean)
    if not is_trusted_facebook_host(domain_clean):
        raise ValueError(f"Untrusted rupload domain: {domain_clean!r}")
    return f"https://{domain_clean.lower()}"


def _resolve_target_and_base(cfg: Dict[str, Any], target_id: Optional[str]) -> Tuple[str, str]:
    base_url = validate_base_url(cfg.get("base_url") or "https://business.facebook.com")
    raw_tid = target_id or cfg.get("target_id") or cfg.get("actor_id")
    if not raw_tid:
        raise ValueError("No target_id or actor_id configured.")
    return base_url, validate_fb_identifier(raw_tid, "target_id")


def _attach_csrf_fields(form_data: Dict[str, Any], cfg: Dict[str, Any]) -> None:
    if cfg.get("fb_dtsg"):
        dtsg = str(cfg["fb_dtsg"]).strip()
        form_data["fb_dtsg"] = dtsg
        form_data["jazoest"] = cfg.get("jazoest") or derive_jazoest(dtsg)


def init_video_upload(
    cfg: Dict[str, Any],
    file_size: int,
    file_extension: str = "mp4",
    target_id: Optional[str] = None,
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Step 1: Initializes composer video upload parameters with Meta Business Suite."""
    try:
        base_url, tid = _resolve_target_and_base(cfg, target_id)
        parse_strict_int(file_size, "file_size", min_value=0)
        ext = reject_crlf(str(file_extension or "mp4"), "file_extension").strip().lstrip(".") or "mp4"
        if not _EXT_RE.match(ext):
            raise ValueError(f"Invalid file_extension: {file_extension!r}")
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    form_data: Dict[str, Any] = {
        "target_id": tid,
        "av": str(cfg.get("actor_id") or tid).strip(),
        "__user": str(cfg.get("user_id") or "0").strip(),
        "__a": "1",
        "composer_entry_point_ref": "biz_web_home",
        "video_publisher_action_source[product]": "business_suite",
        "video_publisher_action_source[feature]": "cs_reel_composer",
        "video_publisher_action_source[entry_point]": "biz_web_home",
    }
    _attach_csrf_fields(form_data, cfg)
    return _post_form_request(f"{base_url}/video/composer/init_upload/", form_data, cfg, transport)


def start_video_upload(
    cfg: Dict[str, Any],
    session: VideoUploadSession,
    target_id: Optional[str] = None,
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Step 2: Starts the video upload session and validates initial offsets."""
    try:
        base_url, tid = _resolve_target_and_base(cfg, target_id)
        valid_size = parse_strict_int(session.file_size, "file_size", min_value=0)
        safe_name = sanitize_filename(session.file_name)
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    ext = safe_name.rsplit(".", 1)[-1] if "." in safe_name else "mp4"
    if not _EXT_RE.match(ext):
        ext = "mp4"

    form_data: Dict[str, Any] = {
        "waterfall_id": session.waterfall_id,
        "target_id": tid,
        "source": "composer_cs_reel_composer",
        "composer_entry_point_ref": "biz_web_home",
        "file_size": str(valid_size),
        "file_name": safe_name,
        "file_extension": ext,
        "supports_chunking": "true",
        "supports_file_api": "true",
        "av": str(cfg.get("actor_id") or tid).strip(),
        "__user": str(cfg.get("user_id") or "0").strip(),
        "__a": "1",
    }
    _attach_csrf_fields(form_data, cfg)

    res = _post_form_request(f"{base_url}/ajax/video/upload/requests/start/", form_data, cfg, transport)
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
            start_off = parse_strict_int(payload.get("start_offset", 0), "start_offset", min_value=0, max_value=max_bound)
            end_off = parse_strict_int(payload.get("end_offset", start_off), "end_offset", min_value=start_off)
            skip_flag = bool(parse_bool(payload.get("skip_upload", False), default=False))
        except ValueError as exc:
            return {"error": {"code": 502, "message": f"Invalid upload session parameters from upstream: {exc}"}}

        session.start_offset = start_off
        session.end_offset = end_off
        session.skip_upload = skip_flag
    return res


def _extract_reported_offsets(res: Dict[str, Any]) -> Tuple[Optional[Any], Optional[Any]]:
    raw_start, raw_end = res.get("start_offset"), res.get("end_offset")
    nested = res.get("payload")
    if isinstance(nested, dict):
        raw_start = nested.get("start_offset") if raw_start is None else raw_start
        raw_end = nested.get("end_offset") if raw_end is None else raw_end
    return raw_start, raw_end


def upload_video_chunk(
    cfg: Dict[str, Any],
    session: VideoUploadSession,
    chunk_bytes: bytes,
    offset: int,
    rupload_domain: str = "rupload.facebook.com",
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Step 3: Uploads a binary video chunk to Meta rupload with authenticated session headers."""
    if not isinstance(chunk_bytes, (bytes, bytearray, memoryview)) or len(chunk_bytes) == 0:
        return {"error": {"code": 400, "message": "chunk_bytes must be non-empty bytes"}}

    try:
        valid_file_size = parse_strict_int(session.file_size, "file_size", min_value=len(chunk_bytes))
        valid_offset = parse_strict_int(offset, "offset", min_value=0, max_value=valid_file_size - len(chunk_bytes))
        raw_upload_id = session.upload_session_id or session.video_id
        if not raw_upload_id:
            return {"error": {"code": 400, "message": "Missing upload_session_id or video_id"}}
        upload_id = validate_fb_identifier(raw_upload_id, "upload_id")
        rupload_base = _resolve_rupload_base(cfg, rupload_domain)
        auth_headers = build_authenticated_headers(cfg)
        rupload_headers = build_rupload_headers(
            session, len(chunk_bytes), valid_offset, auth_headers.get("User-Agent") or cfg.get("user_agent")
        )
        headers = {**auth_headers, **rupload_headers}
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    user_id = str(cfg.get("user_id") or "0").strip()
    query_params: Dict[str, str] = {"__user": user_id, "av": str(cfg.get("actor_id") or user_id).strip(), "__a": "1"}
    if cfg.get("fb_dtsg"):
        try:
            dtsg = reject_crlf(str(cfg["fb_dtsg"]), "fb_dtsg").strip()
        except ValueError as exc:
            return {"error": {"code": 400, "message": str(exc)}}
        query_params["fb_dtsg"] = dtsg
        query_params["jazoest"] = str(cfg.get("jazoest") or derive_jazoest(dtsg)).strip()

    full_url = f"{rupload_base}/fb_video/{upload_id}?{urllib.parse.urlencode(query_params)}"
    try:
        validate_outbound_url(full_url, require_facebook_domain=True)
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    tp = transport or StandardFacebookTransport()
    res = tp.post_binary(full_url, bytes(chunk_bytes), headers, timeout=60)
    if not isinstance(res, dict):
        return {"error": {"code": 502, "message": "Invalid rupload chunk response structure"}}
    if "error" in res:
        return res

    raw_start, raw_end = _extract_reported_offsets(res)
    next_offset = valid_offset + len(chunk_bytes)
    next_window_end: Optional[int] = None

    if raw_start is not None:
        try:
            reported_start = parse_strict_int(raw_start, "rupload.start_offset", min_value=0, max_value=valid_file_size)
        except ValueError as exc:
            return {"error": {"code": 502, "message": f"Invalid rupload start_offset: {exc}"}}
        if reported_start <= valid_offset:
            return {"error": {"code": 502, "message": f"Stalled or non-monotonic rupload start_offset ({reported_start} <= {valid_offset})"}}
        next_offset = reported_start

    if raw_end is not None:
        try:
            next_window_end = parse_strict_int(raw_end, "rupload.end_offset", min_value=next_offset)
        except ValueError as exc:
            return {"error": {"code": 502, "message": f"Invalid rupload end_offset: {exc}"}}

    session.end_offset = next_offset
    out: Dict[str, Any] = {"status": 200, "bytes_uploaded": len(chunk_bytes), "offset": next_offset}
    if next_window_end is not None:
        out["end_offset"] = next_window_end
    return out


def finish_video_upload(
    cfg: Dict[str, Any],
    session: VideoUploadSession,
    target_id: Optional[str] = None,
    transport: Optional[FacebookTransportPort] = None,
) -> Dict[str, Any]:
    """Step 4: Commits and finalizes the full 0..file_size video upload with Meta Business Suite."""
    try:
        base_url, tid = _resolve_target_and_base(cfg, target_id)
        valid_video_id = validate_fb_identifier(session.video_id, "video_id")
        valid_file_size = parse_strict_int(session.file_size, "file_size", min_value=0)
    except ValueError as exc:
        return {"error": {"code": 400, "message": str(exc)}}

    form_data: Dict[str, Any] = {
        "waterfall_id": session.waterfall_id,
        "target_id": tid,
        "video_id": valid_video_id,
        "source": "composer_cs_reel_composer",
        "composer_entry_point_ref": "biz_web_home",
        "supports_chunking": "true",
        "supports_upload_service": "true",
        "start_offset": "0",
        "end_offset": str(valid_file_size),
        "av": str(cfg.get("actor_id") or tid).strip(),
        "__user": str(cfg.get("user_id") or "0").strip(),
        "__a": "1",
    }
    _attach_csrf_fields(form_data, cfg)
    return _post_form_request(f"{base_url}/ajax/video/upload/requests/receive/", form_data, cfg, transport)


def upload_and_publish_video(
    cfg: Dict[str, Any],
    video_bytes: Optional[Union[bytes, bytearray, memoryview, Path, str, BinaryIO]] = None,
    file_name: str = "reel.mp4",
    title: str = "New Reel",
    description: str = "",
    publish_type: str = "REEL",
    target_id: Optional[str] = None,
    scheduled_publish_time: Optional[int] = None,
    enable_auto_translate: bool = True,
    translated_languages: Optional[List[str]] = None,
    transport: Optional[FacebookTransportPort] = None,
    *,
    video_path: Optional[Union[str, Path]] = None,
    allowed_roots: Optional[Sequence[Path]] = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Dict[str, Any]:
    """Orchestrates streaming chunked video upload and publishing via Graph API (Feed only) or GraphQL."""
    raw_tid = target_id or cfg.get("target_id") or cfg.get("actor_id")
    if not raw_tid:
        return {"status": "error", "step": "validation", "details": {"error": "No target_id or actor_id configured."}}

    pt = str(publish_type or "REEL").strip().upper()
    if pt not in _SUPPORTED_PUBLISH_TYPES:
        return {
            "status": "error",
            "step": "validation",
            "details": {"error": f"Unsupported publish_type '{publish_type}'. Supported: REEL, STORY, FEED"},
        }

    try:
        tid = validate_fb_identifier(raw_tid, "target_id")
        safe_name = sanitize_filename(file_name)
        valid_chunk_size = parse_strict_int(chunk_size, "chunk_size", min_value=1024, max_value=64 * 1024 * 1024)
        sched_ts = parse_schedule_time(scheduled_publish_time)
        auto_trans = bool(parse_bool(enable_auto_translate, default=True))
        if auto_trans:
            build_translated_audio_metadata(True, translated_languages)
    except ValueError as exc:
        return {"status": "error", "step": "validation", "details": {"error": str(exc)}}

    is_feed_publish = pt in _FEED_PUBLISH_TYPES
    token = (
        cfg.get("access_token")
        or (fetch_page_access_token(cfg, transport=transport) if cfg.get("cookie") else None)
    ) if is_feed_publish else None
    use_graph_fastpath = bool(token) and is_feed_publish and (not cfg.get("fb_dtsg") or not translated_languages)
    if use_graph_fastpath and token:
        eff_path = video_path if video_path is not None else (video_bytes if isinstance(video_bytes, (str, Path)) else None)
        raw_stream: Optional[Union[bytes, bytearray, memoryview, BinaryIO]] = (
            None if isinstance(video_bytes, (str, Path)) else video_bytes
        )
        graph_res = upload_video_graph(
            cfg,
            raw_stream,
            file_name=safe_name,
            title=title,
            description=description,
            target_id=tid,
            page_token=token,
            scheduled_publish_time=sched_ts,
            video_path=eff_path,
            allowed_roots=allowed_roots,
            transport=transport,
        )
        if isinstance(graph_res, dict) and "id" in graph_res and "error" not in graph_res:
            return {"status": "success", "video_id": graph_res["id"], "target_id": tid, "publish_result": graph_res}
        err_payload = (
            graph_res
            if isinstance(graph_res, dict) and "error" in graph_res
            else {"error": {"code": 502, "message": "Graph video upload failed without returning a video id", "details": graph_res}}
        )
        err_obj = err_payload["error"]
        err_code = err_obj.get("code") if isinstance(err_obj, dict) else None
        return {"status": "error", "step": "validation" if err_code == 400 else "graph_upload", "error": err_obj, "details": err_payload}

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
                    return {"status": "error", "step": "start", "details": {"error": f"Out-of-bounds initial start_offset: {offset}"}}
                window_end = session.end_offset if session.end_offset > offset else 0
                while offset < file_size:
                    read_len = min(valid_chunk_size, file_size - offset)
                    if window_end > offset:
                        read_len = min(read_len, window_end - offset)
                    stream.seek(offset)
                    chunk = stream.read(read_len)
                    if not chunk:
                        return {"status": "error", "step": "chunk", "offset": offset, "details": {"error": "Unexpected EOF while reading video chunk"}}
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
                    rep_end = chunk_res.get("end_offset")
                    window_end = rep_end if isinstance(rep_end, int) and rep_end > offset else 0

            finish_res = finish_video_upload(cfg, session, tid, transport=transport)
            if "error" in finish_res:
                return {"status": "error", "step": "finish", "details": finish_res}

            spec = PublishSpec(
                target_id=tid,
                video_id=session.video_id,
                title=title,
                description=description,
                publish_type=pt,
                scheduled_publish_time=sched_ts,
                enable_auto_translate=auto_trans,
                translated_languages=translated_languages,
            )
            pub_res = publish_reel_or_post(cfg, spec, transport=transport)
            if "error" in pub_res:
                return {"status": "error", "step": "publish", "video_id": session.video_id, "details": pub_res}

            return {
                "status": "success",
                "waterfall_id": waterfall,
                "video_id": session.video_id,
                "target_id": tid,
                "publish_result": pub_res,
            }
    except (ValueError, OSError) as exc:
        return {"status": "error", "step": "validation", "details": {"error": str(exc)}}


upload_and_publish_reel = upload_and_publish_video


class FacebookUploadUseCase:
    """Application use case service implementing FacebookUploadUseCasePort."""

    def __init__(
        self,
        cfg: Optional[Dict[str, Any]] = None,
        transport: Optional[FacebookTransportPort] = None,
    ):
        self.cfg = cfg if cfg is not None else load_module_config()
        self.transport = transport or StandardFacebookTransport()

    def upload_and_publish(
        self,
        video_bytes: Optional[bytes] = None,
        file_name: str = "video.mp4",
        title: str = "New Reel",
        description: str = "",
        target_id: Optional[str] = None,
        scheduled_publish_time: Optional[int] = None,
        enable_auto_translate: Optional[bool] = True,
        translated_languages: Optional[List[str]] = None,
        publish_type: str = "REEL",
        video_path: Optional[Union[str, Path]] = None,
        *,
        cfg: Optional[Dict[str, Any]] = None,
        allowed_roots: Optional[Sequence[Path]] = None,
    ) -> Dict[str, Any]:
        active_cfg = cfg if cfg is not None else self.cfg
        return upload_and_publish_video(
            active_cfg,
            video_bytes,
            file_name=file_name,
            title=title,
            description=description,
            target_id=target_id,
            scheduled_publish_time=scheduled_publish_time,
            enable_auto_translate=True if enable_auto_translate is None else enable_auto_translate,
            translated_languages=translated_languages,
            publish_type=publish_type,
            transport=self.transport,
            video_path=video_path,
            allowed_roots=allowed_roots,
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


__all__ = [
    "DEFAULT_CHUNK_SIZE",
    "FacebookUploadUseCase",
    "_MultipartVideoStream",
    "_extract_reported_offsets",
    "_open_video_stream",
    "_post_form_request",
    "_resolve_rupload_base",
    "finish_video_upload",
    "init_video_upload",
    "publish_reel_or_post",
    "start_video_upload",
    "upload_and_publish_reel",
    "upload_and_publish_video",
    "upload_video_chunk",
    "upload_video_graph",
    "validate_video_file_path",
]
