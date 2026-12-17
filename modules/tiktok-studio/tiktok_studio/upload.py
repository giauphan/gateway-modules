"""ByteDance TOS upload and project creation helpers for TikTok Creator Studio."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import hmac
import json
import random
import string
import urllib.parse
import uuid
import zlib

from .domain import (
    reject_crlf,
    validate_item_id,
    validate_outbound_url,
    validate_store_uri,
)


def sigv4_headers(
    sk: str,
    ak: str,
    st: str,
    method: str,
    host: str,
    path: str,
    query_params: dict,
    body_bytes: bytes,
    service: str = "vod",
    region: str = "ap-singapore-1",
) -> tuple[dict, str]:
    clean_host = reject_crlf(host, "host").strip().lower()
    clean_ak = reject_crlf(ak, "access_key_id").strip()
    clean_sk = reject_crlf(sk, "secret_access_key").strip()
    clean_st = reject_crlf(st, "session_token").strip()

    now = datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    canonical_headers = (
        f"host:{clean_host}\nx-amz-date:{amz_date}\nx-amz-security-token:{clean_st}\n"
    )
    signed_headers = "host;x-amz-date;x-amz-security-token"
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    canonical_querystring = "&".join(
        [
            f"{urllib.parse.quote(str(k), safe='')}={urllib.parse.quote(str(query_params[k]), safe='')}"
            for k in sorted(query_params.keys())
        ]
    )
    canonical_request = (
        f"{method}\n{path}\n{canonical_querystring}\n"
        f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
    )

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = (
        f"{algorithm}\n{amz_date}\n{credential_scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(("AWS4" + clean_sk).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, service)
    signing_key = _sign(k_service, "aws4_request")
    signature = hmac.new(
        signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    auth_header = (
        f"{algorithm} Credential={clean_ak}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    headers = {
        "Authorization": auth_header,
        "X-Amz-Date": amz_date,
        "X-Amz-Security-Token": clean_st,
    }
    return headers, canonical_querystring


def create_project(base_url: str, headers: dict) -> str:
    from .client import fetch_upstream_json

    cid = "".join(random.choices(string.ascii_letters + string.digits, k=21))
    create_url = f"{base_url}/api/v1/web/project/create/?creation_id={cid}&type=1&aid=1988"
    fetch_upstream_json(create_url, method="POST", headers=headers)
    return cid


def upload_video_binary(cfg: dict, req_headers: dict, video_bytes: bytes) -> str:
    """Uploads raw video bytes to ByteDance TOS and commits the video, returning the Vid."""
    from .client import _require_cookie, fetch_upstream_json

    if not video_bytes:
        raise ValueError("Video payload cannot be empty")

    base_url, headers = _require_cookie(cfg, req_headers)
    base_host = (urllib.parse.urlparse(base_url).hostname or "www.tiktok.com").lower()
    raw = fetch_upstream_json(
        f"{base_url}/api/v1/video/upload/auth/?aid=1988", headers=headers
    )
    v_tok = (raw or {}).get("video_token_v5") or {}
    if not isinstance(v_tok, dict):
        raise PermissionError("Failed to obtain structured video upload token from TikTok")
    ak = str(v_tok.get("access_key_id") or "")
    sk = str(v_tok.get("secret_acess_key") or v_tok.get("secret_access_key") or "")
    st = str(v_tok.get("session_token") or "")
    if not (ak and sk and st):
        raise PermissionError("Failed to obtain video upload token from TikTok")

    rnd_s = "".join(random.choices(string.ascii_lowercase + string.digits, k=11))
    apply_params = {
        "Action": "ApplyUploadInner",
        "Version": "2020-11-19",
        "SpaceName": "tiktok",
        "FileType": "video",
        "IsInner": "1",
        "FileSize": str(len(video_bytes)),
        "s": rnd_s,
    }
    sig_headers, apply_qs = sigv4_headers(
        sk, ak, st, "GET", base_host, "/top/v1", apply_params, b""
    )
    apply_url = f"{base_url}/top/v1?{apply_qs}"
    apply_data = fetch_upstream_json(
        apply_url, headers={**headers, **sig_headers}
    )
    nodes = (
        (apply_data or {})
        .get("Result", {})
        .get("InnerUploadAddress", {})
        .get("UploadNodes")
        or [{}]
    )
    node = nodes[0] if isinstance(nodes, list) and nodes else {}
    raw_vid = str(node.get("Vid") or "")
    upload_host = reject_crlf(str(node.get("UploadHost") or ""), "UploadHost").strip().lower()
    session_key = reject_crlf(str(node.get("SessionKey") or ""), "SessionKey").strip()
    store_infos = node.get("StoreInfos") or [{}]
    store_info = store_infos[0] if isinstance(store_infos, list) and store_infos else {}
    raw_store_uri = str(store_info.get("StoreUri") or "")
    store_auth = reject_crlf(str(store_info.get("Auth") or ""), "StoreInfos.Auth").strip()
    if not (raw_vid and upload_host and raw_store_uri and store_auth):
        raise RuntimeError("ApplyUploadInner did not return upload endpoints")

    vid = validate_item_id(raw_vid)
    store_uri = validate_store_uri(raw_store_uri)
    upload_id = str(uuid.uuid4())
    crc_val = format(zlib.crc32(video_bytes) & 0xFFFFFFFF, "08x")

    transfer_url = validate_outbound_url(
        f"https://{upload_host}/{store_uri}?partNumber=1&uploadID={upload_id}&phase=transfer"
    )
    transfer_headers = {
        "Authorization": store_auth,
        "Content-Type": "application/octet-stream",
        "Content-Disposition": 'attachment; filename="undefined"',
        "Content-Crc32": crc_val,
    }
    fetch_upstream_json(
        transfer_url,
        method="POST",
        headers=transfer_headers,
        body=video_bytes,
    )

    finish_url = validate_outbound_url(
        f"https://{upload_host}/{store_uri}?uploadID={upload_id}&phase=finish&uploadmode=part"
    )
    finish_headers = {
        "Authorization": store_auth,
        "Content-Type": "text/plain;charset=UTF-8",
    }
    fetch_upstream_json(
        finish_url,
        method="POST",
        headers=finish_headers,
        body=f"1:{crc_val}".encode("utf-8"),
    )

    commit_body = json.dumps(
        {"SessionKey": session_key, "Functions": [{"name": "GetMeta"}]}
    ).encode("utf-8")
    commit_params = {
        "Action": "CommitUploadInner",
        "Version": "2020-11-19",
        "SpaceName": "tiktok",
    }
    commit_sig_headers, commit_qs = sigv4_headers(
        sk, ak, st, "POST", base_host, "/top/v1", commit_params, commit_body
    )
    commit_url = f"{base_url}/top/v1?{commit_qs}"
    fetch_upstream_json(
        commit_url,
        method="POST",
        headers={
            **headers,
            **commit_sig_headers,
            "Content-Type": "application/json",
        },
        body=commit_body,
    )
    return vid
