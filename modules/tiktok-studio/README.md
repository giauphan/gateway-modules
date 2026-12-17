# TikTok Creator Studio Adapter (`tiktok-studio`)

Self-contained **TikTok Creator Studio** provider & Streamable HTTP MCP module (`v1.1.0`) for [Toolcase Gateway](https://github.com/giauphan/toolcase-gateway-rs).

Provides creator post listings, watermark-free CDN video download link resolution (`playAddr`), HAR capture credential extraction (`download-tiktok.har`), ByteDance TOS (`AWS4-HMAC-SHA256`) video upload + `_signature` / `X-Bogus` signing, immediate or scheduled video publishing, Streamable HTTP MCP (`2025-11-25` / `2025-03-26`), and an XSS-hardened configuration UI in the Gateway Dashboard.

## 1. Install into Toolcase Gateway

### From `gateway-modules` Monorepo
```bash
curl -X POST http://127.0.0.1:28130/api/v1/dashboard/modules/install \
  -H "Content-Type: application/json" \
  -d '{
    "id": "tiktok-studio",
    "source": "https://github.com/giauphan/gateway-modules/tree/main/modules/tiktok-studio"
  }'
```

### From Standalone `TikTok-Creator-Studio-Adapter` Repository
```bash
curl -X POST http://127.0.0.1:28130/api/v1/dashboard/modules/install \
  -H "Content-Type: application/json" \
  -d '{
    "source": "https://github.com/giauphan/TikTok-Creator-Studio-Adapter.git",
    "branch": "main"
  }'
```

## 2. Endpoints (`/custom/tiktok` & `/tiktok`)

| Method & Path | Description |
|---|---|
| `GET /custom/tiktok/health` | Gateway health & diagnostic probe (`status: "healthy"`, `version: "1.1.0"`) |
| `POST /custom/tiktok/mcp` | Streamable HTTP MCP JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`, single & batch) |
| `GET /custom/tiktok/mcp/sse` | Legacy MCP SSE discovery stream (`event: endpoint`) |
| `GET /custom/tiktok/ui` | Self-contained XSS-hardened HTML configuration & HAR import UI |
| `GET /custom/tiktok/v1/status` | Module readiness and masked credential status |
| `GET /custom/tiktok/v1/user` | Fetch authenticated Creator profile (`user_id`, `nickname`, `avatar_thumb`) |
| `GET /custom/tiktok/v1/config` | Read current masked configuration |
| `POST /custom/tiktok/v1/config` | Atomically update `base_url`, `cookie`, `csrf_token`, `enabled` (`0600`) |
| `POST /custom/tiktok/v1/config/har` | Extract credentials from a DevTools HAR capture (`download-tiktok.har`) |
| `GET /custom/tiktok/v1/items?cursor=0&count=10` | List creator videos with stats, `is_scheduled`, and watermark-free `download_url` |
| `GET /custom/tiktok/v1/download?item_id=<id>` | Resolve direct watermark-free CDN download link |
| `GET /custom/tiktok/v1/upload/auth` | Request upload authorization (`video_token_v5`, `store_region`) |
| `POST /custom/tiktok/v1/publish` | Publish or schedule video post (`video_path`, `video_base64`, or `video_id`, caption, `schedule_time`) |

## 3. Media Path Sandboxing & Video Publishing

Local `video_path` uploads are strictly sandboxed inside `TIKTOK_STUDIO_MEDIA_DIR` (colon-separated directories, defaulting to `./media` inside the module directory) and restricted to regular video files (`.mp4`, `.mov`, `.webm`, `.mkv`, `.m4v`) with symlinks and path traversal rejected. Callers can also pass `video_base64` or a pre-uploaded `video_id`.

See the [Video Publishing Guide](./docs/PUBLISHING.md) for end-to-end 1-step and scheduled publishing examples.

## 4. Running Tests & Lints

```bash
python3 -m unittest discover -s tests -v
```
