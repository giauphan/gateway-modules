# TikTok Creator Studio Adapter (`tiktok-studio`)

Self-contained **TikTok Creator Studio** provider & Streamable HTTP MCP module (`v1.1.1`) for [Toolcase Gateway](https://github.com/giauphan/toolcase-gateway).

Provides creator post listings, watermark-free CDN video download link resolution (`playAddr`), HAR capture credential extraction (`download-tiktok.har`) + automatic `tt_csrf_token` / `csrf_session_id` cookie-to-CSRF derivation, ByteDance TOS (`AWS4-HMAC-SHA256`) video upload + `_signature` / `X-Bogus` signing, immediate or scheduled video publishing, Streamable HTTP MCP (`2025-11-25` / `2025-03-26`), and an XSS-hardened configuration UI in the Gateway Dashboard.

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
| `GET /custom/tiktok/health` | Gateway health & diagnostic probe (`status: "healthy"`, `version: "1.1.1"`) |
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

## 4. Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

`tiktok-studio` (`v1.1.1`) exposes its own **isolated, zero-leakage MCP control plane** (`serverInfo.name = "toolcase-gateway/tiktok-studio"`) compliant with MCP specifications **`2024-11-05`**, **`2025-03-26`**, **`2025-06-18`**, and **`2025-11-25`** (JSON-RPC 2.0 single & batch requests, `202 Accepted` notifications, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`).

| Transport Mode | Endpoint / Command | Tool Naming & Isolation |
| :--- | :--- | :--- |
| **Isolated Streamable HTTP (Recommended)** | `POST /mcp/tiktok-studio` (`DELETE /mcp/tiktok-studio` -> `204`) | **Unprefixed** tools; zero `gateway_*` admin or sibling module leakage |
| **Isolated Legacy SSE** | `GET /mcp/tiktok-studio/sse` + `POST /mcp/tiktok-studio/messages?sessionId=<uuid>` | **Unprefixed**; SSE `sessionId` bound strictly to `tiktok-studio` (`403` on cross-scope reuse) |
| **Headerless Web-Client Path-Token** | `POST /mcp/tiktok-studio/t/<TOKEN>` and `GET /mcp/tiktok-studio/t/<TOKEN>/sse` | **Unprefixed**; path token redacted as `/t/[MASKED]` in gateway access logs |
| **Direct Standalone Module MCP** | `POST /custom/tiktok/mcp` | **Unprefixed**; handled directly by the `tiktok-studio` process |
| **Local IDE `stdio` CLI** | `toolcase-gateway --mcp --module tiktok-studio` | **Unprefixed** JSON-RPC 2.0 over `stdin`/`stdout` |
| **Global Aggregated Gateway MCP** | `POST /mcp` and `GET /mcp/sse` | **Prefixed** as `tiktok-studio__<tool_name>` alongside other enabled modules |

### Scoped Authentication & Security Controls

- **Least-Privilege Module Token**: Issue a token restricted exclusively to `tiktok-studio` via `GW_MCP_KEY_TIKTOK_STUDIO=<secret>` or `GW_MCP_MODULE_KEYS="tiktok-studio:<secret>"`. Verified in fixed-iteration constant time; using this token on global `/mcp`, `/api/v1/*`, or another module returns **`HTTP 403 Forbidden`**.
- **Direct Loopback vs. Reverse-Proxy Enforcement (`GW_TRUST_LOOPBACK=true`)**: Direct `127.0.0.1` / `::1` callers without reverse-proxy headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) are trusted locally when `GW_TRUST_LOOPBACK=true`, while external / Cloudflare Tunnel callers must authenticate via `Authorization: Bearer <TOKEN>`, `X-API-Key: <TOKEN>`, or `/mcp/tiktok-studio/t/<TOKEN>`.
- **DNS-Rebinding & Argument Guards**: Browser `Origin` headers must match loopback or `GW_MCP_ALLOWED_ORIGINS` (`403` otherwise), unsupported `MCP-Protocol-Version` headers return `400`, and all `tools/call` payloads enforce JSON Schema + recursive NUL-byte (`\0`) rejection (`-32602`).

```json
{
  "mcpServers": {
    "tiktok-studio": {
      "type": "streamable-http",
      "url": "https://gateway.genrostore.com/mcp/tiktok-studio",
      "headers": {
        "Authorization": "Bearer <GW_MCP_KEY_TIKTOK_STUDIO>"
      }
    }
  }
}
```

### Complete 5-Tool MCP Catalog

| Unprefixed Tool (`/mcp/tiktok-studio`) | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `get_status` | *(none)* | *(none)* | Retrieve masked TikTok Creator Studio configuration, readiness, and session credential status. |
| `get_profile` | *(none)* | *(none)* | Fetch the authenticated TikTok Creator Studio user profile (user_id, nickname, avatar_thumb). |
| `list_items` | *(none)* | `cursor`, `count` | List TikTok Creator Studio video posts with stats, schedule status, and watermark-free download URLs. |
| `resolve_download` | `item_id` | *(none)* | Resolve a direct watermark-free CDN video download URL for a specific TikTok item_id. |
| `publish_video` | *(none)* | `video_id`, `video_path`, `text`, `visibility`, `schedule_time`, `tz_name`, `allow_comment`, `allow_duet` ... | Upload, publish, or schedule a video post on TikTok Creator Studio. |

## 5. Running Tests & Lints

```bash
python3 -m unittest discover -s tests -v
```
