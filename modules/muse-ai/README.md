# `muse-ai` Standalone Module (v0.4.4)

Native Rust standalone module for [`gateway-modules`](https://github.com/giauphan/gateway-modules) and [`toolcase-gateway`](https://github.com/giauphan/toolcase-gateway), mounted under `/custom/muse-ai`.

## Highlights

- **Multi-Turn Deferred `/chat/subscribe` Media Wait, Active In-Flight Job Guard & 15s Activity Heartbeat (`v0.4.4`)**: Keeps `/chat/subscribe` open across Turn-1 trailing `task.complete` and intermediate async progress turns (`"Started it in vertical 9:16 — I'll send the video link here when it's ready"`), transitions single-clip & image worker jobs from `"submitting"` to `"processing"` with an RAII in-process `ActiveVideoJobGuard` / `ActiveImageJobGuard` and 15s `last_activity_at` heartbeat so live jobs crossing `300s` during multi-account failover or multi-clip continuation are never falsely flipped to `"submission_unknown"` (`ERR_JOB_TIMEOUT`), and refreshes the Noise XX socket deadline before streaming finished VM artifacts to disk.
- **VM-Bound Hatch Edge JWT Precedence & Post-Session CVM Re-Minting (`v0.4.3`)**: Always prioritizes VM-bound `muse-secret-edge-...` JWTs and `endorsement.v1...` notary tokens from `POST /api/hatch/token` (with `POST /api/hatch/noise-notary-token` fallback) over browser OAuth `ABRA...` tokens from `POST /api/auth/check`, and automatically re-mints VM-scoped edge tokens whenever `/api/session` discovers or migrates to a new CVM `vm_id`, eliminating `wss://hatch.metaaivm.com/v1/noise` `HTTP 403 Forbidden` rejections.
- **First-Use Account Skill Bootstrap (`MuseSkillBootstrap` v1.0.0) & Cross-Account Video Continuity Memory (`MuseVideoMemory`)**:
  - Automatically seeds and registers 3 production `SKILL.md` modules (`director-dramaturgy`, `continuity-i2v-delta`, `audio-dialogue-isolation`) in SQLite (`mod_muse_ai__account_skill`) whenever a new account is imported via HAR, upserted into `MuseAccountPool`, first leased for generation, or migrated to a new CVM `vm_id`.
  - Persists cross-account `VideoMemoryRecord`s (`mod_muse_ai__memory`: `character_bible`, `style_grade`, `camera_lens_anchor`, `voice_profile`, `prop_state_json`, `last_frame_path`, `last_scene_index`, `last_account_id`) and compiles every scene through `Recall -> I2V Motion Delta + Monotonic Prop State -> Render -> Save`, preserving 100% visual and narrative continuity even when mid-render quota errors rotate jobs across pooled Muse accounts.
  - Exposes REST endpoints (`GET/POST /v1/skills`, `POST /v1/accounts/{id}/bootstrap-skills`, `GET/POST /v1/memories`, `GET/PUT/PATCH/DELETE /v1/memories/{key}`) and MCP tools (`list_video_skills`, `recall_video_memory`, `save_video_memory`).
- **Encrypted Noise XX CVM Transport + 10s Active WS Heartbeat + Explicit Rustls `ring` CryptoProvider**: Full WebSocket + Noise XX handshake, process-wide `rustls` `ring` `CryptoProvider` initialization (`ensure_rustls_crypto_provider`) preventing dual-feature TLS panics, chunked service frame reassembly (capped at 64 MiB), HTTP CONNECT proxy tunneling (`proxy_url`, including `proxy-guard`), and 10s default active WebSocket `Ping` keepalive frames (`GW_MUSEAI_WS_HEARTBEAT_SECS`) during 60–180s video renders so residential carrier-NAT and Static ISP proxies never drop idle sockets.
- **Zero-Copy Large Video Sendfile Delegation & Bounded `stdio-stream` Safety**: Supports zero-copy disk-to-socket streaming (`X-Gateway-Sendfile-Capable: 1` -> `x-gateway-sendfile` / `x-gateway-sendfile-range`) for multi-hundred-megabyte stitched MP4 videos across both Toolcase Gateway `stdio-stream` and `--serve` (`local-http`), while automatically bounding legacy inline `stdio-stream` transfers to 16 MiB `206 Partial Content` windows so large 60s MP4 downloads never hit IPC frame limits (`502 Bad Gateway`).
- **Zero-RESI Media Routing (`static_ip~~unmetered`) & Gateway-Owned Thread Purge Isolation (`v0.4.2`)**: Automatically rewrites residential `proxy-guard` URLs to `static_ip~~unmetered` on video and image generation flows while using direct-first CDN downloads (`GW_MUSEAI_MEDIA_BYPASS_PROXY=true`), and restricts remote CVM `/api/session/delete` cleanup strictly to `gateway_owned_thread_ids()` so untracked user/web sessions are never deleted.
- **Dedicated Video & Image Queues + Multi-Account Pool**: Separate `queue` (video) and `image_queue` (image) workers prevent 60s multi-scene video renders from blocking 2–4s image jobs; `MuseAccountPool` supports `least_loaded_round_robin`, `reply_thread_id` CVM affinity, transient scene-level retry (`MAX_SCENE_ATTEMPTS = 2`), and SQLite persistence (`mod_muse_ai__account`).
- **Inline Screenplay Scene Isolation & `tg-bot` Ready Media Metadata**:
  - Automatically parses bilingual (`Cảnh 1..N` / `Scene 1..N`) single-prompt screenplays into isolated per-clip dialogue, visual, and audio turns without cross-scene voiceover repetition (`auto_expanded: false`).
  - Accepts extensionless `https://api.telegram.org/file/bot<TOKEN>/...` reference attachments, sniffs magic bytes (`PNG`/`JPEG`/`WEBP`/`GIF`), and automatically redacts bot tokens (`bot[REDACTED]`) before logging or persisting job records.
  - Caches single-scene remote MP4/image URLs locally before upstream Muse links expire, probes exact dimensions/duration/audio (`width`, `height`, `duration_secs`, `file_size_bytes`, `has_audio`, `supports_streaming`, `mime_type`), and preserves mixed-audio + silent clips via FFmpeg `anullsrc` at native 24 fps (`-movflags +faststart`).
  - Serves `GET /v1/videos/{id}/thumbnail` (`<= 320px`, `< 200 KB` JPEG) for Telegram `sendVideo` and `GET /v1/images/{id}/content?format=jpg` for Telegram `sendPhoto` (avoiding WebP sticker rendering).
  - Supports async `callback_url` + `callback_secret` + `callback_metadata` push webhooks signed with `X-Muse-Signature-256: sha256=<hmac_hex>`.
- **Dual Transport Modes**:
  - `stdio-stream` (`persistent_stdio` JSON-RPC over stdin/stdout — default in `module.json`).
  - `local-http` (`./run.sh --serve 127.0.0.1:18991` — optional direct TCP HTTP server for >30s synchronous `?wait=true` calls).

---

## Separate Isolated Per-Module MCP Server (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

`muse-ai` (`v0.4.4`) exposes its own **isolated, zero-leakage MCP control plane** (`serverInfo.name = "toolcase-gateway/muse-ai"`) compliant with MCP specifications **`2024-11-05`**, **`2025-03-26`**, **`2025-06-18`**, and **`2025-11-25`** (JSON-RPC 2.0 single & batch requests, `202 Accepted` notifications, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`).

| Transport Mode | Endpoint / Command | Tool Naming & Isolation |
| :--- | :--- | :--- |
| **Isolated Streamable HTTP (Recommended)** | `POST /mcp/muse-ai` (`DELETE /mcp/muse-ai` -> `204`) | **Unprefixed** tools; zero `gateway_*` admin or sibling module leakage |
| **Isolated Legacy SSE** | `GET /mcp/muse-ai/sse` + `POST /mcp/muse-ai/messages?sessionId=<uuid>` | **Unprefixed**; SSE `sessionId` bound strictly to `muse-ai` (`403` on cross-scope reuse) |
| **Headerless Web-Client Path-Token** | `POST /mcp/muse-ai/t/<TOKEN>` and `GET /mcp/muse-ai/t/<TOKEN>/sse` | **Unprefixed**; path token redacted as `/t/[MASKED]` in gateway access logs |
| **Direct Standalone Module MCP** | `POST /custom/muse-ai/mcp` | **Unprefixed**; handled directly by the `muse-ai` process |
| **Local IDE `stdio` CLI** | `toolcase-gateway --mcp --module muse-ai` | **Unprefixed** JSON-RPC 2.0 over `stdin`/`stdout` |
| **Global Aggregated Gateway MCP** | `POST /mcp` and `GET /mcp/sse` | **Prefixed** as `muse-ai__<tool_name>` alongside other enabled modules |

### Scoped Authentication & Security Controls

- **Least-Privilege Module Token**: Issue a token restricted exclusively to `muse-ai` via `GW_MCP_KEY_MUSE_AI=<secret>` or `GW_MCP_MODULE_KEYS="muse-ai:<secret>"`. Verified in fixed-iteration constant time; using this token on global `/mcp`, `/api/v1/*`, or another module returns **`HTTP 403 Forbidden`**.
- **Direct Loopback vs. Reverse-Proxy Enforcement (`GW_TRUST_LOOPBACK=true`)**: Direct `127.0.0.1` / `::1` callers without reverse-proxy headers (`Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, `Forwarded`) are trusted locally when `GW_TRUST_LOOPBACK=true`, while external / Cloudflare Tunnel callers must authenticate via `Authorization: Bearer <TOKEN>`, `X-API-Key: <TOKEN>`, or `/mcp/muse-ai/t/<TOKEN>`.
- **DNS-Rebinding & Argument Guards**: Browser `Origin` headers must match loopback or `GW_MCP_ALLOWED_ORIGINS` (`403` otherwise), unsupported `MCP-Protocol-Version` headers return `400`, and all `tools/call` payloads enforce JSON Schema + recursive NUL-byte (`\0`) rejection (`-32602`).

```json
{
  "mcpServers": {
    "muse-ai": {
      "type": "streamable-http",
      "url": "https://gateway.genrostore.com/mcp/muse-ai",
      "headers": {
        "Authorization": "Bearer <GW_MCP_KEY_MUSE_AI>"
      }
    }
  }
}
```

*(Note: Toolcase Gateway also exposes the built-in Muse MCP alias at `POST /muse-ai/mcp` and `POST /mcp/muse`.)*

### Complete 13-Tool MCP Catalog

| Unprefixed Tool (`/mcp/muse-ai`) | Required Args | Key Optional Parameters | Description |
| :--- | :--- | :--- | :--- |
| `chat` | `prompt` | `reply_thread_id`, `model` | Send a chat prompt (or multi-turn continuation via reply_thread_id) to Muse AI over Noise XX encrypted CVM transport with automatic account pool failover. |
| `create_image` | `prompt` | `model`, `aspect_ratio`, `wait`, `idempotency_key` | Create or enqueue a Muse AI image generation job. |
| `get_image_job` | `id` | *(none)* | Retrieve status and resolved media URL for an image generation job by ID. |
| `create_video` | `prompt` | `aspect_ratio`, `duration`, `negative_prompt`, `image_url`, `parent_id`, `memory_key`, `use_memory`, `character_bible` ... | Create or enqueue a Muse AI video generation job (single <=10s clip or multi-scene up to 60s FFmpeg-stitched video with cross-account continuity memory). |
| `get_video_job` | `id` | *(none)* | Retrieve status, multi-scene progress, revision history, and media URL for a video job by ID. |
| `import_har_session` | `har_content` | `label`, `account_id` | Extract Muse AI session cookies, WebSocket tokens, and VM ID from an inline .har JSON string or raw Cookie header, upsert into SQLite & MuseAccountPool, and auto-bootstrap video skills. |
| `list_accounts` | *(none)* | *(none)* | List all pooled Muse AI accounts with masked credentials, active concurrency leases, and cooldown state. |
| `upsert_accounts` | `accounts` | *(none)* | Add or update one or more Muse AI accounts in the multi-account pool, auto-bootstrap video skills, and persist to SQLite. |
| `remove_account` | `id` | *(none)* | Remove a Muse AI account by ID from the pool and SQLite storage. |
| `cleanup_threads` | *(none)* | `older_than_secs` | Run a retention cleanup cycle across gateway-owned remote CVM sessions, local tracked threads, expired image_jobs, expired video_jobs, and multi-scene intermediate artifacts. |
| `list_video_skills` | *(none)* | *(none)* | List built-in and custom video production SKILL.md modules and per-account bootstrap status. |
| `recall_video_memory` | *(none)* | `memory_key`, `limit` | Recall a cross-account persistent VideoMemoryRecord by memory_key, or list recent video memories. |
| `save_video_memory` | `memory_key` | `scope`, `character_bible`, `style_grade`, `camera_lens_anchor`, `voice_profile`, `prop_state_json`, `last_frame_path`, `last_scene_index` | Create or update a persistent cross-account VideoMemoryRecord in SQLite. |

---

## HTTP REST Endpoints (`/custom/muse-ai/*`)

| Method & Path | Description |
| :--- | :--- |
| `GET /health` | Liveness, singleton daemon PID, active account pool health, and `MuseSkillBootstrap` pack status |
| `GET /ui` | Zero-CDN interactive Muse AI studio, HAR importer, account pool manager, and video preview UI |
| `GET /v1/models` | Lists available Muse chat, image, and 60s multi-scene video models |
| `POST /v1/chat/completions` | OpenAI-compatible synchronous and SSE streaming chat completions via Noise XX CVM |
| `POST /v1/create-image` & `POST /v1/images/generations` | Submits async or `?wait=true` image generation job on dedicated `image_queue` |
| `GET /v1/images/{id}` & `GET /v1/images/{id}/content` | Polls image status or downloads image bytes (`?format=jpg` converts WebP for Telegram `sendPhoto`) |
| `POST /v1/create-video` & `POST /v1/videos` | Submits single-clip or multi-scene (up to 60s, 24 fps) video job with continuity & optional HMAC webhook |
| `GET /v1/videos/{id}` | Polls video render progress, scene breakdown, audio/dimension probe metadata, and local cache status |
| `GET, HEAD /v1/videos/{id}/content` | Zero-copy `x-gateway-sendfile` + `HTTP 206 Partial Content` byte-range MP4 streaming |
| `GET /v1/videos/{id}/thumbnail` | Singleflight `<= 320px` (`< 200 KB`) JPEG poster extraction for Telegram `sendVideo` |
| `GET, POST /v1/accounts` & `POST /v1/har/import` | Multi-account pool management (`mod_muse_ai__account`) and 1-click browser HAR session import |
| `GET, POST /v1/skills` & `POST /v1/accounts/{id}/bootstrap-skills` | Inspects or triggers `MuseSkillBootstrap` (`director-dramaturgy`, `continuity-i2v-delta`, `audio-dialogue-isolation`) |
| `GET, POST /v1/memories` & `GET, PUT, PATCH, DELETE /v1/memories/{key}` | Reads or updates persistent cross-account `MuseVideoMemory` (`mod_muse_ai__memory`) continuity records |
| `POST /mcp` & `GET /mcp/sse` | Direct standalone Streamable HTTP & SSE MCP endpoints |

---

## Key Environment & Configuration Settings

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `GW_MUSEAI_WS_HEARTBEAT_SECS` | `10` (`5` on carrier-NAT) | Active WebSocket `Ping` interval preventing idle proxy/NAT drops during 60–180s video diffusion |
| `GW_MUSEAI_STATIC_PROXY_URL` | `static_ip~~unmetered` | Unmetered static proxy route for heavy media transfers (`0` bytes metered RESI) |
| `GW_MUSEAI_MEDIA_BYPASS_PROXY` | `true` | Direct-first CDN download bypass for external reference attachments and finished clips |
| `GW_MUSEAI_MAX_CONCURRENT_PER_ACCOUNT` | `2` | Per-account concurrency slot cap across `least_loaded_round_robin` |
| `GW_MUSEAI_QUEUE_WORKERS` | `32` | Bounded async worker pool size (`max_queue_depth: 2000`) |

## Build & Verification

```bash
cd modules/muse-ai
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked
```
