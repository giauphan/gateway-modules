# `muse-ai` Standalone Module (v0.2.10)

Native Rust standalone module for [`gateway-modules`](https://github.com/giauphan/gateway-modules) and [`toolcase-gateway`](https://github.com/giauphan/toolcase-gateway), mounted under `/custom/muse-ai`.

## Highlights

- **Encrypted Noise XX CVM Transport + 10s Active WS Heartbeat + Explicit Rustls `ring` CryptoProvider**: Full WebSocket + Noise XX handshake, process-wide `rustls` `ring` `CryptoProvider` initialization (`ensure_rustls_crypto_provider`) preventing dual-feature TLS panics, chunked service frame reassembly (capped at 64 MiB), HTTP CONNECT proxy tunneling (`proxy_url`, including `proxy-guard`), and 10s default active WebSocket `Ping` keepalive frames (`GW_MUSEAI_WS_HEARTBEAT_SECS`) during 60–180s video renders so residential carrier-NAT and Static ISP proxies never drop idle sockets.
- **Zero-Copy Large Video Sendfile Delegation & Bounded `stdio-stream` Safety**: Supports zero-copy disk-to-socket streaming (`X-Gateway-Sendfile-Capable: 1` -> `x-gateway-sendfile` / `x-gateway-sendfile-range`) for multi-hundred-megabyte stitched MP4 videos across both Toolcase Gateway `stdio-stream` and `--serve` (`local-http`), while automatically bounding legacy inline `stdio-stream` transfers to 16 MiB `206 Partial Content` windows so large 60s MP4 downloads never hit IPC frame limits (`502 Bad Gateway`).
- **Zero-RESI Media Routing (`static_ip~~unmetered`)**: Automatically rewrites residential `proxy-guard` URLs to `static_ip~~unmetered` on video and image generation flows while using direct-first CDN downloads (`GW_MUSEAI_MEDIA_BYPASS_PROXY=true`) for external attachments and remote clips.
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
