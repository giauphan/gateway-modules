# Toolcase Gateway Modules Storage Repository

Welcome to the **Toolcase Gateway Modules** repository.

This repository serves as the centralized storage and distribution catalog for modular out-of-process provider extensions, adapters, and tools for [Toolcase Gateway](https://github.com/giauphan/toolcase-gateway).

---

## 1. Repository Structure

All standalone feature modules reside under the [`modules/`](modules/) directory. Following the **Rust-first top-priority architecture**, primary modules are self-contained, native Rust crates with their own manifest, prebuilt binary, clean architecture source layout, and test suite (alongside hardened Python 3 `stdio-stream` adapters where browser JS signing or upstream web sessions apply):

```text
gateway-modules/
├── README.md                 # Repository overview and module index
├── AGENTS.md                 # Architecture, Rust priority, and quality guidelines
├── GEMINI.md                 # Agent rules mirror for Gemini / AI assistants
├── .github/workflows/ci.yml  # Pin-hardened ARM64 Rust & Python CI pipeline
├── docs/                     # Architecture, MCP, Playwright, and Proxy Guard specs
├── .gitignore
└── modules/                  # Feature modules directory
    ├── daily-news/           # Daily News & Content Discovery Service (Native Rust)
    ├── proxy-guard/          # Proxy Guard & Traffic Optimizer (Native Rust)
    ├── facebook-suite/       # Meta Business Suite / Creator Studio Adapter (Python 3)
    ├── tiktok-studio/        # TikTok Creator Studio & ByteDance TOS Adapter (Python 3)
    ├── colab-cron/           # Self-Hosted Multi-Colab CI/CD & Cron Orchestrator (Native Rust)
    ├── gemini-web-module/    # Gemini Web HAR Session, Task & Chat Module (Native Rust)
    ├── mcp-connect-gemini-web/ # Antigravity CLI & SSH DevOps MCP Bridge (Native Rust)
    ├── muse-ai/              # Standalone Muse AI CVM Chat, Image & 60s Video Module (Native Rust)
    ├── email-multi-domain/   # Multi-Domain Catch-All Inbound ESMTP (STARTTLS) & OTP Hub (Native Rust)
    ├── ocr-reader/           # OCR Image Reader (Numbers, Codes, Text & Layout) (Native Rust)
    ├── center-drive-storage/ # Central Multi-Account Google Drive Storage & Load-Balancer (Native Rust)
    └── <future-module>/      # Future feature modules (native Rust)
        ├── Cargo.toml
        ├── module.json
        ├── run.sh
        ├── src/
        └── tests/
```

---

## 2. Available Feature Modules

| Module ID | Name | Version | Namespace | Capabilities | Path |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`daily-news`** | **Daily News & Content Discovery Service** | `1.22.9` | `/custom/daily-news` | `news`, `content_discovery`, `chat_completions`, `models`, `redis`, `mcp` | [`modules/daily-news`](modules/daily-news) |
| **`facebook-suite`** | **Meta Business Suite / Facebook Creator Studio Adapter** | `1.3.3` | `/custom/facebook` | `studio`, `composer`, `upload`, `publish`, `reels`, `stories`, `auto_translate`, `mcp` | [`modules/facebook-suite`](modules/facebook-suite) |
| **`tiktok-studio`** | **TikTok Creator Studio Adapter** | `1.1.1` | `/custom/tiktok` | `studio`, `items`, `download`, `publish`, `upload`, `chat_completions`, `models`, `mcp` | [`modules/tiktok-studio`](modules/tiktok-studio) |
| **`proxy-guard`** | **Proxy Guard & Traffic Optimizer** | `1.75.8` | `/custom/proxy-guard` | `traffic_optimization`, `adblock`, `proxy_interception`, `analytics_filtering`, `bandwidth_saving`, `mcp` | [`modules/proxy-guard`](modules/proxy-guard) |
| **`gemini-web-module`** | **Gemini Web Module** | `0.3.9` | `/custom/gemini-web` | `chat_completions`, `models`, `tasks`, `conversations`, `mcp` | [`modules/gemini-web-module`](modules/gemini-web-module) |
| **`colab-cron`** | **Colab CI/CD & Cron Orchestrator** | `1.18.6` | `/custom/colab-cron` | `cron`, `cicd`, `colab_cluster`, `tasks`, `mcp`, `persistent_stdio`, `models`, `chat_completions` | [`modules/colab-cron`](modules/colab-cron) |
| **`muse-ai`** | **Muse AI Standalone Module** | `0.4.4` | `/custom/muse-ai` | `chat_completions`, `chat`, `models`, `image`, `video`, `skills`, `memory`, `threads`, `cron`, `mcp`, `persistent_stdio` | [`modules/muse-ai`](modules/muse-ai) |
| **`mcp-connect-gemini-web`** | **MCP Connect Gemini Web** | `1.8.1` | `/custom/mcp-connect-gemini-web` | `mcp`, `streamable_http`, `agy_bridge`, `cloudflare_tunnel`, `tasks` | [`modules/mcp-connect-gemini-web`](modules/mcp-connect-gemini-web) |
| **`email-multi-domain`** | **Multi-Domain Catch-All Email & OTP Server** | `0.2.1` | `/custom/email-multi-domain` | `email`, `smtp_inbound`, `otp_extraction`, `webhook_inbound`, `domains`, `mcp`, `persistent_stdio` | [`modules/email-multi-domain`](modules/email-multi-domain) |
| **`ocr-reader`** | **OCR Image Reader (Numbers, Codes, Text & Layout)** | `0.3.0` | `/custom/ocr-reader` | `ocr`, `image_to_text`, `number_extraction`, `mcp`, `persistent_stdio` | [`modules/ocr-reader`](modules/ocr-reader) |
| **`center-drive-storage`** | **Central Multi-Account Google Drive Storage & Load-Balancer** | `0.1.4` | `/custom/center-drive-storage` | `drive_storage`, `multi_account_oauth`, `quota_load_balancer`, `virtual_folders`, `file_sharding`, `mcp`, `persistent_stdio` | [`modules/center-drive-storage`](modules/center-drive-storage) |

### 2.1 Separate Isolated Per-Module MCP Control Planes (`toolcase-gateway v0.17.0+` / `v0.18.1+`)

Every module in this repository exposes **both** an isolated gateway MCP control plane (`/mcp/<module_id>`, advertising **only** that module's unprefixed tools with zero `gateway_*` admin or cross-module leakage) and a direct standalone MCP endpoint (`/custom/<namespace>/mcp`), totaling **136 declarative MCP tools** across all 11 modules:

| Module ID | Version | Tools | Isolated Gateway MCP | Headerless Path-Token MCP | Direct Standalone MCP | Scoped Env Key |
| :--- | :--- | :---: | :--- | :--- | :--- | :--- |
| `colab-cron` | `1.18.6` | 37 | `POST /mcp/colab-cron` | `/mcp/colab-cron/t/<tok>` | `POST /custom/colab-cron/mcp` | `GW_MCP_KEY_COLAB_CRON` |
| `proxy-guard` | `1.75.8` | 20 | `POST /mcp/proxy-guard` | `/mcp/proxy-guard/t/<tok>` | `POST /custom/proxy-guard/mcp` | `GW_MCP_KEY_PROXY_GUARD` |
| `muse-ai` | `0.4.4` | 13 | `POST /mcp/muse-ai` | `/mcp/muse-ai/t/<tok>` | `POST /custom/muse-ai/mcp` | `GW_MCP_KEY_MUSE_AI` |
| `center-drive-storage` | `0.1.4` | 13 | `POST /mcp/center-drive-storage` | `/mcp/center-drive-storage/t/<tok>` | `POST /custom/center-drive-storage/mcp` | `GW_MCP_KEY_CENTER_DRIVE_STORAGE` |
| `daily-news` | `1.22.9` | 11 | `POST /mcp/daily-news` | `/mcp/daily-news/t/<tok>` | `POST /custom/daily-news/mcp` | `GW_MCP_KEY_DAILY_NEWS` |
| `gemini-web-module` | `0.3.9` | 11 | `POST /mcp/gemini-web-module` | `/mcp/gemini-web-module/t/<tok>` | `POST /custom/gemini-web/mcp` | `GW_MCP_KEY_GEMINI_WEB_MODULE` |
| `email-multi-domain` | `0.2.1` | 11 | `POST /mcp/email-multi-domain` | `/mcp/email-multi-domain/t/<tok>` | `POST /custom/email-multi-domain/mcp` | `GW_MCP_KEY_EMAIL_MULTI_DOMAIN` |
| `mcp-connect-gemini-web` | `1.8.1` | 8 | `POST /mcp/mcp-connect-gemini-web` | `/mcp/mcp-connect-gemini-web/t/<tok>` | `POST /custom/mcp-connect-gemini-web/mcp/<secret>` | `GW_MCP_KEY_MCP_CONNECT_GEMINI_WEB` |
| `tiktok-studio` | `1.1.1` | 5 | `POST /mcp/tiktok-studio` | `/mcp/tiktok-studio/t/<tok>` | `POST /custom/tiktok/mcp` | `GW_MCP_KEY_TIKTOK_STUDIO` |
| `facebook-suite` | `1.3.3` | 4 | `POST /mcp/facebook-suite` | `/mcp/facebook-suite/t/<tok>` | `POST /custom/facebook/mcp` | `GW_MCP_KEY_FACEBOOK_SUITE` |
| `ocr-reader` | `0.3.0` | 3 | `POST /mcp/ocr-reader` | `/mcp/ocr-reader/t/<tok>` | `POST /custom/ocr-reader/mcp` | `GW_MCP_KEY_OCR_READER` |

- **SSE & Local `stdio` Transports**: Every module also serves legacy SSE at `GET /mcp/<module_id>/sse` (`POST /mcp/<module_id>/messages?sessionId=<uuid>`, bound strictly to `<module_id>` so cross-module session reuse fails with `403 Forbidden`) and local CLI `stdio` via `toolcase-gateway --mcp --module <module_id>`.
- **Least-Privilege Security (`v0.18.1+`)**: Per-module tokens configured via `GW_MCP_MODULE_KEYS="<id>:<token>,..."` or `GW_MCP_KEY_<MODULE>` are verified in constant time and rejected (`403`) on any other module or global `/mcp`. Direct loopback processes (`127.0.0.1`) remain trusted when `GW_TRUST_LOOPBACK=true` (strictly disabled whenever `Cf-Connecting-Ip`, `Cf-Ray`, `X-Forwarded-For`, or `Forwarded` headers are present).

### Module Highlights: `center-drive-storage` (`v0.1.4`)
- **Non-Sensitive `drive.file` OAuth2 Login Hub, Auto-Keyed `0600` `AES-256-GCM` Vault & 2-Tier ADC Quota-Project Auto-Provisioning (`v0.1.4`)**: Connects unlimited Google Drive accounts via 1-click Google OAuth2 PKCE (`/oauth/start` -> auto-detected localhost popup `/oauth/callback` with 2s `/oauth/status` polling or remote `sdk.cloud.google.com/applicationdefaultauthcode.html` `/oauth/exchange` using non-restricted `drive.file` + `cloud-platform` scopes), direct OAuth/refresh token or `credentials.json` import, and fault-tolerant local `rclone.conf` / CLI / shared `gateway.db` `colab_cron_snapshot` scanning (`/accounts/import-profiles`), sealing credentials at rest (`enc:v1:...` via env key or auto-provisioned `0600` CSPRNG keyfile under `$GW_STATE_DIR/.keys/`) with automatic `401` refresh-token rotation and 2-tier ADC `X-Goog-User-Project` auto-provisioning (Tier-1 `serviceusage.googleapis.com` `drive.googleapis.com:enable` on caller-owned projects + Tier-2 pool sponsor project `roles/serviceusage.serviceUsageConsumer` IAM auto-grant for `0`-project consumer accounts).
- **Periodic Quota-Downgrade Watcher (`5 TB -> 15 GB / 5 GB`), 1-Click `0-Byte` Account Drain & 4 Load-Balancing Strategies**: Automatically polls `/drive/v3/about` (`quota_sync_interval_secs`, default `900s`), records `QuotaDropAlert` warnings and triggers automatic cross-account emergency evacuation whenever an account's plan downgrades and crosses `max_fill_ratio`, provides 1-click `POST /accounts/drain` & MCP `drain_drive_account` (`0-byte` full evacuation disabling new uploads and optionally re-homing `pinned_account` folders), balances uploads across `most_free_space`, `weighted_free_ratio`, `folder_affinity`, and `round_robin` with `SQLite WAL` `BEGIN IMMEDIATE` in-flight byte leases (`LEASE_CENTER_DRIVE_UPLOAD_V1`), streams lossless `body_b64` binary multipart uploads & downloads, and exposes a dual-theme Bento console (`/custom/center-drive-storage/ui`) plus 13 isolated MCP tools.

### Module Highlights: `email-multi-domain` (`v0.2.1`)
- **Native Safe-Rust Catch-All Inbound ESMTP (`STARTTLS`), DNS/OTP Self-Diagnostics & Write-Only Webhook Bridge**: Accepts `*@<domain>` across unlimited managed or auto-discovered domains over port `25` (or custom port) with `rustls` Opportunistic `STARTTLS` (auto-generating `.state/tls/` certificates when unconfigured), 1-click RFC 1035 UDP DNS (`MX`/`A`) + loopback ESMTP/MIME OTP self-testing (`POST /domains/test` & MCP `test_domain`), and a least-privilege `POST /inbound` webhook endpoint (`INBOUND_KEY` write-only isolation) compatible with Cloudflare Email Workers and ForwardEmail.net.
- **Pure-Rust RFC 5322/2047 MIME Parser, Smart OTP & Verification Link Extraction, and Instant Long-Polling**: Decodes nested `multipart/*`, `base64`, and `quoted-printable` emails, extracts 4–8 digit OTP codes and verification links, persists to `gateway.db` (`mod_email_multi_domain__email` & `mod_email_multi_domain__domain`) with atomic `BEGIN IMMEDIATE` `consume=1` OTP claiming, `< 1ms` `Condvar` wakeup (`?wait=25`), interactive 1-record Shared `MX` & Dedicated `A`/`MX` copyable guides with cache-busted `no-store` `↻ Refresh` & 10s live auto-refresh in `/custom/email-multi-domain/ui`, and 11 isolated MCP tools.

### Module Highlights: `muse-ai`
- **Multi-Turn Deferred `/chat/subscribe` Media Wait, Active In-Flight Job Guard & 15s Activity Heartbeat (`v0.4.4`)**: Keeps `/chat/subscribe` open across Turn-1 trailing `task.complete` and intermediate async progress turns (`"Started it in vertical 9:16 — I'll send the video link here when it's ready"`), transitions single-clip & image worker jobs from `"submitting"` to `"processing"` with an RAII in-process `ActiveVideoJobGuard` / `ActiveImageJobGuard` and 15s `last_activity_at` heartbeat so live jobs crossing `300s` during multi-account failover are never falsely flipped to `"submission_unknown"` (`ERR_JOB_TIMEOUT`), and refreshes the Noise XX socket deadline before streaming finished VM artifacts to disk.
- **VM-Bound Hatch Edge JWT Precedence & Post-Session CVM Re-Minting (`v0.4.3`)**: Always prioritizes VM-bound `muse-secret-edge-...` JWTs and `endorsement.v1...` notary tokens from `POST /api/hatch/token` (with `POST /api/hatch/noise-notary-token` fallback) over browser OAuth `ABRA...` tokens from `POST /api/auth/check`, and automatically re-mints VM-scoped edge tokens whenever `/api/session` discovers or migrates to a new CVM `vm_id`, eliminating `wss://hatch.metaaivm.com/v1/noise` `HTTP 403 Forbidden` rejections.
- **First-Use Account Skill Bootstrap & Cross-Account Video Continuity Memory (`v0.3.0`)**: Automatically seeds and registers 3 production `SKILL.md` modules (`director-dramaturgy`, `continuity-i2v-delta`, `audio-dialogue-isolation`) in SQLite (`mod_muse_ai__account_skill`) on first account import/lease or CVM migration, and compiles multi-scene & episodic video prompts through persistent cross-account `VideoMemoryRecord`s (`mod_muse_ai__memory`) so mid-render quota failover across accounts preserves 100% Character Bible, Style Grade, and Monotonic Prop State.
- **Encrypted Noise XX CVM Transport & Active WS Heartbeat**: Native Rust WebSocket + Noise XX handshake with explicit `rustls` `ring` `CryptoProvider` initialization, 64 MiB chunked service frame reassembly, HTTP CONNECT proxy tunneling (`proxy-guard` compatible), and 10s default active WebSocket `Ping` keepalive frames during 60–180s video renders.
- **Zero-Copy Large Video Sendfile Delegation & Bounded `stdio-stream` Streaming**: Eliminates `502 Bad Gateway` base64 IPC frame overflows on large 60s MP4 videos via `x-gateway-sendfile` zero-copy disk streaming and 16 MiB bounded `206 Partial Content` fallback windows.
- **Zero-RESI Media Routing (`static_ip~~unmetered`), Dedicated Queues & Gateway-Owned Thread Isolation (`v0.4.2`)**: Automatically rewrites residential `proxy-guard` URLs to `static_ip~~unmetered` on video and image flows while downloading external CDN media direct-first (`0` bytes metered RESI), restricts remote CVM `/api/session/delete` cleanup strictly to `gateway_owned_thread_ids()`, and isolates `queue` (video) and `image_queue` (image) worker pools over SQLite multi-account pooling (`mod_muse_ai__account`).
- **`tg-bot` Ready Metadata, Inline Screenplay Scene Isolation, Thumbnails, WebP-to-JPEG & Push Webhooks**: Automatically parses bilingual (`Cảnh 1..N` / `Scene 1..N`) free-form screenplays into isolated per-clip dialogue, visual, and audio turns without cross-scene voiceover repetition, accepts extensionless `api.telegram.org` file URLs with magic-byte sniffing and automatic `bot[REDACTED]` token redaction, stitches up to 60s multi-scene videos at native 24 fps (`anullsrc` mixed-audio preservation, `-movflags +faststart`), serves `/v1/videos/{id}/thumbnail` (`<= 320px` JPEG) and `/v1/images/{id}/content?format=jpg`, and delivers RFC 2104 `X-Muse-Signature-256` HMAC-SHA256 webhooks.

### Module Highlights: `colab-cron`
- **Native Rust Cronjob & CI/CD Engine**: Full 5/6-field cron & `@every`/`@daily` UTC scheduler with overlap policies (`skip_if_running`, `allow`, `cancel_previous`, `queue`), acyclic DAG dependency resolution, and Cartesian matrix builds.
- **Multi-Google Colab Fleet, Standalone 24/7 `--daemon` Keep-Alive, `booting` Slot Telemetry & Auto-Failover (`v1.18.6`)**: Orchestrates up to 32 parallel GitHub Actions self-hosted runners per saved target across multiple Google Colab accounts with standalone `--daemon` (`COLAB_CRON_DAEMON=1`) background supervision independent of `stdio-stream` worker recycling, Organization child-repo + 10-page paginated offline GitHub runner pruning (`POST /github-runners/prune-offline`), real-time `live_counts.booting` slot enrichment (`⏳ booting` / `live · +N booting` badges during the `./config.sh` registration window instead of flashing `0/N live`), Zero-Python native Rust `/tun/m/assignments` orphan/session cleanup, `< 2ms` Healthy Watchdog Fast-Path, 4x live-VM CPU runner multiplexing, 60s native Rust `/tun/m/<endpoint>/keep-alive/?authuser=0` + runtime-proxy heartbeats, universal preferred-account spillover, and automatic HTTP `412` / `503` cooldown clearing on VM reclamation.
- **1-Click `.ipynb` & Bootstrap Generator**: Generates ready-to-import Google Colab notebooks and 1-line Python workers with hardware auto-probing, Google Drive cache integration, and secret masking.
- **Security & Persistence**: SQLite WAL + atomic JSON storage, zero-copy `Cow` secret redaction in logs, constant-time GitHub HMAC-SHA256 webhook verification, SSRF blocking, and an interactive zero-CDN web dashboard at `/custom/colab-cron/ui`.

### Module Highlights: `proxy-guard`
- **1-Hop Dead-Ingress Failover, Sticky-Session Health Isolation, Disabled-Row `Test` Non-Mutation & Deferred Loopback Bridge Health (`v1.75.5`–`v1.75.8`)**: Separates upstream proxy ingress TCP/DNS unreachability (`ConnectError::ProxyTcpUnreachable` / `is_proxy_ingress_unreachable_error`) from per-session residential exit-router stalls so dead rotating ingress POPs fail over in 1 step (`dead_ingress:<host>:<port>` exclusion across `HTTP CONNECT`, plain `HTTP`, and pre-lease clean probes) and reach `failure_count >= 3` (`Failing`) without burning 5 sticky-token rotations, while single sticky exit-session timeouts (`APIRequestContext.get: Timeout 12000ms exceeded`) rotate the sticky session without polluting the healthy rotating gateway's `failure_count` or `Recovering` badge; isolates `POST /proxies/test` on `Disabled` rows; clarifies Linux `SO_RCVTIMEO` `EAGAIN` (`os error 11`) TLS timeouts; defers `record_proxy_result(..., true)` on local Mihomo/Gost loopback tunnels until real upstream bytes (`total_rx > 0`) arrive; tracks per-step SOCKS5 probe deadlines (`>= 65%` `:443` `rustls` budget); separates web-app workflow rejections from transport errors; and synchronizes per-row `data-unhealthy-threshold` (`2` loopback, `3` remote).
- **Domain-Native Pre-Selection `exclude_countries` Filtering Across `/proxies/next`, MCP & `:3128` (`v1.75.4`)**: Adds backward-compatible `exclude_countries: Vec<String>` (`exclude_countries` / `excluded_countries` / `exclude_country`, JSON array or CSV/pipe, plus `:3128` `~excl-<CC>` auth modifier and `X-Proxy-Exclude-Countries` header) directly into `ProxySelectionQuery`, filtering excluded countries **before** `round_robin` / strategy cursor selection, failover, sticky sessions, lease affinity, and `preferred_countries` narrowing with zero full-pool `Vec<UpstreamProxy>` cloning and fail-closed `404` behavior when only excluded-country nodes exist—cutting Phase-1 `static_ip` allocation latency from 3–8s (48/48 client skip loops) down to `< 100ms`.
- **Dirty/Congested Residential Exit-IP Quarantine, Provider-Scoped HTTPS Pre-Lease Fast-Cut & Fail-Closed Slow-Fallback Guard (`v1.75.0`–`v1.75.3`)**: Isolates per-session `-session-<12hex>-` failures so a single dirty or congested residential exit router never locks out the base rotating gateway, persists cross-process sticky `session_id` rotation and dirty `exit_ip` quarantine (`resi_rotation_state_v1`) across `stdio-stream` workers and `:3128`, skips false-positive `Provider403CircuitBreaker` fail-fast on congestion timeouts (`VERIFICATION_UNAVAILABLE: Request timeout`) and rotatable IP-reputation rejections (`fraudRulesReject`), adds `rotate_session` / `exclude_exit_ips` / `verify_clean` + `max_latency_ms` (`3,500ms`) fast-cut pre-lease probing with provider-default `verify_clean_providers` and provider-scoped SSRF-validated `https://` `verify_clean_probe_urls` (measuring real SOCKS5 + TLS handshakes for `sheerid` while failing closed with HTTP `503` instead of falling back to slow exits), enforces `3,200ms` SOCKS5 connect & `4,500ms` `ClientHello -> ServerHello` TTFB auto-rotation on `:3128`, and validates/auto-removes duplicate non-residential proxies (`POST /proxies/deduplicate` & MCP `deduplicate_proxies`).
- **Strict Auth-Country Consistency & Dual-Field Credential Validation (`v1.74.3`)**: Enforces domain-level auth-country validation and dual-field (`username` + `password`) adaptation (`has_auth_country_mismatch` / `ensure_auth_matches_country`) across candidate filtering, failover (`selection_fallback.rs`), `preferred_id`, active lease affinity, and proxy testing—failing closed on conflicting static/bridge credentials.
- **Strict Geo Guard, Fast 2-Strike Loopback Circuit-Breaker & Colon-Safe Tilde Auth (`v1.74.2`)**: Preserves tilde-routed `:3128` credentials whose `session_id` contains colons (such as Tailscale ADB `static_ip~US~100.85.236.57:5555:email~muse~rr`), reports `"loopback_bridged": true` on remote `bridge_resi` `127.0.0.1` leases, enforces strict country-known/geo-adaptable filtering on both explicit `country` and `preferred_countries` so untagged `127.0.0.1:7890` (`country: None`) rotating ports never leak non-target exits, and trips a `180s` global circuit-breaker cooldown after `2` consecutive failures on dead loopback listeners (`127.0.0.1:*` / `::1`).
- **Paid-RESI Zero-Waste Dialing, RFC 9112 Smuggling Guard, 128-Bit SSRF, TLS SNI Value Object (`TlsSniHostname`) & Mihomo/Gost Rotating Bridges (`v1.74.0`–`v1.74.1`)**: Eliminates speculative paid per-GB residential double-dialing and idle pre-warm sockets (`is_paid_metered_resi()`), enforces RFC 9112 §6.1/§6.3 HTTP/1.1 framing validation and unified 128-bit IPv6 (`6to4`, `64:ff9b:1::/48`, `Teredo`) SSRF defenses, upgrades SQLite WAL writes to `TransactionBehavior::Immediate`, supports explicit DNS TLS SNI overrides (`?sni=<fqdn>` / `"tls_sni"`) via `TlsSniHostname` across all 4 `rustls` dialers, blocks raw-IP `https://` registration without `tls_sni` for DNS-certificate-only providers (`Windscribe`, `totallyacdn`, `Surfshark`, `NordVPN`, `ProtonVPN`, `Enzonic`), extracts suggested `DnsName("...")` SAN hostnames and globally quarantines deterministic X.509 cert errors on the 1st failure via `ProxyGuardService::record_permanent_tls_cert_failure`, auto-bridges custom-SNI `https://` and authenticated `socks5://` proxies through local `:3128` (`ProxyBridgeResolution`), and manages local Mihomo (`127.0.0.1:7890`) & Gost (`127.0.0.1:1080`) rotating bridges without hardcoding.
- **Native Rust Proxy Bandwidth Saver (RESI-Scoped Optimization, Multi-Process Delta Merging & Checkpoints)**: Cuts metered residential (`RESI`) proxy traffic by 70%–95% per flow by intercepting heavy media, WebExtension filter-list downloads (`adblockplus.org` / `easylist.to` / `ublockorigin.*`), tracking beacons, ads, and telemetry at the early `HTTP CONNECT` stage (zero MITM, preserving client TLS JA3/JA4 fingerprints), merges `:3128` daemon and `:20129` HTTP worker counters atomically via `BEGIN IMMEDIATE` SQLite deltas, credits pre-`:3128` client-side route/CDN savings without double-counting wire bytes, exposes non-destructive `/metrics/checkpoint` + `since_checkpoint` window deltas, and bypasses fake `bytes_saved` inflation on unmetered `static_ip` / VPN / datacenter pools.
- **Per-Provider Proxy Classification Analytics, SQLite-Persisted Dispatch Decisions & Wildcard Country Priority (`v1.72.2`)**: Classifies every upstream proxy per `provider` (`muse`, `metaaivm`, `asus`, `google_play`, `sheerid`, etc.) into `clean_static`, `probation_static`, `quarantined_static`, and `residential_fallback` via `GET /custom/proxy-guard/providers/analytics` and MCP `provider_analytics`, persists bounded `recent_dispatch_decisions` (`200` entries) in SQLite (`mod_proxy_guard__dispatch_decisions`) across `stdio-stream` worker recycling and daemon restarts, supports `client_preferred_countries` (exact IP or CIDR) and `provider_preferred_countries` wildcard-country geo prioritization, multi-country `country="US,CA"` clean-band LRU static pooling (`resi_avoided: true`), and adaptive exponential per-provider cooldowns (`60s` to `1800s`) without cross-provider false positives.
- **Local HTTP/CONNECT & SOCKS5 Gateway Proxy (`:3128`) & Access Hardening**: Exposes a dual-protocol HTTP/HTTPS + inbound SOCKS5 listener with optional `HTTP 407` public password protection (`proxy_password` / `PROXY_GUARD_PROXY_PASSWORD`), TCP-level `client_ip_allowlist`, per-proxy concurrency limits (`max_concurrent_per_proxy`), dynamic pool/country/region/session/provider/`dynamic_clean` routing (`auto`, `clean`, bare 2-letter `US`/`JP`/`VN`, `region-NA`/`region-EU`, `<pool>~<CC|region-REG>~<session>[~<provider>][~clean|~rr]`, or `id-<proxy_id>[~prov-<provider>]`), and Cloudflare-aware origin/SSH-tunnel guidance.
- **Auto-Region Gateways (`na1`, `eu1`, `auto`) with Strict No-Country Safety**: Automatically detects macro-region (`NA`, `EU`, `AS`, `SA`, `OC`, `AF`, `ME`) from regional proxy hostnames (`na1.px.enzonic.com`, `eu1.px.enzonic.com`), `curl -x ... <= na1` annotations, or live GeoIP probing (`region: "auto"`), and enforces strict region-only eligibility so regional gateways serve **only requests that do not select a fixed `country`**.
- **Domain Split Routing, `Dynamic Clean` Tiered Balancing & Sticky Sessions**: Routes traffic cleanly across `Reject`, `Direct` (0 GB paid proxy), and named upstream proxy pools (`residential`, `static_isp_us`, etc.) with cleanliness-first `dynamic_clean` tiering (`StaticIp` → high-success-rate `Residential` Round-Robin), 10-minute TTL sticky sessions, 60s `429`/`403` cooldowns, and 300s HTTP `407` quarantine caching.
- **Interactive Dashboard UI (`/custom/proxy-guard/ui`)**: Self-contained zero-CDN web dashboard featuring a dedicated **RESI Used vs. RESI Saved** optimization panel (with 1-click **📍 Checkpoint** & live **Since Last Checkpoint** delta banner), `🔌 Module Proxy Connection & Tool Setup` panel, `⚡ Mihomo & Gost Local Rotating Bridges` panel, per-row `Edit` modal, **Group Proxy & Range Check**, sticky `⚡ Actions ▾` menu, 4 inline SVG charts, one-click proxy quarantine restore, 4-field Quick Add form, and live split-routing rule controls.
- **Non-Crashing Synthetic Mocks & Script Generators**: Injects harmless stub JavaScript for Google Analytics, GTM, Meta Pixel, and TikTok so client automation scripts never crash, and generates persistent-context Playwright, Puppeteer, and mitmproxy interceptors.

### Module Highlights: `tiktok-studio`
- **1-Click HAR Ingestion (`download-tiktok.har`) & Automatic Cookie-to-CSRF Derivation (`v1.1.1`)**: Automatically extracts authenticated Creator Studio session cookies and CSRF tokens (`tt-csrf-token` / `x-secsdk-csrf-token`) with atomic `0600` persistence, and transparently derives `csrf_token` from `tt_csrf_token` / `tt-csrf-token` / `csrf_session_id` cookies whenever only a session cookie is configured or rotated.
- **ByteDance TOS SigV4 Upload & Offline `_signature` / `X-Bogus` Signing**: End-to-end 1-step video upload (`ApplyUploadInner` → CRC32 binary `transfer` → `finish` → `CommitUploadInner`) plus local headless Playwright signing and automatic 15m–30d schedule storage acknowledgment (`/api/v1/post_schedule/ack/`).
- **Watermark-Free CDN Video Resolution**: Lists creator posts with engagement metrics, scheduled status, and direct watermark-free CDN `download_url` streams.
- **Streamable HTTP MCP (`2025-11-25` / `2025-03-26`) & Security Hardening**: Exposes `/custom/tiktok/mcp`, `/mcp/sse`, and `/health` with strict `TIKTOK_STUDIO_MEDIA_DIR` `video_path` sandboxing, SSRF/redirect defense, CRLF header validation, secret redaction, and an XSS-hardened UI at `/custom/tiktok/ui`.

### Module Highlights: `facebook-suite`
- **1-Click HAR Ingestion**: Seamlessly extracts session cookies, CSRF tokens (`fb_dtsg`), user ID (`__user`), actor ID (`av`), and targeting parameters from `download-facebook.har`.
- **Resumable Chunked Video Upload (rupload)**: Multi-partition chunked streaming upload with offset reconciliation and integrity checks for large video publishing.
- **Reels & Stories Publishing**: Direct GraphQL and Graph Video API integration supporting title, description, thumbnail, and scheduling.
- **Automated Video Dubbing & Translation**: Default multi-language auto-dubbing metadata support across 14 languages.
- **Embedded Web UI**: Self-contained configuration and status dashboard at `/custom/facebook/ui`.
- **Diagnostic Health Probing**: Supports `/health` probing (`status: "healthy"`) for zero-downtime dashboard diagnostic monitoring.

### Module Highlights: `daily-news`
- **Native Rust Engine**: Zero-Python runtime overhead, sub-millisecond invocation, and self-contained static execution.
- **Multi-Source Ingestion**: Ingests breaking updates from Hacker News, GitHub Trending/Releases, Product Hunt, Reddit, and ArXiv.
- **Redis Queue / Stream Provider**: Ingests articles directly from Redis Streams (`XREVRANGE`) or Redis Lists (`LRANGE`) via configurable `redis://` connection URL.
- **Official Specification Feeds**: Ingests official documentation and specs from `modelcontextprotocol.io`, `docs.anthropic.com`, `docs.github.com`, and `git-scm.com`.
- **SSRF Safety & URL Canonicalization**: Bounded HTTPS checking, loopback/private IP blocking, and tracking parameter stripping (`utm_*`, `fbclid`).
- **Deterministic Deduplication**: Computes SHA-256 `title_hash` and `content_hash` to eliminate duplicates.
- **Multi-Axis Scoring Engine**: Ranks content along six axes (freshness, publisher authority, fact density, visual potential, audience interest, feasibility).
- **Video Flow Compatibility**: Generates full 6-beat engineering storyboard fields (`symptom`, `root_cause`, `remedy`, `evidence_excerpt`, `hook`, `viewer_question`, `source_snapshot`, `snapshot_sha256`).
- **Tiered Discovery**: Priority cascading (Tier 1 Curated Specs $\to$ Tier 2 Automated Feeds $\to$ Tier 3 Fail-Closed).
- **Topic & Date-Range Filtering**: Supports filtering candidates by topic families (`agent_tool_use`, `context_memory`, etc.) and calendar date ranges (`from_date` / `to_date`).

### Module Highlights: `gemini-web-module` (`v0.3.9`)
- **HAR Session Bootstrap & Task Persistence**: Imports `gemini.google.com.har` (`/har/import` and MCP `import_har_session`) to extract `authuser`, `at` XSRF tokens, `bl` build labels, and cookies, persisting async prompt tasks in SQLite (`mod_gemini_web_module__task`).
- **Native Rust `batchexecute` & WebChannel Streaming**: Executes `MaZiqc` / `hNvQHb` RPCs and `processSession` streaming behind OpenAI-compatible `/v1/chat/completions` and 11 isolated MCP tools on `/mcp/gemini-web-module`.

### Module Highlights: `mcp-connect-gemini-web` (`v1.8.1`)
- **Dual-Mode DevOps & Gemini Web Connected App Bridge**: Runs either as a standalone Streamable HTTP server (`--serve` on `127.0.0.1:8788` with optional built-in `cloudflared` tunnel) or inside Toolcase Gateway (`/custom/mcp-connect-gemini-web` & `/mcp/mcp-connect-gemini-web`).
- **9 Guarded Workspace & SSH Tools**: Provides `agy_server_status`, `agy_ask_readonly`, `agy_run_readonly_command`, `agy_run_task`, `agy_cloudflare_tunnel`, `agy_write_files` (up to 100 files atomically), `agy_run_command` (shell-free allowlisted `cargo`/`git`/`pytest`/`npm`/`go`/`gh` PR & `gh release view/list/create/edit` without `--admin` or `delete`), `agy_ssh_exec` (`BatchMode=yes` allowlisted hosts with guarded `upload_src`/`upload_dst` `scp` artifact staging), and `agy_cleanup` (`install -m 755` `ETXTBSY`-safe binary swaps + zero-downtime in-memory `config.json` reload for standalone `--serve` daemons).

---

## 3. How to Add a New Feature Module (Rust-First Standard)

All new feature modules MUST top-prioritize Rust as their implementation language:

1. Initialize a dedicated Rust binary crate under `modules/<your-module-id>/`:
   ```bash
   cargo new --bin modules/my-feature-module
   cd modules/my-feature-module
   ```
2. Define the declarative manifest `module.json`:
   ```json
   {
     "id": "my-feature-module",
     "name": "My Feature Module",
     "version": "1.0.0",
     "namespace": "/custom/my-feature",
     "entrypoint": "run.sh",
     "protocol": "stdio-stream",
     "capabilities": ["models", "chat_completions"]
   }
   ```
3. Provide the executable launcher `run.sh` (`chmod +x run.sh`):
   ```bash
   #!/bin/sh
   SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
   [ -f "$SCRIPT_DIR/my-feature-module" ] && chmod +x "$SCRIPT_DIR/my-feature-module" 2>/dev/null
   if [ -x "$SCRIPT_DIR/my-feature-module" ]; then
     exec "$SCRIPT_DIR/my-feature-module" "$@"
   fi
   exec cargo run --release --manifest-path "$SCRIPT_DIR/Cargo.toml" -- "$@"
   ```
4. Implement the `stdio-stream` JSON-RPC handler in Rust reading requests from `stdin` and returning responses on `stdout`.
5. Precompile and refresh the release binary (before running binary-verifying integration tests):
   ```bash
   cargo build --release --locked
   cp target/release/my-feature-module ./my-feature-module
   chmod +x ./my-feature-module
   ```
6. Add unit and integration tests under `tests/` and verify that all checks pass (`cargo clippy --locked --all-targets --all-features -- -D warnings` and `cargo test --locked --all-targets --all-features`).
7. Commit and push your changes to this repository.

---

## 4. Installation and Upgrade in Toolcase Gateway

Modules in this repository can be installed or upgraded into Toolcase Gateway via the web dashboard at `http://127.0.0.1:28130/dashboard` or via the gateway REST API:

### Install Module
```bash
curl -X POST http://127.0.0.1:28130/api/v1/dashboard/modules/install \
  -H "Content-Type: application/json" \
  -d '{
    "source": "https://github.com/giauphan/gateway-modules/tree/main/modules/facebook-suite",
    "id": "facebook-suite"
  }'
```

### Upgrade Module
```bash
curl -X POST http://127.0.0.1:28130/api/v1/dashboard/modules/upgrade \
  -H "Content-Type: application/json" \
  -d '{
    "id": "facebook-suite",
    "source": "https://github.com/giauphan/gateway-modules/tree/main/modules/facebook-suite"
  }'
```
